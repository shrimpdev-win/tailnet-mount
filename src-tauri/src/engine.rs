//! 관측과 연결 조정을 분리하고, 같은 피어에 대한 변경은 순서대로 적용한다.
use crate::config::{self, Config, MountCfg, ShareCfg};
use crate::i18n::{self, tr, Msg};
use crate::security::{self, PeerPolicyEntry, SecurityLoadReport, SecurityPolicy};
use crate::smb::{self, MappingState, UnmountResult};
use crate::{sharing, tailscale, validate};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::ErrorKind;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use winreg::{
    enums::{HKEY_CURRENT_USER, KEY_SET_VALUE},
    RegKey,
};

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_NAME: &str = "TailnetMount";
const OFFLINE_GRACE: Duration = Duration::from_secs(20);
const PEER_TTL: Duration = Duration::from_secs(45);

pub fn lock_safe<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

// Snapshots can outlive a locale change. Resolve cached errors only at the IPC boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notice {
    Text(Msg),
    LocalShares(u32),
    Drive(u32),
    WithDelay(Msg),
}

impl Serialize for Notice {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match *self {
            Self::Text(key) => serializer.serialize_str(tr(key)),
            Self::LocalShares(code) => {
                serializer.serialize_str(&i18n::windows_error(Msg::LocalShares, code))
            }
            Self::Drive(code) => serializer.serialize_str(&smb::err_text(code)),
            Self::WithDelay(key) => {
                let locale = i18n::current();
                serializer.serialize_str(&format!(
                    "{} {}",
                    key.text(locale),
                    Msg::Delayed.text(locale)
                ))
            }
        }
    }
}

#[derive(Serialize, Clone, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MountView {
    pub share: String,
    pub letter: String,
    pub enabled: bool,
    pub mounted: bool,
    pub status: String,
    pub total: Option<u64>,
    pub free: Option<u64>,
    pub error: Option<Notice>,
    pub error_code: Option<u32>,
}

#[derive(Serialize, Clone, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PeerView {
    pub id: String,
    pub name: String,
    pub ip: String,
    pub ipv6_only: bool,
    pub os: String,
    pub online: bool,
    pub in_tailnet: bool,
    pub smb: bool,
    pub smb_probe_state: String,
    pub has_cred: bool,
    pub cred_foreign: bool,
    pub cred_check_failed: bool,
    pub saved_user: Option<String>,
    pub session_verified: bool,
    pub blocked: bool,
    pub inbound_allowed: bool,
    pub mounts: Vec<MountView>,
}

#[derive(Serialize, Clone, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LocalShareView {
    pub name: String,
    pub path: String,
    pub managed: bool,
    pub read_only: Option<bool>,
    pub acl_status: String,
    pub exposure: String,
    pub other_writers: bool,
    pub can_modify: bool,
}

#[derive(Serialize, Clone, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub app_version: String,
    pub revision: u64,
    pub phase: String,
    pub tailscale: String,
    pub tailscale_detail: Option<Notice>,
    pub tailnet_id: String,
    pub self_name: String,
    pub self_ip: Option<String>,
    pub self_account: Option<String>,
    pub pinned: bool,
    pub autostart: bool,
    pub autostart_status: String,
    pub persistence_warning: Option<Notice>,
    pub local_shares_error: Option<Notice>,
    pub firewall_cleanup_pending: bool,
    pub security_store_blocked: bool,
    pub inbound_restrict: bool,
    pub firewall_policy_stale: bool,
    pub host_smb1_enabled: bool,
    pub host_insecure_guest: bool,
    pub blocked_peers: Vec<PeerPolicyEntry>,
    pub inbound_allowed_peers: Vec<PeerPolicyEntry>,
    pub peer_aliases: BTreeMap<String, String>,
    pub hidden_peers: Vec<String>,
    pub last_observed_at: u64,
    pub peers: Vec<PeerView>,
    pub my_shares: Vec<LocalShareView>,
}

#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct PeerBlockOutcome {
    pub unmounted_count: usize,
    pub open_files_skipped: Vec<String>,
    pub warnings: Vec<String>,
    pub firewall_sync_needed: bool,
}

#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct LogoutOutcome {
    pub unmounted_count: usize,
    pub open_files_skipped: Vec<String>,
    pub cred_deleted: bool,
    pub warnings: Vec<String>,
}

#[derive(Clone, PartialEq, Eq)]
struct PeerMeta {
    id: String,
    tailnet_id: String,
    online: bool,
}
impl PeerMeta {
    fn matches(&self, m: &MountCfg) -> bool {
        !self.id.is_empty()
            && !self.tailnet_id.is_empty()
            && self.id == m.peer_id
            && self.tailnet_id == m.tailnet_id
    }
}

#[derive(Default)]
struct Network {
    at: Option<Instant>,
    tailnet_id: String,
    peers: HashMap<String, PeerMeta>,
    self_ip: Option<String>,
    sessions: HashSet<String>,
}
impl Network {
    fn fresh(&self) -> bool {
        self.at.is_some_and(|t| t.elapsed() < PEER_TTL)
    }
    fn peer(&self, ip: &str) -> Option<&PeerMeta> {
        if self.fresh() && validate::is_tailscale_ip(ip) {
            self.peers.get(ip)
        } else {
            None
        }
    }
}

pub type PeerIdentity = VerifiedPeer;

pub struct VerifiedPeer {
    observed: Instant,
    meta: PeerMeta,
}
impl VerifiedPeer {
    pub fn matches_selection(&self, peer: Option<&str>, tailnet: Option<&str>) -> bool {
        peer.is_none_or(|id| id == self.meta.id)
            && tailnet.is_none_or(|id| id == self.meta.tailnet_id)
    }
}

impl Network {
    fn verify(&self, ip: &str) -> Option<VerifiedPeer> {
        let meta = self.peer(ip)?;
        if !meta.online || meta.id.is_empty() || meta.tailnet_id.is_empty() {
            return None;
        }
        Some(VerifiedPeer {
            observed: self.at?,
            meta: meta.clone(),
        })
    }
    fn matches(&self, ip: &str, expected: &VerifiedPeer) -> bool {
        expected.observed.elapsed() < PEER_TTL
            && self.at >= Some(expected.observed)
            && self.peer(ip) == Some(&expected.meta)
    }
}

// One job per drive letter plus separate slots for local shares, credentials and probes.
const JOB_LIMIT: usize = 23 + 3;
#[derive(Default)]
struct Observations {
    running: Mutex<HashSet<String>>,
}
struct JobPermit {
    pool: Arc<Observations>,
    key: String,
}
impl Drop for JobPermit {
    fn drop(&mut self) {
        lock_safe(&self.pool.running).remove(&self.key);
    }
}
impl Observations {
    fn submit<T: Send + 'static>(
        self: &Arc<Self>,
        key: String,
        deadline: Instant,
        job: impl FnOnce() -> T + Send + 'static,
    ) -> Option<mpsc::Receiver<T>> {
        let mut running = lock_safe(&self.running);
        if running.len() >= JOB_LIMIT || !running.insert(key.clone()) {
            return None;
        }
        drop(running);
        let permit = JobPermit {
            pool: Arc::clone(self),
            key,
        };
        let (tx, rx) = mpsc::channel();
        std::thread::Builder::new()
            .spawn(move || {
                let _permit = permit;
                if Instant::now() < deadline {
                    let value = job();
                    if Instant::now() < deadline {
                        let _ = tx.send(value);
                    }
                }
            })
            .ok()?;
        Some(rx)
    }
}
fn receive_before<T>(rx: Option<mpsc::Receiver<T>>, deadline: Instant) -> Option<T> {
    rx?.recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .ok()
}

#[derive(Default, Clone)]
struct Retry {
    offline: Option<(Instant, u32)>,
    auth_paused: Option<u32>,
    retry: Option<(Instant, u64, u32)>,
}
impl Retry {
    fn offline_due(&mut self, now: Instant) -> bool {
        let (first, n) = self.offline.get_or_insert((now, 0));
        *n = n.saturating_add(1);
        *n >= 2 && now.duration_since(*first) >= OFFLINE_GRACE
    }
    fn failed(&mut self, code: u32, now: Instant) {
        if smb::is_auth_lockout_or_fatal(code) {
            self.auth_paused = Some(code);
            self.retry = None;
        } else {
            let delay = self
                .retry
                .map_or(10, |(_, seconds, _)| (seconds * 2).min(60));
            self.retry = Some((now + Duration::from_secs(delay), delay, code));
        }
    }
}

pub struct Engine {
    cfg: Mutex<Config>,
    security: Mutex<SecurityPolicy>,
    security_store_blocked: bool,
    security_has_file: Mutex<bool>,
    save_blocked: bool,
    write_gate: Mutex<()>,
    snap: Mutex<Snapshot>,
    revision: AtomicU64,
    network: Mutex<Network>,
    peer_gen: Mutex<HashMap<String, u64>>,
    peer_gates: Mutex<HashMap<String, Weak<Mutex<()>>>>,
    observations: Arc<Observations>,
    retries: Mutex<HashMap<(String, String), Retry>>,
}

fn same(a: &str, b: &str) -> bool {
    validate::share_key(a) == validate::share_key(b)
}
fn target(m: &MountCfg, ip: &str, share: &str) -> bool {
    m.ip == ip && same(&m.share, share)
}
fn unc(m: &MountCfg) -> String {
    format!(r"\\{}\{}", m.ip, m.share)
}
fn check_target(ip: &str, share: &str) -> Result<(), String> {
    if !validate::is_tailscale_ip(ip) || !validate::is_valid_share_name(share) {
        return Err(tr(Msg::BadTarget).into());
    }
    Ok(())
}
fn mapped(m: &MountCfg) -> Result<bool, u32> {
    match smb::current_remote_state(&m.letter) {
        MappingState::Mapped(remote) => Ok(same(&remote, &unc(m))),
        MappingState::NotConnected => Ok(false),
        MappingState::Error(code) => Err(code),
    }
}
fn disconnect(m: &MountCfg, force: bool) -> Result<bool, String> {
    if !mapped(m).map_err(smb::err_text)? {
        return Ok(false);
    }
    match smb::unmount(&m.letter, force) {
        UnmountResult::Ok => Ok(true),
        UnmountResult::NotConnected => Ok(false),
        UnmountResult::OpenFiles => Err(tr(Msg::Busy).into()),
        UnmountResult::Error(code) => Err(smb::err_text(code)),
    }
}

fn ts_error(error: tailscale::TsError) -> (&'static str, Notice) {
    use tailscale::TsError::*;
    match error {
        Missing => ("missing", Notice::Text(Msg::TsMissing)),
        AccessDenied => ("error", Notice::Text(Msg::TsAccess)),
        NeedsLogin => ("needs_login", Notice::Text(Msg::TsLogin)),
        Stopped(detail) => ("stopped", Notice::Text(detail)),
        Timeout => ("timeout", Notice::Text(Msg::TsTimeout)),
        ParseError => ("error", Notice::Text(Msg::TsParse)),
    }
}

pub fn folder_id(s: &ShareCfg) -> Option<(u32, u32, u32)> {
    Some((s.volume_serial?, s.file_index_high?, s.file_index_low?))
}

fn needs_credential_lookup(p: &PeerView, cfg: &Config, full: bool) -> bool {
    if p.in_tailnet {
        full && !p.ipv6_only
    } else {
        cfg.mounts.iter().any(|m| m.ip == p.ip)
    }
}

fn apply_credential_records(
    p: &mut PeerView,
    tailnet: &str,
    records: &[config::CredMetaCfg],
    store_blocked: bool,
    info: smb::CredInfo,
) {
    if store_blocked {
        p.cred_check_failed = true;
        p.has_cred = info.exists;
        p.cred_foreign = false;
        p.saved_user = None;
        return;
    }
    p.cred_check_failed = info.error.is_some();
    p.has_cred = info.exists;
    let owned = p.in_tailnet
        && !p.id.is_empty()
        && !tailnet.is_empty()
        && info.username.as_deref().is_some_and(|user| {
            !user.trim().is_empty()
                && records.iter().any(|meta| {
                    meta.ip == p.ip
                        && meta.peer_id == p.id
                        && meta.tailnet_id == tailnet
                        && same(user, &meta.username)
                })
        });
    p.cred_foreign = info.exists && !owned;
    p.saved_user = if !info.exists || p.cred_foreign || p.cred_check_failed {
        None
    } else {
        info.username
    };
}

#[cfg(test)]
fn apply_credential(p: &mut PeerView, tailnet: &str, cfg: &Config, info: smb::CredInfo) {
    apply_credential_records(p, tailnet, &cfg.credentials, false, info);
}

fn recovered_share(
    pending: &config::PendingShareCfg,
    live: &[smb::LocalShareInfo],
    inspect: impl FnOnce(&std::path::Path) -> Result<validate::FolderIdentity, String>,
) -> Option<ShareCfg> {
    let path = live
        .iter()
        .find(|s| same(&s.name, &pending.name))?
        .path
        .as_deref()?;
    if path != pending.path {
        return None;
    }
    let id = inspect(std::path::Path::new(path)).ok()?;
    if id.canonical_path != std::path::Path::new(path)
        || id.volume_serial != pending.volume_serial?
        || id.file_index_high != pending.file_index_high?
        || id.file_index_low != pending.file_index_low?
    {
        return None;
    }
    Some(ShareCfg {
        name: pending.name.clone(),
        path: pending.path.clone(),
        read_only: pending.read_only,
        managed: true,
        volume_serial: pending.volume_serial,
        file_index_high: pending.file_index_high,
        file_index_low: pending.file_index_low,
        exposure: None,
        other_writers: false,
        acl_verified: false,
    })
}

fn local_view(info: smb::LocalShareInfo, cfg: &Config) -> LocalShareView {
    let saved = cfg
        .shares
        .iter()
        .find(|s| s.managed && same(&s.name, &info.name));
    let drifted = saved
        .zip(info.path.as_ref())
        .is_some_and(|(s, p)| !same(&s.path, p));
    let known = saved.filter(|s| !drifted && !s.path.is_empty());
    let acl_status = if drifted {
        "drifted"
    } else if info.acl_verified && info.read_only.is_some() {
        "verified"
    } else if known.is_some() {
        "requested"
    } else {
        "unverified"
    };
    let exposure = known
        .and_then(|s| s.exposure.as_deref())
        .filter(|s| matches!(*s, "tailnet_only" | "broader_firewall"))
        .unwrap_or("unknown");
    LocalShareView {
        name: info.name,
        managed: saved.is_some(),
        can_modify: known.is_some_and(|s| folder_id(s).is_some()),
        path: info
            .path
            .unwrap_or_else(|| known.map(|s| s.path.clone()).unwrap_or_default()),
        read_only: if info.acl_verified {
            info.read_only
        } else {
            None
        },
        acl_status: acl_status.into(),
        exposure: exposure.into(),
        other_writers: if info.acl_verified {
            info.other_writers
        } else {
            known.is_some_and(|s| s.other_writers)
        },
    }
}

fn observe_local(
    snap: &mut Snapshot,
    cfg: &Config,
    observed: Result<Vec<smb::LocalShareInfo>, u32>,
    include_missing: bool,
) {
    match observed {
        Ok(items) => {
            snap.local_shares_error = None;
            // Keep missing managed entries available for cleanup after successful enumeration.
            let missing = cfg
                .shares
                .iter()
                .filter(|s| {
                    include_missing && s.managed && !items.iter().any(|os| same(&s.name, &os.name))
                })
                .map(|s| LocalShareView {
                    name: s.name.clone(),
                    path: s.path.clone(),
                    managed: true,
                    can_modify: true,
                    acl_status: "drifted".into(),
                    exposure: "unknown".into(),
                    ..Default::default()
                });
            snap.my_shares = items
                .iter()
                .cloned()
                .map(|i| local_view(i, cfg))
                .chain(missing)
                .collect();
        }
        Err(code) => {
            snap.local_shares_error = Some(Notice::LocalShares(code));
            for s in &mut snap.my_shares {
                s.can_modify = false;
            }
        }
    }
}

fn invalidate_peers(next: &mut Snapshot) {
    next.self_ip = None;
    next.tailnet_id.clear();
    next.blocked_peers.clear();
    next.inbound_allowed_peers.clear();
    for p in &mut next.peers {
        p.in_tailnet = false;
        p.online = false;
        p.session_verified = false;
        p.smb = false;
        p.smb_probe_state = "unknown".into();
        p.saved_user = None;
        p.has_cred = false;
        p.cred_foreign = false;
        p.cred_check_failed = false;
        p.mounts.clear();
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

impl Engine {
    pub fn new() -> Self {
        Self::from_reports(config::load_with_report(), security::load_with_report())
    }

    pub fn new_readonly() -> Self {
        let mut report = config::load_readonly_with_report();
        report.save_blocked = true;
        Self::from_reports(report, security::load_with_report())
    }

    pub fn ensure_writable(&self) -> Result<(), String> {
        if self.save_blocked {
            return Err(tr(Msg::WriteBlocked).into());
        }
        Ok(())
    }

    pub fn ensure_security_ready(&self) -> Result<(), String> {
        if self.security_store_blocked {
            return Err(tr(Msg::SecurityStoreBlocked).into());
        }
        Ok(())
    }

    pub fn is_peer_blocked_ip(&self, ip: &str) -> bool {
        if self.security_store_blocked {
            return true;
        }
        let Some(meta) = self.meta(ip) else {
            return false;
        };
        lock_safe(&self.security).is_blocked(&meta.tailnet_id, &meta.id)
    }

    pub fn ensure_peer_allowed(&self, ip: &str) -> Result<(), String> {
        self.ensure_security_ready()?;
        if self.is_peer_blocked_ip(ip) {
            return Err(tr(Msg::PeerBlocked).into());
        }
        Ok(())
    }

    #[cfg(test)]
    fn from_report(report: config::LoadReport) -> Self {
        Self::from_reports(
            report,
            SecurityLoadReport {
                policy: SecurityPolicy::default(),
                blocked: false,
                warning: None,
                exists_on_disk: false,
            },
        )
    }

    fn from_reports(report: config::LoadReport, sec: SecurityLoadReport) -> Self {
        let start = autostart_status_str();
        let posture = security::inspect_host_smb_security();
        // security.dat 초기화 후 파일이 삭제되면 Fail-Open 리셋 대신 Fail-Closed로 차단한다.
        let deleted_policy = report.config.security_policy_initialized && !sec.exists_on_disk;
        let sec_blocked = sec.blocked || deleted_policy;
        let warning = if deleted_policy {
            Some(Msg::SecurityStoreBlocked)
        } else {
            sec.warning.or(report.warning)
        };
        let init = Snapshot {
            app_version: env!("CARGO_PKG_VERSION").into(),
            revision: 0,
            phase: "initializing".into(),
            tailscale: "initializing".into(),
            self_account: sharing::current_user().ok().map(|u| u.display_name),
            autostart: start == "registered",
            autostart_status: start,
            persistence_warning: warning.map(Notice::Text),
            firewall_cleanup_pending: report.config.firewall_cleanup_pending,
            security_store_blocked: sec_blocked,
            inbound_restrict: sec.policy.inbound_restrict,
            host_smb1_enabled: posture.smb1_enabled,
            host_insecure_guest: posture.insecure_guest_auth,
            peer_aliases: report.config.peer_aliases.clone(),
            hidden_peers: report.config.hidden_peers.clone(),
            ..Default::default()
        };
        Self {
            cfg: Mutex::new(report.config),
            security: Mutex::new(sec.policy),
            security_store_blocked: sec_blocked,
            security_has_file: Mutex::new(sec.exists_on_disk),
            // config.json 쓰기 가능 여부와 security.dat 잠금은 분리해 해제·정리·긴급 잠금을 항상 허용한다.
            save_blocked: report.save_blocked,
            write_gate: Mutex::new(()),
            snap: Mutex::new(init),
            revision: AtomicU64::new(0),
            network: Mutex::default(),
            peer_gen: Mutex::default(),
            peer_gates: Mutex::default(),
            observations: Arc::default(),
            retries: Mutex::default(),
        }
    }
    pub fn snapshot(&self) -> Snapshot {
        lock_safe(&self.snap).clone()
    }
    fn update(&self, change: impl FnOnce(&mut Snapshot)) -> Snapshot {
        let mut snap = lock_safe(&self.snap);
        change(&mut snap);
        snap.revision = self.revision.fetch_add(1, Ordering::SeqCst) + 1;
        snap.clone()
    }
    pub fn localized_snapshot(&self) -> Snapshot {
        // The UI accepts only strictly newer revisions.
        self.update(|_| {})
    }

    pub fn set_pinned(&self, pinned: bool) -> Snapshot {
        self.update(|s| s.pinned = pinned)
    }

    pub fn set_peer_alias(&self, peer_id: &str, alias: Option<&str>) -> Result<Snapshot, String> {
        self.set_peer_alias_with(peer_id, alias, config::save)
    }

    fn set_peer_alias_with(
        &self,
        peer_id: &str,
        alias: Option<&str>,
        save: impl FnOnce(&Config) -> Result<(), Msg>,
    ) -> Result<Snapshot, String> {
        self.ensure_writable()?;
        let Some(clean_id) = config::sanitize_peer_id(peer_id) else {
            return Err(tr(Msg::InvalidRequest).into());
        };
        let clean_alias = alias.and_then(config::sanitize_peer_alias);
        let _write = lock_safe(&self.write_gate);
        let mut cfg = lock_safe(&self.cfg).clone();
        match clean_alias {
            Some(val) => {
                if !cfg.peer_aliases.contains_key(&clean_id)
                    && cfg.peer_aliases.len() >= config::MAX_UI_PREF_PEERS
                {
                    return Err(tr(Msg::PolicyLimit).into());
                }
                cfg.peer_aliases.insert(clean_id, val);
            }
            None => {
                cfg.peer_aliases.remove(&clean_id);
            }
        }
        cfg.sanitize();
        let next_aliases = cfg.peer_aliases.clone();
        self.commit_with(cfg, "ui-prefs", save)?;
        Ok(self.update(|s| s.peer_aliases = next_aliases))
    }

    pub fn set_hidden_peers(&self, hidden_peers: Vec<String>) -> Result<Snapshot, String> {
        self.set_hidden_peers_with(hidden_peers, config::save)
    }

    fn set_hidden_peers_with(
        &self,
        hidden_peers: Vec<String>,
        save: impl FnOnce(&Config) -> Result<(), Msg>,
    ) -> Result<Snapshot, String> {
        self.ensure_writable()?;
        if hidden_peers.len() > config::MAX_UI_PREF_PEERS * 2 {
            return Err(tr(Msg::PolicyLimit).into());
        }
        let mut seen = HashSet::new();
        let mut pre_clean = Vec::new();
        for raw in hidden_peers {
            if pre_clean.len() >= config::MAX_UI_PREF_PEERS {
                break;
            }
            if let Some(id) = config::sanitize_peer_id(&raw) {
                if seen.insert(id.clone()) {
                    pre_clean.push(id);
                }
            }
        }
        let _write = lock_safe(&self.write_gate);
        let mut cfg = lock_safe(&self.cfg).clone();
        cfg.hidden_peers = pre_clean;
        cfg.sanitize();
        let next_hidden = cfg.hidden_peers.clone();
        self.commit_with(cfg, "ui-prefs", save)?;
        Ok(self.update(|s| s.hidden_peers = next_hidden))
    }
    pub fn peer_gate(&self, ip: &str) -> Arc<Mutex<()>> {
        let mut gates = lock_safe(&self.peer_gates);
        if let Some(gate) = gates.get(ip).and_then(Weak::upgrade) {
            return gate;
        }
        gates.retain(|_, v| v.strong_count() != 0);
        let gate = Arc::new(Mutex::new(()));
        gates.insert(ip.into(), Arc::downgrade(&gate));
        gate
    }
    fn bump(&self, ip: &str) {
        let mut gens = lock_safe(&self.peer_gen);
        let n = gens.entry(ip.into()).or_default();
        *n = n.wrapping_add(1);
    }
    fn meta(&self, ip: &str) -> Option<PeerMeta> {
        lock_safe(&self.network).peer(ip).cloned()
    }
    fn record_network(&self, t: &tailscale::Tailnet) {
        let mut net = Network {
            at: Some(Instant::now()),
            tailnet_id: t.tailnet_id.clone(),
            self_ip: t.self_ip.clone(),
            ..Default::default()
        };
        let mut duplicates = HashSet::new();
        for p in &t.peers {
            if let Some(ip) = &p.ip {
                if net
                    .peers
                    .insert(
                        ip.clone(),
                        PeerMeta {
                            id: p.id.clone(),
                            tailnet_id: t.tailnet_id.clone(),
                            online: p.online,
                        },
                    )
                    .is_some()
                {
                    duplicates.insert(ip.clone());
                }
            }
        }
        net.peers.retain(|ip, _| !duplicates.contains(ip));
        {
            let mut old = lock_safe(&self.network);
            net.sessions = old
                .sessions
                .iter()
                .filter(|ip| {
                    net.peers
                        .get(*ip)
                        .is_some_and(|m| m.online && old.peers.get(*ip) == Some(m))
                })
                .cloned()
                .collect();
            *old = net;
        }
    }
    pub fn observe_network(&self) -> Result<tailscale::Tailnet, tailscale::TsError> {
        let status = tailscale::status();
        match &status {
            Ok(t) => self.record_network(t),
            Err(_) => *lock_safe(&self.network) = Network::default(),
        }
        status
    }
    pub fn verified_identity(&self, ip: &str) -> Option<VerifiedPeer> {
        lock_safe(&self.network).verify(ip)
    }
    pub fn matches_identity(&self, ip: &str, identity: &VerifiedPeer) -> bool {
        lock_safe(&self.network).matches(ip, identity)
    }
    pub fn confirm_session(&self, ip: &str, identity: &VerifiedPeer) -> bool {
        let mut net = lock_safe(&self.network);
        if !net.matches(ip, identity) {
            return false;
        }
        net.sessions.insert(ip.into());
        lock_safe(&self.retries).retain(|(key, _), _| key != ip);
        true
    }
    pub fn drive_target(
        &self,
        letter: &str,
        ip: Option<&str>,
        share: Option<&str>,
    ) -> Result<MountCfg, String> {
        let cfg = lock_safe(&self.cfg);
        let m = cfg
            .mounts
            .iter()
            .find(|m| m.letter == letter)
            .ok_or(tr(Msg::UnmanagedDrive))?;
        match (ip, share) {
            (None, None) => Ok(m.clone()),
            (Some(ip), Some(share)) if target(m, ip, share) => Ok(m.clone()),
            _ => Err(tr(Msg::TargetChanged).into()),
        }
    }
    pub fn verify_drive(&self, m: &MountCfg) -> Result<(), String> {
        self.ensure_peer_allowed(&m.ip)?;
        let identity = self
            .verified_identity(&m.ip)
            .filter(|id| id.meta.matches(m))
            .ok_or(tr(Msg::Unverified))?;
        let managed = lock_safe(&self.cfg).mounts.contains(m);
        if !managed
            || smb::current_remote(&m.letter).is_none_or(|remote| !same(&remote, &unc(m)))
            || !self.matches_identity(&m.ip, &identity)
        {
            return Err(tr(Msg::VerifyDrive).into());
        }
        Ok(())
    }
    pub fn is_verified_peer(&self, ip: &str) -> bool {
        self.meta(ip)
            .is_some_and(|p| !p.id.is_empty() && !p.tailnet_id.is_empty())
    }
    pub fn self_tailnet_ip(&self) -> Option<String> {
        let net = lock_safe(&self.network);
        if net.fresh() {
            net.self_ip.clone()
        } else {
            None
        }
    }
    pub fn clear_session(&self, ip: &str) {
        lock_safe(&self.network).sessions.remove(ip);
    }
    fn commit(&self, cfg: Config, key: &str) -> Result<(), String> {
        self.commit_with(cfg, key, config::save)
    }

    fn commit_with(
        &self,
        cfg: Config,
        key: &str,
        save: impl FnOnce(&Config) -> Result<(), Msg>,
    ) -> Result<(), String> {
        self.ensure_writable()?;
        // 저장 중에는 설정 읽기를 막지 않는다. 모든 작성자는 write_gate를 먼저 획득한다.
        if let Err(e) = save(&cfg) {
            self.update(|s| s.persistence_warning = Some(Notice::Text(e)));
            return Err(tr(e).into());
        }
        // Replace the configuration and advance its generation atomically.
        let mut gens = lock_safe(&self.peer_gen);
        *lock_safe(&self.cfg) = cfg;
        let generation = gens.entry(key.into()).or_default();
        *generation = generation.wrapping_add(1);
        Ok(())
    }
    fn active_credentials(&self, cfg: &Config) -> Vec<config::CredMetaCfg> {
        if *lock_safe(&self.security_has_file) {
            lock_safe(&self.security).credentials.clone()
        } else {
            cfg.credentials.clone()
        }
    }

    fn commit_security_with(
        &self,
        mut policy: SecurityPolicy,
        key: &str,
        save: impl FnOnce(&SecurityPolicy) -> Result<(), Msg>,
    ) -> Result<(), String> {
        self.ensure_writable()?;
        self.ensure_security_ready()?;
        if !*lock_safe(&self.security_has_file) && policy.credentials.is_empty() {
            policy.credentials = lock_safe(&self.cfg).credentials.clone();
        }
        policy.sanitize();
        if let Err(e) = save(&policy) {
            self.update(|s| s.persistence_warning = Some(Notice::Text(e)));
            return Err(tr(e).into());
        }
        let mut gens = lock_safe(&self.peer_gen);
        *lock_safe(&self.security) = policy;
        *lock_safe(&self.security_has_file) = true;
        let generation = gens.entry(key.into()).or_default();
        *generation = generation.wrapping_add(1);
        drop(gens);

        // DPAPI 저장소 초기화 완료를 config.json에 표시하고 레거시 평문 자격 증명 메타를 제거한다.
        let needs_cfg_sync = {
            let cfg = lock_safe(&self.cfg);
            !cfg.security_policy_initialized || !cfg.credentials.is_empty()
        };
        if needs_cfg_sync {
            let mut cfg = lock_safe(&self.cfg).clone();
            cfg.security_policy_initialized = true;
            cfg.credentials.clear();
            let _ = self.commit(cfg, key);
        }
        Ok(())
    }

    pub fn firewall_plan(&self) -> security::FirewallPlan {
        let net = lock_safe(&self.network);
        let live: Vec<(String, String)> = if net.fresh() {
            net.peers
                .iter()
                .map(|(ip, meta)| (meta.id.clone(), ip.clone()))
                .collect()
        } else {
            Vec::new()
        };
        let tailnet_id = net.tailnet_id.clone();
        drop(net);
        lock_safe(&self.security).firewall_plan(&tailnet_id, &live)
    }

    pub fn record_applied_firewall(&self, fingerprint: Option<String>) -> Result<(), String> {
        if self.security_store_blocked {
            return Ok(());
        }
        let _write = lock_safe(&self.write_gate);
        let mut policy = lock_safe(&self.security).clone();
        policy.applied_firewall_fingerprint = fingerprint.unwrap_or_default();
        self.commit_security_with(policy, "local-shares", security::save)
    }

    fn active_tailnet_id(&self) -> Result<String, String> {
        let net = lock_safe(&self.network);
        if net.fresh() && !net.tailnet_id.is_empty() {
            Ok(net.tailnet_id.clone())
        } else {
            Err(tr(Msg::Unverified).into())
        }
    }

    pub fn set_peer_blocked(
        &self,
        ip: &str,
        peer_id: &str,
        tailnet_id: &str,
        name: &str,
        blocked: bool,
    ) -> Result<PeerBlockOutcome, String> {
        self.ensure_writable()?;
        self.ensure_security_ready()?;
        let active_tailnet = self.active_tailnet_id()?;
        let peer_id = peer_id.trim();
        let tailnet_id = tailnet_id.trim();
        if peer_id.is_empty() || tailnet_id.is_empty() || tailnet_id != active_tailnet {
            return Err(tr(Msg::Unverified).into());
        }
        if !ip.is_empty() && !validate::is_tailscale_ip(ip) {
            return Err(tr(Msg::Unverified).into());
        }
        let gate = if !ip.is_empty() {
            Some(self.peer_gate(ip))
        } else {
            None
        };
        let _peer = gate.as_ref().map(|g| lock_safe(g));
        let (mounts_to_disconnect, firewall_sync_needed, commit_warning) = {
            let _write = lock_safe(&self.write_gate);
            let mut policy = lock_safe(&self.security).clone();
            policy
                .blocked_peers
                .retain(|e| !(e.tailnet_id == tailnet_id && e.peer_id == peer_id));
            if blocked {
                let tailnet_blocked_count = policy
                    .blocked_peers
                    .iter()
                    .filter(|e| e.tailnet_id == tailnet_id)
                    .count();
                if tailnet_blocked_count >= security::MAX_FIREWALL_PEER_IPS {
                    return Err(tr(Msg::PolicyLimit).into());
                }
                policy
                    .inbound_allowed_peers
                    .retain(|e| !(e.tailnet_id == tailnet_id && e.peer_id == peer_id));
                policy.blocked_peers.push(PeerPolicyEntry {
                    tailnet_id: tailnet_id.into(),
                    peer_id: peer_id.into(),
                    ip: ip.into(),
                    name: name.into(),
                });
            }
            let key = if ip.is_empty() { peer_id } else { ip };
            self.commit_security_with(policy, key, security::save)?;

            let mut disabled_mounts = Vec::new();
            let mut commit_warning = None;
            let mut cfg = lock_safe(&self.cfg).clone();
            let has_managed = cfg.shares.iter().any(|s| s.managed) || cfg.pending_share.is_some();
            if blocked {
                for m in &mut cfg.mounts {
                    let legacy = m.peer_id.is_empty() || m.tailnet_id.is_empty();
                    let same_peer = (m.tailnet_id == tailnet_id && m.peer_id == peer_id)
                        || (legacy && !ip.is_empty() && m.ip == ip);
                    if same_peer {
                        if m.enabled {
                            m.enabled = false;
                        }
                        disabled_mounts.push(m.clone());
                    }
                }
                if !disabled_mounts.is_empty() {
                    if let Err(err) = self.commit(cfg, key) {
                        commit_warning = Some(err);
                    }
                }
            }
            (disabled_mounts, has_managed, commit_warning)
        };

        let mut out = PeerBlockOutcome {
            firewall_sync_needed,
            ..Default::default()
        };
        if let Some(err) = commit_warning {
            out.warnings.push(err);
        }
        if blocked {
            let mut ips_to_clear: HashSet<String> = HashSet::new();
            if validate::is_tailscale_ip(ip) {
                ips_to_clear.insert(ip.to_owned());
            }
            for m in &mounts_to_disconnect {
                if validate::is_tailscale_ip(&m.ip) {
                    ips_to_clear.insert(m.ip.clone());
                }
                match mapped(m) {
                    Ok(true) => match smb::unmount(&m.letter, false) {
                        UnmountResult::Ok => out.unmounted_count += 1,
                        UnmountResult::NotConnected => {}
                        UnmountResult::OpenFiles => {
                            out.open_files_skipped.push(format!("{}:", m.letter));
                        }
                        UnmountResult::Error(code) => {
                            out.warnings
                                .push(format!("{}: {}", m.letter, smb::err_text(code)));
                        }
                    },
                    Ok(false) => {}
                    Err(code) => {
                        out.warnings
                            .push(format!("{}: {}", m.letter, smb::err_text(code)));
                    }
                }
            }
            for target_ip in ips_to_clear {
                self.clear_session(&target_ip);
                lock_safe(&self.retries).retain(|(k, _), _| k != &target_ip);
                match smb::disconnect_ipc_nonforce(&target_ip) {
                    UnmountResult::OpenFiles => out.open_files_skipped.push("IPC$".into()),
                    UnmountResult::Error(code) => out
                        .warnings
                        .push(i18n::windows_error(Msg::EndSession, code)),
                    _ => {}
                }
            }
            if !out.open_files_skipped.is_empty() {
                out.warnings.push(tr(Msg::Busy).into());
            }
        }
        Ok(out)
    }

    pub fn set_inbound_policy(
        &self,
        restrict: bool,
        allowed_peers: Vec<PeerPolicyEntry>,
    ) -> Result<(), String> {
        self.ensure_writable()?;
        self.ensure_security_ready()?;
        let current_tailnet = self.active_tailnet_id()?;
        let _write = lock_safe(&self.write_gate);
        let mut policy = lock_safe(&self.security).clone();
        policy.inbound_restrict = restrict;
        policy
            .inbound_allowed_peers
            .retain(|e| e.tailnet_id != current_tailnet);
        for mut entry in allowed_peers {
            let entry_tailnet = entry.tailnet_id.trim();
            if entry_tailnet.is_empty() {
                entry.tailnet_id = current_tailnet.clone();
            } else if entry_tailnet != current_tailnet {
                return Err(tr(Msg::Unverified).into());
            } else {
                entry.tailnet_id = entry_tailnet.into();
            }
            let entry_ip = entry.ip.trim();
            if !entry_ip.is_empty() && !validate::is_tailscale_ip(entry_ip) {
                return Err(tr(Msg::InvalidRequest).into());
            }
            entry.ip = entry_ip.into();
            policy.inbound_allowed_peers.push(entry);
        }
        policy.sanitize();
        let count = policy
            .inbound_allowed_peers
            .iter()
            .filter(|e| e.tailnet_id == current_tailnet)
            .count();
        if count > security::MAX_FIREWALL_PEER_IPS {
            return Err(tr(Msg::PolicyLimit).into());
        }
        self.commit_security_with(policy, "local-shares", security::save)
    }

    pub fn managed_lock_targets(&self) -> Vec<sharing::LockShareTarget> {
        let cfg = lock_safe(&self.cfg);
        let mut seen = HashSet::new();
        let mut targets = Vec::new();
        for s in &cfg.shares {
            if s.managed
                && validate::is_valid_share_name(&s.name)
                && validate::local_drive(std::path::Path::new(&s.path))
                && seen.insert(validate::share_key(&s.name))
            {
                targets.push(sharing::LockShareTarget {
                    name: s.name.clone(),
                    path: s.path.clone(),
                });
            }
        }
        if let Some(p) = &cfg.pending_share {
            if validate::is_valid_share_name(&p.name)
                && validate::local_drive(std::path::Path::new(&p.path))
                && seen.insert(validate::share_key(&p.name))
            {
                targets.push(sharing::LockShareTarget {
                    name: p.name.clone(),
                    path: p.path.clone(),
                });
            }
        }
        targets
    }

    pub fn clear_stopped_shares(
        &self,
        stopped_names: &[String],
        firewall_removed: bool,
    ) -> Result<(), String> {
        self.clear_stopped_shares_with(stopped_names, firewall_removed, config::save)
    }

    fn clear_stopped_shares_with(
        &self,
        stopped_names: &[String],
        firewall_removed: bool,
        save: impl FnOnce(&Config) -> Result<(), Msg>,
    ) -> Result<(), String> {
        let _write = lock_safe(&self.write_gate);
        let keys: HashSet<_> = stopped_names
            .iter()
            .map(|n| validate::share_key(n))
            .collect();
        let mut cfg = lock_safe(&self.cfg).clone();
        cfg.shares
            .retain(|s| !(s.managed && keys.contains(&validate::share_key(&s.name))));
        if cfg
            .pending_share
            .as_ref()
            .is_some_and(|p| keys.contains(&validate::share_key(&p.name)))
        {
            cfg.pending_share = None;
        }
        cfg.firewall_cleanup_pending = !firewall_removed;
        let cfg_res = self.commit_with(cfg, "local-shares", save);
        self.update(|s| s.firewall_cleanup_pending = !firewall_removed);
        if !self.security_store_blocked && !self.save_blocked {
            let mut policy = lock_safe(&self.security).clone();
            policy.applied_firewall_fingerprint.clear();
            let _ = self.commit_security_with(policy, "local-shares", security::save);
        }
        cfg_res
    }

    pub fn record_credential_meta(
        &self,
        ip: &str,
        id: &PeerIdentity,
        username: &str,
    ) -> Result<(), String> {
        let _write = lock_safe(&self.write_gate);
        let entry = config::CredMetaCfg {
            ip: ip.into(),
            tailnet_id: id.meta.tailnet_id.clone(),
            peer_id: id.meta.id.clone(),
            username: username
                .chars()
                .filter(|c| !c.is_control())
                .take(128)
                .collect(),
        };
        let mut policy = lock_safe(&self.security).clone();
        if !*lock_safe(&self.security_has_file) && policy.credentials.is_empty() {
            policy.credentials = lock_safe(&self.cfg).credentials.clone();
        }
        policy.credentials.retain(|c| c.ip != ip);
        policy.credentials.push(entry);
        // DPAPI security.dat에만 자격 증명 소유권 메타를 기록하고 평문 config.json 이중 저장을 중단한다.
        self.commit_security_with(policy, ip, security::save)
    }

    pub fn remove_credential_meta(&self, ip: &str) -> Result<(), String> {
        let _write = lock_safe(&self.write_gate);
        if !self.security_store_blocked {
            let mut policy = lock_safe(&self.security).clone();
            if !*lock_safe(&self.security_has_file) && policy.credentials.is_empty() {
                policy.credentials = lock_safe(&self.cfg).credentials.clone();
            }
            policy.credentials.retain(|c| c.ip != ip);
            let _ = self.commit_security_with(policy, ip, security::save);
        }
        let has_legacy = lock_safe(&self.cfg).credentials.iter().any(|c| c.ip == ip);
        if has_legacy {
            let mut cfg = lock_safe(&self.cfg).clone();
            cfg.credentials.retain(|c| c.ip != ip);
            return self.commit(cfg, ip);
        }
        Ok(())
    }

    pub fn set_firewall_cleanup_pending(&self, pending: bool) -> Result<(), String> {
        self.persist_cleanup(pending, config::save)
    }

    fn persist_cleanup(
        &self,
        pending: bool,
        save: impl FnOnce(&Config) -> Result<(), Msg>,
    ) -> Result<(), String> {
        let _write = lock_safe(&self.write_gate);
        let mut cfg = lock_safe(&self.cfg).clone();
        cfg.firewall_cleanup_pending = pending;
        let result = self.commit_with(cfg, "local-shares", save);
        // Keep a live warning even if persisting a failed cleanup also failed.
        if result.is_ok() || pending {
            self.update(|s| s.firewall_cleanup_pending = pending);
        }
        result
    }

    pub fn has_pending_share(&self) -> bool {
        lock_safe(&self.cfg).pending_share.is_some()
    }

    pub fn set_pending_share(
        &self,
        pending: Option<config::PendingShareCfg>,
    ) -> Result<(), String> {
        self.persist_pending_share(pending, config::save)
    }

    fn persist_pending_share(
        &self,
        pending: Option<config::PendingShareCfg>,
        save: impl FnOnce(&Config) -> Result<(), Msg>,
    ) -> Result<(), String> {
        let _write = lock_safe(&self.write_gate);
        let mut cfg = lock_safe(&self.cfg).clone();
        if pending.is_some() && cfg.pending_share.is_some() {
            return Err(tr(Msg::SharePending).into());
        }
        cfg.pending_share = pending;
        self.commit_with(cfg, "local-shares", save)
    }

    pub fn pending_share_is_live(&self, live: &[smb::LocalShareInfo]) -> bool {
        lock_safe(&self.cfg)
            .pending_share
            .as_ref()
            .is_some_and(|p| {
                live.iter().any(|s| {
                    same(&p.name, &s.name)
                        && s.path.as_deref().is_none_or(|path| same(path, &p.path))
                })
            })
    }

    pub fn has_any_managed_shares(&self, live: &[smb::LocalShareInfo]) -> bool {
        self.pending_share_is_live(live)
            || lock_safe(&self.cfg)
                .shares
                .iter()
                .any(|s| s.managed && live.iter().any(|os| same(&s.name, &os.name)))
    }

    fn recover_pending_share(
        &self,
        expected: &config::PendingShareCfg,
        live: &[smb::LocalShareInfo],
    ) {
        // A refresh may overlap the original elevated operation. Never adopt it mid-flight.
        let Ok(_share) = crate::SHARE_OP_LOCK.try_lock() else {
            return;
        };
        let record = recovered_share(expected, live, validate::inspect_folder_identity);
        // Only a complete enumeration begun after the writer exited can confirm absence.
        // A matching name with an unverified path or folder ID remains unresolved.
        if record.is_none() && live.iter().any(|s| same(&s.name, &expected.name)) {
            return;
        }
        let _write = lock_safe(&self.write_gate);
        let mut cfg = lock_safe(&self.cfg).clone();
        if cfg.pending_share.as_ref() != Some(expected) {
            return;
        }
        if let Some(record) = record {
            cfg.shares.retain(|s| !same(&s.name, &record.name));
            cfg.shares.push(record);
        }
        cfg.pending_share = None;
        // A successful commit invalidates this refresh and schedules a fresh snapshot.
        let _ = self.commit(cfg, "local-shares");
    }

    pub fn record_share(&self, name: &str, share: Option<ShareCfg>) -> Result<(), String> {
        let _write = lock_safe(&self.write_gate);
        let mut cfg = lock_safe(&self.cfg).clone();
        cfg.shares.retain(|s| !same(&s.name, name));
        // Publish the managed record and retire its journal entry in one durable write.
        if cfg
            .pending_share
            .as_ref()
            .is_some_and(|p| same(&p.name, name))
        {
            cfg.pending_share = None;
        }
        cfg.shares.extend(share);
        self.commit(cfg, "local-shares")
    }
    pub fn is_managed_share(&self, name: &str) -> Option<ShareCfg> {
        lock_safe(&self.cfg)
            .shares
            .iter()
            .find(|s| s.managed && same(&s.name, name))
            .cloned()
    }
    pub fn has_other_managed_shares(
        &self,
        excluding_name: &str,
        live: &[smb::LocalShareInfo],
    ) -> bool {
        if self.pending_share_is_live(live) {
            return true;
        }
        let cfg = lock_safe(&self.cfg);
        cfg.shares.iter().any(|s| {
            s.managed
                && !same(&s.name, excluding_name)
                && live.iter().any(|os| {
                    same(&os.name, &s.name) && os.path.as_deref().is_none_or(|p| same(&s.path, p))
                })
        })
    }

    // 진단은 새 관측값만 만들고 연결 조정·저장·레이블 변경 경로에 진입하지 않는다.
    pub fn inspect_readonly(&self) -> Snapshot {
        let mut snap = self.snapshot();
        let cfg = lock_safe(&self.cfg).clone();
        observe_local(&mut snap, &cfg, smb::inspect_local_shares(), false);
        match self.observe_network() {
            Ok(t) => {
                snap.tailscale = "ok".into();
                snap.tailscale_detail = None;
                snap.tailnet_id = t.tailnet_id;
                snap.self_ip = t.self_ip;
                snap.self_name = t.self_name;
                snap.peers = t.peers.into_iter().map(peer_view).collect();
            }
            Err(e) => {
                let (kind, msg) = ts_error(e);
                snap.tailscale = kind.into();
                snap.tailscale_detail = Some(msg);
            }
        }
        for p in &mut snap.peers {
            p.mounts.clear();
        }
        for m in &cfg.mounts {
            let p = mount_peer(&mut snap.peers, m);
            p.mounts.push(observe_mount(m));
        }
        snap.phase = "ready".into();
        snap.last_observed_at = now_ms();
        snap
    }

    pub fn refresh(self: &Arc<Self>, full: bool) -> Option<Snapshot> {
        let mut next = self.snapshot();
        let generations = lock_safe(&self.peer_gen).clone();
        let cfg = lock_safe(&self.cfg).clone();
        let active: HashSet<_> = cfg
            .mounts
            .iter()
            .filter(|m| m.enabled)
            .map(|m| m.ip.as_str())
            .collect();
        if !full && active.is_empty() && next.phase == "ready" {
            return Some(next);
        }
        let inspect = full || next.phase == "initializing";
        let pending = cfg
            .pending_share
            .as_ref()
            .filter(|_| inspect && crate::share_writer_idle());
        let local_deadline = Instant::now() + Duration::from_secs(5);
        let local = if inspect {
            self.observations
                .submit("local".into(), local_deadline, || {
                    (
                        smb::inspect_local_shares(),
                        autostart_status_str(),
                        security::inspect_host_smb_security(),
                    )
                })
        } else {
            None
        };
        let mut previous = Vec::new();
        let connected = match self.observe_network() {
            Ok(t) => {
                next.tailscale = "ok".into();
                next.tailscale_detail = None;
                next.self_name = t.self_name;
                next.self_ip = t.self_ip;
                if next.tailnet_id == t.tailnet_id {
                    previous = std::mem::take(&mut next.peers);
                }
                next.tailnet_id = t.tailnet_id;
                next.peers = t.peers.into_iter().map(peer_view).collect();
                next.last_observed_at = now_ms();
                true
            }
            Err(error) => {
                for retry in lock_safe(&self.retries).values_mut() {
                    retry.offline = None;
                }
                let (kind, detail) = ts_error(error);
                next.tailscale = kind.into();
                next.tailscale_detail = Some(detail);
                invalidate_peers(&mut next);
                false
            }
        };
        for m in &cfg.mounts {
            mount_peer(&mut next.peers, m);
        }
        self.observe_peers(
            &mut next.peers,
            &previous,
            &active,
            full,
            &cfg,
            &next.tailnet_id,
        );
        self.observe_mounts(
            &mut next.peers,
            &previous,
            &cfg,
            &generations,
            full,
            connected,
        );
        if inspect {
            if let Some((items, start, posture)) = receive_before(local, local_deadline) {
                if let (Some(pending), Ok(live)) = (pending, &items) {
                    self.recover_pending_share(pending, live);
                }
                observe_local(&mut next, &cfg, items, true);
                next.autostart_status = start;
                next.autostart = next.autostart_status == "registered";
                next.host_smb1_enabled = posture.smb1_enabled;
                next.host_insecure_guest = posture.insecure_guest_auth;
            } else {
                observe_local(&mut next, &cfg, Err(1460), true);
            }
        }
        let policy_snapshot = lock_safe(&self.security).clone();
        next.security_store_blocked = self.security_store_blocked;
        next.inbound_restrict = policy_snapshot.inbound_restrict;
        next.peer_aliases = cfg.peer_aliases.clone();
        next.hidden_peers = cfg.hidden_peers.clone();
        next.blocked_peers = if connected && !next.tailnet_id.is_empty() {
            policy_snapshot
                .blocked_peers
                .iter()
                .filter(|e| e.tailnet_id == next.tailnet_id)
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        next.inbound_allowed_peers = if connected && !next.tailnet_id.is_empty() {
            policy_snapshot
                .inbound_allowed_peers
                .iter()
                .filter(|e| e.tailnet_id == next.tailnet_id)
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        let has_managed = next.my_shares.iter().any(|s| s.managed);
        let live_peers: Vec<(String, String)> = next
            .peers
            .iter()
            .filter(|p| p.in_tailnet && !p.ipv6_only && validate::is_tailscale_ip(&p.ip))
            .map(|p| (p.id.clone(), p.ip.clone()))
            .collect();
        let plan = policy_snapshot.firewall_plan(&next.tailnet_id, &live_peers);
        let requires_non_default = !policy_snapshot.applied_firewall_fingerprint.is_empty()
            || plan.inbound_restrict
            || !plan.block_remote_ips.is_empty();
        next.firewall_policy_stale = !self.security_store_blocked
            && connected
            && has_managed
            && requires_non_default
            && policy_snapshot.applied_firewall_fingerprint != plan.fingerprint();
        let current = lock_safe(&self.peer_gen);
        if *current != generations {
            return None;
        }
        next.phase = "ready".into();
        let snap = self.update(|s| {
            next.pinned = s.pinned;
            next.firewall_cleanup_pending = s.firewall_cleanup_pending;
            next.persistence_warning = s.persistence_warning;
            *s = next;
        });
        drop(current);
        Some(snap)
    }

    fn observe_peers(
        &self,
        peers: &mut [PeerView],
        previous: &[PeerView],
        active: &HashSet<&str>,
        full: bool,
        cfg: &Config,
        tailnet: &str,
    ) {
        let policy = lock_safe(&self.security).clone();
        let cred_records = self.active_credentials(cfg);
        for p in peers.iter_mut() {
            p.blocked = self.security_store_blocked || policy.is_blocked(tailnet, &p.id);
            p.inbound_allowed = !p.blocked && policy.is_inbound_allowed(tailnet, &p.id);
            if p.blocked {
                p.smb = false;
                p.smb_probe_state = "blocked".into();
            }
        }
        let deadline = Instant::now() + Duration::from_secs(4);
        let ips: Vec<_> = peers
            .iter()
            .filter(|p| {
                !p.blocked
                    && p.in_tailnet
                    && p.online
                    && self.is_verified_peer(&p.ip)
                    && (full || active.contains(p.ip.as_str()))
            })
            .map(|p| p.ip.clone())
            .collect();
        let probes = self
            .observations
            .submit("probe".into(), deadline, move || smb::probe_many(&ips));
        // A saved mapping permits a local credential lookup, never a network probe.
        let targets: Vec<_> = peers
            .iter()
            .filter(|p| {
                needs_credential_lookup(p, cfg, full)
                    && (!p.in_tailnet || self.is_verified_peer(&p.ip))
            })
            .map(|p| p.ip.clone())
            .collect();
        let credentials = if !targets.is_empty() {
            self.observations.submit("creds".into(), deadline, move || {
                targets
                    .into_iter()
                    .take_while(|_| Instant::now() < deadline)
                    .map(|ip| {
                        let cred = smb::read_credential_info(&ip);
                        (ip, cred)
                    })
                    .collect::<HashMap<_, _>>()
            })
        } else {
            None
        };
        let probes = receive_before(probes, deadline).unwrap_or_default();
        let mut creds = receive_before(credentials, deadline).unwrap_or_default();
        let old: HashMap<_, _> = previous.iter().map(|p| (p.ip.as_str(), p)).collect();
        for p in peers {
            if !p.ipv6_only && !self.is_verified_peer(&p.ip) {
                p.in_tailnet = false;
                p.online = false;
            } else if p.blocked {
                p.smb = false;
                p.smb_probe_state = "blocked".into();
            } else if let Some(open) = probes.get(&p.ip) {
                p.smb = *open;
                p.smb_probe_state = if *open { "open" } else { "closed" }.into();
            }
            if let Some(cred) = creds.remove(&p.ip) {
                apply_credential_records(
                    p,
                    tailnet,
                    &cred_records,
                    self.security_store_blocked,
                    cred,
                );
            } else if needs_credential_lookup(p, cfg, full) {
                p.cred_check_failed = true;
            } else if let Some(prev) = old
                .get(p.ip.as_str())
                .filter(|o| p.in_tailnet && o.in_tailnet && o.id == p.id)
            {
                p.has_cred = prev.has_cred;
                p.cred_foreign = prev.cred_foreign;
                p.cred_check_failed = prev.cred_check_failed;
                p.saved_user = prev.saved_user.clone();
            }
        }
    }

    fn observe_mounts(
        self: &Arc<Self>,
        peers: &mut Vec<PeerView>,
        previous: &[PeerView],
        cfg: &Config,
        generations: &HashMap<String, u64>,
        full: bool,
        connected: bool,
    ) {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut jobs = Vec::new();
        for m in &cfg.mounts {
            let p = mount_peer(peers, m);
            let generation = generations.get(&m.ip).copied().unwrap_or_default();
            let prev = previous
                .iter()
                .find(|old| old.ip == m.ip && old.id == p.id)
                .and_then(|old| {
                    old.mounts
                        .iter()
                        .find(|v| same(&v.share, &m.share) && v.letter == m.letter)
                })
                .cloned();
            let probe = p.smb_probe_state.clone();
            let engine = Arc::clone(self);
            let item = m.clone();
            let rx = self
                .observations
                .submit(format!("drive-{}", m.letter), deadline, move || {
                    if connected {
                        engine.sync_mount(&item, generation, &probe, full, prev.as_ref(), deadline)
                    } else {
                        Some(observe_mount(&item))
                    }
                });
            jobs.push((m, rx));
        }
        for (m, rx) in jobs {
            let view = receive_before(rx, deadline).flatten().unwrap_or_else(|| {
                let mut v = base_mount(m);
                v.fail(1460, "error");
                v
            });
            mount_peer(peers, m).mounts.push(view);
        }
        let net = lock_safe(&self.network);
        for p in peers {
            p.session_verified = connected && net.sessions.contains(&p.ip);
        }
    }

    fn still_current(&self, m: &MountCfg, generation: u64) -> bool {
        let gen = lock_safe(&self.peer_gen)
            .get(&m.ip)
            .copied()
            .unwrap_or_default();
        gen == generation && lock_safe(&self.cfg).mounts.contains(m)
    }

    fn sync_mount(
        &self,
        m: &MountCfg,
        generation: u64,
        probe: &str,
        full: bool,
        prev: Option<&MountView>,
        deadline: Instant,
    ) -> Option<MountView> {
        let gate = self.peer_gate(&m.ip);
        let _peer = lock_safe(&gate);
        if Instant::now() >= deadline || !self.still_current(m, generation) {
            return None;
        }
        let key = (m.ip.clone(), validate::share_key(&m.share));
        if self.security_store_blocked {
            let mut view = base_mount(m);
            view.status = "error".into();
            view.error = Some(Notice::Text(Msg::SecurityStoreBlocked));
            return Some(view);
        }
        if lock_safe(&self.security).is_blocked(&m.tailnet_id, &m.peer_id) {
            let mut view = observe_mount(m);
            view.status = "blocked".into();
            view.error = Some(Notice::Text(Msg::PeerBlocked));
            return Some(view);
        }
        if !self.is_verified_peer(&m.ip) || !self.meta(&m.ip).is_some_and(|meta| meta.matches(m)) {
            if let Some(retry) = lock_safe(&self.retries).get_mut(&key) {
                retry.offline = None;
            }
            let mut view = base_mount(m);
            view.status = "error".into();
            view.error = Some(Notice::Text(Msg::VerifySavedPeer));
            return Some(view);
        }
        let mut view = observe_mount(m);
        if Instant::now() >= deadline {
            return None;
        }
        if view.error.is_some() || !m.enabled {
            if let Some(retry) = lock_safe(&self.retries).get_mut(&key) {
                retry.offline = None;
            }
            return Some(view);
        }
        let mut retry = lock_safe(&self.retries)
            .get(&key)
            .cloned()
            .unwrap_or_default();
        let now = Instant::now();
        if matches!(probe, "offline" | "closed") {
            if !view.mounted {
                retry.offline = None;
                view.status = "disconnected".into();
            }
            if view.mounted
                && retry.offline_due(now)
                && self.still_current(m, generation)
                && self.is_verified_peer(&m.ip)
            {
                match mapped(m) {
                    Ok(true)
                        if Instant::now() >= deadline
                            || !self.meta(&m.ip).is_some_and(|meta| meta.matches(m)) =>
                    {
                        return None
                    }
                    Ok(true) => match smb::unmount(&m.letter, false) {
                        UnmountResult::Ok | UnmountResult::NotConnected => {
                            view.mounted = false;
                            view.status = "disconnected".into();
                            retry.offline = None;
                        }
                        UnmountResult::OpenFiles => {
                            view.status = "busy_open_files".into();
                            view.error = Some(Notice::Text(Msg::Busy));
                        }
                        UnmountResult::Error(code) => view.fail(code, "error"),
                    },
                    Ok(false) => {
                        view.mounted = false;
                        view.status = "disconnected".into();
                    }
                    Err(code) => view.fail(code, "error"),
                }
            }
        } else {
            retry.offline = None;
            if probe == "open" && !view.mounted {
                if let Some(code) = retry.auth_paused {
                    view.fail(code, "auth_paused");
                } else if let Some((_, _, code)) = retry.retry.filter(|(until, _, _)| now < *until)
                {
                    view.fail(code, "connecting");
                } else {
                    match smb::letter_in_use(&m.letter) {
                        Ok(true) => view.fail(85, "letter_conflict"),
                        Err(code) => view.fail(code, "error"),
                        Ok(false) => {
                            if Instant::now() >= deadline || !self.still_current(m, generation) {
                                return None;
                            }
                            let identity = self
                                .verified_identity(&m.ip)
                                .filter(|id| id.meta.matches(m))?;
                            let result = self.mount_verified(m, &identity).ok()?;
                            if !self.still_current(m, generation) {
                                return None;
                            }
                            if Instant::now() >= deadline {
                                if let Err(code) = result {
                                    retry.failed(code, Instant::now());
                                    lock_safe(&self.retries).insert(key, retry);
                                }
                                return None;
                            }
                            match result {
                                Ok(()) => {
                                    view.mounted = true;
                                    view.status = "connected".into();
                                    retry = Retry::default();
                                    set_drive_label(m);
                                }
                                Err(code) => {
                                    retry.failed(code, Instant::now());
                                    let status = if retry.auth_paused.is_some() {
                                        self.clear_session(&m.ip);
                                        "auth_paused"
                                    } else if code == 85 {
                                        "letter_conflict"
                                    } else {
                                        "error"
                                    };
                                    view.fail(code, status);
                                }
                            }
                        }
                    }
                }
            }
        }
        if !view.mounted {
            if let Some(code) = retry.auth_paused {
                view.fail(code, "auth_paused");
            }
        }
        if Instant::now() >= deadline {
            return None;
        }
        lock_safe(&self.retries).insert(key, retry);
        if view.mounted {
            let space = if full && probe == "open" {
                smb::disk_space(&m.letter)
            } else {
                prev.and_then(|v| v.total.zip(v.free))
            };
            if let Some((total, free)) = space {
                view.total = Some(total);
                view.free = Some(free);
            }
        }
        Some(view)
    }

    pub fn get_drive_letters(&self) -> Result<Vec<smb::DriveLetterInfo>, String> {
        let reserved = lock_safe(&self.cfg)
            .mounts
            .iter()
            .map(|m| (m.letter.clone(), format!("{} · {}", m.share, m.peer)))
            .collect();
        smb::list_drive_letters(&reserved)
    }

    pub fn set_mount(
        &self,
        ip: &str,
        peer: &str,
        share: &str,
        enabled: bool,
        preferred_letter: Option<&str>,
    ) -> Result<(), String> {
        check_target(ip, share)?;
        self.ensure_writable()?;
        let gate = self.peer_gate(ip);
        let _peer = lock_safe(&gate);
        let _write = lock_safe(&self.write_gate);
        if !self.is_verified_peer(ip) {
            return Err(tr(Msg::Unverified).into());
        }
        let meta = self.meta(ip).ok_or(tr(Msg::Unverified))?;
        let mut cfg = lock_safe(&self.cfg).clone();
        let idx = cfg.mounts.iter().position(|m| target(m, ip, share));
        let old = idx.map(|i| cfg.mounts[i].clone());
        if old.as_ref().is_some_and(|m| {
            (!m.peer_id.is_empty() || !m.tailnet_id.is_empty()) && !meta.matches(m)
        }) {
            return Err(tr(Msg::OtherPeer).into());
        }
        let mut disconnected = false;
        if enabled {
            self.ensure_peer_allowed(ip)?;
            let reserved: Vec<_> = cfg
                .mounts
                .iter()
                .filter(|m| !target(m, ip, share))
                .map(|m| m.letter.clone())
                .collect();
            let explicit = preferred_letter.map(letter).transpose()?;
            let old_mapped = old
                .as_ref()
                .map(mapped)
                .transpose()
                .map_err(smb::err_text)?
                .unwrap_or(false);
            let candidate = explicit
                .clone()
                .or_else(|| old.as_ref().map(|m| m.letter.clone()));
            let selected = match candidate {
                Some(ref l) if old_mapped && old.as_ref().is_some_and(|m| &m.letter == l) => {
                    l.clone()
                }
                Some(_) if old_mapped => return Err(tr(Msg::UseLetterAction).into()),
                Some(ref l)
                    if !reserved.contains(l)
                        && !smb::letter_in_use(l).map_err(smb::err_text)? =>
                {
                    l.clone()
                }
                _ if explicit.is_some() => return Err(tr(Msg::Reserved).into()),
                _ => smb::free_letter(&reserved)?.ok_or(tr(Msg::NoLetters))?,
            };
            if self.meta(ip).as_ref() != Some(&meta) {
                return Err(tr(Msg::Unverified).into());
            }
            let item = MountCfg {
                ip: ip.into(),
                share: share.into(),
                letter: selected,
                enabled: true,
                peer: peer.chars().filter(|c| !c.is_control()).take(128).collect(),
                peer_id: meta.id,
                tailnet_id: meta.tailnet_id,
            };
            if let Some(i) = idx {
                cfg.mounts[i] = item;
            } else {
                cfg.mounts.push(item);
            }
        } else if let Some(i) = idx {
            if !cfg.mounts[i].enabled {
                return Ok(());
            }
            disconnected = disconnect(&cfg.mounts[i], false)?;
            cfg.mounts[i].enabled = false;
        } else {
            return Ok(());
        }
        if let Err(reason) = self.commit(cfg, ip) {
            if let Some(old) = old.filter(|_| disconnected) {
                return Err(self.restore(&old, reason));
            }
            return Err(reason);
        }
        lock_safe(&self.retries).remove(&(ip.into(), validate::share_key(share)));
        Ok(())
    }

    pub fn set_mount_letter(&self, ip: &str, share: &str, new_letter: &str) -> Result<(), String> {
        check_target(ip, share)?;
        let new_letter = letter(new_letter)?;
        self.ensure_writable()?;
        self.ensure_peer_allowed(ip)?;
        let gate = self.peer_gate(ip);
        let _peer = lock_safe(&gate);
        let _write = lock_safe(&self.write_gate);
        let mut cfg = lock_safe(&self.cfg).clone();
        let i = cfg
            .mounts
            .iter()
            .position(|m| target(m, ip, share))
            .ok_or(tr(Msg::NoMount))?;
        let old = cfg.mounts[i].clone();
        if !self.meta(ip).is_some_and(|p| p.matches(&old)) {
            return Err(tr(Msg::Unverified).into());
        }
        if old.letter == new_letter {
            return Ok(());
        }
        if cfg.mounts.iter().any(|m| m.letter == new_letter)
            || smb::letter_in_use(&new_letter).map_err(smb::err_text)?
        {
            return Err(tr(Msg::Reserved).into());
        }
        cfg.mounts[i].letter = new_letter.clone();
        let new = cfg.mounts[i].clone();
        if !self.meta(ip).is_some_and(|p| p.online && p.matches(&old))
            && mapped(&old).map_err(smb::err_text)?
        {
            return Err(tr(Msg::OnlineRequired).into());
        }
        let removed = disconnect(&old, false)?;
        if removed {
            let attempt = self.mount_checked(&new);
            if let Err(e) = attempt {
                return Err(self.restore(&old, e));
            }
        }
        if let Err(e) = self.commit(cfg, ip) {
            if removed {
                if let Err(cancel) = disconnect(&new, false) {
                    return Err(format!("{e} {} {cancel}", tr(Msg::CancelLetter)));
                }
                return Err(self.restore(&old, e));
            }
            return Err(e);
        }
        Ok(())
    }

    fn mount_verified(
        &self,
        m: &MountCfg,
        identity: &PeerIdentity,
    ) -> Result<Result<(), u32>, String> {
        self.ensure_peer_allowed(&m.ip)?;
        let result = smb::mount(&m.letter, &m.ip, &m.share);
        if !self.matches_identity(&m.ip, identity) {
            // Only roll back a successful new mapping that still points to our UNC.
            if result.is_ok() && mapped(m) == Ok(true) {
                let _ = smb::unmount(&m.letter, false);
            }
            return Err(tr(Msg::Unverified).into());
        }
        Ok(result)
    }

    fn mount_checked(&self, m: &MountCfg) -> Result<(), String> {
        let identity = self
            .verified_identity(&m.ip)
            .filter(|p| p.meta.matches(m))
            .ok_or(tr(Msg::Unverified))?;
        self.mount_verified(m, &identity)?.map_err(|code| {
            lock_safe(&self.retries)
                .entry((m.ip.clone(), validate::share_key(&m.share)))
                .or_default()
                .failed(code, Instant::now());
            if smb::is_auth_lockout_or_fatal(code) {
                self.clear_session(&m.ip);
            }
            smb::err_text(code)
        })
    }
    fn restore(&self, old: &MountCfg, reason: String) -> String {
        match self.mount_checked(old) {
            Ok(()) => format!("{reason} {}", tr(Msg::Restored)),
            Err(e) => format!("{reason} {} {e}", tr(Msg::RestoreFailed)),
        }
    }

    pub fn unmount_mount(&self, ip: &str, share: &str, force: bool) -> Result<(), String> {
        self.unmount_with(ip, share, force, disconnect, config::save)
    }

    fn unmount_with(
        &self,
        ip: &str,
        share: &str,
        force: bool,
        disconnect: impl FnOnce(&MountCfg, bool) -> Result<bool, String>,
        save: impl FnOnce(&Config) -> Result<(), Msg>,
    ) -> Result<(), String> {
        check_target(ip, share)?;
        self.ensure_writable()?;
        let gate = self.peer_gate(ip);
        let _peer = lock_safe(&gate);
        let _write = lock_safe(&self.write_gate);
        let mut cfg = lock_safe(&self.cfg).clone();
        let i = cfg
            .mounts
            .iter()
            .position(|m| target(m, ip, share))
            .ok_or(tr(Msg::NoMount))?;
        let old = cfg.mounts[i].clone();
        // Offline peers may still have open files. Require fresh membership, not reachability.
        if !self.meta(&old.ip).is_some_and(|meta| meta.matches(&old)) {
            return Err(tr(Msg::Unverified).into());
        }
        let disconnected = disconnect(&old, force)?;
        cfg.mounts[i].enabled = false;
        if let Err(reason) = self.commit_with(cfg, ip, save) {
            return Err(if disconnected {
                self.restore(&old, reason)
            } else {
                reason
            });
        }
        lock_safe(&self.retries).remove(&(ip.into(), validate::share_key(share)));
        Ok(())
    }

    pub fn forget_mount(&self, ip: &str, share: &str, force: bool) -> Result<(), String> {
        check_target(ip, share)?;
        self.ensure_writable()?;
        let gate = self.peer_gate(ip);
        let _peer = lock_safe(&gate);
        let _write = lock_safe(&self.write_gate);
        let mut cfg = lock_safe(&self.cfg).clone();
        if let Some(i) = cfg.mounts.iter().position(|m| target(m, ip, share)) {
            let removed = disconnect(&cfg.mounts[i], force)?;
            let old = cfg.mounts.remove(i);
            if let Err(reason) = self.commit(cfg, ip) {
                if removed {
                    return Err(self.restore(&old, reason));
                }
                return Err(reason);
            }
        }
        lock_safe(&self.retries).remove(&(ip.into(), validate::share_key(share)));
        Ok(())
    }

    pub fn logout_peer(&self, ip: &str, force: bool) -> Result<LogoutOutcome, String> {
        if !validate::is_tailscale_ip(ip) {
            return Err(tr(Msg::Unverified).into());
        }
        self.ensure_writable()?;
        let gate = self.peer_gate(ip);
        let _peer = lock_safe(&gate);
        let mounts = {
            let _write = lock_safe(&self.write_gate);
            let mut cfg = lock_safe(&self.cfg).clone();
            let mut mounts = Vec::new();
            for m in cfg.mounts.iter_mut().filter(|m| m.ip == ip) {
                m.enabled = false;
                mounts.push(m.clone());
            }
            if mounts.is_empty() && !self.is_verified_peer(ip) {
                return Err(tr(Msg::Unverified).into());
            }
            if mounts.is_empty() {
                self.bump(ip);
            } else {
                self.commit(cfg, ip)?;
            }
            mounts
        };
        self.clear_session(ip);
        lock_safe(&self.retries).retain(|(key, _), _| key != ip);
        let mut out = LogoutOutcome::default();
        for m in mounts {
            match mapped(&m) {
                Ok(true) => match smb::unmount(&m.letter, force) {
                    UnmountResult::Ok => out.unmounted_count += 1,
                    UnmountResult::NotConnected => {}
                    UnmountResult::OpenFiles => {
                        out.open_files_skipped.push(format!("{}:", m.letter))
                    }
                    UnmountResult::Error(c) => {
                        out.warnings
                            .push(format!("{}: {}", m.letter, smb::err_text(c)))
                    }
                },
                Ok(false) => {}
                Err(c) => out
                    .warnings
                    .push(format!("{}: {}", m.letter, smb::err_text(c))),
            }
        }
        let clear = smb::clear_credential(ip, force);
        out.cred_deleted = clear.cred_deleted;
        if clear.cred_deleted || clear.cred_not_found {
            if let Err(message) = self.remove_credential_meta(ip) {
                out.warnings.push(message);
            }
        }
        if let Some(code) = clear.cred_error {
            out.warnings
                .push(i18n::windows_error(Msg::DeleteCredential, code));
        }
        match clear.ipc_result {
            UnmountResult::OpenFiles => out.open_files_skipped.push("IPC$".into()),
            UnmountResult::Error(code) => out
                .warnings
                .push(i18n::windows_error(Msg::EndSession, code)),
            _ => {}
        }
        if !out.open_files_skipped.is_empty() {
            out.warnings.push(tr(Msg::Busy).into());
        }
        Ok(out)
    }
}

fn letter(s: &str) -> Result<String, String> {
    validate::normalize_drive_letter(s).ok_or_else(|| tr(Msg::LetterRange).into())
}
fn peer_view(p: tailscale::Peer) -> PeerView {
    PeerView {
        id: p.id,
        name: p.name,
        ipv6_only: p.ip.is_none(),
        ip: p.ip.or(p.ipv6).unwrap_or_default(),
        os: p.os,
        online: p.online,
        in_tailnet: true,
        smb_probe_state: if p.online { "unknown" } else { "offline" }.into(),
        ..Default::default()
    }
}
fn mount_peer<'a>(peers: &'a mut Vec<PeerView>, m: &MountCfg) -> &'a mut PeerView {
    let i = peers.iter().position(|p| p.ip == m.ip).unwrap_or_else(|| {
        peers.push(PeerView {
            id: m.peer_id.clone(),
            name: m.peer.clone(),
            ip: m.ip.clone(),
            smb_probe_state: "unknown".into(),
            ..Default::default()
        });
        peers.len() - 1
    });
    &mut peers[i]
}
fn base_mount(m: &MountCfg) -> MountView {
    MountView {
        share: m.share.clone(),
        letter: m.letter.clone(),
        enabled: m.enabled,
        status: if m.enabled {
            "connecting"
        } else {
            "disconnected"
        }
        .into(),
        ..Default::default()
    }
}
impl MountView {
    fn fail(&mut self, code: u32, status: &str) {
        self.status = status.into();
        self.error_code = Some(code);
        self.error = Some(Notice::Drive(code));
    }
}
fn observe_mount(m: &MountCfg) -> MountView {
    mapping_view(m, mapped(m))
}
fn mapping_view(m: &MountCfg, mapping: Result<bool, u32>) -> MountView {
    let mut v = base_mount(m);
    match mapping {
        Ok(true) => {
            v.mounted = true;
            v.status = "connected".into();
        }
        Ok(false) => v.status = "disconnected".into(),
        Err(code) => v.fail(code, "error"),
    }
    v
}
fn set_drive_label(m: &MountCfg) {
    let path = format!(
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2\##{}#{}",
        m.ip, m.share
    );
    let label: String = format!("{} · {}", m.share, m.peer)
        .chars()
        .filter(|c| !c.is_control())
        .take(80)
        .collect();
    if let Ok((key, _)) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(path) {
        let _ = key.set_value("_LabelFromReg", &label);
    }
}

fn run_command() -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|_| tr(Msg::AppLocation))?;
    let file = exe.to_str().ok_or(tr(Msg::StartupPath))?;
    let value = format!("\"{file}\" --autostart");
    if value.encode_utf16().count() > 260 {
        return Err(tr(Msg::StartupLength).into());
    }
    Ok(value)
}
pub fn autostart_status() -> &'static str {
    let value = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(RUN_KEY)
        .and_then(|k| k.get_value::<String, _>(RUN_NAME));
    match value {
        Ok(actual) => match run_command() {
            Ok(expected) if expected.eq_ignore_ascii_case(&actual) => "registered",
            Ok(_) => "stale",
            Err(_) => "unknown",
        },
        Err(e) if e.kind() == ErrorKind::NotFound => "missing",
        Err(_) => "unknown",
    }
}
pub fn autostart_status_str() -> String {
    autostart_status().into()
}
pub fn set_autostart(on: bool) -> Result<(), String> {
    let hk = RegKey::predef(HKEY_CURRENT_USER);
    if on {
        let value = run_command()?;
        hk.create_subkey(RUN_KEY)
            .and_then(|(k, _)| k.set_value(RUN_NAME, &value))
            .map_err(|_| tr(Msg::EnableStartup))?;
    } else if let Err(e) = hk
        .open_subkey_with_flags(RUN_KEY, KEY_SET_VALUE)
        .and_then(|key| key.delete_value(RUN_NAME))
    {
        if e.kind() != ErrorKind::NotFound {
            return Err(tr(Msg::DisableStartup).into());
        }
    }
    if autostart_status() != if on { "registered" } else { "missing" } {
        return Err(tr(Msg::VerifyStartup).into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn saved_mount_with_offline_peer() -> (Engine, MountCfg) {
        let saved = MountCfg {
            ip: "100.64.10.10".into(),
            peer: "office-pc".into(),
            share: "Docs".into(),
            letter: "Y".into(),
            enabled: true,
            peer_id: "pc".into(),
            tailnet_id: "net".into(),
        };
        let e = Engine::from_report(config::LoadReport {
            config: Config {
                mounts: vec![saved.clone()],
                ..Default::default()
            },
            warning: None,
            save_blocked: false,
        });
        let mut network = lock_safe(&e.network);
        network.at = Some(Instant::now());
        network.peers.insert(
            saved.ip.clone(),
            PeerMeta {
                id: saved.peer_id.clone(),
                tailnet_id: saved.tailnet_id.clone(),
                online: false,
            },
        );
        drop(network);
        lock_safe(&e.retries).insert(
            (saved.ip.clone(), validate::share_key(&saved.share)),
            Retry::default(),
        );
        (e, saved)
    }

    #[test]
    fn login_rejects_stale_ui_selection_before_connecting() {
        let (e, m) = saved_mount_with_offline_peer();
        lock_safe(&e.network).peers.get_mut(&m.ip).unwrap().online = true;
        let selected =
            |peer, net| crate::login_selection(e.verified_identity(&m.ip), peer, net).is_some();
        assert!(selected(Some("pc"), Some("net")));
        assert!(selected(None, None));
        assert!(!selected(Some("old"), Some("net")));
        assert!(!selected(Some("pc"), Some("other")));
        assert!(!selected(None, Some("")));
        assert!(!selected(Some("old"), None));
    }

    #[test]
    fn credential_requires_matching_device_network_and_username() {
        let mut p = PeerView {
            in_tailnet: true,
            id: "pc".into(),
            ip: "100.64.0.8".into(),
            ..Default::default()
        };
        let mut cfg = Config::default();
        let info = smb::CredInfo {
            exists: true,
            username: Some("Alex".into()),
            error: None,
        };
        apply_credential(&mut p, "net", &cfg, info.clone());
        assert!(p.cred_foreign && p.saved_user.is_none());
        cfg.credentials.push(config::CredMetaCfg {
            ip: p.ip.clone(),
            tailnet_id: "net".into(),
            peer_id: "pc".into(),
            username: "Alex".into(),
        });
        apply_credential(&mut p, "net", &cfg, info.clone());
        assert!(!p.cred_foreign && p.saved_user == info.username);
        for user in [Some("aLEX"), Some("Other"), Some(""), Some("  "), None] {
            let mut changed = info.clone();
            changed.username = user.map(str::to_owned);
            apply_credential(&mut p, "net", &cfg, changed);
            assert!(p.has_cred);
            assert_eq!(p.cred_foreign, user != Some("aLEX"));
            assert_eq!(p.saved_user.as_deref(), user.filter(|_| !p.cred_foreign));
        }
        apply_credential(&mut p, "other", &cfg, info.clone());
        assert!(p.cred_foreign && p.saved_user.is_none());
        p.id = "new".into();
        apply_credential(&mut p, "net", &cfg, info);
        assert!(p.cred_foreign && p.saved_user.is_none());
        apply_credential(
            &mut p,
            "net",
            &cfg,
            smb::CredInfo {
                exists: false,
                username: None,
                error: Some(5),
            },
        );
        assert!(p.cred_check_failed && !p.cred_foreign && !p.has_cred);
    }

    #[test]
    fn saved_mount_outside_tailnet_checks_credentials_without_trusting_old_identity() {
        let (e, m) = saved_mount_with_offline_peer();
        let mut cfg = lock_safe(&e.cfg).clone();
        cfg.credentials.push(config::CredMetaCfg {
            ip: m.ip.clone(),
            peer_id: m.peer_id.clone(),
            tailnet_id: m.tailnet_id.clone(),
            username: "Alex".into(),
        });
        let mut peers = Vec::new();
        let p = mount_peer(&mut peers, &m);
        assert!(!p.in_tailnet && !p.online);
        assert!(needs_credential_lookup(p, &cfg, true));
        assert!(needs_credential_lookup(p, &cfg, false));
        apply_credential(
            p,
            &m.tailnet_id,
            &cfg,
            smb::CredInfo {
                exists: true,
                username: Some("Alex".into()),
                error: None,
            },
        );
        assert!(p.has_cred && p.cred_foreign && p.saved_user.is_none());
        cfg.mounts.clear();
        assert!(!needs_credential_lookup(p, &cfg, true));
    }

    #[test]
    fn pending_share_requires_matching_name_path_and_complete_identity() {
        let mut p = config::PendingShareCfg {
            name: "Docs".into(),
            path: r"D:\Docs".into(),
            read_only: true,
            volume_serial: Some(1),
            file_index_high: Some(2),
            file_index_low: Some(3),
        };
        let mut live = [smb::LocalShareInfo {
            name: "docs".into(),
            path: Some(p.path.clone()),
            read_only: None,
            acl_verified: false,
            other_writers: false,
        }];
        let inspect = |path: &std::path::Path| {
            Ok(validate::FolderIdentity {
                canonical_path: path.into(),
                volume_serial: 1,
                file_index_high: 2,
                file_index_low: 3,
            })
        };
        let (e, _) = saved_mount_with_offline_peer();
        lock_safe(&e.cfg).pending_share = Some(p.clone());
        assert!(e.has_any_managed_shares(&live));
        assert!(!e.has_any_managed_shares(&[]));
        let other = config::PendingShareCfg {
            name: "Other".into(),
            ..p.clone()
        };
        assert!(e
            .persist_pending_share(Some(other), |_| panic!("unexpected overwrite"))
            .is_err());
        assert_eq!(lock_safe(&e.cfg).pending_share.as_ref(), Some(&p));
        let record = recovered_share(&p, &live, inspect).unwrap();
        assert!(record.managed && record.read_only && !record.acl_verified);
        assert_eq!(folder_id(&record), Some((1, 2, 3)));
        assert!(recovered_share(&p, &[], inspect).is_none());
        live[0].name = "Other".into();
        assert!(recovered_share(&p, &live, inspect).is_none());
        live[0].name = "Docs".into();
        live[0].path = Some(r"D:\Other".into());
        assert!(recovered_share(&p, &live, inspect).is_none());
        live[0].path = None;
        assert!(recovered_share(&p, &live, inspect).is_none());
        live[0].path = Some(p.path.clone());
        p.file_index_low = Some(4);
        assert!(recovered_share(&p, &live, inspect).is_none());
        p.file_index_low = None;
        assert!(recovered_share(&p, &live, inspect).is_none());
    }

    #[test]
    fn cleanup_warning_survives_restart_and_failed_clear() {
        let (e, _) = saved_mount_with_offline_peer();
        e.persist_cleanup(true, |cfg| {
            assert!(cfg.firewall_cleanup_pending);
            Ok(())
        })
        .unwrap();
        let restored = Engine::from_report(config::LoadReport {
            config: lock_safe(&e.cfg).clone(),
            warning: None,
            save_blocked: false,
        });
        assert!(restored.snapshot().firewall_cleanup_pending);
        assert!(restored
            .persist_cleanup(false, |_| Err(Msg::SaveSettings))
            .is_err());
        assert!(restored.snapshot().firewall_cleanup_pending);
        restored.persist_cleanup(false, |_| Ok(())).unwrap();
        assert!(!restored.snapshot().firewall_cleanup_pending);
        assert!(!lock_safe(&restored.cfg).firewall_cleanup_pending);
    }

    #[test]
    fn unmount_rejects_changed_or_expired_identity_before_any_side_effect() {
        for (id, tailnet, age) in [
            ("replacement", "net", Duration::ZERO),
            ("pc", "other-net", Duration::ZERO),
            ("pc", "net", PEER_TTL),
        ] {
            let (e, saved) = saved_mount_with_offline_peer();
            {
                let mut network = lock_safe(&e.network);
                network.at = Some(Instant::now() - age);
                let peer = network.peers.get_mut(&saved.ip).unwrap();
                peer.id = id.into();
                peer.tailnet_id = tailnet.into();
                peer.online = true;
            }
            let key = (saved.ip.clone(), validate::share_key(&saved.share));
            for force in [false, true] {
                let result = e.unmount_with(
                    &saved.ip,
                    &saved.share,
                    force,
                    |_, _| panic!("unverified peer must not be disconnected"),
                    |_| panic!("unverified peer must not change storage"),
                );
                assert_eq!(result, Err(tr(Msg::Unverified).into()));
                assert!(lock_safe(&e.cfg).mounts.as_slice() == std::slice::from_ref(&saved));
                assert!(lock_safe(&e.peer_gen).is_empty());
                assert!(lock_safe(&e.retries).contains_key(&key));
                assert_eq!(e.snapshot().revision, 0);
            }
        }
    }

    #[test]
    fn unmount_mount_keeps_saved_entry_and_only_clears_retry_on_success() {
        let (e, mut saved) = saved_mount_with_offline_peer();
        let ip = saved.ip.as_str();
        let key = (ip.to_owned(), validate::share_key(&saved.share));
        assert_eq!(
            e.unmount_mount(ip, "Missing", false),
            Err(tr(Msg::NoMount).into())
        );
        let busy = e.unmount_with(
            ip,
            "Docs",
            false,
            |_, force| {
                assert!(!force);
                Err(tr(Msg::Busy).into())
            },
            |_| panic!("cannot save on disconnect failure"),
        );
        assert_eq!(busy, Err(tr(Msg::Busy).into()));
        assert!(lock_safe(&e.cfg).mounts[0] == saved);

        let failed = e.unmount_with(
            ip,
            "Docs",
            true,
            |_, _| Ok(true),
            |_| Err(Msg::SaveSettings),
        );
        // An offline peer can be disconnected but cannot be remounted during rollback.
        assert!(failed.unwrap_err().contains(tr(Msg::RestoreFailed)));
        assert!(lock_safe(&e.cfg).mounts[0] == saved);
        assert!(lock_safe(&e.peer_gen).is_empty());
        assert!(lock_safe(&e.retries).contains_key(&key));

        e.unmount_with(
            ip,
            "docs",
            true,
            |m, force| {
                assert!(force && *m == saved);
                Ok(true)
            },
            |cfg| {
                assert_eq!(cfg.mounts.len(), 1);
                assert!(!cfg.mounts[0].enabled);
                Ok(())
            },
        )
        .unwrap();
        saved.enabled = false;
        assert_eq!(lock_safe(&e.peer_gen).get(ip), Some(&1));
        assert!(lock_safe(&e.cfg).mounts == [saved]);
        assert!(!lock_safe(&e.retries).contains_key(&key));
    }

    #[test]
    fn same_locale_retry_republishes_cached_warning_with_a_new_revision() {
        let engine = Engine::from_report(config::LoadReport {
            config: Config::default(),
            warning: Some(Msg::ReadSettings),
            save_blocked: true,
        });
        let mut open = "";
        let mut quit = "";
        let mut attempts = Vec::new();
        for result in [Err("emit"), Ok(())] {
            let outcome = crate::apply_locale(
                "en",
                |text| {
                    open = text;
                    Ok(())
                },
                |text| {
                    quit = text;
                    Ok(())
                },
                || {
                    attempts.push(serde_json::to_value(engine.localized_snapshot()).unwrap());
                    result
                },
            );
            assert_eq!(outcome, result);
        }
        assert_eq!(open, Msg::Open.text(i18n::Locale::En));
        assert_eq!(quit, Msg::Quit.text(i18n::Locale::En));
        assert_eq!(attempts.len(), 2);
        assert_eq!(attempts[0]["revision"], 1);
        assert_eq!(attempts[1]["revision"], 2);
        assert_eq!(
            attempts[1]["persistenceWarning"],
            Msg::ReadSettings.text(i18n::Locale::En)
        );
    }

    #[test]
    fn localized_snapshot_preserves_string_fields_and_advances_revision() {
        let e = Engine::from_report(config::LoadReport {
            config: Config::default(),
            warning: Some(Msg::ReadSettings),
            save_blocked: true,
        });
        let before = e.update(|s| {
            s.tailscale_detail = Some(ts_error(tailscale::TsError::NeedsLogin).1);
            s.local_shares_error = Some(Notice::LocalShares(5));
            let mut drive = MountView::default();
            drive.fail(1326, "error");
            s.peers.push(PeerView {
                mounts: vec![drive],
                ..Default::default()
            });
        });
        let localized = e.localized_snapshot();
        assert!(localized.revision > before.revision);
        let json = serde_json::to_value(localized).unwrap();
        assert_eq!(json["persistenceWarning"], tr(Msg::ReadSettings));
        assert_eq!(json["tailscaleDetail"], tr(Msg::TsLogin));
        assert_eq!(
            json["localSharesError"],
            i18n::windows_error(Msg::LocalShares, 5)
        );
        let drive = &json["peers"][0]["mounts"][0];
        assert_eq!(drive["error"], tr(Msg::BadCredentials));
        assert_eq!(drive["errorCode"], 1326);
    }

    #[test]
    fn snapshot_version_survives_background_refresh() {
        let e = Arc::new(Engine::from_report(config::LoadReport {
            config: Config::default(),
            warning: None,
            save_blocked: true,
        }));
        assert_eq!(e.snapshot().app_version, env!("CARGO_PKG_VERSION"));
        lock_safe(&e.snap).phase = "ready".into();
        let json = serde_json::to_value(e.refresh(false).unwrap()).unwrap();
        assert_eq!(json["appVersion"], env!("CARGO_PKG_VERSION"));
    }
    #[test]
    fn readonly_constructor_never_enables_writes() {
        let e = Engine::new_readonly();
        assert!(e.ensure_writable().is_err());
        assert!(e.save_blocked);
        assert!(lock_safe(&e.peer_gen).is_empty());
        assert_eq!(e.snapshot().revision, 0);
    }

    #[test]
    fn failed_observation_keeps_name_but_rebuilds_local_state() {
        let mut s = Snapshot {
            last_observed_at: 42,
            peers: vec![PeerView {
                ip: "100.64.0.3".into(),
                name: "PC".into(),
                online: true,
                in_tailnet: true,
                smb: true,
                has_cred: true,
                session_verified: true,
                mounts: vec![MountView {
                    letter: "X".into(),
                    mounted: true,
                    total: Some(42),
                    free: Some(21),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        invalidate_peers(&mut s);
        assert_eq!(s.last_observed_at, 42);
        let p = &s.peers[0];
        assert_eq!(p.name, "PC");
        assert!(!p.in_tailnet && !p.online && !p.session_verified && !p.smb && !p.has_cred);
        assert!(p.mounts.is_empty());
        let current = MountCfg {
            ip: p.ip.clone(),
            peer: p.name.clone(),
            share: "Docs".into(),
            letter: "Y".into(),
            enabled: false,
            peer_id: "pc".into(),
            tailnet_id: "tail".into(),
        };
        let view = mapping_view(&current, Ok(false));
        assert_eq!(view.letter, "Y");
        assert_eq!(view.status, "disconnected");
        assert!(!view.mounted && !view.enabled);
        let active = mapping_view(&current, Ok(true));
        assert!(active.mounted && active.total.is_none() && active.free.is_none());
        assert_eq!(mapping_view(&current, Err(5)).error_code, Some(5));
    }

    #[test]
    fn missing_managed_share_is_recoverable_only_after_complete_enumeration() {
        let cfg:Config=serde_json::from_value(serde_json::json!({
            "shares":[{"name":"Docs","path":r"D:\docs","managed":true},{"name":"Other","path":r"D:\other","managed":false}]
        })).unwrap();
        let mut next = Snapshot::default();
        observe_local(&mut next, &cfg, Ok(vec![]), false);
        assert!(next.my_shares.is_empty());
        observe_local(&mut next, &cfg, Ok(vec![]), true);
        assert_eq!(next.my_shares.len(), 1);
        assert!(next.my_shares[0].can_modify);
        assert_eq!(next.my_shares[0].acl_status, "drifted");
        observe_local(&mut next, &cfg, Err(5), true);
        assert!(next.local_shares_error.is_some());
        assert!(!next.my_shares[0].can_modify);
    }

    #[test]
    fn duplicate_and_replaced_peers_do_not_inherit_sessions() {
        let e = Engine::from_report(config::LoadReport {
            config: Config::default(),
            warning: None,
            save_blocked: false,
        });
        let ip = "100.64.0.2";
        let mut t = tailscale::Tailnet {
            tailnet_id: "net".into(),
            self_name: "local".into(),
            self_ip: None,
            peers: vec![tailscale::Peer {
                id: "pc".into(),
                name: "PC".into(),
                ip: Some(ip.into()),
                ipv6: None,
                os: "windows".into(),
                online: true,
            }],
        };
        e.record_network(&t);
        let id = e.verified_identity(ip).unwrap();
        assert!(e.confirm_session(ip, &id));
        assert!(e.set_mount_letter(ip, "Docs", "C").is_err());
        assert!(e.logout_peer("invalid", false).is_err());
        assert!(lock_safe(&e.peer_gen).is_empty());
        t.peers[0].id = "other".into();
        e.record_network(&t);
        assert!(!e.confirm_session(ip, &id));
        assert!(lock_safe(&e.network).sessions.is_empty());
        t.peers.push(t.peers[0].clone());
        e.record_network(&t);
        assert!(e.verified_identity(ip).is_none());
        t.peers.pop();
        t.peers[0].online = false;
        e.record_network(&t);
        assert!(e.is_verified_peer(ip) && e.verified_identity(ip).is_none());
        t.peers[0].ip = None;
        t.peers[0].ipv6 = Some("fd7a:115c:a1e0::1".into());
        e.record_network(&t);
        assert!(e.verified_identity(ip).is_none());
    }

    #[test]
    fn slow_drive_does_not_block_another_or_start_twice() {
        let pool = Arc::new(Observations::default());
        let until = Instant::now() + Duration::from_secs(3);
        let (send, wait) = mpsc::channel();
        let slow = pool.submit("drive-X".into(), until, move || wait.recv().ok());
        assert!(slow.is_some());
        assert!(pool.submit("drive-X".into(), until, || 1).is_none());
        let fast = pool.submit("drive-Y".into(), until, || 42);
        assert_eq!(receive_before(fast, until), Some(42));
        assert!(receive_before(slow, Instant::now()).is_none());
        let _ = send.send(1);
    }

    #[test]
    fn membership_expires_and_requires_both_ids() {
        let ip = "100.64.0.2";
        let mut net = Network {
            at: Some(Instant::now()),
            ..Default::default()
        };
        net.peers.insert(
            ip.into(),
            PeerMeta {
                id: "pc".into(),
                tailnet_id: "a".into(),
                online: true,
            },
        );
        let mut m = MountCfg {
            ip: ip.into(),
            peer: "PC".into(),
            peer_id: "pc".into(),
            tailnet_id: "a".into(),
            enabled: true,
            share: "문서".into(),
            letter: "Z".into(),
        };
        assert!(net.peer(ip).unwrap().matches(&m));
        let mut expired = net.verify(ip).unwrap();
        expired.observed = Instant::now() - PEER_TTL;
        assert!(!net.matches(ip, &expired));
        m.tailnet_id = "b".into();
        assert!(!net.peer(ip).unwrap().matches(&m));
        m.tailnet_id = "a".into();
        m.peer_id = "another".into();
        assert!(!net.peer(ip).unwrap().matches(&m));
        net.at = Some(Instant::now() - PEER_TTL);
        assert!(net.peer(ip).is_none());
    }
    #[test]
    fn drift_disables_editing_and_invalidates_exposure() {
        let cfg:Config=serde_json::from_value(serde_json::json!({
            "shares":[{"name":"Docs","path":r"D:\docs","managed":true,"readOnly":true,"exposure":"tailnet_only"}]
        })).unwrap();
        let s = local_view(
            smb::LocalShareInfo {
                name: "docs".into(),
                path: Some(r"D:\other".into()),
                acl_verified: false,
                read_only: None,
                other_writers: false,
            },
            &cfg,
        );
        assert_eq!(s.acl_status, "drifted");
        assert!(!s.can_modify);
        assert_eq!(s.exposure, "unknown");
        assert_eq!(s.read_only, None);
    }
    #[test]
    fn offline_requires_count_and_time() {
        let mut r = Retry::default();
        let t = Instant::now();
        assert!(!r.offline_due(t));
        assert!(!r.offline_due(t + Duration::from_secs(19)));
        assert!(r.offline_due(t + Duration::from_secs(20)));
        r.offline = None;
        assert!(!r.offline_due(t + Duration::from_secs(60)));
    }
    #[test]
    fn auth_stops_transient_retries() {
        let mut r = Retry::default();
        let t = Instant::now();
        for seconds in [10, 20, 40, 60, 60] {
            r.failed(53, t);
            assert_eq!(r.retry.map(|(_, s, _)| s), Some(seconds));
        }
        r.failed(1326, t);
        assert_eq!(r.auth_paused, Some(1326));
        assert!(r.retry.is_none());
    }
    #[test]
    fn external_share_is_not_editable() {
        let s = local_view(
            smb::LocalShareInfo {
                name: "외부".into(),
                path: None,
                acl_verified: false,
                read_only: None,
                other_writers: false,
            },
            &Config::default(),
        );
        assert!(!s.managed && !s.can_modify);
        assert_eq!(s.read_only, None);
        assert_eq!(s.acl_status, "unverified");
    }
    #[test]
    fn snapshot_uses_camel_case_and_nullable_space() {
        let v = serde_json::to_value(MountView::default()).unwrap();
        assert_eq!(v.get("free"), Some(&serde_json::Value::Null));
        assert!(v.get("errorCode").is_some());
    }

    #[test]
    fn security_store_blocked_fails_closed_for_mounts_and_credentials() {
        let saved = MountCfg {
            ip: "100.64.10.10".into(),
            peer: "office-pc".into(),
            share: "Docs".into(),
            letter: "Y".into(),
            enabled: true,
            peer_id: "pc".into(),
            tailnet_id: "net".into(),
        };
        let e = Engine::from_reports(
            config::LoadReport {
                config: Config {
                    mounts: vec![saved.clone()],
                    shares: vec![ShareCfg {
                        name: "Docs".into(),
                        path: r"D:\Docs".into(),
                        read_only: true,
                        managed: true,
                        volume_serial: Some(1),
                        file_index_high: Some(2),
                        file_index_low: Some(3),
                        exposure: None,
                        other_writers: false,
                        acl_verified: false,
                    }],
                    ..Default::default()
                },
                warning: None,
                save_blocked: false,
            },
            SecurityLoadReport {
                policy: SecurityPolicy::default(),
                blocked: true,
                warning: Some(Msg::SecurityStoreBlocked),
                exists_on_disk: true,
            },
        );
        {
            let mut net = lock_safe(&e.network);
            net.at = Some(Instant::now());
            net.tailnet_id = saved.tailnet_id.clone();
            net.peers.insert(
                saved.ip.clone(),
                PeerMeta {
                    id: saved.peer_id.clone(),
                    tailnet_id: saved.tailnet_id.clone(),
                    online: true,
                },
            );
        }
        assert!(e.snapshot().security_store_blocked);
        assert!(e.ensure_writable().is_ok());
        assert!(e.ensure_security_ready().is_err());
        assert!(e.ensure_peer_allowed(&saved.ip).is_err());
        assert!(e.verify_drive(&saved).is_err());
        assert!(e
            .set_mount(&saved.ip, &saved.peer, &saved.share, true, None)
            .is_err());
        let view = e
            .sync_mount(
                &saved,
                0,
                "open",
                true,
                None,
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap();
        assert_eq!(view.status, "error");
        assert_eq!(view.error, Some(Notice::Text(Msg::SecurityStoreBlocked)));
        // security.dat가 잠겨 있어도 기존 연결 해제와 긴급 잠금 후속 정리(config.json 갱신)는 허용되어야 한다.
        assert!(e
            .unmount_with(&saved.ip, &saved.share, false, |_, _| Ok(true), |_| Ok(()))
            .is_ok());
        assert!(e
            .clear_stopped_shares_with(&["Docs".into()], false, |cfg| {
                assert!(cfg.shares.is_empty());
                assert!(cfg.firewall_cleanup_pending);
                Ok(())
            })
            .is_ok());
        assert!(e.snapshot().firewall_cleanup_pending);

        // securityPolicyInitialized=true인데 security.dat가 삭제된 경우에도 Fail-Closed 차단되어야 한다.
        let deleted = Engine::from_reports(
            config::LoadReport {
                config: Config {
                    security_policy_initialized: true,
                    ..Default::default()
                },
                warning: None,
                save_blocked: false,
            },
            SecurityLoadReport {
                policy: SecurityPolicy::default(),
                blocked: false,
                warning: None,
                exists_on_disk: false,
            },
        );
        assert!(deleted.snapshot().security_store_blocked);
        assert!(deleted.ensure_security_ready().is_err());

        let mut p = PeerView {
            in_tailnet: true,
            id: "pc".into(),
            ip: saved.ip.clone(),
            ..Default::default()
        };
        apply_credential_records(
            &mut p,
            "net",
            &[config::CredMetaCfg {
                ip: saved.ip,
                tailnet_id: "net".into(),
                peer_id: "pc".into(),
                username: "Alex".into(),
            }],
            true,
            smb::CredInfo {
                exists: true,
                username: Some("Alex".into()),
                error: None,
            },
        );
        assert!(p.cred_check_failed && p.saved_user.is_none());
    }

    #[test]
    fn blocked_peer_refuses_outbound_access_but_still_allows_unmount() {
        let (e, saved) = saved_mount_with_offline_peer();
        lock_safe(&e.security).blocked_peers.push(PeerPolicyEntry {
            tailnet_id: saved.tailnet_id.clone(),
            peer_id: saved.peer_id.clone(),
            ip: saved.ip.clone(),
            name: saved.peer.clone(),
        });
        assert!(e.is_peer_blocked_ip(&saved.ip));
        assert!(e.ensure_peer_allowed(&saved.ip).is_err());
        assert!(e.verify_drive(&saved).is_err());
        assert!(e
            .set_mount(&saved.ip, &saved.peer, &saved.share, true, None)
            .is_err());
        let view = e
            .sync_mount(
                &saved,
                0,
                "open",
                true,
                None,
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap();
        assert_eq!(view.status, "blocked");
        assert_eq!(view.error, Some(Notice::Text(Msg::PeerBlocked)));
        // 차단된 피어의 기존 드라이브 해제는 정상 허용되어야 한다.
        assert!(e
            .unmount_with(&saved.ip, &saved.share, false, |_, _| Ok(true), |_| Ok(()))
            .is_ok());
    }

    #[test]
    fn peer_alias_and_hidden_peers_sanitize_and_update_snapshot() {
        let e = Engine::from_report(config::LoadReport {
            config: Config::default(),
            warning: None,
            save_blocked: false,
        });
        // 공백/제어문자 제거 + 40자 제한
        let long_alias = format!("  My\nNAS-{}  ", "x".repeat(60));
        let snap = e
            .set_peer_alias_with("peer-1", Some(&long_alias), |_| Ok(()))
            .unwrap();
        let saved_alias = snap.peer_aliases.get("peer-1").unwrap();
        assert_eq!(saved_alias.chars().count(), config::MAX_PEER_ALIAS_LEN);
        assert!(saved_alias.starts_with("MyNAS-"));

        // 빈 문자열/None은 별칭 삭제
        let snap2 = e
            .set_peer_alias_with("peer-1", Some("   "), |_| Ok(()))
            .unwrap();
        assert!(!snap2.peer_aliases.contains_key("peer-1"));

        // 잘못된 빈 peer_id 거부
        assert!(e
            .set_peer_alias_with("   ", Some("Work"), |_| Ok(()))
            .is_err());

        // 숨김 목록 중복 제거 + 공백/제어문자 필터 + 복원
        let snap3 = e
            .set_hidden_peers_with(
                vec![
                    "peer-a".into(),
                    "peer-a".into(),
                    "   ".into(),
                    "peer-b\r\n".into(),
                ],
                |_| Ok(()),
            )
            .unwrap();
        assert_eq!(snap3.hidden_peers, vec!["peer-a", "peer-b"]);

        let snap4 = e.set_hidden_peers_with(vec![], |_| Ok(())).unwrap();
        assert!(snap4.hidden_peers.is_empty());

        // 제어문자 패딩 공백 거부 + BiDi 스푸핑 문자 제거 + 과다 숨김 목록 거부
        assert!(config::sanitize_peer_id("\x01   \x02").is_none());
        assert_eq!(
            config::sanitize_peer_alias("  \u{202E}NAS\u{200F}  ").as_deref(),
            Some("NAS")
        );
        let too_many: Vec<String> = (0..=config::MAX_UI_PREF_PEERS * 2)
            .map(|i| format!("peer-{i}"))
            .collect();
        assert!(e.set_hidden_peers_with(too_many, |_| Ok(())).is_err());
    }

    #[test]
    fn cold_start_hides_policy_entries_and_mutations_require_matching_fresh_tailnet() {
        let mut policy = SecurityPolicy::default();
        policy.blocked_peers.push(PeerPolicyEntry {
            tailnet_id: "net-a".into(),
            peer_id: "p1".into(),
            ip: "100.64.0.10".into(),
            name: "Alpha".into(),
        });
        policy.inbound_allowed_peers.push(PeerPolicyEntry {
            tailnet_id: "net-b".into(),
            peer_id: "p2".into(),
            ip: "100.64.0.20".into(),
            name: "Beta".into(),
        });
        let e = Engine::from_reports(
            config::LoadReport {
                config: Config::default(),
                warning: None,
                save_blocked: false,
            },
            SecurityLoadReport {
                policy,
                blocked: false,
                warning: None,
                exists_on_disk: true,
            },
        );
        // 콜드 스타트(미연결) 스냅샷에는 어느 테일넷의 규칙도 노출하지 않는다.
        assert!(e.snapshot().blocked_peers.is_empty());
        assert!(e.snapshot().inbound_allowed_peers.is_empty());

        // 미연결 상태에서 차단 해제/허용 정책 변경 모두 거부한다.
        assert!(e
            .set_peer_blocked("100.64.0.10", "p1", "net-a", "Alpha", false)
            .is_err());
        assert!(e.set_inbound_policy(true, vec![]).is_err());

        // 활성 테일넷이 net-a일 때 타 테일넷(net-b) 변경 및 비-IPv4 입력 거부.
        {
            let mut net = lock_safe(&e.network);
            net.at = Some(Instant::now());
            net.tailnet_id = "net-a".into();
        }
        assert!(e
            .set_peer_blocked("100.64.0.20", "p2", "net-b", "Beta", false)
            .is_err());
        assert!(e
            .set_inbound_policy(
                true,
                vec![PeerPolicyEntry {
                    tailnet_id: "net-b".into(),
                    peer_id: "p2".into(),
                    ip: "100.64.0.20".into(),
                    name: "Beta".into(),
                }]
            )
            .is_err());
        assert!(e
            .set_inbound_policy(
                true,
                vec![PeerPolicyEntry {
                    tailnet_id: "net-a".into(),
                    peer_id: "p3".into(),
                    ip: "fd7a:115c:a1e0::1".into(),
                    name: "IPv6Only".into(),
                }]
            )
            .is_err());

        // 연결 해제 시 invalidate_peers가 tailnet_id와 규칙 목록을 비운다.
        let mut s = Snapshot {
            tailnet_id: "net-a".into(),
            blocked_peers: vec![PeerPolicyEntry {
                tailnet_id: "net-a".into(),
                peer_id: "p1".into(),
                ip: "100.64.0.10".into(),
                name: "Alpha".into(),
            }],
            ..Default::default()
        };
        invalidate_peers(&mut s);
        assert!(s.tailnet_id.is_empty());
        assert!(s.blocked_peers.is_empty());
        assert!(s.inbound_allowed_peers.is_empty());
    }
}
