//! 사용자별 설정을 검증하고 같은 디렉터리에서 교체한다.
use crate::i18n::{tr, Msg};
use crate::validate;
use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::time::{SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Security::Cryptography::{
    BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
};
use windows_sys::Win32::Storage::FileSystem::{
    MoveFileExW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::UI::Shell::{
    FOLDERID_LocalAppData, FOLDERID_RoamingAppData, SHGetKnownFolderPath,
};

pub const MAX_UI_PREF_PEERS: usize = 256;
pub const MAX_PEER_ALIAS_LEN: usize = 40;
const MAX_RAW_UI_PREF_CHARS: usize = 1024;

fn is_unsafe_display_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

pub fn sanitize_peer_id(raw: &str) -> Option<String> {
    let clean: String = raw
        .chars()
        .take(MAX_RAW_UI_PREF_CHARS)
        .filter(|c| !is_unsafe_display_char(*c))
        .take(128)
        .collect();
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.into())
    }
}

pub fn sanitize_peer_alias(raw: &str) -> Option<String> {
    let clean: String = raw
        .chars()
        .take(MAX_RAW_UI_PREF_CHARS)
        .filter(|c| !is_unsafe_display_char(*c))
        .collect();
    let trimmed: String = clean.trim().chars().take(MAX_PEER_ALIAS_LEN).collect();
    let final_trimmed = trimmed.trim();
    if final_trimmed.is_empty() {
        None
    } else {
        Some(final_trimmed.into())
    }
}

fn default_managed() -> bool {
    true
}

#[derive(serde::Serialize, serde::Deserialize, Clone, PartialEq, Eq)]
pub struct MountCfg {
    pub peer: String,
    pub ip: String,
    pub share: String,
    pub letter: String,
    pub enabled: bool,
    #[serde(rename = "peerId", alias = "peer_id", default)]
    pub peer_id: String,
    #[serde(rename = "tailnetId", alias = "tailnet_id", default)]
    pub tailnet_id: String,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, PartialEq, Eq)]
pub struct ShareCfg {
    pub name: String,
    pub path: String,
    #[serde(rename = "readOnly", alias = "read_only", default)]
    pub read_only: bool,
    #[serde(default = "default_managed")]
    pub managed: bool,
    #[serde(rename = "volumeSerial", default)]
    pub volume_serial: Option<u32>,
    #[serde(rename = "fileIndexHigh", default)]
    pub file_index_high: Option<u32>,
    #[serde(rename = "fileIndexLow", default)]
    pub file_index_low: Option<u32>,
    #[serde(default)]
    pub exposure: Option<String>,
    #[serde(rename = "otherWriters", default)]
    pub other_writers: bool,
    #[serde(rename = "aclVerified", default)]
    pub acl_verified: bool,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct CredMetaCfg {
    pub ip: String,
    #[serde(rename = "tailnetId", alias = "tailnet_id", default)]
    pub tailnet_id: String,
    #[serde(rename = "peerId", alias = "peer_id", default)]
    pub peer_id: String,
    #[serde(default)]
    pub username: String,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct PendingShareCfg {
    pub name: String,
    pub path: String,
    #[serde(rename = "readOnly", alias = "read_only", default)]
    pub read_only: bool,
    #[serde(rename = "volumeSerial", default)]
    pub volume_serial: Option<u32>,
    #[serde(rename = "fileIndexHigh", default)]
    pub file_index_high: Option<u32>,
    #[serde(rename = "fileIndexLow", default)]
    pub file_index_low: Option<u32>,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Default)]
pub struct Config {
    #[serde(rename = "schemaVersion", default)]
    pub schema_version: u32,
    #[serde(default)]
    pub mounts: Vec<MountCfg>,
    #[serde(default)]
    pub shares: Vec<ShareCfg>,
    #[serde(default)]
    pub credentials: Vec<CredMetaCfg>,
    #[serde(rename = "firewallCleanupPending", default)]
    pub firewall_cleanup_pending: bool,
    #[serde(rename = "securityPolicyInitialized", default)]
    pub security_policy_initialized: bool,
    #[serde(rename = "pendingShare", default)]
    pub pending_share: Option<PendingShareCfg>,
    #[serde(rename = "peerAliases", default)]
    pub peer_aliases: BTreeMap<String, String>,
    #[serde(rename = "hiddenPeers", default)]
    pub hidden_peers: Vec<String>,
}

pub struct LoadReport {
    pub config: Config,
    pub warning: Option<Msg>,
    pub save_blocked: bool,
}

impl Config {
    /// 변조되거나 잘못된 항목을 걸러내고 드라이브 문자를 정규화한다.
    pub fn sanitize(&mut self) {
        let mut seen_mounts = HashSet::new();
        let mut used_letters = HashSet::new();

        self.mounts.retain_mut(|m| {
            if !validate::is_tailscale_ip(&m.ip) || !validate::is_valid_share_name(&m.share) {
                return false;
            }
            let Some(letter) = validate::normalize_drive_letter(&m.letter) else {
                return false;
            };
            let mount_key = format!("{}/{}", m.ip, validate::share_key(&m.share));
            if seen_mounts.contains(&mount_key) || used_letters.contains(&letter) {
                return false;
            }
            seen_mounts.insert(mount_key);
            used_letters.insert(letter.clone());
            m.letter = letter;
            m.peer = m
                .peer
                .chars()
                .filter(|c| !c.is_control())
                .take(128)
                .collect();
            true
        });

        let mut seen_shares = HashSet::new();
        self.shares.retain(|s| {
            validate::is_valid_share_name(&s.name)
                && seen_shares.insert(validate::share_key(&s.name))
        });
        let mut seen_ips = HashSet::new();
        self.credentials.retain_mut(|c| {
            if !validate::is_tailscale_ip(&c.ip) || !seen_ips.insert(c.ip.clone()) {
                return false;
            }
            c.username = c
                .username
                .chars()
                .filter(|c| !c.is_control())
                .take(128)
                .collect();
            true
        });
        self.pending_share = self
            .pending_share
            .take()
            .filter(|p| validate::is_valid_share_name(&p.name) && !p.path.trim().is_empty());

        let mut clean_aliases = BTreeMap::new();
        for (raw_id, raw_alias) in std::mem::take(&mut self.peer_aliases) {
            if clean_aliases.len() >= MAX_UI_PREF_PEERS {
                break;
            }
            if let (Some(id), Some(alias)) =
                (sanitize_peer_id(&raw_id), sanitize_peer_alias(&raw_alias))
            {
                clean_aliases.insert(id, alias);
            }
        }
        self.peer_aliases = clean_aliases;

        let mut seen_hidden = HashSet::new();
        let mut clean_hidden = Vec::new();
        for raw_id in std::mem::take(&mut self.hidden_peers) {
            if clean_hidden.len() >= MAX_UI_PREF_PEERS {
                break;
            }
            if let Some(id) = sanitize_peer_id(&raw_id) {
                if seen_hidden.insert(id.clone()) {
                    clean_hidden.push(id);
                }
            }
        }
        self.hidden_peers = clean_hidden;
    }
}

fn app_data(local: bool) -> Result<PathBuf, Msg> {
    let (id, fallback) = if local {
        (&FOLDERID_LocalAppData, "LOCALAPPDATA")
    } else {
        (&FOLDERID_RoamingAppData, "APPDATA")
    };
    let mut ptr = null_mut();
    let hr = unsafe { SHGetKnownFolderPath(id, 0, null_mut(), &mut ptr) };
    let mut known = None;
    if !ptr.is_null() {
        if hr >= 0 {
            // Windows가 할당한 널 종료 문자열을 해제 전에 복사한다.
            let mut n = 0;
            unsafe {
                while n < 32768 && *ptr.add(n) != 0 {
                    n += 1;
                }
                if n < 32768 {
                    known = Some(PathBuf::from(OsString::from_wide(
                        std::slice::from_raw_parts(ptr, n),
                    )));
                }
            }
        }
        unsafe { CoTaskMemFree(ptr.cast()) };
    }
    known
        .filter(|p| validate::local_drive(p))
        .or_else(|| {
            std::env::var_os(fallback)
                .map(PathBuf::from)
                .filter(|p| validate::local_drive(p))
        })
        .map(|p| p.join("TailnetMount"))
        .ok_or(Msg::DataFolder)
}

pub fn app_dir() -> Result<PathBuf, Msg> {
    app_data(false)
}

pub(crate) fn local_app_dir() -> Result<PathBuf, Msg> {
    app_data(true)
}

pub(crate) fn random_hex<const N: usize>() -> Result<String, Msg> {
    let mut bytes = [0u8; N];
    if unsafe {
        BCryptGenRandom(
            null_mut(),
            bytes.as_mut_ptr(),
            N as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    } != 0
    {
        return Err(Msg::TempName);
    }
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

pub(crate) fn check_storage_path(path: &Path) -> Result<(), Msg> {
    let chain: Vec<_> = path.ancestors().collect();
    for item in chain.into_iter().rev() {
        match fs::symlink_metadata(item) {
            Ok(m) if m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            _ => return Err(Msg::DataPath),
        }
    }
    Ok(())
}

// 버전 필드가 없는 기존 파일은 0으로 읽는다. 새 버전은 추측해서 다시 쓰지 않는다.
const MAX_SCHEMA_VERSION: u32 = 1;
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
const MAX_BACKUPS: usize = 5;
const BACKUP_PREFIX: &str = "config.json.corrupt.";

impl LoadReport {
    fn blocked(reason: Msg) -> Self {
        Self {
            config: Config::default(),
            warning: Some(reason),
            save_blocked: true,
        }
    }
}

fn read_bounded(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(ErrorKind::InvalidData.into());
    }
    if meta.len() > MAX_CONFIG_BYTES {
        return Ok(None);
    }
    // Bound the actual read even if the file grows after the metadata check.
    let mut data = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_CONFIG_BYTES + 1).read_to_end(&mut data)?;
    Ok((data.len() as u64 <= MAX_CONFIG_BYTES).then_some(data))
}

fn corrupt_backups(dir: &Path) -> std::io::Result<Vec<(u128, PathBuf)>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(stamp) = name
            .to_str()
            .and_then(|s| s.strip_prefix(BACKUP_PREFIX))
            .filter(|s| s.bytes().all(|c| c.is_ascii_digit()))
            .and_then(|s| s.parse::<u128>().ok())
        else {
            continue;
        };
        let meta = entry.metadata()?;
        if meta.is_file() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
            files.push((stamp, entry.path()));
        }
    }
    files.sort_unstable_by_key(|(stamp, _)| std::cmp::Reverse(*stamp));
    Ok(files)
}

fn backup_corrupt(path: &Path, original: &[u8]) -> std::io::Result<()> {
    let mut files = corrupt_backups(path.parent().ok_or(ErrorKind::InvalidInput)?)?;
    let same = match files.first() {
        Some((_, latest)) => read_bounded(latest)?.as_deref() == Some(original),
        None => false,
    };
    if !same {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let stamp = files
            .first()
            .map_or(now, |(last, _)| now.max(last.saturating_add(1)));
        let backup = path.with_file_name(format!("{BACKUP_PREFIX}{stamp}"));
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&backup)?;
        out.write_all(original)?;
        out.sync_all()?;
        drop(out);
        if read_bounded(&backup)?.as_deref() != Some(original) {
            return Err(std::io::Error::other(tr(Msg::BackupMismatch)));
        }
        files.insert(0, (stamp, backup));
    }
    if read_bounded(path)?.as_deref() != Some(original) {
        return Err(std::io::Error::other(tr(Msg::BackupMismatch)));
    }
    for (_, old) in files.into_iter().skip(MAX_BACKUPS) {
        fs::remove_file(old)?;
    }
    Ok(())
}

fn load_from(path: &Path, recover: bool) -> LoadReport {
    if let Err(msg) = check_storage_path(path) {
        return LoadReport::blocked(msg);
    }
    let bytes = match read_bounded(path) {
        Ok(Some(data)) => data,
        Ok(None) => return LoadReport::blocked(Msg::ConfigTooLarge),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return LoadReport {
                config: Config::default(),
                warning: None,
                save_blocked: false,
            };
        }
        Err(_) => return LoadReport::blocked(Msg::ReadSettings),
    };
    decode_settings(&bytes, recover, || backup_corrupt(path, &bytes))
}

fn decode_settings(
    bytes: &[u8],
    recover: bool,
    backup: impl FnOnce() -> std::io::Result<()>,
) -> LoadReport {
    // Reject unsupported versions before schema errors can trigger recovery.
    let unsupported = serde_json::from_slice::<serde_json::Value>(bytes).is_ok_and(|value| {
        value.get("schemaVersion").is_some_and(
            |version| !matches!(version.as_u64(), Some(n) if n <= u64::from(MAX_SCHEMA_VERSION)),
        )
    });
    if unsupported {
        return LoadReport::blocked(Msg::UnsupportedSettings);
    }
    match serde_json::from_slice::<Config>(bytes) {
        Ok(mut config) => {
            config.sanitize();
            // A previous session's observations cannot verify the current firewall or ACL.
            for share in &mut config.shares {
                share.exposure = None;
                share.acl_verified = false;
            }
            LoadReport {
                config,
                warning: None,
                save_blocked: false,
            }
        }
        Err(_) if !recover => LoadReport::blocked(Msg::DiagnoseSettings),
        Err(_) if backup().is_ok() => LoadReport {
            config: Config::default(),
            warning: Some(Msg::RecoveredSettings),
            save_blocked: false,
        },
        Err(_) => LoadReport::blocked(Msg::BackupFailed),
    }
}

fn read_settings(recover: bool) -> LoadReport {
    match app_dir() {
        Ok(dir) => load_from(&dir.join("config.json"), recover),
        Err(msg) => LoadReport::blocked(msg),
    }
}

pub fn load_readonly_with_report() -> LoadReport {
    read_settings(false)
}

pub fn load_with_report() -> LoadReport {
    read_settings(true)
}

#[allow(dead_code)]
pub fn load() -> Config {
    load_with_report().config
}

pub fn save(cfg: &Config) -> Result<(), Msg> {
    if cfg.schema_version > MAX_SCHEMA_VERSION {
        return Err(Msg::UnsupportedSave);
    }
    let dir = app_dir()?;
    let target = dir.join("config.json");
    check_storage_path(&target)?;
    fs::create_dir_all(&dir).map_err(|_| Msg::SettingsFolder)?;
    check_storage_path(&target)?;
    let json = serde_json::to_vec_pretty(cfg).map_err(|_| Msg::EncodeSettings)?;
    if json.len() as u64 > MAX_CONFIG_BYTES {
        return Err(Msg::ConfigTooLarge);
    }
    let tmp = dir.join(format!("config.{}.tmp", random_hex::<8>()?));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|_| Msg::TempSettings)?;
    let result = file.write_all(&json).and_then(|_| file.sync_all());
    drop(file);
    let wide = |p: &Path| {
        p.as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect::<Vec<u16>>()
    };
    let (src, dst) = (wide(&tmp), wide(&target));
    if result.is_err()
        || unsafe {
            MoveFileExW(
                src.as_ptr(),
                dst.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        } == 0
    {
        let _ = fs::remove_file(&tmp);
        return Err(Msg::SaveSettings);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_json_compatibility_and_sanitize() {
        let raw = r#"{
            "mounts": [
                { "peer": "office-pc", "ip": "100.64.10.10", "share": "media", "letter": "z", "enabled": true },
                { "peer": "bad-ip", "ip": "8.8.8.8", "share": "hack", "letter": "Y", "enabled": true },
                { "peer": "sys-drive", "ip": "100.64.10.11", "share": "ok", "letter": "C", "enabled": true },
                { "peer": "dup-letter", "ip": "100.64.10.12", "share": "other", "letter": "Z", "enabled": true }
            ],
            "shares": [
                { "name": "share", "path": "D:\\Shared\\Docs" },
                { "name": "C$", "path": "C:\\" }
            ]
        }"#;
        let mut cfg: Config = serde_json::from_str(raw).unwrap();
        cfg.sanitize();

        assert_eq!(cfg.mounts.len(), 1);
        assert_eq!(cfg.mounts[0].letter, "Z");
        assert_eq!(cfg.shares.len(), 1);
        assert_eq!(cfg.shares[0].name, "share");
        assert!(!cfg.shares[0].read_only);
        assert!(cfg.credentials.is_empty() && cfg.pending_share.is_none());
        assert!(!cfg.firewall_cleanup_pending);
    }

    #[test]
    fn recovery_metadata_is_sanitized_and_round_trips() {
        let mut cfg: Config = serde_json::from_value(serde_json::json!({
            "credentials": [
                {"ip":"100.64.0.10", "tailnet_id":"net", "peer_id":"node", "username": format!("\n{}\0", "가".repeat(130))},
                {"ip":"100.64.0.10", "username":"duplicate"},
                {"ip":"127.0.0.1"}
            ],
            "firewallCleanupPending":true,
            "pendingShare":{"name":"Team", "path":r"D:\Team","read_only":true,
                "volumeSerial":1, "fileIndexHigh":2, "fileIndexLow":3}
        })).unwrap();
        cfg.sanitize();
        assert_eq!(cfg.credentials.len(), 1);
        assert_eq!(cfg.credentials[0].username, "가".repeat(128));
        let wire = serde_json::to_value(&cfg).unwrap();
        assert_eq!(wire["credentials"][0]["tailnetId"], "net");
        assert_eq!(wire["credentials"][0]["peerId"], "node");
        assert_eq!(wire["pendingShare"]["readOnly"], true);
        assert_eq!(wire["pendingShare"]["fileIndexLow"], 3);
        let decoded: Config = serde_json::from_value(wire).unwrap();
        assert!(decoded.firewall_cleanup_pending);
        assert_eq!(decoded.credentials, cfg.credentials);
        assert_eq!(decoded.pending_share, cfg.pending_share);
        for (name, path) in [("ADMIN$", r"D:\Team"), ("Team", "  ")] {
            let mut invalid = cfg.clone();
            let p = invalid.pending_share.as_mut().unwrap();
            p.name = name.into();
            p.path = path.into();
            invalid.sanitize();
            assert!(invalid.pending_share.is_none());
        }
    }

    #[test]
    fn settings_limit_is_inclusive_and_skips_backup() {
        let dir = std::env::temp_dir().join(format!("tm-test-{}", random_hex::<16>().unwrap()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("config.json");
        let mut bytes = vec![b' '; MAX_CONFIG_BYTES as usize];
        bytes[..2].copy_from_slice(b"{}");
        fs::write(&path, &bytes).unwrap();
        assert!(!load_from(&path, false).save_blocked);
        bytes.push(b' ');
        fs::write(&path, &bytes).unwrap();
        for recover in [true, false] {
            let report = load_from(&path, recover);
            assert!(report.save_blocked && matches!(report.warning, Some(Msg::ConfigTooLarge)));
        }
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn corrupt_backups_keep_five_distinct_recent_versions() {
        let dir = std::env::temp_dir().join(format!("tm-test-{}", random_hex::<16>().unwrap()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("config.json");
        let unrelated = dir.join("config.json.corrupt.notes");
        fs::write(&unrelated, b"keep").unwrap();
        for i in 0..7 {
            fs::write(&path, format!("broken{i}")).unwrap();
            assert!(!load_from(&path, true).save_blocked);
            let before = corrupt_backups(&dir).unwrap();
            assert!(!load_from(&path, true).save_blocked);
            assert_eq!(corrupt_backups(&dir).unwrap(), before);
        }
        let files = corrupt_backups(&dir).unwrap();
        assert_eq!(files.len(), 5);
        for (i, (_, file)) in files.into_iter().enumerate() {
            assert_eq!(
                fs::read_to_string(&file).unwrap(),
                format!("broken{}", 6 - i)
            );
            fs::remove_file(file).unwrap();
        }
        assert_eq!(fs::read(&unrelated).unwrap(), b"keep");
        fs::remove_file(unrelated).unwrap();
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn collision_does_not_consume_mount_key() {
        let mut cfg: Config = serde_json::from_str(
            r#"{
            "mounts":[
                {"peer":"a","ip":"100.64.1.1","share":"a","letter":"z","enabled":true},
                {"peer":"a","ip":"100.64.1.1","share":"b","letter":"Z","enabled":true},
                {"peer":"a","ip":"100.64.1.1","share":"B","letter":"y","enabled":true}
            ],
            "shares":[{"name":"Ä","path":"x"},{"name":"ä","path":"y"}]
        }"#,
        )
        .unwrap();
        cfg.sanitize();
        assert_eq!(cfg.mounts.len(), 2);
        assert_eq!(cfg.mounts[1].letter, "Y");
        assert!(cfg.mounts[1].peer_id.is_empty() && cfg.mounts[1].tailnet_id.is_empty());
        assert_eq!(cfg.shares.len(), 1);
        assert!(cfg.shares[0].managed && !cfg.shares[0].acl_verified);
        assert_eq!(cfg.schema_version, 0);
        let obj = serde_json::to_value(cfg).unwrap();
        assert_eq!(obj["mounts"][0]["peerId"], "");
        assert_eq!(obj["shares"][0]["otherWriters"], false);
    }

    #[test]
    fn failed_backup_blocks_saving_and_diagnostics_skip_recovery() {
        let failure = decode_settings(b"{", true, || Err(ErrorKind::PermissionDenied.into()));
        assert!(failure.save_blocked && failure.warning.is_some());
        assert!(decode_settings(b"{", false, || panic!("unexpected backup")).save_blocked);
        let raw=br#"{"shares":[{"name":"Docs","path":"D:\\Docs","exposure":"tailnet_only","aclVerified":true}]}"#;
        let loaded = decode_settings(raw, false, || panic!("unexpected backup"));
        assert!(!loaded.save_blocked);
        let share = &loaded.config.shares[0];
        assert!(share.managed && share.volume_serial.is_none());
        assert!(!share.acl_verified && share.exposure.is_none());
    }

    #[test]
    fn diagnostic_read_preserves_invalid_file_and_directory() {
        let dir = std::env::temp_dir().join(format!("tm-test-{}", random_hex::<16>().unwrap()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("config.json");
        let raw = b"{broken";
        fs::write(&path, raw).unwrap();
        let report = load_from(&path, false);
        assert!(report.save_blocked && report.warning.is_some());
        assert_eq!(fs::read(&path).unwrap(), raw);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        let report = load_from(&path, true);
        assert!(report.warning.is_some() && !report.save_blocked);
        let files = fs::read_dir(&dir)
            .unwrap()
            .map(|f| f.unwrap().path())
            .collect::<Vec<_>>();
        assert_eq!(files.len(), 2);
        for file in files {
            assert_eq!(fs::read(&file).unwrap(), raw);
            fs::remove_file(file).unwrap();
        }
        fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn unsupported_version_and_io_errors_do_not_trigger_recovery() {
        let dir = std::env::temp_dir().join(format!("tm-test-{}", random_hex::<16>().unwrap()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("config.json");
        assert!(!load_from(&path, true).save_blocked);
        assert!(load_from(&dir, true).save_blocked);
        let raw = br#"{"schemaVersion":999,"shares":"future"}"#;
        fs::write(&path, raw).unwrap();
        assert!(load_from(&path, true).save_blocked);
        assert_eq!(fs::read(&path).unwrap(), raw);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
