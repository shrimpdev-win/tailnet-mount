//! DPAPI로 보호되는 Fail-Closed 보안 정책 저장소와 호스트 SMB 보안 상태 진단.
use crate::config::{self, CredMetaCfg};
use crate::i18n::Msg;
use crate::validate;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::ptr::{null, null_mut, write_volatile};
use std::sync::atomic::{compiler_fence, Ordering};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};
use windows_sys::Win32::Storage::FileSystem::{
    MoveFileExW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
};
use winreg::enums::HKEY_LOCAL_MACHINE;
use winreg::RegKey;

const MAX_SECURITY_SCHEMA_VERSION: u32 = 1;
const MAX_SECURITY_BYTES: u64 = 1024 * 1024;
pub const MAX_FIREWALL_PEER_IPS: usize = 64;
const DPAPI_ENTROPY: &[u8] = b"TailnetMount.SecurityPolicy.v1";

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PeerPolicyEntry {
    pub tailnet_id: String,
    pub peer_id: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub name: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SecurityPolicy {
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub blocked_peers: Vec<PeerPolicyEntry>,
    #[serde(default)]
    pub inbound_restrict: bool,
    #[serde(default)]
    pub inbound_allowed_peers: Vec<PeerPolicyEntry>,
    #[serde(default)]
    pub applied_firewall_fingerprint: String,
    #[serde(default)]
    pub credentials: Vec<CredMetaCfg>,
}

pub struct SecurityLoadReport {
    pub policy: SecurityPolicy,
    pub blocked: bool,
    pub warning: Option<Msg>,
    pub exists_on_disk: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostSmbPosture {
    pub smb1_enabled: bool,
    pub insecure_guest_auth: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallPlan {
    pub inbound_restrict: bool,
    pub allow_remote_ips: Vec<String>,
    pub block_remote_ips: Vec<String>,
    pub block_overflow: bool,
}

impl FirewallPlan {
    pub fn fingerprint(&self) -> String {
        let mode = if self.inbound_restrict {
            "restrict"
        } else {
            "all"
        };
        let allow = if self.inbound_restrict {
            self.allow_remote_ips.join(",")
        } else {
            "100.64.0.0/10".into()
        };
        let block = self.block_remote_ips.join(",");
        if self.block_overflow {
            format!("v1|mode={mode}|overflow=1|allow={allow}|block={block}")
        } else {
            format!("v1|mode={mode}|allow={allow}|block={block}")
        }
    }
}

fn clean_text(raw: &str, max_chars: usize) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect()
}

fn sanitize_peer_entries(entries: &mut Vec<PeerPolicyEntry>) {
    let mut seen = HashSet::new();
    entries.retain_mut(|entry| {
        entry.tailnet_id = clean_text(&entry.tailnet_id, 256);
        entry.peer_id = clean_text(&entry.peer_id, 256);
        entry.name = clean_text(&entry.name, 128);
        if !entry.ip.is_empty() && !validate::is_tailscale_ip(&entry.ip) {
            entry.ip.clear();
        }
        if entry.tailnet_id.is_empty() || entry.peer_id.is_empty() {
            return false;
        }
        seen.insert((entry.tailnet_id.clone(), entry.peer_id.clone()))
    });
}

impl SecurityPolicy {
    pub fn sanitize(&mut self) {
        sanitize_peer_entries(&mut self.blocked_peers);
        sanitize_peer_entries(&mut self.inbound_allowed_peers);
        let blocked_keys: HashSet<(String, String)> = self
            .blocked_peers
            .iter()
            .map(|e| (e.tailnet_id.clone(), e.peer_id.clone()))
            .collect();
        // 차단 정책은 항상 허용 목록보다 우선한다.
        self.inbound_allowed_peers
            .retain(|e| !blocked_keys.contains(&(e.tailnet_id.clone(), e.peer_id.clone())));

        let mut seen_ips = HashSet::new();
        self.credentials.retain_mut(|c| {
            if !validate::is_tailscale_ip(&c.ip) || !seen_ips.insert(c.ip.clone()) {
                return false;
            }
            c.tailnet_id = clean_text(&c.tailnet_id, 256);
            c.peer_id = clean_text(&c.peer_id, 256);
            c.username = clean_text(&c.username, 128);
            true
        });
        self.applied_firewall_fingerprint = clean_text(&self.applied_firewall_fingerprint, 4096);
    }

    pub fn is_blocked(&self, tailnet_id: &str, peer_id: &str) -> bool {
        if tailnet_id.is_empty() || peer_id.is_empty() {
            return false;
        }
        self.blocked_peers
            .iter()
            .any(|e| e.tailnet_id == tailnet_id && e.peer_id == peer_id)
    }

    pub fn is_inbound_allowed(&self, tailnet_id: &str, peer_id: &str) -> bool {
        if tailnet_id.is_empty() || peer_id.is_empty() || self.is_blocked(tailnet_id, peer_id) {
            return false;
        }
        self.inbound_allowed_peers
            .iter()
            .any(|e| e.tailnet_id == tailnet_id && e.peer_id == peer_id)
    }

    /// 현재 테일넷의 실제 피어 목록과 정책을 결합해 결정적 방화벽 계획을 생성한다.
    pub fn firewall_plan(&self, tailnet_id: &str, live_peers: &[(String, String)]) -> FirewallPlan {
        if tailnet_id.is_empty() {
            return FirewallPlan {
                inbound_restrict: self.inbound_restrict,
                allow_remote_ips: Vec::new(),
                block_remote_ips: Vec::new(),
                block_overflow: false,
            };
        }
        let mut live_by_id: HashMap<&str, &str> = HashMap::new();
        let mut owner_by_ip: HashMap<&str, &str> = HashMap::new();
        for (peer_id, ip) in live_peers {
            if !peer_id.is_empty() && validate::is_tailscale_ip(ip) {
                live_by_id.insert(peer_id.as_str(), ip.as_str());
                owner_by_ip.insert(ip.as_str(), peer_id.as_str());
            }
        }
        let resolve_all_ips = |entries: &[PeerPolicyEntry]| -> Vec<String> {
            let mut ips: Vec<String> = entries
                .iter()
                .filter(|e| e.tailnet_id == tailnet_id)
                .filter_map(|e| {
                    if let Some(ip) = live_by_id.get(e.peer_id.as_str()) {
                        return Some((*ip).to_owned());
                    }
                    // 오프라인 피어의 마지막 IP는 현재 다른 피어에 재할당되지 않은 경우에만 유지한다.
                    if validate::is_tailscale_ip(&e.ip)
                        && owner_by_ip
                            .get(e.ip.as_str())
                            .is_none_or(|owner| *owner == e.peer_id.as_str())
                    {
                        return Some(e.ip.clone());
                    }
                    None
                })
                .collect();
            ips.sort_unstable();
            ips.dedup();
            ips
        };

        let all_blocked_ips = resolve_all_ips(&self.blocked_peers);
        // 차단 IP가 방화벽 상한을 초과하면 무음 누락(Fail-Open)하지 않고 인바운드 전체를 Fail-Closed 차단한다.
        let block_overflow = all_blocked_ips.len() > MAX_FIREWALL_PEER_IPS;
        let block_remote_ips: Vec<String> = all_blocked_ips
            .iter()
            .take(MAX_FIREWALL_PEER_IPS)
            .cloned()
            .collect();

        if block_overflow {
            return FirewallPlan {
                inbound_restrict: true,
                allow_remote_ips: Vec::new(),
                block_remote_ips,
                block_overflow: true,
            };
        }

        let blocked_ip_set: HashSet<&str> = all_blocked_ips.iter().map(String::as_str).collect();
        let allow_remote_ips = if self.inbound_restrict {
            let mut allowed = resolve_all_ips(&self.inbound_allowed_peers);
            allowed.retain(|ip| !blocked_ip_set.contains(ip.as_str()));
            allowed.truncate(MAX_FIREWALL_PEER_IPS);
            allowed
        } else {
            Vec::new()
        };

        FirewallPlan {
            inbound_restrict: self.inbound_restrict,
            allow_remote_ips,
            block_remote_ips,
            block_overflow: false,
        }
    }
}

fn zeroize(bytes: &mut [u8]) {
    for b in bytes {
        unsafe { write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

fn protect_bytes(plaintext: &[u8]) -> Result<Vec<u8>, Msg> {
    if plaintext.len() as u64 > MAX_SECURITY_BYTES {
        return Err(Msg::SecurityStoreSave);
    }
    let data_in = CRYPT_INTEGER_BLOB {
        cbData: plaintext.len() as u32,
        pbData: plaintext.as_ptr().cast_mut(),
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: DPAPI_ENTROPY.len() as u32,
        pbData: DPAPI_ENTROPY.as_ptr().cast_mut(),
    };
    let descr: Vec<u16> = "TailnetMount Security Policy\0".encode_utf16().collect();
    let mut data_out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    let ok = unsafe {
        CryptProtectData(
            &data_in,
            descr.as_ptr(),
            &entropy,
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut data_out,
        )
    };
    if ok == 0 || data_out.pbData.is_null() {
        return Err(Msg::SecurityStoreSave);
    }
    let result = if data_out.cbData as u64 > MAX_SECURITY_BYTES {
        Err(Msg::SecurityStoreSave)
    } else {
        Ok(
            unsafe { std::slice::from_raw_parts(data_out.pbData, data_out.cbData as usize) }
                .to_vec(),
        )
    };
    unsafe {
        LocalFree(data_out.pbData.cast());
    }
    result
}

fn unprotect_bytes(ciphertext: &[u8]) -> Result<Vec<u8>, Msg> {
    if ciphertext.is_empty() || ciphertext.len() as u64 > MAX_SECURITY_BYTES {
        return Err(Msg::SecurityStoreBlocked);
    }
    let data_in = CRYPT_INTEGER_BLOB {
        cbData: ciphertext.len() as u32,
        pbData: ciphertext.as_ptr().cast_mut(),
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: DPAPI_ENTROPY.len() as u32,
        pbData: DPAPI_ENTROPY.as_ptr().cast_mut(),
    };
    let mut data_out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &data_in,
            null_mut(),
            &entropy,
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut data_out,
        )
    };
    if ok == 0 || data_out.pbData.is_null() {
        return Err(Msg::SecurityStoreBlocked);
    }
    let slice =
        unsafe { std::slice::from_raw_parts_mut(data_out.pbData, data_out.cbData as usize) };
    let result = if data_out.cbData as u64 > MAX_SECURITY_BYTES {
        Err(Msg::SecurityStoreBlocked)
    } else {
        Ok(slice.to_vec())
    };
    zeroize(slice);
    unsafe {
        LocalFree(data_out.pbData.cast());
    }
    result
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
    if meta.len() > MAX_SECURITY_BYTES {
        return Ok(None);
    }
    let mut data = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_SECURITY_BYTES + 1).read_to_end(&mut data)?;
    Ok((data.len() as u64 <= MAX_SECURITY_BYTES).then_some(data))
}

fn decode_policy_json(mut plaintext: Vec<u8>) -> Result<SecurityPolicy, Msg> {
    let unsupported = serde_json::from_slice::<serde_json::Value>(&plaintext).is_ok_and(|value| {
        value.get("schemaVersion").is_some_and(|version| {
            !matches!(version.as_u64(), Some(n) if n <= u64::from(MAX_SECURITY_SCHEMA_VERSION))
        })
    });
    if unsupported {
        zeroize(&mut plaintext);
        return Err(Msg::SecurityStoreBlocked);
    }
    let parsed = serde_json::from_slice::<SecurityPolicy>(&plaintext);
    zeroize(&mut plaintext);
    let mut policy = parsed.map_err(|_| Msg::SecurityStoreBlocked)?;
    policy.sanitize();
    Ok(policy)
}

fn load_from(path: &Path) -> SecurityLoadReport {
    if config::check_storage_path(path).is_err() {
        return SecurityLoadReport {
            policy: SecurityPolicy::default(),
            blocked: true,
            warning: Some(Msg::SecurityStoreBlocked),
            exists_on_disk: true,
        };
    }
    let ciphertext = match read_bounded(path) {
        Ok(Some(data)) => data,
        Ok(None) => {
            return SecurityLoadReport {
                policy: SecurityPolicy::default(),
                blocked: true,
                warning: Some(Msg::SecurityStoreBlocked),
                exists_on_disk: true,
            };
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return SecurityLoadReport {
                policy: SecurityPolicy::default(),
                blocked: false,
                warning: None,
                exists_on_disk: false,
            };
        }
        Err(_) => {
            return SecurityLoadReport {
                policy: SecurityPolicy::default(),
                blocked: true,
                warning: Some(Msg::SecurityStoreBlocked),
                exists_on_disk: true,
            };
        }
    };
    let plaintext = match unprotect_bytes(&ciphertext) {
        Ok(bytes) => bytes,
        Err(msg) => {
            return SecurityLoadReport {
                policy: SecurityPolicy::default(),
                blocked: true,
                warning: Some(msg),
                exists_on_disk: true,
            };
        }
    };
    match decode_policy_json(plaintext) {
        Ok(policy) => SecurityLoadReport {
            policy,
            blocked: false,
            warning: None,
            exists_on_disk: true,
        },
        Err(msg) => SecurityLoadReport {
            policy: SecurityPolicy::default(),
            blocked: true,
            warning: Some(msg),
            exists_on_disk: true,
        },
    }
}

pub fn load_with_report() -> SecurityLoadReport {
    match config::app_dir() {
        Ok(dir) => load_from(&dir.join("security.dat")),
        Err(_) => SecurityLoadReport {
            policy: SecurityPolicy::default(),
            blocked: true,
            warning: Some(Msg::SecurityStoreBlocked),
            exists_on_disk: true,
        },
    }
}

fn save_to(dir: &Path, policy: &SecurityPolicy) -> Result<(), Msg> {
    if policy.schema_version > MAX_SECURITY_SCHEMA_VERSION {
        return Err(Msg::SecurityStoreSave);
    }
    let target = dir.join("security.dat");
    config::check_storage_path(&target).map_err(|_| Msg::SecurityStoreSave)?;
    fs::create_dir_all(dir).map_err(|_| Msg::SecurityStoreSave)?;
    config::check_storage_path(&target).map_err(|_| Msg::SecurityStoreSave)?;

    let mut clean = policy.clone();
    clean.schema_version = MAX_SECURITY_SCHEMA_VERSION;
    clean.sanitize();
    let mut plaintext = serde_json::to_vec(&clean).map_err(|_| Msg::SecurityStoreSave)?;
    let encrypted = protect_bytes(&plaintext);
    zeroize(&mut plaintext);
    let ciphertext = encrypted?;
    if ciphertext.len() as u64 > MAX_SECURITY_BYTES {
        return Err(Msg::SecurityStoreSave);
    }
    let tmp = dir.join(format!("security.{}.tmp", config::random_hex::<8>()?));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|_| Msg::SecurityStoreSave)?;
    let write_res = file.write_all(&ciphertext).and_then(|_| file.sync_all());
    drop(file);
    let wide = |p: &Path| {
        p.as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect::<Vec<u16>>()
    };
    let (src, dst) = (wide(&tmp), wide(&target));
    if write_res.is_err()
        || unsafe {
            MoveFileExW(
                src.as_ptr(),
                dst.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        } == 0
    {
        let _ = fs::remove_file(&tmp);
        return Err(Msg::SecurityStoreSave);
    }
    Ok(())
}

pub fn save(policy: &SecurityPolicy) -> Result<(), Msg> {
    let dir = config::app_dir().map_err(|_| Msg::SecurityStoreSave)?;
    save_to(&dir, policy)
}

fn reg_dword(subkey: &str, name: &str) -> Option<u32> {
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(subkey)
        .ok()
        .and_then(|key| key.get_value::<u32, _>(name).ok())
}

fn evaluate_host_posture(
    smb1_param: Option<u32>,
    mrxsmb10_start: Option<u32>,
    guest_param: Option<u32>,
    guest_policy: Option<u32>,
) -> HostSmbPosture {
    let smb1_enabled =
        smb1_param.is_some_and(|v| v != 0) || mrxsmb10_start.is_some_and(|start| start <= 3);
    // Windows GPO 정책 키가 존재하면 로컬 LanmanWorkstation 값보다 우선한다.
    let insecure_guest_auth = guest_policy.or(guest_param) == Some(1);
    HostSmbPosture {
        smb1_enabled,
        insecure_guest_auth,
    }
}

/// 관리자 권한 없이 HKLM 레지스트리에서 호스트 SMB 보안 위험 요소(SMBv1, 안전하지 않은 게스트 인증)를 점검한다.
pub fn inspect_host_smb_security() -> HostSmbPosture {
    let smb1_param = reg_dword(
        r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
        "SMB1",
    );
    let mrxsmb10_start = reg_dword(r"SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start");
    let guest_param = reg_dword(
        r"SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters",
        "AllowInsecureGuestAuth",
    );
    let guest_policy = reg_dword(
        r"SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation",
        "AllowInsecureGuestAuth",
    );
    evaluate_host_posture(smb1_param, mrxsmb10_start, guest_param, guest_policy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrip_and_tamper_fails_closed() {
        let dir = std::env::temp_dir().join(format!(
            "tm-sec-test-{}",
            config::random_hex::<16>().unwrap()
        ));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("security.dat");

        // 존재하지 않을 때는 정상 기본값으로 시작한다.
        let clean = load_from(&path);
        assert!(!clean.blocked && !clean.exists_on_disk);

        let policy = SecurityPolicy {
            schema_version: 1,
            blocked_peers: vec![PeerPolicyEntry {
                tailnet_id: "net-1".into(),
                peer_id: "peer-bad".into(),
                ip: "100.64.1.20".into(),
                name: "GuestPC".into(),
            }],
            inbound_restrict: true,
            inbound_allowed_peers: vec![
                PeerPolicyEntry {
                    tailnet_id: "net-1".into(),
                    peer_id: "peer-good".into(),
                    ip: "100.64.1.10".into(),
                    name: "Studio".into(),
                },
                // 차단 목록과 중복된 허용 항목은 저장 시 자동 제거되어야 한다.
                PeerPolicyEntry {
                    tailnet_id: "net-1".into(),
                    peer_id: "peer-bad".into(),
                    ip: "100.64.1.20".into(),
                    name: "GuestPC".into(),
                },
            ],
            applied_firewall_fingerprint: "v1|mode=restrict|allow=100.64.1.10|block=100.64.1.20"
                .into(),
            credentials: vec![CredMetaCfg {
                ip: "100.64.1.10".into(),
                tailnet_id: "net-1".into(),
                peer_id: "peer-good".into(),
                username: "Studio\\Alex".into(),
            }],
        };

        save_to(&dir, &policy).unwrap();
        let raw = fs::read(&path).unwrap();
        // 디스크의 파일은 평문 JSON이나 식별자를 노출하지 않아야 한다.
        assert!(!String::from_utf8_lossy(&raw).contains("peer-good"));
        assert!(!String::from_utf8_lossy(&raw).contains("Studio\\Alex"));

        let loaded = load_from(&path);
        assert!(!loaded.blocked && loaded.exists_on_disk);
        assert!(loaded.policy.is_blocked("net-1", "peer-bad"));
        assert!(!loaded.policy.is_inbound_allowed("net-1", "peer-bad"));
        assert!(loaded.policy.is_inbound_allowed("net-1", "peer-good"));
        assert_eq!(loaded.policy.inbound_allowed_peers.len(), 1);
        assert_eq!(loaded.policy.credentials.len(), 1);

        // 1바이트라도 변조되면 자동 초기화하지 않고 Fail-Closed 차단되어야 한다.
        let mut tampered = raw;
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        fs::write(&path, &tampered).unwrap();
        let failed = load_from(&path);
        assert!(failed.blocked && failed.warning == Some(Msg::SecurityStoreBlocked));

        // 미래 스키마 버전도 Fail-Closed 차단되어야 한다.
        let future = protect_bytes(br#"{"schemaVersion":99,"blockedPeers":[]}"#).unwrap();
        fs::write(&path, &future).unwrap();
        let future_report = load_from(&path);
        assert!(future_report.blocked);

        fs::remove_file(&path).unwrap();
        fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn firewall_plan_handles_reassigned_ips_and_block_precedence() {
        let mut policy = SecurityPolicy {
            schema_version: 1,
            blocked_peers: vec![
                PeerPolicyEntry {
                    tailnet_id: "net-1".into(),
                    peer_id: "p-bad".into(),
                    ip: "100.64.1.50".into(),
                    name: "Bad".into(),
                },
                PeerPolicyEntry {
                    tailnet_id: "net-1".into(),
                    peer_id: "p-offline-reassigned".into(),
                    ip: "100.64.1.10".into(), // 현재 p-good에 재할당된 IP
                    name: "OldBad".into(),
                },
                PeerPolicyEntry {
                    tailnet_id: "net-1".into(),
                    peer_id: "p-offline-unassigned".into(),
                    ip: "100.64.1.99".into(),
                    name: "OffBad".into(),
                },
            ],
            inbound_restrict: true,
            inbound_allowed_peers: vec![
                PeerPolicyEntry {
                    tailnet_id: "net-1".into(),
                    peer_id: "p-good".into(),
                    ip: "100.64.1.5".into(), // 과거 IP
                    name: "Good".into(),
                },
                PeerPolicyEntry {
                    tailnet_id: "net-1".into(),
                    peer_id: "p-bad".into(),
                    ip: "100.64.1.50".into(),
                    name: "Bad".into(),
                },
            ],
            ..Default::default()
        };
        policy.sanitize();
        let live = vec![
            ("p-good".into(), "100.64.1.10".into()),
            ("p-bad".into(), "100.64.1.51".into()),
        ];
        let plan = policy.firewall_plan("net-1", &live);
        assert_eq!(plan.allow_remote_ips, vec!["100.64.1.10"]);
        // p-bad는 최신 live IP(100.64.1.51)를 사용하고, p-good로 재할당된 100.64.1.10은 차단하지 않는다.
        assert_eq!(plan.block_remote_ips, vec!["100.64.1.51", "100.64.1.99"]);
        assert_eq!(
            plan.fingerprint(),
            "v1|mode=restrict|allow=100.64.1.10|block=100.64.1.51,100.64.1.99"
        );
    }

    #[test]
    fn firewall_plan_overflow_fails_closed_instead_of_silently_allowing() {
        let mut policy = SecurityPolicy::default();
        for i in 1..=66u32 {
            policy.blocked_peers.push(PeerPolicyEntry {
                tailnet_id: "net-1".into(),
                peer_id: format!("p-{i}"),
                ip: format!("100.64.2.{i}"),
                name: format!("Peer{i}"),
            });
        }
        let plan = policy.firewall_plan("net-1", &[]);
        assert!(plan.block_overflow);
        assert!(plan.inbound_restrict);
        assert!(plan.allow_remote_ips.is_empty());
        assert_eq!(plan.block_remote_ips.len(), MAX_FIREWALL_PEER_IPS);
        assert!(plan.fingerprint().contains("overflow=1"));
    }

    #[test]
    fn host_smb_posture_evaluates_smb1_and_guest_accurately() {
        assert_eq!(
            evaluate_host_posture(None, None, None, None),
            HostSmbPosture {
                smb1_enabled: false,
                insecure_guest_auth: false
            }
        );
        assert!(evaluate_host_posture(Some(1), Some(4), None, None).smb1_enabled);
        // 서버 SMB1=0이어도 클라이언트 드라이버(mrxsmb10)가 활성이면 경고해야 한다.
        assert!(evaluate_host_posture(Some(0), Some(2), None, None).smb1_enabled);
        assert!(!evaluate_host_posture(Some(0), Some(4), None, None).smb1_enabled);
        assert!(evaluate_host_posture(None, Some(3), None, None).smb1_enabled);
        assert!(!evaluate_host_posture(None, Some(4), None, None).smb1_enabled);
        assert!(evaluate_host_posture(None, None, Some(1), None).insecure_guest_auth);
        // GPO 정책(0)이 로컬 설정(1)보다 우선한다.
        assert!(!evaluate_host_posture(None, None, Some(1), Some(0)).insecure_guest_auth);
        assert!(evaluate_host_posture(None, None, Some(0), Some(1)).insecure_guest_auth);
    }
}
