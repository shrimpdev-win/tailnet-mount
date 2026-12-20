//! 테일넷 상태 확인과 주소·피어 식별자 추출.
use crate::i18n::Msg;
use crate::validate;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::io::{self, Read};
use std::net::Ipv6Addr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::{Component, Path, PathBuf, Prefix};
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{GENERIC_READ, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Cryptography::{
    szOID_COMMON_NAME, szOID_ORGANIZATION_NAME, CertGetNameStringW, CERT_CONTEXT,
    CERT_NAME_ATTR_TYPE,
};
use windows_sys::Win32::Security::WinTrust::{
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrustEx,
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT,
    WTD_REVOKE_WHOLECHAIN, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetDriveTypeW, GetFileInformationByHandle, GetFinalPathNameByHandleW,
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, OPEN_EXISTING,
};
use winreg::{
    enums::{HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_WOW64_32KEY, KEY_WOW64_64KEY},
    RegKey,
};

pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const STATUS_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_STDOUT_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Node {
    #[serde(rename = "ID", default)]
    id: String,
    #[serde(default)]
    public_key: String,
    #[serde(default)]
    host_name: String,
    #[serde(rename = "DNSName", default)]
    dns_name: String,
    #[serde(rename = "TailscaleIPs")]
    ips: Option<Vec<String>>,
    #[serde(rename = "OS", default)]
    os: String,
    #[serde(default)]
    online: bool,
    #[serde(default)]
    expired: bool,
    #[serde(default)]
    key_expiry: Option<String>,
    #[serde(default)]
    sharee_node: bool,
    #[serde(default)]
    tailnet_name: Option<String>,
}

#[derive(Deserialize)]
struct Network {
    #[serde(rename = "StableID", default)]
    stable_id: String,
    #[serde(rename = "Name", default)]
    name: String,
    #[serde(rename = "MagicDNSSuffix", default)]
    suffix: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Status {
    backend_state: String,
    #[serde(rename = "Self")]
    self_node: Option<Node>,
    current_tailnet: Option<Network>,
    peer: Option<HashMap<String, Node>>,
}

#[derive(Clone, Debug)]
pub struct Peer {
    pub id: String,
    pub name: String,
    pub ip: Option<String>,
    pub ipv6: Option<String>,
    pub os: String,
    pub online: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TsError {
    Missing,
    AccessDenied,
    NeedsLogin,
    Stopped(Msg),
    Timeout,
    ParseError,
}

#[derive(Clone, Debug)]
pub struct Tailnet {
    pub tailnet_id: String,
    pub self_name: String,
    pub self_ip: Option<String>,
    pub peers: Vec<Peer>,
}

fn local_path(path: &Path) -> bool {
    if !path.is_absolute() || validate::is_unc_or_device_path(path) {
        return false;
    }
    let Some(Component::Prefix(pre)) = path.components().next() else {
        return false;
    };
    let Prefix::Disk(letter) = pre.kind() else {
        return false;
    };
    let root = [letter as u16, b':' as u16, b'\\' as u16, 0];
    // DRIVE_FIXED만 허용해 매핑된 네트워크 드라이브도 제외한다.
    unsafe { GetDriveTypeW(root.as_ptr()) == 3 }
}

fn install_dirs() -> Vec<PathBuf> {
    // Resolve ProgramFiles, ProgramFiles(x86) and ProgramW6432 from machine
    // settings, never from process-controlled environment variables or PATH.
    let machine = RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut dirs = Vec::new();
    for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
        if let Ok(key) = machine.open_subkey_with_flags(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion",
            KEY_QUERY_VALUE | view,
        ) {
            for name in [
                "ProgramFilesDir",
                "ProgramFilesDir (x86)",
                "ProgramW6432Dir",
            ] {
                if let Ok(root) = key.get_value::<OsString, _>(name) {
                    dirs.push(PathBuf::from(root).join("Tailscale"));
                }
            }
        }
    }
    dirs.push(PathBuf::from(r"C:\Program Files\Tailscale"));
    // The 32-bit registry view includes the WOW6432Node installation.
    for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
        if let Ok(key) =
            machine.open_subkey_with_flags(r"SOFTWARE\Tailscale IPN", KEY_QUERY_VALUE | view)
        {
            for name in ["InstallDir", "InstallLocation"] {
                if let Ok(dir) = key.get_value::<OsString, _>(name) {
                    dirs.push(PathBuf::from(dir));
                }
            }
        }
    }
    dirs
}

fn has_dot_segment(path: &Path) -> bool {
    path.as_os_str()
        .to_string_lossy()
        .split(['\\', '/'])
        .any(|seg| matches!(seg, "." | ".."))
}

fn trusted_binary(
    dir: &Path,
    bin: &Path,
    mut inspect: impl FnMut(&Path) -> io::Result<(bool, bool, u32)>,
) -> io::Result<bool> {
    if !local_path(dir)
        || !local_path(bin)
        || has_dot_segment(dir)
        || has_dot_segment(bin)
        || dir
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Ok(false);
    }
    // Inspect each parent before touching its children, including the executable.
    let parts: Vec<_> = bin.ancestors().collect();
    for path in parts.into_iter().rev() {
        let (is_dir, is_file, attrs) = inspect(path)?;
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || !(if path == bin { is_file } else { is_dir })
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn is_tailscale_publisher(name: Option<&str>) -> bool {
    matches!(
        name,
        Some("Tailscale Inc." | "Tailscale Inc" | "Tailscale, Inc.")
    )
}

unsafe fn cert_attr_name(cert: *const CERT_CONTEXT, oid: *const u8) -> Option<String> {
    let mut buf = [0u16; 256];
    let n = CertGetNameStringW(
        cert,
        CERT_NAME_ATTR_TYPE,
        0,
        oid.cast(),
        buf.as_mut_ptr(),
        buf.len() as u32,
    ) as usize;
    (n > 1 && n < buf.len())
        .then(|| String::from_utf16(&buf[..n - 1]).ok())
        .flatten()
}

const CERT_E_REVOCATION_FAILURE: i32 = 0x800B_010Eu32 as i32;
const CRYPT_E_REVOCATION_OFFLINE: i32 = 0x8009_2013u32 as i32;

fn verify_trust_once(
    path: &Path,
    handle: windows_sys::Win32::Foundation::HANDLE,
    cache_only: bool,
) -> (i32, bool) {
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut file: WINTRUST_FILE_INFO = unsafe { std::mem::zeroed() };
    file.cbStruct = std::mem::size_of::<WINTRUST_FILE_INFO>() as u32;
    file.pcwszFilePath = wide.as_ptr();
    file.hFile = handle;

    let mut trust: WINTRUST_DATA = unsafe { std::mem::zeroed() };
    trust.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
    trust.dwUIChoice = WTD_UI_NONE;
    trust.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
    trust.dwUnionChoice = WTD_CHOICE_FILE;
    trust.Anonymous = WINTRUST_DATA_0 { pFile: &mut file };
    trust.dwStateAction = WTD_STATEACTION_VERIFY;
    trust.dwProvFlags = WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT
        | if cache_only {
            WTD_CACHE_ONLY_URL_RETRIEVAL
        } else {
            0
        };

    let mut policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // Verify and close operate on the same WINTRUST_DATA; signer pointers stay
    // inside this block and are never dereferenced after WTD_STATEACTION_CLOSE.
    unsafe {
        let status = WinVerifyTrustEx(INVALID_HANDLE_VALUE, &mut policy, &mut trust);
        let verified = if status == 0 {
            let data = WTHelperProvDataFromStateData(trust.hWVTStateData);
            let signer = if data.is_null() {
                null_mut()
            } else {
                WTHelperGetProvSignerFromChain(data, 0, 0, 0)
            };
            if !signer.is_null() && (*signer).csCertChain > 0 && !(*signer).pasCertChain.is_null() {
                let cert = (*(*signer).pasCertChain).pCert;
                if cert.is_null() {
                    false
                } else {
                    let cn = cert_attr_name(cert, szOID_COMMON_NAME);
                    let org = cert_attr_name(cert, szOID_ORGANIZATION_NAME);
                    is_tailscale_publisher(cn.as_deref()) && is_tailscale_publisher(org.as_deref())
                }
            } else {
                false
            }
        } else {
            false
        };
        trust.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrustEx(INVALID_HANDLE_VALUE, &mut policy, &mut trust);
        (status, verified)
    }
}

fn signed_by_tailscale_handle(path: &Path, handle: windows_sys::Win32::Foundation::HANDLE) -> bool {
    let (status, verified) = verify_trust_once(path, handle, true);
    if verified {
        return true;
    }
    // On a cold CRL cache, retry revocation lookup online once; never retry CERT_E_REVOKED.
    if matches!(
        status,
        CERT_E_REVOCATION_FAILURE | CRYPT_E_REVOCATION_OFFLINE
    ) {
        return verify_trust_once(path, handle, false).1;
    }
    false
}

fn open_verified_binary(dir: &Path, bin: &Path) -> io::Result<Option<OwnedHandle>> {
    if !trusted_binary(dir, bin, |path| {
        let m = std::fs::symlink_metadata(path)?;
        Ok((m.is_dir(), m.is_file(), m.file_attributes()))
    })? {
        return Ok(None);
    }
    let wide: Vec<u16> = bin.as_os_str().encode_wide().chain(Some(0)).collect();
    // Hold FILE_SHARE_READ only so no writer/deleter can replace the binary between
    // WinVerifyTrustEx and Command::spawn.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(handle.as_raw_handle(), &mut info) } == 0
        || info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return Ok(None);
    }
    let mut buf = vec![0u16; 32768];
    let n = unsafe {
        GetFinalPathNameByHandleW(
            handle.as_raw_handle(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            0,
        )
    } as usize;
    if n == 0 || n >= buf.len() {
        return Ok(None);
    }
    let Ok(final_path) = String::from_utf16(&buf[..n]) else {
        return Ok(None);
    };
    let Some(clean_final) = final_path.strip_prefix(r"\\?\") else {
        return Ok(None);
    };
    let Some(bin_str) = bin.to_str() else {
        return Ok(None);
    };
    if !clean_final.eq_ignore_ascii_case(bin_str) {
        return Ok(None);
    }
    if !signed_by_tailscale_handle(bin, handle.as_raw_handle()) {
        return Ok(None);
    }
    Ok(Some(handle))
}

fn exe() -> Result<(PathBuf, OwnedHandle), TsError> {
    find_exe_with(install_dirs(), open_verified_binary)
}

fn find_exe_with<T>(
    dirs: impl IntoIterator<Item = PathBuf>,
    mut check: impl FnMut(&Path, &Path) -> io::Result<Option<T>>,
) -> Result<(PathBuf, T), TsError> {
    let mut saw_access_denied = false;
    for dir in dirs {
        let bin = dir.join("tailscale.exe");
        match check(&dir, &bin) {
            Ok(Some(guard)) => return Ok((bin, guard)),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                saw_access_denied = true;
            }
            _ => {}
        }
    }
    if saw_access_denied {
        Err(TsError::AccessDenied)
    } else {
        Err(TsError::Missing)
    }
}

#[cfg(test)]
fn find_exe(
    dirs: impl IntoIterator<Item = PathBuf>,
    mut check: impl FnMut(&Path, &Path) -> io::Result<bool>,
) -> Result<PathBuf, TsError> {
    find_exe_with(dirs, |dir, bin| Ok(check(dir, bin)?.then_some(()))).map(|(bin, ())| bin)
}

fn display_name(n: &Node) -> String {
    let first = n.dns_name.split('.').next().unwrap_or_default();
    let raw = if first.is_empty() {
        &n.host_name
    } else {
        first
    };
    raw.chars().filter(|c| !c.is_control()).take(64).collect()
}

fn ipv4(n: &Node) -> Option<String> {
    n.ips
        .as_ref()?
        .iter()
        .find(|ip| validate::is_tailscale_ip(ip))
        .cloned()
}

fn ipv6(n: &Node) -> Option<String> {
    n.ips
        .as_ref()?
        .iter()
        .filter_map(|ip| ip.parse::<Ipv6Addr>().ok())
        .find(|addr| addr.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0])
        .map(|addr| addr.to_string())
}

fn parse_digits(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(bytes).ok()?.parse().ok()
}

fn days_in_month(year: i32, month: u32) -> u32 {
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    }
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Returns `Ok(None)` for Go's zero time (key expiry disabled) and `Ok(Some(unix))` otherwise.
fn parse_rfc3339_key_expiry(raw: &str) -> Result<Option<i64>, ()> {
    let s = raw.trim();
    let b = s.as_bytes();
    if b.len() < 20
        || !b.is_ascii()
        || b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return Err(());
    }
    let year = parse_digits(&b[0..4]).ok_or(())? as i32;
    let month = parse_digits(&b[5..7]).ok_or(())?;
    let day = parse_digits(&b[8..10]).ok_or(())?;
    let hour = parse_digits(&b[11..13]).ok_or(())?;
    let min = parse_digits(&b[14..16]).ok_or(())?;
    let sec = parse_digits(&b[17..19]).ok_or(())?;
    if year < 1
        || !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || min > 59
        || sec > 60
    {
        return Err(());
    }
    let mut rest = &b[19..];
    let mut frac_all_zero = true;
    if let Some(after_dot) = rest.strip_prefix(b".") {
        let frac_len = after_dot.iter().take_while(|c| c.is_ascii_digit()).count();
        if frac_len == 0 {
            return Err(());
        }
        frac_all_zero = after_dot[..frac_len].iter().all(|&c| c == b'0');
        rest = &after_dot[frac_len..];
    }
    let (offset, zero_tz) = match rest {
        [b'Z' | b'z'] => (0i64, true),
        [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] => {
            let oh = parse_digits(&[*h1, *h2]).ok_or(())?;
            let om = parse_digits(&[*m1, *m2]).ok_or(())?;
            if oh > 23 || om > 59 {
                return Err(());
            }
            let total = i64::from(oh) * 3600 + i64::from(om) * 60;
            if *sign == b'+' {
                (total, total == 0)
            } else {
                (-total, false)
            }
        }
        _ => return Err(()),
    };
    if year == 1
        && month == 1
        && day == 1
        && hour == 0
        && min == 0
        && sec == 0
        && frac_all_zero
        && zero_tz
    {
        return Ok(None);
    }
    let days = days_from_civil(i64::from(year), month, day);
    let secs = days
        .checked_mul(86_400)
        .and_then(|v| {
            v.checked_add(i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec.min(59)))
        })
        .and_then(|v| v.checked_sub(offset))
        .ok_or(())?;
    Ok(Some(secs))
}

fn is_key_expired(node: &Node, now_unix: i64) -> bool {
    if node.expired {
        return true;
    }
    let Some(raw) = node
        .key_expiry
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    match parse_rfc3339_key_expiry(raw) {
        Ok(None) => false,
        Ok(Some(expiry)) => expiry <= now_unix,
        Err(()) => true,
    }
}

fn strip_single_dot(s: &str) -> &str {
    let trimmed = s.trim();
    trimmed.strip_suffix('.').unwrap_or(trimmed)
}

fn dns_domain(dns: &str) -> Option<&str> {
    let stripped = strip_single_dot(dns);
    if stripped.ends_with('.') {
        return None;
    }
    stripped
        .split_once('.')
        .filter(|(host, domain)| !host.is_empty() && !domain.is_empty())
        .map(|(_, domain)| domain)
}

fn same_tailnet_domain(dns: &str, suffix: &str) -> bool {
    let suffix = strip_single_dot(suffix);
    !suffix.is_empty()
        && !suffix.ends_with('.')
        && dns_domain(dns).is_some_and(|domain| domain.eq_ignore_ascii_case(suffix))
}

fn all_node_ips(n: &Node) -> HashSet<String> {
    let mut out = HashSet::new();
    let Some(ips) = n.ips.as_ref() else {
        return out;
    };
    for raw in ips {
        if validate::is_tailscale_ip(raw) {
            out.insert(raw.clone());
        } else if let Ok(addr) = raw.parse::<Ipv6Addr>() {
            if addr.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0] {
                out.insert(addr.to_string());
            }
        }
    }
    out
}

fn parse_status(bytes: &[u8]) -> Result<Tailnet, TsError> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .ok_or(TsError::ParseError)?;
    parse_status_at(bytes, now_unix)
}

fn parse_status_at(bytes: &[u8], now_unix: i64) -> Result<Tailnet, TsError> {
    let st: Status = serde_json::from_slice(bytes).map_err(|_| TsError::ParseError)?;
    match st.backend_state.as_str() {
        "Running" => {}
        "NeedsLogin" | "NeedsMachineAuth" => return Err(TsError::NeedsLogin),
        "Starting" => return Err(TsError::Stopped(Msg::Starting)),
        "Stopped" | "NoState" => return Err(TsError::Stopped(Msg::Stopped)),
        _ => return Err(TsError::ParseError),
    }
    let local = st.self_node.as_ref().ok_or(TsError::ParseError)?;
    if is_key_expired(local, now_unix) {
        return Err(TsError::NeedsLogin);
    }
    let net = st.current_tailnet.ok_or(TsError::ParseError)?;
    let expected_name = strip_single_dot(&net.name).to_owned();
    let expected_suffix = if !net.suffix.trim().is_empty() {
        strip_single_dot(&net.suffix).to_owned()
    } else {
        dns_domain(&local.dns_name).unwrap_or_default().to_owned()
    };
    let tailnet_id = [net.stable_id, net.name, net.suffix]
        .into_iter()
        .map(|s| s.trim().to_owned())
        .find(|s| !s.is_empty())
        .ok_or(TsError::ParseError)?;
    let mut self_ids = HashSet::new();
    for raw in [&local.id, &local.public_key] {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            self_ids.insert(trimmed.to_owned());
        }
    }
    let self_ips = all_node_ips(local);
    let raw_peers = st.peer.unwrap_or_default();
    // Pre-count all peer IDs and Tailscale IPs across every raw peer (including
    // filtered sharee/expired entries) so no IP or identity collision can survive.
    let mut ip_counts: HashMap<String, usize> = HashMap::new();
    let mut id_counts: HashMap<String, usize> = HashMap::new();
    for (key, n) in &raw_peers {
        for addr in all_node_ips(n) {
            *ip_counts.entry(addr).or_default() += 1;
        }
        if let Some(id) = [&n.id, &n.public_key, key]
            .into_iter()
            .find(|s| !s.trim().is_empty())
        {
            *id_counts.entry(id.clone()).or_default() += 1;
        }
    }
    let mut peers: Vec<_> = raw_peers
        .into_iter()
        .filter_map(|(key, n)| {
            if matches!(
                n.os.trim().to_ascii_lowercase().as_str(),
                "ios" | "android" | "tvos"
            ) || n.sharee_node
                || is_key_expired(&n, now_unix)
            {
                return None;
            }
            if let Some(raw_net) = n
                .tailnet_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let peer_net = strip_single_dot(raw_net);
                if peer_net.is_empty()
                    || expected_name.is_empty()
                    || !peer_net.eq_ignore_ascii_case(&expected_name)
                {
                    return None;
                }
            }
            if !n.dns_name.trim().is_empty()
                && !expected_suffix.is_empty()
                && !same_tailnet_domain(&n.dns_name, &expected_suffix)
            {
                return None;
            }
            let peer_ips = all_node_ips(&n);
            if peer_ips.is_empty() || !peer_ips.is_disjoint(&self_ips) {
                return None;
            }
            if peer_ips
                .iter()
                .any(|addr| ip_counts.get(addr).copied().unwrap_or(0) != 1)
            {
                return None;
            }
            let ip = ipv4(&n);
            let v6 = ipv6(&n);
            if ip.is_none() && v6.is_none() {
                return None;
            }
            if [&n.id, &n.public_key, &key]
                .into_iter()
                .any(|raw| !raw.trim().is_empty() && self_ids.contains(raw.trim()))
            {
                return None;
            }
            let name = display_name(&n);
            let id = [n.id, n.public_key, key]
                .into_iter()
                .find(|s| !s.trim().is_empty())?;
            if id.trim() != id
                || id.chars().any(char::is_control)
                || self_ids.contains(&id)
                || id_counts.get(&id).copied() != Some(1)
            {
                return None;
            }
            Some(Peer {
                id,
                name,
                ip,
                ipv6: v6,
                os: n.os,
                online: n.online,
            })
        })
        .collect();
    peers.sort_by(|a, b| {
        b.online
            .cmp(&a.online)
            .then(a.name.cmp(&b.name))
            .then(a.id.cmp(&b.id))
    });
    Ok(Tailnet {
        tailnet_id,
        self_name: st.self_node.as_ref().map(display_name).unwrap_or_default(),
        self_ip: st.self_node.as_ref().and_then(ipv4),
        peers,
    })
}

fn receive<T>(rx: &mpsc::Receiver<T>, deadline: Instant) -> Result<T, TsError> {
    let left = deadline
        .checked_duration_since(Instant::now())
        .ok_or(TsError::Timeout)?;
    rx.recv_timeout(left).map_err(|e| match e {
        mpsc::RecvTimeoutError::Timeout => TsError::Timeout,
        mpsc::RecvTimeoutError::Disconnected => TsError::ParseError,
    })
}

fn read_output(output: impl Read) -> Result<Vec<u8>, TsError> {
    let mut buf = Vec::with_capacity(8192);
    output
        .take(MAX_STDOUT_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| TsError::ParseError)?;
    if buf.len() as u64 > MAX_STDOUT_BYTES {
        return Err(TsError::ParseError);
    }
    Ok(buf)
}

fn run_status_json(
    bin: &Path,
    _handle_lock: &OwnedHandle,
    flight: &Arc<Flight>,
) -> Result<Vec<u8>, TsError> {
    let deadline = flight.deadline;
    if Instant::now() >= deadline {
        return Err(TsError::Timeout);
    }
    let mut child = Command::new(bin)
        .args(["status", "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| match e.kind() {
            io::ErrorKind::PermissionDenied => TsError::AccessDenied,
            io::ErrorKind::NotFound => TsError::Missing,
            _ => TsError::Stopped(Msg::StartFailed),
        })?;
    let result = (|| {
        let output = child.stdout.take().ok_or(TsError::ParseError)?;
        let (tx, rx) = mpsc::channel();
        flight.reading.store(true, Ordering::Release);
        let guard = ReaderGuard(Arc::clone(flight));
        std::thread::Builder::new()
            .spawn(move || {
                let _reader = guard;
                let _ = tx.send(read_output(output));
            })
            .map_err(|_| TsError::ParseError)?;
        let mut data = None;
        loop {
            let left = deadline
                .checked_duration_since(Instant::now())
                .ok_or(TsError::Timeout)?;
            if data.is_none() {
                match rx.try_recv() {
                    Ok(v) => data = Some(v?),
                    Err(mpsc::TryRecvError::Disconnected) => return Err(TsError::ParseError),
                    Err(mpsc::TryRecvError::Empty) => {}
                }
            }
            if let Some(exit) = child.try_wait().map_err(|_| TsError::ParseError)? {
                let bytes = match data {
                    Some(v) => v,
                    None => receive(&rx, deadline)??,
                };
                if !exit.success() {
                    return Err(TsError::Stopped(Msg::ServiceResponse));
                }
                return Ok(bytes);
            }
            std::thread::sleep(left.min(Duration::from_millis(25)));
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

type StatusResult = Result<Tailnet, TsError>;

struct Flight {
    deadline: Instant,
    result: Mutex<Option<StatusResult>>,
    ready: Condvar,
    reading: AtomicBool,
}
struct ReaderGuard(Arc<Flight>);
impl Drop for ReaderGuard {
    fn drop(&mut self) {
        self.0.reading.store(false, Ordering::Release);
    }
}

impl Flight {
    // Keep a timed-out slot occupied until both the child and its output reader have exited.
    fn acquire(slot: &Mutex<Option<Arc<Self>>>) -> (Arc<Self>, bool) {
        let mut active = slot.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(previous) = active.as_ref() {
            if previous
                .result
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_none()
                || previous.reading.load(Ordering::Acquire)
            {
                return (Arc::clone(previous), false);
            }
        }
        let next = Arc::new(Self {
            deadline: Instant::now() + STATUS_TIMEOUT,
            result: Mutex::default(),
            ready: Condvar::new(),
            reading: AtomicBool::new(false),
        });
        *active = Some(Arc::clone(&next));
        (next, true)
    }

    fn finish(&self, result: StatusResult) {
        let mut out = self.result.lock().unwrap_or_else(|e| e.into_inner());
        *out = Some(if Instant::now() >= self.deadline {
            Err(TsError::Timeout)
        } else {
            result
        });
        self.ready.notify_all();
    }

    fn wait(&self) -> StatusResult {
        let out = self.result.lock().unwrap_or_else(|e| e.into_inner());
        let (out, _) = self
            .ready
            .wait_timeout_while(
                out,
                self.deadline.saturating_duration_since(Instant::now()),
                |o| o.is_none(),
            )
            .unwrap_or_else(|e| e.into_inner());
        if Instant::now() >= self.deadline {
            return Err(TsError::Timeout);
        }
        out.clone().unwrap_or(Err(TsError::Timeout))
    }
}

pub fn status() -> StatusResult {
    static ACTIVE: Mutex<Option<Arc<Flight>>> = Mutex::new(None);
    let (flight, launch) = Flight::acquire(&ACTIVE);
    if launch {
        let job = Arc::clone(&flight);
        let started = std::thread::Builder::new().spawn(move || {
            let result = std::panic::catch_unwind(|| {
                exe()
                    .and_then(|(bin, lock)| run_status_json(&bin, &lock, &job))
                    .and_then(|bytes| parse_status(&bytes))
            })
            .unwrap_or(Err(TsError::ParseError));
            job.finish(result);
        });
        if started.is_err() {
            flight.finish(Err(TsError::ParseError));
        }
    }
    flight.wait()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_candidates_are_machine_installations_only() {
        let dirs = install_dirs();
        assert!(dirs.contains(&PathBuf::from(r"C:\Program Files\Tailscale")));
        assert!(!dirs.contains(&std::env::temp_dir().join("tm-untrusted-path-only")));
        for dir in [
            r".\Tailscale",
            r"\\server\share",
            r"C:\Program Files\..\temp",
            r"C:\Program Files\.\Tailscale",
        ] {
            let path = Path::new(dir);
            assert!(
                !trusted_binary(path, &path.join("tailscale.exe"), |_| panic!(
                    "invalid path reached disk"
                ))
                .unwrap()
            );
        }
    }

    #[test]
    fn cli_access_denied_is_reported_only_after_exhausting_candidates() {
        let denied = PathBuf::from(r"C:\Denied");
        let missing = PathBuf::from(r"C:\Missing");
        let valid = PathBuf::from(r"D:\Tailscale");
        let dirs = [denied.clone(), missing.clone(), valid.clone()];
        let check = |dir: &Path, _: &Path| {
            if dir == denied {
                Err(io::ErrorKind::PermissionDenied.into())
            } else if dir == missing {
                Err(io::ErrorKind::NotFound.into())
            } else {
                Ok(dir == valid)
            }
        };
        assert_eq!(find_exe(dirs, check), Ok(valid.join("tailscale.exe")));
        assert_eq!(
            find_exe([denied.clone(), missing.clone()], check),
            Err(TsError::AccessDenied)
        );
        assert_eq!(find_exe([missing.clone()], check), Err(TsError::Missing));
    }

    #[test]
    fn cli_rejects_reparse_points_on_ancestors_and_file() {
        let dir = Path::new(r"C:\Program Files\Tailscale");
        let bin = dir.join("tailscale.exe");
        for link in [None, dir.parent(), Some(dir), Some(bin.as_path())] {
            let accepted = trusted_binary(dir, &bin, |path| {
                let attrs = if Some(path) == link {
                    FILE_ATTRIBUTE_REPARSE_POINT
                } else {
                    0
                };
                Ok((path != bin, path == bin, attrs))
            })
            .unwrap();
            assert_eq!(accepted, link.is_none());
        }
    }

    #[test]
    fn pending_reader_retains_one_slot_after_timeout() {
        let slot = Mutex::new(None);
        let (flight, launch) = Flight::acquire(&slot);
        assert!(launch);
        assert!(!Flight::acquire(&slot).1);
        flight.reading.store(true, Ordering::Release);
        let guard = ReaderGuard(flight.clone());
        flight.finish(Err(TsError::Timeout));
        for _ in 0..100 {
            let (same, launch) = Flight::acquire(&slot);
            assert!(!launch && Arc::ptr_eq(&flight, &same));
            assert_eq!(same.wait().unwrap_err(), TsError::Timeout);
        }
        drop(guard);
        assert!(Flight::acquire(&slot).1);
    }

    #[test]
    fn distinguishes_backend_states() {
        for state in ["NeedsLogin", "NeedsMachineAuth"] {
            let json = serde_json::json!({"BackendState":state});
            assert_eq!(
                parse_status(json.to_string().as_bytes()).unwrap_err(),
                TsError::NeedsLogin
            );
        }
        assert!(matches!(
            parse_status(br#"{"BackendState":"Stopped"}"#),
            Err(TsError::Stopped(_))
        ));
        assert_eq!(parse_status(b"{}").unwrap_err(), TsError::ParseError);
        assert_eq!(
            parse_status(br#"{"BackendState":"Running"}"#).unwrap_err(),
            TsError::ParseError
        );
    }

    #[test]
    fn preserves_identity_and_ipv6_only_peer() {
        let t=parse_status(br#"{"BackendState":"Running","CurrentTailnet":{"Name":"demo","MagicDNSSuffix":"demo.ts.net"},
            "Self":{"TailscaleIPs":["100.64.1.2"]},
            "Peer":{"a":{"ID":"id-a","PublicKey":"key-a","DNSName":"nas.demo.ts.net.","Online":true,
                "TailscaleIPs":["100.64.1.3","fd7a:115c:a1e0::3"]},
                "b":{"PublicKey":"key-b","TailscaleIPs":["fd7a:115c:a1e0::4"]},
                "c":{"TailscaleIPs":["2001:db8::1"]}}}"#).unwrap();
        assert_eq!(t.tailnet_id, "demo");
        assert_eq!(t.self_ip.as_deref(), Some("100.64.1.2"));
        assert_eq!(t.peers.len(), 2);
        assert_eq!(t.peers[0].id, "id-a");
        assert_eq!(t.peers[0].name, "nas");
        assert_eq!(t.peers[1].id, "key-b");
        assert_eq!(t.peers[1].ip, None);
        assert_eq!(t.peers[1].ipv6.as_deref(), Some("fd7a:115c:a1e0::4"));
    }

    #[test]
    fn output_limit_is_inclusive() {
        assert!(read_output(io::repeat(0).take(MAX_STDOUT_BYTES)).is_ok());
        assert_eq!(read_output(io::repeat(0)).unwrap_err(), TsError::ParseError);
    }

    #[test]
    fn rfc3339_key_expiry_handles_zero_time_offsets_and_invalid_dates() {
        assert_eq!(parse_rfc3339_key_expiry("0001-01-01T00:00:00Z"), Ok(None));
        assert_eq!(
            parse_rfc3339_key_expiry("0001-01-01T00:00:00.000Z"),
            Ok(None)
        );
        assert_eq!(
            parse_rfc3339_key_expiry("0001-01-01T00:00:00+00:00"),
            Ok(None)
        );
        // Non-zero fractional seconds or negative zero offset must not bypass expiry checks.
        assert!(matches!(
            parse_rfc3339_key_expiry("0001-01-01T00:00:00.500Z"),
            Ok(Some(_))
        ));
        assert!(matches!(
            parse_rfc3339_key_expiry("0001-01-01T00:00:00-00:00"),
            Ok(Some(_))
        ));
        assert_eq!(
            parse_rfc3339_key_expiry("1970-01-01T00:00:00Z"),
            Ok(Some(0))
        );
        assert_eq!(
            parse_rfc3339_key_expiry("1970-01-01T09:00:00+09:00"),
            Ok(Some(0))
        );
        assert_eq!(
            parse_rfc3339_key_expiry("2024-02-29T12:34:56.789Z"),
            Ok(Some(1_709_210_096))
        );
        for bad in [
            "",
            "bad",
            "2025-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T00:00:00.Z",
            "2026-01-01T00:00:00",
            "2026-01-01T00:00:00+25:00",
        ] {
            assert!(parse_rfc3339_key_expiry(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn rejects_sharee_expired_foreign_and_colliding_peers_but_allows_disabled_expiry() {
        let now = 1_800_000_000;
        let json = serde_json::json!({
            "BackendState": "Running",
            "CurrentTailnet": {"Name": "demo", "MagicDNSSuffix": "demo.ts.net"},
            "Self": {
                "ID": "self-id",
                "PublicKey": "nodekey:self",
                "DNSName": "host.demo.ts.net.",
                "TailscaleIPs": ["100.64.1.2", "100.64.1.3"],
                "KeyExpiry": "2030-01-01T00:00:00Z"
            },
            "Peer": {
                "ok-future": {
                    "ID": "peer-ok",
                    "DNSName": "pc.demo.ts.net.",
                    "Online": true,
                    "TailscaleIPs": ["100.64.1.10"],
                    "KeyExpiry": "2030-01-01T00:00:00Z"
                },
                "ok-nas-no-expiry": {
                    "ID": "peer-nas",
                    "DNSName": "nas.demo.ts.net.",
                    "Online": true,
                    "TailscaleIPs": ["100.64.1.11"],
                    "KeyExpiry": "0001-01-01T00:00:00Z"
                },
                "bad-sharee": {
                    "ID": "peer-sharee",
                    "DNSName": "guest.demo.ts.net.",
                    "Online": true,
                    "ShareeNode": true,
                    "TailscaleIPs": ["100.64.1.12", "100.64.1.99"]
                },
                "bad-collides-with-sharee-ip": {
                    "ID": "peer-ip-hit",
                    "DNSName": "hit.demo.ts.net.",
                    "Online": true,
                    "TailscaleIPs": ["100.64.1.99"]
                },
                "bad-expired-flag": {
                    "ID": "peer-expired",
                    "DNSName": "old.demo.ts.net.",
                    "Online": true,
                    "Expired": true,
                    "TailscaleIPs": ["100.64.1.13"]
                },
                "bad-expired-time": {
                    "ID": "peer-past",
                    "DNSName": "past.demo.ts.net.",
                    "Online": true,
                    "KeyExpiry": "2020-01-01T00:00:00Z",
                    "TailscaleIPs": ["100.64.1.14"]
                },
                "bad-corrupt-time": {
                    "ID": "peer-corrupt",
                    "DNSName": "corrupt.demo.ts.net.",
                    "Online": true,
                    "KeyExpiry": "not-a-date",
                    "TailscaleIPs": ["100.64.1.15"]
                },
                "bad-domain": {
                    "ID": "peer-domain",
                    "DNSName": "other.foreign.ts.net.",
                    "Online": true,
                    "TailscaleIPs": ["100.64.1.16"]
                },
                "bad-double-dot": {
                    "ID": "peer-dots",
                    "DNSName": "dots.demo.ts.net..",
                    "Online": true,
                    "TailscaleIPs": ["100.64.1.25"]
                },
                "bad-tailnet-name": {
                    "ID": "peer-net",
                    "DNSName": "x.demo.ts.net.",
                    "TailnetName": "other-tailnet",
                    "Online": true,
                    "TailscaleIPs": ["100.64.1.17"]
                },
                "bad-self-ip": {
                    "ID": "peer-self-ip",
                    "DNSName": "spoof.demo.ts.net.",
                    "Online": true,
                    "TailscaleIPs": ["100.64.1.2"]
                },
                "bad-self-secondary-ip": {
                    "ID": "peer-self-ip2",
                    "DNSName": "spoof-sec.demo.ts.net.",
                    "Online": true,
                    "TailscaleIPs": ["100.64.1.21", "100.64.1.3"]
                },
                "bad-self-id": {
                    "ID": "self-id",
                    "DNSName": "spoof2.demo.ts.net.",
                    "Online": true,
                    "TailscaleIPs": ["100.64.1.18"]
                },
                "bad-self-pubkey": {
                    "ID": "peer-pubkey-spoof",
                    "PublicKey": "nodekey:self",
                    "DNSName": "spoof3.demo.ts.net.",
                    "Online": true,
                    "TailscaleIPs": ["100.64.1.22"]
                },
                "dup-a": {
                    "ID": "dup-id",
                    "DNSName": "a.demo.ts.net.",
                    "Online": true,
                    "TailscaleIPs": ["100.64.1.19"]
                },
                "dup-b": {
                    "ID": "dup-id",
                    "DNSName": "b.demo.ts.net.",
                    "Online": true,
                    "TailscaleIPs": ["100.64.1.20"]
                },
                "dup-v6-a": {
                    "ID": "v6-a",
                    "DNSName": "v6a.demo.ts.net.",
                    "Online": true,
                    "TailscaleIPs": ["fd7a:115c:a1e0::77"]
                },
                "dup-v6-b": {
                    "ID": "v6-b",
                    "DNSName": "v6b.demo.ts.net.",
                    "Online": true,
                    "TailscaleIPs": ["fd7a:115c:a1e0::77"]
                }
            }
        });
        let parsed = parse_status_at(json.to_string().as_bytes(), now).unwrap();
        let ids: Vec<_> = parsed.peers.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, ["peer-nas", "peer-ok"]);

        // Empty CurrentTailnet.Name must still fail-closed on a peer with TailnetName set.
        let empty_name = serde_json::json!({
            "BackendState": "Running",
            "CurrentTailnet": {"StableID": "T123", "Name": "", "MagicDNSSuffix": "demo.ts.net"},
            "Self": {"ID": "self-id", "TailscaleIPs": ["100.64.1.2"]},
            "Peer": {
                "foreign": {
                    "ID": "peer-foreign",
                    "TailnetName": "evil-net",
                    "DNSName": "x.demo.ts.net.",
                    "Online": true,
                    "TailscaleIPs": ["100.64.1.40"]
                }
            }
        });
        assert!(parse_status_at(empty_name.to_string().as_bytes(), now)
            .unwrap()
            .peers
            .is_empty());

        let mut expired_self = json.clone();
        expired_self["Self"]["Expired"] = serde_json::json!(true);
        assert_eq!(
            parse_status_at(expired_self.to_string().as_bytes(), now).unwrap_err(),
            TsError::NeedsLogin
        );
    }

    #[test]
    fn authenticode_rejects_non_tailscale_binaries() {
        let cmd = validate::system_exe(r"System32\cmd.exe");
        assert!(open_verified_binary(cmd.parent().unwrap(), &cmd)
            .unwrap()
            .is_none());
        let ts = Path::new(r"C:\Program Files\Tailscale\tailscale.exe");
        if ts.is_file() {
            assert!(open_verified_binary(ts.parent().unwrap(), ts)
                .unwrap()
                .is_some());
        }
    }
}
