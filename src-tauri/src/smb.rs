//! Windows 내장 SMB 를 다루는 보안 강화 Win32 래퍼.
//! 모든 원격 연결은 검증된 테일스케일 대역(`100.64.0.0/10`)에 대해서만 수행한다.

use crate::i18n::{self, tr, Msg};
use crate::validate;
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::ptr::{null, null_mut, write_volatile};
use std::sync::atomic::{compiler_fence, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::NetworkManagement::NetManagement::NetApiBufferFree;
use windows_sys::Win32::NetworkManagement::WNet::{
    WNetAddConnection2W, WNetCancelConnection2W, WNetGetConnectionW, NETRESOURCEW,
};
use windows_sys::Win32::Security::Credentials::{
    CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW,
};
use windows_sys::Win32::Security::{
    EqualSid, GetAce, GetSecurityDescriptorDacl, IsValidAcl, IsValidSecurityDescriptor, IsValidSid,
    ACCESS_ALLOWED_ACE, ACE_HEADER, PSECURITY_DESCRIPTOR, PSID,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetDiskFreeSpaceExW, GetLogicalDrives, NetShareEnum, SHARE_INFO_1, SHARE_INFO_2, SHARE_INFO_502,
};

const RESOURCETYPE_ANY: u32 = 0;
const RESOURCETYPE_DISK: u32 = 1;
const CRED_TYPE_DOMAIN_PASSWORD: u32 = 2;
const CRED_PERSIST_LOCAL_MACHINE: u32 = 2;
const ERROR_INVALID_PARAMETER: u32 = 87;
const PROBE_TIMEOUT: Duration = Duration::from_millis(600);
const MAX_PROBE_WORKERS: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareEnumResult {
    pub shares: Vec<String>,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalShareInfo {
    pub name: String,
    pub path: Option<String>,
    pub acl_verified: bool,
    pub read_only: Option<bool>,
    pub other_writers: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MappingState {
    Mapped(String),
    NotConnected,
    Error(u32),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredInfo {
    pub exists: bool,
    pub username: Option<String>,
    pub error: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnmountResult {
    Ok,
    NotConnected,
    OpenFiles,
    Error(u32),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClearCredResult {
    pub cred_deleted: bool,
    pub cred_not_found: bool,
    pub cred_error: Option<u32>,
    pub ipc_result: UnmountResult,
}

#[derive(serde::Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DriveLetterInfo {
    pub letter: String,
    /// "free" | "in_use_os" | "reserved_app"
    pub status: String,
    pub label: Option<String>,
}

const MAX_WIDE_LEN: usize = 32768;
const MAX_PAGES: usize = 20;
const MAX_SHARES: usize = 500;
const ERROR_MORE_DATA: u32 = 234;
const ERROR_NOT_FOUND: u32 = 1168;

fn w(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

struct SecretWide(Vec<u16>);
struct SecretBytes(Vec<u8>);
impl SecretWide {
    fn new(s: &str) -> Self {
        let mut secret = Self(Vec::with_capacity(s.encode_utf16().count() + 1));
        secret.0.extend(s.encode_utf16().chain(Some(0)));
        secret
    }
}
impl SecretBytes {
    fn new(s: &str) -> Self {
        let mut secret = Self(Vec::with_capacity(s.encode_utf16().count() * 2));
        secret.0.extend(s.encode_utf16().flat_map(u16::to_le_bytes));
        secret
    }
}
impl Drop for SecretWide {
    fn drop(&mut self) {
        for unit in &mut self.0 {
            unsafe { write_volatile(unit, 0) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}
impl Drop for SecretBytes {
    fn drop(&mut self) {
        for byte in &mut self.0 {
            unsafe { write_volatile(byte, 0) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}

struct NetApiBufGuard(*mut u8);
impl Drop for NetApiBufGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                NetApiBufferFree(self.0.cast::<c_void>());
            }
        }
    }
}

unsafe fn from_w(p: *const u16) -> Option<String> {
    if p.is_null() {
        return None;
    }
    for i in 0..MAX_WIDE_LEN {
        if *p.add(i) == 0 {
            return String::from_utf16(std::slice::from_raw_parts(p, i)).ok();
        }
    }
    None
}

fn opt_ptr(v: &Option<Vec<u16>>) -> *const u16 {
    v.as_ref().map(|x| x.as_ptr()).unwrap_or(null())
}

/// 상대 PC 의 SMB 포트(445)가 열려 있는지 확인한다 (테일스케일 IP 만 허용).
pub fn probe(ip: &str) -> bool {
    if !validate::is_tailscale_ip(ip) {
        return false;
    }
    let Ok(v4) = ip.parse::<Ipv4Addr>() else {
        return false;
    };
    let addr = SocketAddr::V4(SocketAddrV4::new(v4, 445));
    TcpStream::connect_timeout(&addr, PROBE_TIMEOUT).is_ok()
}

/// 여러 테일스케일 IP 의 445 포트를 스레드 폭주 없이(최대 8 워커) 병렬 확인한다.
pub fn probe_many(ips: &[String]) -> HashMap<String, bool> {
    let mut seen = HashSet::new();
    let mut unique: Vec<String> = Vec::new();
    for ip in ips {
        if validate::is_tailscale_ip(ip) && seen.insert(ip) {
            unique.push(ip.clone());
        }
    }
    if unique.is_empty() {
        return HashMap::new();
    }

    let workers = unique.len().min(MAX_PROBE_WORKERS);
    let idx = AtomicUsize::new(0);
    let out = Mutex::new(HashMap::with_capacity(unique.len()));

    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| loop {
                let i = idx.fetch_add(1, Ordering::Relaxed);
                if i >= unique.len() {
                    break;
                }
                let ip = &unique[i];
                let ok = probe(ip);
                if let Ok(mut map) = out.lock() {
                    map.insert(ip.clone(), ok);
                }
            });
        }
    });

    out.into_inner().unwrap_or_default()
}

// 일반적인 공유 허용 ACE만 해석한다. NTFS 권한이나 그룹 유효 권한을 추정하지 않는다.
// sd와 caller는 각각 NetApiBufGuard와 호출자 토큰 버퍼가 살아 있는 동안만 유효하다.
unsafe fn share_rights(sd: PSECURITY_DESCRIPTOR, caller: PSID) -> Option<(bool, bool)> {
    if sd.is_null() || IsValidSecurityDescriptor(sd) == 0 {
        return None;
    }
    let (mut present, mut acl, mut defaulted) = (0, null_mut(), 0);
    if GetSecurityDescriptorDacl(sd, &mut present, &mut acl, &mut defaulted) == 0
        || present == 0
        || acl.is_null()
        || IsValidAcl(acl) == 0
    {
        return None;
    }
    let mut read_only = None;
    let mut other_writers = false;
    for i in 0..u32::from((*acl).AceCount) {
        let mut ptr = null_mut();
        if GetAce(acl, i, &mut ptr) == 0 || ptr.is_null() {
            return None;
        }
        let header = &*ptr.cast::<ACE_HEADER>();
        if header.AceType != 0 || header.AceFlags != 0 || header.AceSize < 16 {
            return None;
        }
        let ace = ptr.cast::<ACCESS_ALLOWED_ACE>();
        let sid = std::ptr::addr_of_mut!((*ace).SidStart).cast::<c_void>();
        if IsValidSid(sid) == 0 {
            return None;
        }
        let read = match (*ace).Mask {
            0x1200a9 => true,
            0x1301bf | 0x1f01ff => false,
            _ => return None,
        };
        if EqualSid(sid, caller) != 0 {
            if read_only.replace(read).is_some() {
                return None;
            }
        } else {
            other_writers |= !read;
        }
    }
    Some((read_only?, other_writers))
}

fn enumerate(
    server: Option<&str>,
    level: u32,
    caller: Option<PSID>,
) -> Result<(Vec<LocalShareInfo>, bool), u32> {
    if server.is_some_and(|s| !validate::is_tailscale_ip(s)) {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let srv = server.map(|s| w(&format!(r"\\{s}")));
    let mut resume = 0;
    let mut records = Vec::new();
    let mut seen = HashSet::new();
    for _ in 0..MAX_PAGES {
        let (mut buf, mut read, mut total) = (null_mut(), 0, 0);
        let rc = unsafe {
            NetShareEnum(
                opt_ptr(&srv),
                level,
                &mut buf,
                65536,
                &mut read,
                &mut total,
                &mut resume,
            )
        };
        let _guard = NetApiBufGuard(buf);
        if rc != 0 && rc != ERROR_MORE_DATA {
            return Err(rc);
        }
        if read != 0 && buf.is_null() {
            return Err(13);
        }
        for i in 0..read as usize {
            let (kind, name, path, sd) = unsafe {
                if level == 502 {
                    let e = &*buf.cast::<SHARE_INFO_502>().add(i);
                    (
                        e.shi502_type,
                        e.shi502_netname,
                        e.shi502_path,
                        e.shi502_security_descriptor,
                    )
                } else if level == 2 {
                    let e = &*buf.cast::<SHARE_INFO_2>().add(i);
                    (e.shi2_type, e.shi2_netname, e.shi2_path, null_mut())
                } else {
                    let e = &*buf.cast::<SHARE_INFO_1>().add(i);
                    (e.shi1_type, e.shi1_netname, null_mut(), null_mut())
                }
            };
            if kind != 0 {
                continue;
            }
            let Some(name) = (unsafe { from_w(name) }) else {
                continue;
            };
            if !validate::is_valid_share_name(&name) || !seen.insert(validate::share_key(&name)) {
                continue;
            }
            let rights = caller.and_then(|user| unsafe { share_rights(sd, user) });
            records.push(LocalShareInfo {
                name,
                path: unsafe { from_w(path) }.filter(|s| !s.is_empty()),
                acl_verified: rights.is_some(),
                read_only: rights.map(|(ro, _)| ro),
                other_writers: rights.is_some_and(|(_, other)| other),
            });
            if records.len() == MAX_SHARES {
                return Ok((records, rc == ERROR_MORE_DATA || i + 1 < read as usize));
            }
        }
        if rc == 0 {
            return Ok((records, false));
        }
    }
    Ok((records, true))
}

pub fn list_shares_paged(server: Option<&str>) -> Result<ShareEnumResult, u32> {
    let (records, truncated) = enumerate(server, 1, None)?;
    let mut shares: Vec<_> = records.into_iter().map(|s| s.name).collect();
    shares.sort();
    Ok(ShareEnumResult { shares, truncated })
}

// 호환용 함수다. 새 호출부는 잘림 여부를 전달하는 list_shares_paged를 사용한다.
#[allow(dead_code)]
pub fn list_shares(server: Option<&str>) -> Result<Vec<String>, u32> {
    let result = list_shares_paged(server)?;
    if result.truncated {
        return Err(ERROR_MORE_DATA);
    }
    Ok(result.shares)
}

pub fn inspect_local_shares() -> Result<Vec<LocalShareInfo>, u32> {
    let (mut records, truncated) = match enumerate(None, 2, None) {
        Err(5) => enumerate(None, 1, None)?,
        result => result?,
    };
    // 이 계약에는 잘림 표시가 없으므로 불완전한 목록으로 기존 상태를 대체하지 않는다.
    if truncated {
        return Err(ERROR_MORE_DATA);
    }
    // 경로 조회가 허용된 경우 같은 이름·경로의 최신 ACL만 보충한다.
    if records.iter().any(|s| s.path.is_some()) {
        if let Ok(Ok((details, false))) =
            crate::sharing::with_caller_sid(|sid| enumerate(None, 502, Some(sid)))
        {
            let verified: HashMap<_, _> = details
                .into_iter()
                .filter(|s| s.acl_verified)
                .map(|s| (validate::share_key(&s.name), s))
                .collect();
            for record in &mut records {
                if let Some(acl) = verified
                    .get(&validate::share_key(&record.name))
                    .filter(|a| a.path.is_some() && a.path == record.path)
                {
                    record.acl_verified = true;
                    record.read_only = acl.read_only;
                    record.other_writers = acl.other_writers;
                }
            }
        }
    }
    records.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(records)
}

fn add_connection(
    kind: u32,
    local: Option<&str>,
    remote: &str,
    user: Option<&str>,
    pass: Option<&str>,
) -> Result<(), u32> {
    let mut nr: NETRESOURCEW = unsafe { std::mem::zeroed() };
    nr.dwType = kind;
    let mut l = local.map(w);
    let mut r = w(remote);
    nr.lpLocalName = l.as_mut().map(|v| v.as_mut_ptr()).unwrap_or(null_mut());
    nr.lpRemoteName = r.as_mut_ptr();
    let u = user.map(w);

    let secret = pass.map(SecretWide::new);
    let pw = secret.as_ref().map_or(null(), |s| s.0.as_ptr());
    let rc = unsafe { WNetAddConnection2W(&nr, pw, opt_ptr(&u), 0) };
    drop(secret);
    if rc == 0 {
        Ok(())
    } else {
        Err(rc)
    }
}

fn login_args(ip: &str, user: &str, pass: &str) -> Result<String, u32> {
    if !validate::is_tailscale_ip(ip) || validate::validate_password(pass).is_err() {
        return Err(ERROR_INVALID_PARAMETER);
    }
    validate::normalize_username(user).ok_or(2202)
}

pub fn connect_session(ip: &str, user: &str, pass: &str) -> Result<(), u32> {
    let user = login_args(ip, user, pass)?;
    let ipc = format!(r"\\{ip}\IPC$");
    add_connection(RESOURCETYPE_ANY, None, &ipc, Some(&user), Some(pass))
}

pub fn save_credential(ip: &str, user: &str, pass: &str) -> Result<(), u32> {
    let user = login_args(ip, user, pass)?;
    let mut target = w(ip);
    let mut user_w = w(&user);
    let mut blob = SecretBytes::new(pass);
    let mut cred: CREDENTIALW = unsafe { std::mem::zeroed() };
    cred.Type = CRED_TYPE_DOMAIN_PASSWORD;
    cred.TargetName = target.as_mut_ptr();
    cred.CredentialBlobSize = blob.0.len() as u32;
    cred.CredentialBlob = if blob.0.is_empty() {
        null_mut()
    } else {
        blob.0.as_mut_ptr()
    };
    cred.Persist = CRED_PERSIST_LOCAL_MACHINE;
    cred.UserName = user_w.as_mut_ptr();
    if unsafe { CredWriteW(&cred, 0) } == 0 {
        Err(unsafe { GetLastError() })
    } else {
        Ok(())
    }
}

struct CredGuard(*mut CREDENTIALW);
impl Drop for CredGuard {
    fn drop(&mut self) {
        unsafe { CredFree(self.0.cast::<c_void>()) };
    }
}

fn credential_failure(code: u32) -> CredInfo {
    CredInfo {
        exists: false,
        username: None,
        error: (code != ERROR_NOT_FOUND).then_some(code),
    }
}

pub fn read_credential_info(ip: &str) -> CredInfo {
    if !validate::is_tailscale_ip(ip) {
        return credential_failure(ERROR_INVALID_PARAMETER);
    }
    let target = w(ip);
    let info = read_credential_once(&target);
    // Retry transient sharing, lock and retry errors once within the observation budget.
    if matches!(info.error, Some(32 | 33 | 1237)) {
        std::thread::sleep(std::time::Duration::from_millis(25));
        return read_credential_once(&target);
    }
    info
}

fn read_credential_once(target: &[u16]) -> CredInfo {
    let mut ptr = null_mut();
    if unsafe { CredReadW(target.as_ptr(), CRED_TYPE_DOMAIN_PASSWORD, 0, &mut ptr) } == 0 {
        let e = unsafe { GetLastError() };
        return credential_failure(e);
    }
    if ptr.is_null() {
        return credential_failure(13);
    }
    let guard = CredGuard(ptr);
    let username = unsafe { from_w((*ptr).UserName) };
    drop(guard);
    CredInfo {
        exists: true,
        username,
        error: None,
    }
}

#[allow(dead_code)]
pub fn has_credential(ip: &str) -> bool {
    read_credential_info(ip).exists
}

/// Request a non-forced IPC$ disconnect after a peer identity mismatch.
pub fn disconnect_ipc_nonforce(ip: &str) -> UnmountResult {
    if !validate::is_tailscale_ip(ip) {
        return UnmountResult::Error(ERROR_INVALID_PARAMETER);
    }
    unmount_unc(&format!(r"\\{ip}\IPC$"), false)
}

pub fn clear_credential(ip: &str, force_ipc: bool) -> ClearCredResult {
    if !validate::is_tailscale_ip(ip) {
        return ClearCredResult {
            cred_deleted: false,
            cred_not_found: false,
            cred_error: Some(ERROR_INVALID_PARAMETER),
            ipc_result: UnmountResult::Error(ERROR_INVALID_PARAMETER),
        };
    }
    let target = w(ip);
    let cred_deleted = unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_DOMAIN_PASSWORD, 0) } != 0;
    let error = (!cred_deleted).then(|| unsafe { GetLastError() });
    ClearCredResult {
        cred_deleted,
        cred_not_found: error == Some(ERROR_NOT_FOUND),
        cred_error: error.filter(|e| *e != ERROR_NOT_FOUND),
        ipc_result: unmount_unc(&format!(r"\\{ip}\IPC$"), force_ipc),
    }
}

pub fn mount(letter: &str, ip: &str, share: &str) -> Result<(), u32> {
    let Some(l) = validate::normalize_drive_letter(letter) else {
        return Err(ERROR_INVALID_PARAMETER);
    };
    if !validate::is_tailscale_ip(ip) || !validate::is_valid_share_name(share) {
        return Err(ERROR_INVALID_PARAMETER);
    }
    // OS의 현재 점유 및 일시 단절된 영구 매핑을 연결 직전에 다시 확인한다.
    if letter_in_use(&l)? {
        return Err(85);
    }
    let unc = format!(r"\\{ip}\{share}");
    add_connection(RESOURCETYPE_DISK, Some(&format!("{l}:")), &unc, None, None)
}

fn cancel_result(rc: u32) -> UnmountResult {
    match rc {
        0 => UnmountResult::Ok,
        2250 => UnmountResult::NotConnected,
        2401 | 2404 => UnmountResult::OpenFiles,
        e => UnmountResult::Error(e),
    }
}

fn cancel(name: &str, force: bool) -> UnmountResult {
    let n = w(name);
    cancel_result(unsafe { WNetCancelConnection2W(n.as_ptr(), 0, if force { 1 } else { 0 }) })
}

pub fn unmount(letter: &str, force: bool) -> UnmountResult {
    match validate::normalize_drive_letter(letter) {
        Some(l) => cancel(&format!("{l}:"), force),
        None => UnmountResult::Error(ERROR_INVALID_PARAMETER),
    }
}

pub fn unmount_unc(unc: &str, force: bool) -> UnmountResult {
    if let Some((ip, name)) = unc.strip_prefix(r"\\").and_then(|p| p.split_once('\\')) {
        if validate::is_tailscale_ip(ip)
            && (name.eq_ignore_ascii_case("IPC$") || validate::is_valid_share_name(name))
        {
            return cancel(unc, force);
        }
    }
    UnmountResult::Error(ERROR_INVALID_PARAMETER)
}

fn mapping_detail(letter: &str) -> MappingState {
    let Some(l) = validate::normalize_drive_letter(letter) else {
        return MappingState::Error(ERROR_INVALID_PARAMETER);
    };
    let local = w(&format!("{l}:"));
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    let mut rc = unsafe { WNetGetConnectionW(local.as_ptr(), buf.as_mut_ptr(), &mut len) };
    if rc == ERROR_MORE_DATA && (1..=8192).contains(&len) {
        buf.resize(len as usize, 0);
        rc = unsafe { WNetGetConnectionW(local.as_ptr(), buf.as_mut_ptr(), &mut len) };
    }
    match rc {
        0 => buf
            .iter()
            .position(|u| *u == 0)
            .and_then(|n| String::from_utf16(&buf[..n]).ok())
            .filter(|s| !s.is_empty())
            .map(MappingState::Mapped)
            .unwrap_or(MappingState::Error(13)),
        2250 => MappingState::NotConnected,
        e => MappingState::Error(e),
    }
}

pub fn current_remote_state(letter: &str) -> MappingState {
    match mapping_detail(letter) {
        MappingState::Error(1201) => MappingState::NotConnected,
        state => state,
    }
}

pub fn current_remote(letter: &str) -> Option<String> {
    match current_remote_state(letter) {
        MappingState::Mapped(path) => Some(path),
        _ => None,
    }
}

pub fn logical_drives_mask() -> Result<u32, u32> {
    let mask = unsafe { GetLogicalDrives() };
    if mask == 0 {
        Err(unsafe { GetLastError() })
    } else {
        Ok(mask)
    }
}

fn occupied(mask: u32, c: char) -> bool {
    mask & (1u32 << (c as u32 - 'A' as u32)) != 0
}

fn mapping_reserved(state: MappingState) -> Result<bool, u32> {
    match state {
        MappingState::NotConnected => Ok(false),
        MappingState::Mapped(_) | MappingState::Error(1201) => Ok(true),
        MappingState::Error(code) => Err(code),
    }
}

fn letter_reserved(mask: u32, letter: &str) -> Result<bool, u32> {
    if occupied(mask, letter.as_bytes()[0] as char) {
        return Ok(true);
    }
    mapping_reserved(mapping_detail(letter))
}

pub fn letter_in_use(letter: &str) -> Result<bool, u32> {
    let l = validate::normalize_drive_letter(letter).ok_or(ERROR_INVALID_PARAMETER)?;
    letter_reserved(logical_drives_mask()?, &l)
}

fn drive_error(code: u32) -> String {
    i18n::windows_error(Msg::DriveUsage, code)
}

pub fn free_letter(reserved: &[String]) -> Result<Option<String>, String> {
    let mask = logical_drives_mask().map_err(drive_error)?;
    for c in ('D'..='Z').rev() {
        let letter = c.to_string();
        if !reserved.iter().any(|s| s.eq_ignore_ascii_case(&letter))
            && !letter_reserved(mask, &letter).map_err(drive_error)?
        {
            return Ok(Some(letter));
        }
    }
    Ok(None)
}

pub fn list_drive_letters(
    reserved: &HashMap<String, String>,
) -> Result<Vec<DriveLetterInfo>, String> {
    let mask = logical_drives_mask().map_err(drive_error)?;
    ('D'..='Z')
        .map(|c| {
            let letter = c.to_string();
            let label = reserved.get(&letter).cloned();
            let status = if letter_reserved(mask, &letter).map_err(drive_error)? {
                "in_use_os"
            } else if label.is_some() {
                "reserved_app"
            } else {
                "free"
            };
            Ok(DriveLetterInfo {
                letter,
                status: status.into(),
                label,
            })
        })
        .collect()
}

pub fn is_auth_lockout_or_fatal(code: u32) -> bool {
    matches!(
        code,
        5 | 86 | 1219 | 1272 | 1326 | 1327 | 1328 | 1330 | 1331 | 1385 | 1909 | 2202 | 2242
    )
}

/// (전체, 사용 가능) 바이트
pub fn disk_space(letter: &str) -> Option<(u64, u64)> {
    let l = validate::normalize_drive_letter(letter)?;
    let root = w(&format!(r"{l}:\"));
    let (mut avail, mut total, mut free) = (0u64, 0u64, 0u64);
    let ok = unsafe { GetDiskFreeSpaceExW(root.as_ptr(), &mut avail, &mut total, &mut free) };
    (ok != 0).then_some((total, avail))
}

/// 로그인이 필요하다는 뜻의 오류인지
pub fn needs_auth(code: u32) -> bool {
    matches!(
        code,
        5 | 86 | 1272 | 1326 | 1327 | 1328 | 1330 | 1331 | 1385 | 1909 | 2202 | 2242
    )
}

pub fn err_text(code: u32) -> String {
    let msg = match code {
        5 => tr(Msg::AccessDenied),
        53 | 51 | 64 | 1231 | 1232 => tr(Msg::PeerMissing),
        58 => tr(Msg::SmbResponse),
        67 => tr(Msg::MissingShare),
        85 => tr(Msg::LetterInUse),
        86 | 1326 => tr(Msg::BadCredentials),
        87 => tr(Msg::InvalidRequest),
        1219 => tr(Msg::Conflict),
        1272 => tr(Msg::GuestBlocked),
        1327 | 1328 | 1330 | 1331 | 1909 | 2242 => tr(Msg::AccountRestricted),
        1385 => tr(Msg::NetworkLogin),
        2202 => tr(Msg::BadUsername),
        _ => return i18n::windows_error(Msg::ConnectFailed, code),
    };
    msg.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_checked_before_network_io() {
        assert_eq!(
            login_args("100.64.0.1", " user ", " a ").as_deref(),
            Ok("user")
        );
        assert_eq!(connect_session("100.64.0.1", "a", "bad\0pass"), Err(87));
        assert_eq!(
            save_credential("100.64.0.1", "a", &"😀".repeat(129)),
            Err(87)
        );
        assert_eq!(read_credential_info("127.0.0.1").error, Some(87));
        assert_eq!(SecretWide::new(" a ").0.as_slice(), [32, 97, 32, 0]);
        assert_eq!(SecretBytes::new(" a ").0.as_slice(), [32, 0, 97, 0, 32, 0]);
    }

    #[test]
    fn ipc_disconnect_rejects_invalid_targets_before_io() {
        for ip in [
            "",
            "localhost",
            "127.0.0.1",
            "100.100.100.100",
            r"100.64.0.10\other",
        ] {
            assert_eq!(
                disconnect_ipc_nonforce(ip),
                UnmountResult::Error(ERROR_INVALID_PARAMETER)
            );
        }
    }

    #[test]
    fn cancellation_and_auth_states() {
        assert_eq!(cancel_result(0), UnmountResult::Ok);
        assert_eq!(cancel_result(2250), UnmountResult::NotConnected);
        for e in [2401, 2404] {
            assert_eq!(cancel_result(e), UnmountResult::OpenFiles);
        }
        assert_eq!(cancel_result(5), UnmountResult::Error(5));
        assert_eq!(unmount_unc(r"\\host\IPC$", false), UnmountResult::Error(87));
        assert_eq!(current_remote_state("C"), MappingState::Error(87));
        assert!(is_auth_lockout_or_fatal(1219));
        assert!(is_auth_lockout_or_fatal(1328));
        assert!(!is_auth_lockout_or_fatal(53));
        assert!(occupied(1 << 25, 'Z'));
        assert!(!occupied(1 << 25, 'D'));
    }

    #[test]
    fn disconnected_letters_and_credential_errors_are_distinct() {
        assert_eq!(mapping_reserved(MappingState::NotConnected), Ok(false));
        assert_eq!(mapping_reserved(MappingState::Error(1201)), Ok(true));
        assert_eq!(mapping_reserved(MappingState::Error(5)), Err(5));
        assert_eq!(credential_failure(1168).error, None);
        assert_eq!(credential_failure(5).error, Some(5));
    }

    #[test]
    fn bounded_utf16_conversion() {
        let buf = vec![65u16; MAX_WIDE_LEN];
        assert_eq!(unsafe { from_w(buf.as_ptr()) }, None);
        assert_eq!(unsafe { from_w(null()) }, None);
    }
}
