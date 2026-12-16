//! 네트워크 주소, 계정, 공유명 및 로컬 폴더 검증.

use crate::i18n::{tr, Msg};
use std::net::Ipv4Addr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetDriveTypeW, GetFileInformationByHandle, GetFinalPathNameByHandleW,
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::SystemInformation::GetWindowsDirectoryW;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderIdentity {
    pub canonical_path: PathBuf,
    pub volume_serial: u32,
    pub file_index_high: u32,
    pub file_index_low: u32,
}

pub const INVALID_SHARE_CHARS: &str = r#"\/[]:|<>+=;,?*""#;

/// Only accept device addresses in the Tailscale CGNAT range.
pub fn is_tailscale_ip(ip: &str) -> bool {
    // 공백이나 포트, 슬래시 등이 섞인 문자열은 즉시 거부
    if ip.is_empty() || ip.bytes().any(|b| !b.is_ascii_digit() && b != b'.') {
        return false;
    }
    let Ok(addr) = ip.parse::<Ipv4Addr>() else {
        return false;
    };
    let o = addr.octets();
    if o[0] != 100 || !(64..=127).contains(&o[1]) {
        return false;
    }
    // https://tailscale.com/docs/reference/reserved-ip-addresses
    !matches!(
        o,
        [100, 64, 0, 0]
            | [100, 127, 255, 255]
            | [100, 100, 0 | 100, _]
            | [100, 115, 92 | 93, _]
            | [100, 101, 102, 103]
    )
}

pub fn share_key(name: &str) -> String {
    name.to_lowercase()
}

pub(crate) fn invalid_share_char(c: char) -> bool {
    c.is_control()
        || INVALID_SHARE_CHARS.contains(c)
        || matches!(
            c,
            '\u{2018}'..='\u{201f}' | '\u{02bc}' | '\u{ff07}' | '\u{ff02}'
        )
}

pub fn is_valid_share_name(name: &str) -> bool {
    if name.is_empty()
        || name.trim() != name
        || name.encode_utf16().count() > 80
        || name.ends_with(['$', '.'])
        || name.chars().any(invalid_share_char)
    {
        return false;
    }
    let base = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_ascii_uppercase();
    !matches!(
        base.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) && !["COM", "LPT"].iter().any(|prefix| {
        base.strip_prefix(*prefix).is_some_and(|n| {
            matches!(
                n,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
    })
}

pub fn normalize_drive_letter(letter: &str) -> Option<String> {
    if letter.len() != 1 {
        return None;
    }
    let c = letter.as_bytes()[0].to_ascii_uppercase();
    if (b'D'..=b'Z').contains(&c) {
        Some((c as char).to_string())
    } else {
        None
    }
}

pub fn normalize_username(user: &str) -> Option<String> {
    let t = user.trim();
    (!t.is_empty() && t.encode_utf16().count() <= 256 && !user.chars().any(char::is_control))
        .then(|| t.to_owned())
}

// 기존 호출 계약을 유지한다. 새 호출부는 정규화된 값을 직접 사용한다.
#[allow(dead_code)]
pub fn is_valid_username(user: &str) -> bool {
    normalize_username(user).is_some()
}

pub fn validate_password(pass: &str) -> Result<(), String> {
    if pass.contains('\0') {
        return Err(tr(Msg::NullPassword).into());
    }
    if pass.encode_utf16().take(257).count() * 2 > 512 {
        return Err(tr(Msg::LongPassword).into());
    }
    Ok(())
}

pub fn system_exe(rel_under_sysroot: &str) -> PathBuf {
    let mut buf = [0u16; 1024];
    let len = unsafe { GetWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let root = buf
        .get(..len)
        .filter(|_| len != 0 && len < buf.len())
        .and_then(|w| String::from_utf16(w).ok())
        .map(PathBuf::from)
        .filter(|path| path.is_absolute() && !is_unc_or_device_path(path))
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let rel = Path::new(rel_under_sysroot);
    if rel.as_os_str().is_empty()
        || rel_under_sysroot.contains([':', '\0'])
        || rel.components().any(|c| !matches!(c, Component::Normal(_)))
    {
        return root;
    }
    root.join(rel)
}

pub fn is_unc_or_device_path(raw: &Path) -> bool {
    let mut units = raw.as_os_str().encode_wide();
    matches!((units.next(), units.next()), (Some(47 | 92), Some(47 | 92)))
        || matches!(raw.components().next(), Some(Component::Prefix(p)) if !matches!(p.kind(), Prefix::Disk(_)))
        || raw.starts_with(r"\??\")
}

pub(crate) fn local_drive(path: &Path) -> bool {
    if is_unc_or_device_path(path) || !path.is_absolute() {
        return false;
    }
    let Some(Component::Prefix(pre)) = path.components().next() else {
        return false;
    };
    let Prefix::Disk(letter) = pre.kind() else {
        return false;
    };
    let root = [letter as u16, b':' as u16, b'\\' as u16, 0];
    matches!(unsafe { GetDriveTypeW(root.as_ptr()) }, 2 | 3)
}

fn norm_win_path(p: &Path) -> String {
    let s = p.to_string_lossy().replace('/', "\\");
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    stripped.trim_end_matches('\\').to_lowercase()
}

fn is_same_or_child(target: &str, base: &str) -> bool {
    if base.is_empty() {
        return false;
    }
    target == base
        || (target.len() > base.len()
            && target.starts_with(base)
            && target.as_bytes()[base.len()] == b'\\')
}

/// 정규화된 로컬 폴더 경로가 공유해도 안전한 위치인지 검사한다 (단위 테스트 가능 순수 함수).
pub fn check_safe_share_path(clean: &Path, env_dirs: &[(&str, bool)]) -> Result<(), String> {
    if !clean.is_absolute() || is_unc_or_device_path(clean) {
        return Err(tr(Msg::AbsolutePath).into());
    }
    let mut has_prefix = false;
    let mut normal_parts: Vec<String> = Vec::new();

    for comp in clean.components() {
        match comp {
            Component::Prefix(_) => has_prefix = true,
            Component::RootDir => {}
            Component::Normal(s) => normal_parts.push(s.to_string_lossy().to_lowercase()),
            Component::CurDir | Component::ParentDir => {
                return Err(tr(Msg::RelativePath).into());
            }
        }
    }

    if !has_prefix || normal_parts.is_empty() {
        return Err(tr(Msg::DriveRoot).into());
    }

    // 민감 컴포넌트(.ssh, AppData, 휴지통, 시스템 볼륨 등) 포함 시 차단
    let first = normal_parts[0].as_str();
    if matches!(
        first,
        "windows"
            | "program files"
            | "program files (x86)"
            | "programdata"
            | "$recycle.bin"
            | "system volume information"
            | "recovery"
            | "perflogs"
    ) {
        return Err(tr(Msg::SystemFolder).into());
    }

    // C:\Users 루트 자체 또는 C:\Users\<계정> 최상위 폴더 자체는 차단 (하위 폴더인 Documents, Desktop\공유 등은 허용)
    if first == "users" && normal_parts.len() <= 2 {
        return Err(tr(Msg::ProfileRoot).into());
    }

    for part in &normal_parts {
        if matches!(
            part.as_str(),
            "appdata" | ".docker" | ".azure" | ".ssh" | ".gnupg" | ".aws" | ".kube" | "ntuser.dat"
        ) {
            return Err(tr(Msg::SensitiveFolder).into());
        }
    }

    let target = norm_win_path(clean);
    for &(dir_str, block_children) in env_dirs {
        let base = dir_str.trim_end_matches('\\').to_lowercase();
        if base.is_empty() {
            continue;
        }
        if block_children {
            if is_same_or_child(&target, &base) {
                return Err(tr(Msg::ProtectedFolder).into());
            }
        } else if target == base {
            return Err(tr(Msg::ProfileRoot).into());
        }
    }

    Ok(())
}

fn check_components(path: &Path) -> Result<(), String> {
    use std::os::windows::fs::MetadataExt;
    // 원격 대상으로 이어질 수 있는 재분석 지점은 해석하기 전에 거부한다.
    let mut current = PathBuf::new();
    for part in path.components() {
        current.push(part.as_os_str());
        match part {
            Component::Normal(name) => {
                let s = name.to_str().ok_or(tr(Msg::BadDir))?;
                if s.contains([':', '\0']) || s.ends_with(['.', ' ']) {
                    return Err(tr(Msg::BadDir).into());
                }
                let attrs = std::fs::symlink_metadata(&current)
                    .map_err(|_| tr(Msg::BadDir))?
                    .file_attributes();
                if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                    return Err(tr(Msg::LinkedFolder).into());
                }
            }
            Component::ParentDir | Component::CurDir => return Err(tr(Msg::BadDir).into()),
            _ => {}
        }
    }
    Ok(())
}

pub fn validate_share_path(raw: &Path) -> Result<PathBuf, String> {
    if is_unc_or_device_path(raw) || !local_drive(raw) {
        return Err(tr(Msg::LocalOnly).into());
    }
    check_components(raw)?;
    let canon = std::fs::canonicalize(raw).map_err(|_| tr(Msg::BadDir))?;
    let text = canon.to_str().ok_or(tr(Msg::BadDir))?;
    let clean = PathBuf::from(text.strip_prefix(r"\\?\").ok_or(tr(Msg::BadDir))?);
    if !local_drive(&clean) || !clean.is_dir() {
        return Err(tr(Msg::BadDir).into());
    }

    let sys_root = std::env::var("SystemRoot").unwrap_or_default();
    let prog_files = std::env::var("ProgramFiles").unwrap_or_default();
    let prog_x86 = std::env::var("ProgramFiles(x86)").unwrap_or_default();
    let prog_data = std::env::var("ProgramData").unwrap_or_default();
    let appdata = std::env::var("APPDATA").unwrap_or_default();
    let local_appdata = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let user_profile = std::env::var("USERPROFILE").unwrap_or_default();

    let env_rules: [(&str, bool); 7] = [
        (&sys_root, true),
        (&prog_files, true),
        (&prog_x86, true),
        (&prog_data, true),
        (&appdata, true),
        (&local_appdata, true),
        (&user_profile, false), // 프로필 루트 자체만 차단, 안전한 하위 폴더는 허용
    ];

    check_safe_share_path(&clean, &env_rules)?;
    Ok(clean)
}

pub fn inspect_folder_identity(raw: &Path) -> Result<FolderIdentity, String> {
    let canonical_path = validate_share_path(raw)?;
    let wide: Vec<_> = canonical_path
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();
    let file = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if file == INVALID_HANDLE_VALUE {
        return Err(tr(Msg::BadDir).into());
    }
    // OwnedHandle이 모든 반환 경로에서 CloseHandle을 호출한다.
    let handle = unsafe { OwnedHandle::from_raw_handle(file) };
    identity_from_handle(&handle, canonical_path)
}

pub(crate) fn identity_from_handle(
    handle: &impl AsRawHandle,
    canonical_path: PathBuf,
) -> Result<FolderIdentity, String> {
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(handle.as_raw_handle(), &mut info) } == 0
        || info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)
            != FILE_ATTRIBUTE_DIRECTORY
    {
        return Err(tr(Msg::BadDir).into());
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
    if n == 0
        || n >= buf.len()
        || String::from_utf16(&buf[..n]).map_err(|_| tr(Msg::BadDir))?
            != format!(r"\\?\{}", canonical_path.to_str().ok_or(tr(Msg::BadDir))?)
    {
        return Err(tr(Msg::BadDir).into());
    }
    Ok(FolderIdentity {
        canonical_path,
        volume_serial: info.dwVolumeSerialNumber,
        file_index_high: info.nFileIndexHigh,
        file_index_low: info.nFileIndexLow,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tailscale_ip_validation() {
        assert!(is_tailscale_ip("100.64.0.1"));
        assert!(is_tailscale_ip("100.64.10.10"));
        assert!(!is_tailscale_ip("100.100.100.100"));
        assert!(is_tailscale_ip("100.127.255.254"));

        // 대역 밖 또는 특수 주소 차단
        assert!(!is_tailscale_ip("100.64.0.0"));
        assert!(!is_tailscale_ip("100.127.255.255"));
        assert!(!is_tailscale_ip("100.63.255.255"));
        assert!(!is_tailscale_ip("100.128.0.1"));
        assert!(!is_tailscale_ip("10.0.0.1"));
        assert!(!is_tailscale_ip("198.51.100.1"));
        assert!(!is_tailscale_ip("8.8.8.8"));
        assert!(!is_tailscale_ip("127.0.0.1"));
        assert!(!is_tailscale_ip("evil.example.com"));
        assert!(!is_tailscale_ip(r"\\100.64.10.10"));
        assert!(!is_tailscale_ip("100.64.10.10:445"));
    }

    #[test]
    fn reserved_device_ranges_exclude_only_the_documented_blocks() {
        for ip in [
            "100.100.0.0",
            "100.100.0.255",
            "100.100.100.0",
            "100.100.100.255",
            "100.115.92.0",
            "100.115.93.255",
            "100.101.102.103",
        ] {
            assert!(!is_tailscale_ip(ip), "{ip}");
        }
        for ip in [
            "100.64.0.10",
            "100.64.10.10",
            "100.100.1.0",
            "100.100.99.255",
            "100.100.101.0",
            "100.115.91.255",
            "100.115.94.0",
            "100.101.102.104",
        ] {
            assert!(is_tailscale_ip(ip), "{ip}");
        }
    }

    #[test]
    fn share_name_validation() {
        assert!(is_valid_share_name("share"));
        assert!(is_valid_share_name("공유폴더_2026"));
        assert!(is_valid_share_name("Media Files"));

        assert!(!is_valid_share_name(""));
        assert!(!is_valid_share_name(" share"));
        assert!(!is_valid_share_name("C$"));
        assert!(!is_valid_share_name("ADMIN$"));
        assert!(!is_valid_share_name("IPC$"));
        assert!(!is_valid_share_name(".."));
        assert!(!is_valid_share_name(r"foo\bar"));
        assert!(!is_valid_share_name("foo/bar"));
        assert!(!is_valid_share_name("foo:bar"));
        assert!(!is_valid_share_name("bad\0name"));
    }

    #[test]
    fn drive_letter_validation() {
        assert_eq!(normalize_drive_letter("z"), Some("Z".to_string()));
        assert_eq!(normalize_drive_letter("D"), Some("D".to_string()));
        assert_eq!(normalize_drive_letter("C"), None);
        assert_eq!(normalize_drive_letter("A"), None);
        assert_eq!(normalize_drive_letter("Z:"), None);
        assert_eq!(normalize_drive_letter(""), None);
    }

    #[test]
    fn safe_share_path_rules() {
        let env = [
            (r"C:\Windows", true),
            (r"C:\Users\user\AppData\Roaming", true),
            (r"C:\Users\user", false),
        ];

        assert!(check_safe_share_path(Path::new(r"D:\Shared\Docs"), &env).is_ok());
        assert!(check_safe_share_path(Path::new(r"D:\Media"), &env).is_ok());
        assert!(check_safe_share_path(Path::new(r"C:\Users\user\Documents\공유"), &env).is_ok());

        assert!(check_safe_share_path(Path::new(r"C:\"), &env).is_err());
        assert!(check_safe_share_path(Path::new(r"D:\"), &env).is_err());
        assert!(check_safe_share_path(Path::new(r"C:\Windows\Temp"), &env).is_err());
        assert!(check_safe_share_path(Path::new(r"C:\Program Files\App"), &env).is_err());
        assert!(check_safe_share_path(Path::new(r"C:\ProgramData\Test"), &env).is_err());
        assert!(check_safe_share_path(Path::new(r"C:\Users"), &env).is_err());
        assert!(check_safe_share_path(Path::new(r"C:\Users\user"), &env).is_err());
        assert!(
            check_safe_share_path(Path::new(r"C:\Users\user\AppData\Local\Temp"), &env).is_err()
        );
        assert!(check_safe_share_path(Path::new(r"C:\Users\user\.ssh"), &env).is_err());
    }

    #[test]
    fn names_and_credentials_use_utf16_units() {
        for n in [
            "CON", "nUL.bak", "Aux .txt", "PRN", "CoM1", "LPT9.img", "com²",
        ] {
            assert!(!is_valid_share_name(n));
        }
        for c in ('\u{2018}'..='\u{201f}').chain(['\u{02bc}']) {
            assert!(!is_valid_share_name(&format!("a{c}b")));
        }
        assert!(is_valid_share_name(&"😀".repeat(40)));
        assert!(!is_valid_share_name(&"😀".repeat(41)));
        assert_eq!(normalize_username("  홍길동  ").as_deref(), Some("홍길동"));
        assert!(!is_valid_username("a\nb"));
        assert!(!is_valid_username(&"😀".repeat(129)));
        assert!(validate_password("abc\0def").is_err());
        assert!(validate_password(&"😀".repeat(128)).is_ok());
        assert!(validate_password(&" ".repeat(257)).is_err());
    }

    #[test]
    fn remote_and_device_paths_are_rejected_before_io() {
        for p in [
            r"\\server\share",
            r"\\?\UNC\host\share",
            r"\\.\C:\data",
            r"\\?\C:\data",
            "//server/share",
        ] {
            assert!(is_unc_or_device_path(Path::new(p)));
            assert!(validate_share_path(Path::new(p)).is_err());
        }
        for p in [
            r"C:\data\.docker",
            r"D:\data\.azure\cache",
            r"D:\data\.kube",
            r"D:relative",
        ] {
            assert!(check_safe_share_path(Path::new(p), &[]).is_err());
        }
    }
}
