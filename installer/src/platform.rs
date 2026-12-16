use std::{
    env,
    ffi::OsString,
    fs, io,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::MetadataExt,
    },
    path::{Component, Path, PathBuf, Prefix},
    ptr::{null, null_mut},
};
use windows::{
    core::{Interface, HSTRING},
    Win32::{
        System::Com::{
            CoCreateInstance, CoInitializeEx, CoUninitialize, IPersistFile, CLSCTX_INPROC_SERVER,
            COINIT_APARTMENTTHREADED, STGM_READ,
        },
        UI::Shell::{IShellLinkW, ShellLink},
    },
};
use windows_sys::{
    core::GUID,
    Win32::{
        Globalization::{CompareStringOrdinal, CSTR_EQUAL},
        Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND},
        Storage::FileSystem::{GetDriveTypeW, GetLongPathNameW, FILE_ATTRIBUTE_REPARSE_POINT},
        System::{
            Com::CoTaskMemFree,
            LibraryLoader::{
                SetDefaultDllDirectories, SetDllDirectoryW, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
            },
        },
        UI::{
            Shell::{
                FOLDERID_Desktop, FOLDERID_LocalAppData, FOLDERID_ProgramFiles, FOLDERID_Programs,
                SHGetKnownFolderPath, ShellExecuteW,
            },
            WindowsAndMessaging::SW_SHOWNORMAL,
        },
    },
};
use winreg::{
    enums::{HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_WOW64_64KEY},
    RegKey,
};

pub fn clear_webview_environment() {
    // Called before starting any threads, including WebView2.
    for (key, _) in env::vars_os() {
        if key
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("WEBVIEW2_")
        {
            env::remove_var(key);
        }
    }
}

pub fn harden_dll_search() -> io::Result<()> {
    // An empty UTF-16 string excludes the working directory. NULL restores defaults.
    unsafe {
        if SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS) == 0
            || SetDllDirectoryW([0u16].as_ptr()) == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub fn round_window(hwnd: isize) {
    unsafe {
        DwmSetWindowAttribute(
            hwnd as _,
            DWMWA_WINDOW_CORNER_PREFERENCE as u32,
            (&DWMWCP_ROUND as *const i32).cast(),
            size_of::<i32>() as u32,
        );
    }
}

fn known_folder(id: &GUID) -> Option<PathBuf> {
    let mut ptr = null_mut();
    // SHGetKnownFolderPath returns a task-allocated, null-terminated string.
    unsafe {
        let hr = SHGetKnownFolderPath(id, 0, null_mut(), &mut ptr);
        if ptr.is_null() {
            return None;
        }
        let folder = if hr >= 0 {
            let mut len = 0;
            while *ptr.add(len) != 0 {
                len += 1;
            }
            Some(PathBuf::from(OsString::from_wide(
                std::slice::from_raw_parts(ptr, len),
            )))
        } else {
            None
        };
        CoTaskMemFree(ptr.cast());
        folder
    }
}

pub fn local_path(path: &Path) -> bool {
    let mut components = path.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return false;
    };
    let Prefix::Disk(letter) = prefix.kind() else {
        return false;
    };
    let root = [letter as u16, b':' as u16, b'\\' as u16, 0];
    if components.next() != Some(Component::RootDir) || unsafe { GetDriveTypeW(root.as_ptr()) } != 3
    {
        return false;
    }
    let mut current = PathBuf::from(format!("{}:\\", letter as char));
    for part in components {
        let Component::Normal(name) = part else {
            return false;
        };
        current.push(name);
        match fs::symlink_metadata(&current) {
            Ok(m) if m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            _ => return false,
        }
    }
    true
}

pub fn install_dir() -> Option<PathBuf> {
    known_folder(&FOLDERID_LocalAppData)
        .map(|p| p.join("TailnetMount"))
        .filter(|p| local_path(p))
}

fn registration_path(location: &str, uninstall: &str) -> Option<PathBuf> {
    let location = location.trim();
    let folder = if !location.is_empty() {
        let path = match location.strip_prefix('"') {
            Some(quoted) => quoted.strip_suffix('"')?,
            None => location,
        };
        Path::new(path)
    } else {
        // Read the NSIS executable path only. Never run the registered command.
        let command = uninstall.trim();
        let exe = if let Some(quoted) = command.strip_prefix('"') {
            let (exe, args) = quoted.split_once('"')?;
            if !args.is_empty() && !args.starts_with(char::is_whitespace) {
                return None;
            }
            exe
        } else {
            command.split_once(" /").map_or(command, |(exe, _)| exe)
        };
        let path = Path::new(exe);
        if !path.file_name()?.eq_ignore_ascii_case("uninstall.exe") {
            return None;
        }
        path.parent()?
    };
    folder.is_absolute().then(|| folder.to_path_buf())
}

pub fn registered_install_dir() -> io::Result<Option<PathBuf>> {
    // Only an absent registration means a fresh install.
    let key = match RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(
        r"Software\Microsoft\Windows\CurrentVersion\Uninstall\TailnetMount",
        KEY_QUERY_VALUE | KEY_WOW64_64KEY,
    ) {
        Ok(key) => key,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let location = match key.get_value::<String, _>("InstallLocation") {
        Ok(value) => value,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e),
    };
    let uninstall = if location.trim().is_empty() {
        key.get_value::<String, _>("UninstallString")?
    } else {
        String::new()
    };
    registration_path(&location, &uninstall)
        .map(Some)
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

pub fn same_install_dir(a: &Path, b: &Path) -> bool {
    // Normalize separators and trailing slashes without opening registry paths.
    let normalized = |path: &Path| {
        path.components()
            .collect::<PathBuf>()
            .as_os_str()
            .encode_wide()
            .collect::<Vec<_>>()
    };
    let (a, b) = (normalized(a), normalized(b));
    a.len() == b.len()
        && unsafe {
            CompareStringOrdinal(a.as_ptr(), a.len() as i32, b.as_ptr(), b.len() as i32, 1)
                == CSTR_EQUAL
        }
}

pub fn installed_exe() -> Option<PathBuf> {
    let path = install_dir()?.join("tailnet-mount.exe");
    (local_path(&path) && path.is_file()).then_some(path)
}

pub fn tailscale_installed() -> bool {
    let path = env::var_os("PATH").unwrap_or_default();
    known_folder(&FOLDERID_ProgramFiles)
        .into_iter()
        .map(|p| p.join("Tailscale"))
        .chain(env::split_paths(&path))
        .any(|dir| dir.is_absolute() && dir.join("tailscale.exe").is_file())
}

fn startup_command(exe: &Path) -> io::Result<String> {
    let path = exe.to_str().ok_or(io::ErrorKind::InvalidInput)?;
    let value = format!("\"{path}\" --autostart");
    if path.contains('"') || value.encode_utf16().count() > 260 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(value)
}

pub fn autostart(exe: &Path, enabled: bool) -> io::Result<()> {
    let (run, _) = RegKey::predef(HKEY_CURRENT_USER)
        .create_subkey(r"Software\Microsoft\Windows\CurrentVersion\Run")?;
    if enabled {
        run.set_value("TailnetMount", &startup_command(exe)?)
    } else {
        match run.delete_value("TailnetMount") {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Shortcut {
    StartMenu,
    Desktop,
}

pub fn shortcut(exe: &Path, kind: Shortcut) -> Result<(), ()> {
    let id = match kind {
        Shortcut::StartMenu => FOLDERID_Programs,
        Shortcut::Desktop => FOLDERID_Desktop,
    };
    shortcut_in(exe, &known_folder(&id).ok_or(())?)
}

fn expand_long_path(wide: &[u16]) -> Vec<u16> {
    let nul = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
    let mut input = Vec::with_capacity(nul + 1);
    input.extend_from_slice(&wide[..nul]);
    input.push(0);
    let mut out = vec![0u16; 32768];
    let len = unsafe { GetLongPathNameW(input.as_ptr(), out.as_mut_ptr(), out.len() as u32) };
    if len == 0 || len as usize >= out.len() {
        input.pop();
        return input;
    }
    out.truncate(len as usize);
    out
}

fn matches_target(dest: &Path, exe: &Path) -> windows::core::Result<bool> {
    let expected_raw: Vec<_> = exe.as_os_str().encode_wide().collect();
    let expected = expand_long_path(&expected_raw);
    let mut actual_raw = vec![0u16; 32768];
    unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
        let persist: IPersistFile = link.cast()?;
        persist.Load(&HSTRING::from(dest), STGM_READ)?;
        link.GetPath(&mut actual_raw, null_mut(), 0)?;
        let actual = expand_long_path(&actual_raw);
        Ok(actual.len() == expected.len()
            && CompareStringOrdinal(
                actual.as_ptr(),
                actual.len() as i32,
                expected.as_ptr(),
                expected.len() as i32,
                1,
            ) == CSTR_EQUAL)
    }
}

fn shortcut_in(exe: &Path, folder: &Path) -> Result<(), ()> {
    if !local_path(folder) || !folder.is_dir() {
        return Err(());
    }
    let dest = folder.join("TailnetMount.lnk");
    let existing = match fs::symlink_metadata(&dest) {
        Ok(m) if m.is_file() && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 => true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        _ => return Err(()),
    };
    // Scope the interfaces to the worker's COM apartment.
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED)
            .ok()
            .map_err(|_| ())?;
        let result = (|| -> windows::core::Result<()> {
            if existing && !matches_target(&dest, exe)? {
                return Err(windows::core::Error::from(
                    windows::Win32::Foundation::E_ACCESSDENIED,
                ));
            }
            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
            link.SetPath(&HSTRING::from(exe))?;
            if let Some(dir) = exe.parent() {
                link.SetWorkingDirectory(&HSTRING::from(dir))?;
            }
            let persist: IPersistFile = link.cast()?;
            persist.Save(&HSTRING::from(dest.as_path()), true)
        })();
        CoUninitialize();
        result.map_err(|_| ())
    }
}

fn link(target: &str) -> Option<&'static str> {
    Some(match target {
        "license" => "https://www.gnu.org/licenses/gpl-3.0.html",
        "tailscale_download" => "https://tailscale.com/download",
        "website_en" => "https://shrimpdev.win/en/programs/tailnet-mount/",
        "website_ko" => "https://shrimpdev.win/ko/programs/tailnet-mount/",
        "website_ja" => "https://shrimpdev.win/ja/programs/tailnet-mount/",
        "website_zh" => "https://shrimpdev.win/zh/programs/tailnet-mount/",
        _ => return None,
    })
}

pub fn open_link(target: &str) -> bool {
    let Some(url) = link(target) else {
        return false;
    };
    let wide: Vec<_> = url.encode_utf16().chain([0]).collect();
    let verb: Vec<_> = "open\0".encode_utf16().collect();
    let result = unsafe {
        ShellExecuteW(
            null_mut(),
            verb.as_ptr(),
            wide.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        )
    };
    result as isize > 32
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nsis_registration_prefers_location_and_falls_back_to_uninstaller() {
        let dir = PathBuf::from(r"D:\Test Account\TailnetMount");
        for (location, uninstall) in [
            (
                r#""D:\Test Account\TailnetMount""#,
                r"C:\other\uninstall.exe",
            ),
            ("", r#""D:\Test Account\TailnetMount\uninstall.exe" /S"#),
            ("", r"D:\Test Account\TailnetMount\uninstall.exe"),
        ] {
            assert_eq!(registration_path(location, uninstall).as_ref(), Some(&dir));
        }
        for invalid in ["", "uninstall.exe", r#""D:\broken\uninstall.exe"#] {
            assert_eq!(registration_path("", invalid), None);
        }
    }

    #[test]
    fn shortcuts_only_replace_the_same_target() {
        let scratch = crate::payload::Scratch::create().unwrap();
        let folder = &scratch.0;
        let exe = folder.join("tailnet-mount.exe");
        let dest = folder.join("TailnetMount.lnk");
        fs::write(&exe, []).unwrap();
        assert!(shortcut_in(&exe, Path::new(".")).is_err());
        assert!(shortcut_in(&exe, &folder.join("missing")).is_err());
        shortcut_in(&exe, folder).unwrap();
        shortcut_in(&folder.join("TAILNET-MOUNT.EXE"), folder).unwrap();
        let original = fs::read(&dest).unwrap();
        assert!(shortcut_in(&folder.join("another.exe"), folder).is_err());
        assert_eq!(fs::read(&dest).unwrap(), original);
        fs::write(&dest, b"unrelated").unwrap();
        assert!(shortcut_in(&exe, folder).is_err());
        assert_eq!(fs::read(&dest).unwrap(), b"unrelated");
        fs::remove_file(&dest).unwrap();
        fs::create_dir(&dest).unwrap();
        assert!(shortcut_in(&exe, folder).is_err());
    }
    #[test]
    fn startup_quotes_the_entire_path() {
        let p = Path::new(r"D:\Test Account\TailnetMount\tailnet-mount.exe");
        assert_eq!(
            startup_command(p).unwrap(),
            r#""D:\Test Account\TailnetMount\tailnet-mount.exe" --autostart"#
        );
        assert!(startup_command(Path::new("bad\"path")).is_err());
    }
    #[test]
    fn only_exact_link_keys_are_accepted() {
        for code in ["en", "ko", "ja", "zh"] {
            assert_eq!(
                link(&format!("website_{code}")).unwrap(),
                format!("https://shrimpdev.win/{code}/programs/tailnet-mount/")
            );
        }
        assert_eq!(
            link("license"),
            Some("https://www.gnu.org/licenses/gpl-3.0.html")
        );
        assert_eq!(
            link("tailscale_download"),
            Some("https://tailscale.com/download")
        );
        for bad in [
            "github",
            "https://tailscale.com/download",
            "license\0",
            "website_en?a",
            "website_fr",
            "file:",
            "",
        ] {
            assert_eq!(link(bad), None);
        }
    }
}
