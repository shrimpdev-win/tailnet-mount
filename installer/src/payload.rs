use crate::platform;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::windows::{fs::OpenOptionsExt, process::CommandExt},
    path::PathBuf,
    process::Command,
    time::Duration,
};
use windows_sys::Win32::{
    Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG},
    Storage::FileSystem::FILE_SHARE_READ,
};

include!(concat!(env!("OUT_DIR"), "/payload.rs"));
const BYTES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/payload.bin"));

#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Failure {
    Integrity,
    Extract,
    Install,
    Options,
    Launch,
    Link,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Stage {
    Verify,
    Install,
    Options,
}

pub struct Scratch(pub PathBuf);
impl Scratch {
    pub fn create() -> io::Result<Self> {
        let base = std::env::temp_dir();
        if !platform::local_path(&base) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        for _ in 0..8 {
            let mut random = [0u8; 16];
            if unsafe {
                BCryptGenRandom(
                    std::ptr::null_mut(),
                    random.as_mut_ptr(),
                    16,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                )
            } < 0
            {
                return Err(io::Error::other("random directory name unavailable"));
            }
            let path = base.join(format!("tm-{:032x}", u128::from_le_bytes(random)));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::ErrorKind::AlreadyExists.into())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // WebView2 may keep the profile locked briefly after the controller closes.
        for wait in [0, 40, 100, 200, 400, 800] {
            std::thread::sleep(Duration::from_millis(wait));
            match fs::remove_dir_all(&self.0) {
                Ok(()) => break,
                Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                _ => (),
            }
        }
    }
}

fn verify(bytes: &[u8], expected: &str) -> bool {
    !bytes.is_empty() && format!("{:x}", Sha256::digest(bytes)) == expected
}

fn extract(dir: &Scratch) -> io::Result<(PathBuf, File)> {
    let path = dir.0.join("tailnet-mount-nsis.exe");
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(0)
        .open(&path)?;
    out.write_all(BYTES)?;
    out.sync_all()?;
    drop(out);
    // Hold the verified file read-only until the child has exited.
    let mut guard = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&path)?;
    let mut digest = Sha256::new();
    io::copy(&mut guard, &mut digest)?;
    if !platform::local_path(&path) || format!("{:x}", digest.finalize()) != PAYLOAD_SHA256 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok((path, guard))
}

#[derive(Clone, Copy)]
pub enum Mode {
    Silent,
    Interactive,
    Wizard,
}

pub fn run(mode: Mode, progress: impl Fn(Stage)) -> Result<i32, Failure> {
    progress(Stage::Verify);
    if !HAS_PAYLOAD || !verify(BYTES, PAYLOAD_SHA256) {
        return Err(Failure::Integrity);
    }
    let dir = Scratch::create().map_err(|_| Failure::Extract)?;
    let (path, _guard) = extract(&dir).map_err(|_| Failure::Extract)?;
    let mut child = Command::new(path);
    child.current_dir(&dir.0);
    match mode {
        Mode::Silent => {
            child.arg("/S");
        }
        Mode::Interactive => {}
        Mode::Wizard => {
            let folder = platform::install_dir().ok_or(Failure::Install)?;
            let mut target = std::ffi::OsString::from("/D=");
            target.push(folder);
            // NSIS requires the unquoted install directory as its final argument.
            // /NS prevents the default silent-mode desktop shortcut.
            child.args(["/S", "/NS"]).raw_arg(target);
        }
    }
    progress(Stage::Install);
    child
        .status()
        .ok()
        .and_then(|s| s.code())
        .ok_or(Failure::Install)
}

#[derive(Default, Clone, Copy)]
pub struct InstallState {
    pub nsis_done: bool,
    pub options_done: bool,
    autostart: bool,
    desktop: bool,
}

impl InstallState {
    pub fn new(autostart: bool, desktop: bool) -> Self {
        Self {
            autostart,
            desktop,
            ..Self::default()
        }
    }

    pub fn failure(&self) -> Failure {
        if self.nsis_done {
            Failure::Options
        } else {
            Failure::Install
        }
    }

    pub fn install(&mut self, progress: impl Fn(Stage)) -> Result<bool, Failure> {
        self.execute(
            || run(Mode::Wizard, &progress),
            |settings| {
                progress(Stage::Options);
                let exe = platform::installed_exe().ok_or(Failure::Options)?;
                for kind in settings.shortcuts() {
                    platform::shortcut(&exe, kind).map_err(|_| Failure::Options)?;
                }
                platform::autostart(&exe, settings.autostart).map_err(|_| Failure::Options)?;
                Ok(platform::tailscale_installed())
            },
        )
    }

    fn shortcuts(&self) -> impl Iterator<Item = platform::Shortcut> {
        use platform::Shortcut::{Desktop, StartMenu};
        std::iter::once(StartMenu).chain(self.desktop.then_some(Desktop))
    }

    fn execute(
        &mut self,
        nsis: impl FnOnce() -> Result<i32, Failure>,
        options: impl FnOnce(&Self) -> Result<bool, Failure>,
    ) -> Result<bool, Failure> {
        if !self.nsis_done {
            if nsis()? != 0 {
                return Err(Failure::Install);
            }
            self.nsis_done = true;
        }
        let found = options(self)?;
        self.options_done = true;
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn start_menu_is_required_and_desktop_is_opt_in() {
        use platform::Shortcut::{Desktop, StartMenu};
        assert!(InstallState::new(true, false).shortcuts().eq([StartMenu]));
        assert!(InstallState::new(false, true)
            .shortcuts()
            .eq([StartMenu, Desktop]));
    }
    #[test]
    fn options_retry_keeps_settings_and_runs_nsis_once() {
        let mut state = InstallState::new(false, true);
        let mut launches = 0;
        let mut attempts = 0;
        for expected in [Err(Failure::Options), Err(Failure::Options), Ok(true)] {
            let result = state.execute(
                || {
                    launches += 1;
                    Ok(0)
                },
                |settings| {
                    assert!(settings.nsis_done && !settings.options_done);
                    assert!(!settings.autostart && settings.desktop);
                    attempts += 1;
                    expected
                },
            );
            assert_eq!(result, expected);
            assert_eq!(state.options_done, expected.is_ok());
        }
        assert_eq!((launches, attempts), (1, 3));
    }
    #[test]
    fn failed_nsis_does_not_start_options() {
        let mut state = InstallState::default();
        assert_eq!(state.execute(|| Ok(1), |_| panic!()), Err(Failure::Install));
        assert!(!state.nsis_done && !state.options_done);
        assert_eq!(state.execute(|| Ok(0), |_| Ok(false)), Ok(false));
    }
    #[test]
    fn hash_requires_nonempty_exact_bytes() {
        let hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert!(verify(b"abc", hash));
        assert!(!verify(b"abd", hash));
        assert!(!verify(
            b"",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        ));
        assert_eq!(HAS_PAYLOAD, verify(BYTES, PAYLOAD_SHA256));
    }
    #[test]
    fn unique_scratch_directories_are_cleaned_up() {
        let a = Scratch::create().unwrap();
        let b = Scratch::create().unwrap();
        assert_ne!(a.0, b.0);
        let path = a.0.clone();
        fs::write(path.join("sample"), b"data").unwrap();
        drop(a);
        assert!(!path.exists());
        assert!(b.0.exists());
    }
}
