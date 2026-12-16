//! 테일넷 상태 확인과 주소·피어 식별자 추출.
use crate::i18n::Msg;
use crate::validate;
use serde::Deserialize;
use std::collections::HashMap;
use std::ffi::OsString;
use std::io::{self, Read};
use std::net::Ipv6Addr;
use std::os::windows::fs::MetadataExt;
use std::os::windows::process::CommandExt;
use std::path::{Component, Path, PathBuf, Prefix};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, FILE_ATTRIBUTE_REPARSE_POINT};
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

fn trusted_binary(
    dir: &Path,
    bin: &Path,
    mut inspect: impl FnMut(&Path) -> io::Result<(bool, bool, u32)>,
) -> io::Result<bool> {
    if !local_path(dir)
        || !local_path(bin)
        || dir.components().any(|c| matches!(c, Component::ParentDir))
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

fn exe() -> Result<PathBuf, TsError> {
    find_exe(install_dirs(), |dir, bin| {
        trusted_binary(dir, bin, |path| {
            let m = std::fs::symlink_metadata(path)?;
            Ok((m.is_dir(), m.is_file(), m.file_attributes()))
        })
    })
}

fn find_exe(
    dirs: impl IntoIterator<Item = PathBuf>,
    mut check: impl FnMut(&Path, &Path) -> io::Result<bool>,
) -> Result<PathBuf, TsError> {
    let mut saw_access_denied = false;
    for dir in dirs {
        let bin = dir.join("tailscale.exe");
        match check(&dir, &bin) {
            Ok(true) => return Ok(bin),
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

fn parse_status(bytes: &[u8]) -> Result<Tailnet, TsError> {
    let st: Status = serde_json::from_slice(bytes).map_err(|_| TsError::ParseError)?;
    match st.backend_state.as_str() {
        "Running" => {}
        "NeedsLogin" | "NeedsMachineAuth" => return Err(TsError::NeedsLogin),
        "Starting" => return Err(TsError::Stopped(Msg::Starting)),
        "Stopped" | "NoState" => return Err(TsError::Stopped(Msg::Stopped)),
        _ => return Err(TsError::ParseError),
    }
    let net = st.current_tailnet.ok_or(TsError::ParseError)?;
    let tailnet_id = [net.stable_id, net.name, net.suffix]
        .into_iter()
        .find(|s| !s.trim().is_empty())
        .ok_or(TsError::ParseError)?;
    let mut peers: Vec<_> = st
        .peer
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(key, n)| {
            if matches!(
                n.os.trim().to_ascii_lowercase().as_str(),
                "ios" | "android" | "tvos"
            ) {
                return None;
            }
            let ip = ipv4(&n);
            let v6 = ipv6(&n);
            if ip.is_none() && v6.is_none() {
                return None;
            }
            let name = display_name(&n);
            let id = [n.id, n.public_key, key]
                .into_iter()
                .find(|s| !s.trim().is_empty())?;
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

fn run_status_json(bin: &Path, flight: &Arc<Flight>) -> Result<Vec<u8>, TsError> {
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
                    .and_then(|bin| run_status_json(&bin, &job))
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
}
