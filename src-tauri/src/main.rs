#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod config;
mod engine;
mod i18n;
mod security;
mod sharing;
mod smb;
mod tailscale;
mod validate;

use crate::i18n::{tr, Msg};
use engine::{lock_safe, Engine, Notice, Snapshot};
use serde::Serialize;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut, write_volatile};
use std::sync::atomic::{compiler_fence, AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, TryLockError};
use std::time::{Duration, Instant};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{
    AppHandle, Emitter, Manager, PhysicalPosition, PhysicalSize, State, WebviewWindow, WindowEvent,
};
use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
use windows_sys::Win32::Graphics::Dwm::{
    DwmSetWindowAttribute, DWMWA_TRANSITIONS_FORCEDISABLED, DWMWA_WINDOW_CORNER_PREFERENCE,
    DWMWCP_ROUND,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateMutexW, SetEvent, WaitForSingleObject, INFINITE,
};
use windows_sys::Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL};

type SharedEngine = Arc<Engine>;
const POLL_TICK: Duration = Duration::from_secs(8);
const TRAY_SHOW_GRACE: Duration = Duration::from_millis(350);
const MANUAL_SHOW_GRACE: Duration = Duration::from_millis(1500);
static KEEP_OPEN_COUNT: AtomicUsize = AtomicUsize::new(0);
static PINNED: AtomicBool = AtomicBool::new(false);
static AUTH_KEEP_OPEN: AtomicBool = AtomicBool::new(false);
static PENDING_MANUAL_SHOW: AtomicBool = AtomicBool::new(false);
static LAST_HIDE: Mutex<Option<Instant>> = Mutex::new(None);
static FOCUS_GRACE_UNTIL: Mutex<Option<Instant>> = Mutex::new(None);
static SHARE_OP_LOCK: Mutex<()> = Mutex::new(());
static PICKED: Mutex<Option<validate::FolderIdentity>> = Mutex::new(None);
static PICK_GENERATION: AtomicUsize = AtomicUsize::new(0);

struct KeepOpenGuard;
impl KeepOpenGuard {
    fn new() -> Self {
        KEEP_OPEN_COUNT.fetch_add(1, Ordering::SeqCst);
        Self
    }
}
impl Drop for KeepOpenGuard {
    fn drop(&mut self) {
        KEEP_OPEN_COUNT.fetch_sub(1, Ordering::SeqCst);
    }
}

struct SecretString(String);
impl Drop for SecretString {
    fn drop(&mut self) {
        // 모든 바이트를 0으로 복원하기 전에는 문자열을 읽지 않는다.
        for b in unsafe { self.0.as_bytes_mut() } {
            unsafe { write_volatile(b, 0) }
        }
        compiler_fence(Ordering::SeqCst);
    }
}

const MIN_SIZE: (f64, f64) = (380., 480.);
const MAX_SIZE: (f64, f64) = (520., 860.);
static LAST_LOGICAL_SIZE: Mutex<(f64, f64)> = Mutex::new((440., 640.));
static PLACED_SIZE: Mutex<Option<PhysicalSize<u32>>> = Mutex::new(None);

fn clamp_logical((width, height): (f64, f64)) -> (f64, f64) {
    (
        width.clamp(MIN_SIZE.0, MAX_SIZE.0),
        height.clamp(MIN_SIZE.1, MAX_SIZE.1),
    )
}

fn fit_window(logical: (f64, f64), scale: f64, area: PhysicalSize<u32>) -> PhysicalSize<u32> {
    let logical = clamp_logical(logical);
    PhysicalSize::new(
        ((logical.0 * scale).round() as u32).clamp(1, area.width.max(1)),
        ((logical.1 * scale).round() as u32).clamp(1, area.height.max(1)),
    )
}

fn anchor(
    origin: PhysicalPosition<i32>,
    area: PhysicalSize<u32>,
    size: PhysicalSize<u32>,
    margin: i32,
    cursor: Option<PhysicalPosition<f64>>,
) -> PhysicalPosition<i32> {
    let dx = area.width.saturating_sub(size.width) as i32;
    let dy = area.height.saturating_sub(size.height) as i32;
    let left = origin.x + margin.min(dx / 2);
    let right = origin.x + dx - margin.min(dx / 2);
    let top = origin.y + margin.min(dy / 2);
    let bottom = origin.y + dy - margin.min(dy / 2);
    if let Some(p) = cursor {
        PhysicalPosition::new(
            (p.x as i32 - size.width as i32 / 2).clamp(left, right),
            if (p.y as i32) < origin.y + area.height as i32 / 2 {
                top
            } else {
                bottom
            },
        )
    } else {
        PhysicalPosition::new(right, bottom)
    }
}

fn place_flyout(win: &WebviewWindow, near_cursor: bool) -> tauri::Result<()> {
    let cursor = win.cursor_position().ok();
    let monitor = cursor
        .and_then(|p| win.monitor_from_point(p.x, p.y).ok().flatten())
        .or_else(|| win.current_monitor().ok().flatten())
        .or_else(|| win.primary_monitor().ok().flatten());
    let Some(monitor) = monitor else {
        return win.center();
    };
    let area = monitor.work_area();
    let scale = monitor.scale_factor();
    let size = fit_window(*lock_safe(&LAST_LOGICAL_SIZE), scale, area.size);
    let margin = (12. * scale).round() as i32;
    let position = |s| {
        anchor(
            area.position,
            area.size,
            s,
            margin,
            cursor.filter(|_| near_cursor),
        )
    };
    *lock_safe(&PLACED_SIZE) = Some(size);
    win.set_min_size(Some(fit_window(MIN_SIZE, scale, area.size)))?;
    win.set_max_size(Some(fit_window(MAX_SIZE, scale, area.size)))?;
    win.set_position(position(size))?;
    win.set_size(size)?;
    let outer = win.outer_size()?;
    if outer.width > area.size.width || outer.height > area.size.height {
        let inner = win.inner_size()?;
        let adjusted = PhysicalSize::new(
            inner
                .width
                .saturating_sub(outer.width.saturating_sub(area.size.width))
                .max(1),
            inner
                .height
                .saturating_sub(outer.height.saturating_sub(area.size.height))
                .max(1),
        );
        *lock_safe(&PLACED_SIZE) = Some(adjusted);
        win.set_min_size(Some(fit_window(MIN_SIZE, scale, adjusted)))?;
        win.set_size(adjusted)?;
    }
    win.set_position(position(win.outer_size()?))
}

fn configure_flyout_window(win: &WebviewWindow) {
    let Ok(hwnd) = win.hwnd() else {
        return;
    };
    let disable_transitions: i32 = 1;
    let corner_pref: i32 = DWMWCP_ROUND;
    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd.0 as _,
            DWMWA_TRANSITIONS_FORCEDISABLED as u32,
            (&disable_transitions as *const i32).cast(),
            std::mem::size_of::<i32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd.0 as _,
            DWMWA_WINDOW_CORNER_PREFERENCE as u32,
            (&corner_pref as *const i32).cast(),
            std::mem::size_of::<i32>() as u32,
        );
    }
}

fn in_focus_grace(until: Option<Instant>, now: Instant) -> bool {
    until.is_some_and(|deadline| now < deadline)
}

fn show_flyout_with_grace(win: &WebviewWindow, near_cursor: bool, grace: Duration) {
    if place_flyout(win, near_cursor).is_err() {
        *lock_safe(&PLACED_SIZE) = None;
        let _ = win.center();
    }
    *lock_safe(&FOCUS_GRACE_UNTIL) = Some(Instant::now() + grace);
    if win.show().is_ok() {
        let _ = win.unminimize();
        let _ = win.set_focus();
        win.app_handle().state::<RefreshQueue>().request(false);
    }
}

fn show_flyout(win: &WebviewWindow, near_cursor: bool) {
    show_flyout_with_grace(win, near_cursor, TRAY_SHOW_GRACE);
}

fn hide_explicitly(hide: impl FnOnce() -> tauri::Result<()>) {
    AUTH_KEEP_OPEN.store(false, Ordering::SeqCst);
    *lock_safe(&FOCUS_GRACE_UNTIL) = None;
    let _ = hide();
    *lock_safe(&LAST_HIDE) = Some(Instant::now());
}

fn reset_selection() {
    let mut picked = lock_safe(&PICKED);
    PICK_GENERATION.fetch_add(1, Ordering::SeqCst);
    *picked = None;
}

#[tauri::command]
fn clear_picked_share(_app: AppHandle) {
    reset_selection();
}

fn notify_hidden(app: &AppHandle) {
    reset_selection();
    let _ = app.emit("window-hidden", ());
}

fn toggle_flyout(app: &AppHandle) {
    let Some(win) = app.get_webview_window("main") else {
        return;
    };
    if win.is_visible().unwrap_or(false) {
        notify_hidden(app);
        hide_explicitly(|| win.hide());
    } else if !lock_safe(&LAST_HIDE).is_some_and(|t| t.elapsed() < Duration::from_millis(250)) {
        show_flyout(&win, true);
    }
}

#[derive(Default)]
struct RefreshState {
    running: Option<u64>,
    requested: u64,
    completed: u64,
}
#[derive(Default)]
struct RefreshQueue {
    state: Mutex<RefreshState>,
    wake: Condvar,
    finished: Condvar,
}
impl RefreshQueue {
    // 수동 갱신은 실행 중인 전체 갱신에 합류하고 변경 후 요청은 다음 회차에 반영한다.
    fn request(&self, after_change: bool) -> u64 {
        let mut state = lock_safe(&self.state);
        let target = state.running.map_or(state.completed + 1, |current| {
            current + u64::from(after_change)
        });
        state.requested = state.requested.max(target);
        self.wake.notify_one();
        state.requested
    }
    fn wait(&self, target: u64) -> Result<(), String> {
        let (state, _) = self
            .finished
            .wait_timeout_while(lock_safe(&self.state), Duration::from_secs(45), |s| {
                s.completed < target
            })
            .unwrap_or_else(|e| e.into_inner());
        if state.completed < target {
            Err(tr(Msg::RefreshPending).into())
        } else {
            Ok(())
        }
    }
    fn run(&self, app: &AppHandle) {
        let mut tick = 0u64;
        loop {
            let (mut state, _) = self
                .wake
                .wait_timeout_while(lock_safe(&self.state), POLL_TICK, |s| {
                    s.requested <= s.completed
                })
                .unwrap_or_else(|e| e.into_inner());
            let requested = state.requested > state.completed;
            drop(state);
            let visible = app
                .get_webview_window("main")
                .and_then(|w| w.is_visible().ok())
                .unwrap_or(false);
            if !requested {
                tick = tick.wrapping_add(1);
                if !visible && !tick.is_multiple_of(2) {
                    continue;
                }
            }
            state = lock_safe(&self.state);
            let full = visible || state.requested > state.completed;
            // 축약 갱신은 전체 갱신 요청을 완료 처리하지 않는다.
            state.running = full.then_some(state.requested.max(state.completed + 1));
            drop(state);
            let committed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let Some(snap) = app.state::<SharedEngine>().refresh(full) else {
                    return false;
                };
                let _ = app.emit("state", &snap);
                true
            }));
            self.finish(matches!(committed, Ok(true)));
            if committed.is_err() {
                std::thread::sleep(Duration::from_millis(250));
            }
        }
    }
    fn finish(&self, committed: bool) {
        let mut state = lock_safe(&self.state);
        let ticket = state.running.take();
        if !committed {
            // A discarded run must never release waiters as though it had committed.
            state.requested = state.requested.max(state.completed + 1);
            self.wake.notify_one();
        } else if let Some(ticket) = ticket {
            state.completed = ticket;
        }
        self.finished.notify_all();
    }
}

fn refresh_and_emit(app: &AppHandle) -> Result<Snapshot, String> {
    let queue = app.state::<RefreshQueue>();
    let target = queue.request(false);
    queue.wait(target)?;
    Ok(app.state::<SharedEngine>().snapshot())
}

struct Applied {
    snapshot: Snapshot,
    delayed: bool,
}

fn refresh_delayed(app: &AppHandle) -> bool {
    let queue = app.state::<RefreshQueue>();
    let target = queue.request(true);
    queue.wait(target).is_err()
}

fn applied(app: &AppHandle) -> Applied {
    let delayed = refresh_delayed(app);
    applied_snapshot(app.state::<SharedEngine>().snapshot(), delayed)
}
fn applied_snapshot(mut snapshot: Snapshot, delayed: bool) -> Applied {
    if delayed {
        snapshot.persistence_warning = Some(match snapshot.persistence_warning {
            Some(Notice::Text(key)) => Notice::WithDelay(key),
            Some(other) => other,
            None => Notice::Text(Msg::Delayed),
        });
    }
    Applied { snapshot, delayed }
}

fn append_warning(warning: &mut Option<String>, note: &str) {
    if let Some(current) = warning {
        current.push(' ');
        current.push_str(note);
    } else {
        *warning = Some(note.into());
    }
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(work)
        .await
        .map_err(|_| tr(Msg::InternalError).to_owned())?
}

#[tauri::command]
fn get_state(app: AppHandle, engine: State<'_, SharedEngine>) -> Snapshot {
    let snap = engine.snapshot();
    if PENDING_MANUAL_SHOW.swap(false, Ordering::SeqCst) {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            let reveal = app.clone();
            let _ = app.run_on_main_thread(move || {
                if let Some(win) = reveal.get_webview_window("main") {
                    show_flyout_with_grace(&win, false, MANUAL_SHOW_GRACE);
                }
            });
        });
    }
    snap
}

#[tauri::command]
async fn refresh_now(app: AppHandle) -> Result<Snapshot, String> {
    blocking(move || refresh_and_emit(&app)).await
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "camelCase")]
enum ShareList {
    Ok {
        shares: Vec<String>,
        truncated: bool,
    },
    Auth {
        message: Option<String>,
        code: Option<u32>,
    },
    Error {
        message: String,
        code: Option<u32>,
    },
}
fn unverified_list() -> ShareList {
    ShareList::Error {
        message: tr(Msg::Unverified).into(),
        code: None,
    }
}
fn share_list(engine: &Engine, ip: &str) -> ShareList {
    if let Err(message) = engine.ensure_peer_allowed(ip) {
        return ShareList::Error {
            message,
            code: None,
        };
    }
    let Some(identity) = engine.verified_identity(ip) else {
        return unverified_list();
    };
    share_list_for(engine, ip, &identity)
}
fn share_list_for(engine: &Engine, ip: &str, identity: &engine::VerifiedPeer) -> ShareList {
    if !engine.matches_identity(ip, identity) {
        return unverified_list();
    }
    let result = smb::list_shares_paged(Some(ip));
    if !engine.matches_identity(ip, identity) {
        return unverified_list();
    }
    match result {
        Ok(page) => ShareList::Ok {
            shares: page.shares,
            truncated: page.truncated,
        },
        Err(code) if smb::needs_auth(code) => ShareList::Auth {
            message: Some(smb::err_text(code)),
            code: Some(code),
        },
        Err(code) => ShareList::Error {
            message: smb::err_text(code),
            code: Some(code),
        },
    }
}

#[tauri::command]
async fn list_shares(app: AppHandle, ip: String) -> Result<ShareList, String> {
    blocking(move || {
        let e = app.state::<SharedEngine>();
        let gate = e.peer_gate(&ip);
        let _gate = lock_safe(&gate);
        Ok(share_list(&e, &ip))
    })
    .await
}

#[derive(Serialize)]
#[serde(
    tag = "status",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
enum LoginResponse {
    Ok {
        shares: Vec<String>,
        truncated: bool,
        saved_cred: bool,
        save_warning: Option<String>,
        snapshot: Box<Snapshot>,
    },
    Auth {
        message: String,
        code: Option<u32>,
    },
    Conflict {
        message: String,
        code: u32,
    },
    Error {
        message: String,
        code: Option<u32>,
    },
}
impl LoginResponse {
    fn failure(code: u32) -> Self {
        let message = smb::err_text(code);
        if code == 1219 {
            Self::Conflict { message, code }
        } else if smb::needs_auth(code) {
            Self::Auth {
                message,
                code: Some(code),
            }
        } else {
            Self::Error {
                message,
                code: Some(code),
            }
        }
    }
}

fn login_result(
    page: ShareList,
    saved_cred: bool,
    save_warning: Option<String>,
    remember: bool,
    snapshot: Snapshot,
) -> LoginResponse {
    let (reason, code) = match page {
        ShareList::Ok { shares, truncated } => {
            return LoginResponse::Ok {
                shares,
                truncated,
                saved_cred,
                save_warning,
                snapshot: Box::new(snapshot),
            }
        }
        ShareList::Auth { message, code } => {
            (message.unwrap_or_else(|| tr(Msg::ShareAccess).into()), code)
        }
        ShareList::Error { message, code } => (message, code),
    };
    let saved = if saved_cred {
        tr(Msg::AccountSaved)
    } else if remember {
        tr(Msg::AccountSaveFailed)
    } else {
        tr(Msg::AccountNotSaved)
    };
    let mut message = format!(
        "{} {saved} {} {reason} {}",
        tr(Msg::SignedIn),
        tr(Msg::ListFailed),
        tr(Msg::RetryList)
    );
    if let Some(warning) = save_warning {
        message.push(' ');
        message.push_str(&warning);
    }
    if code == Some(1219) {
        LoginResponse::Conflict {
            message,
            code: 1219,
        }
    } else {
        LoginResponse::Error { message, code }
    }
}

fn login_selection(
    identity: Option<engine::PeerIdentity>,
    peer_id: Option<&str>,
    tailnet_id: Option<&str>,
) -> Option<engine::PeerIdentity> {
    identity.filter(|id| id.matches_selection(peer_id, tailnet_id))
}

#[tauri::command]
async fn login(
    app: AppHandle,
    ip: String,
    peer_id: Option<String>,
    tailnet_id: Option<String>,
    user: String,
    pass: String,
    remember: bool,
) -> Result<LoginResponse, String> {
    let secret = SecretString(pass);
    blocking(move || {
        let e = app.state::<SharedEngine>();
        let peer = e.peer_gate(&ip);
        let gate = lock_safe(&peer);
        if let Err(message) = e.ensure_peer_allowed(&ip) {
            return Ok(LoginResponse::Error {
                message,
                code: None,
            });
        }
        let Some(identity) = login_selection(
            e.verified_identity(&ip),
            peer_id.as_deref(),
            tailnet_id.as_deref(),
        ) else {
            return Ok(LoginResponse::Error {
                message: tr(Msg::Unverified).into(),
                code: None,
            });
        };
        let Some(user) = validate::normalize_username(&user) else {
            return Ok(LoginResponse::failure(2202));
        };
        if let Err(message) = validate::validate_password(&secret.0) {
            return Ok(LoginResponse::Auth {
                message,
                code: None,
            });
        }
        if let Err(code) = smb::connect_session(&ip, &user, &secret.0) {
            drop(secret);
            e.clear_session(&ip);
            return Ok(LoginResponse::failure(code));
        }
        if !e.matches_identity(&ip, &identity) {
            drop(secret);
            let _ = smb::disconnect_ipc_nonforce(&ip);
            e.clear_session(&ip);
            return Ok(LoginResponse::Error {
                message: tr(Msg::Unverified).into(),
                code: None,
            });
        }
        let saved = if remember {
            Some(smb::save_credential(&ip, &user, &secret.0))
        } else {
            None
        };
        drop(secret);
        let saved_cred = matches!(saved, Some(Ok(())));
        let mut save_warning = match saved {
            Some(Err(code)) => Some(i18n::windows_error(Msg::LoginSaveFailed, code)),
            _ => None,
        };
        if saved_cred && e.record_credential_meta(&ip, &identity, &user).is_err() {
            append_warning(&mut save_warning, tr(Msg::ForeignCredentialWarn));
        }
        if !e.confirm_session(&ip, &identity) {
            let _ = smb::disconnect_ipc_nonforce(&ip);
            e.clear_session(&ip);
            app.state::<RefreshQueue>().request(true);
            let mut message = tr(Msg::Unverified).to_owned();
            if saved_cred {
                message.push(' ');
                message.push_str(tr(Msg::AccountSaved));
            }
            if let Some(warning) = save_warning {
                message.push(' ');
                message.push_str(&warning);
            }
            return Ok(LoginResponse::Error {
                message,
                code: None,
            });
        }
        let page = share_list_for(&e, &ip, &identity);
        drop(gate);
        let result = applied(&app);
        if result.delayed {
            append_warning(&mut save_warning, tr(Msg::Delayed));
        }
        // A long refresh can outlive the observation used for login. Keep the
        // completed login but do not transfer its list to a different peer.
        let page = match page {
            ShareList::Ok { .. } if !e.matches_identity(&ip, &identity) => {
                append_warning(&mut save_warning, tr(Msg::RefreshIdentity));
                ShareList::Ok {
                    shares: Vec::new(),
                    truncated: true,
                }
            }
            other => other,
        };
        Ok(login_result(
            page,
            saved_cred,
            save_warning,
            remember,
            result.snapshot,
        ))
    })
    .await
}

#[tauri::command]
async fn set_mount(
    app: AppHandle,
    ip: String,
    peer: String,
    share: String,
    enabled: bool,
    letter: Option<String>,
) -> Result<Snapshot, String> {
    blocking(move || {
        app.state::<SharedEngine>()
            .set_mount(&ip, &peer, &share, enabled, letter.as_deref())?;
        Ok(applied(&app).snapshot)
    })
    .await
}
#[tauri::command]
async fn set_mount_letter(
    app: AppHandle,
    ip: String,
    share: String,
    letter: String,
) -> Result<Snapshot, String> {
    blocking(move || {
        app.state::<SharedEngine>()
            .set_mount_letter(&ip, &share, &letter)?;
        Ok(applied(&app).snapshot)
    })
    .await
}
#[tauri::command]
async fn get_drive_letters(app: AppHandle) -> Result<Vec<smb::DriveLetterInfo>, String> {
    blocking(move || app.state::<SharedEngine>().get_drive_letters()).await
}
#[tauri::command]
async fn unmount_mount(
    app: AppHandle,
    ip: String,
    share: String,
    force: bool,
) -> Result<Snapshot, String> {
    blocking(move || {
        app.state::<SharedEngine>()
            .unmount_mount(&ip, &share, force)?;
        Ok(applied(&app).snapshot)
    })
    .await
}

#[tauri::command]
async fn forget_mount(
    app: AppHandle,
    ip: String,
    share: String,
    force: Option<bool>,
) -> Result<Snapshot, String> {
    blocking(move || {
        app.state::<SharedEngine>()
            .forget_mount(&ip, &share, force.unwrap_or(false))?;
        Ok(applied(&app).snapshot)
    })
    .await
}

#[derive(Serialize)]
struct LogoutResponse {
    snapshot: Snapshot,
    #[serde(flatten)]
    outcome: engine::LogoutOutcome,
}
#[tauri::command]
async fn logout_peer(
    app: AppHandle,
    ip: String,
    force: Option<bool>,
) -> Result<LogoutResponse, String> {
    blocking(move || {
        let mut outcome = app
            .state::<SharedEngine>()
            .logout_peer(&ip, force.unwrap_or(false))?;
        let result = applied(&app);
        if result.delayed {
            outcome.warnings.push(tr(Msg::Delayed).into());
        }
        Ok(LogoutResponse {
            outcome,
            snapshot: result.snapshot,
        })
    })
    .await
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OpenDriveError {
    message: String,
    can_copy_path: bool,
}

impl From<String> for OpenDriveError {
    fn from(message: String) -> Self {
        Self {
            message,
            can_copy_path: false,
        }
    }
}

#[tauri::command]
async fn open_drive(
    app: AppHandle,
    letter: String,
    expected_ip: Option<String>,
    expected_share: Option<String>,
) -> Result<(), OpenDriveError> {
    tauri::async_runtime::spawn_blocking(move || {
        let l = validate::normalize_drive_letter(&letter)
            .ok_or_else(|| tr(Msg::InvalidLetter).to_owned())?;
        let engine = app.state::<SharedEngine>();
        let target = engine.drive_target(&l, expected_ip.as_deref(), expected_share.as_deref())?;
        let gate = engine.peer_gate(&target.ip);
        let _peer = lock_safe(&gate);
        engine.verify_drive(&target)?;
        std::process::Command::new(validate::system_exe("explorer.exe"))
            .arg(format!("{l}:\\"))
            .spawn()
            .map_err(|_| OpenDriveError {
                message: tr(Msg::Explorer).into(),
                can_copy_path: true,
            })?;
        Ok(())
    })
    .await
    .map_err(|_| OpenDriveError::from(tr(Msg::InternalError).to_owned()))?
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ShareCandidate {
    path: String,
    suggested_name: String,
    account_name: String,
    tailnet_ready: bool,
    tailnet_warning: Option<String>,
    already_shared: bool,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ShareActionResponse {
    needs_confirm: Option<String>,
    open_files_count: Option<u32>,
    cancelled: bool,
    snapshot: Snapshot,
    exposure: String,
    other_writers: bool,
    message: String,
}

fn share_writer_idle() -> bool {
    use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
    use windows_sys::Win32::System::Threading::{OpenMutexW, SYNCHRONIZATION_SYNCHRONIZE};

    let Ok(_share) = SHARE_OP_LOCK.try_lock() else {
        return false;
    };
    // The elevated writer in sharing.rs can outlive the launcher after a timeout.
    let name: Vec<_> = "Local\\TailnetMount.ShareWrite\0".encode_utf16().collect();
    unsafe {
        let raw = OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, 0, name.as_ptr());
        if raw.is_null() {
            return GetLastError() == ERROR_FILE_NOT_FOUND;
        }
        drop(OwnedHandle::from_raw_handle(raw));
    }
    false
}

fn exclusive_share() -> Result<std::sync::MutexGuard<'static, ()>, String> {
    match SHARE_OP_LOCK.try_lock() {
        Ok(guard) => Ok(guard),
        Err(TryLockError::WouldBlock) => Err(tr(Msg::ShareBusy).into()),
        Err(TryLockError::Poisoned(_)) => {
            *lock_safe(&PICKED) = None;
            Err(tr(Msg::ShareInterrupted).into())
        }
    }
}

#[tauri::command]
async fn pick_share_folder(app: AppHandle) -> Result<Option<ShareCandidate>, String> {
    blocking(move || {
        let _exclusive = exclusive_share()?;
        let _open = KeepOpenGuard::new();
        reset_selection();
        let generation = PICK_GENERATION.load(Ordering::SeqCst);
        let Some(dir) = rfd::FileDialog::new()
            .set_title(tr(Msg::PickFolder))
            .pick_folder()
        else {
            return Ok(None);
        };
        let identity = validate::inspect_folder_identity(&dir)?;
        let path = identity
            .canonical_path
            .to_str()
            .ok_or(tr(Msg::ReadFolder))?
            .to_string();
        let existing = smb::inspect_local_shares().map_err(smb::err_text)?;
        let already_shared = existing.iter().any(|s| {
            s.path
                .as_ref()
                .is_some_and(|p| validate::share_key(p) == validate::share_key(&path))
        });
        let taken: Vec<_> = existing.into_iter().map(|s| s.name).collect();
        let suggested_name = sharing::share_name_for(&identity.canonical_path, &taken);
        let account_name = sharing::current_user()?.display_name;
        let tailnet_ready = app.state::<SharedEngine>().self_tailnet_ip().is_some();
        let mut picked = lock_safe(&PICKED);
        if generation != PICK_GENERATION.load(Ordering::SeqCst) {
            return Ok(None);
        }
        *picked = Some(identity);
        Ok(Some(ShareCandidate {
            path,
            suggested_name,
            account_name,
            tailnet_ready,
            tailnet_warning: (!tailnet_ready).then(|| tr(Msg::NotReady).into()),
            already_shared,
        }))
    })
    .await
}

fn managed_record(e: &Engine, name: &str) -> Result<config::ShareCfg, String> {
    e.is_managed_share(name)
        .ok_or_else(|| tr(Msg::UnmanagedShare).into())
}

fn check_folder(saved: &config::ShareCfg, live: &smb::LocalShareInfo) -> Result<(), String> {
    if live
        .path
        .as_ref()
        .is_some_and(|p| validate::share_key(p) != validate::share_key(&saved.path))
    {
        return Err(tr(Msg::ShareChanged).into());
    }
    if engine::folder_id(saved).is_none() || saved.path.is_empty() {
        return Err(tr(Msg::MissingIdentity).into());
    }
    let actual = validate::inspect_folder_identity(Path::new(&saved.path))?;
    if engine::folder_id(saved)
        != Some((
            actual.volume_serial,
            actual.file_index_high,
            actual.file_index_low,
        ))
    {
        return Err(tr(Msg::DifferentFolder).into());
    }
    Ok(())
}

fn find_share<'a>(live: &'a [smb::LocalShareInfo], name: &str) -> Option<&'a smb::LocalShareInfo> {
    let key = validate::share_key(name);
    live.iter().find(|s| validate::share_key(&s.name) == key)
}

fn remove_managed(
    saved: &config::ShareCfg,
    live: &[smb::LocalShareInfo],
    last: bool,
    force_open_files: bool,
    remove: impl FnOnce(
        &str,
        Option<&str>,
        Option<(u32, u32, u32)>,
        bool,
        bool,
    ) -> Result<sharing::ShareOutcome, sharing::ShareError>,
) -> Result<sharing::ShareOutcome, sharing::ShareError> {
    if let Some(current) = find_share(live, &saved.name) {
        check_folder(saved, current).map_err(sharing::ShareError::Failed)?;
        return remove(
            &saved.name,
            Some(&saved.path),
            engine::folder_id(saved),
            last,
            force_open_files,
        );
    }
    // Never request deletion of a newly created share after observing absence.
    if last {
        return remove(&saved.name, None, None, true, false);
    }
    Ok(sharing::ShareOutcome {
        clean_path: None,
        read_only: None,
        exposure: "unknown".into(),
        other_writers: false,
        share_exists: false,
        firewall_removed: false,
        warning: None,
        stopped_shares_count: 0,
        closed_sessions_count: 0,
        stopped_share_names: Vec::new(),
    })
}

type ShareJobResult = Result<
    (
        Option<config::ShareCfg>,
        Result<sharing::ShareOutcome, sharing::ShareError>,
    ),
    String,
>;

fn share_interruption(
    snapshot: Snapshot,
    error: sharing::ShareError,
) -> Result<ShareActionResponse, String> {
    let mut exposure = "unknown".to_string();
    let mut open_files_count = None;
    let (needs_confirm, message) = match error {
        sharing::ShareError::Cancelled => (None, Msg::ShareCancelled),
        sharing::ShareError::ExposureConfirmRequired { exposure: scope } => {
            exposure = scope;
            let warning = if exposure == "broader_firewall" {
                Msg::ExposureBroaderConfirm
            } else {
                Msg::ExposureUnknownConfirm
            };
            (Some("exposure".into()), warning)
        }
        sharing::ShareError::OpenFilesConfirmRequired { count } => {
            open_files_count = count;
            (Some("open_files".into()), Msg::ShareOpenFilesConfirm)
        }
        sharing::ShareError::Timeout => return Err(tr(Msg::ShareTimeout).into()),
        sharing::ShareError::Failed(message) => return Err(message),
    };
    Ok(ShareActionResponse {
        cancelled: needs_confirm.is_none(),
        needs_confirm,
        open_files_count,
        snapshot,
        exposure,
        other_writers: false,
        message: tr(message).into(),
    })
}

fn share_action(
    app: &AppHandle,
    name: &str,
    job: impl FnOnce(&Engine) -> ShareJobResult,
) -> Result<ShareActionResponse, String> {
    let exclusive = exclusive_share()?;
    let open = KeepOpenGuard::new();
    let e = app.state::<SharedEngine>();
    if !validate::is_valid_share_name(name) {
        return Err(tr(Msg::BadShareName).into());
    }
    e.ensure_writable()?;
    let (mut record, result) = job(&e)?;
    let outcome = match result {
        Ok(value) => value,
        Err(error) => {
            let response = share_interruption(e.snapshot(), error);
            if response.is_err() {
                drop(exclusive);
                app.state::<RefreshQueue>().request(true);
            }
            return response;
        }
    };
    let message = if let Some(s) = record.as_mut() {
        if !outcome.share_exists {
            return Err(tr(Msg::VerifyCreated).into());
        }
        if let Some(read_only) = outcome.read_only {
            s.read_only = read_only;
        }
        s.acl_verified = outcome.read_only.is_some();
        s.exposure = Some(outcome.exposure.clone());
        s.other_writers = outcome.other_writers;
        if !s.acl_verified {
            tr(Msg::AclUnknown)
        } else if outcome.other_writers {
            tr(Msg::OtherWriters)
        } else if outcome.exposure == "broader_firewall" {
            tr(Msg::OtherRules)
        } else {
            tr(Msg::ShareApplied)
        }
    } else {
        if outcome.share_exists {
            return Err(tr(Msg::ShareRemains).into());
        }
        tr(Msg::ShareStopped)
    };
    let mut message = message.to_owned();
    if let Some(warning) = outcome.warning {
        message.push(' ');
        message.push_str(&warning);
    }
    if let Err(err) = e.record_share(name, record) {
        drop(exclusive);
        app.state::<RefreshQueue>().request(true);
        return Err(format!("{message} {} {err}", tr(Msg::ShareSaveFailed)));
    }
    drop(open);
    drop(exclusive);
    let result = applied(app);
    if result.delayed {
        message.push(' ');
        message.push_str(tr(Msg::Delayed));
    }
    Ok(ShareActionResponse {
        needs_confirm: None,
        open_files_count: None,
        cancelled: false,
        snapshot: result.snapshot,
        exposure: outcome.exposure,
        other_writers: outcome.other_writers,
        message,
    })
}

fn creation_aborted(error: &sharing::ShareError) -> bool {
    matches!(
        error,
        sharing::ShareError::Cancelled | sharing::ShareError::ExposureConfirmRequired { .. }
    )
}

#[tauri::command]
async fn create_share(
    app: AppHandle,
    path: String,
    name: String,
    read_only: bool,
    allow_broader: Option<bool>,
) -> Result<ShareActionResponse, String> {
    blocking(move || {
        if app.state::<SharedEngine>().has_pending_share() {
            app.state::<RefreshQueue>().request(true);
            return Err(tr(Msg::SharePending).into());
        }
        share_action(&app, &name, |e| {
            e.ensure_security_ready()?;
            let ip = e.self_tailnet_ip().ok_or(tr(Msg::NotReady))?;
            let plan = e.firewall_plan();
            let identity = validate::inspect_folder_identity(Path::new(&path))?;
            if lock_safe(&PICKED).as_ref() != Some(&identity) {
                return Err(tr(Msg::SelectionChanged).into());
            }
            let current = smb::inspect_local_shares().map_err(smb::err_text)?;
            if current
                .iter()
                .any(|s| validate::share_key(&s.name) == validate::share_key(&name))
            {
                return Err(tr(Msg::DuplicateShare).into());
            }
            let record = config::ShareCfg {
                name: name.clone(),
                path: identity
                    .canonical_path
                    .to_str()
                    .ok_or(tr(Msg::InvalidFolder))?
                    .into(),
                read_only,
                managed: true,
                volume_serial: Some(identity.volume_serial),
                file_index_high: Some(identity.file_index_high),
                file_index_low: Some(identity.file_index_low),
                exposure: None,
                other_writers: false,
                acl_verified: false,
            };
            e.set_pending_share(Some(config::PendingShareCfg {
                name: record.name.clone(),
                path: record.path.clone(),
                read_only,
                volume_serial: record.volume_serial,
                file_index_high: record.file_index_high,
                file_index_low: record.file_index_low,
            }))?;
            if lock_safe(&PICKED).as_ref() != Some(&identity) {
                e.set_pending_share(None)?;
                return Err(tr(Msg::SelectionChanged).into());
            }
            let result = sharing::add(
                &name,
                &identity,
                &ip,
                read_only,
                allow_broader.unwrap_or(false),
                &plan,
            );
            match &result {
                Ok(_) => {
                    reset_selection();
                    let _ = e.record_applied_firewall(Some(plan.fingerprint()));
                }
                Err(error) if creation_aborted(error) => e.set_pending_share(None)?,
                // A failed verification can follow a successful Windows mutation.
                Err(_) => {}
            }
            Ok((Some(record), result))
        })
    })
    .await
}

#[tauri::command]
async fn set_share_mode(
    app: AppHandle,
    name: String,
    read_only: bool,
    allow_broader: Option<bool>,
) -> Result<ShareActionResponse, String> {
    blocking(move || {
        share_action(&app, &name, |e| {
            e.ensure_security_ready()?;
            let mut saved = managed_record(e, &name)?;
            let live = smb::inspect_local_shares().map_err(smb::err_text)?;
            check_folder(
                &saved,
                find_share(&live, &name).ok_or(tr(Msg::MissingManagedShare))?,
            )?;
            let ip = e.self_tailnet_ip().ok_or(tr(Msg::NotReady))?;
            let plan = e.firewall_plan();
            let result = sharing::set_read_only(
                &name,
                &saved.path,
                engine::folder_id(&saved),
                &ip,
                read_only,
                allow_broader.unwrap_or(false),
                &plan,
            );
            if result.is_ok() {
                let _ = e.record_applied_firewall(Some(plan.fingerprint()));
            }
            saved.read_only = read_only;
            Ok((Some(saved), result))
        })
    })
    .await
}

#[tauri::command]
async fn remove_share(
    app: AppHandle,
    name: String,
    force_open_files: Option<bool>,
) -> Result<ShareActionResponse, String> {
    blocking(move || {
        share_action(&app, &name, |e| {
            let saved = managed_record(e, &name)?;
            let live = smb::inspect_local_shares().map_err(smb::err_text)?;
            let last = !e.has_other_managed_shares(&name, &live);
            let result = remove_managed(
                &saved,
                &live,
                last,
                force_open_files.unwrap_or(false),
                sharing::remove,
            );
            if let Ok(outcome) = &result {
                if last && !outcome.share_exists {
                    // Preserve a retry path before deleting the last managed record.
                    if let Err(error) = e.set_firewall_cleanup_pending(!outcome.firewall_removed) {
                        app.state::<RefreshQueue>().request(true);
                        return Err(format!("{} {error}", tr(Msg::ShareSaveFailed)));
                    }
                    if outcome.firewall_removed {
                        let _ = e.record_applied_firewall(None);
                    }
                }
            }
            Ok((None, result))
        })
    })
    .await
}

#[tauri::command]
async fn retry_firewall_cleanup(app: AppHandle) -> Result<ShareActionResponse, String> {
    blocking(move || {
        let exclusive = exclusive_share()?;
        let open = KeepOpenGuard::new();
        let e = app.state::<SharedEngine>();
        e.ensure_writable()?;
        if !e.snapshot().firewall_cleanup_pending {
            return Err(tr(Msg::ShareChanged).into());
        }
        let live = smb::inspect_local_shares().map_err(smb::err_text)?;
        if e.has_any_managed_shares(&live) {
            return Err(tr(Msg::FirewallCleanupPending).into());
        }
        match sharing::cleanup_firewall_only() {
            Ok(outcome) if outcome.firewall_removed && !outcome.share_exists => {
                e.set_firewall_cleanup_pending(false)?;
                let _ = e.record_applied_firewall(None);
            }
            Ok(_) => return Err(tr(Msg::FirewallCleanupPending).into()),
            Err(error) => return share_interruption(e.snapshot(), error),
        }
        drop(open);
        drop(exclusive);
        let mut message = tr(Msg::FirewallCleaned).to_owned();
        if refresh_delayed(&app) {
            message.push(' ');
            message.push_str(tr(Msg::Delayed));
        }
        Ok(ShareActionResponse {
            needs_confirm: None,
            open_files_count: None,
            cancelled: false,
            snapshot: e.snapshot(),
            exposure: "unknown".into(),
            other_writers: false,
            message,
        })
    })
    .await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PeerBlockResponse {
    unmounted_count: usize,
    open_files_skipped: Vec<String>,
    warnings: Vec<String>,
    firewall_sync_needed: bool,
    snapshot: Snapshot,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EmergencyLockResponse {
    cancelled: bool,
    stopped_shares: u32,
    closed_sessions: u32,
    firewall_removed: bool,
    snapshot: Snapshot,
    message: String,
}

#[tauri::command]
async fn set_peer_blocked(
    app: AppHandle,
    ip: String,
    peer_id: String,
    tailnet_id: String,
    name: String,
    blocked: bool,
) -> Result<PeerBlockResponse, String> {
    blocking(move || {
        let out = app.state::<SharedEngine>().set_peer_blocked(
            &ip,
            &peer_id,
            &tailnet_id,
            &name,
            blocked,
        )?;
        let snapshot = applied(&app).snapshot;
        Ok(PeerBlockResponse {
            unmounted_count: out.unmounted_count,
            open_files_skipped: out.open_files_skipped,
            warnings: out.warnings,
            firewall_sync_needed: out.firewall_sync_needed,
            snapshot,
        })
    })
    .await
}

#[tauri::command]
async fn set_inbound_policy(
    app: AppHandle,
    restrict: bool,
    allowed_peers: Vec<security::PeerPolicyEntry>,
) -> Result<Snapshot, String> {
    blocking(move || {
        app.state::<SharedEngine>()
            .set_inbound_policy(restrict, allowed_peers)?;
        Ok(applied(&app).snapshot)
    })
    .await
}

#[tauri::command]
async fn sync_firewall_policy(app: AppHandle) -> Result<ShareActionResponse, String> {
    blocking(move || {
        let exclusive = exclusive_share()?;
        let open = KeepOpenGuard::new();
        let e = app.state::<SharedEngine>();
        e.ensure_writable()?;
        e.ensure_security_ready()?;
        let live = smb::inspect_local_shares().map_err(smb::err_text)?;
        if !e.has_any_managed_shares(&live) {
            return Err(tr(Msg::NoSharesToSync).into());
        }
        let ip = e.self_tailnet_ip().ok_or(tr(Msg::NotReady))?;
        let plan = e.firewall_plan();
        let outcome = match sharing::sync_firewall(&ip, &plan) {
            Ok(val) => val,
            Err(error) => return share_interruption(e.snapshot(), error),
        };
        e.record_applied_firewall(Some(plan.fingerprint()))?;
        drop(open);
        drop(exclusive);
        let mut message = tr(Msg::FirewallSynced).to_owned();
        if refresh_delayed(&app) {
            message.push(' ');
            message.push_str(tr(Msg::Delayed));
        }
        Ok(ShareActionResponse {
            needs_confirm: None,
            open_files_count: None,
            cancelled: false,
            snapshot: e.snapshot(),
            exposure: outcome.exposure,
            other_writers: false,
            message,
        })
    })
    .await
}

#[tauri::command]
async fn emergency_lock_shares(app: AppHandle) -> Result<EmergencyLockResponse, String> {
    blocking(move || {
        let exclusive = exclusive_share()?;
        let open = KeepOpenGuard::new();
        let e = app.state::<SharedEngine>();
        let targets = e.managed_lock_targets();
        let outcome = match sharing::emergency_lock(&targets) {
            Ok(val) => val,
            Err(sharing::ShareError::Cancelled) => {
                return Ok(EmergencyLockResponse {
                    cancelled: true,
                    stopped_shares: 0,
                    closed_sessions: 0,
                    firewall_removed: false,
                    snapshot: e.snapshot(),
                    message: tr(Msg::ShareCancelled).into(),
                });
            }
            Err(sharing::ShareError::Timeout) => return Err(tr(Msg::ShareTimeout).into()),
            Err(sharing::ShareError::Failed(msg)) => return Err(msg),
            Err(_) => return Err(tr(Msg::ResultError).into()),
        };
        let mut message = outcome.warning.unwrap_or_else(|| {
            if outcome.firewall_removed {
                tr(Msg::EmergencyLocked).to_owned()
            } else {
                tr(Msg::EmergencyLockPartial).to_owned()
            }
        });
        if let Err(err) =
            e.clear_stopped_shares(&outcome.stopped_share_names, outcome.firewall_removed)
        {
            message.push(' ');
            message.push_str(&err);
        }
        drop(open);
        drop(exclusive);
        if refresh_delayed(&app) {
            message.push(' ');
            message.push_str(tr(Msg::Delayed));
        }
        Ok(EmergencyLockResponse {
            cancelled: false,
            stopped_shares: outcome.stopped_shares_count,
            closed_sessions: outcome.closed_sessions_count,
            firewall_removed: outcome.firewall_removed,
            snapshot: e.snapshot(),
            message,
        })
    })
    .await
}

#[tauri::command]
async fn set_autostart(app: AppHandle, on: bool) -> Result<Snapshot, String> {
    blocking(move || {
        engine::set_autostart(on)?;
        Ok(applied(&app).snapshot)
    })
    .await
}
#[tauri::command]
fn set_pinned(app: AppHandle, pinned: bool) -> Snapshot {
    PINNED.store(pinned, Ordering::SeqCst);
    let snap = app.state::<SharedEngine>().set_pinned(pinned);
    let _ = app.emit("state", &snap);
    snap
}

#[tauri::command]
async fn set_peer_alias(
    app: AppHandle,
    peer_id: String,
    alias: Option<String>,
) -> Result<Snapshot, String> {
    blocking(move || {
        let snap = app
            .state::<SharedEngine>()
            .set_peer_alias(&peer_id, alias.as_deref())?;
        let _ = app.emit("state", &snap);
        Ok(snap)
    })
    .await
}

#[tauri::command]
async fn set_hidden_peers(app: AppHandle, hidden_peers: Vec<String>) -> Result<Snapshot, String> {
    blocking(move || {
        let snap = app.state::<SharedEngine>().set_hidden_peers(hidden_peers)?;
        let _ = app.emit("state", &snap);
        Ok(snap)
    })
    .await
}
#[tauri::command]
fn hide_window(app: AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        notify_hidden(&app);
        hide_explicitly(|| win.hide());
    }
}
#[tauri::command]
fn quit(app: AppHandle) {
    app.exit(0);
}

struct TrayItems {
    open: MenuItem<tauri::Wry>,
    emergency_lock: MenuItem<tauri::Wry>,
    quit: MenuItem<tauri::Wry>,
}

fn apply_locale<E>(
    code: &str,
    mut set_open: impl FnMut(&'static str) -> Result<(), E>,
    set_quit: impl FnOnce(&'static str) -> Result<(), E>,
    publish: impl FnOnce() -> Result<(), E>,
) -> Result<(), E> {
    let previous = i18n::current();
    let next = i18n::parse(code);
    // Keep the active locale unchanged until both native menu updates succeed.
    set_open(Msg::Open.text(next))?;
    if let Err(error) = set_quit(Msg::Quit.text(next)) {
        set_open(Msg::Open.text(previous))?;
        return Err(error);
    }
    i18n::set_locale(code);
    // The last emit may have failed even when the menu already uses this language.
    publish()
}

#[tauri::command]
fn set_locale(app: AppHandle, locale: String) -> Result<(), String> {
    let items = app.try_state::<TrayItems>().ok_or(tr(Msg::InternalError))?;
    let previous = i18n::current();
    let next = i18n::parse(&locale);
    items
        .emergency_lock
        .set_text(Msg::EmergencyLockTray.text(next))
        .map_err(|_| tr(Msg::InternalError))?;
    let res = apply_locale(
        &locale,
        |text| items.open.set_text(text),
        |text| items.quit.set_text(text),
        || {
            let snapshot = app.state::<SharedEngine>().localized_snapshot();
            app.emit("state", &snapshot)
        },
    );
    if res.is_err() {
        let _ = items
            .emergency_lock
            .set_text(Msg::EmergencyLockTray.text(previous));
    }
    res.map_err(|_| tr(Msg::InternalError).into())
}

#[tauri::command]
fn set_auth_keep_open(active: bool) {
    AUTH_KEEP_OPEN.store(active, Ordering::SeqCst);
}

fn external_url(target: &str) -> Result<&'static str, String> {
    match target {
        "tailscale_download" => Ok("https://tailscale.com/download"),
        "website_en" => Ok("https://shrimpdev.win/en/programs/tailnet-mount/"),
        "website_ko" => Ok("https://shrimpdev.win/ko/programs/tailnet-mount/"),
        "website_ja" => Ok("https://shrimpdev.win/ja/programs/tailnet-mount/"),
        "website_zh" => Ok("https://shrimpdev.win/zh/programs/tailnet-mount/"),
        "github" => Ok("https://github.com/shrimpdev-win/tailnet-mount"),
        "license" => Ok("https://www.gnu.org/licenses/gpl-3.0.html"),
        _ => Err(tr(Msg::InvalidLink).into()),
    }
}

#[tauri::command]
fn open_external_url(target: String) -> Result<(), String> {
    let url: Vec<u16> = external_url(&target)?.encode_utf16().chain([0]).collect();
    let verb: Vec<u16> = "open\0".encode_utf16().collect();
    // Only a fixed, NUL-terminated HTTPS URL reaches the shell. No arguments.
    let result = unsafe {
        ShellExecuteW(
            null_mut(),
            verb.as_ptr(),
            url.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        )
    };
    if result as isize <= 32 {
        return Err(tr(Msg::BrowserFailed).into());
    }
    Ok(())
}

enum SingleInstance {
    Primary {
        _mutex: OwnedHandle,
        event: OwnedHandle,
    },
    Existing,
    InitFailed,
}

fn acquire_single_instance() -> SingleInstance {
    let ev_name: Vec<_> = "Local\\TailnetMount.ShowEvent\0".encode_utf16().collect();
    let mtx_name: Vec<_> = "Local\\TailnetMount.SingleInstance\0"
        .encode_utf16()
        .collect();
    unsafe {
        let ev = CreateEventW(null(), 0, 0, ev_name.as_ptr());
        if ev.is_null() {
            return SingleInstance::InitFailed;
        }
        let event = OwnedHandle::from_raw_handle(ev);
        let raw = CreateMutexW(null(), 0, mtx_name.as_ptr());
        if raw.is_null() {
            return SingleInstance::InitFailed;
        }
        let exists = GetLastError() == ERROR_ALREADY_EXISTS;
        let mutex = OwnedHandle::from_raw_handle(raw);
        if exists {
            return if SetEvent(event.as_raw_handle()) != 0 {
                SingleInstance::Existing
            } else {
                SingleInstance::InitFailed
            };
        }
        SingleInstance::Primary {
            _mutex: mutex,
            event,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Diagnostic<'a> {
    tailscale: &'a str,
    last_observed_at: u64,
    peer_count: usize,
    mounted_count: usize,
    local_share_count: Option<usize>,
    configuration_warning: bool,
    autostart_status: &'a str,
}

impl<'a> From<&'a Snapshot> for Diagnostic<'a> {
    fn from(s: &'a Snapshot) -> Self {
        Self {
            tailscale: &s.tailscale,
            last_observed_at: s.last_observed_at,
            peer_count: s.peers.iter().filter(|p| p.in_tailnet).count(),
            mounted_count: s
                .peers
                .iter()
                .flat_map(|p| &p.mounts)
                .filter(|m| m.mounted)
                .count(),
            local_share_count: s.local_shares_error.is_none().then_some(s.my_shares.len()),
            configuration_warning: s.persistence_warning.is_some(),
            autostart_status: &s.autostart_status,
        }
    }
}

fn run_cli(args: &[String]) -> bool {
    let out = match args.get(1).map(String::as_str) {
        Some("--status") => {
            let observed = Engine::new_readonly().inspect_readonly();
            let snap = Diagnostic::from(&observed);
            serde_json::to_string_pretty(&snap)
        }
        Some("--shares") => {
            let ip = args.get(2).map_or("", String::as_str);
            let e = Engine::new_readonly();
            let _ = e.observe_network();
            serde_json::to_string_pretty(&share_list(&e, ip))
        }
        _ => return false,
    };
    if let Ok(json) = out {
        println!("{json}");
    }
    true
}

fn clear_webview_environment() {
    // Called on the initial thread before starting worker threads or WebView2.
    for (key, _) in std::env::vars_os() {
        if key
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("WEBVIEW2_")
        {
            std::env::remove_var(key);
        }
    }
}

fn harden_dll_search() -> std::io::Result<()> {
    use windows_sys::Win32::System::LibraryLoader::{
        SetDefaultDllDirectories, SetDllDirectoryW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    // Restrict dynamic DLL loads to System32 and exclude the working directory.
    unsafe {
        if SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) == 0
            || SetDllDirectoryW([0u16].as_ptr()) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

fn main() {
    clear_webview_environment();
    if harden_dll_search().is_err() {
        std::process::exit(1);
    }
    i18n::init();
    let args: Vec<String> = std::env::args_os()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    if run_cli(&args) {
        return;
    }
    let manual = !args.iter().any(|s| s == "--autostart");
    let (_mutex, event) = match acquire_single_instance() {
        SingleInstance::Existing => return,
        SingleInstance::InitFailed => {
            rfd::MessageDialog::new()
                .set_title("TailnetMount")
                .set_description(tr(Msg::InstanceFailed))
                .show();
            return;
        }
        SingleInstance::Primary { _mutex, event } => (_mutex, event),
    };

    let result = tauri::Builder::default()
        .manage(Arc::new(Engine::new()))
        .manage(RefreshQueue::default())
        .invoke_handler(tauri::generate_handler![
            set_locale,
            open_external_url,
            set_auth_keep_open,
            unmount_mount,
            get_state,
            refresh_now,
            list_shares,
            login,
            set_mount,
            set_mount_letter,
            get_drive_letters,
            forget_mount,
            logout_peer,
            open_drive,
            pick_share_folder,
            clear_picked_share,
            retry_firewall_cleanup,
            set_peer_blocked,
            set_inbound_policy,
            sync_firewall_policy,
            emergency_lock_shares,
            create_share,
            set_share_mode,
            remove_share,
            set_autostart,
            set_pinned,
            set_peer_alias,
            set_hidden_peers,
            hide_window,
            quit
        ])
        .on_window_event(|window, event| match event {
            WindowEvent::Resized(size)
                if size.width > 0
                    && size.height > 0
                    && window.is_visible().unwrap_or(false)
                    && !window.is_minimized().unwrap_or(true)
                    && !window.is_maximized().unwrap_or(true) =>
            {
                if window.inner_size().ok() == Some(*size)
                    && *lock_safe(&PLACED_SIZE) != Some(*size)
                {
                    if let Ok(scale) = window.scale_factor() {
                        *lock_safe(&LAST_LOGICAL_SIZE) =
                            clamp_logical((size.width as f64 / scale, size.height as f64 / scale));
                        *lock_safe(&PLACED_SIZE) = None;
                    }
                }
            }
            WindowEvent::Focused(false)
                if !PINNED.load(Ordering::SeqCst)
                    && !AUTH_KEEP_OPEN.load(Ordering::SeqCst)
                    && KEEP_OPEN_COUNT.load(Ordering::SeqCst) == 0
                    && !in_focus_grace(*lock_safe(&FOCUS_GRACE_UNTIL), Instant::now()) =>
            {
                notify_hidden(window.app_handle());
                let _ = window.hide();
                *lock_safe(&LAST_HIDE) = Some(Instant::now());
            }
            WindowEvent::CloseRequested { api, .. } => {
                api.prevent_close();
                notify_hidden(window.app_handle());
                hide_explicitly(|| window.hide());
            }
            _ => {}
        })
        .setup(move |app| {
            let open = MenuItem::with_id(app, "open", tr(Msg::Open), true, None::<&str>)?;
            let emergency_lock = MenuItem::with_id(
                app,
                "emergency_lock",
                tr(Msg::EmergencyLockTray),
                true,
                None::<&str>,
            )?;
            let quit_item = MenuItem::with_id(app, "quit", tr(Msg::Quit), true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open, &emergency_lock, &quit_item])?;
            app.manage(TrayItems {
                open,
                emergency_lock,
                quit: quit_item,
            });
            let icon = tauri::image::Image::from_bytes(include_bytes!("../icons/32x32.png"))
                .or_else(|_| {
                    app.default_window_icon()
                        .cloned()
                        .ok_or_else(|| std::io::Error::other(tr(Msg::IconMissing)))
                })?;
            TrayIconBuilder::new()
                .icon(icon)
                .tooltip("TailnetMount")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "open" => {
                        if let Some(win) = app.get_webview_window("main") {
                            show_flyout_with_grace(&win, false, MANUAL_SHOW_GRACE);
                        }
                    }
                    "emergency_lock" => {
                        if let Some(win) = app.get_webview_window("main") {
                            show_flyout_with_grace(&win, false, MANUAL_SHOW_GRACE);
                        }
                        let _ = app.emit("open-emergency-lock", ());
                    }
                    "quit" => app.exit(0),
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        toggle_flyout(tray.app_handle());
                    }
                })
                .build(app)?;
            if let Some(win) = app.get_webview_window("main") {
                configure_flyout_window(&win);
                let _ = place_flyout(&win, false);
            }
            let handle = app.handle().clone();
            std::thread::Builder::new()
                .name("show-event".into())
                .spawn(move || {
                    while unsafe { WaitForSingleObject(event.as_raw_handle(), INFINITE) } == 0 {
                        let reveal = handle.clone();
                        let _ = handle.run_on_main_thread(move || {
                            if let Some(win) = reveal.get_webview_window("main") {
                                show_flyout_with_grace(&win, false, MANUAL_SHOW_GRACE);
                            }
                        });
                    }
                    // 대기 실패 또는 종료 시 OwnedHandle이 이벤트 핸들을 해제한다.
                })?;
            if manual {
                PENDING_MANUAL_SHOW.store(true, Ordering::SeqCst);
                let fallback = app.handle().clone();
                let _ = std::thread::Builder::new()
                    .name("initial-show-fallback".into())
                    .spawn(move || {
                        std::thread::sleep(Duration::from_millis(1200));
                        if PENDING_MANUAL_SHOW.swap(false, Ordering::SeqCst) {
                            let reveal = fallback.clone();
                            let _ = fallback.run_on_main_thread(move || {
                                if let Some(win) = reveal.get_webview_window("main") {
                                    show_flyout_with_grace(&win, false, MANUAL_SHOW_GRACE);
                                }
                            });
                        }
                    });
            }
            app.state::<RefreshQueue>().request(false);
            let handle = app.handle().clone();
            std::thread::Builder::new()
                .name("refresh".into())
                .spawn(move || {
                    handle.state::<RefreshQueue>().run(&handle);
                })?;
            Ok(())
        })
        .run(tauri::generate_context!());
    if result.is_err() {
        rfd::MessageDialog::new()
            .set_title("TailnetMount")
            .set_description(tr(Msg::LaunchFailed))
            .show();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_or_timed_out_creation_keeps_pending_share_for_recovery() {
        use sharing::ShareError::*;
        assert!(!creation_aborted(&Failed("verification failed".into())));
        assert!(!creation_aborted(&Timeout));
        assert!(!creation_aborted(&OpenFilesConfirmRequired { count: None }));
        assert!(creation_aborted(&Cancelled));
        assert!(creation_aborted(&ExposureConfirmRequired {
            exposure: "unknown".into()
        }));
    }

    #[test]
    fn share_confirmations_are_distinct_from_success_and_cancel() {
        let response = |error| {
            serde_json::to_value(share_interruption(Snapshot::default(), error).unwrap()).unwrap()
        };
        let scope = response(sharing::ShareError::ExposureConfirmRequired {
            exposure: "broader_firewall".into(),
        });
        assert_eq!(scope["needsConfirm"], "exposure");
        assert_eq!(scope["exposure"], "broader_firewall");
        assert_eq!(scope["cancelled"], false);
        let files = response(sharing::ShareError::OpenFilesConfirmRequired { count: Some(3) });
        assert_eq!(files["needsConfirm"], "open_files");
        assert_eq!(files["openFilesCount"], 3);
        let cancelled = response(sharing::ShareError::Cancelled);
        assert_eq!(cancelled["cancelled"], true);
        assert!(cancelled["needsConfirm"].is_null());
    }

    #[test]
    fn unverified_drives_never_offer_copy() {
        let error = OpenDriveError::from(tr(Msg::Unverified).to_owned());
        assert_eq!(serde_json::to_value(error).unwrap()["canCopyPath"], false);
    }

    #[test]
    fn explicit_hide_clears_only_login_hold() {
        let previous_pin = PINNED.swap(true, Ordering::SeqCst);
        let _operation = KeepOpenGuard::new();
        let count = KEEP_OPEN_COUNT.load(Ordering::SeqCst);
        set_auth_keep_open(true);
        *lock_safe(&FOCUS_GRACE_UNTIL) = Some(Instant::now() + Duration::from_secs(5));
        let mut hidden = false;
        hide_explicitly(|| {
            hidden = true;
            Ok(())
        });
        assert!(hidden);
        assert!(!AUTH_KEEP_OPEN.load(Ordering::SeqCst));
        assert!(lock_safe(&FOCUS_GRACE_UNTIL).is_none());
        assert!(PINNED.swap(previous_pin, Ordering::SeqCst));
        assert_eq!(KEEP_OPEN_COUNT.load(Ordering::SeqCst), count);
    }

    #[test]
    fn focus_grace_blocks_blur_until_deadline() {
        let now = Instant::now();
        assert!(!in_focus_grace(None, now));
        assert!(in_focus_grace(Some(now + Duration::from_millis(200)), now));
        assert!(!in_focus_grace(Some(now), now + Duration::from_millis(1)));
    }

    #[test]
    fn locale_menu_failures_preserve_previous_language_and_do_not_emit() {
        let previous = i18n::current();
        let mut updates = Vec::new();
        let first = apply_locale(
            "ko",
            |_| Err("open"),
            |_| panic!("quit must not change after open fails"),
            || panic!("cannot publish a partial update"),
        );
        assert_eq!(first, Err("open"));
        assert_eq!(i18n::current(), previous);

        let second = apply_locale(
            "ko",
            |text| {
                updates.push(text);
                Ok(())
            },
            |text| {
                assert_eq!(text, Msg::Quit.text(i18n::Locale::Ko));
                assert_eq!(i18n::current(), previous);
                Err("quit")
            },
            || panic!("cannot publish a partial update"),
        );
        assert_eq!(second, Err("quit"));
        assert_eq!(
            updates,
            [Msg::Open.text(i18n::Locale::Ko), Msg::Open.text(previous)]
        );
        assert_eq!(i18n::current(), previous);
    }

    #[test]
    fn coalesces_requests_without_losing_mutations() {
        let q = RefreshQueue::default();
        assert_eq!(q.request(false), 1);
        lock_safe(&q.state).running = Some(1);
        assert_eq!(q.request(false), 1);
        assert_eq!(q.request(true), 2);
        assert_eq!(q.request(true), 2);
    }
    #[test]
    fn missing_share_cleanup_only_removes_the_last_rule() {
        let saved: config::ShareCfg = serde_json::from_value(serde_json::json!({
            "name":"Docs","path":r"D:\docs","managed":true
        }))
        .unwrap();
        let nonlast = remove_managed(&saved, &[], false, false, |_, _, _, _, _| {
            panic!("unexpected elevation")
        })
        .unwrap();
        assert!(!nonlast.share_exists && !nonlast.firewall_removed);
        let result = remove_managed(&saved, &[], true, false, |name, path, id, last, force| {
            assert!(id.is_none() && !force);
            assert_eq!(name, "Docs");
            assert_eq!(path, None);
            assert!(last);
            Ok(sharing::ShareOutcome {
                warning: Some("cleanup".into()),
                ..nonlast
            })
        })
        .unwrap();
        assert!(!result.share_exists && !result.firewall_removed);
        assert_eq!(result.warning.as_deref(), Some("cleanup"));
        let changed = smb::LocalShareInfo {
            name: "docs".into(),
            path: Some(r"D:\other".into()),
            read_only: None,
            other_writers: false,
            acl_verified: false,
        };
        assert!(
            remove_managed(&saved, &[changed], true, false, |_, _, _, _, _| panic!(
                "unexpected deletion"
            ))
            .is_err()
        );
    }

    #[test]
    fn invalidation_retries_all_waiting_tickets_once() {
        let q = RefreshQueue::default();
        let first = q.request(false);
        lock_safe(&q.state).running = Some(first);
        let second = q.request(true);
        q.finish(false);
        {
            let mut s = lock_safe(&q.state);
            assert_eq!(s.completed, 0);
            assert_eq!(s.requested, second);
            assert!(s.running.is_none());
            s.running = Some(second);
        }
        q.finish(true);
        let s = lock_safe(&q.state);
        assert_eq!(s.completed, second);
        assert_eq!(s.requested, s.completed);
    }

    #[test]
    fn applied_change_keeps_warnings_when_refresh_lags() {
        let original = Snapshot {
            persistence_warning: Some(Notice::Text(Msg::SaveSettings)),
            revision: 8,
            ..Default::default()
        };
        let result = applied_snapshot(original.clone(), true);
        assert_eq!(
            original.persistence_warning,
            Some(Notice::Text(Msg::SaveSettings))
        );
        assert_eq!(result.snapshot.revision, 8);
        assert_eq!(
            serde_json::to_value(result.snapshot).unwrap()["persistenceWarning"],
            format!("{} {}", tr(Msg::SaveSettings), tr(Msg::Delayed))
        );
    }

    #[test]
    fn login_reports_storage_when_listing_fails() {
        for (saved, expected) in [
            (true, tr(Msg::AccountSaved)),
            (false, tr(Msg::AccountSaveFailed)),
        ] {
            let response = login_result(
                ShareList::Auth {
                    message: Some(tr(Msg::ShareAccess).into()),
                    code: Some(5),
                },
                saved,
                Some(tr(Msg::Delayed).into()),
                true,
                Snapshot::default(),
            );
            let LoginResponse::Error { message, code } = response else {
                panic!("expected a list error")
            };
            assert_eq!(code, Some(5));
            assert!(
                message.contains(expected)
                    && message.contains(tr(Msg::ShareAccess))
                    && message.contains(tr(Msg::Delayed))
            );
        }
    }

    #[test]
    fn flyout_keeps_logical_size_and_stays_inside_negative_monitor() {
        let logical = (480., 710.);
        let area = PhysicalSize::new(1000, 900);
        let origin = PhysicalPosition::new(-1000, -150);
        assert_eq!(fit_window(logical, 1., area), PhysicalSize::new(480, 710));
        assert_eq!(fit_window((1., 1.), 1., area), PhysicalSize::new(380, 480));
        assert_eq!(
            fit_window((999., 999.), 1., area),
            PhysicalSize::new(520, 860)
        );
        let large = fit_window(logical, 1.5, area);
        assert_eq!(large, PhysicalSize::new(720, 900));
        let pos = anchor(
            origin,
            area,
            large,
            18,
            Some(PhysicalPosition::new(-999., -100.)),
        );
        assert!(pos.x >= origin.x && pos.x + large.width as i32 <= 0);
        assert_eq!(pos.y, origin.y);
        let tiny = PhysicalSize::new(300, 250);
        assert_eq!(fit_window(logical, 2., tiny), tiny);
        assert_eq!(anchor(origin, tiny, tiny, 24, None), origin);
    }

    #[test]
    fn external_links_only_accept_exact_keys() {
        for language in ["en", "ko", "ja", "zh"] {
            assert_eq!(
                external_url(&format!("website_{language}")).unwrap(),
                format!("https://shrimpdev.win/{language}/programs/tailnet-mount/")
            );
        }
        assert_eq!(
            external_url("tailscale_download").unwrap(),
            "https://tailscale.com/download"
        );
        assert_eq!(
            external_url("github").unwrap(),
            "https://github.com/shrimpdev-win/tailnet-mount"
        );
        assert_eq!(
            external_url("license").unwrap(),
            "https://www.gnu.org/licenses/gpl-3.0.html"
        );
        for target in [
            "",
            "website_fr",
            "github ",
            "Github",
            "github\0",
            "https://tailscale.com/download",
            "file:///example",
            "website_en?x",
        ] {
            assert_eq!(
                open_external_url(target.into()).unwrap_err(),
                tr(Msg::InvalidLink)
            );
        }
    }

    #[test]
    fn conflicts_have_a_distinct_ipc_response() {
        let value = serde_json::to_value(LoginResponse::failure(1219)).unwrap();
        assert_eq!(value["status"], "conflict");
        assert_eq!(value["code"], 1219);
    }

    #[test]
    fn dll_search_hardening_succeeds() {
        harden_dll_search().unwrap();
    }
}
