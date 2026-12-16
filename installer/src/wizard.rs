use crate::{
    payload::{Failure, InstallState, Scratch, Stage},
    platform,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    borrow::Cow,
    error::Error,
    process::Command,
    time::{Duration, Instant},
};
use tao::{
    dpi::{LogicalSize, PhysicalPosition},
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoopBuilder},
    platform::{
        run_return::EventLoopExtRunReturn,
        windows::{IconExtWindows, WindowBuilderExtWindows, WindowExtWindows},
    },
    window::{Icon, WindowBuilder},
};
use wry::{
    http::Response, NewWindowResponse, WebContext, WebViewBuilder, WebViewBuilderExtWindows,
};

const PAGE: &str = "https://tmsetup.localhost/wizard.html";
const TRANSLATIONS: &str = include_str!("translations.json");

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Ready,
    Close,
    Drag,
    Install {
        autostart: bool,
        desktop_shortcut: bool,
    },
    RetryOptions,
    Launch,
    OpenLink {
        target: String,
    },
}
enum Update {
    Input(Action),
    Progress(Stage),
    Finished(InstallState, Result<bool, Failure>),
}

fn asset(path: &str) -> Response<Cow<'static, [u8]>> {
    let (mime, data): (&str, &[u8]) = match path {
        "/wizard.html" => ("text/html; charset=utf-8", include_bytes!("wizard.html")),
        "/wizard.css" => ("text/css; charset=utf-8", include_bytes!("wizard.css")),
        "/wizard.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("wizard.js"),
        ),
        "/app-icon.png" => (
            "image/png",
            include_bytes!("../../src-tauri/icons/app-icon.png"),
        ),
        _ => {
            return Response::builder()
                .status(404)
                .body(Cow::Borrowed(&[] as &[u8]))
                .unwrap()
        }
    };
    Response::builder()
        .header("Content-Type", mime)
        .header("X-Content-Type-Options", "nosniff")
        .header("Cache-Control", "no-store")
        .body(Cow::Borrowed(data))
        .unwrap()
}

pub fn show() -> Result<i32, Box<dyn Error>> {
    let profile = Scratch::create()?;
    let mut builder = EventLoopBuilder::<Update>::with_user_event();
    #[cfg(test)]
    tao::platform::windows::EventLoopBuilderExtWindows::with_any_thread(&mut builder, true);
    let mut events = builder.build();
    let proxy = events.create_proxy();
    let window = WindowBuilder::new()
        .with_title("TailnetMount Setup")
        .with_window_icon(Icon::from_resource(32512, None).ok())
        .with_inner_size(LogicalSize::new(420., 510.))
        .with_decorations(false)
        .with_undecorated_shadow(true)
        .with_resizable(false)
        .with_maximizable(false)
        .with_visible(false)
        .build(&events)?;
    if let Some(monitor) = window.current_monitor() {
        let pos = monitor.position();
        let area = monitor.size();
        let size = window.outer_size();
        window.set_outer_position(PhysicalPosition::new(
            pos.x + (area.width.saturating_sub(size.width) / 2) as i32,
            pos.y + (area.height.saturating_sub(size.height) / 2) as i32,
        ));
    }
    platform::round_window(window.hwnd());
    let mut context = WebContext::new(Some(profile.0.clone()));
    let view = WebViewBuilder::new_with_web_context(&mut context)
        .with_https_scheme(true)
        .with_custom_protocol("tmsetup".into(), |_, request| {
            if request.uri().host() == Some("localhost") && request.method() == "GET" {
                asset(request.uri().path())
            } else {
                asset("")
            }
        })
        .with_url("tmsetup://localhost/wizard.html")
        .with_devtools(false)
        .with_browser_extensions_enabled(false)
        .with_hotkeys_zoom(false)
        .with_browser_accelerator_keys(false)
        .with_default_context_menus(false)
        .with_drag_drop_handler(|_| true)
        .with_new_window_req_handler(|_, _| NewWindowResponse::Deny)
        .with_navigation_handler(|url| url == PAGE)
        .with_ipc_handler(move |request| {
            if request.uri() == PAGE && request.body().len() <= 512 {
                if let Ok(action) = serde_json::from_str(request.body()) {
                    let _ = proxy.send_event(Update::Input(action));
                }
            }
        })
        .build(&window)?;

    let send = |message: Value| view.evaluate_script(&format!("window.setupUpdate({message})"));
    let worker = events.create_proxy();
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut ready = false;
    let mut busy = false;
    let mut state = InstallState::default();
    let mut code = 0;
    let translations: Value = serde_json::from_str(TRANSLATIONS)?;
    events.run_return(|event, _, flow| {
        *flow = if ready {
            ControlFlow::Wait
        } else {
            ControlFlow::WaitUntil(deadline)
        };
        if !ready && Instant::now() >= deadline {
            *flow = ControlFlow::Exit;
            return;
        }
        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            }
            | Event::UserEvent(Update::Input(Action::Close))
                if !busy =>
            {
                *flow = ControlFlow::Exit;
            }
            Event::UserEvent(Update::Input(Action::Ready)) if !ready => {
                let path = platform::install_dir().map(|p| p.to_string_lossy().into_owned());
                let info = json!({
                    "event": "init",
                    "translations": translations,
                    "version": env!("CARGO_PKG_VERSION"),
                    "path": path,
                    "license": include_str!("../../LICENSE")
                });
                if send(info).is_err() {
                    *flow = ControlFlow::Exit;
                    return;
                }
                ready = true;
                if cfg!(test) {
                    *flow = ControlFlow::Exit;
                } else {
                    window.set_visible(true);
                    window.set_focus();
                }
            }
            Event::UserEvent(Update::Input(Action::Drag)) => {
                let _ = window.drag_window();
            }
            Event::UserEvent(Update::Input(Action::OpenLink { target })) if ready && !busy => {
                if !platform::open_link(&target) {
                    let _ = send(json!({"event":"error","code":Failure::Link}));
                }
            }
            Event::UserEvent(Update::Input(
                action @ (Action::Install { .. } | Action::RetryOptions),
            )) if ready && !busy && !state.options_done => {
                let mut job = match action {
                    Action::Install {
                        autostart,
                        desktop_shortcut,
                    } if !state.nsis_done => InstallState::new(autostart, desktop_shortcut),
                    Action::RetryOptions if state.nsis_done => state,
                    _ => return,
                };
                busy = true;
                let tx = worker.clone();
                let spawned = std::thread::Builder::new()
                    .name("setup".into())
                    .spawn(move || {
                        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            job.install(|s| {
                                let _ = tx.send_event(Update::Progress(s));
                            })
                        }))
                        .unwrap_or_else(|_| Err(job.failure()));
                        let _ = tx.send_event(Update::Finished(job, result));
                    });
                if spawned.is_err() {
                    let _ = worker.send_event(Update::Finished(state, Err(state.failure())));
                }
            }
            Event::UserEvent(Update::Progress(stage)) => {
                let _ = send(json!({"event":"progress","stage":stage}));
            }
            Event::UserEvent(Update::Finished(completed, result)) => {
                busy = false;
                state = completed;
                match result {
                    Ok(found) => {
                        code = 0;
                        let _ = send(json!({"event":"done","tailscaleInstalled":found}));
                    }
                    Err(error) => {
                        code = 1;
                        let _ = send(json!({"event":"error","code":error}));
                    }
                }
            }
            Event::UserEvent(Update::Input(Action::Launch)) if state.options_done && !busy => {
                window.set_visible(false);
                let started =
                    platform::installed_exe().is_some_and(|exe| Command::new(exe).spawn().is_ok());
                if started {
                    *flow = ControlFlow::Exit;
                } else {
                    window.set_visible(true);
                    window.set_focus();
                    let _ = send(json!({"event":"error","code":Failure::Launch}));
                }
            }
            _ => (),
        }
    });
    if ready {
        Ok(code)
    } else {
        Err("Setup view unavailable".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires a Windows desktop with WebView2 installed"]
    fn native_webview_ready() {
        platform::harden_dll_search().unwrap();
        assert_eq!(show().unwrap(), 0);
    }
    #[test]
    fn translations_cover_every_label() {
        let rows: Value = serde_json::from_str(TRANSLATIONS).unwrap();
        let rows = rows.as_object().unwrap();
        for key in [
            "language", "location", "license", "working", "need", "tray", "close",
        ] {
            assert!(rows.contains_key(key), "{key}");
        }
        for (key, values) in rows {
            let list = values.as_array().unwrap();
            assert_eq!(list.len(), 4, "{key}");
            assert!(
                list.iter()
                    .all(|v| v.as_str().is_some_and(|s| !s.trim().is_empty())),
                "{key}"
            );
        }
        for key in include_str!("wizard.html")
            .split("data-i18n=\"")
            .skip(1)
            .map(|part| part.split('"').next().unwrap())
            .chain([
                "verify",
                "install",
                "options",
                "integrity",
                "extract",
                "installError",
                "optionsError",
                "launchError",
                "link",
            ])
        {
            assert!(rows.contains_key(key), "{key}");
        }
    }
    #[test]
    fn ipc_rejects_paths_and_unknown_assets() {
        assert!(serde_json::from_str::<Action>(
            r#"{"action":"install","autostart":true,"desktop_shortcut":false,"path":"other"}"#
        )
        .is_err());
        assert_eq!(asset("/../Cargo.toml").status(), 404);
        assert_eq!(asset("/app-icon.png").status(), 200);
    }
}
