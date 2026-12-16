#![windows_subsystem = "windows"]

mod payload;
mod platform;
mod wizard;

fn silent(args: impl Iterator<Item = std::ffi::OsString>) -> bool {
    args.into_iter().any(|s| s.eq_ignore_ascii_case("/S"))
}

fn main() {
    platform::clear_webview_environment();
    if platform::harden_dll_search().is_err() {
        std::process::exit(1);
    }
    let code = if silent(std::env::args_os().skip(1)) {
        payload::run(payload::Mode::Silent, |_| {}).unwrap_or(1)
    } else {
        match wizard::show() {
            Ok(code) => code,
            Err(_) if payload::HAS_PAYLOAD => {
                payload::run(payload::Mode::Interactive, |_| {}).unwrap_or(1)
            }
            Err(_) => 1,
        }
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    #[test]
    fn exact_silent_switch_only() {
        let parse = |args: &[&str]| super::silent(args.iter().map(std::ffi::OsString::from));
        assert!(parse(&["/S"]));
        assert!(parse(&["other", "/s"]));
        assert!(!parse(&["-s", "/silent", "/S=1", "/S "]));
        assert!(!parse(&["/S /D=other", "/D=other"]));
        assert!(parse(&["/s", "/D=other"]));
        assert!(!parse(&[]));
    }
}
