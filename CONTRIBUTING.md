# Contributing to TailnetMount

## Report a problem

Search existing issues first. For a bug, include the Windows build, app version, language, Tailscale status and the shortest steps that reproduce it. Tell us what you expected and what happened. Replace real devices and accounts with fictional examples. Crop screenshots and omit private paths, addresses, credentials and raw logs.

For a feature request, describe the task you want to complete and any workaround you use. Send security concerns privately as described in [SECURITY.md](SECURITY.md).

## Work locally

Follow the [Windows build prerequisites](README.md#build-from-source). Run `npm ci` from the project root, then `npm run dev` to start the app. The window opens from the tray. The development app can modify real drive mappings and shares. Use a test account and disposable folders for manual checks.

- Format Rust with rustfmt. Keep filesystem, credential and firewall decisions in the Rust backend. Validate input at the command boundary.
- Follow the existing JavaScript and CSS style. Keep UI strings in `ui/i18n.js` and update English, Korean, Japanese and Simplified Chinese together. Preserve the same placeholders in each translation.
- Keep Tauri command arguments and responses consistent with the browser test fixtures. Add a regression test when fixing a bug.

## Run checks

```powershell
npm run check
npm run test:ui
cargo fmt --manifest-path src-tauri/Cargo.toml --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml
cargo fmt --manifest-path installer/Cargo.toml --check
cargo clippy --manifest-path installer/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path installer/Cargo.toml
```

The UI suite uses a local browser with simulated Tauri commands. If browser detection fails, set `CHROME_PATH` or `EDGE_PATH` to the executable. For UI changes, check light and dark themes and the smallest supported window (380 × 480). Set `KEEP_E2E_SHOTS=1` to keep screenshots after a successful run.

For installer changes, run `npm run build:modern` on Windows. Check the setup wizard and the underlying NSIS package in each affected language.

## Open a pull request

Keep each pull request focused on one change. Link the issue, summarize the effect on users and list the checks you ran. Explain changes to defaults, permissions or stored data. Include sanitized screenshots for visual changes. Leave installers, generated reports, personal settings and credentials out of the diff.
