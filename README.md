<div align="center">
  <img src="src-tauri/icons/app-icon.png" width="88" height="88" alt="">
  <h1>TailnetMount</h1>
  <p>Auto-Mount SMB Network Drives for Tailscale</p>
  <p>
    <a href="https://shrimpdev.win/en/programs/tailnet-mount/"><img alt="Download — shrimpdev.win" src="https://img.shields.io/badge/Download-shrimpdev.win-0F766E"></a>
    <a href="https://github.com/shrimpdev-win/tailnet-mount/actions/workflows/check.yml"><img alt="Checks" src="https://github.com/shrimpdev-win/tailnet-mount/actions/workflows/check.yml/badge.svg"></a>
    <a href="LICENSE"><img alt="License: GPL-3.0-only" src="https://img.shields.io/badge/License-GPL--3.0--only-475569"></a>
    <a href="https://shrimpdev.win/en/programs/tailnet-mount/"><img alt="Version: 1.1.0" src="https://img.shields.io/badge/Version-1.1.0-0F766E"></a>
    <img alt="Platform: Windows 10/11" src="https://img.shields.io/badge/Platform-Windows%2010%2F11-475569">
    <img alt="Languages: EN · KO · JA · ZH" src="https://img.shields.io/badge/Languages-EN%20%C2%B7%20KO%20%C2%B7%20JA%20%C2%B7%20ZH-475569">
  </p>
</div>

**English** | [한국어](README.ko.md)

**[Download TailnetMount for Windows from shrimpdev.win](https://shrimpdev.win/en/programs/tailnet-mount/)**

**Tailscale is required on both devices.** The [Personal plan](https://tailscale.com/pricing) is free for non-commercial use. Sign in on each device and check that they can reach each other on the same tailnet.

TailnetMount lives in the Windows system tray. Pick an SMB share on a PC or NAS once, then open it by drive letter in File Explorer. If the host goes to sleep, TailnetMount can disconnect the idle drive and reconnect it when the host returns.

*TailnetMount is an independent open-source project and is not affiliated with or endorsed by Tailscale Inc.*

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/hero-dark.png">
  <img src="docs/screenshots/hero-light.png" alt="TailnetMount showing remote devices and the status of mapped drives">
</picture>

## Requirements

- Windows 10 or 11 (x64) with Microsoft Edge WebView2 Runtime.
- A connected Tailscale client and access to its command-line tool on this PC.
- An SMB share on the remote device, an account with access to it, and a tailnet policy that allows SMB over TCP 445. Tailscale sign-in and SMB sign-in are separate.
- Administrator approval to create or change local shares and firewall rules.

## Download and install

1. Get the **[Windows installer from shrimpdev.win](https://shrimpdev.win/en/programs/tailnet-mount/)**. Choose a language, review the startup and desktop shortcut options, then select **Install**. The default installation folder is `%LOCALAPPDATA%\TailnetMount`.
2. Start TailnetMount and click its icon in the notification area. Under **Remote Drives**, select a device. If prompted, sign in with the account you use on that device.
3. In the shared folder’s row, turn on **Auto-connect** to use an available drive letter. To choose a specific drive letter, click **Letter ▾**, select a free letter, then click **Connect**.
4. Once connected, you can open the drive in File Explorer with one click under **Connected drives** at the top of **Remote Drives**. You can leave the PC’s folder list collapsed.

Turn off **Auto-connect** to disconnect the drive and keep its saved entry.

To share a folder from this PC, open **Share Folders**, choose a local folder and check the permissions before approving the Windows prompt. New shares default to read-only for your Windows account with SMB3 encryption and Access-Based Enumeration enabled. Right-click any PC (or click `⋯`) to set an alias, hide offline devices, block a peer, or restrict local shares to selected PCs. Open **Settings → Security** to inspect host SMB posture, manage access rules, or trigger **Emergency Lock**. Review any firewall warnings, especially if this PC already shares files over a LAN.

Official download pages · [English](https://shrimpdev.win/en/programs/tailnet-mount/) · [한국어](https://shrimpdev.win/ko/programs/tailnet-mount/) · [日本語](https://shrimpdev.win/ja/programs/tailnet-mount/) · [简体中文](https://shrimpdev.win/zh/programs/tailnet-mount/)

## What stays after uninstalling?

The optional cleanup clears installer settings and removes the folders `%APPDATA%\app.tailnetmount.tray` and `%LOCALAPPDATA%\app.tailnetmount.tray`, including WebView data and cache. The following items remain even if you select cleanup.

- Drive and share settings remain in `%APPDATA%\TailnetMount\config.json`, and encrypted access policies remain in `%APPDATA%\TailnetMount\security.dat`. TailnetMount can reuse them after reinstallation.
- Saved remote credentials stay in **Windows Credential Manager**. Remove them there if you no longer need them.
- Windows folder shares stay active and the original files remain intact. To stop sharing, use **Share Folders** before uninstalling.

## Why TailnetMount vs Taildrive or Windows mapped drives?

| | TailnetMount | [Taildrive](https://tailscale.com/docs/features/taildrive) | Windows mapped drives |
|---|---|---|---|
| File access | Native Windows SMB to existing shares | WebDAV for folders published through Taildrive | Native SMB when mapping an SMB share |
| When a host sleeps | Checks reachability and tries to detach idle drives after a grace period to reduce Explorer stalls | The remote folder needs its host online | A persistent mapping can stall while Windows waits for the host |
| Sharing | Adds a Tailscale-only TCP 445 allow rule for local sharing | Uses Taildrive permissions without an SMB listener | You manage SMB permissions and firewall scope |
| Best fit | Windows users with several intermittent SMB hosts | Sharing folders without setting up SMB | A fixed share and no additional tray app |

Transfer speed depends on the SMB server, disks and network path. TailnetMount uses the same Windows SMB client as a manual mapping. It cannot prevent every timeout or provide offline copies. Close files before forcing a disconnect to avoid losing unsaved changes. Other Windows firewall rules can still allow wider access. See [Security](SECURITY.md).

## Build from source

On Windows x64, install stable Rust (MSVC) with rustfmt and Clippy, Node.js 22 LTS or newer with npm, and the [Tauri Windows prerequisites](https://v2.tauri.app/start/prerequisites/) including C++ Build Tools, Windows SDK and WebView2. Browser tests use Chrome or Edge with simulated devices. Run these commands from the repository root.

```powershell
npm ci
npm run check
npm run test:ui
cargo fmt --manifest-path src-tauri/Cargo.toml --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml
cargo fmt --manifest-path installer/Cargo.toml --check
cargo clippy --manifest-path installer/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path installer/Cargo.toml
npm run build:modern
```

`npm run build:modern` builds the NSIS package, embeds it in the setup wizard and writes the installer to `src-tauri/target/release/bundle/modern/`. To build just the NSIS package, run `npm run build` and look in `src-tauri/target/release/bundle/nsis/`.

Use `npm run dev` to launch the tray app during development. See [Contributing](CONTRIBUTING.md) for test guidance.

## License

Copyright © 2026 shrimpdev. Distributed under GPL-3.0-only. See [LICENSE](LICENSE).
