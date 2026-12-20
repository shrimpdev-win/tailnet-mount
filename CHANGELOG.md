# Changelog

This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [v1.1.0](https://shrimpdev.win/en/programs/tailnet-mount/) — 2026-12-20

Major security architecture, desktop UI/UX, brand icon, and setup DPI sizing upgrade for Windows 10 and 11 (x64).

### Security

- Add a Windows DPAPI-encrypted fail-closed security policy store (`%APPDATA%\TailnetMount\security.dat`) with post-initialization deletion/tamper detection and migrate credential ownership metadata out of plaintext `config.json`, while keeping disconnect, share removal, firewall cleanup, and emergency lock available for recovery.
- Enforce per-peer outbound blocking and inbound Windows Firewall allowlist/block rules (`TailnetMount-SMB-Tailnet-In` and `TailnetMount-SMB-Tailnet-Block`) with drift healing, pre-mutation snapshot rollback, immediate revocation of disallowed remote SMB sessions, fail-closed >64 peer overflow handling, and SHA-256 verified pinned script/payload execution.
- Add zero-UAC host SMB security posture diagnostics (legacy SMBv1 and insecure guest authentication with GPO precedence) and one-click **Emergency Lock** (tray menu, Share Folders header, and Security settings) to stop all managed shares, terminate active remote SMB sessions, and remove TailnetMount firewall rules.
- Harden Tailscale CLI verification with Authenticode signer/revocation checks (with one-time cold-CRL fallback) and pinned `FILE_SHARE_READ` anti-TOCTOU handles; reject `ShareeNode`, expired, foreign, and colliding peer entries; require SMB3 encryption (`-EncryptData $true`) and Access-Based Enumeration on managed shares; enforce `LOAD_LIBRARY_SEARCH_SYSTEM32`, `/DEPENDENTLOADFLAG:0x800`, `WEBVIEW2_*` environment scrubbing, `frame-ancestors 'none'` CSP, and automated policy checks (`scripts/check-policy.py`).

### Added

- Add a right-click context menu (`#row-ctx`, `⋯` button, and keyboard `ContextMenu`/`Shift+F10`) on every peer row for custom aliases, IP copy, per-peer block (red access-restriction badge and card highlight), inbound share allow toggle, hide/show peer, and bulk-hide offline PCs with Undo toast and collapsible hidden bar.
- Redesign Settings into a structured 3-tab dialog (**Security**, **General**, **About**) with full per-peer access rule management (including offline/removed PCs), live host SMB security checks, Emergency Lock, startup/pin toggles, 4-language/3-theme selectors, and hidden/alias bulk reset.

### Changed

- Lock outer window scrolling so only inner peer, share, and settings viewports scroll cleanly; convert notifications to non-shifting floating toasts with inline Undo / Apply actions; keep peer IP and status visible in expanded headers and pin a compact security summary bar in **Share Folders**.
- Replace the app and installer iconography with a high-contrast mint-and-coral dual-drive brand icon and refreshed NSIS bitmaps.

### Fixed

- Fix oversized DPI scaling in the Modern Custom WebView2 Setup Builder by applying `FitSize` correction so the wizard opens at its intended compact `420×452` logical size across Windows display scaling levels.

## [v1.0.1](https://shrimpdev.win/en/programs/tailnet-mount/) — 2026-12-17

Security and reliability hardening release for Windows 10 and 11 (x64).

### Security

- Require explicit confirmation before creating a local share or expanding to write access when Windows Firewall exposure is broader than Tailscale or cannot be verified, rolling back newly created rules on abort.
- Check for open remote files (`Get-SmbOpenFile`) and re-verify locked folder identity before stopping a managed share, requiring explicit confirmation if files are open or cannot be inspected.
- Verify the selected `peerId` and `tailnetId` before SMB login, attempt non-force cleanup of newly created `IPC$` or drive mappings if peer identity changes immediately after connection, and track non-secret credential ownership metadata so foreign or mismatched Windows Credential Manager entries are flagged instead of auto-filled.
- Preserve pending firewall cleanup and pending share creation state across partial failures so orphaned firewall rules can be retried in-app and verified managed shares can be recovered safely.
- Restrict `tailscale.exe` discovery to standard machine installation paths with ancestor/file reparse-point checks (removing untrusted `PATH` fallback), expand Tailscale reserved IP filtering, and bound `config.json` reads/writes to 1 MiB with deduplicated corrupt backups.
- Clear unsubmitted passwords when collapsing forms, switching tabs/filters, or hiding the window; clear stale folder selections on cancel/hide; omit manual path-copy guidance on drive identity verification errors.
- Harden the setup wizard with restricted DLL search directories (`SetDefaultDllDirectories`), block silent `/S` upgrades over non-standard custom install locations, disable installer downgrades (`allowDowngrades: false`), clarify preserved items on the uninstall cleanup checkbox in all 4 languages, and pin GitHub Actions by commit SHA with `--locked` Cargo checks.

## [v1.0.0](https://shrimpdev.win/en/programs/tailnet-mount/)

Initial international release for Windows 10 and 11 (x64).

### Added

- Discover Tailscale peers, browse SMB shares and map folders to drive letters from the Windows tray.
- Reconnect saved drives when hosts return. Disconnect a drive without losing its settings, or remove it from the saved list.
- Protect open files during automatic disconnects and optionally save SMB credentials in Windows Credential Manager.
- Share local folders with read-only access by default and a Windows Firewall rule scoped to the Tailscale adapter.
- Choose English, Korean, Japanese or Simplified Chinese, switch themes, pin the tray window and start at sign-in.
- Install TailnetMount for the current user. Choose a language, startup behavior and desktop shortcut in one setup window. The wizard includes the NSIS installer.
