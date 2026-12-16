# Changelog

This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [v1.0.0](https://shrimpdev.win/en/programs/tailnet-mount/)

Initial international release for Windows 10 and 11 (x64).

### Added

- Discover Tailscale peers, browse SMB shares and map folders to drive letters from the Windows tray.
- Reconnect saved drives when hosts return. Disconnect a drive without losing its settings, or remove it from the saved list.
- Protect open files during automatic disconnects and optionally save SMB credentials in Windows Credential Manager.
- Share local folders with read-only access by default and a Windows Firewall rule scoped to the Tailscale adapter.
- Choose English, Korean, Japanese or Simplified Chinese, switch themes, pin the tray window and start at sign-in.
- Install TailnetMount for the current user. Choose a language, startup behavior and desktop shortcut in one setup window. The wizard includes the NSIS installer.
