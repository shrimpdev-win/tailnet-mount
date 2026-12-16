# Security policy

## Report a vulnerability privately

Email **[shrimpdev001@gmail.com](mailto:shrimpdev001@gmail.com)** with the subject “TailnetMount security report”. Keep sensitive details out of public issues and pull requests.

Include the affected app and Windows versions, prerequisites, minimal steps using fictional devices, expected behavior and impact. For access-control findings, describe the permissions of the accounts involved. Remove passwords, keys, real tailnet names, addresses, paths and personal files. Send a short initial description if a sensitive sample needs a separate transfer method.

## Security boundaries

- **Remote devices.** The app validates SMB targets against peers reported by the local Tailscale client and limits addresses to the [Tailscale CGNAT IPv4 range](https://tailscale.com/docs/concepts/tailscale-ip-addresses) (`100.64.0.0/10`), excluding reserved endpoints. Address range alone cannot establish peer identity. Tailnet policy and the remote SMB server still determine access.
- **Tailscale client.** To run `tailscale.exe`, the app checks standard Program Files locations and machine-wide installation records. It requires a local fixed drive, rejects reparse points along the path and ignores the process `PATH`.
- **Login.** The app checks the selected peer and tailnet IDs against the local client's records before SMB login and rechecks identity after connecting. If the identity changes, the app tries to close the IPC session without forcing a disconnect.
- **Credentials.** Saving a password is optional and uses Windows Credential Manager. The app records the IP, peer ID, tailnet ID and username in its configuration. If the peer or tailnet record is missing or mismatched, the app flags the saved credential and skips username autofill. These records cannot prove who last changed a Windows credential.
- **Passwords.** The app keeps passwords out of its configuration file. Rust clears its owned password buffers with volatile zero writes when it releases them. This covers those buffers only. WebView, IPC and Windows can have separate copies.
- **Local paths.** The app rejects network paths, sensitive locations and reparse points in the selected folder path. It compares folder identities, holds a directory handle during changes and rechecks paths in the elevated operation. These checks reduce time-of-check to time-of-use (TOCTOU) risks. Review the contents of a folder before sharing it.
- **Permissions.** Creating or changing local shares requires administrator approval. A new share defaults to read access for the initiating Windows account. Filesystem permissions also apply. The app checks the share and its permissions before changing a managed entry.
- **Firewall.** The app scopes its inbound TCP 445 allow rule to the Tailscale interface, the local Tailscale IPv4 address and remote addresses in `100.64.0.0/10`. This rule applies to the SMB service on the host. It does not isolate individual folders or revoke access granted by other rules.
- **Sharing prompts.** Before creating a share or granting write access, the app asks for confirmation if firewall exposure appears broader than the tailnet or cannot be determined. When stopping a share, it asks for confirmation if remote files are open or the check fails. Ask remote users to save their work first.

## Windows setup and removal

Download the installer from the [official site](https://shrimpdev.win/en/programs/tailnet-mount/). The current build process produces unsigned installers. In PowerShell, run `Get-FileHash -Algorithm SHA256 -LiteralPath .\TailnetMount_1.0.1_x64-setup.exe` and compare the result with a trusted SHA-256 value for that exact file. Stop if they differ. A hash alone cannot authenticate the publisher.

The modern installer excludes the working directory from its default DLL search and verifies the embedded NSIS package before running it. Silent installs and the wizard require a validated local installation folder. With `allowDowngrades` set to `false`, NSIS blocks unattended downgrades. Interactive setup requires removal of the newer version first.

Uninstalling leaves Windows shares, saved credentials and drive settings in place, even if you remove WebView data and installer settings. Stop unwanted shares before uninstalling and remove unused credentials in Windows Credential Manager.

## If exposure is reported or unknown

Pause sharing sensitive folders. Review Windows Firewall profiles and other inbound SMB rules, then check the tailnet policy, share permissions and filesystem permissions. Confirm access from an authorized test account before resuming. See [Microsoft’s SMB traffic guidance](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-secure-traffic).
