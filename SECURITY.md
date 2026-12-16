# Security policy

## Report a vulnerability privately

Email **[shrimpdev001@gmail.com](mailto:shrimpdev001@gmail.com)** with the subject “TailnetMount security report”. Keep sensitive details out of public issues and pull requests.

Include the affected app and Windows versions, prerequisites, minimal steps using fictional devices, expected behavior and impact. For access-control findings, describe the permissions of the accounts involved. Remove passwords, keys, real tailnet names, addresses, paths and personal files. Send a short initial description if a sensitive sample needs a separate transfer method.

## Security boundaries

- **Remote devices.** The app validates SMB targets against peers reported by the local Tailscale client and limits addresses to the [Tailscale CGNAT IPv4 range](https://tailscale.com/docs/concepts/tailscale-ip-addresses) (`100.64.0.0/10`), excluding reserved endpoints. Address range alone cannot establish peer identity. Tailnet policy and the remote SMB server still determine access.
- **Credentials.** Saving a password is optional and uses Windows Credential Manager. The app keeps passwords out of its configuration file. Rust clears its owned password buffers with volatile zero writes when it releases them. This covers those buffers only. WebView, IPC and Windows can have separate copies.
- **Local paths.** The app rejects network paths, sensitive locations and reparse points in the selected folder path. It compares folder identities, holds a directory handle during changes and rechecks paths in the elevated operation. These checks reduce time-of-check to time-of-use (TOCTOU) risks. Review the contents of a folder before sharing it.
- **Permissions.** Creating or changing local shares requires administrator approval. A new share defaults to read access for the initiating Windows account. Filesystem permissions also apply. The app checks the share and its permissions before changing a managed entry.
- **Firewall.** The app scopes its inbound TCP 445 allow rule to the Tailscale interface, the local Tailscale IPv4 address and remote addresses in `100.64.0.0/10`. This rule applies to the SMB service on the host. It does not isolate individual folders or revoke access granted by other rules.

## If exposure is reported or unknown

Pause sharing sensitive folders. Review Windows Firewall profiles and other inbound SMB rules, then check the tailnet policy, share permissions and filesystem permissions. Confirm access from an authorized test account before resuming. See [Microsoft’s SMB traffic guidance](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-secure-traffic).
