//! 공유 설정은 호출자 SID와 검증된 로컬 경로를 사용한다.
use crate::i18n::{tr, Msg};
use crate::tailscale::CREATE_NO_WINDOW;
use crate::{config, validate};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    LocalFree, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, LookupAccountSidW, TokenUser, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, CREATE_NEW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_DELETE_ON_CLOSE,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CurrentUser {
    pub sid: String,
    pub display_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShareError {
    Cancelled,
    Timeout,
    ExposureConfirmRequired { exposure: String },
    OpenFilesConfirmRequired { count: Option<u32> },
    Failed(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareOutcome {
    pub clean_path: Option<std::path::PathBuf>,
    pub read_only: Option<bool>,
    /// "tailnet_only" | "broader_firewall" | "unknown"
    pub exposure: String,
    pub other_writers: bool,
    pub share_exists: bool,
    pub firewall_removed: bool,
    pub warning: Option<String>,
}

const FW_RULE_NAME: &str = "TailnetMount-SMB-Tailnet-In";
static PENDING_RESULT: Mutex<Option<PathBuf>> = Mutex::new(None);

pub(crate) fn with_caller_sid<T>(
    use_sid: impl FnOnce(windows_sys::Win32::Security::PSID) -> T,
) -> Result<T, String> {
    let mut token = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(tr(Msg::AccountError).into());
    }
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut size = 0;
    unsafe { GetTokenInformation(token.as_raw_handle(), TokenUser, null_mut(), 0, &mut size) };
    if size < std::mem::size_of::<TOKEN_USER>() as u32 || size > 65536 {
        return Err(tr(Msg::AccountError).into());
    }
    // TOKEN_USER 포인터 정렬을 보장한다.
    let mut storage = vec![0usize; (size as usize).div_ceil(std::mem::size_of::<usize>())];
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            storage.as_mut_ptr().cast(),
            size,
            &mut size,
        )
    } == 0
    {
        return Err(tr(Msg::AccountError).into());
    }
    let raw = unsafe { (*storage.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    if raw.is_null() {
        return Err(tr(Msg::AccountError).into());
    }
    Ok(use_sid(raw))
}

pub fn current_user() -> Result<CurrentUser, String> {
    with_caller_sid(|raw| {
        let mut ptr = null_mut();
        if unsafe { ConvertSidToStringSidW(raw, &mut ptr) } == 0 || ptr.is_null() {
            return Err(tr(Msg::AccountError).into());
        }
        let sid = unsafe {
            let mut n = 0;
            while n < 256 && *ptr.add(n) != 0 {
                n += 1;
            }
            let s = String::from_utf16(std::slice::from_raw_parts(ptr, n));
            LocalFree(ptr.cast());
            s.map_err(|_| tr(Msg::AccountError))?
        };
        let (mut n, mut d, mut kind) = (0, 0, 0);
        unsafe {
            LookupAccountSidW(
                null(),
                raw,
                null_mut(),
                &mut n,
                null_mut(),
                &mut d,
                &mut kind,
            )
        };
        if n == 0 || n > 32768 || d > 32768 {
            return Err(tr(Msg::AccountError).into());
        }
        let mut name = vec![0u16; n as usize];
        let mut domain = vec![0u16; d as usize];
        if unsafe {
            LookupAccountSidW(
                null(),
                raw,
                name.as_mut_ptr(),
                &mut n,
                domain.as_mut_ptr(),
                &mut d,
                &mut kind,
            )
        } == 0
        {
            return Err(tr(Msg::AccountError).into());
        }
        let name = String::from_utf16(&name[..n as usize]).map_err(|_| tr(Msg::AccountError))?;
        let domain =
            String::from_utf16(&domain[..d as usize]).map_err(|_| tr(Msg::AccountError))?;
        let display_name = if domain.is_empty() {
            name
        } else {
            format!(r"{domain}\{name}")
        };
        Ok(CurrentUser { sid, display_name })
    })?
}

fn cut_utf16(s: &str, limit: usize) -> String {
    let mut units = 0;
    s.chars()
        .take_while(|c| {
            units += c.len_utf16();
            units <= limit
        })
        .collect()
}

pub fn share_name_for(path: &Path, taken: &[String]) -> String {
    let raw = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let filtered: String = raw
        .chars()
        .filter(|c| !validate::invalid_share_char(*c))
        .collect();
    let mut base = cut_utf16(filtered.trim(), 64)
        .trim_end_matches(|c: char| c.is_whitespace() || matches!(c, '$' | '.'))
        .to_owned();
    if !validate::is_valid_share_name(&base) {
        base = "share".into();
    }
    let keys: HashSet<_> = taken.iter().map(|s| validate::share_key(s)).collect();
    let mut name = base.clone();
    let mut n = 2;
    while keys.contains(&validate::share_key(&name)) {
        let suffix = n.to_string();
        name = cut_utf16(&base, 64 - suffix.len()) + &suffix;
        n += 1;
    }
    name
}

fn base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);

    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;

        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ElevatedPayload<'a> {
    request_id: &'a str,
    operation: &'a str,
    name: &'a str,
    path: &'a str,
    account_sid: &'a str,
    self_tailnet_ip: &'a str,
    result_path: &'a str,
    read_only: bool,
    remove_firewall: bool,
    allow_broader: bool,
    force_open_files: bool,
    rule_name: &'static str,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ElevatedResult {
    request_id: String,
    ok: bool,
    code: String,
    #[serde(rename = "safeMessage")]
    _safe_message: String,
    read_only: Option<bool>,
    exposure: String,
    other_writers: bool,
    share_exists: bool,
    firewall_removed: bool,
    open_files_count: Option<u32>,
}

const LAUNCHER: &str = r#"
$ErrorActionPreference = 'Stop'
try {
    $encoded = $env:TAILNETMOUNT_COMMAND
    if ($encoded -cnotmatch '^[A-Za-z0-9+/=]+$') { exit 10 }
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = Join-Path $PSHOME 'powershell.exe'
    $start.UseShellExecute = $true
    $start.Verb = 'RunAs'
    $start.WindowStyle = 'Hidden'
    $start.Arguments = '-NoProfile -NonInteractive -EncodedCommand ' + $encoded
    $p = [Diagnostics.Process]::Start($start)
    if (-not $p.WaitForExit(120000)) {
        exit 12
    }
    if ($p.ExitCode -eq 13) { exit 13 }
    if ($p.ExitCode -ne 0) { exit 11 }
    exit 0
} catch {
    $ex = $_.Exception
    while ($null -ne $ex) {
        if ($ex.NativeErrorCode -eq 1223 -or ($ex.HResult -band 65535) -eq 1223) { exit 1223 }
        $ex = $ex.InnerException
    }
    exit 10
}
"#;

const ELEVATED_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$req = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($PayloadB64)) | ConvertFrom-Json
$guard = [Threading.Mutex]::new($false, 'Local\TailnetMount.ShareWrite')
try { if (!$guard.WaitOne(0)) { exit 13 } } catch [Threading.AbandonedMutexException] {}
$out = [IO.File]::Open($req.resultPath,'Open','ReadWrite',([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
$nonce = [byte[]]::new(32)
if ($out.Length -ne 32 -or $out.Read($nonce,0,32) -ne 32 -or [Text.Encoding]::ASCII.GetString($nonce) -cne [IO.Path]::GetFileNameWithoutExtension($req.resultPath).Substring(4)) { exit 11 }
$out.Position = 0
$r = @{requestId=$req.requestId;ok=$false;code='request';safeMessage='';readOnly=$null;exposure='unknown';otherWriters=$false;shareExists=$false;firewallRemoved=$false}
$rule = 'TailnetMount-SMB-Tailnet-In'
$newRule = $false
$created = $false
$restore = $null

# include add,mode,remove
function Find-Share {
    $s = @(Get-SmbShare -ErrorAction Stop | Where-Object { $_.Name -eq $req.name })
    if ($s.Count -gt 1 -or ($s.Count -and ($s[0].Special -or $s[0].ShareType -ne 'FileSystemDirectory'))) { throw 'scope' }
    if ($s.Count) { return $s[0] }
}
function Assert-Path {
    $dir = Get-Item -LiteralPath $req.path -Force -ErrorAction Stop
    if (!$dir.PSIsContainer -or $dir.FullName -ne $req.path) { throw 'path' }
    while ($dir) {
        if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'link' }
        $dir = $dir.Parent
    }
}
# include all
function Find-Rule {
    Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop | Where-Object { $_.Name -eq $rule }
}
function Assert-Rule($item,$removing=$false) {
    $a = $item | Get-NetFirewallAddressFilter
    $p = $item | Get-NetFirewallPortFilter
    $i = $item | Get-NetFirewallInterfaceFilter
    $ip = $a.LocalAddress -join ','
    $alias = $i.InterfaceAlias -join ','
    if ($item.Name -ne $rule -or $item.DisplayName -ne 'TailnetMount SMB (Tailscale)' -or
        $item.Enabled -ne 'True' -or $item.Direction -ne 'Inbound' -or $item.Action -ne 'Allow' -or
        $item.Profile -ne 'Any' -or !$alias -or $alias -eq 'Any' -or
        $ip -notmatch '^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}$' -or
        (!$removing -and ($alias -ne $tsIf -or $ip -ne $req.selfTailnetIp)) -or
        ($a.RemoteAddress -join ',') -notin @('100.64.0.0/10','100.64.0.0/255.192.0.0') -or
        ($item | Get-NetFirewallApplicationFilter).Program -ne 'Any' -or
        ($item | Get-NetFirewallServiceFilter).Service -ne 'Any' -or
        $p.Protocol -notin @('TCP','6') -or ($p.LocalPort -join ',') -ne '445') { throw 'rule' }
    if ($removing -and $alias -ne 'Tailscale' -and !(Get-NetAdapter | Where-Object { $_.Name -eq $alias -and $_.InterfaceDescription -like 'Tailscale*' })) { throw 'owner' }
}
function Remove-OwnedRule {
    $items = @(Find-Rule)
    if (!$items.Count) { return }
    if ($items.Count -ne 1) { throw 'owner' }
    Assert-Rule $items[0] $true
    Remove-NetFirewallRule -InputObject $items[0] -ErrorAction Stop
    if (Find-Rule) { throw 'cleanup' }
}
# include add,mode
function Get-Exposure {
    $rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -Enabled True -Direction Inbound -Action Allow -ErrorAction Stop)
    $own = @($rules | Where-Object { $_.Name -eq $rule })
    if ($own.Count -ne 1) { throw 'policy' }
    Assert-Rule $own[0]
    try {
        $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
        if (!$profiles.Count) { return 'unknown' }
        if ($profiles | Where-Object { $_.Enabled -ne 'True' -or $_.DefaultInboundAction -eq 'Allow' }) { return 'broader_firewall' }
        $others = @($rules | Where-Object { $_.Name -ne $rule })
        $filters = @($others | Get-NetFirewallPortFilter)
        if ($filters.Count -ne $others.Count) { return 'unknown' }
        foreach ($p in $filters) {
            if (!$p.Protocol -or !$p.LocalPort) { return 'unknown' }
            if ($p.Protocol -notin @('TCP','6','Any','256')) { continue }
            foreach ($port in $p.LocalPort) {
                if ($port -notin @('445','Any') -and !($port -match '^(\d+)-(\d+)$' -and [int]$Matches[1] -le 445 -and [int]$Matches[2] -ge 445)) { continue }
                $ruleSet = @($p | Get-NetFirewallRule)
                if ($ruleSet.Count -ne 1) { return 'unknown' }
                $other = $ruleSet[0]
                $program = ($other | Get-NetFirewallApplicationFilter).Program
                if (!$program -or @($program).Count -ne 1) { return 'unknown' }
                if ($program -notin @('Any','System')) { continue }
                $service = ($other | Get-NetFirewallServiceFilter).Service
                if (!$service -or @($service).Count -ne 1) { return 'unknown' }
                if ($service -notin @('Any','LanmanServer')) { continue }
                $addr = $other | Get-NetFirewallAddressFilter
                $iface = ($other | Get-NetFirewallInterfaceFilter).InterfaceAlias
                if (!$addr.RemoteAddress -or !$addr.LocalAddress -or !$iface) { return 'unknown' }
                if (($iface -join ',') -eq $tsIf -and ($addr.LocalAddress -join ',') -eq $req.selfTailnetIp -and ($addr.RemoteAddress -join ',') -in @('100.64.0.0/10','100.64.0.0/255.192.0.0')) { continue }
                if ($other.Profile -ne 'Any') { return 'unknown' }
                return 'broader_firewall'
            }
        }
        return 'tailnet_only'
    } catch { return 'unknown' }
}
function Acl-Key($sddl) {
    $sd = [Security.AccessControl.RawSecurityDescriptor]::new($sddl)
    $raw = [byte[]]::new($sd.BinaryLength)
    $sd.GetBinaryForm($raw,0)
    return [Convert]::ToBase64String($raw)
}
function Confirm-Rights($restoring=$false) {
    $share = Find-Share
    if (!$share -or $share.Path -ne $req.path) { throw 'path' }
    $r.shareExists = $true
    if (!$restoring -and $restore -and (Acl-Key $share.SecurityDescriptor) -cne (Acl-Key $next)) { throw 'changed' }
    $dacl = ([Security.AccessControl.RawSecurityDescriptor]::new($share.SecurityDescriptor)).DiscretionaryAcl
    $found = 0
    $uncertain = $false
    foreach ($ace in $dacl) {
        if ($ace.AceType -ne 'AccessAllowed' -or [int]$ace.AceFlags -ne 0 -or $ace.AccessMask -notin @(0x1200a9,0x1301bf,0x1f01ff)) { $uncertain = $true; continue }
        if ($ace.SecurityIdentifier -eq $sid) {
            $found++
            $observed = $ace.AccessMask -eq 0x1200a9
            if (!$restoring -and $ace.AccessMask -ne $mask) { throw 'acl' }
        } elseif ($ace.AccessMask -ne 0x1200a9) { $r.otherWriters = $true }
    }
    $entries = @(Get-SmbShareAccess -Name $req.name -ErrorAction Stop)
    if (!$entries.Count) { throw 'acl' }
    foreach ($entry in $entries) {
        if ($entry.AccessControlType -ne 'Allow' -or $entry.AccessRight -eq 'Custom') { $uncertain = $true }
    }
    if ($found -ne 1) { throw 'acl' }
    if ($uncertain) { $r.readOnly = $null; $r.otherWriters = $true }
    else { $r.readOnly = $observed }
}
# include all
try {
    if ($req.ruleName -ne $rule) { throw 'request' }
# include cleanup_firewall
    if ($req.operation -ne 'cleanup_firewall' -or !$req.removeFirewall) { throw 'request' }
    $r.code = 'cleanup'
    Remove-OwnedRule
    $r.firewallRemoved = $true
# include add,mode,remove
    $r.code = 'lookup'
    $share = Find-Share
    if ($req.operation -eq 'remove') {
# include remove
        $r.code = 'remove'
        if ($share) {
            if (!$req.path -or $share.Path -ne $req.path) { throw 'path' }
            Assert-Path
            if (!$req.forceOpenFiles) {
                $cnt = $null
                try {
                    $root = [IO.Path]::GetFullPath($share.Path).TrimEnd('\')
                    $prefix = $root + '\'
                    $cnt = @(Get-SmbOpenFile -ErrorAction Stop | Where-Object {
                        $raw = [string]$_.Path
                        if ($raw.StartsWith('\\?\')) { $raw = $raw.Substring(4) }
                        if ($raw -notmatch '^[a-z]:[\\/]') { throw 'path' }
                        $path = [IO.Path]::GetFullPath($raw).TrimEnd('\')
                        $path.Equals($root,[StringComparison]::OrdinalIgnoreCase) -or $path.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)
                    }).Count
                } catch { $cnt = $null }
                if ($null -eq $cnt -or $cnt -gt 0) {
                    $r.ok = $false
                    $r.code = 'open_files'
                    $r.openFilesCount = $cnt
                    throw 'confirm'
                }
            }
            Remove-SmbShare -Name $req.name -Force -ErrorAction Stop
        }
        $r.shareExists = $null -ne (Find-Share)
        if ($r.shareExists) { throw 'exists' }
        if ($req.removeFirewall) {
            $r.code = 'cleanup'
            try { Remove-OwnedRule; $r.firewallRemoved = $true } catch { $r.firewallRemoved = $false }
        }
# include add,mode,remove
    } else {
# include add,mode
        $r.code = 'account'
        $sid = [Security.Principal.SecurityIdentifier]::new($req.accountSid)
        $account = $sid.Translate([Security.Principal.NTAccount]).Value
        $mask = if ($req.readOnly) { 0x1200a9 } else { 0x1301bf }
        $r.code = 'path'
        Assert-Path
        $r.code = 'tunnel'
        $adapters = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and ($_.Name -eq 'Tailscale' -or $_.InterfaceDescription -like 'Tailscale*') })
        if ($adapters.Count -ne 1) { throw 'adapter' }
        $tsIf = $adapters[0].Name
        $ips = @(Get-NetIPAddress -InterfaceIndex $adapters[0].ifIndex -AddressFamily IPv4 | Select-Object -ExpandProperty IPAddress)
        if ($ips -notcontains $req.selfTailnetIp) { throw 'address' }
        if ($req.operation -eq 'add') {
# include add
            $r.code = 'duplicate'
            if ($share) { throw 'duplicate' }
            $r.code = 'firewall'
            $existing = @(Find-Rule)
            if (!$existing.Count) {
                New-NetFirewallRule -Name $rule -DisplayName 'TailnetMount SMB (Tailscale)' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 445 -InterfaceAlias $tsIf -LocalAddress $req.selfTailnetIp -RemoteAddress '100.64.0.0/10' -Profile Any -ErrorAction Stop | Out-Null
                $newRule = $true
            } elseif ($existing.Count -eq 1) { Assert-Rule $existing[0] } else { throw 'rule' }
            $r.exposure = Get-Exposure
            if (!$req.allowBroader -and $r.exposure -ne 'tailnet_only') {
                $r.ok = $false
                $r.code = 'exposure_confirm'
                throw 'confirm'
            }
            $r.code = 'path'
            Assert-Path
            $r.code = 'create'
            if ($req.readOnly) {
                New-SmbShare -Name $req.name -Path $req.path -ReadAccess $account -CachingMode None -ErrorAction Stop | Out-Null
            } else {
                New-SmbShare -Name $req.name -Path $req.path -ChangeAccess $account -CachingMode None -ErrorAction Stop | Out-Null
            }
            $created = $true
# include add,mode
        } elseif ($req.operation -eq 'mode') {
# include mode
            try { $r.exposure = Get-Exposure } catch { $r.exposure = 'unknown' }
            if (!$req.readOnly -and !$req.allowBroader -and $r.exposure -ne 'tailnet_only') {
                $r.ok = $false
                $r.code = 'exposure_confirm'
                throw 'confirm'
            }
            $r.code = 'path'
            $share = Find-Share
            if (!$share -or $share.Path -ne $req.path) { throw 'path' }
            $r.code = 'acl'
            $original = $share.SecurityDescriptor
            $sd = [Security.AccessControl.RawSecurityDescriptor]::new($original)
            $mine = @($sd.DiscretionaryAcl | Where-Object { $_.SecurityIdentifier -eq $sid -and $_.AceType -eq 'AccessAllowed' })
            if ($mine.Count -ne 1 -or $mine[0].IsInherited) { throw 'acl' }
            if ($mine[0].AccessMask -notin @(0x1200a9,0x1301bf,0x1f01ff)) { throw 'custom' }
            $mine[0].AccessMask = $mask
            $next = $sd.GetSddlForm([Security.AccessControl.AccessControlSections]::All)
            $before = Find-Share
            if (!$before -or $before.Path -ne $req.path -or (Acl-Key $before.SecurityDescriptor) -cne (Acl-Key $original)) { throw 'changed' }
            Set-SmbShare -Name $req.name -SecurityDescriptor $next -Force -ErrorAction Stop | Out-Null
            $restore = $original
# include add,mode
        } else { throw 'operation' }
        $r.code = 'verify'
        Confirm-Rights
# include add,mode,remove
    }
# include all
    $r.ok = $true
    $r.code = if ($req.removeFirewall -and !$r.firewallRemoved) { 'cleanup' } else { 'ok' }
} catch {
# include add,mode
    try {
        if ($created -or $restore) {
            $s = Find-Share
            if (!$s -or $s.Path -ne $req.path) { throw 'changed' }
            if ($created) {
                Remove-SmbShare -Name $req.name -Force -ErrorAction Stop
                $r.shareExists = $null -ne (Find-Share)
                if ($r.shareExists) { throw 'rollback' }
            }
            if ($restore) {
                if ((Acl-Key $s.SecurityDescriptor) -cne (Acl-Key $next)) { throw 'changed' }
                Set-SmbShare -Name $req.name -SecurityDescriptor $restore -Force -ErrorAction Stop | Out-Null
                $restored = Find-Share
                if (!$restored -or $restored.Path -ne $req.path -or (Acl-Key $restored.SecurityDescriptor) -cne (Acl-Key $restore)) { throw 'rollback' }
                $r.otherWriters = $false
                Confirm-Rights $true
            }
        }
    } catch { $r.code = 'rollback'; $r.readOnly = $null; $r.otherWriters = $true }
    if ($newRule) {
        try { Remove-OwnedRule } catch { $r.code = 'rollback' }
    }
# include all
}
$bytes = [Text.Encoding]::UTF8.GetBytes(($r | ConvertTo-Json -Compress))
try { $out.Write($bytes,0,$bytes.Length); $out.SetLength($bytes.Length); $out.Flush() } finally { $out.Dispose(); $guard.ReleaseMutex(); $guard.Dispose() }
exit 0
"#;

impl From<Msg> for ShareError {
    fn from(key: Msg) -> Self {
        failure(tr(key))
    }
}

fn failure(message: &str) -> ShareError {
    ShareError::Failed(message.into())
}

fn safe_error(code: &str) -> ShareError {
    failure(match code {
        "account" => tr(Msg::AccountError),
        "path" => tr(Msg::PathMismatch),
        "lookup" => tr(Msg::ShareLookup),
        "tunnel" => tr(Msg::Tunnel),
        "firewall" => tr(Msg::Firewall),
        "duplicate" => tr(Msg::DuplicateShare),
        "create" => tr(Msg::RegisterShare),
        "acl" => tr(Msg::ShareAcl),
        "verify" => tr(Msg::VerifyAcl),
        "remove" => tr(Msg::RemoveShare),
        "cleanup" => tr(Msg::Cleanup),
        "rollback" => tr(Msg::Rollback),
        _ => tr(Msg::ResultError),
    })
}

// 입력은 고정 스크립트 블록의 단일 Base64 인수로만 전달한다.
fn encode_command(script: &str) -> String {
    base64(
        &script
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    )
}

// Windows 명령 길이 한도에 맞춰 작업에 필요한 고정 구간만 포함한다.
fn script_for(operation: &str) -> String {
    let mut include = true;
    ELEVATED_SCRIPT
        .lines()
        .map(str::trim)
        .filter(|line| {
            if let Some(ops) = line.strip_prefix("# include ") {
                include = ops == "all" || ops.split(',').any(|op| op == operation);
                return false;
            }
            include
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn elevated_command(req: &ElevatedPayload<'_>) -> Result<String, ShareError> {
    let data = serde_json::to_vec(req).map_err(|_| failure(tr(Msg::ResultError)))?;
    let body = script_for(req.operation);
    let script = format!(
        "& {{ param([string]$PayloadB64)\n{body}\n}} '{}'",
        base64(&data)
    );
    let encoded = encode_command(&script);
    if encoded.len() > 31500 {
        return Err(failure(tr(Msg::SharePathLength)));
    }
    Ok(encoded)
}

struct ResultFile {
    path: PathBuf,
    file: File,
    _directory: File,
}

impl ResultFile {
    fn create(caller_sid: &str) -> Result<Self, ShareError> {
        let dir = config::local_app_dir()?.join("run");
        config::check_storage_path(&dir)?;
        let err = |_: std::io::Error| failure(tr(Msg::ShareTemp));
        fs::create_dir_all(&dir).map_err(err)?;
        let directory = lock_dir(&dir)?;
        config::check_storage_path(&dir)?;
        let id = config::random_hex::<16>()?;
        let path = dir.join(format!("res-{id}.json"));
        // 상속을 차단하고 요청 계정, 관리자, SYSTEM에만 접근을 허용한다.
        let sddl: Vec<_> = format!("D:P(A;;FA;;;{caller_sid})(A;;FA;;;BA)(A;;FA;;;SY)")
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let wide: Vec<_> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut sd = null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        } == 0
        {
            return Err(failure(tr(Msg::ResultError)));
        }
        let attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        // 파일 교체를 막고 승격 프로세스까지 핸들을 닫으면 OS가 정리한다.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                &attrs,
                CREATE_NEW,
                FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        unsafe {
            LocalFree(sd);
        }
        if handle == INVALID_HANDLE_VALUE {
            return Err(failure(tr(Msg::ResultError)));
        }
        let mut file = unsafe { File::from_raw_handle(handle) };
        file.write_all(id.as_bytes())
            .and_then(|_| file.sync_all())
            .and_then(|_| file.rewind())
            .map_err(err)?;
        Ok(Self {
            path,
            file,
            _directory: directory,
        })
    }

    fn read(&self) -> Result<ElevatedResult, ShareError> {
        let mut data = Vec::new();
        (&self.file)
            .take(8193)
            .read_to_end(&mut data)
            .map_err(|_| failure(tr(Msg::ResultError)))?;
        if data.len() > 8192 {
            return Err(failure(tr(Msg::ResultError)));
        }
        serde_json::from_slice(&data).map_err(|_| failure(tr(Msg::ResultError)))
    }
}

fn lock_dir(dir: &Path) -> Result<File, ShareError> {
    OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dir)
        .map_err(|_| safe_error("path"))
}

fn launch(req: &ElevatedPayload<'_>) -> Result<(), ShareError> {
    let command = elevated_command(req)?;
    let ps = validate::system_exe(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let launch_error = || failure(tr(Msg::Elevation));
    let mut child = Command::new(ps)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
            &encode_command(LAUNCHER),
        ])
        .env("TAILNETMOUNT_COMMAND", command)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|_| launch_error())?;
    let deadline = Instant::now() + Duration::from_secs(185);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return match status.code() {
                    Some(0) => Ok(()),
                    Some(1223) => Err(ShareError::Cancelled),
                    Some(12) => Err(ShareError::Timeout),
                    Some(10) => Err(launch_error()),
                    Some(13) => Err(failure(tr(Msg::SharePending))),
                    _ => Err(failure(tr(Msg::ResultError))),
                }
            }
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            result => {
                // 승격된 작업은 자체 잠금을 유지하며 완료 또는 복구한다.
                if child.kill().and_then(|_| child.wait()).is_err() {
                    eprintln!("{}", tr(Msg::Launcher));
                }
                return Err(if result.is_err() {
                    failure(tr(Msg::ResultError))
                } else {
                    ShareError::Timeout
                });
            }
        }
    }
}

fn reconcile_timeout() -> Result<(), ShareError> {
    let mut pending = PENDING_RESULT
        .lock()
        .map_err(|_| failure(tr(Msg::ResultError)))?;
    if let Some(path) = pending.as_ref() {
        // The elevated writer holds the delete-on-close file for the entire mutation.
        if path.try_exists().unwrap_or(true) {
            return Err(failure(tr(Msg::PendingUnknown)));
        }
        crate::smb::inspect_local_shares().map_err(|_| safe_error("lookup"))?;
        *pending = None;
        return Err(failure(tr(Msg::PendingDone)));
    }
    Ok(())
}

#[derive(Default)]
struct ShareOptions {
    read_only: bool,
    remove_firewall: bool,
    allow_broader: bool,
    force_open_files: bool,
}

fn run(
    operation: &str,
    name: &str,
    path: &str,
    self_tailnet_ip: &str,
    options: ShareOptions,
) -> Result<ShareOutcome, ShareError> {
    let cleanup = operation == "cleanup_firewall";
    if !cleanup && !validate::is_valid_share_name(name) {
        return Err(failure(tr(Msg::CheckShare)));
    }
    let removing = operation == "remove" || cleanup;
    if !removing && !validate::is_tailscale_ip(self_tailnet_ip) {
        return Err(safe_error("tunnel"));
    }
    reconcile_timeout()?;
    let account = current_user().map_err(ShareError::Failed)?;
    let request_id = config::random_hex::<16>()?;
    let result = ResultFile::create(&account.sid)?;
    let req = ElevatedPayload {
        request_id: &request_id,
        operation,
        name,
        path,
        account_sid: &account.sid,
        self_tailnet_ip,
        result_path: result
            .path
            .to_str()
            .ok_or_else(|| failure(tr(Msg::ResultError)))?,
        read_only: options.read_only,
        remove_firewall: options.remove_firewall,
        allow_broader: options.allow_broader,
        force_open_files: options.force_open_files,
        rule_name: FW_RULE_NAME,
    };
    if let Err(err) = launch(&req) {
        if err == ShareError::Timeout {
            *PENDING_RESULT.lock().unwrap_or_else(|e| e.into_inner()) = Some(result.path.clone());
        }
        return Err(err);
    }
    let outcome = checked_outcome(&req, result.read()?)?;
    if !cleanup {
        verify_local_state(&req, &outcome)?;
    }
    Ok(outcome)
}

fn checked_outcome(
    req: &ElevatedPayload<'_>,
    r: ElevatedResult,
) -> Result<ShareOutcome, ShareError> {
    if r.request_id != req.request_id {
        return Err(failure(tr(Msg::ResultError)));
    }
    let cleanup = req.operation == "cleanup_firewall";
    let removing = req.operation == "remove" || cleanup;
    if cleanup
        && (!req.remove_firewall
            || !req.name.is_empty()
            || !req.path.is_empty()
            || r.read_only.is_some()
            || r.other_writers
            || r.exposure != "unknown")
    {
        return Err(failure(tr(Msg::ResultError)));
    }
    if !r.ok && !r.firewall_removed && r.read_only.is_none() && !r.share_exists {
        match r.code.as_str() {
            "exposure_confirm"
                if !req.allow_broader
                    && (req.operation == "add" || (req.operation == "mode" && !req.read_only))
                    && matches!(r.exposure.as_str(), "broader_firewall" | "unknown")
                    && r.open_files_count.is_none() =>
            {
                return Err(ShareError::ExposureConfirmRequired {
                    exposure: r.exposure,
                });
            }
            "open_files"
                if req.operation == "remove"
                    && !req.path.is_empty()
                    && !req.force_open_files
                    && r.open_files_count != Some(0) =>
            {
                return Err(ShareError::OpenFilesConfirmRequired {
                    count: r.open_files_count,
                });
            }
            _ => {}
        }
    }
    let partial = req.operation == "remove"
        && req.remove_firewall
        && !r.share_exists
        && !r.firewall_removed
        && r.code == "cleanup";
    if !r.ok && !partial {
        return Err(safe_error(&r.code));
    }
    if r.open_files_count.is_some()
        || (!partial && r.code != "ok")
        || (!req.allow_broader
            && (req.operation == "add" || (req.operation == "mode" && !req.read_only))
            && r.exposure != "tailnet_only")
        || r.share_exists == removing
        || (!partial && r.firewall_removed != req.remove_firewall)
        || (!removing
            && match r.read_only {
                Some(mode) => mode != req.read_only,
                None => !r.other_writers,
            })
        || !matches!(
            r.exposure.as_str(),
            "tailnet_only" | "broader_firewall" | "unknown"
        )
    {
        return Err(failure(tr(Msg::ResultError)));
    }
    Ok(ShareOutcome {
        clean_path: (!removing).then(|| PathBuf::from(req.path)),
        read_only: r.read_only,
        exposure: r.exposure,
        other_writers: r.other_writers,
        share_exists: r.share_exists,
        firewall_removed: r.firewall_removed,
        warning: partial.then(|| tr(Msg::CleanupFailed).into()),
    })
}

fn verify_local_state(req: &ElevatedPayload<'_>, outcome: &ShareOutcome) -> Result<(), ShareError> {
    let shares = match crate::smb::inspect_local_shares() {
        Ok(list) => list,
        Err(_) if outcome.warning.is_some() => return Ok(()),
        Err(_) => return Err(failure(tr(Msg::ResultError))),
    };
    let key = validate::share_key(req.name);
    let found = shares.iter().find(|s| validate::share_key(&s.name) == key);
    if found.is_some() != outcome.share_exists {
        return Err(failure(tr(Msg::ResultError)));
    }
    if let Some(actual) = found {
        // 일반 사용자에게 허용된 조회 수준에서 확인 가능한 필드는 모두 대조한다.
        if actual
            .path
            .as_deref()
            .is_some_and(|p| validate::share_key(p) != validate::share_key(req.path))
            || (actual.acl_verified
                && outcome.read_only.is_some()
                && (actual.read_only != outcome.read_only
                    || actual.other_writers != outcome.other_writers))
        {
            return Err(safe_error("verify"));
        }
    }
    Ok(())
}

fn lock_identity(identity: &validate::FolderIdentity) -> Result<File, ShareError> {
    let path = &identity.canonical_path;
    let lock = lock_dir(path)?;
    let locked = validate::identity_from_handle(&lock, path.clone()).map_err(ShareError::Failed)?;
    if &locked != identity {
        return Err(safe_error("path"));
    }
    Ok(lock)
}

fn check_expected(
    identity: &validate::FolderIdentity,
    expected_path: &str,
    expected_id: Option<(u32, u32, u32)>,
) -> Result<(), ShareError> {
    let actual = (
        identity.volume_serial,
        identity.file_index_high,
        identity.file_index_low,
    );
    if identity.canonical_path != Path::new(expected_path) || expected_id != Some(actual) {
        return Err(safe_error("path"));
    }
    Ok(())
}

pub fn add(
    name: &str,
    identity: &validate::FolderIdentity,
    self_tailnet_ip: &str,
    read_only: bool,
    allow_broader_firewall: bool,
) -> Result<ShareOutcome, ShareError> {
    let path = &identity.canonical_path;
    if !validate::local_drive(path) {
        return Err(safe_error("path"));
    }
    let _lock = lock_identity(identity)?;
    if &validate::inspect_folder_identity(path).map_err(ShareError::Failed)? != identity {
        return Err(safe_error("path"));
    }
    run(
        "add",
        name,
        path.to_str().ok_or_else(|| safe_error("path"))?,
        self_tailnet_ip,
        ShareOptions {
            read_only,
            allow_broader: allow_broader_firewall,
            ..Default::default()
        },
    )
}

pub fn set_read_only(
    name: &str,
    expected_path: &str,
    expected_id: Option<(u32, u32, u32)>,
    self_tailnet_ip: &str,
    read_only: bool,
    allow_broader_firewall: bool,
) -> Result<ShareOutcome, ShareError> {
    let identity =
        validate::inspect_folder_identity(Path::new(expected_path)).map_err(ShareError::Failed)?;
    check_expected(&identity, expected_path, expected_id)?;
    let _lock = lock_identity(&identity)?;
    run(
        "mode",
        name,
        expected_path,
        self_tailnet_ip,
        ShareOptions {
            read_only,
            allow_broader: allow_broader_firewall,
            ..Default::default()
        },
    )
}

pub fn remove(
    name: &str,
    expected_path: Option<&str>,
    expected_id: Option<(u32, u32, u32)>,
    remove_firewall: bool,
    force_open_files: bool,
) -> Result<ShareOutcome, ShareError> {
    // 경로가 없으면 승격 측도 기존 공유를 삭제할 수 없고 잔여 규칙만 정리한다.
    let _lock = expected_path
        .map(|path| {
            let identity =
                validate::inspect_folder_identity(Path::new(path)).map_err(ShareError::Failed)?;
            let lock = lock_identity(&identity)?;
            check_expected(&identity, path, expected_id)?;
            Ok::<_, ShareError>(lock)
        })
        .transpose()?;
    run(
        "remove",
        name,
        expected_path.unwrap_or_default(),
        "",
        ShareOptions {
            remove_firewall,
            force_open_files,
            ..Default::default()
        },
    )
}

pub fn cleanup_firewall_only() -> Result<ShareOutcome, ShareError> {
    run(
        "cleanup_firewall",
        "",
        "",
        "",
        ShareOptions {
            remove_firewall: true,
            ..Default::default()
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_encodes_utf8_and_windows_commands() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"a"), "YQ==");
        assert_eq!(base64(b"ab"), "YWI=");
        assert_eq!(base64(b"abc"), "YWJj");
        assert_eq!(base64(&[251, 255, 255]), "+///");
        assert_eq!(encode_command("exit 0"), "ZQB4AGkAdAAgADAA");
    }

    #[test]
    fn payload_is_only_a_base64_argument() {
        let marker = "‘인용’;$(문자열)“표시”";
        let req = ElevatedPayload {
            request_id: "0123456789abcdef0123456789abcdef",
            operation: "add",
            name: marker,
            path: marker,
            account_sid: marker,
            self_tailnet_ip: marker,
            result_path: marker,
            read_only: true,
            remove_firewall: false,
            allow_broader: false,
            force_open_files: false,
            rule_name: FW_RULE_NAME,
        };
        let b64 = base64(&serde_json::to_vec(&req).unwrap());
        assert!(b64
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b)));
        assert!(!ELEVATED_SCRIPT.contains(marker));
        assert!(ELEVATED_SCRIPT.contains(FW_RULE_NAME));
        let body = script_for(req.operation);
        let expected = format!("& {{ param([string]$PayloadB64)\n{body}\n}} '{b64}'");
        assert_eq!(elevated_command(&req).unwrap(), encode_command(&expected));
        assert_eq!(safe_error(marker), failure(tr(Msg::ResultError)));
    }

    fn sample_request(operation: &str) -> ElevatedPayload<'_> {
        ElevatedPayload {
            request_id: "0123456789abcdef0123456789abcdef",
            operation,
            name: "Team",
            path: r"D:\Team",
            account_sid: "S-1-5-18",
            self_tailnet_ip: "100.64.1.2",
            result_path: r"C:\run\result.json",
            read_only: matches!(operation, "add" | "mode"),
            remove_firewall: matches!(operation, "remove" | "cleanup_firewall"),
            allow_broader: false,
            force_open_files: false,
            rule_name: FW_RULE_NAME,
        }
    }

    #[test]
    fn mode_and_removal_are_bound_to_the_confirmed_request() {
        for op in ["add", "mode", "remove"] {
            let mut req = sample_request(op);
            let json = serde_json::to_value(&req).unwrap();
            assert_eq!(json["requestId"], req.request_id);
            assert_eq!(json["path"], r"D:\Team");
            assert_eq!(json["readOnly"], op != "remove");
            assert_eq!(json["removeFirewall"], op == "remove");
            assert_eq!(json["allowBroader"], false);
            assert_eq!(json["forceOpenFiles"], false);
            let path = "한".repeat(260);
            let result_path = "r".repeat(160);
            req.path = &path;
            req.result_path = &result_path;
            assert!(elevated_command(&req).is_ok());
            let body = script_for(op);
            assert!(body.contains("requestId=$req.requestId"));
            assert_eq!(body.contains("New-SmbShare"), op == "add");
            assert_eq!(body.contains("$mine[0].AccessMask = $mask"), op == "mode");
        }
        let mut req = sample_request("remove");
        req.path = "";
        assert_eq!(serde_json::to_value(&req).unwrap()["path"], "");
        assert!(script_for("remove").contains("!$req.path -or $share.Path -ne $req.path"));
    }

    #[test]
    fn confirmation_precedes_mutations_and_cleanup_is_isolated() {
        let add = script_for("add");
        let mode = script_for("mode");
        let remove = script_for("remove");
        let cleanup = script_for("cleanup_firewall");
        for (body, action) in [(&add, "New-SmbShare"), (&mode, "Set-SmbShare")] {
            let check = body.find("$r.code = 'exposure_confirm'").unwrap();
            assert!(body.find("$r.exposure = Get-Exposure").unwrap() < check);
            assert!(check < body.find(action).unwrap());
            assert!(!body.contains("Get-SmbOpenFile"));
        }
        assert!(add.contains("if ($newRule)"));
        assert!(add.contains("try { Remove-OwnedRule }"));
        assert!(mode.contains("!$req.readOnly -and !$req.allowBroader"));
        assert!(remove.contains("if (!$req.forceOpenFiles)"));
        assert!(remove.contains("Get-SmbOpenFile -ErrorAction Stop"));
        assert!(remove.contains("$null -eq $cnt -or $cnt -gt 0"));
        assert!(
            remove.find("$r.code = 'open_files'").unwrap()
                < remove.find("Remove-SmbShare").unwrap()
        );
        assert!(cleanup.contains("Remove-OwnedRule\n$r.firewallRemoved = $true"));
        assert!(cleanup.contains("if (Find-Rule) { throw 'cleanup' }"));
        assert!(!cleanup.contains("SmbShare") && !cleanup.contains("Get-SmbOpenFile"));
        assert!(!cleanup.contains("New-NetFirewallRule"));
    }

    fn reply(code: &str, count: Option<u32>) -> ElevatedResult {
        serde_json::from_value(serde_json::json!({
            "requestId": "0123456789abcdef0123456789abcdef",
            "ok": code == "ok", "code": code, "safeMessage": "", "readOnly": null,
            "exposure": "unknown", "otherWriters": false, "shareExists": false,
            "firewallRemoved": false, "openFilesCount": count
        }))
        .unwrap()
    }

    #[test]
    fn exposure_confirmation_is_bound_to_unapproved_creation_or_write() {
        for op in ["add", "mode"] {
            let mut req = sample_request(op);
            req.read_only = op == "add";
            for exposure in ["broader_firewall", "unknown"] {
                let mut r = reply("exposure_confirm", None);
                r.exposure = exposure.into();
                assert_eq!(
                    checked_outcome(&req, r),
                    Err(ShareError::ExposureConfirmRequired {
                        exposure: exposure.into()
                    })
                );
            }
            let mut r = reply("ok", None);
            r.share_exists = true;
            r.read_only = Some(req.read_only);
            assert!(checked_outcome(&req, r).is_err());
            req.allow_broader = true;
            assert!(matches!(
                checked_outcome(&req, reply("exposure_confirm", None)),
                Err(ShareError::Failed(_))
            ));
        }
        let req = sample_request("mode");
        assert!(matches!(
            checked_outcome(&req, reply("exposure_confirm", None)),
            Err(ShareError::Failed(_))
        ));
    }

    #[test]
    fn open_file_confirmation_distinguishes_unknown_from_zero() {
        let mut req = sample_request("remove");
        for count in [None, Some(3u32)] {
            assert_eq!(
                checked_outcome(&req, reply("open_files", count)),
                Err(ShareError::OpenFilesConfirmRequired { count })
            );
        }
        assert!(matches!(
            checked_outcome(&req, reply("open_files", Some(0))),
            Err(ShareError::Failed(_))
        ));
        req.force_open_files = true;
        assert!(matches!(
            checked_outcome(&req, reply("open_files", None)),
            Err(ShareError::Failed(_))
        ));
    }

    #[test]
    fn cleanup_requires_verified_removal_and_no_share() {
        let mut req = sample_request("cleanup_firewall");
        req.name = "";
        req.path = "";
        req.self_tailnet_ip = "";
        assert!(elevated_command(&req).is_ok());
        assert!(checked_outcome(&req, reply("cleanup", None)).is_err());
        assert!(checked_outcome(&req, reply("ok", None)).is_err());
        let mut r = reply("ok", None);
        r.firewall_removed = true;
        r.share_exists = true;
        assert!(checked_outcome(&req, r).is_err());
        let mut r = reply("ok", None);
        r.firewall_removed = true;
        let result = checked_outcome(&req, r).unwrap();
        assert!(result.firewall_removed && !result.share_exists && result.clean_path.is_none());
    }

    #[test]
    fn mismatched_reply_is_rejected_before_accepting_partial_cleanup() {
        let req = sample_request("remove");
        let response = |id: &str| ElevatedResult {
            request_id: id.into(),
            ok: true,
            code: "cleanup".into(),
            _safe_message: String::new(),
            read_only: None,
            exposure: "unknown".into(),
            other_writers: false,
            share_exists: false,
            firewall_removed: false,
            open_files_count: None,
        };
        assert_eq!(
            checked_outcome(&req, response("other")),
            Err(failure(tr(Msg::ResultError)))
        );
        let out = checked_outcome(&req, response(req.request_id)).unwrap();
        assert!(!out.share_exists && !out.firewall_removed && out.warning.is_some());
        assert!(checked_outcome(&sample_request("mode"), response(req.request_id)).is_err());
    }

    #[test]
    fn unverified_acl_never_claims_a_verified_mode() {
        let req = sample_request("mode");
        let reply = |other_writers| ElevatedResult {
            request_id: req.request_id.into(),
            ok: true,
            code: "ok".into(),
            _safe_message: String::new(),
            read_only: None,
            exposure: "unknown".into(),
            other_writers,
            share_exists: true,
            firewall_removed: false,
            open_files_count: None,
        };
        assert!(checked_outcome(&req, reply(false)).is_err());
        let out = checked_outcome(&req, reply(true)).unwrap();
        assert!(out.read_only.is_none() && out.other_writers);
    }

    #[test]
    fn mode_requires_matching_path_and_all_id_fields() {
        let id = validate::FolderIdentity {
            canonical_path: PathBuf::from(r"D:\Team"),
            volume_serial: 3,
            file_index_high: 1,
            file_index_low: 4,
        };
        assert!(check_expected(&id, r"D:\Team", Some((3, 1, 4))).is_ok());
        assert!(check_expected(&id, r"D:\Team", None).is_err());
        assert!(check_expected(&id, r"D:\Team", Some((3, 1, 5))).is_err());
        assert!(check_expected(&id, r"D:\Other", Some((3, 1, 4))).is_err());
    }

    #[test]
    fn generated_share_names_are_bounded_and_unique() {
        let names = vec!["공유".into(), "Share".into(), "Ä".into()];
        assert_eq!(
            share_name_for(Path::new(r"D:\Shared\공유"), &names),
            "공유2"
        );
        assert_eq!(
            share_name_for(Path::new(r"D:\Shared\ADMIN$"), &names),
            "ADMIN"
        );
        assert_eq!(
            share_name_for(Path::new(r"D:\Shared\..."), &names),
            "share2"
        );
        assert_eq!(share_name_for(Path::new("con.txt"), &names), "share2");
        assert_eq!(share_name_for(Path::new("‘ä’"), &names), "ä2");
        let long = "😀".repeat(40);
        let n = share_name_for(Path::new(&long), &["😀".repeat(32)]);
        assert!(n.ends_with('2') && n.encode_utf16().count() <= 64);
    }
}
