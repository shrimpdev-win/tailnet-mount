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
    pub stopped_shares_count: u32,
    pub closed_sessions_count: u32,
    pub stopped_share_names: Vec<String>,
}

const FW_RULE_NAME: &str = "TailnetMount-SMB-Tailnet-In";
const FW_BLOCK_RULE_NAME: &str = "TailnetMount-SMB-Tailnet-Block";
const MAX_FIREWALL_IPS: usize = 64;
const MAX_LOCK_SHARES: usize = 64;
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

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LockShareTarget {
    pub name: String,
    pub path: String,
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
    block_rule_name: &'static str,
    inbound_restrict: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    allow_remote_ips: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    block_remote_ips: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    lock_shares: Vec<LockShareTarget>,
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
    #[serde(default)]
    stopped_shares_count: u32,
    #[serde(default)]
    closed_sessions_count: u32,
    #[serde(default)]
    stopped_share_names: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ElevatedEnvelope<'a> {
    script_path: &'a str,
    script_sha256: &'a str,
    payload_path: &'a str,
    payload_sha256: &'a str,
}

fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write as _;
        let _ = write!(out, "{word:08x}");
    }
    out
}

const MAX_IPC_JSON_BYTES: usize = 65536;

const LAUNCHER: &str = r#"
$ErrorActionPreference = 'Stop'
try {
    $encoded = $env:TAILNETMOUNT_COMMAND
    if ($encoded -cnotmatch '^[A-Za-z0-9+/=]+\z') { exit 10 }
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

const BOOTSTRAP_SCRIPT: &str = r#"
$ErrorActionPreference='Stop'
$e=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($PayloadB64))|ConvertFrom-Json
if(!$e.scriptPath -or $e.scriptSha256 -cnotmatch '^[0-9a-f]{64}\z' -or !$e.payloadPath -or $e.payloadSha256 -cnotmatch '^[0-9a-f]{64}\z'){exit 11}
function Read-Pinned($p,$h){
$f=[IO.File]::Open($p,'Open','Read',([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
try{if($f.Length -le 0 -or $f.Length -gt 65536){exit 11};$b=[byte[]]::new($f.Length);$o=0;while($o -lt $b.Length){$n=$f.Read($b,$o,$b.Length-$o);if($n -le 0){exit 11};$o+=$n}}finally{$f.Dispose()}
$s=[Security.Cryptography.SHA256]::Create();try{$d=[BitConverter]::ToString($s.ComputeHash($b)).Replace('-','').ToLowerInvariant()}finally{$s.Dispose()}
if($d -cne $h){exit 11}
[Text.Encoding]::UTF8.GetString($b)
}
$body=Read-Pinned $e.scriptPath $e.scriptSha256
$reqJson=Read-Pinned $e.payloadPath $e.payloadSha256
& ([ScriptBlock]::Create($body)) $reqJson
"#;

const ELEVATED_SCRIPT: &str = r#"
param([string]$ReqJson)
$ErrorActionPreference='Stop'
$req=$ReqJson|ConvertFrom-Json
$guard=[Threading.Mutex]::new($false,'Local\TailnetMount.ShareWrite')
try{if(!$guard.WaitOne(0)){exit 13}}catch [Threading.AbandonedMutexException]{}
$out=[IO.File]::Open($req.resultPath,'Open','ReadWrite',([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
$nonce=[byte[]]::new(32)
if($out.Length -ne 32 -or $out.Read($nonce,0,32) -ne 32 -or [Text.Encoding]::ASCII.GetString($nonce) -cne [IO.Path]::GetFileNameWithoutExtension($req.resultPath).Substring(4)){exit 11}
$out.Position=0
$r=@{requestId=$req.requestId;ok=$false;code='request';safeMessage='';readOnly=$null;exposure='unknown';otherWriters=$false;shareExists=$false;firewallRemoved=$false}
$rule='TailnetMount-SMB-Tailnet-In'
$blockRule='TailnetMount-SMB-Tailnet-Block'
$script:prevAllow=$null
$script:prevBlock=$null
$created=$false
$restore=$null

function Test-TsIp($v){$v -cmatch '^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){2}\z' -and $v -notin @('100.64.0.0','100.127.255.255','100.101.102.103') -and $v -cnotmatch '^100\.(100\.(0|100)|115\.9[23])\.'}
function Norm-Remote($xs){@($xs|%{if($_){$s=[string]$_;if($s -eq '100.64.0.0/255.192.0.0'){'100.64.0.0/10'}elseif($s -cmatch '^(.+)/(32|255\.255\.255\.255)\z'){$Matches[1]}else{$s}}}|sort -U)}
# include add,mode,remove,emergency_lock
function Find-ShareByName($n){$s=@(Get-SmbShare -EA Stop|?{$_.Name -eq $n});if($s.Count -gt 1 -or ($s.Count -and ($s[0].Special -or $s[0].ShareType -ne 'FileSystemDirectory'))){throw 'scope'};if($s.Count){$s[0]}}
function Find-Share{Find-ShareByName $req.name}
# include add,mode,remove
function Assert-Path{$d=Get-Item -LiteralPath $req.path -Force -EA Stop;if(!$d.PSIsContainer -or $d.FullName -ne $req.path){throw 'path'};while($d){if($d.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'link'};$d=$d.Parent}}
# include all
function Find-Rule{Get-NetFirewallRule -PolicyStore PersistentStore -EA Stop|?{$_.Name -eq $rule}}
function Find-BlockRule{Get-NetFirewallRule -PolicyStore PersistentStore -EA Stop|?{$_.Name -eq $blockRule}}
function Assert-RuleC($it,$en,$ed,$ea,$rm=$false,$cidr=$true){
$a=$it|Get-NetFirewallAddressFilter;$p=$it|Get-NetFirewallPortFilter;$i=$it|Get-NetFirewallInterfaceFilter
$ip=$a.LocalAddress -join ',';$al=$i.InterfaceAlias -join ',';$rem=@(Norm-Remote $a.RemoteAddress)
if($it.Name -ne $en -or $it.DisplayName -ne $ed -or $it.Enabled -ne 'True' -or $it.Direction -ne 'Inbound' -or $it.Action -ne $ea -or $it.Profile -ne 'Any' -or !$al -or $al -eq 'Any' -or !(Test-TsIp $ip) -or (!$rm -and ($al -ne $tsIf -or $ip -ne $req.selfTailnetIp)) -or !$rem.Count -or ($it|Get-NetFirewallApplicationFilter).Program -ne 'Any' -or ($it|Get-NetFirewallServiceFilter).Service -ne 'Any' -or $p.Protocol -notin @('TCP','6') -or ($p.LocalPort -join ',') -ne '445'){throw 'rule'}
foreach($x in $rem){if($x -eq '100.64.0.0/10'){if(!$cidr -or $rem.Count -ne 1){throw 'rule'}}elseif(!(Test-TsIp $x)){throw 'rule'}}
if($rm -and $al -ne 'Tailscale' -and !(Get-NetAdapter|?{$_.Name -eq $al -and $_.InterfaceDescription -like 'Tailscale*'})){throw 'owner'}
}
function Assert-Rule($it,$rm=$false){Assert-RuleC $it $rule 'TailnetMount SMB (Tailscale)' 'Allow' $rm $true}
function Assert-BlockRule($it,$rm=$false){Assert-RuleC $it $blockRule 'TailnetMount SMB Block (Tailscale)' 'Block' $rm $false}
function Rm-One($xs,$blk){if(!$xs.Count){return};if($xs.Count -ne 1){throw 'owner'};if($blk){Assert-BlockRule $xs[0] $true}else{Assert-Rule $xs[0] $true};Remove-NetFirewallRule -InputObject $xs[0] -EA Stop}
function Remove-OwnedRule{Rm-One @(Find-Rule) $false;if (Find-Rule) { throw 'cleanup' }}
function Remove-OwnedBlockRule{Rm-One @(Find-BlockRule) $true;if (Find-BlockRule) { throw 'cleanup' }}
# include add,mode,sync_firewall
function Parse-Ips($raw){$o=@();if($raw){foreach($x in @($raw)){if(!(Test-TsIp ([string]$x))){throw 'request'};$o+=[string]$x}};@($o|sort -U)}
function Expected-Allow{if($req.inboundRestrict){@(Parse-Ips $req.allowRemoteIps)}else{@('100.64.0.0/10')}}
function Expected-Block{@(Parse-Ips $req.blockRemoteIps)}
function Snap-Rule($blk){$xs=@(if($blk){Find-BlockRule}else{Find-Rule});if(!$xs.Count){return @{ex=$false}};if($xs.Count -ne 1){throw 'rule'};if($blk){Assert-BlockRule $xs[0] $true}else{Assert-Rule $xs[0] $true};$a=$xs[0]|Get-NetFirewallAddressFilter;$i=$xs[0]|Get-NetFirewallInterfaceFilter;@{ex=$true;al=($i.InterfaceAlias -join ',');ip=($a.LocalAddress -join ',');rem=@(Norm-Remote $a.RemoteAddress)}}
function Restore-Rule($sn,$nm,$dn,$act,$blk){if(!$sn){return};$xs=@(if($blk){Find-BlockRule}else{Find-Rule});if($sn.ex){if($xs.Count -eq 1){Set-NetFirewallRule -InputObject $xs[0] -InterfaceAlias $sn.al -LocalAddress $sn.ip -RemoteAddress $sn.rem -EA Stop|Out-Null}elseif(!$xs.Count){New-NetFirewallRule -Name $nm -DisplayName $dn -Direction Inbound -Action $act -Protocol TCP -LocalPort 445 -InterfaceAlias $sn.al -LocalAddress $sn.ip -RemoteAddress $sn.rem -Profile Any -EA Stop|Out-Null}}elseif($xs.Count){if($blk){Remove-OwnedBlockRule}else{Remove-OwnedRule}}}
function Sync-OneRule($nm,$dn,$act,$ips,$blk){
$ex=@(if($blk){Find-BlockRule}else{Find-Rule})
if(!$ips.Count){if($blk){Remove-OwnedBlockRule}else{Remove-OwnedRule};return}
if(!$ex.Count){New-NetFirewallRule -Name $nm -DisplayName $dn -Direction Inbound -Action $act -Protocol TCP -LocalPort 445 -InterfaceAlias $tsIf -LocalAddress $req.selfTailnetIp -RemoteAddress $ips -Profile Any -EA Stop|Out-Null}
elseif($ex.Count -eq 1){
if($blk){Assert-BlockRule $ex[0] $true}else{Assert-Rule $ex[0] $true}
$a=$ex[0]|Get-NetFirewallAddressFilter;$i=$ex[0]|Get-NetFirewallInterfaceFilter
if(($i.InterfaceAlias -join ',') -ne $tsIf -or ($a.LocalAddress -join ',') -ne $req.selfTailnetIp -or ((Norm-Remote $a.RemoteAddress)-join',') -cne ($ips -join ',')){
Set-NetFirewallRule -InputObject $ex[0] -InterfaceAlias $tsIf -LocalAddress $req.selfTailnetIp -RemoteAddress $ips -EA Stop|Out-Null
}
$c=@(if($blk){Find-BlockRule}else{Find-Rule})[0];if($blk){Assert-BlockRule $c}else{Assert-Rule $c}
}else{throw 'rule'}
}
function Sync-FirewallRules{Sync-OneRule $rule 'TailnetMount SMB (Tailscale)' 'Allow' @(Expected-Allow) $false;Sync-OneRule $blockRule 'TailnetMount SMB Block (Tailscale)' 'Block' @(Expected-Block) $true}
function Close-RevokedSessions($al,$bk){try{foreach($s in @(Get-SmbSession -EA 0)){$c=([string]$s.ClientComputerName).Trim().Trim('[',']');if($c -in $bk -or ($req.inboundRestrict -and $c -notin @('','127.0.0.1','::1') -and $c -notin $al)){try{Close-SmbSession -SessionId $s.SessionId -Force -EA Stop;if($r.ContainsKey('closedSessionsCount')){$r.closedSessionsCount++}}catch{}}}}catch{}}
function Get-Exposure($abs=$false,$expBlk=$false){
$rs=@(Get-NetFirewallRule -PolicyStore ActiveStore -Enabled True -Direction Inbound -Action Allow -EA Stop)
$own=@($rs|?{$_.Name -eq $rule})
if($abs){if($own.Count -ne 0){throw 'policy'}}else{if($own.Count -ne 1){throw 'policy'};Assert-Rule $own[0]}
if($expBlk){$bks=@(Get-NetFirewallRule -PolicyStore ActiveStore -Enabled True -Direction Inbound -Action Block -EA Stop|?{$_.Name -eq $blockRule});if($bks.Count -ne 1){return 'broader_firewall'};try{Assert-BlockRule $bks[0]}catch{return 'broader_firewall'}}
try{
$ps=@(Get-NetFirewallProfile -PolicyStore ActiveStore);if(!$ps.Count){return 'unknown'}
if($ps|?{$_.Enabled -ne 'True' -or $_.DefaultInboundAction -eq 'Allow'}){return 'broader_firewall'}
$os=@($rs|?{$_.Name -ne $rule -and $_.Name -ne $blockRule});$fs=@($os|Get-NetFirewallPortFilter)
if($fs.Count -ne $os.Count){return 'unknown'}
foreach($p in $fs){
if(!$p.Protocol -or !$p.LocalPort){return 'unknown'}
if($p.Protocol -notin @('TCP','6','Any','256')){continue}
foreach($pt in $p.LocalPort){
if($pt -notin @('445','Any') -and !($pt -match '^(\d+)-(\d+)$' -and [int]$Matches[1] -le 445 -and [int]$Matches[2] -ge 445)){continue}
$rz=@($p|Get-NetFirewallRule);if($rz.Count -ne 1){return 'unknown'};$o=$rz[0]
$pg=($o|Get-NetFirewallApplicationFilter).Program;if(!$pg -or @($pg).Count -ne 1){return 'unknown'};if($pg -notin @('Any','System')){continue}
$sv=($o|Get-NetFirewallServiceFilter).Service;if(!$sv -or @($sv).Count -ne 1){return 'unknown'};if($sv -notin @('Any','LanmanServer')){continue}
$ad=$o|Get-NetFirewallAddressFilter;$ifc=($o|Get-NetFirewallInterfaceFilter).InterfaceAlias
if(!$ad.RemoteAddress -or !$ad.LocalAddress -or !$ifc){return 'unknown'}
$nr=@(Norm-Remote $ad.RemoteAddress)
if(($ifc -join ',') -eq $tsIf -and ($ad.LocalAddress -join ',') -eq $req.selfTailnetIp -and $nr.Count -and !($nr|?{$_ -ne '100.64.0.0/10' -and !(Test-TsIp $_)})){continue}
if($o.Profile -ne 'Any'){return 'unknown'}
return 'broader_firewall'
}}
'tailnet_only'
}catch{'unknown'}
}
# include mode
function Acl-Key($sddl){$sd=[Security.AccessControl.RawSecurityDescriptor]::new($sddl);$raw=[byte[]]::new($sd.BinaryLength);$sd.GetBinaryForm($raw,0);[Convert]::ToBase64String($raw)}
# include add,mode
function Confirm-Rights($restoring=$false){
$share=Find-Share;if(!$share -or $share.Path -ne $req.path){throw 'path'};$r.shareExists=$true
# include mode
if(!$restoring -and $restore -and (Acl-Key $share.SecurityDescriptor) -cne (Acl-Key $next)){throw 'changed'}
# include add,mode
if (!$restoring -and (!$share.EncryptData -or $share.FolderEnumerationMode -ne 'AccessBased')) { throw 'acl' }
$dacl=([Security.AccessControl.RawSecurityDescriptor]::new($share.SecurityDescriptor)).DiscretionaryAcl
$found=0;$unc=$false
foreach($ace in $dacl){
if($ace.AceType -ne 'AccessAllowed' -or [int]$ace.AceFlags -ne 0 -or $ace.AccessMask -notin @(0x1200a9,0x1301bf,0x1f01ff)){$unc=$true;continue}
if($ace.SecurityIdentifier -eq $sid){$found++;$obs=$ace.AccessMask -eq 0x1200a9;if(!$restoring -and $ace.AccessMask -ne $mask){throw 'acl'}}elseif($ace.AccessMask -ne 0x1200a9){$r.otherWriters=$true}
}
$es=@(Get-SmbShareAccess -Name $req.name -EA Stop);if(!$es.Count){throw 'acl'}
foreach($e in $es){if($e.AccessControlType -ne 'Allow' -or $e.AccessRight -eq 'Custom'){$unc=$true}}
if($found -ne 1){throw 'acl'}
if($unc){$r.readOnly=$null;$r.otherWriters=$true}else{$r.readOnly=$obs}
}
# include all
try {
    if ($req.ruleName -ne $rule -or $req.blockRuleName -ne $blockRule) { throw 'request' }
# include cleanup_firewall
    if ($req.operation -ne 'cleanup_firewall' -or !$req.removeFirewall) { throw 'request' }
    $r.code = 'cleanup'
    Remove-OwnedRule
    Remove-OwnedBlockRule
    $r.firewallRemoved = $true
# include emergency_lock
    if ($req.operation -ne 'emergency_lock' -or !$req.removeFirewall) { throw 'request' }
    $r.stoppedSharesCount=0;$r.closedSessionsCount=0;$r.stoppedShareNames=@()
    $r.code = 'remove'
    try { foreach ($s in @(Get-SmbSession -EA 0)) { try { Close-SmbSession -SessionId $s.SessionId -Force -EA Stop; $r.closedSessionsCount++ } catch {} } } catch {}
    $stopped = @(); $sf = $false
    if ($req.lockShares) {
        foreach ($t in @($req.lockShares)) {
            if (!$t.name -or !$t.path) { throw 'request' }
            try {
                $es = Find-ShareByName $t.name
                if ($es) {
                    if ($es.Path -ne $t.path) { $sf = $true; continue }
                    Remove-SmbShare -Name $t.name -Force -EA Stop
                    if (Find-ShareByName $t.name) { $sf = $true; continue }
                    $r.stoppedSharesCount++
                }
                $stopped += [string]$t.name
            } catch { $sf = $true }
        }
    }
    $r.stoppedShareNames = $stopped
    $r.code = 'cleanup'
    try { Remove-OwnedRule; Remove-OwnedBlockRule; $r.firewallRemoved = $true } catch { $r.firewallRemoved = $false }
    if ($sf) { $r.ok = $false; $r.code = 'partial_remove' }
    else { $r.ok = $true; $r.code = if (!$r.firewallRemoved) { 'cleanup' } else { 'ok' } }
# include sync_firewall
    if ($req.operation -ne 'sync_firewall') { throw 'request' }
    $r.closedSessionsCount=0
    $r.code = 'tunnel'
    $adp = @(Get-NetAdapter | ? { $_.Status -eq 'Up' -and ($_.Name -eq 'Tailscale' -or $_.InterfaceDescription -like 'Tailscale*') })
    if ($adp.Count -ne 1) { throw 'adapter' }
    $tsIf = $adp[0].Name
    if (@(Get-NetIPAddress -InterfaceIndex $adp[0].ifIndex -AddressFamily IPv4 | select -Expand IPAddress) -notcontains $req.selfTailnetIp) { throw 'address' }
    $r.code = 'firewall'
    $al = @(Expected-Allow); $bk = @(Expected-Block)
    Sync-FirewallRules
    Close-RevokedSessions $al $bk
    $r.exposure = Get-Exposure (!$al.Count) ($bk.Count -gt 0)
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
                    $rt = [IO.Path]::GetFullPath($share.Path).TrimEnd('\'); $px = $rt + '\'
                    $cnt = @(Get-SmbOpenFile -ErrorAction Stop | ? {
                        $raw = [string]$_.Path; if ($raw.StartsWith('\\?\')) { $raw = $raw.Substring(4) }
                        if ($raw -notmatch '^[a-z]:[\\/]') { throw 'path' }
                        $pt = [IO.Path]::GetFullPath($raw).TrimEnd('\')
                        $pt.Equals($rt,[StringComparison]::OrdinalIgnoreCase) -or $pt.StartsWith($px,[StringComparison]::OrdinalIgnoreCase)
                    }).Count
                } catch { $cnt = $null }
                if ($null -eq $cnt -or $cnt -gt 0) { $r.ok = $false; $r.code = 'open_files'; $r.openFilesCount = $cnt; throw 'confirm' }
            }
            Remove-SmbShare -Name $req.name -Force -EA Stop
        }
        $r.shareExists = $null -ne (Find-Share)
        if ($r.shareExists) { throw 'exists' }
        if ($req.removeFirewall) {
            $r.code = 'cleanup'
            try { Remove-OwnedRule; Remove-OwnedBlockRule; $r.firewallRemoved = $true } catch { $r.firewallRemoved = $false }
        }
# include add,mode,remove
    } else {
# include add,mode
        $r.code='account';$sid=[Security.Principal.SecurityIdentifier]::new($req.accountSid);$account=$sid.Translate([Security.Principal.NTAccount]).Value
        $mask=if($req.readOnly){0x1200a9}else{0x1301bf};$r.code='path';Assert-Path;$r.code='tunnel'
        $adp=@(Get-NetAdapter|?{$_.Status -eq 'Up' -and ($_.Name -eq 'Tailscale' -or $_.InterfaceDescription -like 'Tailscale*')});if($adp.Count -ne 1){throw 'adapter'}
        $tsIf=$adp[0].Name;if(@(Get-NetIPAddress -InterfaceIndex $adp[0].ifIndex -AddressFamily IPv4|select -Expand IPAddress) -notcontains $req.selfTailnetIp){throw 'address'}
        if ($req.operation -eq 'add' -and $share) { $r.code='duplicate'; throw 'duplicate' }
        $r.code='firewall';$al=@(Expected-Allow);$bk=@(Expected-Block)
        $script:prevAllow=Snap-Rule $false;$script:prevBlock=Snap-Rule $true
        Sync-FirewallRules
        $r.exposure = Get-Exposure (!$al.Count) ($bk.Count -gt 0)
        if ($req.operation -eq 'add') {
# include add
            if(!$req.allowBroader -and $r.exposure -ne 'tailnet_only'){$r.ok=$false;$r.code = 'exposure_confirm';throw 'confirm'}
            $r.code='path';Assert-Path;$r.code='create'
            $sp=if($req.readOnly){@{ReadAccess=$account}}else{@{ChangeAccess=$account}}
            New-SmbShare -Name $req.name -Path $req.path -CachingMode None -EncryptData $true -FolderEnumerationMode AccessBased @sp -EA Stop|Out-Null
            $created=$true
# include add,mode
        } elseif ($req.operation -eq 'mode') {
# include mode
            if(!$req.readOnly -and !$req.allowBroader -and $r.exposure -ne 'tailnet_only'){$r.ok=$false;$r.code = 'exposure_confirm';throw 'confirm'}
            $r.code='path';$share=Find-Share;if(!$share -or $share.Path -ne $req.path){throw 'path'}
            $r.code='acl';$original=$share.SecurityDescriptor;$sd=[Security.AccessControl.RawSecurityDescriptor]::new($original)
            $mine=@($sd.DiscretionaryAcl|?{$_.SecurityIdentifier -eq $sid -and $_.AceType -eq 'AccessAllowed'})
            if($mine.Count -ne 1 -or $mine[0].IsInherited){throw 'acl'};if($mine[0].AccessMask -notin @(0x1200a9,0x1301bf,0x1f01ff)){throw 'custom'}
            $mine[0].AccessMask = $mask;$next=$sd.GetSddlForm([Security.AccessControl.AccessControlSections]::All)
            $before=Find-Share;if(!$before -or $before.Path -ne $req.path -or (Acl-Key $before.SecurityDescriptor) -cne (Acl-Key $original)){throw 'changed'}
            Set-SmbShare -Name $req.name -SecurityDescriptor $next -EncryptData $true -FolderEnumerationMode AccessBased -Force -EA Stop|Out-Null
            $restore=$original
# include add,mode
        } else { throw 'operation' }
        $r.code='verify';Confirm-Rights
        Close-RevokedSessions $al $bk
# include add,mode,remove
    }
# include cleanup_firewall,sync_firewall,add,mode,remove
    $r.ok=$true;$r.code=if($req.removeFirewall -and !$r.firewallRemoved){'cleanup'}else{'ok'}
# include all
} catch {
# include add
    try{if($created){$s=Find-Share;if(!$s -or $s.Path -ne $req.path){throw 'changed'};Remove-SmbShare -Name $req.name -Force -EA Stop;$r.shareExists=$null -ne (Find-Share);if($r.shareExists){throw 'rollback'}}}catch{$r.code='rollback';$r.readOnly=$null;$r.otherWriters=$true}
# include mode
    try{if($restore){$s=Find-Share;if(!$s -or $s.Path -ne $req.path -or (Acl-Key $s.SecurityDescriptor) -cne (Acl-Key $next)){throw 'changed'};Set-SmbShare -Name $req.name -SecurityDescriptor $restore -Force -EA Stop|Out-Null;$rs=Find-Share;if(!$rs -or $rs.Path -ne $req.path -or (Acl-Key $rs.SecurityDescriptor) -cne (Acl-Key $restore)){throw 'rollback'};$r.otherWriters=$false;Confirm-Rights $true}}catch{$r.code='rollback';$r.readOnly=$null;$r.otherWriters=$true}
# include add,mode
    try{Restore-Rule $script:prevAllow $rule 'TailnetMount SMB (Tailscale)' 'Allow' $false}catch{$r.code='rollback'}
    try{Restore-Rule $script:prevBlock $blockRule 'TailnetMount SMB Block (Tailscale)' 'Block' $true}catch{$r.code='rollback'}
# include all
}
$bytes=[Text.Encoding]::UTF8.GetBytes(($r|ConvertTo-Json -Compress))
try{$out.Write($bytes,0,$bytes.Length);$out.SetLength($bytes.Length);$out.Flush()}finally{$out.Dispose();$guard.ReleaseMutex();$guard.Dispose()}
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

fn elevated_command(envelope: &ElevatedEnvelope<'_>) -> Result<String, ShareError> {
    let data = serde_json::to_vec(envelope).map_err(|_| failure(tr(Msg::ResultError)))?;
    let body = BOOTSTRAP_SCRIPT.trim();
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

fn create_private_file(
    caller_sid: &str,
    prefix: &str,
    share_mode: u32,
) -> Result<(PathBuf, File, File, String), ShareError> {
    let dir = config::local_app_dir()?.join("run");
    config::check_storage_path(&dir)?;
    let err = |_: std::io::Error| failure(tr(Msg::ShareTemp));
    fs::create_dir_all(&dir).map_err(err)?;
    let directory = lock_dir(&dir)?;
    config::check_storage_path(&dir)?;
    let id = config::random_hex::<16>()?;
    let path = dir.join(format!("{prefix}-{id}.json"));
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
            share_mode,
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
    let file = unsafe { File::from_raw_handle(handle) };
    Ok((path, file, directory, id))
}

struct PayloadFile {
    path: PathBuf,
    sha256: String,
    _file: File,
    _directory: File,
}

impl PayloadFile {
    fn create(caller_sid: &str, prefix: &str, content: &[u8]) -> Result<Self, ShareError> {
        if content.is_empty() || content.len() > MAX_IPC_JSON_BYTES {
            return Err(failure(tr(Msg::SharePathLength)));
        }
        let err = |_: std::io::Error| failure(tr(Msg::ShareTemp));
        // FILE_SHARE_READ만 허용해 승격 측이 읽기 전에 다른 프로세스가 내용을 변조할 수 없게 한다.
        let (path, mut file, directory, _) =
            create_private_file(caller_sid, prefix, FILE_SHARE_READ)?;
        file.write_all(content)
            .and_then(|_| file.sync_all())
            .map_err(err)?;
        Ok(Self {
            path,
            sha256: sha256_hex(content),
            _file: file,
            _directory: directory,
        })
    }
}

struct ResultFile {
    path: PathBuf,
    file: File,
    _directory: File,
}

impl ResultFile {
    fn create(caller_sid: &str) -> Result<Self, ShareError> {
        let err = |_: std::io::Error| failure(tr(Msg::ShareTemp));
        let (path, mut file, directory, id) =
            create_private_file(caller_sid, "res", FILE_SHARE_READ | FILE_SHARE_WRITE)?;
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
            .take((MAX_IPC_JSON_BYTES + 1) as u64)
            .read_to_end(&mut data)
            .map_err(|_| failure(tr(Msg::ResultError)))?;
        if data.len() > MAX_IPC_JSON_BYTES {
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

fn launch(envelope: &ElevatedEnvelope<'_>) -> Result<(), ShareError> {
    let command = elevated_command(envelope)?;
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
    inbound_restrict: bool,
    allow_remote_ips: Vec<String>,
    block_remote_ips: Vec<String>,
    lock_shares: Vec<LockShareTarget>,
}

fn sanitize_firewall_ips(ips: &[String]) -> Result<Vec<String>, ShareError> {
    let mut clean = Vec::with_capacity(ips.len());
    for ip in ips {
        if !validate::is_tailscale_ip(ip) {
            return Err(failure(tr(Msg::ResultError)));
        }
        clean.push(ip.clone());
    }
    clean.sort_unstable();
    clean.dedup();
    if clean.len() > MAX_FIREWALL_IPS {
        return Err(failure(tr(Msg::ResultError)));
    }
    Ok(clean)
}

fn run(
    operation: &str,
    name: &str,
    path: &str,
    self_tailnet_ip: &str,
    options: ShareOptions,
) -> Result<ShareOutcome, ShareError> {
    let cleanup = operation == "cleanup_firewall";
    let sync_fw = operation == "sync_firewall";
    let emergency = operation == "emergency_lock";
    let no_single_share = cleanup || sync_fw || emergency;
    if !no_single_share && !validate::is_valid_share_name(name) {
        return Err(failure(tr(Msg::CheckShare)));
    }
    let needs_tunnel = matches!(operation, "add" | "mode" | "sync_firewall");
    if needs_tunnel && !validate::is_tailscale_ip(self_tailnet_ip) {
        return Err(safe_error("tunnel"));
    }
    let allow_remote_ips = sanitize_firewall_ips(&options.allow_remote_ips)?;
    let block_remote_ips = sanitize_firewall_ips(&options.block_remote_ips)?;
    if emergency {
        if options.lock_shares.len() > MAX_LOCK_SHARES {
            return Err(failure(tr(Msg::ResultError)));
        }
        for item in &options.lock_shares {
            if !validate::is_valid_share_name(&item.name)
                || !validate::local_drive(Path::new(&item.path))
            {
                return Err(safe_error("path"));
            }
        }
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
        block_rule_name: FW_BLOCK_RULE_NAME,
        inbound_restrict: options.inbound_restrict,
        allow_remote_ips,
        block_remote_ips,
        lock_shares: options.lock_shares,
    };
    let script_body = script_for(operation);
    let script_file = PayloadFile::create(&account.sid, "scr", script_body.as_bytes())?;
    let payload_json = serde_json::to_vec(&req).map_err(|_| failure(tr(Msg::ResultError)))?;
    let payload_file = PayloadFile::create(&account.sid, "req", &payload_json)?;
    let envelope = ElevatedEnvelope {
        script_path: script_file
            .path
            .to_str()
            .ok_or_else(|| failure(tr(Msg::ResultError)))?,
        script_sha256: &script_file.sha256,
        payload_path: payload_file
            .path
            .to_str()
            .ok_or_else(|| failure(tr(Msg::ResultError)))?,
        payload_sha256: &payload_file.sha256,
    };
    if let Err(err) = launch(&envelope) {
        if err == ShareError::Timeout {
            *PENDING_RESULT.lock().unwrap_or_else(|e| e.into_inner()) = Some(result.path.clone());
        }
        return Err(err);
    }
    drop(payload_file);
    drop(script_file);
    let outcome = checked_outcome(&req, result.read()?)?;
    if !cleanup && !sync_fw {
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
    let sync_fw = req.operation == "sync_firewall";
    let emergency = req.operation == "emergency_lock";
    let removing = req.operation == "remove" || cleanup || emergency;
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
    if sync_fw {
        if !r.ok {
            return Err(safe_error(&r.code));
        }
        if r.code != "ok"
            || r.share_exists
            || r.firewall_removed
            || r.read_only.is_some()
            || r.other_writers
            || r.open_files_count.is_some()
            || !matches!(
                r.exposure.as_str(),
                "tailnet_only" | "broader_firewall" | "unknown"
            )
        {
            return Err(failure(tr(Msg::ResultError)));
        }
        return Ok(ShareOutcome {
            clean_path: None,
            read_only: None,
            exposure: r.exposure,
            other_writers: false,
            share_exists: false,
            firewall_removed: false,
            warning: None,
            stopped_shares_count: 0,
            closed_sessions_count: r.closed_sessions_count,
            stopped_share_names: Vec::new(),
        });
    }
    if emergency {
        let partial_cleanup = r.ok && !r.firewall_removed && r.code == "cleanup";
        let partial_shares = !r.ok && r.code == "partial_remove";
        if !r.ok && !partial_shares {
            return Err(safe_error(&r.code));
        }
        let requested_keys: HashSet<_> = req
            .lock_shares
            .iter()
            .map(|t| validate::share_key(&t.name))
            .collect();
        let all_valid = r
            .stopped_share_names
            .iter()
            .all(|name| requested_keys.contains(&validate::share_key(name)));
        if !req.remove_firewall
            || (!partial_cleanup && !partial_shares && (r.code != "ok" || !r.firewall_removed))
            || r.share_exists
            || r.read_only.is_some()
            || r.other_writers
            || r.open_files_count.is_some()
            || r.stopped_share_names.len() > req.lock_shares.len()
            || !all_valid
        {
            return Err(failure(tr(Msg::ResultError)));
        }
        let mut warning = None;
        if partial_shares {
            warning = Some(tr(Msg::EmergencyLockSharesPartial).to_owned());
        }
        if !r.firewall_removed {
            if let Some(w) = warning.as_mut() {
                w.push(' ');
                w.push_str(tr(Msg::EmergencyLockPartial));
            } else {
                warning = Some(tr(Msg::EmergencyLockPartial).to_owned());
            }
        }
        return Ok(ShareOutcome {
            clean_path: None,
            read_only: None,
            exposure: "unknown".into(),
            other_writers: false,
            share_exists: false,
            firewall_removed: r.firewall_removed,
            warning,
            stopped_shares_count: r.stopped_shares_count,
            closed_sessions_count: r.closed_sessions_count,
            stopped_share_names: r.stopped_share_names,
        });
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
        stopped_shares_count: 0,
        closed_sessions_count: 0,
        stopped_share_names: Vec::new(),
    })
}

fn verify_local_state(req: &ElevatedPayload<'_>, outcome: &ShareOutcome) -> Result<(), ShareError> {
    let shares = match crate::smb::inspect_local_shares() {
        Ok(list) => list,
        Err(_) if outcome.warning.is_some() => return Ok(()),
        Err(_) => return Err(failure(tr(Msg::ResultError))),
    };
    if req.operation == "emergency_lock" {
        for stopped in &outcome.stopped_share_names {
            let key = validate::share_key(stopped);
            if shares.iter().any(|s| validate::share_key(&s.name) == key) {
                return Err(failure(tr(Msg::ResultError)));
            }
        }
        return Ok(());
    }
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
    plan: &crate::security::FirewallPlan,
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
            inbound_restrict: plan.inbound_restrict,
            allow_remote_ips: plan.allow_remote_ips.clone(),
            block_remote_ips: plan.block_remote_ips.clone(),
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
    plan: &crate::security::FirewallPlan,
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
            inbound_restrict: plan.inbound_restrict,
            allow_remote_ips: plan.allow_remote_ips.clone(),
            block_remote_ips: plan.block_remote_ips.clone(),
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

pub fn sync_firewall(
    self_tailnet_ip: &str,
    plan: &crate::security::FirewallPlan,
) -> Result<ShareOutcome, ShareError> {
    run(
        "sync_firewall",
        "",
        "",
        self_tailnet_ip,
        ShareOptions {
            inbound_restrict: plan.inbound_restrict,
            allow_remote_ips: plan.allow_remote_ips.clone(),
            block_remote_ips: plan.block_remote_ips.clone(),
            ..Default::default()
        },
    )
}

pub fn emergency_lock(targets: &[LockShareTarget]) -> Result<ShareOutcome, ShareError> {
    run(
        "emergency_lock",
        "",
        "",
        "",
        ShareOptions {
            remove_firewall: true,
            lock_shares: targets.to_vec(),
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
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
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
            block_rule_name: FW_BLOCK_RULE_NAME,
            inbound_restrict: false,
            allow_remote_ips: Vec::new(),
            block_remote_ips: Vec::new(),
            lock_shares: Vec::new(),
        };
        let script_body = script_for(req.operation);
        let script_digest = sha256_hex(script_body.as_bytes());
        let payload_json = serde_json::to_vec(&req).unwrap();
        let digest = sha256_hex(&payload_json);
        let env = ElevatedEnvelope {
            script_path: r"C:\Users\demo\AppData\Local\TailnetMount\run\scr-0123456789abcdef0123456789abcdef.json",
            script_sha256: &script_digest,
            payload_path: r"C:\Users\demo\AppData\Local\TailnetMount\run\req-0123456789abcdef0123456789abcdef.json",
            payload_sha256: &digest,
        };
        let b64 = base64(&serde_json::to_vec(&env).unwrap());
        assert!(b64
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b)));
        assert!(!ELEVATED_SCRIPT.contains(marker));
        assert!(!BOOTSTRAP_SCRIPT.contains(marker));
        assert!(ELEVATED_SCRIPT.contains(FW_RULE_NAME));
        let boot = BOOTSTRAP_SCRIPT.trim();
        let expected = format!("& {{ param([string]$PayloadB64)\n{boot}\n}} '{b64}'");
        assert_eq!(elevated_command(&env).unwrap(), encode_command(&expected));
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
            block_rule_name: FW_BLOCK_RULE_NAME,
            inbound_restrict: false,
            allow_remote_ips: Vec::new(),
            block_remote_ips: Vec::new(),
            lock_shares: Vec::new(),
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
            let raw_payload = serde_json::to_vec(&req).unwrap();
            assert!(raw_payload.len() <= MAX_IPC_JSON_BYTES);
            let body = script_for(op);
            assert!(body.len() <= MAX_IPC_JSON_BYTES);
            let script_digest = sha256_hex(body.as_bytes());
            let digest = sha256_hex(&raw_payload);
            let env = ElevatedEnvelope {
                script_path: &result_path,
                script_sha256: &script_digest,
                payload_path: &result_path,
                payload_sha256: &digest,
            };
            assert!(elevated_command(&env).is_ok());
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
            assert!(body.contains("Snap-Rule"));
            assert!(body.contains("Restore-Rule $script:prevAllow"));
            assert!(body.contains("Restore-Rule $script:prevBlock"));
            assert!(body.contains("Sync-FirewallRules"));
            assert!(body.contains("Close-RevokedSessions"));
        }
        assert!(add.contains("-EncryptData $true -FolderEnumerationMode AccessBased"));
        assert!(add.contains(
            "if (!$restoring -and (!$share.EncryptData -or $share.FolderEnumerationMode -ne 'AccessBased'))"
        ));
        assert!(mode.contains("-EncryptData $true -FolderEnumerationMode AccessBased"));
        assert!(mode.contains("!$req.readOnly -and !$req.allowBroader"));
        assert!(remove.contains("if (!$req.forceOpenFiles)"));
        assert!(remove.contains("Get-SmbOpenFile -ErrorAction Stop"));
        assert!(remove.contains("$null -eq $cnt -or $cnt -gt 0"));
        assert!(
            remove.find("$r.code = 'open_files'").unwrap()
                < remove.find("Remove-SmbShare").unwrap()
        );
        assert!(
            cleanup.contains("Remove-OwnedRule\nRemove-OwnedBlockRule\n$r.firewallRemoved = $true")
        );
        assert!(cleanup.contains("if (Find-Rule) { throw 'cleanup' }"));
        assert!(!cleanup.contains("SmbShare") && !cleanup.contains("Get-SmbOpenFile"));
        assert!(!cleanup.contains("New-NetFirewallRule"));
        let sync = script_for("sync_firewall");
        assert!(sync.contains("Sync-FirewallRules"));
        assert!(sync.contains("Close-SmbSession"));
        assert!(!sync.contains("New-SmbShare"));
        let lock = script_for("emergency_lock");
        assert!(lock.contains("Close-SmbSession"));
        assert!(lock.contains("Remove-SmbShare"));
        assert!(lock.contains("Remove-OwnedRule; Remove-OwnedBlockRule"));
        assert!(lock.contains("partial_remove"));
        assert!(!lock.contains("New-NetFirewallRule"));
    }

    #[test]
    fn sync_firewall_and_emergency_lock_validate_payloads_and_results() {
        assert!(sanitize_firewall_ips(&["8.8.8.8".into()]).is_err());
        assert_eq!(
            sanitize_firewall_ips(&[
                "100.64.1.20".into(),
                "100.64.1.10".into(),
                "100.64.1.20".into()
            ])
            .unwrap(),
            vec!["100.64.1.10", "100.64.1.20"]
        );

        // 최대치 조합(64 allow + 64 block IPs + 긴 경로, 64개 멀티바이트 공유)도 명령·버퍼 한도 내에 들어와야 한다.
        let mut add_max = sample_request("add");
        let long_path = format!(r"D:\{}", "공".repeat(120));
        add_max.path = &long_path;
        add_max.inbound_restrict = true;
        add_max.allow_remote_ips = (1..=64).map(|i| format!("100.64.1.{i}")).collect();
        add_max.block_remote_ips = (1..=64).map(|i| format!("100.64.2.{i}")).collect();
        let add_raw = serde_json::to_vec(&add_max).unwrap();
        assert!(add_raw.len() <= MAX_IPC_JSON_BYTES);
        let add_sha = sha256_hex(&add_raw);
        let script_sha = sha256_hex(script_for("add").as_bytes());
        let add_env = ElevatedEnvelope {
            script_path: r"C:\Users\demo\AppData\Local\TailnetMount\run\scr-0123456789abcdef0123456789abcdef.json",
            script_sha256: &script_sha,
            payload_path: r"C:\Users\demo\AppData\Local\TailnetMount\run\req-0123456789abcdef0123456789abcdef.json",
            payload_sha256: &add_sha,
        };
        assert!(elevated_command(&add_env).is_ok());

        let mut sync_req = sample_request("sync_firewall");
        sync_req.name = "";
        sync_req.path = "";
        sync_req.read_only = false;
        sync_req.remove_firewall = false;
        sync_req.inbound_restrict = true;
        sync_req.allow_remote_ips = vec!["100.64.1.10".into()];
        sync_req.block_remote_ips = vec!["100.64.1.20".into()];
        assert!(elevated_command(&add_env).is_ok());

        let mut sync_res = reply("ok", None);
        sync_res.exposure = "tailnet_only".into();
        sync_res.closed_sessions_count = 2;
        let out = checked_outcome(&sync_req, sync_res).unwrap();
        assert_eq!(out.exposure, "tailnet_only");
        assert_eq!(out.closed_sessions_count, 2);

        let mut lock_req = sample_request("emergency_lock");
        lock_req.name = "";
        lock_req.path = "";
        lock_req.self_tailnet_ip = "";
        lock_req.read_only = false;
        lock_req.remove_firewall = true;
        lock_req.lock_shares = (1..=64)
            .map(|i| LockShareTarget {
                name: format!("공유폴더_{i}"),
                path: format!(r"D:\공유\{}\항목_{i}", "가".repeat(40)),
            })
            .collect();
        let lock_raw = serde_json::to_vec(&lock_req).unwrap();
        assert!(lock_raw.len() <= MAX_IPC_JSON_BYTES);
        assert!(elevated_command(&add_env).is_ok());

        let mut lock_res = reply("ok", None);
        lock_res.firewall_removed = true;
        lock_res.stopped_shares_count = 1;
        lock_res.closed_sessions_count = 3;
        lock_res.stopped_share_names = vec!["공유폴더_1".into()];
        let out = checked_outcome(&lock_req, lock_res).unwrap();
        assert!(out.firewall_removed);
        assert_eq!(out.stopped_shares_count, 1);
        assert_eq!(out.closed_sessions_count, 3);
        assert!(out.warning.is_none());

        // 일부 공유만 정지되고 방화벽 제거도 실패한 부분 실패 상태도 정지 내역을 유실하지 않고 경고와 함께 반환해야 한다.
        let mut partial = reply("partial_remove", None);
        partial.ok = false;
        partial.firewall_removed = false;
        partial.stopped_shares_count = 1;
        partial.stopped_share_names = vec!["공유폴더_1".into()];
        let partial_out = checked_outcome(&lock_req, partial).unwrap();
        assert!(!partial_out.firewall_removed);
        assert_eq!(partial_out.stopped_share_names, vec!["공유폴더_1"]);
        assert!(partial_out.warning.is_some());

        // 요청하지 않은 공유 이름이 반환되면 거부해야 한다.
        let mut spoof = reply("ok", None);
        spoof.firewall_removed = true;
        spoof.stopped_share_names = vec!["Other".into()];
        assert!(checked_outcome(&lock_req, spoof).is_err());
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
        let env = ElevatedEnvelope {
            script_path: r"C:\run\scr.json",
            script_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            payload_path: r"C:\run\req.json",
            payload_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        };
        assert!(elevated_command(&env).is_ok());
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
            stopped_shares_count: 0,
            closed_sessions_count: 0,
            stopped_share_names: Vec::new(),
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
            stopped_shares_count: 0,
            closed_sessions_count: 0,
            stopped_share_names: Vec::new(),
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
