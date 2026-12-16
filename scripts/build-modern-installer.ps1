[CmdletBinding()]
param([switch]$SkipTauriBuild)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$oldPayload = $env:TM_NSIS_PAYLOAD
$oldTarget = $env:CARGO_TARGET_DIR

function Assert-TailnetMountPayload($File, [string]$Version) {
    $info = $File.VersionInfo
    if ($info.ProductName -cne 'TailnetMount' -or $info.FileVersion -cne $Version) {
        throw "Expected TailnetMount $Version NSIS, found '$($info.ProductName)' '$($info.FileVersion)'."
    }
}

Push-Location -LiteralPath $root
try {
    $version = (Get-Content -LiteralPath 'package.json' -Raw -Encoding UTF8 | ConvertFrom-Json).version
    $name = "TailnetMount_$($version)_x64-setup.exe"
    $tauriTarget = Join-Path $root 'src-tauri\target'
    $bundle = Join-Path $tauriTarget 'release\bundle'
    $payload = Join-Path $bundle "nsis\$name"
    $dest = Join-Path $bundle 'modern'
    $output = Join-Path $dest $name
    if (-not $SkipTauriBuild) {
        $env:CARGO_TARGET_DIR = $tauriTarget
        $startedAt = [DateTime]::UtcNow
        & npm.cmd run build
        if ($LASTEXITCODE -ne 0) { throw "Tauri build failed ($LASTEXITCODE)." }
    }
    if (-not (Test-Path -LiteralPath $payload -PathType Leaf)) {
        throw "Missing x64 NSIS package: $payload"
    }
    $package = Get-Item -LiteralPath $payload
    if (-not $SkipTauriBuild -and $package.LastWriteTimeUtc -lt $startedAt) {
        throw "Tauri did not refresh the NSIS package: $payload"
    }
    Assert-TailnetMountPayload -File $package -Version $version
    if ($SkipTauriBuild) {
        $payloadHash = (Get-FileHash -LiteralPath $package.FullName -Algorithm SHA256).Hash
        Write-Warning "Reusing an existing NSIS package (-SkipTauriBuild). Verify its origin and hash before distribution."
        Write-Output ("NSIS last modified (UTC) {0:O} | SHA-256 {1}" -f $package.LastWriteTimeUtc, $payloadHash)
    }
    $env:TM_NSIS_PAYLOAD = $package.FullName
    $env:CARGO_TARGET_DIR = Join-Path $root 'installer\target'
    & cargo build --release --manifest-path installer/Cargo.toml
    if ($LASTEXITCODE -ne 0) { throw "Modern installer build failed ($LASTEXITCODE)." }
    $binary = Join-Path $env:CARGO_TARGET_DIR 'release\tailnet-mount-setup.exe'
    $built = Get-Item -LiteralPath $binary
    if ($built.VersionInfo.ProductVersion -ne $version) {
        throw "Setup version mismatch. Expected $version, found $($built.VersionInfo.ProductVersion)."
    }
    $null = New-Item -ItemType Directory -Force -Path $dest
    Copy-Item -LiteralPath $binary -Destination $output -Force
    $file = Get-Item -LiteralPath $output
    $hash = (Get-FileHash -LiteralPath $output -Algorithm SHA256).Hash
    Write-Output $file.FullName
    Write-Output ("{0:N0} bytes | SHA-256 {1}" -f $file.Length, $hash)
    $signature = Get-AuthenticodeSignature -LiteralPath $output
    Write-Output ("Authenticode Status: {0}" -f $signature.Status)
} finally {
    $env:TM_NSIS_PAYLOAD = $oldPayload
    $env:CARGO_TARGET_DIR = $oldTarget
    Pop-Location
}
