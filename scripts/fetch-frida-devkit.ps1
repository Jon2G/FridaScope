<#
.SYNOPSIS
Downloads and verifies pinned frida-core-devkit archives into .frida-devkit/<target>.
#>
param(
    [ValidateSet("android-arm64", "windows-x86_64", "linux-x86_64")]
    [string]$Target = "android-arm64",
    [string]$Version = "17.32.1"
)

$ErrorActionPreference = "Stop"

$ExpectedSha256 = @{
    "17.32.1:android-arm64"  = "EFC75DC82AA3A70BE33FFB7F5FCCBD96BAD9B6EEE8B893817DD94DA7244EAAE1"
    "17.32.1:windows-x86_64" = "CA40704C18BC1A1993A47DCE7564E91D8630A80192773085135060D6BA2D5511"
}

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$DestDir = Join-Path $RepoRoot ".frida-devkit\$Target"
$ArchiveName = "frida-core-devkit-$Version-$Target.tar.xz"
$ArchivePath = Join-Path $DestDir $ArchiveName
$Url = "https://github.com/frida/frida/releases/download/$Version/$ArchiveName"

if ((Test-Path (Join-Path $DestDir "frida-core.h")) -and
    ((Test-Path (Join-Path $DestDir "libfrida-core.a")) -or (Test-Path (Join-Path $DestDir "frida-core.lib")))) {
    Write-Host "frida-core-devkit $Version ($Target) already present at $DestDir"
    exit 0
}

New-Item -ItemType Directory -Force -Path $DestDir | Out-Null
Write-Host "Downloading $Url ..."
Invoke-WebRequest -Uri $Url -OutFile $ArchivePath

$Key = "${Version}:${Target}"
if ($ExpectedSha256.ContainsKey($Key)) {
    $Actual = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToUpperInvariant()
    if ($Actual -ne $ExpectedSha256[$Key]) {
        Remove-Item -Force $ArchivePath
        throw "SHA-256 mismatch for $ArchiveName. Expected $($ExpectedSha256[$Key]), got $Actual"
    }
    Write-Host "Verified SHA-256: $Actual"
}

tar -xf $ArchivePath -C $DestDir
Remove-Item -Force $ArchivePath
Write-Host "Extracted frida-core-devkit $Version ($Target) to $DestDir"
