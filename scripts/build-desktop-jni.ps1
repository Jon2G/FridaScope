<#
.SYNOPSIS
Builds the Windows x86_64 desktop JNI library (fridascope_jni.dll) using CMake and MSVC.
#>
param(
    [string]$FridaVersion = "17.32.1",
    [string]$Configuration = "Release",
    [string]$JavaHome = ""
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$FetchScript = Join-Path $PSScriptRoot "fetch-frida-devkit.ps1"
$NativeDir = Join-Path $RepoRoot "engine\native"
$BuildDir = Join-Path $NativeDir "build-windows"

& $FetchScript -Target "windows-x86_64" -Version $FridaVersion
if ($LASTEXITCODE -ne 0) {
    throw "fetch-frida-devkit.ps1 failed with exit code $LASTEXITCODE"
}

if ($JavaHome) {
    $env:JAVA_HOME = $JavaHome
}
if (-not $env:JAVA_HOME -or -not (Test-Path (Join-Path $env:JAVA_HOME "include\jni.h"))) {
    $Candidates = @("C:\Program Files\Java\jdk-19")
    if (Test-Path "C:\Program Files\Java") {
        $Candidates += (Get-ChildItem "C:\Program Files\Java" -Directory -Filter "jdk-*" | Sort-Object Name -Descending | ForEach-Object { $_.FullName })
    }
    $ResolvedJdk = $Candidates | Where-Object { Test-Path (Join-Path $_ "include\jni.h") } | Select-Object -First 1
    if (-not $ResolvedJdk) {
        throw "JAVA_HOME is not set to a valid JDK containing include\jni.h. Install JDK 17+ and set JAVA_HOME."
    }
    $env:JAVA_HOME = $ResolvedJdk
}
Write-Host "Using JAVA_HOME=$env:JAVA_HOME"

# Prefer Visual Studio's bundled CMake so newer VS toolsets (e.g., VS 18 / 2026) match their generator.
$CmakeExe = $null
$VsWhere = Join-Path "${env:ProgramFiles(x86)}" "Microsoft Visual Studio\Installer\vswhere.exe"
if (Test-Path $VsWhere) {
    $VsInstall = & $VsWhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
    if ($VsInstall) {
        $BundledCmake = Join-Path $VsInstall "Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
        if (Test-Path $BundledCmake) {
            $CmakeExe = $BundledCmake
        }
    }
}
if (-not $CmakeExe) {
    $CmakeExe = (Get-Command cmake -ErrorAction SilentlyContinue).Source
}
if (-not $CmakeExe) {
    throw "cmake not found. Install Visual Studio C++ CMake tools or CMake 3.22.1+."
}
Write-Host "Using CMake=$CmakeExe"

Write-Host "Configuring desktop JNI build in $BuildDir ..."
& $CmakeExe -S $NativeDir -B $BuildDir -A x64
if ($LASTEXITCODE -ne 0) {
    throw "CMake configure failed with exit code $LASTEXITCODE"
}

Write-Host "Building fridascope_jni ($Configuration) ..."
& $CmakeExe --build $BuildDir --config $Configuration --target fridascope_jni
if ($LASTEXITCODE -ne 0) {
    throw "CMake build failed with exit code $LASTEXITCODE"
}

$OutputDll = Join-Path $BuildDir "$Configuration\fridascope_jni.dll"
if (-not (Test-Path $OutputDll)) {
    throw "Expected output DLL not found at $OutputDll"
}

$DllInfo = Get-Item $OutputDll
Write-Host "Built desktop JNI library: $($DllInfo.FullName) ($([Math]::Round($DllInfo.Length / 1MB, 2)) MB)"
