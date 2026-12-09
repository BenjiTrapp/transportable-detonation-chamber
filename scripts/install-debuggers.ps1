# install-debuggers.ps1
# Installs the Debugging Tools for Windows - the kd.exe the KERNEL views of the Kernel
# Workbench ask - out of the Windows SDK installer, and nothing else of that SDK.
#
# Why this is its own script, and why the architecture matters here more than elsewhere:
# `kd -kl` (local kernel debugging) does not run under WOW64. On an arm64 box the native
# arm64 build is the only one that can open a local session, which makes this the one
# exception to TDC's "x64 under emulation" rule. The architecture therefore comes out of the
# registry, like every other script of this project reads it, and not out of the environment
# of this process - a child of an emulated x64 process reads AMD64 there.
#
# Source: https://developer.microsoft.com/windows/downloads/windows-sdk/ (Microsoft).
#   winsdksetup.exe is Microsoft's and is downloaded, never redistributed; only the feature
#   OptionId.WindowsDesktopDebuggers is installed.
# Licence: the script is part of TDC and is under TDC's licence; the SDK is Microsoft's.
#
# The download happens while the box is being set up, not during a detonation: the
# fake-internet session is per detonation, and every installer of this project downloads.
#
# Run as Administrator
#
# Parameters:
#   -Force   install again even when kd.exe is already there, and fail loudly when the
#            download does not work (the tool updates pass it)
#
# Exit codes:
#   0  kd.exe is there, or it could not be downloaded and -Force was not given (an optional
#      tool must not fail a provision)
#   1  only under -Force: the download or the install did not work
#
# Expected path after install (the probe and the web UI look there):
#   C:\Program Files (x86)\Windows Kits\10\Debuggers\<arm64|x64>\kd.exe
#
# After a successful install the SDK build is written to
# C:\tools\kd\tdc-release.txt.
#
# It changes no posture: local kernel debugging also needs Secure Boot off and
# 'bcdedit /debug on', and both are the operator's, never this script's
# (make workbench-prep on the host, then scripts\set-workbench-mode.ps1 -On in the guest).
# scripts\probe-local-kd.ps1 measures afterwards whether a session actually opens.

param(
    [switch]$Force
)

$ErrorActionPreference = "Continue"
Set-StrictMode -Version Latest

Write-Host "=== Installing the Debugging Tools for Windows (kd) ===" -ForegroundColor Cyan

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$markerDir = "C:\tools\kd"
$marker = "$markerDir\tdc-release.txt"
$sdkUrl = "https://go.microsoft.com/fwlink/?linkid=2320629"   # winsdksetup.exe, current SDK
$debuggersRoot = "C:\Program Files (x86)\Windows Kits\10\Debuggers"

# The architecture of the *system*, out of the registry: see the header.
$osArch = $null
try {
    $osArch = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment" -Name PROCESSOR_ARCHITECTURE -ErrorAction Stop).PROCESSOR_ARCHITECTURE
} catch { $osArch = $null }
if (-not $osArch) { $osArch = $env:PROCESSOR_ARCHITEW6432 }
if (-not $osArch) { $osArch = $env:PROCESSOR_ARCHITECTURE }
$isArm64 = ($osArch -eq "ARM64")
if ($isArm64) {
    $nativeDir = "arm64"
} elseif ($osArch -eq "AMD64") {
    $nativeDir = "x64"
} else {
    $nativeDir = "x86"
}
$kdExe = "$debuggersRoot\$nativeDir\kd.exe"
Write-Host "[*] System architecture $osArch; the native debugger is $kdExe" -ForegroundColor Gray

if ((Test-Path $kdExe) -and -not $Force) {
    Write-Host "[+] kd.exe is already there at $kdExe" -ForegroundColor Green
    Write-Host "    Next: scripts\probe-local-kd.ps1 measures whether a local session opens." -ForegroundColor Gray
    exit 0
}

# A unique path, not a fixed one: as a provisioner this runs as SYSTEM, where $env:TEMP is
# C:\Windows\Temp - a directory a detonated sample can write. A fixed name there is somebody
# else's file by the time this runs it elevated.
$temp = Join-Path $env:TEMP ("winsdksetup-" + [guid]::NewGuid().ToString("N") + ".exe")
try {
    Write-Host "[*] Downloading the Windows SDK installer..." -ForegroundColor Yellow
    Invoke-WebRequest -Uri $sdkUrl -OutFile $temp -UseBasicParsing -TimeoutSec 600 -ErrorAction Stop
} catch {
    Write-Host "[!] The SDK installer could not be downloaded: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "    The KERNEL views then stay closed and say so; nothing else is affected." -ForegroundColor Yellow
    if ($Force) { exit 1 }
    exit 0
}

# It came over a redirect and is about to run elevated: Microsoft signs it, so that is checked.
$signature = Get-AuthenticodeSignature -LiteralPath $temp
$subject = $signature.SignerCertificate.Subject
if ($signature.Status -ne "Valid" -or $subject -notmatch "O=Microsoft Corporation") {
    Write-Host "[!] The downloaded SDK installer is not validly signed by Microsoft" -ForegroundColor Red
    Write-Host "    (status $($signature.Status), subject $subject). It is not run." -ForegroundColor Red
    Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue
    if ($Force) { exit 1 }
    exit 0
}
Write-Host "[+] The installer is signed by $subject." -ForegroundColor Green

try {
    Write-Host "[*] Installing the debuggers feature only (this takes a few minutes)..." -ForegroundColor Yellow
    $run = Start-Process -FilePath $temp -ArgumentList @(
        "/features", "OptionId.WindowsDesktopDebuggers", "/quiet", "/norestart", "/ceip", "off"
    ) -Wait -PassThru -ErrorAction Stop
    if ($run.ExitCode -ne 0) {
        throw "winsdksetup.exe ended with exit code $($run.ExitCode)"
    }
} catch {
    Write-Host "[!] The debuggers could not be installed: $($_.Exception.Message)" -ForegroundColor Red
    if ($Force) { exit 1 }
    exit 0
} finally {
    Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue
}

if (-not (Test-Path $kdExe)) {
    Write-Host "[!] The install finished, but $kdExe is not there." -ForegroundColor Red
    Write-Host "    The SDK may have put the debuggers somewhere else; look under $debuggersRoot." -ForegroundColor Yellow
    if ($Force) { exit 1 }
    exit 0
}

New-Item -ItemType Directory -Path $markerDir -Force | Out-Null
$version = (Get-Item -LiteralPath $kdExe).VersionInfo.ProductVersion
Set-Content -LiteralPath $marker -Value "debuggers $version ($nativeDir) $(Get-Date -Format s)" -Encoding UTF8

Write-Host "[+] kd.exe $version is at $kdExe" -ForegroundColor Green
Write-Host "    Local kernel debugging also needs Secure Boot off and bcdedit /debug on:" -ForegroundColor Gray
Write-Host "    both are the operator's to change, not this script's: Secure Boot off first," -ForegroundColor Gray
Write-Host "    for the detonation chamber: make workbench-prep on the host; for another VM: turn Secure Boot off in that VM's firmware (Hyper-V: Set-VMFirmware -VMName <name> -EnableSecureBoot Off);" -ForegroundColor Gray
Write-Host "    then scripts\set-workbench-mode.ps1 -On -Reboot in the guest." -ForegroundColor Gray
Write-Host "    Then run scripts\probe-local-kd.ps1 to measure whether a session opens." -ForegroundColor Gray
exit 0
