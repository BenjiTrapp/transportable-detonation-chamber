# install-makemeppl.ps1
# Installs the MakeMePPL artifact - the test-signed kernel driver and CLI that grant Protected
# Process Light to a process - so that the INSIDE view of EDR HUNTING can look into a
# protected process. It installs; it never builds.
#
# Source: https://github.com/dobin/MakeMePPL
# Licence: MakeMePPL is GPL-3.0 and is therefore **installed, never copied into this repo**: a
#   GPL driver in the tree would reach into TDC's own licence, while a binary put into the VM
#   does not. Nothing of it is redistributed here; this script expects an artifact somebody
#   built from upstream's own scripts (Build.ps1, New-TestCert.ps1, Sign-Driver.ps1) on a
#   Windows x64 host with VS2022 and the WDK.
#
# Run as Administrator
#
# What it expects, per architecture, under the repo's prebuilt directory:
#   prebuilt\makemeppl\<arm64|x64>\MakeMePPL.sys
#   prebuilt\makemeppl\<arm64|x64>\PplCtl.exe
#   prebuilt\makemeppl\<arm64|x64>\ppl_test.cer
#
# The certificate is not optional. Without the test certificate in LocalMachine\Root **and**
# LocalMachine\TrustedPublisher, `sc start` fails with a signature error no matter what test
# signing says - so it is imported into both before the service is made.
#
# On an arm64 box there is nothing to install, and the script says why rather than failing:
# MakeMePPL is x64-only upstream (its README requires a Windows x64 test VM) and ships no
# release, and a kernel driver has no compatibility mode on arm64 - Microsoft requires every
# driver there to be built as native Arm64. An x64 .sys will not load here however it is
# signed. The way to the inside view on this host is an emulated x64 workbench VM
# (`make workbench-vm`), where the upstream artifact works as shipped.
#
# Parameters:
#   -Force   install again when the driver is already registered, and fail loudly where the
#            artifact is missing (the tool updates pass it)
#
# Exit codes:
#   0  the driver is registered and started, or the artifact is missing and -Force was not
#      given (an optional tool must not fail a provision)
#   1  only under -Force: the artifact is missing, or the service would not start
#
# It changes no posture: a test-signed driver also needs test signing on and Secure Boot off,
# and both are the operator's to change (make workbench-prep on the host, then
# scripts\set-workbench-mode.ps1 -On in the guest). This script reboots nothing.
#
# After a successful install the artifact's state is written to
# C:\tools\makemeppl\tdc-release.txt.

param(
    [switch]$Force
)

$ErrorActionPreference = "Continue"
Set-StrictMode -Version Latest

# Takes back what a failed install left: the trusted certificate (a machine-wide root is not
# something to leave behind on a box that detonates malware) and the copied binaries.
function Remove-TrustAndFiles([string[]]$Stores, [string]$Thumbprint) {
    foreach ($store in $Stores) {
        try {
            Get-ChildItem -Path $store -ErrorAction Stop |
                Where-Object { $_.Thumbprint -eq $Thumbprint } |
                Remove-Item -Force -ErrorAction Stop
            Write-Host "    The certificate was removed from $store again." -ForegroundColor Gray
        } catch {
            Write-Host "[!] The certificate stays in $($store): $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }
    foreach ($name in @("MakeMePPL.sys", "PplCtl.exe", "ppl_test.cer")) {
        Remove-Item -LiteralPath (Join-Path "C:\tools\makemeppl" $name) -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "=== Installing the MakeMePPL artifact ===" -ForegroundColor Cyan

$ServiceName = "MakeMePPL"
$markerDir = "C:\tools\makemeppl"
$marker = "$markerDir\tdc-release.txt"
$installDir = "C:\tools\makemeppl"
$expected = @("MakeMePPL.sys", "PplCtl.exe", "ppl_test.cer")

# The architecture of the *system*, out of the registry: a child of an emulated x64 process
# reads AMD64 in its own environment, and the artifact is per architecture.
$osArch = $null
try {
    $osArch = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment" -Name PROCESSOR_ARCHITECTURE -ErrorAction Stop).PROCESSOR_ARCHITECTURE
} catch { $osArch = $null }
if (-not $osArch) { $osArch = $env:PROCESSOR_ARCHITEW6432 }
if (-not $osArch) { $osArch = $env:PROCESSOR_ARCHITECTURE }
$isArm64 = ($osArch -eq "ARM64")
if ($isArm64) { $archDir = "arm64" } elseif ($osArch -eq "AMD64") { $archDir = "x64" } else { $archDir = "x86" }

# Where the provisioners put the repo's prebuilt folder, and where a deploy puts it.
$sources = @(
    "C:\tdc\prebuilt\makemeppl\$archDir",
    "C:\vagrant\prebuilt\makemeppl\$archDir",
    (Join-Path $PSScriptRoot "..\prebuilt\makemeppl\$archDir")
)
$source = $sources | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1

$missing = @()
if (-not $source) {
    $missing = $expected
} else {
    foreach ($name in $expected) {
        if (-not (Test-Path -LiteralPath (Join-Path $source $name))) { $missing += $name }
    }
}

if ($missing.Count -gt 0) {
    Write-Host "[*] No MakeMePPL artifact for $archDir." -ForegroundColor Yellow
    Write-Host "    Missing: $($missing -join ', ')" -ForegroundColor Yellow
    Write-Host "    Expected in prebuilt\makemeppl\$archDir\ on the host (it is carried up with prebuilt\)." -ForegroundColor Gray
    if ($isArm64) {
        Write-Host "    There is no arm64 artifact to build from upstream: MakeMePPL is x64-only (its README" -ForegroundColor Gray
        Write-Host "    requires a Windows x64 test VM) and ships no release, and a kernel driver has no" -ForegroundColor Gray
        Write-Host "    compatibility mode on arm64 - Microsoft requires every driver there to be built as" -ForegroundColor Gray
        Write-Host "    native Arm64. The inside view on this host needs an emulated x64 workbench VM" -ForegroundColor Gray
        Write-Host "    ('make workbench-vm'), where the upstream artifact works as shipped." -ForegroundColor Gray
    } else {
        Write-Host "    Build it from upstream (https://github.com/dobin/MakeMePPL) on a Windows x64 host with" -ForegroundColor Gray
        Write-Host "    VS2022 and the WDK, using its own Build.ps1, New-TestCert.ps1 and Sign-Driver.ps1." -ForegroundColor Gray
    }
    Write-Host "    The INSIDE view stays closed and says this; nothing else is affected." -ForegroundColor Gray
    if ($Force) { exit 1 }
    exit 0
}

$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing -and -not $Force) {
    Write-Host "[+] The $ServiceName service is already registered ($($existing.Status))." -ForegroundColor Green
    exit 0
}

New-Item -ItemType Directory -Path $installDir -Force | Out-Null
foreach ($name in $expected) {
    Copy-Item -LiteralPath (Join-Path $source $name) -Destination (Join-Path $installDir $name) -Force -ErrorAction Stop
}
$driver = Join-Path $installDir "MakeMePPL.sys"
$certificate = Join-Path $installDir "ppl_test.cer"

# This is about to make a certificate a machine-wide trusted root on a box that detonates
# malware, out of a file under prebuilt\. So it is checked first: the certificate has to be
# the one that signed this .sys, and the thumbprint and subject are printed so that whoever
# reads the log can see what was trusted.
try {
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($certificate)
} catch {
    Write-Host "[!] $certificate is not a certificate: $($_.Exception.Message)" -ForegroundColor Red
    if ($Force) { exit 1 }
    exit 0
}
$signature = Get-AuthenticodeSignature -LiteralPath $driver
$signer = $signature.SignerCertificate
Write-Host "[*] The certificate to trust: $($cert.Subject)" -ForegroundColor Gray
Write-Host "    Thumbprint: $($cert.Thumbprint)" -ForegroundColor Gray
if (-not $signer) {
    Write-Host "[!] MakeMePPL.sys carries no signature at all ($($signature.Status)), so this certificate is not" -ForegroundColor Red
    Write-Host "    the one that signed it. Nothing is trusted and nothing is installed." -ForegroundColor Red
    if ($Force) { exit 1 }
    exit 0
}
if ($signer.Thumbprint -ne $cert.Thumbprint) {
    Write-Host "[!] MakeMePPL.sys was signed by $($signer.Subject)" -ForegroundColor Red
    Write-Host "    thumbprint $($signer.Thumbprint), which is not the certificate in this artifact." -ForegroundColor Red
    Write-Host "    A root nobody checked would be trusted for everything on this box: refused." -ForegroundColor Red
    if ($Force) { exit 1 }
    exit 0
}
Write-Host "[+] MakeMePPL.sys is signed by exactly this certificate." -ForegroundColor Green

# Only now, into both stores: without the publisher trusted, `sc start` answers with a
# signature error however test signing stands.
$trusted = @()
foreach ($store in @("Cert:\LocalMachine\Root", "Cert:\LocalMachine\TrustedPublisher")) {
    try {
        Import-Certificate -FilePath $certificate -CertStoreLocation $store -ErrorAction Stop | Out-Null
        $trusted += $store
        Write-Host "[+] The test certificate is trusted in $store." -ForegroundColor Green
    } catch {
        Write-Host "[!] The test certificate could not be imported into $($store): $($_.Exception.Message)" -ForegroundColor Red
        Remove-TrustAndFiles $trusted $cert.Thumbprint
        if ($Force) { exit 1 }
        exit 0
    }
}

# A kernel driver service, on demand: nothing here starts it at boot. Under -Force an existing
# service is removed first, or `sc create` would fail with "already exists" and `sc start`
# would start the old binPath - an install that installs nothing.
if ($existing) {
    & sc.exe stop $ServiceName | Out-Null
    & sc.exe delete $ServiceName | Out-Null
    Start-Sleep -Seconds 1
}
& sc.exe create $ServiceName type= kernel start= demand binPath= $driver | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Host "[!] The $ServiceName service could not be created (sc.exe exit $LASTEXITCODE)." -ForegroundColor Red
    Remove-TrustAndFiles $trusted $cert.Thumbprint
    if ($Force) { exit 1 }
    exit 0
}
& sc.exe start $ServiceName | Out-Null
Start-Sleep -Seconds 1
$service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if (-not $service -or $service.Status -ne "Running") {
    Write-Host "[!] The $ServiceName service would not start." -ForegroundColor Red
    Write-Host "    A test-signed driver needs test signing on and Secure Boot off; that is" -ForegroundColor Yellow
    Write-Host "    the operator's to change, not this script's: Secure Boot off first," -ForegroundColor Yellow
    Write-Host "    for the detonation chamber: make workbench-prep on the host; for another VM: turn Secure Boot off in that VM's firmware (Hyper-V: Set-VMFirmware -VMName <name> -EnableSecureBoot Off);" -ForegroundColor Yellow
    Write-Host "    then scripts\set-workbench-mode.ps1 -On -Reboot in the guest." -ForegroundColor Yellow
    & sc.exe delete $ServiceName | Out-Null
    Remove-TrustAndFiles $trusted $cert.Thumbprint
    Write-Host "    The service, the trusted certificate and the copied files were removed again." -ForegroundColor Gray
    if ($Force) { exit 1 }
    exit 0
}

New-Item -ItemType Directory -Path $markerDir -Force | Out-Null
Set-Content -LiteralPath $marker -Value "makemeppl $archDir $(Get-Date -Format s)" -Encoding UTF8
Write-Host "[+] $ServiceName is running; PplCtl.exe is at $installDir\PplCtl.exe." -ForegroundColor Green
Write-Host "    The web UI never becomes PPL itself: a short-lived raised helper answers for it." -ForegroundColor Gray
exit 0
