# probe-local-kd.ps1
# Measures, on this box, whether local kernel debugging (kd.exe with its local-kernel switch) works here, and writes
# the verdict as a marker file for the web UI to read. Nothing else in the project may guess that verdict: the
# documentation of local kernel debugging says nothing about the architecture, so the answer is measured.
#
# Source: nothing is downloaded. The script reads the registry, asks the kernel through ntdll.dll
#   (NtQuerySystemInformation, information class 35, the same question the web UI's posture banner asks) and runs
#   kd.exe from the Debugging Tools for Windows of the Windows SDK (Microsoft, installed by install-debuggers.ps1)
#   once, with one read command.
# Licence: the script is part of TDC and is under TDC's licence; kd.exe is Microsoft's and is not redistributed.
#
# It checks in this order and ends at the first negative:
#   1. an elevated token                          otherwise  error
#   2. the kd.exe of the OS architecture          otherwise  unavailable   (the path it looked for is named)
#   3. Secure Boot off                            otherwise  refused       (the firmware setting is the host's)
#   4. a kernel debugger enabled for this boot    otherwise  refused       (read from the kernel, not from bcdedit)
#   5. kd.exe runs one read command               a driver object came back: works; anything else: refused
# The raw output of `bcdedit /enum` goes into the marker as evidence and is never parsed: this box may answer in
# German, and a word like "on" or "Yes" says nothing there. The judgement comes from the kernel and the registry.
#
# It changes nothing: no boot setting, no registry value, no service, no firewall. It creates C:\tools\kd when that
# is missing and writes the marker there, and that is all. Changing the posture of the box belongs to
# the operator: this script names the two steps in the reason of a refusal and takes
# neither. scripts\set-workbench-mode.ps1 (in the guest) and `make workbench-prep` (on the
# host) are the two that take them, and the reason names both; this script never calls either.
#
# Marker: C:\tools\kd\probe.json
#   {"at", "build", "arch", "kd", "secure_boot", "debug", "elevated", "verdict", "reason", "command", "output"}
#   verdict is works, refused, unavailable or error. A field that was not measured is null, not false.
#   The marker is written to a temporary file next to it and moved over it, so a reader never sees half of one.
#
# Exit codes:
#   0  always. The marker was written (whatever its verdict, error included: a probe that could not measure is a
#      verdict, and it must not fail a provision), a marker that was there was kept, or the marker could not be
#      written at all - and then the web UI reads `unprobed`, which is the honest state. This runs as a
#      provisioner on every boot (run: "always"), so a non-zero exit here would fail `vagrant up` for good on a
#      box whose C:\tools\kd is not writable.
#
# Run as Administrator.
#
# Parameters:
#   -Force   measure again and replace a marker that is already there (without it, an existing marker is kept)

param(
    [switch]$Force
)

$ErrorActionPreference = "Continue"

$Marker       = "C:\tools\kd\probe.json"
$KdTimeoutMs  = 60000
$OutputCap    = 8192

# What has been measured so far; Finish writes whatever is known, and what was not reached stays null.
$elevated    = $false
$arch        = $null
$build       = $null
$kdPath      = $null
$secureBoot  = $null
$debug       = $null
$command     = $null
$output      = $null

function Limit-Text([string]$Text) {
    if ($null -eq $Text) { return $null }
    if ($Text.Length -gt $OutputCap) { return $Text.Substring(0, $OutputCap) }
    return $Text
}

function Finish([string]$Verdict, [string]$Reason) {
    $record = [ordered]@{
        at          = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        build       = $build
        arch        = $arch
        kd          = $kdPath
        secure_boot = $secureBoot
        debug       = $debug
        elevated    = $elevated
        verdict     = $Verdict
        reason      = $Reason
        command     = $command
        output      = Limit-Text $output
    }
    $json = $record | ConvertTo-Json -Depth 3
    $tmp = $null
    try {
        $dir = Split-Path -Parent $Marker
        if (-not (Test-Path -LiteralPath $dir)) {
            New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null
        }
        $tmp = Join-Path $dir ("probe." + [guid]::NewGuid().ToString("N") + ".tmp")
        [IO.File]::WriteAllText($tmp, $json, (New-Object Text.UTF8Encoding($false)))
        Move-Item -LiteralPath $tmp -Destination $Marker -Force -ErrorAction Stop
    } catch {
        if ($tmp -and (Test-Path -LiteralPath $tmp)) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
        Write-Host "[!] Could not write $($Marker): $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "    Verdict was $($Verdict): $Reason" -ForegroundColor Yellow
        Write-Host '    Without a marker the web UI reads unprobed, which is the honest state.' -ForegroundColor Gray
        # Still 0: this runs as a provisioner on every boot (run: "always"), and a box whose
        # marker cannot be written would otherwise never finish `vagrant up` again.
        exit 0
    }
    $color = switch ($Verdict) { 'works' { 'Green' } 'error' { 'Red' } default { 'Yellow' } }
    Write-Host "[*] Verdict: $Verdict" -ForegroundColor $color
    Write-Host "    $Reason" -ForegroundColor Gray
    Write-Host "    Marker: $Marker" -ForegroundColor Gray
    exit 0
}

Write-Host "=== Probing local kernel debugging on this box ===" -ForegroundColor Cyan

if ((Test-Path -LiteralPath $Marker) -and -not $Force) {
    Write-Host "[+] $Marker is already there; it is kept." -ForegroundColor Green
    try {
        $kept = Get-Content -LiteralPath $Marker -Raw -ErrorAction Stop | ConvertFrom-Json
        Write-Host "    Verdict $($kept.verdict) at $($kept.at): $($kept.reason)" -ForegroundColor Gray
    } catch {
        Write-Host "    It could not be read as JSON ($($_.Exception.Message)); run again with -Force to replace it." -ForegroundColor Yellow
    }
    Write-Host "    Run again with -Force to measure again." -ForegroundColor Gray
    exit 0
}

# OS architecture from the registry (children of emulated x64 processes see AMD64): it decides which kd.exe is native.
$osArch = $null
try {
    $osArch = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment" -Name PROCESSOR_ARCHITECTURE -ErrorAction Stop).PROCESSOR_ARCHITECTURE
} catch { $osArch = $null }
if (-not $osArch) { $osArch = $env:PROCESSOR_ARCHITEW6432 }
if (-not $osArch) { $osArch = $env:PROCESSOR_ARCHITECTURE }
$isArm64 = ($osArch -eq "ARM64")
$arch = if ($isArm64) { "arm64" } elseif ($osArch -eq "AMD64") { "x64" } elseif ($osArch) { ([string]$osArch).ToLower() } else { $null }

try {
    $version = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -ErrorAction Stop
    # Exactly `CurrentBuildNumber.UBR`, which is what the web UI reads out of the same two
    # registry values to compare a marker against this kernel. A "10.0." in front here made
    # every marker read as measured on another build, and the UI then said `unprobed` on a box
    # it had just measured - a comparison of two spellings of the same truth.
    $build = "$($version.CurrentBuildNumber).$($version.UBR)"
} catch { $build = $null }

# --- 1. Administrator -----------------------------------------------------
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$elevated = (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $elevated) {
    Finish 'error' "This probe was not run as Administrator, so it measured nothing. Run scripts\probe-local-kd.ps1 from an elevated PowerShell."
}

# --- 2. The kd.exe of this OS architecture ---------------------------------
if (-not $arch) {
    Finish 'error' "The OS architecture could not be read from the registry, so the matching kd.exe cannot be named."
}
$KitRoot = "C:\Program Files (x86)\Windows Kits\10\Debuggers"
$expected = Join-Path (Join-Path $KitRoot $arch) "kd.exe"
if (Test-Path -LiteralPath $expected) {
    $kdPath = $expected
} else {
    Finish 'unavailable' "There is no kd.exe for this OS architecture ($arch): expected $expected. Run scripts\install-debuggers.ps1, then probe again with -Force."
}

# --- 3. Secure Boot off -----------------------------------------------------
try {
    $flag = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State" -Name UEFISecureBootEnabled -ErrorAction Stop).UEFISecureBootEnabled
    $secureBoot = ([int]$flag -ne 0)
} catch {
    # No such value: the firmware did not say, which is not the same as off.
    $secureBoot = $null
}
if ($secureBoot -eq $true) {
    Finish 'refused' "Secure Boot is on (UEFISecureBootEnabled is 1), so this boot cannot have kernel debugging enabled; kd was not started. Two things have to change, and this probe changes neither: turn Secure Boot off in the VM's firmware settings (for the detonation chamber: make workbench-prep on the host; for another VM: turn Secure Boot off in that VM's firmware (Hyper-V: Set-VMFirmware -VMName <name> -EnableSecureBoot Off)), then, in the guest as Administrator, 'bcdedit /debug on' and restart (scripts\set-workbench-mode.ps1 -On -Reboot does that, and also turns test signing on and the driver blocklist off). Probe again afterwards."
}

# --- 4. Kernel debugging on, as the kernel itself says ----------------------
# The raw bcdedit text is evidence for whoever reads the marker; it is never read by this script.
$command = "bcdedit /enum {current}"
try {
    $output = (& bcdedit /enum '{current}' 2>&1 | Out-String)
} catch {
    $output = "The boot configuration could not be listed: $($_.Exception.Message)"
}

try {
    Add-Type -ErrorAction Stop -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class TdcKernelDebuggerProbe {
    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(int informationClass, byte[] buffer, int length, out int returned);
    public static int Query(out bool enabled, out bool notPresent) {
        byte[] buffer = new byte[2];
        int returned;
        int status = NtQuerySystemInformation(35, buffer, buffer.Length, out returned);
        enabled = buffer[0] != 0;
        notPresent = buffer[1] != 0;
        return status;
    }
}
"@
    $enabledFlag = $false
    $notPresentFlag = $true
    $status = [TdcKernelDebuggerProbe]::Query([ref]$enabledFlag, [ref]$notPresentFlag)
} catch {
    Finish 'error' "The kernel debugger state could not be asked of the kernel: $($_.Exception.Message)"
}
if ($status -ne 0) {
    Finish 'error' ("NtQuerySystemInformation(SystemKernelDebuggerInformation) failed with NTSTATUS 0x{0:X8}, so the kernel debugger state is unknown; kd was not started." -f $status)
}
$debug = [bool]$enabledFlag
if (-not $debug) {
    Finish 'refused' "The kernel reports no kernel debugger enabled for this boot (KernelDebuggerEnabled is False); kd was not started. Enable it in the guest as Administrator with 'bcdedit /debug on' (scripts\set-workbench-mode.ps1 -On does that, together with test signing on and the driver blocklist off) - this probe does not, because a posture change is the operator's - then restart and probe again."
}

# --- 5. One session, one read command ---------------------------------------
$KdArguments = '-kl -c "!drvobj Null 1;q"'
$command = '"' + $kdPath + '" ' + $KdArguments
$output = $null
$timedOut = $false
$exitCode = $null
try {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $kdPath
    $psi.Arguments = $KdArguments
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $proc = [Diagnostics.Process]::Start($psi)
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    if (-not $proc.WaitForExit($KdTimeoutMs)) {
        $timedOut = $true
        try { $proc.Kill() } catch { }
        [void]$proc.WaitForExit(5000)
    }
    $text = ""
    foreach ($task in @($stdoutTask, $stderrTask)) {
        if ($task.Wait(5000)) { $text += $task.Result }
    }
    if ($proc.HasExited) { $exitCode = $proc.ExitCode }
    $output = Limit-Text $text
} catch {
    Finish 'error' "kd.exe could not be started: $($_.Exception.Message)"
}

if ($timedOut) {
    Finish 'error' "kd.exe did not finish within $($KdTimeoutMs / 1000) s and was ended, so there is no answer to judge."
}
if ($output -match 'IRP_MJ_\w+' -or $output -match '(?s)Driver object (?:\(\S+\) )?is for:\s*\\Driver\\Null') {
    Finish 'works' "kd.exe read the driver object of Null from the running kernel: local kernel debugging works on this box ($arch, build $build)."
}
$first = ($output -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -First 1)
if ($first) {
    if ($first.Length -gt 300) { $first = $first.Substring(0, 300) }
    Finish 'refused' "kd.exe answered without a driver object: $first"
}
Finish 'refused' "kd.exe printed nothing and ended with exit code $exitCode."
