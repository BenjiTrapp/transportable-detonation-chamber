# set-workbench-mode.ps1
# Puts the box into the workbench posture, and takes it out again. This script and `make workbench-prep` on the host
# are the only things that change the posture. The one button of the web UI that switches it, on the DASHBOARD, runs
# this script (POST /api/posture/mode: -On or -Off, with -Reboot) only after its warning was accepted, and is refused
# while a submission, a network session or an INSIDE session runs. No MCP tool reaches it, and nothing of the web UI
# writes bcdedit, the registry or the firmware itself; Secure Boot and the TPM stay the host's step.
#
# Usage (as Administrator):
#   set-workbench-mode.ps1 -Status              what the box is set to now (also what a run with no switch does)
#   set-workbench-mode.ps1 -On  [-Reboot]       workbench posture: drivers that are not signed by Microsoft load
#   set-workbench-mode.ps1 -Off [-Reboot]       back to the normal posture
# Any two of -On, -Off and -Status together are an error (exit 1).
#
# What -On changes, and says before it does:
#   bcdedit /set testsigning on                 test signing
#   bcdedit /debug on                           kernel debugging
#   bcdedit /dbgsettings local                  ... local, so no debugger needs to be attached
#   HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config  VulnerableDriverBlocklistEnable = 0   (the driver blocklist off)
# What -Off changes: testsigning off, /debug off, VulnerableDriverBlocklistEnable = 1. It leaves the debugger
# settings (local) as they are: they do nothing while /debug is off.
#
# -On refuses, with exit 1 and before it writes anything, while Secure Boot is on: Secure Boot will not start a kernel
# with test signing, so the box would not come up as the posture says. Turn Secure Boot off from the host with
# `make workbench-prep`. A Secure Boot this script cannot read is refused as well: unread is never off. The one missing
# key that is off is a UEFI firmware without a SecureBoot variable at all (see Get-SecureBootState).
# -Off does not need Secure Boot to be off. Any change that fails stops the run with exit 1; what was changed before it
# stays changed, and the output says which.
#
# Nothing takes effect until the box has been restarted. -Reboot, together with -On or -Off, restarts it at the end;
# without them it does nothing.
#
# -Status prints what bcdedit says as it came, and parses none of it: it is localized.

param(
    [switch]$On,
    [switch]$Off,
    [switch]$Status,
    [switch]$Reboot
)

if ($On -and $Off) {
    Write-Host "[!] -On and -Off together is a contradiction: say which one." -ForegroundColor Red
    exit 1
}
if ($Status -and ($On -or $Off)) {
    Write-Host "[!] -Status together with -On or -Off is a contradiction: say which one." -ForegroundColor Red
    exit 1
}

$SecureBootKey = "HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State"
$CiConfigKey = "HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config"

# One registry switch, read the way /api/posture reads it: Enabled is $true, $false, or $null when it could not be
# read, and then Error says why; Missing is $true when the key or the value is not there at all.
function Read-RegistrySwitch([string]$Path, [string]$Name) {
    try {
        $value = (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name
        if ($null -eq $value) { throw "the value $Name is empty" }
        return [pscustomobject]@{ Enabled = ([int]$value -ne 0); Error = $null; Missing = $false }
    } catch {
        $missing = $_.CategoryInfo.Category -in "ObjectNotFound", "InvalidArgument"
        return [pscustomobject]@{ Enabled = $null; Error = "$($_.Exception.Message)"; Missing = $missing }
    }
}

# Secure Boot as the box is: the registry value, and - only where the key is not there at all - the firmware itself.
# A UEFI firmware that has no SecureBoot variable (Confirm-SecureBootUEFI: 0xC0000100, STATUS_VARIABLE_NOT_FOUND) has
# no Secure Boot to be on; measured on the UTM box with the TPM off, which boots edk2-aarch64-code.fd and where
# Windows writes no SecureBoot\State key. That is off, and says why. Anything else that is missing or unreadable stays
# unread: a BIOS box, a firmware type nobody could read, a variable the firmware would not answer for.
function Get-SecureBootState {
    $switch = Read-RegistrySwitch -Path $SecureBootKey -Name "UEFISecureBootEnabled"
    if ($null -ne $switch.Enabled -or -not $switch.Missing -or $env:firmware_type -ne "UEFI") { return $switch }
    try {
        [void](Confirm-SecureBootUEFI -ErrorAction Stop)
    } catch {
        if ("$($_.Exception.Message)" -match "0xC0000100") {
            return [pscustomobject]@{ Enabled = $false; Error = $null; Missing = $false
                                      Source = "the UEFI firmware has no Secure Boot (the SecureBoot variable is not defined: 0xC0000100)" }
        }
    }
    return $switch
}

function Format-Switch($Switch, [string]$OnText, [string]$OffText) {
    if ($null -eq $Switch.Enabled) { return "unread ($($Switch.Error))" }
    if ($Switch.Enabled) { return $OnText }
    if ($Switch.PSObject.Properties["Source"]) { return "$OffText ($($Switch.Source))" }
    return $OffText
}

function Show-Status {
    Write-Host "=== TDC: posture of this box ===" -ForegroundColor Cyan
    Write-Host ("Secure Boot (UEFISecureBootEnabled):                 " + (Format-Switch (Get-SecureBootState) "on" "off"))
    $blocklist = Read-RegistrySwitch -Path $CiConfigKey -Name "VulnerableDriverBlocklistEnable"
    Write-Host ("Driver blocklist (VulnerableDriverBlocklistEnable):  " + (Format-Switch $blocklist "on" "off"))
    try {
        $guard = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -ErrorAction Stop
        $services = @($guard.SecurityServicesRunning | Where-Object { $null -ne $_ })
        if ($services.Count -eq 0) {
            Write-Host "HVCI (Win32_DeviceGuard):                            not read (SecurityServicesRunning is empty)"
        } else {
            Write-Host ("HVCI (Win32_DeviceGuard):                            " + $(if ($services -contains 2) { "running" } else { "not running" }))
        }
    } catch {
        Write-Host "HVCI (Win32_DeviceGuard):                            unread ($($_.Exception.Message))"
    }
    Write-Host ""
    Write-Host "bcdedit /enum {current}, as bcdedit says it (look for testsigning and debug; it is not parsed here):"
    bcdedit /enum '{current}' | Out-Host
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[!] bcdedit failed with exit code $LASTEXITCODE (is this an Administrator shell?)" -ForegroundColor Yellow
    }
    if ($Reboot) {
        Write-Host "[i] -Reboot does nothing without -On or -Off." -ForegroundColor Yellow
    }
}

function Enable-Workbench {
    $secureBoot = Get-SecureBootState
    if ($null -eq $secureBoot.Enabled) {
        if ($secureBoot.Missing) {
            Write-Host "[!] This box reports no UEFI Secure Boot state ($($secureBoot.Error)), and a switch that is not there is never taken for off. Nothing was changed." -ForegroundColor Red
        } else {
            Write-Host "[!] Secure Boot could not be read ($($secureBoot.Error)), and an unread switch is never taken for off. Nothing was changed." -ForegroundColor Red
        }
        Write-Host "    Turn Secure Boot off, for the detonation chamber: make workbench-prep on the host; for another VM: turn Secure Boot off in that VM's firmware (Hyper-V: Set-VMFirmware -VMName <name> -EnableSecureBoot Off), then run this again."
        exit 1
    }
    if ($secureBoot.Enabled) {
        Write-Host "[!] Secure Boot is on, and it will not start a kernel with test signing. Nothing was changed." -ForegroundColor Red
        Write-Host "    Turn it off, for the detonation chamber: make workbench-prep on the host; for another VM: turn Secure Boot off in that VM's firmware (Hyper-V: Set-VMFirmware -VMName <name> -EnableSecureBoot Off), then run this again."
        exit 1
    }

    Write-Host "=== TDC: switching to the workbench posture ===" -ForegroundColor Cyan
    Write-Host "This will make these changes:"
    Write-Host "  bcdedit /set testsigning on"
    Write-Host "  bcdedit /debug on"
    Write-Host "  bcdedit /dbgsettings local"
    Write-Host "  $CiConfigKey  VulnerableDriverBlocklistEnable = 0"

    bcdedit /set testsigning on
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[!] bcdedit /set testsigning on failed with exit code $LASTEXITCODE (is this an Administrator shell?). Stopped; nothing was changed." -ForegroundColor Red
        exit 1
    }
    bcdedit /debug on
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[!] bcdedit /debug on failed with exit code $LASTEXITCODE. Stopped; testsigning is already on. Run with -Off to go back." -ForegroundColor Red
        exit 1
    }
    bcdedit /dbgsettings local
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[!] bcdedit /dbgsettings local failed with exit code $LASTEXITCODE. Stopped; testsigning and debug are already on. Run with -Off to go back." -ForegroundColor Red
        exit 1
    }
    try {
        if (-not (Test-Path -Path $CiConfigKey)) {
            New-Item -Path $CiConfigKey -Force -ErrorAction Stop | Out-Null
        }
        Set-ItemProperty -Path $CiConfigKey -Name VulnerableDriverBlocklistEnable -Value 0 -Type DWord -ErrorAction Stop
    } catch {
        Write-Host "[!] The driver blocklist could not be switched off: $($_.Exception.Message). Stopped; the three bcdedit changes are already made. Run with -Off to go back." -ForegroundColor Red
        exit 1
    }
    Write-Host "[+] Workbench posture set." -ForegroundColor Green

    if ($Reboot) {
        Write-Host "[i] Restarting now."
        Restart-Computer -Force
    } else {
        Write-Host "[i] A reboot is needed for this to take effect. Run again with -Reboot, or restart by hand." -ForegroundColor Yellow
    }
}

function Disable-Workbench {
    Write-Host "=== TDC: leaving the workbench posture ===" -ForegroundColor Cyan
    Write-Host "This will make these changes:"
    Write-Host "  bcdedit /set testsigning off"
    Write-Host "  bcdedit /debug off"
    Write-Host "  $CiConfigKey  VulnerableDriverBlocklistEnable = 1"

    bcdedit /set testsigning off
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[!] bcdedit /set testsigning off failed with exit code $LASTEXITCODE (is this an Administrator shell?). Stopped; nothing was changed." -ForegroundColor Red
        exit 1
    }
    bcdedit /debug off
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[!] bcdedit /debug off failed with exit code $LASTEXITCODE. Stopped; testsigning is already off." -ForegroundColor Red
        exit 1
    }
    try {
        if (-not (Test-Path -Path $CiConfigKey)) {
            New-Item -Path $CiConfigKey -Force -ErrorAction Stop | Out-Null
        }
        Set-ItemProperty -Path $CiConfigKey -Name VulnerableDriverBlocklistEnable -Value 1 -Type DWord -ErrorAction Stop
    } catch {
        Write-Host "[!] The driver blocklist could not be switched on: $($_.Exception.Message). Stopped; testsigning and debug are already off." -ForegroundColor Red
        exit 1
    }
    Write-Host "[+] Normal posture set." -ForegroundColor Green

    if ($Reboot) {
        Write-Host "[i] Restarting now."
        Restart-Computer -Force
    } else {
        Write-Host "[i] A reboot is needed for this to take effect. Run again with -Reboot, or restart by hand." -ForegroundColor Yellow
    }
}

if ($On) {
    Enable-Workbench
} elseif ($Off) {
    Disable-Workbench
} else {
    Show-Status
}
exit 0
