# install-webui.ps1
# Installs the Detonation Chamber unified web UI
#
# The web UI aggregates data from all tools:
#   - Rustinel alerts (NDJSON files)
#   - Fibratus (via Windows Event Log)
#   - DetonatorAgent (REST API proxy)
#   - Detonator (REST API proxy)
#   - LitterBox (REST API proxy)
#
# Runs on port 9000
# Run as Administrator

$ErrorActionPreference = "Continue"
Set-StrictMode -Version Latest

Write-Host "=== Installing Detonation Chamber Web UI ===" -ForegroundColor Cyan

$webuiDir = "C:\DetonationChamberUI"
$sourceDir = "C:\vagrant\webui"  # Synced from host via Vagrant

# Stop any running web UI so its venv/app.py aren't locked during redeploy.
# A running Flask process locks venv\Scripts\python.exe: Remove-Item then fails
# to clear the tree but still deletes unlocked site-packages, leaving a gutted
# venv, and the subsequent Copy-Item nests the new files under $webuiDir\webui.
# A network session it would kill has no `finally`: the adapter would stay static
# with TDC's DNS, outbound blocked and the session CA trusted until the web UI is
# back. So ask it to stop first, best effort (404 when none runs, nothing at all
# when the web UI is down); the web UI's start takes back whatever is still left.
# The stop answers 202 at once and runs on the web UI: wait (at most 3 min) until
# the status says no session is starting, running or stopping any more.
try {
    Invoke-RestMethod -Method DELETE -Uri "http://127.0.0.1:9000/api/network/session" -TimeoutSec 30 -ErrorAction Stop | Out-Null
    Write-Host "[*] Stopping the running network session" -ForegroundColor Gray
} catch { }
$stopUntil = (Get-Date).AddMinutes(3)
while ((Get-Date) -lt $stopUntil) {
    try {
        $status = Invoke-RestMethod -Method GET -Uri "http://127.0.0.1:9000/api/network/session" -TimeoutSec 15 -ErrorAction Stop
    } catch { break }
    if ([string]$status.phase -eq 'running') {
        try { Invoke-RestMethod -Method DELETE -Uri "http://127.0.0.1:9000/api/network/session" -TimeoutSec 30 -ErrorAction Stop | Out-Null } catch { }
    } elseif ([string]$status.phase -ne 'starting' -and [string]$status.phase -ne 'stopping') {
        break
    }
    Start-Sleep -Seconds 2
}
Stop-ScheduledTask -TaskName "DetonationChamberUI" -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -Filter "Name='python.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -match 'DetonationChamberUI' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Start-Sleep -Seconds 2

# The notes of the fake internet (session_adapter.json, session_ca.json) live in
# %ProgramData%\TDC\network, outside the folder deleted below. The web UI believes
# them only when SYSTEM or Administrators own them and no one else may write them:
# ProgramData lets any user create folders, so a sample could plant a note that
# restores its own DNS or deletes a trusted root. So, for TDC and TDC\network:
#  - a link (a junction or symbolic link, a reparse point) a user made is removed
#    as a link and never followed: icacls would lock the folder it points at, and
#    Remove-Item -Recurse in Windows PowerShell 5.1 deletes the target's contents;
#  - a real folder someone else owns was not made by TDC and is removed with
#    rmdir /s /q, which does not descend into links inside it; an adapter note in
#    it that is not marked cleaned is shown first (its adapter may be left static);
#  - then the folder gets an access list of SYSTEM and Administrators only.
# A failure here does not stop the deploy, and never makes it exit non-zero: an exit
# code stops Vagrant's provisioners before configure-services.ps1, the one script
# that starts the web UI again (stopped above). It is reported loudly at the end;
# the web UI refuses network sessions until the folders are secure, so nothing is
# left half-trusted meanwhile.
#
# A note in a folder that is removed is shown as it is, never parsed: a planted one
# may hold anything, and under Set-StrictMode reading a property a note of {} or []
# lacks throws. Its first 4 KB, control characters (C0, C1) and bidi overrides as
# '?' (nothing in it may steer the console); a link is not read.
function Show-RemovedNote {
    param([string]$Note)
    try {
        if (-not (Test-Path -LiteralPath $Note)) { return }
        $item = Get-Item -LiteralPath $Note -Force -ErrorAction Stop
        if ($item.PSIsContainer) { return }
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            Write-Host "[!] $Note is a link (a reparse point): not read, removed with its folder. If a network session was running, check the adapter by hand (docs/troubleshooting.md)." -ForegroundColor Red
            return
        }
        $limit = 4096
        $buffer = New-Object byte[] $limit
        $stream = [IO.File]::Open($Note, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try {
            $count = $stream.Read($buffer, 0, $limit)
            $length = $stream.Length
        } finally { $stream.Dispose() }
        $text = [Text.Encoding]::UTF8.GetString($buffer, 0, $count) -replace '[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F\u202A-\u202E\u2066-\u2069]', '?'
        $cut = ''
        if ($length -gt $count) { $cut = " (its first $count of $length bytes)" }
        Write-Host "[!] $Note is removed with its folder; it held$cut, as it is:" -ForegroundColor Red
        Write-Host $text
        Write-Host "    If it is an adapter note not marked cleaned (""cleaned"": false), the adapter of its ""index"" may still be static with TDC's DNS. What it recorded is not restored (its folder is not TDC's): check the adapter by hand (docs/troubleshooting.md)." -ForegroundColor Red
    } catch {
        Write-Host "[!] $Note cannot be read ($($_.Exception.Message)); it is removed with its folder. If a network session was running, check the adapter by hand (docs/troubleshooting.md)." -ForegroundColor Red
    }
}

$notesFailed = $false
$tdcDir = Join-Path $env:ProgramData 'TDC'
$notesDir = Join-Path $tdcDir 'network'
foreach ($dir in @($tdcDir, $notesDir)) {
    try {
        $item = $null
        if (Test-Path -LiteralPath $dir) { $item = Get-Item -LiteralPath $dir -Force -ErrorAction Stop }
        if ($item -and (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {
            Write-Host "[!] $dir is a link (a reparse point), not a folder TDC made: only the link is removed" -ForegroundColor Yellow
            [IO.Directory]::Delete($dir, $false)
            $item = $null
        }
        if ($item) {
            $owner = (Get-Acl -LiteralPath $dir -ErrorAction Stop).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
            if (@('S-1-5-18', 'S-1-5-32-544') -notcontains $owner) {
                foreach ($sub in @($dir, (Join-Path $dir 'network'))) {
                    foreach ($name in @('session_adapter.json', 'session_ca.json')) { Show-RemovedNote (Join-Path $sub $name) }
                }
                Write-Host "[!] $dir is owned by $owner, not by SYSTEM or Administrators: removed" -ForegroundColor Yellow
                & cmd.exe /c rmdir /s /q "$dir"
                if (Test-Path -LiteralPath $dir) { throw "rmdir could not remove it (exit $LASTEXITCODE)" }
            }
        }
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null }
        & icacls $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /L | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "icacls exited with $LASTEXITCODE" }
    } catch {
        Write-Warning "The folder of the network notes $dir could not be secured: $($_.Exception.Message)"
        Write-Host "[!] The folder of the network notes $dir could not be secured: $($_.Exception.Message)" -ForegroundColor Red
        $notesFailed = $true
        $global:LASTEXITCODE = 0    # icacls' or rmdir's code is no exit code of this script
        break                   # TDC\network is not made inside a TDC that is not secure
    }
}

# Copy web UI files
if (Test-Path $sourceDir) {
    Write-Host "[*] Copying web UI from synced folder..." -ForegroundColor Yellow
    if (Test-Path $webuiDir) {
        Remove-Item $webuiDir -Recurse -Force
    }
    Copy-Item $sourceDir $webuiDir -Recurse -Force
} elseif (Test-Path "C:\vagrant_config\..\webui") {
    $altSource = (Resolve-Path "C:\vagrant_config\..\webui" -ErrorAction SilentlyContinue).Path
    if ($altSource -and (Test-Path $altSource)) {
        Write-Host "[*] Copying web UI from config parent..." -ForegroundColor Yellow
        Copy-Item $altSource $webuiDir -Recurse -Force
    }
} else {
    Write-Host "[!] Web UI source not found in synced folders" -ForegroundColor Yellow
    Write-Host "    Creating from embedded content..." -ForegroundColor Yellow
    # If not synced, the web UI should already be at C:\DetonationChamberUI
    if (-not (Test-Path "$webuiDir\app.py")) {
        Write-Host "[!] Web UI not available - skipping" -ForegroundColor Red
        exit 0
    }
}

# Set up Python virtual environment for the web UI
Write-Host "[*] Setting up Python environment for web UI..." -ForegroundColor Yellow

# Find Python - prefer Chocolatey install, fallback to PATH
$pythonExe = "C:\Python312\python.exe"
if (-not (Test-Path $pythonExe)) {
    $pythonExe = (Get-Command python -ErrorAction SilentlyContinue).Source
}
if (-not $pythonExe -or -not (Test-Path $pythonExe)) {
    Write-Host "[!] Python not found - cannot set up web UI venv" -ForegroundColor Red
    exit 1
}
Write-Host "    Using Python: $pythonExe" -ForegroundColor Gray

if (-not (Test-Path "$webuiDir\venv\Scripts\python.exe")) {
    & $pythonExe -m venv "$webuiDir\venv"
}

# Verify venv is functional (not pointing to a stale path)
$venvPython = "$webuiDir\venv\Scripts\python.exe"
$venvCheck = & $venvPython -c "print('ok')" 2>&1
if ($venvCheck -notmatch "ok") {
    Write-Host "[*] Venv broken, recreating..." -ForegroundColor Yellow
    Remove-Item "$webuiDir\venv" -Recurse -Force
    & $pythonExe -m venv "$webuiDir\venv"
}

$venvPip = "$webuiDir\venv\Scripts\pip.exe"
& $venvPip install --upgrade pip --quiet 2>$null
& $venvPip install -r "$webuiDir\requirements.txt" --quiet

if ($LASTEXITCODE -eq 0) {
    Write-Host "[+] Web UI dependencies installed" -ForegroundColor Green
} else {
    Write-Host "[!] Some dependencies may have failed" -ForegroundColor Yellow
}

# Configure firewall
New-NetFirewallRule -DisplayName "Detonation Chamber UI" -Direction Inbound -LocalPort 9000 -Protocol TCP -Action Allow -ErrorAction SilentlyContinue | Out-Null

# Defender exclusions for the scanner upload staging dirs. The static scanners
# (EMBER, capa) write real malware samples here; without an exclusion Defender
# can quarantine/lock a sample mid-scan, breaking analysis. The web UI runs as
# SYSTEM (scheduled task -> %TEMP% = C:\WINDOWS\TEMP); cover the user temp too.
Add-MpPreference -ExclusionPath "C:\WINDOWS\TEMP\scan_uploads" -ErrorAction SilentlyContinue
Add-MpPreference -ExclusionPath "$env:TEMP\scan_uploads" -ErrorAction SilentlyContinue

# The FIREWALL tab saves the stage-2 files it fetches here. Without the exclusion Defender eats them before
# anyone looks. It is a TDC directory, not the detonation path, so the EDR tests stay meaningful. The web UI
# makes the directory and the same exclusion at its own start-up as well, for a VM that only got a deploy.
New-Item -ItemType Directory -Path "C:\tdc\samples" -Force | Out-Null
Add-MpPreference -ExclusionPath "C:\tdc\samples" -ErrorAction SilentlyContinue

Write-Host "[+] Web UI installed at $webuiDir" -ForegroundColor Green
Write-Host "    URL: http://localhost:9000" -ForegroundColor Gray

if ($notesFailed) {
    # Never an exit code: it would stop the provisioners before configure-services.ps1 starts the web UI again.
    Write-Warning "The folders of the network notes ($tdcDir, $notesDir) are not secure (see above): network sessions are refused until they are."
    Write-Host "[!] The folders of the network notes ($tdcDir, $notesDir) are not secure (see above). The rest of the web UI is installed and it starts as usual; network sessions are refused until the folders are secure. Fix them (docs/troubleshooting.md) and run this script again." -ForegroundColor Red
}
