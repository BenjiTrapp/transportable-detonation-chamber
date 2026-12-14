<#
.SYNOPSIS
    Transportable Detonation Chamber - Build & Management Script (Windows)

.DESCRIPTION
    Cross-platform equivalent of the Makefile for Windows PowerShell.
    Manages the Vagrant VM lifecycle, deploys webui files, and interacts with services.

.EXAMPLE
    .\make.ps1 help
    .\make.ps1 install
    .\make.ps1 run
    .\make.ps1 up
    .\make.ps1 up -Provider virtualbox
    .\make.ps1 deploy
    .\make.ps1 deploy-restart
    .\make.ps1 submit -File .\sample.exe -Target both
    .\make.ps1 submit -File .\sample.exe -Ack
    .\make.ps1 workbench-prep -VMName DetonationChamber
#>

param(
    [Parameter(Position=0)]
    [ValidateSet(
        'help','prerequisites','install','run','run-debug','dev','uninstall',
        'up','halt','destroy','reload','provision','provision-webui',
        'deploy','deploy-app','restart','deploy-restart','open','logs',
        'ssh','rdp','status','services','alerts','test','unit-test','docs',
        'site','site-serve','submit','loldrivers','workbench-prep','symbols','workbench-vm','sysmon-config','ppl-spike',
        'clean','clean-all'
    )]
    [string]$Target = 'help',

    [Parameter()]
    [string]$File,

    [Parameter()]
    [ValidateSet('agent','litterbox','both')]
    [string]$Target2 = 'both',

    [Parameter()]
    [Alias('IP')]
    [string]$VMIp = '172.17.251.7',

    # The hypervisor `up` hands to Vagrant; both read the same Vagrantfile.
    # Hyper-V gives the guest a routable IP, VirtualBox's NAT does not - the
    # Development targets below talk to -VMIp, so under VirtualBox they need a
    # network the user adds (docs/setup.md).
    [Parameter()]
    [ValidateSet('hyperv','virtualbox')]
    [string]$Provider = 'hyperv',

    # The Hyper-V VM that workbench-prep stops, switches and starts: the
    # detonation chamber's name in the Vagrantfile unless another is named.
    [Parameter()]
    [string]$VMName = 'DetonationChamber',

    # submit and test: send acknowledge_posture=1, which detonates although the
    # box stands in the workbench posture (the Makefile's ACK=1)
    [Parameter()]
    [switch]$Ack,

    # The documentation website: the build folder and the port the local
    # preview listens on - the same two knobs the Makefile has (SITE_DIR,
    # SITE_PORT), so the two front ends cannot drift apart.
    [Parameter()]
    [string]$SiteDir = 'site',

    [Parameter()]
    [int]$SitePort = 8099
)

# --- Configuration ---
$ErrorActionPreference = 'Stop'
$VagrantFile = 'Vagrantfile'
# VirtualBox's NAT gives the guest no address the host reaches; its forwards
# are on the loopback. An -VMIp the user names (a host-only network) wins.
if ($Provider -eq 'virtualbox' -and -not $PSBoundParameters.ContainsKey('VMIp')) {
    $VMIp = '127.0.0.1'
}
$WebuiUrl = "http://${VMIp}:9000"
$env:VAGRANT_VAGRANTFILE = $VagrantFile

# --- Helper: Get PS Remoting Session ---
function Get-VMSession {
    $pass = ConvertTo-SecureString 'vagrant' -AsPlainText -Force
    $cred = New-Object System.Management.Automation.PSCredential('vagrant', $pass)
    New-PSSession -ComputerName $VMIp -Credential $cred
}

function Invoke-VM {
    param([scriptblock]$ScriptBlock)
    $pass = ConvertTo-SecureString 'vagrant' -AsPlainText -Force
    $cred = New-Object System.Management.Automation.PSCredential('vagrant', $pass)
    Invoke-Command -ComputerName $VMIp -Credential $cred -ScriptBlock $ScriptBlock
}

# ============================================================================
# TARGETS
# ============================================================================

switch ($Target) {

    'help' {
        Write-Host ""
        Write-Host "  Transportable Detonation Chamber" -ForegroundColor Cyan
        Write-Host "  ================================"
        Write-Host "  Platform: windows  Provider: $Provider  VM: $VMIp"
        Write-Host ""
        Write-Host "  Setup:" -ForegroundColor Yellow
        Write-Host "    .\make.ps1 prerequisites   Check/install all prerequisites"
        Write-Host "    .\make.ps1 loldrivers      Fetch the DRIVERS tab's catalog + blocklist -> prebuilt\loldrivers"
        Write-Host ""
        Write-Host "  Documentation:" -ForegroundColor Yellow
        Write-Host "    .\make.ps1 docs            Build the offline wiki -> webui\static\wiki.html"
        Write-Host "    .\make.ps1 site            Build the documentation website -> $SiteDir\ (builds the wiki too)"
        Write-Host "    .\make.ps1 site-serve      Build it and serve it on http://localhost:$SitePort/"
        Write-Host ""
        Write-Host "  Local (no VM required):" -ForegroundColor Yellow
        Write-Host "    .\make.ps1 install         Install Python venv + dependencies"
        Write-Host "    .\make.ps1 run             Run the Web UI locally (port 9000)"
        Write-Host "    .\make.ps1 run-debug       Run with auto-reload on file changes"
        Write-Host "    .\make.ps1 dev             Dev mode: live-reload + file watcher"
        Write-Host "    .\make.ps1 uninstall       Remove local venv"
        Write-Host ""
        Write-Host "  VM Lifecycle:" -ForegroundColor Yellow
        Write-Host "    .\make.ps1 up              Build and start the VM"
        Write-Host "    .\make.ps1 halt            Stop the VM gracefully"
        Write-Host "    .\make.ps1 destroy         Destroy the VM (irreversible)"
        Write-Host "    .\make.ps1 reload          Restart the VM (halt + up)"
        Write-Host "    .\make.ps1 provision       Re-run all provisioning scripts"
        Write-Host "    .\make.ps1 provision-webui Re-run webui provisioner only"
        Write-Host "    -Provider virtualbox       Run the lifecycle targets on VirtualBox instead of Hyper-V;"
        Write-Host "                               the Development targets then need a routable guest IP (-VMIp)"
        Write-Host ""
        Write-Host "  Development (VM):" -ForegroundColor Yellow
        Write-Host "    .\make.ps1 deploy          Sync webui files (HTML/CSS/JS) to VM"
        Write-Host "    .\make.ps1 deploy-app      Sync Flask app.py backend to VM"
        Write-Host "    .\make.ps1 restart         Restart the Web UI service on VM"
        Write-Host "    .\make.ps1 deploy-restart  Deploy files then restart (combo)"
        Write-Host "    .\make.ps1 open            Open Web UI in browser"
        Write-Host "    .\make.ps1 logs            Show recent Web UI logs"
        Write-Host "    .\make.ps1 sysmon-config   Re-apply the Sysmon config on the VM (sysmon -c, no reinstall)"
        Write-Host ""
        Write-Host "  Interaction:" -ForegroundColor Yellow
        Write-Host "    .\make.ps1 ssh             SSH into the VM"
        Write-Host "    .\make.ps1 rdp             Connect via RDP"
        Write-Host "    .\make.ps1 status          Show VM status + service health"
        Write-Host "    .\make.ps1 services        List all service states"
        Write-Host "    .\make.ps1 alerts          Show recent detection alerts"
        Write-Host "    .\make.ps1 test            Submit test sample to verify pipeline"
        Write-Host "    .\make.ps1 submit -File x  Submit a file for detonation"
        Write-Host ""
        Write-Host "  Cleanup:" -ForegroundColor Yellow
        Write-Host "    .\make.ps1 clean           Destroy VM + remove .vagrant"
        Write-Host "    .\make.ps1 clean-all       Also remove cached Vagrant boxes"
        Write-Host "    .\make.ps1 uninstall       Remove local venv"
        Write-Host ""
    }

    # --- Local Install ---

    'prerequisites' {
        Write-Host "[prerequisites] Checking system requirements..." -ForegroundColor Cyan
        $scriptPath = Join-Path $PSScriptRoot "scripts\check-prerequisites.ps1"
        if (Test-Path $scriptPath) {
            & $scriptPath
        } else {
            Write-Host "ERROR: scripts\check-prerequisites.ps1 not found" -ForegroundColor Red
        }
    }

    'unit-test' {
        # Unit tests: no VM needed. 'test' submits a sample to the VM instead.
        $VenvPy = "webui\.venv\Scripts\python.exe"
        if (-not (Test-Path $VenvPy)) {
            Write-Host "[unit-test] webui\.venv missing - run .\make.ps1 install first" -ForegroundColor Red
            exit 1
        }
        & $VenvPy -m pip install -q -r requirements-dev.txt
        & $VenvPy -m pytest
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        $McpPy = "mcp\.venv\Scripts\python.exe"
        if (Test-Path $McpPy) {
            & $McpPy -m pip install -q -r requirements-dev.txt
            & $McpPy -m pytest tests\test_mcp.py
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        } else {
            Write-Host "[unit-test] MCP tests skipped (mcp\.venv not found)" -ForegroundColor Yellow
        }
    }

    'workbench-vm' {
        # The emulated x86_64 workbench VM is a macOS path: on Windows an x64 VM is a normal
        # Hyper-V VM, with no emulation and no script of ours.
        Write-Host "[workbench-vm] On Windows an x64 workbench is a normal Hyper-V VM:" -ForegroundColor Cyan
        Write-Host "    make a Gen2 VM, 'Set-VMFirmware -EnableSecureBoot Off' while it is off," -ForegroundColor Gray
        Write-Host "    install Windows x64, then deploy and run install-debuggers.ps1 in it," -ForegroundColor Gray
        Write-Host "    then scripts\set-workbench-mode.ps1 -On -Reboot (test signing and kernel" -ForegroundColor Gray
        Write-Host "    debugging on; Secure Boot is already off), after that reboot" -ForegroundColor Gray
        Write-Host "    install-makemeppl.ps1 (it rolls back without test signing), then" -ForegroundColor Gray
        Write-Host "    scripts\probe-local-kd.ps1." -ForegroundColor Gray
        Write-Host "    That box is a workbench, not a detonation chamber." -ForegroundColor Yellow
    }

    'symbols' {
        # The kernel's own PDB for the KERNEL views, fetched on the host into
        # prebuilt\symbols. The signature is read out of the box's own
        # ntoskrnl.exe, so -File has to name that file: only the VM knows which
        # kernel is running. The store goes into the VM like prebuilt\ does, and
        # web UI hands that directory to kd as _NT_SYMBOL_PATH, without a server fallback.
        if (-not $File) {
            Write-Host "[symbols] -File path\to\ntoskrnl.exe is needed: copy it off the box first" -ForegroundColor Red
            exit 2
        }
        # The project's own interpreter, not a bare python3: pefile is in the venv
        # (webui\requirements.txt), and without it the script would have reported a
        # missing dependency as "this kernel carries no CodeView record".
        $py = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
        if (-not (Test-Path $py)) {
            Write-Host "[symbols] $py is not there: run '.\make.ps1 install' first" -ForegroundColor Red
            exit 2
        }
        & $py scripts\fetch-symbols.py --kernel $File --out prebuilt\symbols
    }

    'loldrivers' {
        # The two data files of the DRIVERS tab, fetched on the host into
        # prebuilt\loldrivers: '.\make.ps1 provision' (Vagrant's file
        # provisioner) carries that folder into the VM, as does
        # 'scripts\deploy-utm.py --install install-loldrivers.ps1'; the guided
        # UTM setup does not, and install-loldrivers.ps1 downloads them in the
        # VM instead. The script prefers the host's copy wherever it arrives.
        # Neither file is committed - the catalog is tens of MB, the blocklist is
        # Microsoft's to publish.
        Write-Host "[loldrivers] into prebuilt\loldrivers; run '.\make.ps1 provision' afterwards to carry it up" -ForegroundColor Cyan
        $LolPy = "webui\.venv\Scripts\python.exe"
        if (-not (Test-Path $LolPy)) { $LolPy = "python" }
        & $LolPy scripts\fetch-loldrivers.py
        if ($LASTEXITCODE -ne 0) {
            Write-Host "[loldrivers] not everything was refreshed - see prebuilt\loldrivers\SOURCES.md" -ForegroundColor Yellow
            exit $LASTEXITCODE
        }
    }

    'workbench-prep' {
        # The step before 'C:\tdc\scripts\set-workbench-mode.ps1 -On' in the
        # guest, which refuses while Secure Boot is on: the VM is stopped, its
        # firmware's Secure Boot is turned off, and it is started again. The
        # in-guest step is not run from here - no route and no make target
        # changes the posture of the box except that script. -VMName names the
        # VM (default: the chamber's), and the target says which one it acts on.
        # Under -Provider virtualbox the same three steps go through VBoxManage
        # (scripts/workbench-prep-vbox.sh is the Makefile's copy): an ACPI shutdown,
        # never a hard one; `modifynvram ... secureboot --disable`, which VirtualBox
        # has from 7.1 on; and a headless start if the VM was running.
        if ($Provider -eq 'virtualbox') {
            $VBox = (Get-Command VBoxManage -ErrorAction SilentlyContinue).Source
            if (-not $VBox -and $env:VBOX_MSI_INSTALL_PATH) { $VBox = Join-Path $env:VBOX_MSI_INSTALL_PATH 'VBoxManage.exe' }
            if (-not $VBox -or -not (Test-Path $VBox)) {
                Write-Host "[workbench-prep] VBoxManage was not found - is VirtualBox installed?" -ForegroundColor Red
                exit 1
            }
            Write-Host "[workbench-prep] Acting on the VirtualBox VM $VMName (-VMName names another)." -ForegroundColor Cyan
            $Info = & $VBox showvminfo $VMName --machinereadable 2>$null
            if ($LASTEXITCODE -ne 0) {
                Write-Host "[workbench-prep] VirtualBox knows no VM named $VMName (VBoxManage list vms names them)." -ForegroundColor Red
                exit 1
            }
            $Read = { param($Lines, $Key) foreach ($L in $Lines) { if ($L -match "^$Key=`"?([^`"]*)`"?$") { return $Matches[1] } } }
            if ((& $Read $Info 'firmware') -eq 'BIOS') {
                Write-Host "[workbench-prep] $VMName boots BIOS firmware, which has no Secure Boot - nothing to switch on the host." -ForegroundColor Cyan
                Write-Host "  In the guest: C:\tdc\scripts\set-workbench-mode.ps1 -On   (then reboot the guest)" -ForegroundColor Cyan
                exit 0
            }
            $Version = (& $VBox --version) -replace 'r.*$', ''
            $Parsed = $null
            if (-not [version]::TryParse($Version, [ref]$Parsed) -or $Parsed -lt [version]'7.1') {
                Write-Host "[workbench-prep] VirtualBox $Version has no 'modifynvram ... secureboot' (from 7.1 on); nothing was changed." -ForegroundColor Yellow
                Write-Host "  By hand: shut $VMName down, then Settings > System > Motherboard > untick 'Enable Secure Boot', start it." -ForegroundColor Yellow
                Write-Host "  In the guest: C:\tdc\scripts\set-workbench-mode.ps1 -On   (then reboot the guest)" -ForegroundColor Cyan
                exit 0
            }
            $State = & $Read $Info 'VMState'
            if ($State -eq 'saved') {
                Write-Host "[workbench-prep] $VMName is in a saved state; its firmware is not changed under a saved state. Start it and shut it down, then run this again." -ForegroundColor Red
                exit 1
            }
            $WasRunning = $State -notin @('poweroff', 'aborted')
            if ($WasRunning) {
                Write-Host "[workbench-prep] Shutting $VMName down over ACPI (up to 300 s; it is never powered off hard)." -ForegroundColor Cyan
                & $VBox controlvm $VMName acpipowerbutton | Out-Null
                $Deadline = (Get-Date).AddSeconds(300)
                while ((& $Read (& $VBox showvminfo $VMName --machinereadable) 'VMState') -ne 'poweroff') {
                    if ((Get-Date) -gt $Deadline) {
                        Write-Host "[workbench-prep] $VMName did not shut down within 300 s; Secure Boot was not touched. Shut the guest down and run this again." -ForegroundColor Red
                        exit 1
                    }
                    Start-Sleep -Seconds 2
                }
            }
            & $VBox modifynvram $VMName secureboot --disable
            $Switched = $LASTEXITCODE -eq 0
            if ($Switched) {
                Write-Host "[workbench-prep] Secure Boot is off in the UEFI variable store of $VMName." -ForegroundColor Cyan
            } else {
                Write-Host "[workbench-prep] VBoxManage refused to turn Secure Boot off in $VMName (above). Nothing else was changed." -ForegroundColor Red
            }
            if ($WasRunning) {
                & $VBox startvm $VMName --type headless | Out-Null
            } else {
                Write-Host "[workbench-prep] $VMName was off and stays off." -ForegroundColor Cyan
            }
            if (-not $Switched) { exit 1 }
            Write-Host "  In the guest: C:\tdc\scripts\set-workbench-mode.ps1 -On   (then reboot the guest)" -ForegroundColor Cyan
            return
        }
        Write-Host "[workbench-prep] Acting on the Hyper-V VM $VMName (-VMName names another)." -ForegroundColor Cyan
        Stop-VM -Name $VMName -Force
        Set-VMFirmware -VMName $VMName -EnableSecureBoot Off
        Start-VM -Name $VMName
        Write-Host "[workbench-prep] Secure Boot is off in the firmware of $VMName." -ForegroundColor Cyan
        Write-Host "  In the guest: C:\tdc\scripts\set-workbench-mode.ps1 -On   (then reboot the guest)" -ForegroundColor Cyan
    }

    'docs' {
        # The offline wiki is built on the host, never on the VM: the generator
        # is plain Python 3 (standard library only), and the deploy paths carry
        # the finished file up. It stops with a message when
        # scripts\wiki\mermaid.min.js is missing or its checksum does not
        # match, so a wiki whose diagrams are dead text is never written.
        Write-Host "[docs] Building the offline wiki from docs\ ..." -ForegroundColor Cyan
        $DocsPy = "webui\.venv\Scripts\python.exe"
        if (-not (Test-Path $DocsPy)) { $DocsPy = "python" }
        & $DocsPy scripts\build-wiki.py -o webui\static\wiki.html
        if ($LASTEXITCODE -ne 0) {
            Write-Host "[docs] the wiki was not built" -ForegroundColor Red
            exit $LASTEXITCODE
        }
    }

    'site' {
        # The website is the second output of the same generator: one folder
        # per page for GitHub Pages. The wiki is built first, because the
        # download the header offers (webui\static\wiki.html) is git-ignored
        # and is not there in a fresh clone - a site without it would promise
        # a file nobody can get. The Makefile says `site: docs`; here the arm
        # is called the same way site-serve calls this one, so the wiki is
        # built in one place only.
        & $PSCommandPath docs
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        $SitePy = Join-Path $PSScriptRoot "webui\.venv\Scripts\python.exe"
        if (-not (Test-Path $SitePy)) { $SitePy = "python" }
        Write-Host "[site] Building the documentation website from docs\ and README.md ..." -ForegroundColor Cyan
        & $SitePy scripts\build-wiki.py --site $SiteDir -o webui\static\wiki.html
        if ($LASTEXITCODE -ne 0) {
            Write-Host "[site] the website was not built" -ForegroundColor Red
            exit $LASTEXITCODE
        }
    }

    'site-serve' {
        # A look at what would be published, before it is: the site has to open
        # from a plain folder too.
        & $PSCommandPath site -SiteDir $SiteDir
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        # The interpreter is named from the script's own folder, and before
        # Push-Location: a relative path would be looked for inside the folder
        # that is being served, where there is no venv.
        $SitePy = Join-Path $PSScriptRoot "webui\.venv\Scripts\python.exe"
        if (-not (Test-Path $SitePy)) { $SitePy = "python" }
        Write-Host "[site-serve] http://localhost:$SitePort/ - Ctrl-C stops it" -ForegroundColor Cyan
        Push-Location (Join-Path $PSScriptRoot $SiteDir)
        try { & $SitePy -m http.server $SitePort } finally { Pop-Location }
    }

    'install' {
        $VenvDir = "webui\.venv"
        Write-Host "[install] Setting up local development environment..." -ForegroundColor Cyan

        # Find Python - try multiple candidates (most specific first)
        $PythonExe = $null
        $candidates = @('python3.12', 'python3.11', 'python3.10', 'python3', 'python')
        foreach ($c in $candidates) {
            $cmd = Get-Command $c -ErrorAction SilentlyContinue
            if ($cmd -and $cmd.Source -and (Test-Path $cmd.Source)) {
                # Skip Windows Store app execution aliases (they're ~0 byte stubs)
                $fileInfo = Get-Item $cmd.Source -ErrorAction SilentlyContinue
                if ($fileInfo -and $fileInfo.Length -lt 1024) {
                    # Could be a Store alias stub - try running it
                    try {
                        $ver = & $cmd.Source --version 2>$null
                        if ($LASTEXITCODE -eq 0 -and $ver -match 'Python 3\.\d+') {
                            $PythonExe = $cmd.Source
                            break
                        }
                    } catch { }
                } else {
                    # Real binary, verify version
                    try {
                        $ver = & $cmd.Source --version 2>$null
                        if ($LASTEXITCODE -eq 0 -and $ver -match 'Python 3\.\d+') {
                            $PythonExe = $cmd.Source
                            break
                        }
                    } catch { }
                }
            }
        }
        if (-not $PythonExe) {
            Write-Host "[install] ERROR: Python 3.10+ not found." -ForegroundColor Red
            Write-Host "  Install Python from https://python.org/downloads"
            Write-Host "  or via: winget install Python.Python.3.12"
            return
        }
        $pyVersion = & $PythonExe --version 2>$null
        Write-Host "[install] Found: $pyVersion ($PythonExe)"

        # Create venv
        if (-not (Test-Path "$VenvDir\Scripts\activate")) {
            Write-Host "[install] Creating virtual environment at $VenvDir..."
            & $PythonExe -m venv $VenvDir
            if ($LASTEXITCODE -ne 0) {
                Write-Host "[install] ERROR: Failed to create venv." -ForegroundColor Red
                return
            }
        } else {
            Write-Host "[install] Virtual environment already exists."
        }

        # Install dependencies
        Write-Host "[install] Installing dependencies..."
        & "$VenvDir\Scripts\python.exe" -m pip install --upgrade pip -q 2>$null
        & "$VenvDir\Scripts\python.exe" -m pip install -r webui\requirements.txt -q
        if ($LASTEXITCODE -ne 0) {
            Write-Host "[install] ERROR: pip install failed." -ForegroundColor Red
            return
        }

        # Show installed packages
        Write-Host ""
        Write-Host "[install] Installed packages:" -ForegroundColor Green
        & "$VenvDir\Scripts\python.exe" -m pip list --format=columns 2>$null | Select-Object -First 15
        Write-Host ""
        Write-Host "[install] Done! Run '.\make.ps1 run' to start the Web UI locally." -ForegroundColor Green
        Write-Host "  The UI will be at http://localhost:9000"
        Write-Host "  Note: Backend services (Rustinel, Fibratus, etc.) won't be available"
        Write-Host "  locally - the UI will show them as offline. Use '.\make.ps1 up' for full VM."
        Write-Host ""
    }

    'run' {
        $VenvDir = "webui\.venv"
        $PyExe = "$VenvDir\Scripts\python.exe"

        if (-not (Test-Path $PyExe)) {
            Write-Host "[run] ERROR: venv not found. Run '.\make.ps1 install' first." -ForegroundColor Red
            return
        }

        Write-Host ""
        Write-Host "[run] Starting Detonation Chamber Web UI" -ForegroundColor Cyan
        Write-Host "  URL:  http://localhost:9000"
        Write-Host "  Stop: Ctrl+C"
        Write-Host ""

        Push-Location webui
        try {
            & "..\$PyExe" app.py
        } finally {
            Pop-Location
        }
    }

    'run-debug' {
        $VenvDir = "webui\.venv"
        $PyExe = "$VenvDir\Scripts\python.exe"

        if (-not (Test-Path $PyExe)) {
            Write-Host "[run-debug] ERROR: venv not found. Run '.\make.ps1 install' first." -ForegroundColor Red
            return
        }

        Write-Host ""
        Write-Host "[run-debug] Starting in debug mode (auto-reload on changes)" -ForegroundColor Cyan
        Write-Host "  URL:  http://localhost:9000"
        Write-Host "  Stop: Ctrl+C"
        Write-Host ""

        $env:FLASK_DEBUG = "1"
        Push-Location webui
        try {
            & "..\$PyExe" app.py
        } finally {
            Pop-Location
            Remove-Item Env:\FLASK_DEBUG -ErrorAction SilentlyContinue
        }
    }

    'dev' {
        Write-Host "[dev] Starting frontend development mode..." -ForegroundColor Cyan
        & "$PSScriptRoot\dev.ps1" -Port $( if ($env:WEBUI_PORT) { $env:WEBUI_PORT } else { 9000 } )
    }

    'uninstall' {
        $VenvDir = "webui\.venv"
        if (Test-Path $VenvDir) {
            Write-Host "[uninstall] Removing virtual environment..." -ForegroundColor Yellow
            Remove-Item -Recurse -Force $VenvDir
            Write-Host "[uninstall] Done." -ForegroundColor Green
        } else {
            Write-Host "[uninstall] No venv found at $VenvDir" -ForegroundColor DarkGray
        }
    }

    # --- VM Lifecycle ---

    'up' {
        vagrant up --provider=$Provider
    }

    'halt' {
        vagrant halt
    }

    'destroy' {
        vagrant destroy -f
    }

    'reload' {
        vagrant reload
    }

    'provision' {
        vagrant provision
    }

    'provision-webui' {
        vagrant provision --provision-with webui,configure
    }

    # --- Development ---

    'deploy' {
        Write-Host "[deploy] Uploading webui files to VM at $VMIp..." -ForegroundColor Cyan
        $s = Get-VMSession
        try {
            Copy-Item 'webui\app.py' -Destination 'C:\DetonationChamberUI\app.py' -ToSession $s -Force
            Copy-Item 'webui\memory_evidence.py' -Destination 'C:\DetonationChamberUI\memory_evidence.py' -ToSession $s -Force
            Copy-Item 'webui\net_analyze.py' -Destination 'C:\DetonationChamberUI\net_analyze.py' -ToSession $s -Force
            Copy-Item 'webui\net_baseline.py' -Destination 'C:\DetonationChamberUI\net_baseline.py' -ToSession $s -Force
            Copy-Item 'webui\net_behavior.py' -Destination 'C:\DetonationChamberUI\net_behavior.py' -ToSession $s -Force
            Copy-Item 'webui\net_ca.py' -Destination 'C:\DetonationChamberUI\net_ca.py' -ToSession $s -Force
            Copy-Item 'webui\net_decode.py' -Destination 'C:\DetonationChamberUI\net_decode.py' -ToSession $s -Force
            Copy-Item 'webui\net_divert.py' -Destination 'C:\DetonationChamberUI\net_divert.py' -ToSession $s -Force
            Copy-Item 'webui\net_dns.py' -Destination 'C:\DetonationChamberUI\net_dns.py' -ToSession $s -Force
            Copy-Item 'webui\net_events.py' -Destination 'C:\DetonationChamberUI\net_events.py' -ToSession $s -Force
            Copy-Item 'webui\net_evidence.py' -Destination 'C:\DetonationChamberUI\net_evidence.py' -ToSession $s -Force
            Copy-Item 'webui\net_flows.py' -Destination 'C:\DetonationChamberUI\net_flows.py' -ToSession $s -Force
            Copy-Item 'webui\net_http.py' -Destination 'C:\DetonationChamberUI\net_http.py' -ToSession $s -Force
            Copy-Item 'webui\net_mail_ftp.py' -Destination 'C:\DetonationChamberUI\net_mail_ftp.py' -ToSession $s -Force
            Copy-Item 'webui\net_pcap.py' -Destination 'C:\DetonationChamberUI\net_pcap.py' -ToSession $s -Force
            Copy-Item 'webui\net_raw.py' -Destination 'C:\DetonationChamberUI\net_raw.py' -ToSession $s -Force
            Copy-Item 'webui\net_resolve.py' -Destination 'C:\DetonationChamberUI\net_resolve.py' -ToSession $s -Force
            Copy-Item 'webui\net_rules.py' -Destination 'C:\DetonationChamberUI\net_rules.py' -ToSession $s -Force
            Copy-Item 'webui\net_answers.py' -Destination 'C:\DetonationChamberUI\net_answers.py' -ToSession $s -Force
            Copy-Item 'webui\net_servers.py' -Destination 'C:\DetonationChamberUI\net_servers.py' -ToSession $s -Force
            Copy-Item 'webui\net_mail.py' -Destination 'C:\DetonationChamberUI\net_mail.py' -ToSession $s -Force
            Copy-Item 'webui\net_catchall.py' -Destination 'C:\DetonationChamberUI\net_catchall.py' -ToSession $s -Force
            Copy-Item 'webui\net_session.py' -Destination 'C:\DetonationChamberUI\net_session.py' -ToSession $s -Force
            Copy-Item 'webui\net_runner.py' -Destination 'C:\DetonationChamberUI\net_runner.py' -ToSession $s -Force
            Copy-Item 'webui\net_listen.py' -Destination 'C:\DetonationChamberUI\net_listen.py' -ToSession $s -Force
            Copy-Item 'webui\net_system.py' -Destination 'C:\DetonationChamberUI\net_system.py' -ToSession $s -Force
            Copy-Item 'webui\net_tls.py' -Destination 'C:\DetonationChamberUI\net_tls.py' -ToSession $s -Force
            Copy-Item 'webui\net_cut.py' -Destination 'C:\DetonationChamberUI\net_cut.py' -ToSession $s -Force
            Copy-Item 'webui\net_record.py' -Destination 'C:\DetonationChamberUI\net_record.py' -ToSession $s -Force
            Invoke-Command -Session $s -ScriptBlock { New-Item -ItemType Directory -Path 'C:\DetonationChamberUI\rules\network' -Force | Out-Null }
            Copy-Item 'rules\network\default.yaml' -Destination 'C:\DetonationChamberUI\rules\network\default.yaml' -ToSession $s -Force
            Copy-Item 'webui\syscall_baseline.py' -Destination 'C:\DetonationChamberUI\syscall_baseline.py' -ToSession $s -Force
            Copy-Item 'webui\syscall_scan.py' -Destination 'C:\DetonationChamberUI\syscall_scan.py' -ToSession $s -Force
            Copy-Item 'webui\syscall_rules.py' -Destination 'C:\DetonationChamberUI\syscall_rules.py' -ToSession $s -Force
            Copy-Item 'webui\syscall_signatures.json' -Destination 'C:\DetonationChamberUI\syscall_signatures.json' -ToSession $s -Force
            Copy-Item 'webui\win32_to_nt.py' -Destination 'C:\DetonationChamberUI\win32_to_nt.py' -ToSession $s -Force
            Copy-Item 'webui\win32_to_nt.json' -Destination 'C:\DetonationChamberUI\win32_to_nt.json' -ToSession $s -Force
            Copy-Item 'webui\binary_graph.py' -Destination 'C:\DetonationChamberUI\binary_graph.py' -ToSession $s -Force
            Copy-Item 'webui\binary_graph_query.py' -Destination 'C:\DetonationChamberUI\binary_graph_query.py' -ToSession $s -Force
            Copy-Item 'webui\minidump_analysis.py' -Destination 'C:\DetonationChamberUI\minidump_analysis.py' -ToSession $s -Force
            Copy-Item 'webui\pipe_analysis.py' -Destination 'C:\DetonationChamberUI\pipe_analysis.py' -ToSession $s -Force
            Copy-Item 'webui\pipe_signatures.json' -Destination 'C:\DetonationChamberUI\pipe_signatures.json' -ToSession $s -Force
            Copy-Item 'webui\pipe_backends.py' -Destination 'C:\DetonationChamberUI\pipe_backends.py' -ToSession $s -Force
            Copy-Item 'webui\pipe_proxy.py' -Destination 'C:\DetonationChamberUI\pipe_proxy.py' -ToSession $s -Force
            Copy-Item 'webui\log_search.py' -Destination 'C:\DetonationChamberUI\log_search.py' -ToSession $s -Force
            Copy-Item 'webui\log_store.py' -Destination 'C:\DetonationChamberUI\log_store.py' -ToSession $s -Force
            Copy-Item 'webui\dashboards.py' -Destination 'C:\DetonationChamberUI\dashboards.py' -ToSession $s -Force
            Copy-Item 'webui\run_trees.py' -Destination 'C:\DetonationChamberUI\run_trees.py' -ToSession $s -Force
            Copy-Item 'webui\win_procs.py' -Destination 'C:\DetonationChamberUI\win_procs.py' -ToSession $s -Force
            Copy-Item 'webui\ppl_kd.py' -Destination 'C:\DetonationChamberUI\ppl_kd.py' -ToSession $s -Force
            Copy-Item 'webui\ppl_helper.py' -Destination 'C:\DetonationChamberUI\ppl_helper.py' -ToSession $s -Force
            Copy-Item 'webui\rizin_sessions.py' -Destination 'C:\DetonationChamberUI\rizin_sessions.py' -ToSession $s -Force
            Copy-Item 'webui\rizin_emulation.py' -Destination 'C:\DetonationChamberUI\rizin_emulation.py' -ToSession $s -Force
            Copy-Item 'webui\tool_updates.py' -Destination 'C:\DetonationChamberUI\tool_updates.py' -ToSession $s -Force
            Copy-Item 'webui\firewall.py' -Destination 'C:\DetonationChamberUI\firewall.py' -ToSession $s -Force
            Copy-Item 'webui\firewall_fetch.py' -Destination 'C:\DetonationChamberUI\firewall_fetch.py' -ToSession $s -Force
            Copy-Item 'webui\firewall_rules.py' -Destination 'C:\DetonationChamberUI\firewall_rules.py' -ToSession $s -Force
            Copy-Item 'webui\firewall_rules.ps1' -Destination 'C:\DetonationChamberUI\firewall_rules.ps1' -ToSession $s -Force
            Copy-Item 'webui\firewall_store.py' -Destination 'C:\DetonationChamberUI\firewall_store.py' -ToSession $s -Force
            Copy-Item 'webui\geoip.py' -Destination 'C:\DetonationChamberUI\geoip.py' -ToSession $s -Force
            Copy-Item 'webui\driver_policy.py' -Destination 'C:\DetonationChamberUI\driver_policy.py' -ToSession $s -Force
            Copy-Item 'webui\driver_catalog.py' -Destination 'C:\DetonationChamberUI\driver_catalog.py' -ToSession $s -Force
            Copy-Item 'webui\driver_inventory.py' -Destination 'C:\DetonationChamberUI\driver_inventory.py' -ToSession $s -Force
            Copy-Item 'webui\driver_record.py' -Destination 'C:\DetonationChamberUI\driver_record.py' -ToSession $s -Force
            Copy-Item 'webui\edr_agents.py' -Destination 'C:\DetonationChamberUI\edr_agents.py' -ToSession $s -Force
            Copy-Item 'webui\kd_session.py' -Destination 'C:\DetonationChamberUI\kd_session.py' -ToSession $s -Force
            Copy-Item 'webui\kd_probe.py' -Destination 'C:\DetonationChamberUI\kd_probe.py' -ToSession $s -Force
            Copy-Item 'webui\ppl_grant.py' -Destination 'C:\DetonationChamberUI\ppl_grant.py' -ToSession $s -Force
            Copy-Item 'webui\edr_system.py' -Destination 'C:\DetonationChamberUI\edr_system.py' -ToSession $s -Force
            Copy-Item 'webui\driver_static.py' -Destination 'C:\DetonationChamberUI\driver_static.py' -ToSession $s -Force
            Copy-Item 'webui\driver_code.py' -Destination 'C:\DetonationChamberUI\driver_code.py' -ToSession $s -Force
            Copy-Item 'webui\driver_posture.py' -Destination 'C:\DetonationChamberUI\driver_posture.py' -ToSession $s -Force
            Copy-Item 'webui\templates\index.html' -Destination 'C:\DetonationChamberUI\templates\index.html' -ToSession $s -Force
            Copy-Item 'webui\static\css\style.css' -Destination 'C:\DetonationChamberUI\static\css\style.css' -ToSession $s -Force
            Copy-Item 'webui\static\css\theme-layout.css' -Destination 'C:\DetonationChamberUI\static\css\theme-layout.css' -ToSession $s -Force
            Copy-Item 'webui\static\css\theme-cyberpunk.css' -Destination 'C:\DetonationChamberUI\static\css\theme-cyberpunk.css' -ToSession $s -Force
            Copy-Item 'webui\static\js\app.js' -Destination 'C:\DetonationChamberUI\static\js\app.js' -ToSession $s -Force
            # Data directories, whole: the offline geo index and the world map
            Invoke-Command -Session $s -ScriptBlock { New-Item -ItemType Directory -Path 'C:\DetonationChamberUI\data', 'C:\DetonationChamberUI\static\data' -Force | Out-Null }
            foreach ($dataDir in @('data', 'static\data')) {
                foreach ($dataFile in @(Get-ChildItem "webui\$dataDir" -File)) {
                    Copy-Item $dataFile.FullName -Destination "C:\DetonationChamberUI\$dataDir\$($dataFile.Name)" -ToSession $s -Force
                }
            }
            Copy-Item 'webui\static\icon.png' -Destination 'C:\DetonationChamberUI\static\icon.png' -ToSession $s -Force -ErrorAction SilentlyContinue
            # The offline wiki: built on the host by `.\make.ps1 docs`, git-ignored,
            # and the only documentation on a VM that has no network. A fresh
            # clone has none, and a deploy must not stop for that.
            if (Test-Path 'webui\static\wiki.html') {
                Copy-Item 'webui\static\wiki.html' -Destination 'C:\DetonationChamberUI\static\wiki.html' -ToSession $s -Force
            } else {
                Write-Host "[deploy] no webui\static\wiki.html - build the wiki with: .\make.ps1 docs" -ForegroundColor Yellow
            }
            # Install scripts for the tool updates, the logging set-up and the way out of ISOLATED
            Invoke-Command -Session $s -ScriptBlock { New-Item -ItemType Directory -Path 'C:\tdc\scripts' -Force | Out-Null }
            foreach ($installScript in @(Get-ChildItem 'scripts' -Filter 'install-*.ps1') + @(Get-Item 'scripts\configure-logging.ps1', 'scripts\tdc-unisolate.ps1', 'scripts\build-binary-graph.ps1', 'scripts\set-workbench-mode.ps1')) {
                Copy-Item $installScript.FullName -Destination "C:\tdc\scripts\$($installScript.Name)" -ToSession $s -Force
            }
            Write-Host "[deploy] Files synced successfully." -ForegroundColor Green
        } finally {
            Remove-PSSession $s
        }
    }

    'deploy-app' {
        Write-Host "[deploy-app] Uploading app.py..." -ForegroundColor Cyan
        $s = Get-VMSession
        try {
            Copy-Item 'webui\app.py' -Destination 'C:\DetonationChamberUI\app.py' -ToSession $s -Force
            Copy-Item 'webui\memory_evidence.py' -Destination 'C:\DetonationChamberUI\memory_evidence.py' -ToSession $s -Force
            Copy-Item 'webui\net_analyze.py' -Destination 'C:\DetonationChamberUI\net_analyze.py' -ToSession $s -Force
            Copy-Item 'webui\net_baseline.py' -Destination 'C:\DetonationChamberUI\net_baseline.py' -ToSession $s -Force
            Copy-Item 'webui\net_behavior.py' -Destination 'C:\DetonationChamberUI\net_behavior.py' -ToSession $s -Force
            Copy-Item 'webui\net_ca.py' -Destination 'C:\DetonationChamberUI\net_ca.py' -ToSession $s -Force
            Copy-Item 'webui\net_decode.py' -Destination 'C:\DetonationChamberUI\net_decode.py' -ToSession $s -Force
            Copy-Item 'webui\net_divert.py' -Destination 'C:\DetonationChamberUI\net_divert.py' -ToSession $s -Force
            Copy-Item 'webui\net_dns.py' -Destination 'C:\DetonationChamberUI\net_dns.py' -ToSession $s -Force
            Copy-Item 'webui\net_events.py' -Destination 'C:\DetonationChamberUI\net_events.py' -ToSession $s -Force
            Copy-Item 'webui\net_evidence.py' -Destination 'C:\DetonationChamberUI\net_evidence.py' -ToSession $s -Force
            Copy-Item 'webui\net_flows.py' -Destination 'C:\DetonationChamberUI\net_flows.py' -ToSession $s -Force
            Copy-Item 'webui\net_http.py' -Destination 'C:\DetonationChamberUI\net_http.py' -ToSession $s -Force
            Copy-Item 'webui\net_mail_ftp.py' -Destination 'C:\DetonationChamberUI\net_mail_ftp.py' -ToSession $s -Force
            Copy-Item 'webui\net_pcap.py' -Destination 'C:\DetonationChamberUI\net_pcap.py' -ToSession $s -Force
            Copy-Item 'webui\net_raw.py' -Destination 'C:\DetonationChamberUI\net_raw.py' -ToSession $s -Force
            Copy-Item 'webui\net_resolve.py' -Destination 'C:\DetonationChamberUI\net_resolve.py' -ToSession $s -Force
            Copy-Item 'webui\net_rules.py' -Destination 'C:\DetonationChamberUI\net_rules.py' -ToSession $s -Force
            Copy-Item 'webui\net_answers.py' -Destination 'C:\DetonationChamberUI\net_answers.py' -ToSession $s -Force
            Copy-Item 'webui\net_servers.py' -Destination 'C:\DetonationChamberUI\net_servers.py' -ToSession $s -Force
            Copy-Item 'webui\net_mail.py' -Destination 'C:\DetonationChamberUI\net_mail.py' -ToSession $s -Force
            Copy-Item 'webui\net_catchall.py' -Destination 'C:\DetonationChamberUI\net_catchall.py' -ToSession $s -Force
            Copy-Item 'webui\net_session.py' -Destination 'C:\DetonationChamberUI\net_session.py' -ToSession $s -Force
            Copy-Item 'webui\net_runner.py' -Destination 'C:\DetonationChamberUI\net_runner.py' -ToSession $s -Force
            Copy-Item 'webui\net_listen.py' -Destination 'C:\DetonationChamberUI\net_listen.py' -ToSession $s -Force
            Copy-Item 'webui\net_system.py' -Destination 'C:\DetonationChamberUI\net_system.py' -ToSession $s -Force
            Copy-Item 'webui\net_tls.py' -Destination 'C:\DetonationChamberUI\net_tls.py' -ToSession $s -Force
            Copy-Item 'webui\net_cut.py' -Destination 'C:\DetonationChamberUI\net_cut.py' -ToSession $s -Force
            Copy-Item 'webui\net_record.py' -Destination 'C:\DetonationChamberUI\net_record.py' -ToSession $s -Force
            Invoke-Command -Session $s -ScriptBlock { New-Item -ItemType Directory -Path 'C:\DetonationChamberUI\rules\network' -Force | Out-Null }
            Copy-Item 'rules\network\default.yaml' -Destination 'C:\DetonationChamberUI\rules\network\default.yaml' -ToSession $s -Force
            Copy-Item 'webui\syscall_baseline.py' -Destination 'C:\DetonationChamberUI\syscall_baseline.py' -ToSession $s -Force
            Copy-Item 'webui\syscall_scan.py' -Destination 'C:\DetonationChamberUI\syscall_scan.py' -ToSession $s -Force
            Copy-Item 'webui\syscall_rules.py' -Destination 'C:\DetonationChamberUI\syscall_rules.py' -ToSession $s -Force
            Copy-Item 'webui\syscall_signatures.json' -Destination 'C:\DetonationChamberUI\syscall_signatures.json' -ToSession $s -Force
            Copy-Item 'webui\win32_to_nt.py' -Destination 'C:\DetonationChamberUI\win32_to_nt.py' -ToSession $s -Force
            Copy-Item 'webui\win32_to_nt.json' -Destination 'C:\DetonationChamberUI\win32_to_nt.json' -ToSession $s -Force
            Copy-Item 'webui\binary_graph.py' -Destination 'C:\DetonationChamberUI\binary_graph.py' -ToSession $s -Force
            Copy-Item 'webui\binary_graph_query.py' -Destination 'C:\DetonationChamberUI\binary_graph_query.py' -ToSession $s -Force
            Copy-Item 'webui\minidump_analysis.py' -Destination 'C:\DetonationChamberUI\minidump_analysis.py' -ToSession $s -Force
            Copy-Item 'webui\pipe_analysis.py' -Destination 'C:\DetonationChamberUI\pipe_analysis.py' -ToSession $s -Force
            Copy-Item 'webui\pipe_signatures.json' -Destination 'C:\DetonationChamberUI\pipe_signatures.json' -ToSession $s -Force
            Copy-Item 'webui\pipe_backends.py' -Destination 'C:\DetonationChamberUI\pipe_backends.py' -ToSession $s -Force
            Copy-Item 'webui\pipe_proxy.py' -Destination 'C:\DetonationChamberUI\pipe_proxy.py' -ToSession $s -Force
            Copy-Item 'webui\log_search.py' -Destination 'C:\DetonationChamberUI\log_search.py' -ToSession $s -Force
            Copy-Item 'webui\log_store.py' -Destination 'C:\DetonationChamberUI\log_store.py' -ToSession $s -Force
            Copy-Item 'webui\dashboards.py' -Destination 'C:\DetonationChamberUI\dashboards.py' -ToSession $s -Force
            Copy-Item 'webui\run_trees.py' -Destination 'C:\DetonationChamberUI\run_trees.py' -ToSession $s -Force
            Copy-Item 'webui\win_procs.py' -Destination 'C:\DetonationChamberUI\win_procs.py' -ToSession $s -Force
            Copy-Item 'webui\ppl_kd.py' -Destination 'C:\DetonationChamberUI\ppl_kd.py' -ToSession $s -Force
            Copy-Item 'webui\ppl_helper.py' -Destination 'C:\DetonationChamberUI\ppl_helper.py' -ToSession $s -Force
            Copy-Item 'webui\rizin_sessions.py' -Destination 'C:\DetonationChamberUI\rizin_sessions.py' -ToSession $s -Force
            Copy-Item 'webui\rizin_emulation.py' -Destination 'C:\DetonationChamberUI\rizin_emulation.py' -ToSession $s -Force
            Copy-Item 'webui\tool_updates.py' -Destination 'C:\DetonationChamberUI\tool_updates.py' -ToSession $s -Force
            Copy-Item 'webui\firewall.py' -Destination 'C:\DetonationChamberUI\firewall.py' -ToSession $s -Force
            Copy-Item 'webui\firewall_fetch.py' -Destination 'C:\DetonationChamberUI\firewall_fetch.py' -ToSession $s -Force
            Copy-Item 'webui\firewall_rules.py' -Destination 'C:\DetonationChamberUI\firewall_rules.py' -ToSession $s -Force
            Copy-Item 'webui\firewall_rules.ps1' -Destination 'C:\DetonationChamberUI\firewall_rules.ps1' -ToSession $s -Force
            Copy-Item 'webui\firewall_store.py' -Destination 'C:\DetonationChamberUI\firewall_store.py' -ToSession $s -Force
            Copy-Item 'webui\geoip.py' -Destination 'C:\DetonationChamberUI\geoip.py' -ToSession $s -Force
            Copy-Item 'webui\driver_policy.py' -Destination 'C:\DetonationChamberUI\driver_policy.py' -ToSession $s -Force
            Copy-Item 'webui\driver_catalog.py' -Destination 'C:\DetonationChamberUI\driver_catalog.py' -ToSession $s -Force
            Copy-Item 'webui\driver_inventory.py' -Destination 'C:\DetonationChamberUI\driver_inventory.py' -ToSession $s -Force
            Copy-Item 'webui\driver_record.py' -Destination 'C:\DetonationChamberUI\driver_record.py' -ToSession $s -Force
            Copy-Item 'webui\edr_agents.py' -Destination 'C:\DetonationChamberUI\edr_agents.py' -ToSession $s -Force
            Copy-Item 'webui\kd_session.py' -Destination 'C:\DetonationChamberUI\kd_session.py' -ToSession $s -Force
            Copy-Item 'webui\kd_probe.py' -Destination 'C:\DetonationChamberUI\kd_probe.py' -ToSession $s -Force
            Copy-Item 'webui\ppl_grant.py' -Destination 'C:\DetonationChamberUI\ppl_grant.py' -ToSession $s -Force
            Copy-Item 'webui\edr_system.py' -Destination 'C:\DetonationChamberUI\edr_system.py' -ToSession $s -Force
            Copy-Item 'webui\driver_static.py' -Destination 'C:\DetonationChamberUI\driver_static.py' -ToSession $s -Force
            Copy-Item 'webui\driver_code.py' -Destination 'C:\DetonationChamberUI\driver_code.py' -ToSession $s -Force
            Copy-Item 'webui\driver_posture.py' -Destination 'C:\DetonationChamberUI\driver_posture.py' -ToSession $s -Force
            # What the modules need at run time: the FIREWALL data and the way out of ISOLATED
            Invoke-Command -Session $s -ScriptBlock { New-Item -ItemType Directory -Path 'C:\DetonationChamberUI\data', 'C:\DetonationChamberUI\static\data', 'C:\tdc\scripts' -Force | Out-Null }
            foreach ($dataDir in @('data', 'static\data')) {
                foreach ($dataFile in @(Get-ChildItem "webui\$dataDir" -File)) {
                    Copy-Item $dataFile.FullName -Destination "C:\DetonationChamberUI\$dataDir\$($dataFile.Name)" -ToSession $s -Force
                }
            }
            Copy-Item 'scripts\tdc-unisolate.ps1' -Destination 'C:\tdc\scripts\tdc-unisolate.ps1' -ToSession $s -Force
            Write-Host "[deploy-app] app.py, modules, FIREWALL data and tdc-unisolate.ps1 synced." -ForegroundColor Green
        } finally {
            Remove-PSSession $s
        }
    }

    'restart' {
        Write-Host "[restart] Restarting Web UI..." -ForegroundColor Cyan
        Invoke-VM {
            Get-CimInstance Win32_Process -Filter 'Name LIKE ''python%'' AND CommandLine LIKE ''% app.py%''' | Invoke-CimMethod -MethodName Terminate | Out-Null
            Start-Sleep -Seconds 2
            Start-ScheduledTask -TaskName 'DetonationChamberUI'
            Start-Sleep -Seconds 3
            $state = (Get-ScheduledTask -TaskName 'DetonationChamberUI').State
            Write-Host "Web UI: $state"
        }
    }

    'deploy-restart' {
        & $PSCommandPath deploy -VMIp $VMIp
        & $PSCommandPath restart -VMIp $VMIp
    }

    'open' {
        Start-Process $WebuiUrl
    }

    'logs' {
        Invoke-VM {
            if (Test-Path 'C:\DetonationChamberUI\webui.log') {
                Get-Content 'C:\DetonationChamberUI\webui.log' -Tail 50
            } else {
                Write-Host "No log file found. Task info:"
                Get-ScheduledTask -TaskName 'DetonationChamberUI' | Format-List State, LastRunTime, LastTaskResult
            }
        }
    }

    # The TDC post-processing of the Sysmon config for a VM that runs already:
    # install-sysmon.ps1 -ConfigOnly rewrites the config and applies it with sysmon -c.
    'ppl-spike' {
        Write-Host "[ppl-spike] Running the PPL spike on the VM at $VMIp (about 11 minutes)..." -ForegroundColor Cyan
        $s = Get-VMSession
        try {
            Invoke-Command -Session $s -ScriptBlock { New-Item -ItemType Directory -Path 'C:\tdc\scripts' -Force | Out-Null }
            Copy-Item 'scripts\spike-ppl-kd.py' -Destination 'C:\tdc\scripts\spike-ppl-kd.py' -ToSession $s -Force
            $code = Invoke-Command -Session $s -ScriptBlock {
                & 'C:\DetonationChamberUI\venv\Scripts\python.exe' 'C:\tdc\scripts\spike-ppl-kd.py' | Out-Host
                $LASTEXITCODE
            }
        } finally {
            Remove-PSSession $s
        }
        if ($code -ne 0) { Write-Host "[ppl-spike] no verdict (exit $code)" -ForegroundColor Red; exit 1 }
        Write-Host "[ppl-spike] The result is in C:\tools\kd\ppl-spike.json" -ForegroundColor Green
    }
    'sysmon-config' {
        Write-Host "[sysmon-config] Applying the Sysmon config on the VM at $VMIp..." -ForegroundColor Cyan
        $s = Get-VMSession
        try {
            Invoke-Command -Session $s -ScriptBlock { New-Item -ItemType Directory -Path 'C:\tdc\scripts' -Force | Out-Null }
            Copy-Item 'scripts\install-sysmon.ps1' -Destination 'C:\tdc\scripts\install-sysmon.ps1' -ToSession $s -Force
            $code = Invoke-Command -Session $s -ScriptBlock {
                & powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'C:\tdc\scripts\install-sysmon.ps1' -ConfigOnly | Out-Host
                $LASTEXITCODE
            }
        } finally {
            Remove-PSSession $s
        }
        if ($code -ne 0) {
            Write-Host "[sysmon-config] install-sysmon.ps1 -ConfigOnly failed (exit $code)" -ForegroundColor Red
            exit 1
        }
    }

    # --- Interaction ---

    'ssh' {
        vagrant ssh
    }

    'rdp' {
        vagrant rdp
    }

    'status' {
        Write-Host "`n--- Vagrant VM ---" -ForegroundColor Yellow
        vagrant status
        Write-Host "`n--- Web UI Health ---" -ForegroundColor Yellow
        try {
            $r = Invoke-WebRequest -Uri "$WebuiUrl/api/status" -UseBasicParsing -TimeoutSec 5
            Write-Host "Web UI (:9000): " -NoNewline
            Write-Host "ONLINE" -ForegroundColor Green
            $r.Content | ConvertFrom-Json | Format-List
        } catch {
            Write-Host "Web UI (:9000): " -NoNewline
            Write-Host "OFFLINE" -ForegroundColor Red
        }
    }

    'services' {
        Invoke-VM {
            Write-Host ""
            Write-Host "  SERVICE               STATE"
            Write-Host "  -------               -----"
            $tasks = @('DetonationChamberUI','Rustinel','DetonatorAgent','LitterBox','Fibratus','theZoo-WebUI')
            foreach ($t in $tasks) {
                $st = Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue
                if ($st) {
                    $color = if ($st.State -eq 'Running') { 'Green' } else { 'Red' }
                    Write-Host ("  " + $t.PadRight(22)) -NoNewline
                    Write-Host $st.State -ForegroundColor $color
                } else {
                    Write-Host ("  " + $t.PadRight(22)) -NoNewline
                    Write-Host "NOT FOUND" -ForegroundColor DarkGray
                }
            }
            # Check both Sysmon64 (x64) and Sysmon64a (ARM64) service names
            $sysmon = Get-Service Sysmon64 -ErrorAction SilentlyContinue
            if (-not $sysmon) { $sysmon = Get-Service Sysmon64a -ErrorAction SilentlyContinue }
            Write-Host ("  Sysmon".PadRight(24)) -NoNewline
            if ($sysmon -and $sysmon.Status -eq 'Running') {
                Write-Host $sysmon.Status -ForegroundColor Green
            } elseif ($sysmon) {
                Write-Host $sysmon.Status -ForegroundColor Red
            } else {
                Write-Host "NOT FOUND" -ForegroundColor DarkGray
            }
            Write-Host ""
        }
    }

    'alerts' {
        try {
            $r = Invoke-WebRequest -Uri "$WebuiUrl/api/alerts" -UseBasicParsing -TimeoutSec 10
            $alerts = $r.Content | ConvertFrom-Json
            Write-Host "Total alerts: $($alerts.Count)" -ForegroundColor Cyan
            Write-Host ""
            $alerts | Select-Object -Last 10 | ForEach-Object {
                $sev = $_.severity
                $color = switch ($sev) { 'high' { 'Red' } 'critical' { 'DarkRed' } 'medium' { 'Yellow' } default { 'Gray' } }
                Write-Host "  $($_.timestamp) " -NoNewline
                Write-Host "[$sev]" -ForegroundColor $color -NoNewline
                Write-Host " $($_.rule_name)"
            }
        } catch {
            Write-Host "Failed to fetch alerts (is VM running?)" -ForegroundColor Red
        }
    }

    'test' {
        Write-Host "[test] Submitting test sample to pipeline..." -ForegroundColor Cyan
        $testFile = 'test_alerts\test_sample.txt'
        if (-not (Test-Path $testFile)) {
            New-Item -Path $testFile -Value 'MZ_test_payload_data' -Force | Out-Null
        }
        $boundary = "boundary$([Guid]::NewGuid().ToString('N').Substring(0,12))"
        $fileName = 'test_sample.exe'
        $fileBytes = [IO.File]::ReadAllBytes((Resolve-Path $testFile))
        $enc = [Text.Encoding]::GetEncoding('iso-8859-1')
        $nl = "`r`n"
        $body = "--$boundary${nl}Content-Disposition: form-data; name=`"file`"; filename=`"$fileName`"${nl}Content-Type: application/octet-stream${nl}${nl}$($enc.GetString($fileBytes))${nl}"
        if ($Ack) {
            $body += "--$boundary${nl}Content-Disposition: form-data; name=`"acknowledge_posture`"${nl}${nl}1${nl}"
        }
        $body += "--$boundary--${nl}"
        try {
            $r = Invoke-WebRequest -Uri "$WebuiUrl/api/submit" -Method POST `
                -ContentType "multipart/form-data; boundary=$boundary" `
                -Body $body -UseBasicParsing -TimeoutSec 30
            Write-Host "[test] Response:" -ForegroundColor Green
            $r.Content | ConvertFrom-Json | Format-List
        } catch {
            Write-Host "[test] FAILED: $($_.Exception.Message)" -ForegroundColor Red
            # The body of an error answer: the 409 of a box in the workbench posture names what a sample would see
            $detail = $_.ErrorDetails.Message
            if ($detail) {
                $said = $detail
                try { $parsed = $detail | ConvertFrom-Json; if ($parsed.error) { $said = $parsed.error } } catch { }
                Write-Host "    $said" -ForegroundColor Yellow
                Write-Host "    (-Ack sends acknowledge_posture=1, which detonates although the box stands in the workbench posture)" -ForegroundColor Gray
            }
            exit 1
        }
    }

    'submit' {
        if (-not $File) {
            Write-Host "Usage: .\make.ps1 submit -File path\to\sample.exe [-Target2 agent|litterbox|both] [-Ack]" -ForegroundColor Yellow
            return
        }
        if (-not (Test-Path $File)) {
            Write-Host "File not found: $File" -ForegroundColor Red
            return
        }
        $boundary = "boundary$([Guid]::NewGuid().ToString('N').Substring(0,12))"
        $fileName = [IO.Path]::GetFileName($File)
        $fileBytes = [IO.File]::ReadAllBytes((Resolve-Path $File))
        $enc = [Text.Encoding]::GetEncoding('iso-8859-1')
        $nl = "`r`n"
        $body = "--$boundary${nl}Content-Disposition: form-data; name=`"file`"; filename=`"$fileName`"${nl}Content-Type: application/octet-stream${nl}${nl}$($enc.GetString($fileBytes))${nl}--$boundary${nl}Content-Disposition: form-data; name=`"target`"${nl}${nl}$Target2${nl}"
        if ($Ack) {
            $body += "--$boundary${nl}Content-Disposition: form-data; name=`"acknowledge_posture`"${nl}${nl}1${nl}"
        }
        $body += "--$boundary--${nl}"
        try {
            $r = Invoke-WebRequest -Uri "$WebuiUrl/api/submit" -Method POST `
                -ContentType "multipart/form-data; boundary=$boundary" `
                -Body $body -UseBasicParsing -TimeoutSec 60
            Write-Host "Response:" -ForegroundColor Green
            $r.Content | ConvertFrom-Json | Format-List
        } catch {
            Write-Host "Submit failed: $($_.Exception.Message)" -ForegroundColor Red
            # The body of an error answer: the 409 of a box in the workbench posture names what a sample would see
            $detail = $_.ErrorDetails.Message
            if ($detail) {
                $said = $detail
                try { $parsed = $detail | ConvertFrom-Json; if ($parsed.error) { $said = $parsed.error } } catch { }
                Write-Host "    $said" -ForegroundColor Yellow
                Write-Host "    (-Ack sends acknowledge_posture=1, which detonates although the box stands in the workbench posture)" -ForegroundColor Gray
            }
            exit 1
        }
    }

    # --- Cleanup ---

    'clean' {
        Write-Host "[clean] Destroying VM..." -ForegroundColor Yellow
        vagrant destroy -f 2>$null
        if (Test-Path .vagrant) {
            Remove-Item -Recurse -Force .vagrant
        }
        Write-Host "[clean] Done." -ForegroundColor Green
    }

    'clean-all' {
        & $PSCommandPath clean -VMIp $VMIp
        Write-Host "[clean-all] Removing cached boxes..." -ForegroundColor Yellow
        vagrant box remove gusztavvargadr/windows-11 --all --force 2>$null
        Write-Host "[clean-all] Done." -ForegroundColor Green
    }
}
