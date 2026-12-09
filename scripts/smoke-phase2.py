#!/usr/bin/env python3
"""The Phase 2 smoke test: the fake internet on the VM, end to end, with a harmless test program.

Run on the host after `make deploy` (this script deploys nothing). Python 3.9, pywinrm as for deploy-utm.py, and Go
to build the test program (scripts/smoke/phase2-probe, built here at run time for windows and the VM's architecture).

  python3 scripts/smoke-phase2.py                      # the whole run against 192.168.64.4
  python3 scripts/smoke-phase2.py --skip-abort         # without the forced abort
  python3 scripts/smoke-phase2.py --dry-run            # build the probe and render the guest scripts, touch nothing
  python3 scripts/smoke-phase2.py --vm-ip 192.168.64.5 --vm-user me --vm-pass pw --out /tmp/smoke

What it does, each step a PASS/FAIL line with the measured value, the whole run as JSON in the run folder
(default .superpowers/smoke/phase2/<UTC time>/, git-ignored):

  a. preflight: go, the VM's 9000 and 5985, the web UI's health, no session under way, and the guest's state BEFORE
     (the default-route adapter, DHCP, addresses, DNS, the lease, 198.18 addresses, TDC-NET-ISOLATE* rules, TDC
     session CAs in LocalMachine\\Root, the notes folder, the recovery the web UI reports);
  b. a dead man's switch: a scheduled task (SYSTEM, by SID) that fires 45 min later and takes back what a session
     leaves if this script lost the VM; unregistered at the clean end;
  c. a monitor of 9000 and 5985 every second for the whole run (an outage over 3 s fails);
  d. the probe submitted through /api/submit as the Submit tab does (netmode isolated, target agent), the session
     waited for (stopped by the operator route after --session-bound s), its report checked for dns, http and tls
     events and the hard-coded address, capture.pcap fetched and read with net_analyze.analyze_pcap;
  e. the state AFTER, against BEFORE;
  f. a forced abort: a session started, the web UI killed in the middle of it, what is left recorded, the web UI
     restarted by `scripts/deploy-utm.py --action restart`, its recovery waited for, the state checked again;
  g. the VM questions of the ledger that the run measured, answered with the value (or NOT MEASURED and why).

Exit code 0 only when every mandatory check passed. On any exception after the guest was changed: the session is
stopped through the web UI, then the dead man's switch is run at once; the VM is never left worse.
"""
import argparse
import base64
import collections
import hashlib
import importlib.util
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import traceback
import urllib.error
import urllib.request
import uuid

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROBE_DIR = os.path.join(REPO, "scripts", "smoke", "phase2-probe")
DEFAULT_OUT = os.path.join(REPO, ".superpowers", "smoke", "phase2")
UTMCTL = "/Applications/UTM.app/Contents/MacOS/utmctl"
VM_UUID = "27EC7191-B52C-43E7-9279-2F588CF7A22F"

WEBUI_PORT = 9000
WINRM_PORT = 5985
MAX_OUTAGE_S = 3.0
SESSION_BOUND_S = 240
DEADMAN_MINUTES = 45            # past the 30 min hard cap of a session: whatever ran has ended by then
GUEST_DIR = r"C:\ProgramData\TDC-smoke"
DEADMAN_TASK = "TDC-Smoke-DeadMan"
DEADMAN_SCRIPT = GUEST_DIR + r"\deadman.ps1"
DEADMAN_LOG = GUEST_DIR + r"\deadman.log"
STATE_SCRIPT = GUEST_DIR + r"\state.ps1"
QUESTIONS_SCRIPT = GUEST_DIR + r"\questions.ps1"
QUESTIONS_OUT = GUEST_DIR + r"\questions.json"
ISOLATION_RULE = "TDC-NET-ISOLATE"
SID_SYSTEM = "S-1-5-18"
SID_ADMINISTRATORS = "S-1-5-32-544"
NOTES_DIR = r"C:\ProgramData\TDC\network"
PROBE_NAME = "tdc-smoke-probe.exe"
ABORT_PROCESS = "tdc-smoke-abort.exe"
ABORT_NAME = "abort.smoke-probe.example"
PROBE_LOOKUP = "updates.smoke-probe.example"        # the probe's first lookup (scripts/smoke/phase2-probe/main.go)
FTP_PASSIVE = (50000, 50999)                         # net_servers' passive ports
LISTEN_PORTS = (9000, 8000, 8080, 1337, 8888)        # the web UI, Detonator, the agent, LitterBox, theZoo
RESERVED_PORTS = (5985, 5986, 135, 139, 445, 3389, 9000)   # what a session must never bind (Task 11b, fact 3)
ERROR_EVT_CHANNEL_NOT_FOUND = 15007
QUESTIONS_TASK = "TDC-Smoke-Questions"
DEFAULT_PROBE_IMAGE = "C:\\Users\\Public\\Downloads\\" + PROBE_NAME     # where DetonatorAgent writes samples
HARDCODED_IP, HARDCODED_PORT = "203.0.113.7", 443
PROXY_SERVER = "127.0.0.1:8899"                      # where a session points the system proxy (net_system, R178)
PROXY_CHECK_WININET = "proxy-check.smoke-probe.example"      # asked with Invoke-WebRequest: WinINet's settings
PROXY_CHECK_WINHTTP = "winhttp-check.smoke-probe.example"    # asked with WinHttp.WinHttpRequest: WinHTTP's
FAKE_RANGE = re.compile(r"^198\.(18|19)\.")
APIPA = re.compile(r"^169\.254\.")
SESSION_DIR = re.compile(r"^C:\\dumps\\network\\[0-9A-Za-z_.-]{1,80}$")
ARTIFACTS = ("report.json", "events.json", "session.log", "capture.pcap")
PULL_CHUNK = 1 << 20
PUSH_CHUNK = 1500               # base64 characters per WinRM call: far under the ~8191-character command line
REQUIRED_TYPES = ("dns", "http", "tls")
# what the probe source must never call: it writes no file, starts no process, changes nothing on the machine
PROBE_FORBIDDEN = ("os.Create", "os.WriteFile", "os.OpenFile", "os.Mkdir", "os.Remove", "os.Rename", "os.Chmod",
                   "os.Symlink", "os.Link", "ioutil.WriteFile", "os/exec", "exec.Command", "syscall", "golang.org/x",
                   "registry", "unsafe", "os.StartProcess", "plugin")


# --- the guest scripts (PowerShell 5.1, ASCII only, locale-independent: SIDs, -Name, enum values, no parsed text) ----

# The state of the guest as one JSON object. Every part in its own try, so one that fails is named in `errors` and
# the rest is still read. Times are Unix seconds (a DateTime would be "\/Date(...)\/" in 5.1's ConvertTo-Json).
STATE_PS = r"""param([int]$Index = 0)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$o = [ordered]@{ errors = @(); now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }
function Fail($what, $err) { $script:o.errors += ($what + ': ' + [string]$err.Exception.Message) }
function Unix($d) { if ($d) { return ([DateTimeOffset]$d).ToUnixTimeSeconds() } else { return $null } }
$i = 0
try {
    $routes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -PolicyStore ActiveStore -ErrorAction Stop)
    $best = $null; $bm = [int]::MaxValue
    foreach ($r in $routes) {
        $ipif = Get-NetIPInterface -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4
        $m = [int]$r.RouteMetric + [int]$ipif.InterfaceMetric
        if ($m -lt $bm) { $bm = $m; $best = $r }
    }
    if ($best) {
        $i = [int]$best.InterfaceIndex
        $o.route = [ordered]@{ index = $i; alias = [string]$best.InterfaceAlias; next_hop = [string]$best.NextHop
                               metric = $bm; routes = $routes.Count }
    }
} catch { Fail 'route' $_ }
if (-not $i -and $Index) { $i = $Index; $o.route_fallback = $true }
$o.index = $i
if ($i) {
    try { $o.dhcp = ([string](Get-NetIPInterface -InterfaceIndex $i -AddressFamily IPv4).Dhcp -eq 'Enabled') } catch { Fail 'dhcp' $_ }
    try {
        $o.addresses = @(Get-NetIPAddress -InterfaceIndex $i -AddressFamily IPv4 | ForEach-Object {
            [ordered]@{ address = [string]$_.IPAddress; prefix = [int]$_.PrefixLength
                        skip_as_source = [bool]$_.SkipAsSource; origin = [string]$_.SuffixOrigin } })
    } catch { Fail 'addresses' $_ }
    try {
        $o.dns = @(Get-DnsClientServerAddress -InterfaceIndex $i -AddressFamily IPv4 |
            ForEach-Object { $_.ServerAddresses } | ForEach-Object { [string]$_ })
    } catch { Fail 'dns' $_ }
    try {
        $guid = [string](Get-NetAdapter -InterfaceIndex $i).InterfaceGuid
        $key = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\' + $guid
        $ns = [string](Get-ItemProperty -LiteralPath $key -Name NameServer -ErrorAction SilentlyContinue).NameServer
        $o.dns_static = @($ns -split '[,\s]+' | Where-Object { $_ })
    } catch { Fail 'dns_static' $_ }
    try {
        $c = Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter ('InterfaceIndex=' + $i)
        $o.wmi = [ordered]@{ dhcp_enabled = [bool]$c.DHCPEnabled; lease_obtained = (Unix $c.DHCPLeaseObtained)
                             lease_expires = (Unix $c.DHCPLeaseExpires); dhcp_server = [string]$c.DHCPServer
                             ip = @($c.IPAddress | ForEach-Object { [string]$_ })
                             dns = @($c.DNSServerSearchOrder | ForEach-Object { [string]$_ }) }
    } catch { Fail 'wmi' $_ }
    try {
        $p = @(Get-NetConnectionProfile -InterfaceIndex $i -ErrorAction SilentlyContinue) | Select-Object -First 1
        if ($p) { $o.profile = [string]$p.NetworkCategory }
    } catch { Fail 'profile' $_ }
}
try {
    $o.fake = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { [string]$_.IPAddress -match '^198\.(18|19)\.' } |
        ForEach-Object { [ordered]@{ address = [string]$_.IPAddress; index = [int]$_.InterfaceIndex
                                     skip_as_source = [bool]$_.SkipAsSource } })
} catch { Fail 'fake' $_ }
try {
    $o.rules = @(Get-NetFirewallRule -Name 'TDC-NET-ISOLATE*' -ErrorAction SilentlyContinue | ForEach-Object {
        [ordered]@{ name = [string]$_.Name; enabled = [string]$_.Enabled; action = [string]$_.Action
                    direction = [string]$_.Direction } })
} catch { Fail 'rules' $_ }
try {
    $o.cas = @(Get-ChildItem -Path Cert:\LocalMachine\Root | Where-Object { $_.Subject -like '*TDC fake internet*' } |
        ForEach-Object { [ordered]@{ subject = [string]$_.Subject; thumbprint = [string]$_.Thumbprint
                                     not_after = (Unix $_.NotAfter) } })
} catch { Fail 'cas' $_ }
try {
    $nd = 'C:\ProgramData\TDC\network'
    $n = [ordered]@{ exists = (Test-Path -LiteralPath $nd); files = @(); adapter_note = $null }
    if ($n.exists) {
        $n.files = @(Get-ChildItem -LiteralPath $nd -Force | ForEach-Object {
            [ordered]@{ name = [string]$_.Name; length = $_.Length; written = (Unix $_.LastWriteTimeUtc) } })
        $f = Join-Path $nd 'session_adapter.json'
        if (Test-Path -LiteralPath $f) {
            $t = [IO.File]::ReadAllText($f)
            if ($t.Length -gt 4000) { $t = $t.Substring(0, 4000) }
            $n.adapter_note = $t
        }
    }
    $o.notes = $n
} catch { Fail 'notes' $_ }
try {
    # the audit of Filtering Platform Connection (Ruling 188), by its GUID and as the number auditpol /backup
    # writes: /get /r writes the setting in the machine's language
    $af = Join-Path $env:TEMP ('tdc-smoke-audit-' + [guid]::NewGuid().ToString('N') + '.csv')
    try {
        & (Join-Path $env:SystemRoot 'System32\auditpol.exe') /backup ('/file:' + $af) | Out-Null
        if ($LASTEXITCODE -ne 0) { throw ('auditpol /backup exited ' + $LASTEXITCODE) }
        $o.wfp_audit = 0
        $rows = @(Get-Content -LiteralPath $af | Select-Object -Skip 1 | ConvertFrom-Csv -Header m, t, s, g, i, e, v)
        foreach ($row in $rows) {
            if ([string]$row.g -eq '{0CCE9226-69AE-11D9-BED3-505054503030}') { $o.wfp_audit = [int]([string]$row.v).Trim() }
        }
    } finally { Remove-Item -LiteralPath $af -Force -ErrorAction SilentlyContinue }
} catch { Fail 'wfp_audit' $_ }
try {
    # the system proxy (Ruling 178) as registry values, by name, in both views: the text the tools show of it is
    # localised. Binary as hex, a DWORD unsigned, absent as null; the kind by its enum name, which is not translated.
    $hk = [Microsoft.Win32.RegistryHive]::LocalMachine
    $is = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings'
    $wanted = @(@('SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings', 'ProxySettingsPerUser'),
                @($is, 'ProxyEnable'), @($is, 'ProxyServer'), @($is, 'ProxyOverride'),
                @(($is + '\Connections'), 'DefaultConnectionSettings'), @(($is + '\Connections'), 'SavedLegacySettings'),
                @(($is + '\Connections'), 'WinHttpSettings'))
    $px = @()
    foreach ($view in @('64', '32')) {
        $rv = [Microsoft.Win32.RegistryView]::Registry32
        if ($view -eq '64') { $rv = [Microsoft.Win32.RegistryView]::Registry64 }
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hk, $rv)
        foreach ($w in $wanted) {
            $e = [ordered]@{ view = $view; key = $w[0]; name = $w[1]; type = $null; data = $null }
            $k = $base.OpenSubKey($w[0])
            if ($k) {
                if (@($k.GetValueNames()) -contains $w[1]) {
                    $kind = $k.GetValueKind($w[1])
                    $v = $k.GetValue($w[1], $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                    $e.type = [string]$kind
                    if ($v -is [byte[]]) { $e.data = ([BitConverter]::ToString($v) -replace '-', '').ToLower() }
                    elseif ($kind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
                        $e.data = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$v), 0) }
                    elseif ($v -is [string[]]) { $e.data = @($v) }
                    else { $e.data = $v }
                }
                $k.Close()
            }
            $px += $e
        }
        $base.Close()
    }
    $o.proxy = $px
} catch { Fail 'proxy' $_ }
try {
    $t = Get-ScheduledTask -TaskName 'TDC-Smoke-DeadMan' -ErrorAction SilentlyContinue
    if ($t) { $o.deadman = [string]$t.State } else { $o.deadman = $null }
} catch { Fail 'deadman' $_ }
try {
    $o.webui_pids = @(Get-CimInstance -ClassName Win32_Process -Filter "Name LIKE 'python%' AND CommandLine LIKE '% app.py%'" |
        ForEach-Object { [int]$_.ProcessId })
} catch { Fail 'webui_pids' $_ }
ConvertTo-Json -Compress -Depth 6 -InputObject $o
"""

# The dead man's switch. Runs as SYSTEM when this script lost the VM (or at once, as the clean-up after an
# exception). The adapter is touched only when it was on DHCP before the run and is now static with DNS 127.0.0.1,
# which is what a session that died leaves; an adapter static by design is never put on DHCP.
DEADMAN_PS = r"""$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$log = '@@LOG@@'
$index = @@INDEX@@
$beforeDhcp = @@BEFORE_DHCP@@
function Say($text) { Add-Content -LiteralPath $log -Value ([DateTime]::UtcNow.ToString('s') + 'Z ' + $text) }
$task = Get-ScheduledTask -TaskName '@@TASK@@' -ErrorAction SilentlyContinue
if (-not $task) { exit 0 }
Say 'dead man switch: start'
try {
    $rules = @(Get-NetFirewallRule -Name 'TDC-NET-ISOLATE*' -ErrorAction SilentlyContinue)
    foreach ($r in $rules) {
        try { Remove-NetFirewallRule -Name $r.Name -ErrorAction Stop; Say ('removed rule ' + $r.Name) }
        catch { Say ('rule ' + $r.Name + ': ' + $_.Exception.Message) }
    }
} catch { Say ('rules: ' + $_.Exception.Message) }
try {
    $fake = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.SkipAsSource -and ([string]$_.IPAddress -match '^198\.(18|19)\.') })
    foreach ($a in $fake) {
        try {
            Remove-NetIPAddress -InputObject $a -Confirm:$false -ErrorAction Stop
            Say ('removed address ' + $a.IPAddress + ' on ' + $a.InterfaceIndex)
        } catch { Say ('address ' + $a.IPAddress + ': ' + $_.Exception.Message) }
    }
} catch { Say ('addresses: ' + $_.Exception.Message) }
try {
    if (-not $index) {
        $route = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
            Sort-Object -Property RouteMetric) | Select-Object -First 1
        if ($route) { $index = [int]$route.InterfaceIndex }
    }
    if ($index) {
        $ipif = Get-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -ErrorAction Stop
        $dns = @(Get-DnsClientServerAddress -InterfaceIndex $index -AddressFamily IPv4 -ErrorAction Stop |
            ForEach-Object { $_.ServerAddresses } | ForEach-Object { [string]$_ })
        $static = ([string]$ipif.Dhcp -eq 'Disabled')
        if ($beforeDhcp -and $static -and ($dns -contains '127.0.0.1')) {
            $netsh = Join-Path $env:SystemRoot 'System32\netsh.exe'
            & $netsh interface ipv4 set address ('name=' + $index) source=dhcp | Out-Null
            Say ('adapter ' + $index + ' set to DHCP: exit ' + $LASTEXITCODE)
            & $netsh interface ipv4 set dnsservers ('name=' + $index) source=dhcp | Out-Null
            Say ('adapter ' + $index + ' DNS set to DHCP: exit ' + $LASTEXITCODE)
            & (Join-Path $env:SystemRoot 'System32\ipconfig.exe') /renew | Out-Null
            Say ('ipconfig /renew: exit ' + $LASTEXITCODE)
        } else {
            Say ('adapter ' + $index + ' left as it is (static ' + $static + ', DNS ' + ($dns -join ',') + ', DHCP before ' + $beforeDhcp + ')')
        }
    } else { Say 'no adapter found' }
} catch { Say ('adapter: ' + $_.Exception.Message) }
try {
    $cas = @(Get-ChildItem -Path Cert:\LocalMachine\Root | Where-Object {
        $_.Subject -match '(^|,\s*)CN="?TDC fake internet, session CA [0-9a-f]{8}"?\s*(,|$)' -and
        $_.Subject -match '(^|,\s*)O="?Detonation Chamber"?\s*(,|$)' })
    foreach ($c in $cas) {
        try {
            Remove-Item -LiteralPath ('Cert:\LocalMachine\Root\' + $c.Thumbprint) -ErrorAction Stop
            Say ('removed CA ' + $c.Thumbprint)
        } catch { Say ('CA ' + $c.Thumbprint + ': ' + $_.Exception.Message) }
    }
} catch { Say ('cas: ' + $_.Exception.Message) }
try {
    # the system proxy (Ruling 178): given back the values read BEFORE the run, and only while the machine's proxy is
    # still the fake internet's - what a session that died leaves; otherwise someone has set it since, and it stays
    $bp = '@@BEFORE_PROXY@@'
    if ($bp) {
        $before = @([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($bp)) | ConvertFrom-Json)
        $hk = [Microsoft.Win32.RegistryHive]::LocalMachine
        $b64 = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hk, [Microsoft.Win32.RegistryView]::Registry64)
        $ik = $b64.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings')
        $now = $null
        if ($ik) { $now = [string]$ik.GetValue('ProxyServer', $null); $ik.Close() }
        $b64.Close()
        if ($now -eq '127.0.0.1:8899') {
            foreach ($e in @($before | ForEach-Object { $_ })) {
                try {
                    $rv = [Microsoft.Win32.RegistryView]::Registry32
                    if ([string]$e.view -eq '64') { $rv = [Microsoft.Win32.RegistryView]::Registry64 }
                    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hk, $rv)
                    if ($null -eq $e.type) {
                        $k = $base.OpenSubKey([string]$e.key, $true)
                        if ($k) { $k.DeleteValue([string]$e.name, $false); $k.Close() }
                    } else {
                        $kind = [Microsoft.Win32.RegistryValueKind]([string]$e.type)
                        $d = $e.data
                        if ($kind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
                            $d = [BitConverter]::ToInt32([BitConverter]::GetBytes([uint32]$d), 0)
                        } elseif ($kind -eq [Microsoft.Win32.RegistryValueKind]::MultiString) {
                            $d = [string[]]@($d)
                        } elseif ($d -is [string] -and $kind -ne [Microsoft.Win32.RegistryValueKind]::String -and
                                  $kind -ne [Microsoft.Win32.RegistryValueKind]::ExpandString) {
                            $h = [string]$d
                            $bytes = New-Object byte[] ($h.Length / 2)
                            for ($i = 0; $i -lt $bytes.Length; $i++) { $bytes[$i] = [Convert]::ToByte($h.Substring(2 * $i, 2), 16) }
                            $d = $bytes
                        }
                        $k = $base.CreateSubKey([string]$e.key)
                        $k.SetValue([string]$e.name, $d, $kind)
                        $k.Close()
                    }
                    $base.Close()
                } catch { Say ('proxy value ' + $e.name + ' (' + $e.view + '): ' + $_.Exception.Message) }
            }
            Say 'system proxy given back the values read before the run'
        } else { Say ('system proxy left as it is (ProxyServer ' + $now + ')') }
    }
} catch { Say ('proxy: ' + $_.Exception.Message) }
try {
    Stop-ScheduledTask -TaskName '@@QTASK@@' -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName '@@QTASK@@' -Confirm:$false -ErrorAction SilentlyContinue
} catch { Say ('questions task: ' + $_.Exception.Message) }
Say 'dead man switch: done, unregistering'
Unregister-ScheduledTask -TaskName '@@TASK@@' -Confirm:$false -ErrorAction SilentlyContinue
"""

# One request through the system proxy as WinINet's settings give it (.NET's default proxy, which Invoke-WebRequest of
# 5.1 uses) and one as WinHTTP's give it (WinHttpRequest's default is the WinHTTP setting netsh writes), during the
# session (Ruling 178). Neither is given a proxy: the system's is the point. What each said is the answer, not checked
# here: the report's proxy summary says whether the names went through the proxy.
PROXY_CHECK_PS = r"""$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$o = [ordered]@{}
try {
    $r = Invoke-WebRequest -UseBasicParsing -TimeoutSec 15 -Uri 'http://@@WININET@@/wininet'
    $o.wininet = [ordered]@{ ok = $true; status = [int]$r.StatusCode }
} catch { $o.wininet = [ordered]@{ ok = $false; error = [string]$_.Exception.Message } }
try {
    $w = New-Object -ComObject WinHttp.WinHttpRequest.5.1
    $w.SetTimeouts(5000, 5000, 15000, 15000)
    $w.Open('GET', 'http://@@WINHTTP@@/winhttp', $false)
    $w.Send()
    $o.winhttp = [ordered]@{ ok = $true; status = [int]$w.Status }
} catch { $o.winhttp = [ordered]@{ ok = $false; error = [string]$_.Exception.Message } }
ConvertTo-Json -Compress -InputObject $o
""".replace("@@WININET@@", PROXY_CHECK_WININET).replace("@@WINHTTP@@", PROXY_CHECK_WINHTTP)

# Registers the switch. The principal is SYSTEM by its SID: 'NT AUTHORITY\SYSTEM' is 'NT-AUTORITAET\SYSTEM' on a
# German Windows. StartWhenAvailable: a VM that was off at the time runs it when it is back.
REGISTER_PS = r"""$ErrorActionPreference = 'Stop'
$ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$a = New-ScheduledTaskAction -Execute $ps -Argument '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "@@SCRIPT@@"'
$t = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddMinutes(@@MINUTES@@))
$p = New-ScheduledTaskPrincipal -UserId '@@SID@@' -LogonType ServiceAccount -RunLevel Highest
$s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
Register-ScheduledTask -TaskName '@@TASK@@' -Action $a -Trigger $t -Principal $p -Settings $s -Force | Out-Null
$r = Get-ScheduledTask -TaskName '@@TASK@@'
[string]$r.Principal.UserId + '|' + [string]$r.Triggers[0].StartBoundary
"""

GUEST_DIR_PS = r"""$ErrorActionPreference = 'Stop'
$d = '@@DIR@@'
$made = $false
if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d | Out-Null; $made = $true }
& (Join-Path $env:SystemRoot 'System32\icacls.exe') $d /inheritance:r /grant:r '*@@SYSTEM@@:(OI)(CI)F' '*@@ADMINS@@:(OI)(CI)F' | Out-Null
'ok ' + $LASTEXITCODE + ' ' + $made
"""

# Removes the folder only while no dead man's switch is registered: its script lives there.
REMOVE_DIR_PS = r"""if ((Get-ScheduledTask -TaskName '@@TASK@@' -ErrorAction SilentlyContinue) -or (Get-ScheduledTask -TaskName '@@QTASK@@' -ErrorAction SilentlyContinue)) { 'kept' }
else { Remove-Item -LiteralPath '@@DIR@@' -Recurse -Force -ErrorAction SilentlyContinue; 'removed' }"""

# Cheap reads that answer VM questions directly. wevtutil runs through Start-Process with its streams redirected to
# files, so its exit code and the raw bytes of stdout and stderr (a BOM, UTF-16) are what Windows wrote; nothing
# translated is parsed. Get-NetTCPSetting and Get-NetTCPConnection give numbers, not text.
QUESTIONS_PS = r"""$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$o = [ordered]@{ errors = @() }
function Fail($what, $err) { $script:o.errors += ($what + ': ' + [string]$err.Exception.Message) }
function Head($bytes) { return (($bytes | Select-Object -First 4 | ForEach-Object { $_.ToString('x2') }) -join '') }
# Get-WinEvent's "no event matched" is the one error that means nothing was found; any other (a missing channel,
# access denied) goes into errors, named by its FullyQualifiedErrorId, which is not translated.
function EventErrors($what, $errs) {
    foreach ($x in @($errs)) {
        if ($x -and -not ([string]$x.FullyQualifiedErrorId).StartsWith('NoMatchingEventsFound')) {
            $script:o.errors += ($what + ': ' + [string]$x.FullyQualifiedErrorId + ': ' + [string]$x.Exception.Message)
        }
    }
}
# wevtutil through cmd /c with its streams redirected to files: the bytes are what it wrote (a BOM, UTF-16), no pipe
# can fill up and block it, and Process.Start gives a reliable ExitCode for a fast exit. A timeout kills wevtutil
# (cmd's child) and cmd.
function Wevtutil($argline) {
    $base = Join-Path '@@DIR@@' ('wev-' + [guid]::NewGuid().ToString('N'))
    try {
        $wev = Join-Path $env:SystemRoot 'System32\wevtutil.exe'
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = Join-Path $env:SystemRoot 'System32\cmd.exe'
        $psi.Arguments = '/d /s /c ""' + $wev + '" ' + $argline + ' 1>"' + $base + '.out" 2>"' + $base + '.err""'
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $p = [System.Diagnostics.Process]::Start($psi)
        $timedOut = -not $p.WaitForExit(60000)
        $exit = $null
        if ($timedOut) {
            Get-CimInstance -ClassName Win32_Process -Filter ('ParentProcessId = ' + $p.Id) -ErrorAction SilentlyContinue |
                ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
            try { $p.Kill() } catch { }
            Start-Sleep -Milliseconds 500
        } else { $exit = $p.ExitCode }
        $so = @(); $se = @()
        try { $so = [IO.File]::ReadAllBytes($base + '.out'); $se = [IO.File]::ReadAllBytes($base + '.err') } catch { }
        return [ordered]@{ exit = $exit; timed_out = $timedOut; stdout_bytes = $so.Length; stderr_bytes = $se.Length
                           stdout_head = (Head $so); stderr_head = (Head $se) }
    } finally { Remove-Item -LiteralPath ($base + '.out'), ($base + '.err') -Force -ErrorAction SilentlyContinue }
}
function Fields($event) {
    $d = @{}
    foreach ($x in ([xml]$event.ToXml()).Event.EventData.Data) { $d[[string]$x.Name] = [string]$x.'#text' }
    return $d
}
$log = 'Microsoft-Windows-Sysmon/Operational'
try {
    $q = "*[System[(EventID=3) and TimeCreated[@SystemTime>='2099-01-01T00:00:00.000Z']]]"
    $o.wevtutil_empty = Wevtutil ('qe ' + $log + ' "/q:' + $q + '" /rd:false /c:1 /f:xml /uni:true')
} catch { Fail 'wevtutil_empty' $_ }
try {
    $since = [DateTime]::UtcNow.AddMinutes(-30).ToString('yyyy-MM-ddTHH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture) + 'Z'
    $q = "*[System[(EventID=3) and TimeCreated[@SystemTime>='" + $since + "']]]"
    $o.wevtutil_rd_false = Wevtutil ('qe ' + $log + ' "/q:' + $q + '" /rd:false /c:2 /f:xml /uni:true')
    $o.wevtutil_rd_false.since = $since
} catch { Fail 'wevtutil_rd_false' $_ }
try { $o.wevtutil_error = Wevtutil 'qe TDC-No-Such-Log /c:1 /f:xml /uni:true' } catch { Fail 'wevtutil_error' $_ }
try {
    $o.dynamic_ports = @(Get-NetTCPSetting -ErrorAction Stop | Where-Object { $_.DynamicPortRangeStartPort } |
        ForEach-Object { [ordered]@{ setting = [string]$_.SettingName; start = [int]$_.DynamicPortRangeStartPort
                                     count = [int]$_.DynamicPortRangeNumberOfPorts } })
} catch { Fail 'dynamic_ports' $_ }
try {
    $o.listen = @(Get-NetTCPConnection -State Listen -ErrorAction Stop |
        Where-Object { @(9000, 8000, 8080, 1337, 8888) -contains [int]$_.LocalPort } | ForEach-Object {
            $name = $null
            try { $name = [string](Get-Process -Id $_.OwningProcess -ErrorAction Stop).ProcessName } catch { }
            [ordered]@{ port = [int]$_.LocalPort; address = [string]$_.LocalAddress; pid = [int]$_.OwningProcess
                        process = $name } })
} catch { Fail 'listen' $_ }
try {
    # the probe's ProcessCreate by an XPath on its image (the paths the agent may have written it to); the newest
    # 500 of the last 3 h are searched only when that finds nothing
    $o.eid1 = $null
    $images = @(@@IMAGES@@)
    if ($images.Count -gt 0) {
        $match = ($images | ForEach-Object { "Data[@Name='Image']='" + $_ + "'" }) -join ' or '
        $xp = '*[System[EventID=1] and EventData[' + $match + ']]'
        $found = @(Get-WinEvent -LogName $log -FilterXPath $xp -MaxEvents 1 -ErrorAction SilentlyContinue -ErrorVariable err1)
        EventErrors 'eid1' $err1
        if ($found.Count -gt 0) {
            $d = Fields $found[0]
            $o.eid1 = [ordered]@{ image = $d['Image']; pid = $d['ProcessId']; hashes = $d['Hashes']; utc = $d['UtcTime']
                                  found_by = 'xpath' }
        }
    }
    if (-not $o.eid1) {
        $since = (Get-Date).AddHours(-3)
        $scan = @(Get-WinEvent -FilterHashtable @{ LogName = $log; Id = 1; StartTime = $since } -MaxEvents 500 -ErrorAction SilentlyContinue -ErrorVariable err2)
        EventErrors 'eid1 scan' $err2
        foreach ($e in $scan) {
            $d = Fields $e
            if ($d['Image'] -like '*\@@PROBE@@') {
                $o.eid1 = [ordered]@{ image = $d['Image']; pid = $d['ProcessId']; hashes = $d['Hashes']; utc = $d['UtcTime']
                                      found_by = 'scan' }
                break
            }
        }
    }
} catch { Fail 'eid1' $_ }
try {
    $o.eid8 = $null
    $e = @(Get-WinEvent -FilterHashtable @{ LogName = $log; Id = 8 } -MaxEvents 1 -ErrorAction SilentlyContinue -ErrorVariable err8) | Select-Object -First 1
    EventErrors 'eid8' $err8
    if ($e) {
        $d = Fields $e
        $o.eid8 = [ordered]@{ source_pid = $d['SourceProcessId']; target_pid = $d['TargetProcessId']; utc = $d['UtcTime'] }
    }
} catch { Fail 'eid8' $_ }
# written under another name and renamed: the host never reads half a file
[IO.File]::WriteAllText('@@OUT@@.tmp', (ConvertTo-Json -Compress -Depth 5 -InputObject $o), (New-Object System.Text.UTF8Encoding($false)))
if (Test-Path -LiteralPath '@@OUT@@') { Remove-Item -LiteralPath '@@OUT@@' -Force }
[IO.File]::Move('@@OUT@@.tmp', '@@OUT@@')
"""

# Runs a script once as SYSTEM (by SID), now: what may take longer than a WinRM read survives it.
ONESHOT_PS = r"""$ErrorActionPreference = 'Stop'
$ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$a = New-ScheduledTaskAction -Execute $ps -Argument '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "@@SCRIPT@@"'
$p = New-ScheduledTaskPrincipal -UserId '@@SID@@' -LogonType ServiceAccount -RunLevel Highest
$s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
Register-ScheduledTask -TaskName '@@TASK@@' -Action $a -Principal $p -Settings $s -Force | Out-Null
Start-ScheduledTask -TaskName '@@TASK@@'
'started'
"""

KILL_WEBUI_PS = r"""$ErrorActionPreference = 'Stop'
$found = @(Get-CimInstance -ClassName Win32_Process -Filter "Name LIKE 'python%' AND CommandLine LIKE '% app.py%'")
foreach ($p in $found) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
($found | ForEach-Object { [string]$_.ProcessId }) -join ','
"""

ARCH_PS = r"""if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }"""

LOOKUP_PS = r"""try { (@(Resolve-DnsName -Name '@@NAME@@' -Type A -DnsOnly -QuickTimeout -ErrorAction Stop |
    Where-Object { $_.IPAddress } | ForEach-Object { [string]$_.IPAddress })) -join ',' }
catch { 'ERROR ' + $_.Exception.Message }"""

AGENT_LOG_PS = r"""try { (Invoke-WebRequest -UseBasicParsing -TimeoutSec 10 -Uri 'http://127.0.0.1:8080/api/logs/execution').Content }
catch { 'ERROR ' + $_.Exception.Message }"""


def render(template, **values):
    """``template`` with each ``@@KEY@@`` replaced; a placeholder left over is an error, not a silent gap."""
    out = template
    for key, value in values.items():
        out = out.replace("@@%s@@" % key, str(value))
    left = re.findall(r"@@[A-Z_]+@@", out)
    if left:
        raise ValueError("unfilled placeholders: %s" % sorted(set(left)))
    return out


def deadman_script(index, before_dhcp, task=DEADMAN_TASK, log=DEADMAN_LOG, before_proxy=None):
    """``before_proxy`` is BEFORE's ``proxy`` (the state script's registry values): base64 of its JSON, which cannot
    leave the quotes it is put in; none leaves the system proxy alone."""
    encoded = base64.b64encode(json.dumps(before_proxy).encode("utf-8")).decode("ascii") if before_proxy else ""
    return render(DEADMAN_PS, INDEX=int(index or 0), BEFORE_DHCP="$true" if before_dhcp else "$false", TASK=task,
                  LOG=log, QTASK=QUESTIONS_TASK, BEFORE_PROXY=encoded)


def register_script(minutes=DEADMAN_MINUTES, task=DEADMAN_TASK, script=DEADMAN_SCRIPT):
    return render(REGISTER_PS, SCRIPT=script, MINUTES=int(minutes), SID=SID_SYSTEM, TASK=task)


def guest_dir_script(directory=GUEST_DIR):
    return render(GUEST_DIR_PS, DIR=directory, SYSTEM=SID_SYSTEM, ADMINS=SID_ADMINISTRATORS)


def remove_dir_script(directory=GUEST_DIR, task=DEADMAN_TASK):
    return render(REMOVE_DIR_PS, DIR=directory, TASK=task, QTASK=QUESTIONS_TASK)


def questions_script(directory=GUEST_DIR, out=QUESTIONS_OUT, probe=PROBE_NAME, images=None):
    images = images if images is not None else [DEFAULT_PROBE_IMAGE]
    return render(QUESTIONS_PS, DIR=directory, OUT=out, PROBE=probe,
                  IMAGES=", ".join(ps_quote(i) for i in images if "'" not in i))


def probe_images(submit_body):
    """The paths the probe may have run from: what the agent answered (``file_path`` or ``path``), then where it
    writes samples. A path with a single quote is left out, since it would end the XPath's literal."""
    agent = (submit_body or {}).get("agent") if isinstance(submit_body, dict) else None
    data = (agent or {}).get("data") if isinstance(agent, dict) else None
    found = []
    if isinstance(data, dict):
        for key in ("file_path", "path"):
            value = data.get(key)
            if isinstance(value, str) and re.match(r"^[A-Za-z]:\\", value) and "'" not in value:
                found.append(value)
    found.append(DEFAULT_PROBE_IMAGE)
    return list(dict.fromkeys(found))


def oneshot_task_script(task, script):
    return render(ONESHOT_PS, TASK=task, SCRIPT=script, SID=SID_SYSTEM)


def guest_dir_result(out):
    """(ok, made) of the folder script's answer: ok only when icacls exited 0; made when this run created it."""
    m = re.match(r"^ok (\d+) (True|False)$", (out or "").strip())
    if not m:
        return False, False
    return m.group(1) == "0", m.group(2) == "True"


def ps_quote(text):
    """A PowerShell single-quoted literal."""
    return "'" + str(text).replace("'", "''") + "'"


# --- pure parts: parsing, comparing, judging ------------------------------------------------------------------------

def parse_ps_json(text):
    """The JSON object a guest script printed: the last line that is one (a warning or a BOM before it is skipped).
    ``ValueError`` when there is none."""
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    for line in reversed(str(text or "").lstrip("\ufeff").splitlines()):
        line = line.strip().lstrip("\ufeff")
        if line.startswith("{"):
            try:
                value = json.loads(line)
            except ValueError:
                continue
            if isinstance(value, dict):
                return value
    raise ValueError("no JSON object in the output: %r" % str(text)[:200])


def as_list(value):
    """PowerShell 5.1 gives one element as itself and none as null: always a list here."""
    if value is None:
        return []
    if isinstance(value, dict) and set(value) == {"value", "Count"}:
        # an array that ConvertTo-Json wrote as an object (5.1's extended type data on Object[])
        return as_list(value["value"])
    if isinstance(value, list):
        return value
    return [value]


def normalize_state(raw):
    """The state script's answer in one shape, lists sorted where their order means nothing."""
    raw = raw or {}
    addresses = sorted(({"address": str(a.get("address")), "prefix": a.get("prefix"),
                         "skip_as_source": bool(a.get("skip_as_source")), "origin": str(a.get("origin") or "")}
                        for a in as_list(raw.get("addresses")) if isinstance(a, dict)),
                       key=lambda a: (a["skip_as_source"], a["address"]))
    wmi = raw.get("wmi") if isinstance(raw.get("wmi"), dict) else None
    if wmi is not None:
        wmi = dict(wmi, ip=[str(x) for x in as_list(wmi.get("ip"))], dns=[str(x) for x in as_list(wmi.get("dns"))])
    notes = raw.get("notes") if isinstance(raw.get("notes"), dict) else None
    if notes is not None:
        notes = dict(notes, files=[f for f in as_list(notes.get("files")) if isinstance(f, dict)])
    return {
        "now": raw.get("now"),
        "index": raw.get("index") or None,
        "route": raw.get("route") if isinstance(raw.get("route"), dict) else None,
        "route_fallback": bool(raw.get("route_fallback")),
        "dhcp": raw.get("dhcp"),
        "addresses": addresses,
        "dns": [str(x) for x in as_list(raw.get("dns"))],
        "dns_static": [str(x) for x in as_list(raw.get("dns_static"))],
        "wmi": wmi,
        "profile": raw.get("profile"),
        "fake": sorted((f for f in as_list(raw.get("fake")) if isinstance(f, dict)),
                       key=lambda f: str(f.get("address"))),
        "rules": [r for r in as_list(raw.get("rules")) if isinstance(r, dict)],
        "cas": [c for c in as_list(raw.get("cas")) if isinstance(c, dict)],
        "notes": notes,
        "deadman": raw.get("deadman"),
        "webui_pids": [int(p) for p in as_list(raw.get("webui_pids")) if str(p).isdigit()],
        "wfp_audit": raw.get("wfp_audit"),
        "proxy": sorted((p for p in as_list(raw.get("proxy")) if isinstance(p, dict)),
                        key=lambda p: (str(p.get("view")), str(p.get("key")), str(p.get("name")))),
        "errors": [str(e) for e in as_list(raw.get("errors"))],
    }


def own_addresses(state):
    """(address, prefix) of the adapter's own configuration: not a fake-internet address, not link-local."""
    return sorted((a["address"], a["prefix"]) for a in state.get("addresses") or []
                  if not FAKE_RANGE.match(a["address"]) and not APIPA.match(a["address"]) and a.get("origin") != "Link")


def lease_check(before, after):
    """(ok, value) of the lease AFTER: an adapter that was on DHCP is still on it, the lease has an obtained time
    before its expiry and the expiry is in the future, there is no 169.254 fallback address, and the adapter's own
    address is the one it had. An adapter static before has no lease to keep."""
    if not before.get("dhcp"):
        return True, "the adapter was static before: no lease to keep"
    problems = []
    wmi = after.get("wmi") or {}
    if not after.get("dhcp"):
        problems.append("DHCP is off")
    if wmi and not wmi.get("dhcp_enabled"):
        problems.append("WMI says DHCPEnabled false")
    now, obtained, expires = after.get("now"), wmi.get("lease_obtained"), wmi.get("lease_expires")
    if not expires:
        problems.append("no lease expiry")
    elif now and expires <= now:
        problems.append("the lease expired %d s ago" % (now - expires))
    if not obtained:
        problems.append("no lease obtained time")
    elif expires and obtained >= expires:
        problems.append("obtained %s is not before expiry %s" % (obtained, expires))
    apipa = sorted({a["address"] for a in after.get("addresses") or [] if APIPA.match(a["address"])} |
                   {ip for ip in wmi.get("ip") or [] if APIPA.match(ip)})
    if apipa:
        problems.append("169.254 fallback address %s" % ",".join(apipa))
    if own_addresses(after) != own_addresses(before):
        problems.append("own address %s, was %s" % (own_addresses(after), own_addresses(before)))
    value = "obtained %s, expires %s, now %s" % (obtained, expires, now)
    if problems:
        return False, "%s: %s" % (value, "; ".join(problems))
    return True, "%s (%d s left)" % (value, expires - now) if now else value


def proxy_is_ours(state):
    """Whether the machine's system proxy (WinINet's 64-bit ProxyServer) is the fake internet's."""
    return any(p.get("view") == "64" and p.get("name") == "ProxyServer" and p.get("data") == PROXY_SERVER
               for p in state.get("proxy") or [])


def leftovers(state):
    """What of a session is still on the guest: 198.18 addresses, isolation rules, TDC session CAs, an adapter that is
    static with our DNS, and the system proxy pointing at the fake internet."""
    return {"fake": [f.get("address") for f in state.get("fake") or []],
            "rules": [r.get("name") for r in state.get("rules") or []],
            "cas": [c.get("thumbprint") for c in state.get("cas") or []],
            "adapter_static_with_our_dns": state.get("dhcp") is False and "127.0.0.1" in (state.get("dns") or []),
            "proxy": proxy_is_ours(state)}


def compare_states(before, after, label):
    """The checks of ``after`` against ``before``: ``[(name, ok, value)]``, every one mandatory."""
    gateway = lambda s: (s.get("route") or {}).get("next_hop")      # noqa: E731
    left = leftovers(after)
    out = [
        ("%s: the state was read without errors" % label, not after.get("errors"), after.get("errors") or "none"),
        ("%s: the default-route adapter is the one of before" % label,
         after.get("index") == before.get("index") and after.get("index") is not None,
         "index %s, before %s" % (after.get("index"), before.get("index"))),
        ("%s: DHCP state equals before" % label, after.get("dhcp") == before.get("dhcp"),
         "dhcp %s, before %s" % (after.get("dhcp"), before.get("dhcp"))),
        ("%s: the adapter's addresses equal before" % label, own_addresses(after) == own_addresses(before),
         "%s, before %s" % (own_addresses(after), own_addresses(before))),
        ("%s: the DNS servers equal before" % label, after.get("dns") == before.get("dns"),
         "%s, before %s" % (after.get("dns"), before.get("dns"))),
        ("%s: the configured (static) DNS equals before" % label, after.get("dns_static") == before.get("dns_static"),
         "%s, before %s" % (after.get("dns_static"), before.get("dns_static"))),
        ("%s: the default gateway equals before" % label, gateway(after) == gateway(before),
         "%s, before %s" % (gateway(after), gateway(before))),
    ]
    ok, value = lease_check(before, after)
    out.append(("%s: the DHCP lease is intact" % label, ok, value))
    out.append(("%s: no 198.18.0.0/15 address" % label, not left["fake"], left["fake"] or "none"))
    out.append(("%s: no %s* firewall rule" % (label, ISOLATION_RULE), not left["rules"], left["rules"] or "none"))
    out.append(("%s: no TDC session CA in LocalMachine\\Root" % label, not left["cas"], left["cas"] or "none"))
    out.append(("%s: the audit setting of Filtering Platform Connection equals before" % label,
                after.get("wfp_audit") == before.get("wfp_audit"),
                "%s, before %s" % (after.get("wfp_audit"), before.get("wfp_audit"))))
    changed = [(p.get("view"), p.get("name"), p.get("data")) for p in after.get("proxy") or []
               if p not in (before.get("proxy") or [])]
    out.append(("%s: the system proxy (WinINet and WinHTTP registry values, both views) equals before" % label,
                after.get("proxy") == before.get("proxy"), "changed: %s" % changed if changed else "equal"))
    return out


def outages(samples, port):
    """The outages of ``port`` in ``samples`` (``(t, port, ok)`` in time order): ``[{"start", "end", "duration",
    "failures", "open"}]``. An outage runs from its first failed sample to the next good one; one still going at the
    end is ``open`` and ends at the last sample."""
    out, current, last = [], None, None
    for t, p, ok in samples:
        if p != port:
            continue
        last = t
        if not ok and current is None:
            current = {"start": t, "failures": 1}
        elif not ok:
            current["failures"] += 1
        elif current is not None:
            current.update(end=t, duration=round(t - current["start"], 3), open=False)
            out.append(current)
            current = None
    if current is not None:
        current.update(end=last, duration=round(last - current["start"], 3), open=True)
        out.append(current)
    return out


def judge_outages(samples, ports, expected=None, limit=MAX_OUTAGE_S):
    """(ok, summary): no outage longer than ``limit`` outside ``expected`` (port to ``[(start, end)]``: the windows in
    which this run took the port down itself, the forced abort's for the web UI; an outage that starts inside one is
    expected). ``summary``: per port its outages, the longest unexpected one and the number of samples."""
    expected = expected or {}
    summary, ok = {}, True
    for port in ports:
        found = outages(samples, port)
        unexpected = []
        for o in found:
            windows = expected.get(port) or []
            o["expected"] = any(start - 1.0 <= o["start"] <= (end if end is not None else float("inf")) + 1.0
                                for start, end in windows)
            if not o["expected"]:
                unexpected.append(o)
        longest = max((o["duration"] for o in unexpected), default=0.0)
        if longest > limit:
            ok = False
        summary[str(port)] = {"samples": sum(1 for s in samples if s[1] == port), "outages": found,
                              "longest_unexpected_s": longest,
                              "failures": sum(1 for s in samples if s[1] == port and not s[2])}
    if not any(summary[str(p)]["samples"] for p in ports):
        ok = False
    return ok, summary


def event_types(report):
    return collections.Counter(str(e.get("type")) for e in (report or {}).get("events") or [] if isinstance(e, dict))


def report_checks(report):
    """The checks of an isolated session's report: ``[(name, ok, value, mandatory)]``."""
    report = report or {}
    events = [e for e in report.get("events") or [] if isinstance(e, dict)]
    types = event_types(report)
    session = report.get("session") or {}
    out = []
    for kind in REQUIRED_TYPES:
        out.append(("the report holds %s events" % kind, types.get(kind, 0) > 0, "%d" % types.get(kind, 0), True))
    smoke_get = [e for e in events if e.get("type") == "http" and str(e.get("path") or "").split("?")[0] == "/smoke"]
    out.append(("the probe's GET /smoke is an http event", bool(smoke_get), "%d" % len(smoke_get), True))
    lookup = [e for e in events if e.get("type") == "dns"
              and str(e.get("query") or "").lower().rstrip(".") == PROBE_LOOKUP]
    out.append(("the probe's lookup of %s is a dns event" % PROBE_LOOKUP, bool(lookup), "%d" % len(lookup), True))
    https = [e for e in events if e.get("type") == "http" and str(e.get("path") or "").startswith("/tls-")]
    out.append(("HTTPS was decrypted (the probe trusted the session CA: /tls-get, /tls-post seen as http)",
                bool(https), sorted({"%s %s" % (e.get("method"), e.get("path")) for e in https}) or "none", True))
    blocked = session.get("blocked") or {}
    attempts = [a for a in blocked.get("attempts") or [] if isinstance(a, dict)]
    hard = [a for a in attempts if a.get("dest") == HARDCODED_IP and a.get("port") == HARDCODED_PORT]
    audit = blocked.get("audit") if isinstance(blocked.get("audit"), dict) else {}
    # with the WFP audit read (Ruling 188) the firewall's block is logged: the probe's address missing is a failure
    out.append(("the hard-coded %s:%d is in the blocked attempts" % (HARDCODED_IP, HARDCODED_PORT), bool(hard),
                hard or "none seen: %s (polls %s, poll errors %s)" % (blocked.get("note"), blocked.get("polls"),
                                                                        blocked.get("poll_errors")),
                bool(audit.get("read"))))
    out.append(("the WFP audit (Security 5157) was switched on and read", bool(audit.get("read")),
                {k: audit.get(k) for k in ("original", "changed", "enabled", "read", "events", "kept", "cut_at",
                                           "error")} if audit else "the report has no blocked.audit", False))
    beats = [e for e in events if e.get("type") == "http" and str(e.get("path") or "").startswith("/beat")]
    out.append(("the three periodic GETs are in the report", len(beats) >= 3, "%d" % len(beats), False))
    proxy = session.get("proxy") if isinstance(session.get("proxy"), dict) else {}
    names = (proxy.get("listener") or {}).get("names") or []
    out.append(("the system proxy was set for the session (Ruling 178)", proxy.get("set") is True,
                {k: proxy.get(k) for k in ("set", "changed", "error")} if proxy else "the report has no proxy", True))
    for path, name, how in (("WinINet", PROXY_CHECK_WININET, "Invoke-WebRequest"),
                            ("WinHTTP", PROXY_CHECK_WINHTTP, "WinHttp.WinHttpRequest")):
        out.append(("the request through the system proxy's %s path (%s http://%s/) went through the proxy"
                    % (path, how, name), name in names, names or "no name went through the proxy", True))
    cleanup = session.get("cleanup") or {}
    out.append(("the system proxy was given back at the stop", cleanup.get("proxy_restored") is True,
                cleanup.get("proxy_restored"), True))
    failed = cleanup.get("failed")
    out.append(("the session's take-back had no failed step", failed == [], failed if failed else "none", True))
    out.append(("the report's errors", not report.get("errors"), report.get("errors") or "none", False))
    return out


def analysis_checks(result):
    """The checks of net_analyze.analyze_pcap on the fetched capture: ``[(name, ok, value, mandatory)]``."""
    result = result or {}
    return [
        ("capture.pcap is readable by analyze_pcap", bool(result.get("ran")) and result.get("format") is not None,
         "format %s, %s event(s)%s" % (result.get("format"), result.get("events"),
                                      ", %s" % result["error"] if result.get("error") else ""), True),
        ("analyze_pcap reports errors == []", result.get("errors") == [], result.get("errors"), True),
    ]


class Checks:
    """Every check printed as PASS/FAIL with its value, and kept for run.json. A skip is no check: it says what was
    not measured and why, and neither passes nor fails."""

    def __init__(self, echo=True):
        self.items = []
        self.skipped = []
        self.echo = echo

    def skip(self, name, reason):
        self.skipped.append({"name": name, "reason": reason})
        if self.echo:
            print("SKIP  %s: %s" % (name, _short(reason)))

    def add(self, name, ok, value, mandatory=True):
        item = {"name": name, "ok": bool(ok), "value": value, "mandatory": bool(mandatory)}
        self.items.append(item)
        if self.echo:
            tag = ("PASS" if ok else "FAIL") + ("" if mandatory else " (not mandatory)")
            print("%s  %s: %s" % (tag, name, _short(value)))
        return bool(ok)

    def all_mandatory_passed(self):
        mandatory = [i for i in self.items if i["mandatory"]]
        return bool(mandatory) and all(i["ok"] for i in mandatory)


def _short(value, limit=400):
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    return text if len(text) <= limit else text[:limit] + "..."


def probe_source_problems(source):
    """The calls of the probe source that would make it more than a harmless test program."""
    return [token for token in PROBE_FORBIDDEN if token in source]


def probe_lines(text):
    """The ``PROBE ...`` lines of the probe's stdout, wherever the agent's log put them."""
    found = re.findall(r"PROBE [^\r\n\"\\]+", str(text or ""))
    return list(dict.fromkeys(found))


QUESTIONS = (
    "DHCP round trip through a session leaves the lease intact",
    "after a session: no 198.18 address, no TDC-NET-ISOLATE rule, no session CA",
    "after a forced abort and the recovery: no 198.18 address, no TDC-NET-ISOLATE rule, no session CA",
    "web UI 9000 and WinRM 5985 reachable throughout",
    "an isolated session yields http, https (tls) and dns events and a readable capture.pcap",
    "(a) a firewall-blocked connect appears as a SYN_SENT row",
    "(b) how long Windows retries a refused SYN to a local 198.18 address",
    "the default-route read worked and the session kept the adapter's own address",
    "Get-NetConnectionProfile while the adapter is static",
    "the rule query's answer when the rule is missing (found at start)",
    "the isolation rule holds (effective, profiles off, lost)",
    "listening on 0.0.0.0 receives connections to the skipassource 198.18 addresses (getsockname)",
    "which UDP ports were bindable (W32Time/NetBT/IKEEXT/SSDP hold some)",
    "port 53 on 127.0.0.1 bindable next to the DNS Client",
    "the DNS server answered on the loopback",
    "back-to-back sessions: the prebound ports bind again in the second session",
    "the source address of UDP to the guest's own 198.18 address",
    "a rebind after a client that never reads",
    "an active FTP dial under the rule",
    "FTP passive ports 50000-50999 lie inside the dynamic port range",
    "Sysmon EID 3 is logged for the local 198.18 connections",
    "Sysmon EID 3 for UDP to the local DNS",
    "Sysmon's write delay of EID 3 against the read at the stop",
    "Sysmon fields Initiated, SourcePort and DestinationIp of the sample's record",
    "Sysmon UtcTime against the capture's timestamps (within 5 s)",
    "wevtutil qe with no match exits 0",
    "wevtutil /rd:false with a time filter",
    "a BOM in wevtutil's UTF-16 stderr",
    "GetExtendedTcpTable names the sample's connections",
    "two table rows per local connection during the accept",
    "OpenProcess/QueryFullProcessImageNameW names the sample's process",
    "the LISTEN rows of 9000, 8000, 8080, 1337 and 8888 name their services' pids",
    "NCSI, Windows Update and Defender connections are attributed (set aside, not unattributed)",
    "Go's default TLS verification (Windows root store) trusts the session CA",
    "how long a stop takes (the 90 s ipconfig /renew bound)",
    "what a killed web UI leaves (before the recovery)",
    "the recovery at the start of the web UI takes back a killed session",
    "restore_addressing from the note right after a start gets the lease back",
    "firewall_rule_state on a fresh boot before the adapter has a connection profile",
    "the recovery thread has the rights a session has",
    "x64 behaves as ARM64",
    "the isolation rule's spec (ports without a protocol) is accepted by New-NetFirewallRule",
    "net_system's PowerShell operations (profile, firewall, certutil) ran on Windows",
    "the network baseline is re-recorded on the VM (key schema 3)",
    "the eight network weights are calibrated on real runs",
    "non-DNS UDP to the shared address keeps its name (Ruling 156, WSARecvMsg)",
    "the machine's own ports (WinRM, SMB/RPC, RDP, the web UI) are never bound by a session",
    "Sysmon's EID 8 carries source_pid, target_pid and a timestamp",
    "the sample's ProcessCreate Hashes contains SHA256=<HEX>",
)


def answer_questions(data):
    """Every VM question of vm-questions.md and of the task reports' "Windows facts" (``QUESTIONS``, in that order),
    each ``{"question", "status", "value"}``: ANSWERED with what this run measured, or NOT MEASURED with why. None is
    ever left out: a question whose data is missing says so."""
    answers = {}

    def yes(question, value):
        answers[question] = {"question": question, "status": "ANSWERED", "value": value}

    def no(question, why):
        answers[question] = {"question": question, "status": "NOT MEASURED", "value": why}

    q = dict(enumerate(QUESTIONS))
    report = data.get("report") or {}
    session = report.get("session") or {}
    events = [e for e in report.get("events") or [] if isinstance(e, dict)]
    before, after, after_abort = data.get("before"), data.get("after_session"), data.get("after_abort")
    guest = data.get("guest_questions") or {}
    abort = data.get("abort") or {}
    no_report = "no report was fetched"

    # 0-4: the goal minimum
    if before and after:
        ok, value = lease_check(before, after)
        yes(q[0], "%s - %s" % ("yes" if ok else "NO", value))
    else:
        no(q[0], "no BEFORE/AFTER pair was read")
    for i, state in ((1, after), (2, after_abort)):
        if state:
            left = leftovers(state)
            yes(q[i], "clean" if not (left["fake"] or left["rules"] or left["cas"]) else "LEFT: %s" % left)
        else:
            no(q[i], "not reached in this run")
    monitor = data.get("monitor")
    if monitor:
        yes(q[3], {p: {"longest_unexpected_s": s["longest_unexpected_s"], "outages": len(s["outages"])}
                   for p, s in monitor.items()})
    else:
        no(q[3], "the monitor did not run")
    if report:
        analysis = data.get("analysis") or {}
        yes(q[4], {"types": dict(event_types(report)),
                   "analyze_pcap": {k: analysis.get(k) for k in ("format", "errors", "events")}})
    else:
        no(q[4], no_report)

    # 5-6: SYN_SENT
    blocked = session.get("blocked") or {}
    if report:
        hard = [a for a in blocked.get("attempts") or [] if isinstance(a, dict) and a.get("dest") == HARDCODED_IP]
        # an attempt of a report before Ruling 188 has no sources: the SYN-SENT rows were its only one
        rows = [a for a in hard if "syn-sent" in (a.get("sources") or ["syn-sent"])]
        if rows:
            yes(q[5], "yes: %s:%s seen %s time(s), process %s" % (HARDCODED_IP, rows[0].get("port"),
                                                                rows[0].get("count"), rows[0].get("process")))
        elif hard:
            yes(q[5], "no row seen in %s poll(s) (%s poll errors); the WFP audit saw it: %s:%s, process %s"
                % (blocked.get("polls"), blocked.get("poll_errors"), HARDCODED_IP, hard[0].get("port"),
                   hard[0].get("process")))
        else:
            yes(q[5], "no row seen in %s poll(s) (%s poll errors); note: %s"
                % (blocked.get("polls"), blocked.get("poll_errors"), blocked.get("note")))
    else:
        no(q[5], no_report)
    no(q[6], "the probe dials no 198.18 port without a listener")

    # 7-11: the adapter and the rule
    own = own_addresses(before or {})
    kept = (session.get("addressing") or {}).get("address")
    if report and before:
        if own and kept == own[0][0]:
            yes(q[7], "yes: adapter %s, the session kept %s, BEFORE had %s" % (before.get("index"), kept, own[0][0]))
        else:
            yes(q[7], "NO: the session kept %s, BEFORE had %s" % (kept, own[0][0] if own else "no address"))
    else:
        no(q[7], "needs the report and the BEFORE state")
    during = data.get("during")
    if during:
        yes(q[8], "profile %s while dhcp %s, DNS %s (before %s)" % (during.get("profile"), during.get("dhcp"),
                                                                 during.get("dns"), (before or {}).get("profile")))
    else:
        no(q[8], "no state was read during a session")
    isolation = session.get("isolation") or {}
    if isolation:
        found = isolation.get("found_at_start")
        yes(q[9], ("yes: the query answered %s rule(s) at the start, where there was none, without an error" % found)
            if found == 0 else "found_at_start %r" % (found,))
        yes(q[10], {k: isolation.get(k) for k in ("found_at_start", "found_at_stop", "effective", "profiles_off",
                                                  "lost")})
    else:
        no(q[9], "the report has no session.isolation section")
        no(q[10], "the report has no session.isolation section")

    # 11-19: the listeners
    network = session.get("network") or {}
    to_fake = [e for e in events if e.get("type") in ("http", "tls", "conn") and FAKE_RANGE.match(str(e.get("dest")))]
    if report:
        connections = network.get("connections") or {}
        yes(q[11], "%s: %d event(s) to 198.18 addresses were served; listeners accepted %s, served %s"
            % ("yes" if to_fake else "no", len(to_fake), connections.get("accepted"), connections.get("served")))
    else:
        no(q[11], no_report)
    if network:
        listening = [l for l in network.get("listening") or [] if isinstance(l, dict)]
        udp = sorted(l.get("port") for l in listening if l.get("protocol") == "udp")
        failed = network.get("failed") or []
        yes(q[12], {"bound": udp, "failed": failed})
        yes(q[13], "yes" if 53 in udp else "NO: %s" % [f for f in failed if isinstance(f, dict) and f.get("port") == 53])
    else:
        no(q[12], "the report has no session.network section")
        no(q[13], "the report has no session.network section")
    dns = session.get("dns") or {}
    if dns:
        yes(q[14], {k: dns.get(k) for k in dns if k != "passthrough"})
    else:
        no(q[14], "the report has no session.dns section")
    if abort.get("status_network"):
        net = abort["status_network"]
        yes(q[15], {"failed": net.get("failed"), "listening": len(net.get("listening") or [])})
    else:
        no(q[15], "no second session in this run")
    no(q[16], "the probe sends no UDP but DNS")
    no(q[17], "not exercised by the probe")
    no(q[18], "the probe does no FTP")
    ranges = [r for r in as_list(guest.get("dynamic_ports")) if isinstance(r, dict) and r.get("start")]
    if ranges:
        inside = all(r["start"] <= FTP_PASSIVE[0] and FTP_PASSIVE[1] < r["start"] + r["count"] for r in ranges)
        yes(q[19], "%s: %s" % ("yes" if inside else "no", ", ".join(
            "%s %d-%d" % (r.get("setting"), r["start"], r["start"] + r["count"] - 1) for r in ranges)))
    else:
        no(q[19], "the dynamic port range was not read (%s)" % (guest.get("errors") or "no guest read"))

    # 20-27: Sysmon and wevtutil
    attribution = session.get("attribution") or {}
    sysmon = attribution.get("sysmon") or {}
    conns = attribution.get("connections") or {}
    if attribution:
        yes(q[20], "records %s, read %s, error %s; connections observed %s, correlated %s, ambiguous %s, no owner %s%s"
            % (sysmon.get("records"), sysmon.get("read"), sysmon.get("error"), conns.get("observed"),
               conns.get("correlated"), conns.get("ambiguous"), conns.get("none"),
               "; not read: %s" % sysmon.get("not_read") if sysmon.get("not_read") else ""))
    else:
        no(q[20], "the report has no session.attribution section")
    no(q[21], "the report's counts do not separate UDP to the local DNS from TCP")
    span = sysmon.get("span") if isinstance(sysmon.get("span"), list) and len(sysmon.get("span")) == 2 else None
    stopped = session.get("stopped")
    if sysmon.get("read") and span and stopped:
        # the span is what was asked for; complete_until is set only when the read hit its cap
        value = "the read asked for %s to %s, the session stopped at %s: %s" % (
            span[0], span[1], stopped, "covered" if span[1] >= stopped else "NOT covered")
        if sysmon.get("cut_at") is not None:
            value += "; cut at %s record(s), whole only up to %s" % (sysmon.get("cut_at"), sysmon.get("complete_until"))
        else:
            value += "; the read was whole (%s record(s))" % sysmon.get("records")
        yes(q[22], value)
    else:
        no(q[22], "Sysmon was not read in this run (%s), or the report has no span or stop time"
           % (sysmon.get("not_read") or "no reason in the report"))
    if attribution:
        yes(q[23], ("yes: %s connection(s) correlated by Sysmon records" % conns.get("correlated"))
            if conns.get("correlated") else "unconfirmed: no connection was correlated by a Sysmon record")
    else:
        no(q[23], "the report has no session.attribution section")
    no(q[24], "the report keeps no per-record time difference")
    empty, rd, err = guest.get("wevtutil_empty"), guest.get("wevtutil_rd_false"), guest.get("wevtutil_error")
    if isinstance(empty, dict):
        yes(q[25], wevtutil_meaning(empty, "yes: exit 0 with no match"))
    else:
        no(q[25], "wevtutil was not run (%s)" % (guest.get("errors") or "no guest read"))
    if isinstance(rd, dict):
        yes(q[26], "%s; since %s, stdout head %s" % (wevtutil_meaning(rd, "yes: exit 0"), rd.get("since"),
                                                     rd.get("stdout_head")))
    else:
        no(q[26], "wevtutil was not run (%s)" % (guest.get("errors") or "no guest read"))
    if isinstance(err, dict) and err.get("timed_out"):
        yes(q[27], wevtutil_meaning(err, ""))
    elif isinstance(err, dict):
        yes(q[27], "exit %s, stderr %s byte(s), head %s (%s)"
            % (err.get("exit"), err.get("stderr_bytes"), err.get("stderr_head"),
               "a UTF-16 LE BOM" if str(err.get("stderr_head") or "").startswith("fffe") else "no BOM"))
    else:
        no(q[27], "wevtutil was not run (%s)" % (guest.get("errors") or "no guest read"))

    # 28-32: owners
    table = attribution.get("table") or {}
    if table:
        yes(q[28], "asked %s, observed %s, no row %s, own pid %s, failed %s"
            % (table.get("asked"), table.get("observed"), table.get("no_row"), table.get("own_pid"),
               table.get("failed")))
    else:
        no(q[28], "the report has no attribution table")
    no(q[29], "the report counts owners, not table rows")
    sample = sorted({"%s %s" % (e.get("pid"), e.get("process")) for e in events
                     if str(e.get("process") or "").lower().endswith(PROBE_NAME)})
    if report:
        yes(q[30], ("yes: %s" % sample) if sample else "no event names %s" % PROBE_NAME)
    else:
        no(q[30], no_report)
    listen = [l for l in as_list(guest.get("listen")) if isinstance(l, dict)]
    traffic = session.get("traffic") or {}
    if listen or traffic.get("own"):
        yes(q[31], {"listen": [{k: l.get(k) for k in ("port", "address", "pid", "process")} for l in listen],
                    "missing": [p for p in LISTEN_PORTS if p not in {l.get("port") for l in listen}],
                    "own_services": (traffic.get("own") or {}).get("services")})
    else:
        no(q[31], "neither the LISTEN rows nor the report's own services were read")
    if traffic:
        yes(q[32], {"set_aside": traffic.get("set_aside"), "unattributed": traffic.get("unattributed")})
    else:
        no(q[32], "the report has no session.traffic section")

    # 33-34
    probe = data.get("probe_lines") or []
    tls = [l for l in probe if l.startswith(("PROBE https_get", "PROBE https_post"))]
    https = [e for e in events if e.get("type") == "http" and str(e.get("path") or "").startswith("/tls-")]
    if tls:
        yes(q[33], tls)
    elif report:
        yes(q[33], "from the report: %s" % ("yes, the HTTPS requests were decrypted" if https else
                                            "no decrypted HTTPS request in the report"))
    else:
        no(q[33], "no probe output, no report")
    if data.get("stop_seconds") is not None:
        yes(q[34], "%.1f s for DELETE /api/network/session" % data["stop_seconds"])
    else:
        no(q[34], "the session ended on its own; the stop ran inside the web UI")

    # 35-39: the forced abort and the recovery
    if abort.get("killed_state"):
        yes(q[35], leftovers(abort["killed_state"]))
    else:
        no(q[35], "no forced abort in this run")
    recovery = abort.get("recovery") or {}
    if recovery:
        yes(q[36], {"ran": recovery.get("ran"), "taken_back": recovery.get("taken_back"),
                    "failed": recovery.get("failed"), "seconds_to_ran": abort.get("recovery_seconds")})
    else:
        no(q[36], "no forced abort in this run")
    if recovery and before and after_abort:
        ok, value = lease_check(before, after_abort)
        yes(q[37], "%s after a web UI restart (not a boot): %s" % ("yes" if ok else "NO", value))
    else:
        no(q[37], "no forced abort with a state read after the recovery")
    no(q[38], "the run restarts the web UI, it does not reboot the VM")
    if recovery:
        yes(q[39], "%s: ran %s, %d step(s) taken back, failed %s"
            % ("yes" if recovery.get("ran") and not recovery.get("failed") else "NO", recovery.get("ran"),
               len(recovery.get("taken_back") or []), recovery.get("failed")))
    else:
        no(q[39], "no forced abort in this run")
    no(q[40], "this run is on one VM only")

    # 41-48: the rest of the ledger
    if isolation:
        no(q[41], "not exercised: the isolation rule this run wrote (written %s) is not a spec with ports and no "
           "protocol; that case needs a rule of its own" % isolation.get("written"))
    else:
        no(q[41], "not exercised, and the report has no session.isolation section")
    cleanup = session.get("cleanup") or {}
    if report:
        yes(q[42], "the session started (profile read, rule written %s) and took back: firewall rule %s, CA %s, "
            "adapter %s, failed steps %s" % (isolation.get("written"), cleanup.get("firewall_removed"),
                                            cleanup.get("ca_removed"), cleanup.get("adapter_restored"),
                                            cleanup.get("failed")))
    else:
        no(q[42], no_report)
    no(q[43], "an operator step at the end of the phase (the baseline capture), not a smoke measurement")
    no(q[44], "needs real samples; the probe is one harmless program")
    no(q[45], "the probe sends no UDP but DNS")
    if network:
        bound = sorted(l.get("port") for l in network.get("listening") or []
                       if isinstance(l, dict) and l.get("port") in RESERVED_PORTS)
        yes(q[46], ("yes: none of %s was bound" % list(RESERVED_PORTS)) if not bound else "NO: %s were bound" % bound)
    else:
        no(q[46], "the report has no session.network section")
    eid8 = guest.get("eid8")
    if isinstance(eid8, dict):
        fields = {k: eid8.get(k) for k in ("source_pid", "target_pid", "utc")}
        yes(q[47], "%s: %s" % ("yes" if all(fields.values()) else "NO, a field is empty", fields))
    else:
        no(q[47], "no EID 8 record on the machine (the probe injects into nothing)%s"
           % ("" if guest else "; the guest reads did not run"))
    eid1 = guest.get("eid1")
    sha = str((data.get("probe") or {}).get("sha256") or "").upper()
    if isinstance(eid1, dict):
        hashes = str(eid1.get("hashes") or "")
        found = re.search(r"SHA256=([0-9A-Fa-f]{64})", hashes)
        if found:
            yes(q[48], "yes: SHA256=%s%s (pid %s)" % (found.group(1).upper(), "" if not sha else
                                                       ", the probe's" if found.group(1).upper() == sha else
                                                       ", NOT the probe's %s" % sha, eid1.get("pid")))
        else:
            yes(q[48], "NO: the ProcessCreate of %s has Hashes %r" % (eid1.get("image"), hashes[:200]))
    else:
        tree = (session.get("traffic") or {}).get("tree") or {}
        no(q[48], "no ProcessCreate of %s was found in Sysmon%s" % (
            PROBE_NAME, "; the report's tree note: %s" % tree.get("note") if tree.get("note") else ""))
    return [answers[question] for question in QUESTIONS]


def wevtutil_meaning(result, ok_text):
    """What one wevtutil run of the guest reads says: ``ok_text`` for exit 0, else the meaning of its exit code."""
    if result.get("timed_out"):
        return "not answered: wevtutil did not end within 60 s and was killed"
    code = result.get("exit")
    detail = "%s byte(s) of stdout, %s of stderr" % (result.get("stdout_bytes"), result.get("stderr_bytes"))
    if code == 0:
        return "%s (%s)" % (ok_text, detail)
    if code == ERROR_EVT_CHANNEL_NOT_FOUND:
        return "not answered: exit 15007, the channel was not found (is Sysmon installed?) (%s)" % detail
    if code is None:
        return "not answered: no exit code (%s)" % detail
    return "NO: exit %s, an error, not 'no match' (%s)" % (code, detail)


# --- the host side: processes, the web UI, the guest ----------------------------------------------------------------

def tcp_open(host, port, timeout=1.0):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


class Monitor(threading.Thread):
    """TCP connects to the VM's ports every ``interval`` s for the whole run."""

    def __init__(self, host, ports=(WEBUI_PORT, WINRM_PORT), interval=1.0):
        super().__init__(name="reachability", daemon=True)
        self.host, self.ports, self.interval = host, tuple(ports), interval
        self.samples = []
        self.expected = {}
        self._stop_event = threading.Event()
        self._lock = threading.Lock()

    def run(self):
        while not self._stop_event.is_set():
            started = time.time()
            for port in self.ports:
                ok = tcp_open(self.host, port, timeout=min(1.0, self.interval))
                with self._lock:
                    self.samples.append((time.time(), port, ok))
            self._stop_event.wait(max(0.0, self.interval - (time.time() - started)))

    def expect_down(self, port):
        with self._lock:
            self.expected.setdefault(port, []).append([time.time(), None])

    def expect_up(self, port):
        with self._lock:
            windows = self.expected.get(port) or []
            if windows and windows[-1][1] is None:
                windows[-1][1] = time.time()

    def finish(self):
        self._stop_event.set()
        self.join(timeout=5)
        with self._lock:
            samples = list(self.samples)
            expected = {p: [tuple(w) for w in ws] for p, ws in self.expected.items()}
        return judge_outages(samples, self.ports, expected)


# How long an isolated submission may take from its 202 to its end (Ruling 187): the session's start budget, the
# agent's call and, with LitterBox, its analyses.
SUBMISSION_BOUND_S = 900
START_BOUND_S = 300                 # a session's start from its 202 to running (or a failed start)
STOP_BOUND_S = 240                  # a session's stop from its 202 to idle
POLL_S = 3
_CONNECTION_ERRORS = ("WinRMTransportError", "WinRMOperationTimeoutError", "ConnectionError", "ReadTimeout",
                      "ConnectTimeout", "ChunkedEncodingError", "ProtocolError")


def is_connection_error(exc):
    """A failure of the connection itself (reset, refused, timed out, a transport error of pywinrm), not of the call."""
    return isinstance(exc, OSError) or any(c.__name__ in _CONNECTION_ERRORS for c in type(exc).__mro__)


def with_retry(call, sleep=time.sleep, wait=3.0):
    """``call()``, tried once more after a connection error: the guest's adapter is switched during a session."""
    try:
        return call()
    except Exception as e:      # noqa: BLE001 - only a connection error is tried again
        if not is_connection_error(e):
            raise
        print("[!] connection error (%s: %s); trying once more" % (type(e).__name__, e))
        sleep(wait)
        return call()


def pull_retried(pull, remote, local, sleep=time.sleep, wait=3.0):
    """``pull(remote, local)``, tried once more after any failure: fetching an artifact over WinRM can fail for a
    moment ("Registrierungsschluessel ... unzulaessiger Vorgang", the profile error of VM run 3) and then work."""
    try:
        return pull(remote, local)
    except Exception as e:      # noqa: BLE001 - any failure of the fetch is worth a second try
        print("[!] fetching %s failed (%s: %s); trying once more" % (remote, type(e).__name__, e))
        sleep(wait)
        return pull(remote, local)


def wait_status(status_of, done, bound, sleep=time.sleep, clock=time.time, every=POLL_S):
    """The first answer of ``status_of()`` (GET /api/network/session) for which ``done(status)`` holds, read every
    ``every`` s for at most ``bound`` s; None when none did. A read that fails is read again."""
    deadline = clock() + bound
    while True:
        try:
            status = status_of()
            if done(status):
                return status
        except Exception as e:      # noqa: BLE001 - the next read may work
            print("[!] the status could not be read: %s" % e)
        if clock() >= deadline:
            return None
        sleep(every)


def follow_submission(status_of, submission_id, bound=SUBMISSION_BOUND_S, sleep=time.sleep, clock=time.time,
                      every=POLL_S):
    """Follow an isolated submission that answered 202 until GET's ``submission`` of that id is no longer pending:
    (the submission, None when it never ended or another took its place; the number of reads; the failed reads)."""
    polls, errors = [0], []
    replaced = []

    def read():
        polls[0] += 1
        try:
            return status_of()
        except Exception as e:      # noqa: BLE001 - counted, and read again
            errors.append("%s: %s" % (type(e).__name__, e))
            raise

    def done(status):
        submission = (status or {}).get("submission") if isinstance(status, dict) else None
        if not isinstance(submission, dict):
            return False
        if submission.get("id") != submission_id:
            replaced.append(submission.get("id"))
            return True
        return submission.get("phase") not in (None, "pending")

    status = wait_status(read, done, bound, sleep=sleep, clock=clock, every=every)
    if status is None or replaced:
        return None, polls[0], errors
    return status["submission"], polls[0], errors


class WebUI:
    def __init__(self, host, port=WEBUI_PORT):
        self.base = "http://%s:%d" % (host, port)

    def call(self, method, path, body=None, timeout=30, raw=None, content_type=None):
        """(status, parsed JSON or text). A connection failure raises ``OSError``."""
        data, headers = None, {}
        if raw is not None:
            data, headers["Content-Type"] = raw, content_type
        elif body is not None:
            data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                status, payload = resp.status, resp.read()
        except urllib.error.HTTPError as e:
            status, payload = e.code, e.read()
        try:
            return status, json.loads(payload.decode("utf-8", "replace"))
        except ValueError:
            return status, payload.decode("utf-8", "replace")[:2000]

    def submit(self, filename, content, fields, timeout=180):
        """POST /api/submit as the Submit tab's FormData does: the file, then the fields in order."""
        boundary = "----tdcsmoke" + uuid.uuid4().hex
        parts = [("--%s\r\nContent-Disposition: form-data; name=\"file\"; filename=\"%s\"\r\n"
                  "Content-Type: application/octet-stream\r\n\r\n" % (boundary, filename)).encode() + content + b"\r\n"]
        for name, value in fields:
            parts.append(("--%s\r\nContent-Disposition: form-data; name=\"%s\"\r\n\r\n%s\r\n"
                          % (boundary, name, value)).encode())
        body = b"".join(parts) + ("--%s--\r\n" % boundary).encode()
        return self.call("POST", "/api/submit", raw=body, content_type="multipart/form-data; boundary=" + boundary,
                         timeout=timeout)


def submit_fields(netmode="isolated", target="agent"):
    """The fields of webui/static/js/app.js submitSample() after the file: target, netmode (passthrough only with
    isolated+passthrough, which this test does not use)."""
    return [("target", target), ("netmode", netmode)]


def load_deploy_utm():
    """scripts/deploy-utm.py as a module: its make_session and run_ps pattern, and its --action restart."""
    spec = importlib.util.spec_from_file_location("deploy_utm", os.path.join(REPO, "scripts", "deploy-utm.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Guest:
    """WinRM to the VM. Every call is short (the shell dies after ~30 s of reading); anything long runs as the
    scheduled task."""

    def __init__(self, args):
        self.deploy = load_deploy_utm()
        self.sess = self.deploy.make_session(args)

    def ps(self, script):
        r = with_retry(lambda: self.sess.run_ps(script))
        return r.status_code, r.std_out.decode("utf-8", "replace").strip(), r.std_err.decode("utf-8", "replace")

    def ps_ok(self, script, what):
        code, out, err = self.ps(script)
        if code != 0:
            raise RuntimeError("%s failed (exit %s): %s" % (what, code, _clixml_text(err)[:400]))
        return out

    def run_file(self, path, *params):
        r = with_retry(lambda: self.sess.run_cmd("powershell", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy",
                                                                "Bypass", "-File", path] + [str(p) for p in params]))
        return r.status_code, r.std_out.decode("utf-8", "replace"), r.std_err.decode("utf-8", "replace")

    def push(self, path, text):
        """Write ``text`` (ASCII) to ``path`` in chunks under the command-line limit, then check its hash."""
        data = text.encode("ascii")
        encoded = base64.b64encode(data).decode("ascii")
        for n, offset in enumerate(range(0, max(1, len(encoded)), PUSH_CHUNK)):
            chunk = encoded[offset:offset + PUSH_CHUNK]
            mode = "Create" if n == 0 else "Append"
            self.ps_ok("$b=[Convert]::FromBase64String('%s');$f=[IO.File]::Open(%s,[IO.FileMode]::%s,"
                       "[IO.FileAccess]::Write);try{$f.Write($b,0,$b.Length)}finally{$f.Close()}"
                       % (chunk, ps_quote(path), mode), "writing %s" % path)
        size, digest = self.file_info(path)
        if digest != hashlib.sha256(data).hexdigest().upper() or size != len(data):
            raise RuntimeError("%s did not arrive intact (%s bytes, %s)" % (path, size, digest))

    def file_info(self, path):
        out = self.ps_ok("$i=Get-Item -LiteralPath %s;[string]$i.Length+' '+(Get-FileHash -LiteralPath %s "
                         "-Algorithm SHA256).Hash" % (ps_quote(path), ps_quote(path)), "reading %s" % path)
        size, digest = out.split()[-2:]
        return int(size), digest.upper()

    def pull(self, path, local):
        """Copy ``path`` to ``local`` over WinRM in chunks (utmctl file pull when WinRM fails); checked by SHA256.
        Returns how it was fetched."""
        size, digest = self.file_info(path)
        try:
            with open(local, "wb") as f:
                for offset in range(0, size, PULL_CHUNK):
                    out = self.ps_ok("$f=[IO.File]::Open(%s,'Open','Read','ReadWrite');try{[void]$f.Seek(%d,'Begin');"
                                     "$b=New-Object byte[] %d;$r=$f.Read($b,0,%d);[Convert]::ToBase64String($b,0,$r)}"
                                     "finally{$f.Close()}" % (ps_quote(path), offset, PULL_CHUNK, PULL_CHUNK),
                                     "reading %s" % path)
                    f.write(base64.b64decode(out))
            how = "winrm"
        except Exception as e:      # noqa: BLE001 - the shell may die mid-file; utmctl needs no network
            print("[!] WinRM pull of %s failed (%s); trying utmctl" % (path, e))
            utmctl_pull(path, local)
            how = "utmctl"
        with open(local, "rb") as f:
            got = hashlib.sha256(f.read()).hexdigest().upper()
        if got != digest:
            raise RuntimeError("%s arrived with SHA256 %s, the guest has %s" % (path, got, digest))
        return how

    def state(self, index=0):
        code, out, err = self.run_file(STATE_SCRIPT, "-Index", int(index or 0))
        try:
            return normalize_state(parse_ps_json(out))
        except ValueError:
            raise RuntimeError("the state read failed (exit %s): %s %s" % (code, out[:300], _clixml_text(err)[:300]))


def utmctl_pull(path, local):
    with open(local, "wb") as f:
        r = subprocess.run([UTMCTL, "file", "pull", VM_UUID, path], stdout=f, stderr=subprocess.PIPE, timeout=180)
    if r.returncode != 0:
        raise RuntimeError("utmctl file pull %s: exit %d %s" % (path, r.returncode, r.stderr.decode()[:200]))


def _clixml_text(err):
    """The text of PowerShell's CLIXML stderr."""
    if "#< CLIXML" not in (err or ""):
        return (err or "").strip()
    return " ".join(re.findall(r"<S S=\"Error\">(.*?)</S>", err)).replace("_x000D__x000A_", " ").strip()


def build_probe(out_dir, goarch):
    """``go vet`` and ``go build`` of the probe for windows/``goarch``; returns the exe's path."""
    env = dict(os.environ, GOOS="windows", GOARCH=goarch, CGO_ENABLED="0")
    exe = os.path.join(out_dir, PROBE_NAME)
    for argv in (["go", "vet", "main.go"], ["go", "build", "-trimpath", "-o", exe, "main.go"]):
        r = subprocess.run(argv, cwd=PROBE_DIR, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=300)
        if r.returncode != 0:
            raise RuntimeError("%s failed: %s" % (" ".join(argv), r.stdout.decode("utf-8", "replace")[:1000]))
    return exe


ANALYZE_CHILD = r"""
import json, sys
sys.path.insert(0, sys.argv[1])
import net_analyze
r = net_analyze.analyze_pcap(sys.argv[2], mode="isolated")
types = {}
for e in r.get("events") or []:
    types[str(e.get("type"))] = types.get(str(e.get("type")), 0) + 1
print(json.dumps({"ran": True, "format": r.get("format"), "errors": r.get("errors"), "events": len(r.get("events") or []),
                  "types": types, "truncated": r.get("truncated"), "observed": r.get("observed")}, default=str))
"""


def analyze_capture(path, python=None):
    """net_analyze.analyze_pcap on the host: in this interpreter when the web UI's packages are here, else in the web
    UI's venv (webui/.venv, which has dpkt). ``{"ran", "format", "errors", "events", "types", "how"}``."""
    webui = os.path.join(REPO, "webui")
    try:
        if webui not in sys.path:
            sys.path.insert(0, webui)
        import net_analyze      # noqa: WPS433 - only when this interpreter has the web UI's packages
        report = net_analyze.analyze_pcap(path, mode="isolated")
        types = event_types(report)
        return {"ran": True, "format": report.get("format"), "errors": report.get("errors"),
                "events": len(report.get("events") or []), "types": dict(types), "truncated": report.get("truncated"),
                "observed": report.get("observed"), "how": "in process"}
    except ImportError as e:
        missing = str(e)
    if python is None:
        candidates = [os.path.join(webui, ".venv", "bin", "python"), os.path.join(webui, ".venv", "Scripts", "python.exe")]
        python = next((c for c in candidates if os.path.isfile(c)), candidates[0])
    if not os.path.isfile(python):
        return {"ran": False, "format": None, "errors": None,
                "error": "net_analyze cannot be imported here (%s) and %s does not exist: the analysis needs a Python "
                         "with dpkt and the web UI's packages - make webui/.venv (python3 -m venv webui/.venv; "
                         "webui/.venv/bin/pip install -r webui/requirements.txt) or run this script with such a Python"
                         % (missing, python)}
    r = subprocess.run([python, "-c", ANALYZE_CHILD, webui, path], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       timeout=600)
    try:
        result = parse_ps_json(r.stdout.decode("utf-8", "replace"))
    except ValueError:
        return {"ran": False, "format": None, "errors": None,
                "error": "analyze_pcap in %s failed: %s" % (python, r.stderr.decode("utf-8", "replace")[-800:])}
    result["how"] = python
    return result


# --- the run --------------------------------------------------------------------------------------------------------

class SmokeRun:
    def __init__(self, args):
        self.args = args
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        self.out = os.path.abspath(args.out or os.path.join(DEFAULT_OUT, stamp))
        os.makedirs(self.out, exist_ok=True)
        self.checks = Checks()
        self.web = WebUI(args.vm_ip)
        self.guest = None
        self.monitor = None
        self.data = {"started": time.time(), "vm_ip": args.vm_ip, "out": self.out, "phases": [], "errors": []}
        self.changed = False            # the guest was changed (the switch or a session): clean up on failure
        self.session_live = False       # a session of ours may be under way
        self.created_dir = False        # this run made GUEST_DIR (only then may it remove it)

    # helpers

    def phase(self, name):
        print("\n=== %s ===" % name)
        self.data["phases"].append({"name": name, "at": time.time()})

    def save(self, name, value):
        path = os.path.join(self.out, name)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(value, f, indent=2, default=str)
        return path

    def check(self, name, ok, value, mandatory=True):
        return self.checks.add(name, ok, value, mandatory)

    def status(self):
        code, body = with_retry(lambda: self.web.call("GET", "/api/network/session", timeout=15))
        if code != 200 or not isinstance(body, dict):
            raise RuntimeError("GET /api/network/session answered %s: %s" % (code, _short(body, 200)))
        return body

    def state(self, name):
        state = self.guest.state(self.data.get("index") or 0)
        self.data.setdefault("states", {})[name] = state
        self.save("state-%s.json" % name, state)
        return state

    # a. preflight

    def preflight(self):
        self.phase("a. preflight")
        go = shutil.which("go")
        self.check("go is present", bool(go), go or "not on PATH")
        if not go:
            return False
        for port in (WEBUI_PORT, WINRM_PORT):
            self.check("the VM's port %d is reachable" % port, tcp_open(self.args.vm_ip, port, 3), port)
        if not all(i["ok"] for i in self.checks.items):
            return False
        self.monitor = Monitor(self.args.vm_ip)
        self.monitor.start()
        code, body = self.web.call("GET", "/api/health", timeout=10)
        self.check("the web UI is healthy", code == 200 and isinstance(body, dict) and body.get("ok") is True,
                   "%s %s" % (code, _short(body, 100)))
        status = self.status()
        self.data["status_before"] = status
        self.check("no network session is under way", status.get("phase") == "idle", status.get("phase"))
        self.check("the web UI's recovery at its start ran without failed steps (informational)",
                   not (status.get("recovery") or {}).get("failed"), status.get("recovery"), mandatory=False)
        self.guest = Guest(self.args)
        arch = self.guest.ps_ok(ARCH_PS, "reading the architecture").strip().upper()
        self.data["guest_arch"] = arch
        self.goarch = self.args.goarch or {"ARM64": "arm64", "AMD64": "amd64"}.get(arch)
        self.check("the guest's architecture is known", bool(self.goarch), "%s -> %s" % (arch, self.goarch))
        out = self.guest.ps_ok(guest_dir_script(), "making %s" % GUEST_DIR)
        made_ok, self.created_dir = guest_dir_result(out)
        self.check("%s made (SYSTEM and Administrators only, by SID; icacls exit 0)" % GUEST_DIR, made_ok, out)
        if not made_ok:
            return False
        self.guest.push(STATE_SCRIPT, STATE_PS)
        before = self.state("before")
        self.data["before"] = before
        self.data["index"] = before.get("index")
        self.check("BEFORE: the state was read without errors", not before["errors"], before["errors"] or "none")
        self.check("BEFORE: a default-route adapter was found", bool(before.get("index")),
                   "index %s, route %s" % (before.get("index"), before.get("route")))
        self.check("BEFORE: the adapter's addressing", True,
                   {"dhcp": before.get("dhcp"), "addresses": own_addresses(before), "dns": before.get("dns"),
                    "dns_static": before.get("dns_static"), "lease": before.get("wmi"),
                    "profile": before.get("profile")}, mandatory=False)
        if before.get("dhcp"):
            ok, value = lease_check(before, before)
            self.check("BEFORE: the DHCP lease is valid", ok, value)
        left = leftovers(before)
        self.check("BEFORE: nothing of a session is on the guest", not (left["fake"] or left["rules"] or left["cas"]
                                                                       or left["adapter_static_with_our_dns"]
                                                                       or left["proxy"]), left)
        self.check("BEFORE: the notes folder (informational)", True, before.get("notes"), mandatory=False)
        self.check("BEFORE: no dead man's switch of an earlier run", before.get("deadman") is None,
                   before.get("deadman") or "none")
        return self.checks.all_mandatory_passed()

    # b. the dead man's switch

    def arm_deadman(self):
        self.phase("b. dead man's switch")
        before = self.data["before"]
        self.guest.push(DEADMAN_SCRIPT, deadman_script(before.get("index"), before.get("dhcp"),
                                                       before_proxy=before.get("proxy")))
        self.changed = True
        out = self.guest.ps_ok(register_script(self.args.deadman_minutes), "registering the dead man's switch")
        user, _, fires = out.strip().splitlines()[-1].partition("|")
        self.data["deadman"] = {"user": user, "fires": fires}
        self.check("the dead man's switch is registered as SYSTEM", user == SID_SYSTEM or user.upper() == "SYSTEM",
                   "user %s, fires %s" % (user, fires))

    def run_deadman_now(self, why):
        """The dead man's switch at once (the clean-up after a failure): started, waited for until it unregistered
        itself, its log fetched."""
        print("[*] running the dead man's switch now: %s" % why)
        self.guest.ps_ok("Start-ScheduledTask -TaskName %s" % ps_quote(DEADMAN_TASK), "starting the switch")
        deadline = time.time() + 180
        while time.time() < deadline:
            time.sleep(3)
            code, out, _ = self.guest.ps("if (Get-ScheduledTask -TaskName %s -ErrorAction SilentlyContinue) "
                                         "{ 'present' } else { 'gone' }" % ps_quote(DEADMAN_TASK))
            if out.strip() == "gone":
                break
        code, out, _ = self.guest.ps("if (Test-Path -LiteralPath %s) { Get-Content -Raw -LiteralPath %s }"
                                     % (ps_quote(DEADMAN_LOG), ps_quote(DEADMAN_LOG)))
        self.data.setdefault("deadman_runs", []).append({"why": why, "log": out})
        print(out)
        return out

    # d. the isolated run

    def isolated_run(self):
        self.phase("d. isolated run")
        exe = build_probe(self.out, self.goarch)
        with open(exe, "rb") as f:
            content = f.read()
        sha256 = hashlib.sha256(content).hexdigest()
        self.data["probe"] = {"path": exe, "sha256": sha256, "size": len(content), "goarch": self.goarch}
        self.check("the probe was built (go vet, go build windows/%s)" % self.goarch, True,
                   "%s, %d bytes, sha256 %s" % (PROBE_NAME, len(content), sha256))
        self.session_live = True
        submitted = time.time()
        # Ruling 187: an isolated submission answers 202 at once; its session's start, the agent and the rest run on
        # the web UI, and GET /api/network/session's submission says when they are done
        code, body = self.web.submit(PROBE_NAME, content, submit_fields("isolated"), timeout=60)
        if code == 409 and isinstance(body, dict) and body.get("posture_refused") is True:
            # The box stands in the workbench posture and refused the probe: its rule, not a broken pipeline. The
            # smoke test never acknowledges the posture for the operator; it says what it did not measure and why.
            self.session_live = False
            self.checks.skip("the isolated run (POST /api/submit)", body.get("error") or "the posture was refused")
            self.data["skipped"] = self.checks.skipped
            self.data["submit"] = {"status": code, "accepted": body}
            self.save("submit.json", self.data["submit"])
            return
        accepted = (body or {}).get("submission") if isinstance(body, dict) else None
        self.check("POST /api/submit (netmode isolated, target agent) answered 202 at once with a submission id",
                   code == 202 and isinstance(accepted, dict) and bool(accepted.get("id")),
                   "%s after %.1f s: %s" % (code, time.time() - submitted, _short(body, 200)))
        if code != 202 or not isinstance(accepted, dict) or not accepted.get("id"):
            self.data["submit"] = {"status": code, "accepted": body}
            self.save("submit.json", self.data["submit"])
            return
        submission, polls, errors = follow_submission(self.status, accepted["id"])
        results = (submission or {}).get("results") if isinstance(submission, dict) else None
        self.data["submit"] = {"status": code, "accepted": body, "submission": submission, "body": results,
                               "polls": polls, "poll_errors": errors, "seconds": round(time.time() - submitted, 1)}
        self.save("submit.json", self.data["submit"])
        session = (results or {}).get("network_session") if isinstance(results, dict) else None
        agent = (results or {}).get("agent") if isinstance(results, dict) else None
        done = isinstance(submission, dict) and submission.get("phase") == "done"
        self.check("the submission ended done: a session started and the agent ran the probe",
                   done and isinstance(session, dict) and bool(session.get("id")),
                   "%s after %d read(s) (%d failed), session %s, agent %s, error %s"
                   % ((submission or {}).get("phase"), polls, len(errors), _short(session, 200), _short(agent, 200),
                      (submission or {}).get("error")))
        if not done or not isinstance(session, dict) or not session.get("id"):
            return
        sid = session["id"]
        stopped_by_us = None
        during_read = False
        deadline = submitted + self.args.session_bound
        while True:
            status = self.status()
            if status.get("phase") == "idle" and (status.get("last") or {}).get("id") == sid:
                if stopped_by_us is not None:
                    stopped_by_us["seconds"] = round(time.time() - stopped_by_us.pop("t0"), 1)
                    self.data["stop_seconds"] = stopped_by_us["seconds"]
                break
            if status.get("phase") == "running" and not during_read and time.time() - submitted > 15:
                during_read = True
                self.data["during"] = self.state("during-session")
                self.data["status_during"] = status
                self.check("during the session: the system proxy points at %s" % PROXY_SERVER,
                           proxy_is_ours(self.data["during"]), self.data["during"].get("proxy"), mandatory=False)
                self.data["proxy_check"] = self.proxy_check()
            if time.time() > deadline and stopped_by_us is None and status.get("phase") == "running":
                print("[*] the session is still running after %d s: operator stop" % self.args.session_bound)
                t0 = time.time()
                # 202 at once (Ruling 187); the stop's length is from here to the idle status
                code, out = self.web.call("DELETE", "/api/network/session", timeout=60)
                stopped_by_us = {"status": code, "answered_s": round(time.time() - t0, 1), "body": out, "t0": t0}
            if time.time() > deadline + 360:
                raise RuntimeError("the session %s did not end within %d s" % (sid, self.args.session_bound + 360))
            time.sleep(3)
        self.session_live = False
        self.data["session_end"] = {"seconds": round(time.time() - submitted, 1), "last": status.get("last"),
                                    "operator_stop": stopped_by_us}
        last = status.get("last") or {}
        self.check("the session ended", True, "after %.0f s, reason %s%s"
                   % (time.time() - submitted, last.get("reason"),
                      ", stopped by this script" if stopped_by_us else ""), mandatory=False)
        self.check("the session's end had no failed step", not last.get("failed"), last.get("failed") or "none")
        self.fetch_report(last)

    def proxy_check(self):
        """One request through WinINet's settings and one through WinHTTP's, from the guest while the session runs
        (Ruling 178). The probe cannot: Go's ProxyFromEnvironment reads no WinINet, and reaching WinINet from Go needs
        syscall and unsafe, which the probe may not use. The report must show both names at the proxy."""
        code, out, err = self.guest.ps(PROXY_CHECK_PS)
        try:
            answer = parse_ps_json(out)
        except ValueError:
            answer = {"exit": code, "out": out[:300], "err": _clixml_text(err)[:300]}
        self.check("the proxy check ran in the guest (informational)", True, answer, mandatory=False)
        return answer

    def fetch_report(self, last):
        report_id = last.get("report_id")
        code, report = self.web.call("GET", "/api/network/report?id=%s" % report_id, timeout=60)
        ok = code == 200 and isinstance(report, dict)
        self.check("the report is at /api/network/report", ok, "%s, id %s" % (code, report_id))
        code, listing = self.web.call("GET", "/api/network/reports", timeout=30)
        ids = [r.get("id") for r in (listing or {}).get("reports", [])] if isinstance(listing, dict) else []
        self.check("the report is listed at /api/network/reports", report_id in ids, "%d listed" % len(ids))
        if not ok:
            return
        self.data["report"] = report
        self.save("report-api.json", report)
        for name, passed, value, mandatory in report_checks(report):
            self.check(name, passed, value, mandatory)
        directory = (report.get("session") or {}).get("dir") or last.get("dir") or ""
        if not SESSION_DIR.match(directory):
            self.check("the session folder is under C:\\dumps\\network", False, directory)
            return
        self.data["session_dir"] = directory
        fetched = {}
        for name in ARTIFACTS:
            try:
                fetched[name] = pull_retried(self.guest.pull, directory + "\\" + name, os.path.join(self.out, name))
            except Exception as e:      # noqa: BLE001 - one artifact missing is a check, not the end of the run
                fetched[name] = "FAILED: %s" % e
        self.check("the artifacts were fetched (%s)" % ", ".join(ARTIFACTS),
                   all(not str(v).startswith("FAILED") for v in fetched.values()), fetched)
        if fetched.get("capture.pcap") in ("winrm", "utmctl"):
            result = analyze_capture(os.path.join(self.out, "capture.pcap"))
            self.data["analysis"] = result
            for name, passed, value, mandatory in analysis_checks(result):
                self.check(name, passed, value, mandatory)
        code, out, _ = self.guest.ps(AGENT_LOG_PS)
        with open(os.path.join(self.out, "agent-execution-log.txt"), "w", encoding="utf-8") as f:
            f.write(out)
        self.data["probe_lines"] = probe_lines(out)
        self.check("the probe's own output (from the agent's execution log)", bool(self.data["probe_lines"]),
                   self.data["probe_lines"] or "no PROBE line in the agent's log", mandatory=False)

    # e. after

    def after(self, label, key, settle=60):
        """The state after, against BEFORE. A lease still being renewed is read again for up to ``settle`` s; the
        verdict is the last read, and how long it took is recorded."""
        before = self.data["before"]
        start = time.time()
        reads = 0
        while True:
            state = self.state(key)
            reads += 1
            checks = compare_states(before, state, label)
            if all(ok for _, ok, _ in checks) or time.time() - start > settle:
                break
            time.sleep(10)
        self.data[key] = state
        self.data.setdefault("settled", {})[key] = {"reads": reads, "seconds": round(time.time() - start, 1)}
        for name, ok, value in checks:
            self.check(name, ok, value)
        return all(ok for _, ok, _ in checks)

    # f. forced abort

    def forced_abort(self):
        self.phase("f. forced abort")
        self.session_live = True
        code, body = self.web.call("POST", "/api/network/session", {"mode": "isolated", "process": ABORT_PROCESS},
                                   timeout=60)
        abort = self.data.setdefault("abort", {})
        abort["start"] = {"status": code, "body": body}
        status = None
        if code == 202 and isinstance(body, dict) and body.get("id"):
            # Ruling 187: the start runs on the web UI; it is running, or idle with why it failed
            status = wait_status(self.status, lambda s: s.get("phase") in ("running", "idle"), START_BOUND_S)
        abort["started"] = status
        running = isinstance(status, dict) and status.get("phase") == "running" and status.get("id") == body.get("id")
        self.check("an isolated session started for the abort", running,
                   "%s %s; then %s" % (code, _short(body, 200), _short(status, 300)))
        if not running:
            return
        abort["lookup"] = self.guest.ps(render(LOOKUP_PS, NAME=ABORT_NAME))[1]
        time.sleep(2)
        status = self.status()
        abort["status_network"] = status.get("network")
        abort["dir"] = status.get("dir")
        during = self.state("during-abort")
        abort["during_state"] = during
        left = leftovers(during)
        self.check("during the session: the isolation rule is there", bool(left["rules"]), left["rules"])
        self.check("during the session: a 198.18 address is there (lookup %s)" % abort["lookup"], bool(left["fake"]),
                   left["fake"])
        self.check("during the session: the session CA is there", bool(left["cas"]), left["cas"])
        self.check("during the session: the system proxy points at %s" % PROXY_SERVER, left["proxy"],
                   during.get("proxy"), mandatory=False)
        self.check("during the session: the adapter is static with DNS 127.0.0.1", left["adapter_static_with_our_dns"],
                   {"dhcp": during.get("dhcp"), "dns": during.get("dns"), "profile": during.get("profile")},
                   mandatory=False)
        self.monitor.expect_down(WEBUI_PORT)
        killed = self.guest.ps_ok(KILL_WEBUI_PS, "killing the web UI")
        abort["killed_pids"] = killed
        self.check("the web UI's python process was killed", bool(killed.strip()), killed or "none found")
        time.sleep(3)
        state = self.state("killed")
        abort["killed_state"] = state
        self.check("what the killed session left (measured)", True,
                   dict(leftovers(state), webui_pids=state.get("webui_pids")), mandatory=False)
        if SESSION_DIR.match(abort.get("dir") or ""):
            try:
                pull_retried(self.guest.pull, abort["dir"] + "\\session.log",
                             os.path.join(self.out, "abort-session.log"))
            except Exception as e:      # noqa: BLE001
                abort["log_error"] = str(e)
        print("[*] restarting the web UI through the deploy path")
        r = subprocess.run([sys.executable, os.path.join(REPO, "scripts", "deploy-utm.py"), "--action", "restart",
                            "--vm-ip", self.args.vm_ip, "--vm-user", self.args.vm_user, "--vm-pass",
                            self.args.vm_pass], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=180)
        abort["restart"] = {"exit": r.returncode, "output": r.stdout.decode("utf-8", "replace")[-2000:]}
        self.check("scripts/deploy-utm.py --action restart", r.returncode == 0, abort["restart"]["output"][-200:])
        restarted = time.time()
        up = False
        while time.time() - restarted < 180:
            try:
                code, body = self.web.call("GET", "/api/health", timeout=5)
                if code == 200:
                    up = True
                    break
            except OSError:
                pass
            time.sleep(2)
        self.monitor.expect_up(WEBUI_PORT)
        self.check("the web UI is back", up, "after %.0f s" % (time.time() - restarted))
        if not up:
            raise RuntimeError("the web UI did not come back after the restart")
        recovery = None
        while time.time() - restarted < 360:
            try:
                status = self.status()
                recovery = status.get("recovery") or {}
                if recovery.get("ran"):
                    break
            except (OSError, RuntimeError):
                pass
            time.sleep(3)
        abort["recovery"] = recovery
        abort["recovery_seconds"] = round(time.time() - restarted, 1)
        self.session_live = False
        self.check("the recovery ran (GET /api/network/session recovery.ran)", bool((recovery or {}).get("ran")),
                   "after %.0f s: %s" % (abort["recovery_seconds"], _short(recovery, 300)))
        self.check("the recovery had no failed step (recovery.failed == [])", (recovery or {}).get("failed") == [],
                   (recovery or {}).get("failed"))
        self.after("AFTER the forced abort", "after_abort")

    # the end

    def emergency(self, why):
        """After an exception: stop a session of ours, then the dead man's switch at once."""
        self.data["errors"].append(why)
        if self.session_live:
            try:
                code, body = self.web.call("DELETE", "/api/network/session", timeout=60)
                self.data["emergency_stop"] = {"status": code, "body": body}
                if code == 202:         # the stop runs on the web UI (Ruling 187): wait for it before the switch
                    self.data["emergency_stop"]["ended"] = wait_status(
                        self.status, lambda s: s.get("phase") in ("idle", "recovering"), STOP_BOUND_S)
            except Exception as e:      # noqa: BLE001
                self.data["emergency_stop"] = {"error": str(e)}
        if self.changed and self.guest is not None and not tcp_open(self.args.vm_ip, WEBUI_PORT, 3):
            # the exception came while the web UI was down (the forced abort): it is started again, as the deploy does
            try:
                r = subprocess.run([sys.executable, os.path.join(REPO, "scripts", "deploy-utm.py"), "--action",
                                    "restart", "--vm-ip", self.args.vm_ip, "--vm-user", self.args.vm_user,
                                    "--vm-pass", self.args.vm_pass], stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, timeout=180)
                self.data["emergency_restart"] = {"exit": r.returncode,
                                                  "output": r.stdout.decode("utf-8", "replace")[-1000:]}
            except Exception as e:      # noqa: BLE001
                self.data["emergency_restart"] = {"error": str(e)}
        if self.changed and self.guest is not None:
            try:
                self.run_deadman_now(why)
                self.remove_guest_dir()
            except Exception as e:      # noqa: BLE001
                fires = (self.data.get("deadman") or {}).get("fires")
                self.data["errors"].append("the dead man's switch could not be run now (%s); it fires at %s"
                                           % (e, fires))
                print("[!] the guest could not be cleaned up now: the dead man's switch fires at %s" % fires)
        elif self.guest is not None:
            # before the switch was armed only the folder of the state script was made
            try:
                self.remove_guest_dir()
            except Exception as e:      # noqa: BLE001
                self.data["errors"].append("%s could not be removed: %s" % (GUEST_DIR, e))

    def remove_guest_dir(self):
        """Remove GUEST_DIR only when this run made it, and (in the same command) only while no dead man's switch is
        registered: an armed switch of an earlier run keeps its script there. True when it was removed."""
        if self.guest is None or not self.created_dir:
            self.data["guest_dir"] = "kept: this run did not make it"
            return False
        out = self.guest.ps(remove_dir_script())[1].strip()
        self.data["guest_dir"] = out
        return out == "removed"

    def read_guest_questions(self):
        """The cheap guest reads that answer VM questions (QUESTIONS_PS); a failure is recorded, never raised."""
        # As a one-shot scheduled task (SYSTEM): three wevtutil runs of up to 60 s each outlast a WinRM read.
        try:
            images = probe_images((self.data.get("submit") or {}).get("body"))
            self.data["probe_images"] = images
            self.guest.push(QUESTIONS_SCRIPT, questions_script(images=images))
            self.guest.ps("Remove-Item -LiteralPath %s, %s -Force -ErrorAction SilentlyContinue"
                          % (ps_quote(QUESTIONS_OUT), ps_quote(QUESTIONS_OUT + ".tmp")))
            self.guest.ps_ok(oneshot_task_script(QUESTIONS_TASK, QUESTIONS_SCRIPT), "starting the guest reads")
            deadline = time.time() + 300
            out = ""
            while time.time() < deadline:
                time.sleep(3)
                code, out, _ = self.guest.ps("if (Test-Path -LiteralPath %s) { Get-Content -Raw -LiteralPath %s }"
                                             % (ps_quote(QUESTIONS_OUT), ps_quote(QUESTIONS_OUT)))
                if out.strip():
                    break
            if not out.strip():
                raise RuntimeError("no answer within 300 s")
            self.data["guest_questions"] = parse_ps_json(out)
        except Exception as e:      # noqa: BLE001 - answers, not checks
            self.data["guest_questions"] = {"errors": ["the guest reads failed: %s" % e]}
        finally:
            state = "unknown"
            try:
                self.guest.ps("Stop-ScheduledTask -TaskName %s -ErrorAction SilentlyContinue" % ps_quote(QUESTIONS_TASK))
                self.guest.ps("Unregister-ScheduledTask -TaskName %s -Confirm:$false -ErrorAction SilentlyContinue"
                              % ps_quote(QUESTIONS_TASK))
                state = self.guest.ps("if (Get-ScheduledTask -TaskName %s -ErrorAction SilentlyContinue) "
                                      "{ 'present' } else { 'gone' }" % ps_quote(QUESTIONS_TASK))[1].strip()
            except Exception as e:      # noqa: BLE001
                state = "unknown: %s" % e
            self.data["questions_task"] = state
            self.check("the guest-reads task is unregistered (%s)" % QUESTIONS_TASK, state == "gone", state)
        self.save("guest-questions.json", self.data["guest_questions"])

    def finish(self):
        """The clean end: repair what is left (unless --no-repair), then remove the switch and its folder."""
        if self.guest is None or not self.changed:
            return
        try:
            final = self.state("final")
            left = leftovers(final)
            if (left["fake"] or left["rules"] or left["cas"] or left["adapter_static_with_our_dns"]
                    or left["proxy"]) and not self.args.no_repair:
                self.run_deadman_now("something of a session was still on the guest at the end: %s" % left)
                self.data["after_repair"] = self.state("after-repair")
            self.guest.ps("Unregister-ScheduledTask -TaskName %s -Confirm:$false -ErrorAction SilentlyContinue"
                          % ps_quote(DEADMAN_TASK))
            code, out, _ = self.guest.ps("if (Get-ScheduledTask -TaskName %s -ErrorAction SilentlyContinue) "
                                         "{ 'present' } else { 'gone' }" % ps_quote(DEADMAN_TASK))
            gone = out.strip() == "gone"
            self.check("the dead man's switch is unregistered at the clean end", gone, out.strip())
            if gone:                    # its script stays while it is armed
                self.remove_guest_dir()
        except Exception as e:      # noqa: BLE001
            self.data["errors"].append("the clean end failed: %s" % e)
            print("[!] the clean end failed (%s); the dead man's switch stays armed" % e)

    def run(self):
        ok = False
        try:
            if not self.preflight():
                if self.guest is not None:      # only the folder of the state script was made: it goes again
                    self.remove_guest_dir()
                print("[!] preflight failed: nothing was changed on the guest")
                return False
            self.arm_deadman()
            self.isolated_run()
            self.phase("e. AFTER the session")
            self.after("AFTER the session", "after_session")
            self.read_guest_questions()
            if self.args.skip_abort:
                print("[*] --skip-abort: no forced abort")
            else:
                self.forced_abort()
            ok = True
        except BaseException as e:      # noqa: BLE001 - Ctrl-C too: the guest must be put back
            why = "%s: %s" % (type(e).__name__, e)
            print("[!] %s" % why)
            traceback.print_exc()
            self.check("the run completed without an exception", False, why)
            self.emergency(why)
        finally:
            if ok:
                self.finish()
            if self.monitor is not None:
                passed, summary = self.monitor.finish()
                self.data["monitor"] = summary
                self.check("9000 and 5985 reachable throughout (no unexpected outage > %g s)" % MAX_OUTAGE_S,
                           passed, {p: s["longest_unexpected_s"] for p, s in summary.items()})
            self.phase("g. VM questions")
            try:
                self.data["vm_questions"] = answer_questions(self.data)
            except Exception as e:      # noqa: BLE001 - run.json is written whatever the answers do
                self.data["vm_questions"] = []
                self.data["errors"].append("the VM questions could not be answered: %s: %s"
                                           % (type(e).__name__, e))
                traceback.print_exc()
            for q in self.data["vm_questions"]:
                print("%-12s %s: %s" % (q["status"], q["question"], _short(q["value"], 300)))
            self.data["checks"] = self.checks.items
            self.data["passed"] = self.checks.all_mandatory_passed() and ok
            self.data["finished"] = time.time()
            path = self.save("run.json", self.data)
            self.data["skipped"] = self.checks.skipped
            verdict = "FAIL" if not self.data["passed"] else ("SKIP" if self.checks.skipped else "PASS")
            print("\n%s - %d check(s), %d failed, %d skipped; the run is in %s"
                  % (verdict, len(self.checks.items),
                     sum(1 for i in self.checks.items if not i["ok"] and i["mandatory"]), len(self.checks.skipped),
                     path))
            for item in self.checks.skipped:
                print("  skipped: %s: %s" % (item["name"], _short(item["reason"], 300)))
        return self.data["passed"]


def dry_run(args):
    """Build the probe and render every guest script into the run folder; nothing is contacted."""
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    out = os.path.abspath(args.out or os.path.join(DEFAULT_OUT, stamp + "-dry"))
    os.makedirs(out, exist_ok=True)
    checks = Checks()
    problems = probe_source_problems(open(os.path.join(PROBE_DIR, "main.go"), encoding="utf-8").read())
    checks.add("the probe source calls nothing that writes or persists", not problems, problems or "none")
    goarch = args.goarch or "arm64"
    try:
        exe = build_probe(out, goarch)
        checks.add("the probe builds (go vet, go build windows/%s)" % goarch, True, exe)
    except Exception as e:      # noqa: BLE001
        checks.add("the probe builds (go vet, go build windows/%s)" % goarch, False, str(e))
    scripts = {"state.ps1": STATE_PS, "deadman.ps1": deadman_script(7, True), "register.ps1": register_script(),
               "guest-dir.ps1": guest_dir_script(), "questions.ps1": questions_script(),
               "remove-dir.ps1": remove_dir_script(),
               "questions-task.ps1": oneshot_task_script(QUESTIONS_TASK, QUESTIONS_SCRIPT)}
    for name, text in scripts.items():
        with open(os.path.join(out, name), "w", encoding="ascii") as f:
            f.write(text)
    checks.add("the guest scripts were rendered", True, sorted(scripts))
    with open(os.path.join(out, "run.json"), "w", encoding="utf-8") as f:
        json.dump({"dry_run": True, "checks": checks.items}, f, indent=2)
    print("dry run in %s" % out)
    return checks.all_mandatory_passed()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--vm-ip", default="192.168.64.4")
    ap.add_argument("--vm-user", default="vagrant")
    ap.add_argument("--vm-pass", default="vagrant")
    ap.add_argument("--out", help="the run folder (default .superpowers/smoke/phase2/<UTC time>)")
    ap.add_argument("--goarch", choices=["arm64", "amd64"], help="default: the guest's")
    ap.add_argument("--session-bound", type=int, default=SESSION_BOUND_S,
                    help="seconds before the session is stopped by the operator route (default %(default)s)")
    ap.add_argument("--deadman-minutes", type=int, default=DEADMAN_MINUTES)
    ap.add_argument("--skip-abort", action="store_true", help="no forced abort")
    ap.add_argument("--no-repair", action="store_true",
                    help="leave what a session left at the end for inspection (the dead man's switch is removed)")
    ap.add_argument("--dry-run", action="store_true", help="build the probe and render the scripts only")
    args = ap.parse_args(argv)
    if args.dry_run:
        return 0 if dry_run(args) else 1
    return 0 if SmokeRun(args).run() else 1


if __name__ == "__main__":
    sys.exit(main())
