# Troubleshooting

Where to look when a service is down, the UI stays blank or a detection never
arrives — and which file lives where.

## Check service status

```bash
# macOS / Linux
make services
```

```powershell
.\make.ps1 services
```

Expected output:

```text
  SERVICE               STATE
  -------               -----
  DetonationChamberUI   Running
  Rustinel              Running
  DetonatorAgent        Running
  LitterBox             Running
  Fibratus              Running
  theZoo-WebUI          Running
  Sysmon                Running
```

## Services not starting

```powershell
# SSH/RDP into the VM
vagrant ssh  # or: vagrant rdp

# Check and restart services
Get-ScheduledTask -TaskName DetonationChamberUI | Start-ScheduledTask
Get-ScheduledTask -TaskName Rustinel | Start-ScheduledTask
Get-ScheduledTask -TaskName DetonatorAgent | Start-ScheduledTask
Get-ScheduledTask -TaskName LitterBox | Start-ScheduledTask

# View logs
Get-Content C:\tools\logs\DetonatorAgent.log -Tail 50
Get-Content C:\tools\logs\DetonationChamberUI.log -Tail 50
```

## Port forwarding not working (Hyper-V)

Hyper-V uses a virtual switch. Connect directly via the VM's IP:

```powershell
# Find VM IP
.\make.ps1 status
# Or: vagrant ssh -c "ipconfig"

# Override in make.ps1
.\make.ps1 status -VMIp 172.17.x.x
```

## Web UI not loading

```bash
# Check if Flask is running
make status  # or: .\make.ps1 status

# Restart it
make restart  # or: .\make.ps1 restart

# View logs
make logs  # or: .\make.ps1 logs
```

## Web UI answers 403 "Host not allowed" or "Cross-site request rejected"

The UI only accepts IP addresses and `localhost` in the `Host` header (DNS
rebinding protection). Open it by IP, or add the name you use to
`TDC_ALLOWED_HOSTS`. "Cross-site request rejected" means a POST came from a
page on another origin, e.g. a bookmarklet or a tool running in the browser;
send it without an `Origin` header (curl, scripts) or from the UI itself.

## Rustinel not detecting events

```powershell
# Inside the VM:
Get-Process rustinel
Get-Content C:\tools\rustinel\logs\rustinel.log.* | Select-Object -Last 20
logman query -ets | findstr rustinel

# Restart if stale
logman stop rustinel-etw-trace -ets 2>$null
Start-ScheduledTask -TaskName "Rustinel"
```

## macOS: QEMU won't start

```bash
qemu-system-aarch64 --accel help  # Should show: hvf
ls /opt/homebrew/share/qemu/edk2-aarch64-code.fd
vagrant plugin list | grep qemu
```

## Linux: VirtualBox won't start

```bash
VBoxManage --version            # 7.x; a warning above it says vboxdrv is missing
lsmod | grep vboxdrv            # empty: the module is not loaded
sudo modprobe vboxdrv           # "Key was rejected by service": Secure Boot
sudo dkms autoinstall           # rebuild it after a kernel update (headers installed?)
make prerequisites              # names what is missing and the command for it
```

- **Secure Boot** refuses an unsigned `vboxdrv`: sign the module (dkms with a MOK
  key) or switch Secure Boot off.
- **`VERR_VMX_IN_VMX_ROOT_MODE`** when the VM starts: KVM holds VT-x. VirtualBox
  7.2.2 and newer share it on kernel 6.16 and newer; on an older pair, boot with
  `kvm.enable_virt_at_load=0` or `sudo modprobe -r kvm_intel kvm_amd`.
- **"The forwarded port to 9000 is already in use on the host"**: something else
  listens there. The forwards are not moved to a free port on purpose — a moved
  port would make `make open` point at nothing. Stop the other service, or change
  the `host:` of that forward in `Vagrantfile`.
- **`vagrant rdp`** connects to `127.0.0.1:53389`, the forward of the guest's 3389.
  Every forward binds on the loopback only, so the Web UI is not on the LAN; the
  box's own RDP forward, which would bind on every interface, is switched off.
  "No RDP client" on Arch: Vagrant looks for `xfreerdp` or `rdesktop`, and
  `freerdp` 3 installs `xfreerdp3` — link it, or run
  `xfreerdp3 /v:127.0.0.1:53389 /u:vagrant /p:vagrant`.

## SYSCALLS tab shows no baseline

The notice over the map names the view. *No baseline for build …* means none has
been extracted for this Windows build yet (the web UI starts one in the
background, a few seconds; `C:\tools\ntsleuth\baseline\` holds the files) or
NTSleuth is not installed (`python3 scripts/deploy-utm.py --install
install-ntsleuth.ps1`, or the update button of [Tool updates](updates.md)).
*Not distinguishable on this host* is not a fault: the x64 baseline was
discarded on purpose, see [Live memory](memory.md#when-the-tab-says-it-cannot-measure).

## SYSCALLS GRAPH says there is no binary graph

GRAPH draws from `C:\tools\ntsleuth\baseline\binary-graph-<build>-<arch>.json`
(how it is made: [Configuration](configuration.md#the-binary-graph-cache)). The GRAPH button is always
on; where the graph is missing, the query and the figures answer with a
sentence in place of a picture, and the sentence says which of these it is:

| The tab says | What it means | What to do |
|---|---|---|
| *There is no binary graph for build … yet. It is being built in the background; that takes a minute or two.* | There is no file of this build and architecture, which includes the one a Windows update leaves behind under the old build number. The web UI started the build when you asked. | Wait (measured at 78 seconds over the 3,999 files of build `26200.9974` on the chamber VM; a slower machine takes longer, and the build is given 30 minutes) and press QUERY or RELOAD again. |
| *The binary graph … cannot be used (other build / other architecture / unknown format / malformed: …).* | A file of the right name that holds another build or architecture, a format this web UI does not know, or something that is not a graph (a power loss can leave a zero-filled file). It is built again in the background. | Wait, and ask again. |
| *The last build failed at …: <reason>. It is tried again from … on.* | The background build failed (for instance a timeout of 30 minutes, or a disk fault). A failed build is tried again after ten minutes. | Read the reason; ask again after the time it names. |
| *Building it failed 3 attempts in a row … It is not built again by itself: rebuild it by hand with scripts\build-binary-graph.ps1 -Force* | The web UI gave up: a failure that three builds in a row did not cure is not cured by a fourth, and each one reads all of System32 at the cost of CPU. | Rebuild it by hand, as Administrator: `C:\tdc\scripts\build-binary-graph.ps1 -Force`. The tab takes the new graph without a restart. |
| *Tool updates are running: no graph is built while they are.* | An update that swaps files in System32 or the web UI's Python under a build is the opposite of help. | Ask again when the update has ended. |
| *The binary graph … cannot be opened right now; it is read again on the next request.* | Another program, usually a scanner, holds the file without sharing it. Nothing is rebuilt. | Ask again. |

The script exits 0 even when it built nothing, so a provisioning that looks
clean can still have no graph: its yellow `[!]` lines name the reason, such as
*the web UI's Python is not there* (`install-webui.ps1` has not run) or *the
build of this system cannot be read from the registry*. The cache is built by the
web UI's own Python (`binary_graph.py`) and its command line is `--out <directory>
--build <build> --arch <arch>`; `--check` says whether a cache loads.

Two things that are not faults: an answer with **a table cut short**
(`partial`) is a binary whose import, delay-load or export table the reader had
to stop in, and the exploration view and the figures say the counts it affects are lower bounds, where the other answers say they are not certain; and
**files skipped** are PE files that could not be read, listed under the figure
*skipped*.

## The Sysmon log is full of wevtutil, sc and tasklist

Those are the web UI's own status checks and log reads. Measured on
2026-12-14, the newest 4000 Sysmon events reached back just under four hours;
3786 of them were ProcessCreate, and the web UI had started 3564 of those
itself, which pushed a sample's events out of the window the Graph tab reads.
`scripts/install-sysmon.ps1` leaves them out of ProcessCreate (EID 1), and only
them: a rule matches only when the parent is the web UI's Python
(`C:\Python312\python.exe`, command line `"C:\Python312\python.exe" app.py `),
the image is `wevtutil.exe`, `sc.exe` or `tasklist.exe` in `System32`, and the
command line begins with a read-only query (`wevtutil qe`, `gli`, `gl`,
`sc query`, `tasklist /FI`, `tasklist /fo`). It never hides log clearing
(`wevtutil cl`), service changes (`sc stop`, `sc delete`, `sc config`),
PowerShell, or any of these tools started by any other parent. The rule knows
the web UI only by that parent, so a sample that starts
`C:\Python312\python.exe app.py` with an `app.py` of its own has that python's
read-only queries hidden as well; the start of that python stays in the
sample's tree, and so does everything else it starts.
A VM provisioned before the exclusion gets it without reinstalling Sysmon:
`make sysmon-config` (`.\make.ps1 sysmon-config` on Windows) runs
`install-sysmon.ps1 -ConfigOnly` in the running VM, which rewrites the config
in place and applies it with `sysmon -c`.

## Local install fails

```bash
# Verify Python version (needs 3.10+)
python3 --version

# If venv creation fails, try:
make uninstall  # or: .\make.ps1 uninstall
make install    # or: .\make.ps1 install
```

## A network session left the machine changed

While an isolated [network session](web-ui.md#fake-internet-the-isolated-session)
runs, the VM is changed on purpose, and put back at its end (STOP, the quiet end
or the 30 min cap):

- **The adapter is configured statically for the duration of a session.** Adding
  an address to a DHCP adapter switches DHCP off and the leased address goes with
  it (measured), so a session reads the adapter first, sets the same address
  statically, and only then adds anything. The adapter's DNS points at TDC's own
  server on the loopback. At the end the original addressing is restored (DHCP
  switched on again and the lease renewed, or the static address and DNS it had).
  The original is written down in `C:\ProgramData\TDC\network\session_adapter.json`
  before anything is changed (outside the web UI's folder, which a redeploy
  deletes). The adapter is the one of the IPv4 default route (`0.0.0.0/0`) with
  the lowest metric; without a default route a start is refused and says so.
- **198.18.0.0/15 addresses** (one per faked name, `skipassource`) on the
  adapter, and **one firewall rule**, `TDC-NET-ISOLATE`, that blocks outbound
  traffic to everything else. A new connection to the web UI or WinRM works
  during the session; a request that is open while the rule is written or the
  adapter is switched (measured: the start, the stop and a submission that
  started a session never got their answer) does not, so the start and the stop
  run in the background and answer 202 at once. A new connection out of the VM
  does not work.
- **The audit of Filtering Platform Connection**
  (`{0CCE9226-69AE-11D9-BED3-505054503030}`): failure auditing is switched on so
  that the connections the rule blocks are logged (Security event 5157). The
  setting it had is written into `session_adapter.json` before it is changed and
  put back at the end; `auditpol /get /subcategory:{0CCE9226-69AE-11D9-BED3-505054503030}`
  shows it.
- **The system proxy** (WinINet and WinHTTP, machine-wide): programs that follow
  it reach the fake internet's proxy on `127.0.0.1:8899` instead of resolving a
  name, and it bypasses only `<local>`, `localhost`, `127.0.0.1` and `[::1]`.
  WinINet is made machine-wide by the policy value `ProxySettingsPerUser` = 0
  under `HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings`
  ("Make proxy settings per-machine"), with `ProxyEnable`, `ProxyServer` and
  `ProxyOverride` under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings`
  and `DefaultConnectionSettings`/`SavedLegacySettings` under its `Connections`;
  WinHTTP by `netsh winhttp set proxy`, whose value `WinHttpSettings` (same
  `Connections` key) is copied to the 32-bit view. Each of these values, in the
  64-bit and the 32-bit (`WOW6432Node`) view, is read before anything changes and
  written into `session_adapter.json` (`proxy`, and `proxy_restored` false just
  before the set), and given back byte for byte at the end (a value that was
  not there is removed again, a key the session made is removed once empty). The
  proxy is set only once its listener listens; one that could not be read, bound
  or set is left as it was, and the report is `incomplete` with the reason.
- **The session CA** in the machine's *Root* store, noted by thumbprint in
  `C:\ProgramData\TDC\network\session_ca.json` before it goes in.

**A session that was aborted** (the web UI was killed, the VM rebooted, a stop that
reported `failed` steps) can leave any of these. The web UI takes them back
when it starts (in the background; a session start meanwhile is refused with
409 until it is done), and the next start of a session cleans up first as well: the
rule and the leftover addresses are removed, the original addressing is taken
from the note, the audit setting and the system proxy the note recorded are put back, and the CA the note names is removed. `GET /api/network/session`
says in `recovery` what the start of the web UI took back and which step failed,
and in `last` what the end of the last session could not do (`failed`). A note
that cannot be read leaves the adapter as it is (it is named in
`recovery.failed`, and a session start refuses until it is fixed). So does a
note that someone other than SYSTEM or Administrators owns or may write, or one
in a folder (`C:\ProgramData\TDC\network` or `C:\ProgramData\TDC`) someone
else owns: ProgramData lets any user create files, and a planted note would have
its own DNS restored or a trusted root of its choosing deleted. Both folders are
made with an access list of SYSTEM and Administrators only (by the deploy and
before the first note is written); a folder of TDC's own whose list lets others
write is set back, a folder someone else made first is refused — delete it in an
elevated PowerShell and redeploy. A link (a junction or symbolic link) in place of
either folder or of a note is refused and never followed; the deploy removes such a
link as a link (never what it points at), removes a folder someone else owns with
`rmdir /s /q` after showing the raw text of any note in it (an adapter note with
`"cleaned": false` means that adapter may still be static), and when it could not
secure the folders it says so in a warning at its end but installs and starts the
web UI as usual (network sessions stay refused until the folders are secure). A
planted folder whose access list denies even Administrators cannot be removed so;
empty it without changing any access list and without following a junction in it
(one to `C:\Windows` would otherwise take system files along), in an elevated
prompt: `mkdir %TEMP%\tdc-empty`, `robocopy %TEMP%\tdc-empty C:\ProgramData\TDC
/MIR /B /XJ` (`/B`: backup rights, past the access list; `/XJ`: junctions are
skipped), `rmdir /s /q C:\ProgramData\TDC`, `rmdir %TEMP%\tdc-empty`, and redeploy. Should `rmdir /s /q` still
answer "Access is denied", remove the emptied folders one by one without `/s`, innermost first:
`rmdir C:\ProgramData\TDC\network`, then `rmdir C:\ProgramData\TDC` (without `/s` `rmdir` removes only an
empty folder and follows nothing). A note that changes while it is
checked is refused as well, and so is a note that others could write before TDC
set its folder's access list back (the folder is then left as found, and the
CA note beside it is still read: only TDC session CAs are ever removed). A noted thumbprint whose certificate is not a
TDC session CA is never removed from the store; it is named and dropped from the
note. So the
simplest fix is to restart the web UI, or to start a session and stop it. A
redeploy (`scripts/install-webui.ps1`) asks the running session to stop before
it stops the web UI. By
hand, in an elevated PowerShell on the VM:

```powershell
Remove-NetFirewallRule -Name TDC-NET-ISOLATE                    # the isolation rule
Get-NetIPAddress -InterfaceIndex <if> | ? IPAddress -like '198.18.*' | Remove-NetIPAddress -Confirm:$false
netsh interface ipv4 set address name=<if> source=dhcp          # the adapter was on DHCP before
netsh interface ipv4 set dnsservers name=<if> source=dhcp       # and its DNS came from DHCP
ipconfig /renew
Get-ChildItem Cert:\LocalMachine\Root | ? Subject -like '*TDC fake internet*'   # the session CA, with its thumbprint
certutil -delstore Root <thumbprint>
```

The system proxy, when it still points at `127.0.0.1:8899` (`(Get-ItemProperty
'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings').ProxyServer`):
the values it had before are the `proxy` of `session_adapter.json` (`type` null
means the value was not there; binary values are hex). On a VM that had no
machine-wide proxy, which is the usual case:

```powershell
$is = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings'
foreach ($root in 'HKLM:\SOFTWARE', 'HKLM:\SOFTWARE\WOW6432Node') {
    $k = $root + $is.Substring(8)
    Remove-ItemProperty -Path $k -Name ProxyEnable, ProxyServer, ProxyOverride -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path "$k\Connections" -Name DefaultConnectionSettings, SavedLegacySettings -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path ($root + '\Policies\Microsoft\Windows\CurrentVersion\Internet Settings') `
        -Name ProxySettingsPerUser -ErrorAction SilentlyContinue
}
netsh winhttp reset proxy                                      # WinHTTP direct (the 64-bit view)
C:\Windows\SysWOW64\netsh.exe winhttp reset proxy               # and the 32-bit one
```

Where the note holds a value that was there (`type` not null), write that value
back instead of removing it (`Set-ItemProperty -Type Binary -Value ([byte[]]...)`
for the hex ones). Programs read the proxy when they start: restart one that ran
during the session.

An adapter that had a static address before has it in `session_adapter.json`:
set it back with `netsh interface ipv4 set address name=<if> source=static
address=<ip> mask=<mask> gateway=<gw>` and its DNS with `set dnsservers`. If the
VM has no network at all, do that from the console (RDP and WinRM need the
address).

Once the adapter, the audit setting and the proxy are back by hand, delete
`C:\ProgramData\TDC\network\session_adapter.json`: a note not marked cleaned
is the record of a session that died, and the next start would put the adapter
back to what it holds. A `session_ca.json` that is empty or cannot be read
refuses the start (500, its path in the error) rather than being read as "no
CA": look for a TDC session CA in the store (the `Get-ChildItem` above), delete
any with `certutil -delstore Root <thumbprint>`, then delete the note.

**The isolation can be removed by the sample.** The rule is the guest's own
firewall, and a sample with administrator rights can delete it (or switch the
firewall profile off). That is an accepted weakness, not a fault: the run goes on
with the real internet in reach, the session sees at the end that the rule is
gone, and the report is marked `incomplete` with the reason. Treat what it
holds after that point as a lower bound. For a hard isolation use the
hypervisor's (QEMU `restrict=on`, a private Hyper-V switch), set at boot.

**A stop or an extension from inside the guest.** The session routes have no
login, and the rule lets the loopback through, so a program in the VM without
admin rights can stop or extend the session (`DELETE /api/network/session`).
It is carried out, but a stop from the loopback, the guest's own address or
`198.18.0.0/15` ends the session as `guest` (not `operator`), the log and the
report's `session.controls` name the address, and the report is `incomplete`
("possibly by the sample"). An operator at the VM's own console gets the same
marking; stop from the host's browser to avoid it.

**The sample's processes at the end.** Before the stop gives the network back
it ends the sample's processes (the agent's pid for it and its tree's), never
TDC's own, Windows' own (by the exact folder its program is in) or one the sample
only injected into; the report lists them in `session.sample_processes`. Every
one left running makes the report `incomplete` ("may still run, now with the
real network"); one that could not be ended is also the failed step `sample`. End it by hand (`Stop-Process -Id <pid> -Force`) or revert the VM.

**The FIREWALL tab beside a session.** A session is refused (409, nothing
changed) while the FIREWALL tab's ISOLATED (`DefaultOutboundAction Block`) or
CUT (the catch-all rule `TDC-FW-ISO-cut`) is on, in any stage but open; the
answer says to switch ISOLATED/CUT off first. A `DefaultOutboundAction Block`
set outside TDC refuses it too, and so does a cut rule or a profile that
cannot be read (after a restart the cut rule is read once, as a rule left
without its marker must still count). The other way round, the tab's
ISOLATED or CUT press is refused (409) while a session is starting, running,
stopping or recovering; leaving ISOLATED always works. Measured on the VM: under
ISOLATED the sample does not reach the fake servers on this machine's own
`198.18` addresses (only loopback), and the stop gives the adapter back to DHCP
while DHCP is blocked, so the VM fell to `169.254` and lost its network. Should
outbound be blocked all the same when the adapter goes back to DHCP, the
take-back still restores the addressing, the report's `note` and
`session.cleanup.warnings` (or the recovery's `warnings` and its `adapter`
step) say "DHCP may fail while outbound is blocked", and the web UI's log has a
`WARNING`. Then switch the block off (LEAVE ISOLATED, or
`scripts/tdc-unisolate.ps1`) and run `ipconfig /renew`. Outbound found blocked
during a session or at its stop (ISOLATED or CUT switched on outside TDC, or a
`DefaultOutboundAction Block` set otherwise) makes the report `incomplete`:
"outbound was blocked during the session; the sample may not have reached the
fake servers", with `session.outbound_blocked` saying by what and when. While a session is
under way the tab does not ask about, and does not block the loader of, a
download from `198.18.0.0/15`: that is the session's own server answering.
Each one skipped is listed in `session.firewall.ask_skipped`, named in the
report's `note` and written to LOGS as `/internal/firewall/skip`. A download
from any other address is asked about as before.

## How to run the Phase 2 smoke test

`scripts/smoke-phase2.py` checks the fake internet on the VM end to end, with a
harmless test program instead of a sample. It runs on the host (Python 3.9 with
`pywinrm`, as `scripts/deploy-utm.py`, and Go to build the program) and deploys
nothing: run `make deploy` first.

```bash
python3 scripts/smoke-phase2.py                    # the whole run against 192.168.64.4
python3 scripts/smoke-phase2.py --skip-abort       # without the forced abort
python3 scripts/smoke-phase2.py --dry-run          # build the probe, render the guest scripts, touch nothing
python3 scripts/smoke-phase2.py --vm-ip <vm> --vm-user <user> --vm-pass <pass> --out <folder>
```

The test program (`scripts/smoke/phase2-probe/main.go`) is built for Windows and
the VM's architecture at each run. It looks up a few names, makes an HTTP GET, an
HTTPS GET and a small HTTPS POST with Go's default certificate check (so the
session CA has to be trusted), connects once to `203.0.113.7:443` without DNS,
makes three GETs 5 s apart and exits. It writes no file and starts nothing.

The script:

1. reads the guest's state before: the adapter of the default route, DHCP, its
   addresses, DNS and lease, any 198.18 address, `TDC-NET-ISOLATE*` rules and
   TDC session CAs. It refuses to start while a session runs or something of one
   is left.
2. registers a dead man's switch: the scheduled task `TDC-Smoke-DeadMan`
   (SYSTEM), with its script in `C:\ProgramData\TDC-smoke`. It fires after 45
   min and takes back what a session left. It puts the adapter back on DHCP only
   if the adapter was on DHCP before and is now static with DNS 127.0.0.1, and
   gives the system proxy the registry values read before only while it still
   points at `127.0.0.1:8899`.
3. checks ports 9000 and 5985 every second for the whole run. An outage of more
   than 3 s fails, except for the web UI while the run has killed it itself.
4. submits the program through `/api/submit` with netmode `isolated` (it answers
   202 at once), follows `GET /api/network/session` until the submission is
   done, and waits for the session to end. After 240 s (`--session-bound`) it stops the session
   itself (a 202 too; the stop's length is measured to the idle status). A
   WinRM call that fails on its connection is tried once more. It then checks the report for `dns`, `http` and `tls` events, for the
   decrypted HTTPS requests and for the hard-coded address (mandatory once the
   WFP audit was read). It also compares the audit setting of Filtering Platform
   Connection and the system proxy's registry values (both views) before and
   after. While the session runs it asks once through WinINet's settings
   (`Invoke-WebRequest http://proxy-check.smoke-probe.example/`) and once through
   WinHTTP's (`WinHttp.WinHttpRequest.5.1` to `winhttp-check.smoke-probe.example`),
   over WinRM, and the report's proxy summary must name both: the probe cannot do
   it, because Go's standard library reads no WinINet setting and reaching WinINet
   from Go needs `syscall` and `unsafe`, which the probe may not use. It fetches
   `capture.pcap`, `events.json`, `report.json` and `session.log`, and reads the
   capture with `net_analyze.analyze_pcap` on the host.
5. compares the state after the session with the state before.
6. starts a second session and kills the web UI in the middle of it. It records
   what is left, restarts the web UI with `scripts/deploy-utm.py --action
   restart`, waits for `recovery.ran` and compares the state again.
7. answers the VM questions it measured, and says NOT MEASURED, with the reason,
   for the others.

Every check prints PASS or FAIL with the measured value. The whole run is
written to `.superpowers/smoke/phase2/<UTC time>/run.json` (git-ignored), next
to the fetched artifacts. The exit code is 0 only if every mandatory check
passed. After an exception, the script stops its session and runs the dead man's
switch at once. Anything of a session still on the guest at the end is taken
back the same way (`--no-repair` leaves it there for inspection). If the script
loses the VM, the switch fires by itself. To disarm a switch that was left
behind, in an elevated PowerShell on the VM:
`Unregister-ScheduledTask -TaskName TDC-Smoke-DeadMan -Confirm:$false`.

## File Structure

```text
transportable-detonation-chamber/
├── Makefile                        # Build system (macOS/Linux)
├── make.ps1                        # Build system (Windows PowerShell)
├── Vagrantfile                     # VM definition (Hyper-V)
├── Vagrantfile.utm                 # VM definition (QEMU/UTM, Apple Silicon)
├── README.md
├── tdc-logo.png
│
├── static/                         # Screenshots for the README and this guide
│
├── docs/                           # This guide, one page per topic
│
├── mcp/
│   ├── server.py                  # MCP server, talks to the web UI API
│   └── requirements.txt           # mcp, httpx  (make mcp-setup)
├── .mcp.json                      # Registers the MCP server for Claude Code
│
├── tests/                          # Unit tests (make unit-test), run by GitHub Actions
│   ├── samples/pipesim.c          # Harmless named-pipe test sample (build with zig cc)
│   └── fake_rizin.py              # Stands in for rizin's pipe mode in the RIZIN tests
│
├── webui/                          # Unified Web UI
│   ├── app.py                     # Flask backend (APIs, proxying, PE/ELF analysis)
│   ├── memory_evidence.py         # Tool-independent scoring of memory findings
│   ├── minidump_analysis.py       # Offline analysis of exit-time minidumps
│   ├── memory_results/            # Persisted live-memory results (git-ignored)
│   ├── pipe_analysis.py           # Pipe attribution, flags, evidence and baseline keys
│   ├── pipe_signatures.json       # Named-pipe catalog (C2 defaults, tools, APT pipes)
│   ├── pipe_proxy.py              # Interception engine (sessions, hold queue, recording)
│   ├── pipe_backends.py           # Win32 (ctypes) and in-memory fake pipe backends
│   ├── pipe_sessions/             # Ended interception recordings (git-ignored)
│   ├── syscall_baseline.py        # SYSCALLS tab: NTSleuth baseline (syscall numbers, RVAs, stubs) and its catalog
│   ├── syscall_scan.py            # SYSCALLS tab: a process's live stubs read (read-only) and measured against the baseline
│   ├── syscall_rules.py           # SYSCALLS tab: YARA rules and signature entries drafted from a stub or a deviation, applied on request
│   ├── syscall_signatures.json    # Syscall hook and patch patterns (inline hooks, neutralised stubs), per view
│   ├── win32_to_nt.py             # SYSCALLS tab: the curated Win32 to Nt table that turns a carried stub into a proven bypass
│   ├── binary_graph.py            # SYSCALLS tab: the import, export and forwarder tables of the System32 binaries
│   ├── binary_graph_query.py      # SYSCALLS tab: the questions asked of that graph, as nodes and edges cut at 400
│   ├── log_search.py              # LOGS tab: SPL-like search language (parser, evaluator, pipes)
│   ├── log_store.py               # LOGS tab: event ring buffer, source parsers, incremental collector
│   ├── logs/                      # Persisted access and MCP logs, JSONL (git-ignored)
│   ├── dashboards.py              # LOGS tab: the dashboards of your own and their tiles
│   ├── dashboards.json            # Saved dashboards and tiles (git-ignored)
│   ├── run_trees.py               # Graph tab: a detonated sample's process tree and its Sysmon events, saved per submission
│   ├── run_results/               # Saved run trees, <submission id>.json (git-ignored)
│   ├── win_procs.py               # Service and process checks through the Windows API, without sc.exe or tasklist.exe
│   ├── ppl_kd.py                  # The kd commands of a PPL grant and the reading of their answers
│   ├── ppl_helper.py              # The raised helper of the inside view: answers its questions about one protected process as JSON lines
│   ├── rizin_sessions.py          # RIZIN tab: rizin processes, console allowlist, analysis steps, projects
│   ├── rizin_emulation.py         # RIZIN tab: the emulation's pure logic (registers, stack words, hints)
│   ├── rizin_projects/            # Renames, comments, breakpoints and hand patches per file, <sha256>.rzdb (git-ignored)
│   ├── tool_updates.py            # Tool Updates: tool catalog and update checks
│   ├── firewall.py                # FIREWALL tab: bundling and tagging of connections (pure, no I/O)
│   ├── firewall_store.py          # FIREWALL tab: connection ring, collector, download findings, decisions, settings
│   ├── firewall_rules.py          # FIREWALL tab: TDC-FW-* rules, ISOLATED, kill (through firewall_rules.ps1)
│   ├── firewall_rules.ps1         # One firewall verb per call, values as -File parameters
│   ├── firewall_fetch.py          # FIREWALL tab: the guarded fetch of a stage-2 file
│   ├── geoip.py                   # Offline IP -> country / AS lookup
│   ├── net_analyze.py             # NETWORK tab: a pcap to one report (flows, parsers, decoding, behaviour, rules, evidence)
│   ├── net_flows.py               # NETWORK tab: a pcap read into flows and reassembled TCP streams
│   ├── net_events.py              # NETWORK tab: the network event schema
│   ├── net_divert.py              # Fake internet: one address per faked name, handed out on demand
│   ├── net_dns.py                 # NETWORK tab: DNS messages to dns events
│   ├── net_http.py                # NETWORK tab: HTTP streams to http, download, upload and websocket events
│   ├── net_tls.py                 # NETWORK tab: TLS handshakes to tls events, with JA3 and JA4
│   ├── net_mail_ftp.py            # NETWORK tab: FTP, SMTP, IMAP and POP3 control streams to events
│   ├── net_pcap.py                # Fake internet: the capture the fake servers write, and the context they are given
│   ├── net_raw.py                 # NETWORK tab: traffic no other parser could name, profiled into raw events
│   ├── net_resolve.py             # Fake internet: the DNS server, where a faked name gets its address
│   ├── net_answers.py             # Fake internet: the answers to IP, geolocation and bot-API lookups, one location per session
│   ├── net_servers.py             # Fake internet: the HTTP and HTTPS servers, DNS over HTTPS and WebSocket, and the ports bound in advance
│   ├── net_mail.py                # Fake internet: the SMTP, IMAP, POP3 and FTP servers, and the uploads kept in files\
│   ├── net_catchall.py            # Fake internet: the catch-all on every other port and its protocol profile, ports bound on demand, UDP
│   ├── net_session.py             # Fake internet: how long a session lasts: start budget, quiet end, extension by interval, hard cap, operator stop
│   ├── net_runner.py              # Fake internet: one session from start to report: the machine taken over and given back, the servers, the artifacts
│   ├── net_listen.py              # Fake internet: the sockets of a session: listeners, connection threads, UDP, FTP data, the polls and the reaper
│   ├── net_decode.py              # NETWORK tab: encoded values decoded when the result means something
│   ├── net_behavior.py            # NETWORK tab: beacons, retries and fanout over time
│   ├── net_rules.py               # NETWORK tab: YAML rules over network events (rules/network/default.yaml)
│   ├── net_evidence.py            # NETWORK tab: network findings in the shared evidence model
│   ├── net_baseline.py            # NETWORK tab: what a clean machine does on the wire
│   ├── net_ca.py                  # Fake internet: a CA for one session and a certificate per faked name
│   ├── net_system.py              # Fake internet: addresses, firewall rule, CA and TCP table behind one seam
│   ├── net_cut.py                 # Packet capture: one time window of a recording cut into a pcap of its own
│   ├── net_record.py              # Packet capture: one recording of every network card, its submissions' windows and its files
│   ├── driver_policy.py           # DRIVERS tab: Microsoft's Code Integrity policy XML read into deny rules (the vulnerable-driver blocklist)
│   ├── driver_catalog.py          # DRIVERS tab: the LOLDrivers catalog, and the blocked/allowed/unknown verdict against the deny rules
│   ├── driver_inventory.py        # DRIVERS tab: the drivers on the box from four sources, and whether a file is a driver at all
│   ├── driver_record.py           # DRIVERS tab: the driver record keyed by SHA-256 - digests, signer, catalog hit and blocklist verdict in one row
│   ├── edr_agents.py              # EDR HUNTING tab: an agent as a product - its parts found by name, checked by signature
│   ├── kd_session.py              # KERNEL views: the read-only allowlist of a local kd session, and the named kernel queries
│   ├── kd_probe.py                # KERNEL views: what the box measured about local kernel debugging, and the symbol state
│   ├── ppl_grant.py               # INSIDE: the MakeMePPL artifact contract, the grant sequence, and the raised helper reader
│   ├── edr_system.py              # EDR HUNTING tab: processes with their protection level, services and minifilters, read without a driver
│   ├── driver_static.py           # DRIVERS tab: a driver's imports and strings read into findings, and its signature chain
│   ├── driver_code.py             # DRIVERS tab: DriverEntry, the IOCTL handler and its codes, read from a rizin session's answers
│   ├── driver_posture.py          # DRIVERS tab: the six posture switches in their two groups, and which stance the box stands in
│   ├── data/                      # Offline geo index (iptoasn.com, CC0) and country centroids; `make geoip` refreshes it
│   ├── memory_baseline.json       # Host memory baseline (git-ignored)
│   ├── dev_server.py              # Dev server with live-reload
│   ├── requirements.txt           # Python deps (flask, requests, watchdog, pefile)
│   ├── templates/
│   │   └── index.html             # SPA with all tabs + Help modal
│   └── static/
│       ├── css/style.css          # Base styles and the Telemetry palette (every colour a variable in :root)
│       ├── css/theme-layout.css   # Window layout and controls, shared by both themes ([data-theme])
│       ├── css/theme-cyberpunk.css # Cyberpunk palette, scoped to [data-theme="cyberpunk"]
│       ├── js/app.js              # Frontend logic (single file, no build step)
│       ├── data/world.json        # Land mask of the FIREWALL map (Natural Earth 110m, public domain)
│       └── icon.png               # Logo
│
├── config/
│   ├── rustinel-config.toml       # Rustinel config (sigma/yara/ioc paths)
│   ├── fibratus.yml               # Fibratus config (JSON eventlog output)
│   └── profiles_init.yaml         # Detonator target profiles
│
├── rules/                          # Detection rules (copied to VM)
│
├── scripts/                        # Provisioning scripts
│   ├── install-prerequisites.ps1  # .NET 8, Python 3.12, Git, 7-Zip
│   ├── install-sysmon.ps1         # Sysmon (ARM64-aware; PipeEvent in exclude mode, the web UI's own queries out of ProcessCreate, 512 MB log; -ConfigOnly for make sysmon-config)
│   ├── install-fibratus.ps1       # Fibratus v3.0.0
│   ├── install-rustinel.ps1       # Rustinel v1.1.1
│   ├── install-detection-rules.ps1 # Sigma + YARA rules
│   ├── install-detonator.ps1      # Detonator + DetonatorAgent
│   ├── install-litterbox.ps1      # LitterBox sandbox
│   ├── install-thezoo.ps1        # theZoo malware repository + WebUI
│   ├── install-hunt-sleeping-beacons.ps1 # Hunt-Sleeping-Beacons (VS Build Tools, x64 build)
│   ├── install-beaconeye.ps1     # BeaconEye (x64 release)
│   ├── install-aether.ps1        # Aether (prebuilt/ or Zig 0.16 build in the VM)
│   ├── install-process-dump.ps1  # Process Dump + clean-hash baseline (genquick)
│   ├── build-aether.sh           # Cross-compile Aether on the host into prebuilt/
│   ├── install-re-tools.ps1      # Detect It Easy, WinDbg, Ghidra
│   ├── install-rizin.ps1         # rizin 0.9.1 + rz-ghidra from Cutter's Windows package (pinned SHA-256)
│   ├── install-ntsleuth.ps1      # NTSleuth (SHA-256 checked) and the syscall baselines of this build, one per view
│   ├── install-webui.ps1         # Web UI deployment
│   ├── configure-logging.ps1     # PowerShell script block/module logging, Windows Firewall log, BITS log (LOGS, FIREWALL)
│   ├── tdc-unisolate.ps1         # The way out of ISOLATED without the web UI (run as Administrator)
│   ├── fetch-geoip.py            # `make geoip`: refresh webui/data from iptoasn.com (host, needs internet)
│   ├── build-worldmap.py         # Build webui/static/data/world.json from Natural Earth
│   ├── deploy-utm.py             # Push code to a UTM VM over WinRM, restart, run installers
│   ├── pipe-roundtrip-test.py    # Interception round trip on the VM (observe, edit, squat)
│   ├── smoke-phase2.py           # Phase 2 smoke test of the fake internet, run on the host
│   ├── smoke/phase2-probe/       # main.go: its harmless test program, built at run time (no binary committed)
│   ├── build-wiki.py             # Builds the offline wiki from docs/ (make docs)
│   ├── wiki/                     # The pinned Mermaid 10 bundle and its licence
│   └── configure-services.ps1    # Service registration (runs on every boot)
│
└── prebuilt/                       # Host-built binaries uploaded by provisioning (git-ignored)
```

## VM File Layout

```text
C:\DetonationChamberUI\                 Web UI (Flask)
C:\tools\rustinel\                      Rustinel ETW engine + rules
C:\Program Files\Fibratus\              Fibratus kernel tracer (Bin\fibratus.exe)
C:\DetonatorAgent\                      .NET 8 execution agent
C:\LitterBox\                           Analysis sandbox
C:\tools\ThreatCheck\                   AV signature scanner
C:\tools\DefenderCheck\                 Defender evasion tester
C:\tools\EMBER2024\                     EMBER2024 ML classifier (thrember venv + models)
C:\tools\capa\                          Mandiant capa (static capability detection)
C:\tools\Hunt-Sleeping-Beacons\         Sleeping beacon scanner (x64)
C:\tools\BeaconEye\                     Cobalt Strike config scanner (x64)
C:\tools\Aether\                        Memory forensics scanner + rules\
C:\tools\ProcessDump\                   pd64.exe + clean-hash database
C:\tools\zig\                           Zig 0.16 (only when Aether was built in the VM)
C:\dumps\                               Process Dump output; exit\ holds exit-time dumps
C:\dumps\network\                       Network artifacts; one folder per network session (<time>_<sha256-prefix>: capture.pcap, events.json, report.json, files\, session.log; newest 20)
C:\dumps\network\rec-<time>\            One folder per recording of the network cards (adapter.etl, adapter.pcapng, submission-<id>-<sha256[:16]>.pcap, recording.json; the newest 5, and no more than 24 GiB in all of them together - the five folders measured ran from 1.6 MB for a quiet 12.25 s to 105 MB for a loud minute through the button)
C:\tools\theZoo-WebUI\                  theZoo malware sample browser (:8888)
C:\tools\detection-rules\               Sigma + YARA + IOC rules
C:\ProgramData\chocolatey\lib\die\      Detect It Easy (DiE 3.21)
C:\ProgramData\chocolatey\lib\ghidra\   Ghidra 12.1.2
C:\tools\cutter\                        rizin 0.9.1 + rz-ghidra (Cutter's Windows package; only rizin runs)
C:\tools\ntsleuth\                      NTSleuth (ntsleuth-arm64.exe on ARM64, ntsleuth-x64.exe) + baseline\ntsleuth-<build>-<view>.json
                                        baseline\binary-graph-<build>-<arch>.json: the import graph of System32 (GRAPH view)
C:\Windows\Temp\rizin_uploads\          Files uploaded in the RIZIN tab and its patched copies (newest 40)
C:\DetonationChamberUI\rizin_projects\  RIZIN projects (renames, comments, breakpoints, hand patches)
C:\tdc\samples\                         Samples the FIREWALL tab fetched (<sha256[:2]>\<sha256>; never executed, Defender-excluded)
C:\tdc\scripts\                         Provisioning scripts; configure-logging.ps1, tdc-unisolate.ps1
WinDbgX.exe                             WinDbg Preview (via winget)
C:\Users\Public\Downloads\              Samples written by DetonatorAgent
```

**Next:** [Documentation index](README.md)
