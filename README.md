<p align="center">
  <img src="tdc-logo.png" alt="Transportable Detonation Chamber">
</p>

<h1 align="center">Transportable Detonation Chamber</h1>

<p align="center">
  <strong>A pre-configured Windows 11 VM for malware detonation testing against multiple EDR solutions.</strong>
</p>

<p align="center">
  <a href="#quick-start"><img src="https://img.shields.io/badge/Quick_Start-blue?style=for-the-badge" alt="Quick Start"></a>
  <a href="#what-it-does"><img src="https://img.shields.io/badge/Features-purple?style=for-the-badge" alt="Features"></a>
  <a href="docs/web-ui.md"><img src="https://img.shields.io/badge/Demo-green?style=for-the-badge" alt="Demo"></a>
  <a href="docs/api.md"><img src="https://img.shields.io/badge/API-orange?style=for-the-badge" alt="API"></a>
  <a href="https://benjitrapp.github.io/transportable-detonation-chamber/"><img src="https://img.shields.io/badge/Documentation-teal?style=for-the-badge" alt="Documentation"></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/platform-Windows%2011-0078D6?logo=windows&logoColor=white" alt="Windows 11">
  <img src="https://img.shields.io/badge/platform-macOS%20ARM64-000000?logo=apple&logoColor=white" alt="macOS ARM64">
  <img src="https://img.shields.io/badge/platform-Linux%20x64-FCC624?logo=linux&logoColor=black" alt="Linux x64">
  <img src="https://img.shields.io/badge/hypervisor-Hyper--V-0078D6?logo=microsoft&logoColor=white" alt="Hyper-V">
  <img src="https://img.shields.io/badge/hypervisor-VirtualBox-183A61?logo=virtualbox&logoColor=white" alt="VirtualBox">
  <img src="https://img.shields.io/badge/hypervisor-QEMU%2FUTM-FF6600?logo=qemu&logoColor=white" alt="QEMU">
  <img src="https://img.shields.io/badge/python-3.12-3776AB?logo=python&logoColor=white" alt="Python 3.12">
  <img src="https://img.shields.io/badge/.NET-8.0-512BD4?logo=dotnet&logoColor=white" alt=".NET 8">
  <img src="https://img.shields.io/badge/rust-Rustinel-DEA584?logo=rust&logoColor=white" alt="Rust">
</p>

---

<p align="center">
  <em>Unified dark-themed Web UI &bull; Real-time Sigma/YARA/IOC detection &bull; Kernel ETW telemetry &bull; PE/ELF binary analysis</em>
</p>

Hand a sample to the chamber and it runs it on a Windows 11 VM of its own while
every engine on the box watches: Sigma, YARA and IOC rules in real time, kernel
ETW telemetry, Sysmon, a sandbox, and four scanners that read the memory of the
running process. One Web UI on port 9000 shows all of it — the alerts, the
process tree, the pipes the sample opened, its memory, its bytes — and turns it
into one verdict with the evidence that made it.

<p align="center">
  <img src="static/theme_cyberpunk.png" alt="Dashboard in the Cyberpunk theme" width="90%">
  <br><sub>Service Dashboard &mdash; detection metrics, alert activity by severity and category, and service health (Cyberpunk theme, the default; ✶ switches to Telemetry)</sub>
</p>

<p align="center">
  <img src="static/theme_telemetry.png" alt="Dashboard in the Telemetry theme" width="90%">
  <br><sub>The same dashboard in the Telemetry theme (cyan, magenta and acid green on near-black blue)</sub>
</p>

<p align="center">
  <a href="static/demo.gif"><strong>▶ Watch the demo</strong></a> &mdash; a walk through the Web UI
  <br><sub>Dashboard, Alerts with charts and drilldown, Tracing, Graph, Pipes, Sysmon, LOGS, ThreatScan, Hex and File map, Rizin, ETW, and a switch between the themes (10 MB GIF; the stills are in <a href="docs/web-ui.md">the Web UI page</a>)</sub>
</p>

---

## What it does

The tab a feature lives in is in [Web UI Tabs](#web-ui-tabs), the long version
in [the guide](docs/README.md).

A detonation can run against the real internet or a **fake internet** of the
chamber's own, chosen by the submission's Network mode. In `isolated`, servers
of TDC's own answer whatever
the sample contacts: DNS, HTTP and HTTPS (DNS-over-HTTPS and WebSocket
included), SMTP, IMAP, POP3, FTP, and a catch-all for the other TCP ports,
reached through a certificate authority of the session's own and the system
proxy, while a hard-coded address is seen (the TCP table and the Windows
Filtering Platform's audit) and blocked, never answered. `isolated+passthrough`
records the names that should go out and, in this phase, forwards nothing;
`online`, the default, changes nothing. The NETWORK tab's SESSION panel shows
the time left with STOP and EXTEND; a session ends by itself when the sample
goes quiet, takes everything back, and what a killed one left is taken back at
the next start of the Web UI. It leaves a report and a `capture.pcap` that the
network analysis reads like an imported capture
([Fake internet](docs/web-ui.md#fake-internet-the-isolated-session)).

<p align="center">
  <img src="static/fake_internet.png" alt="The NETWORK tab while a fake-internet session runs: the SESSION panel says isolated RUNNING with REMAINING 5:28, four events so far, the sample tdc-smoke-probe.exe with its SHA256 and the session's id, one extension of 64.1 s taken four seconds in for first contact, and an EXTEND BY field with EXTEND and STOP. Under it the report the session before it left, of the same probe: 289 packets in 36 flows and 67 events, of which 26 are the sample's and were scored and 41 were not (37 housekeeping of Windows, 4 of a process outside the sample's tree), 11 indicators, no rule hit and no finding, 14 events the capture baseline knows, the session ended quiet after 2:37, one reason it is incomplete - four ports of the fake internet are held on that machine by TDC's own services, so addresses of it got no listener of their own there and connections to them are not recorded - and the beginning of BLOCKED, NOT ANSWERED with two addresses" width="88%">
</p>

<p align="center">
  <a href="static/fake_internet.gif"><strong>&#9654; Watch a run</strong></a> &mdash; 29 s: the Submit tab's Network field, a real isolated detonation of a harmless probe, the session from starting through running to its own end, and the report it leaves with every pane of it (<a href="static/fake_internet.mp4">mp4</a>)
  <br><a href="static/fake_internet_howto.gif"><strong>&#9654; How it works</strong></a> &mdash; 45 s with a caption on each step and what to keep in mind
</p>

**Detonation with a verdict** — one submission runs the sample, arms the
exit-time dump and scores every finding into a verdict, here the live-memory
evidence of a sample that exited before the live scan
([Workflow](docs/workflow.md)).

<p align="center">
  <img src="static/detonation_results.png" alt="The LIVE MEMORY section of the detonation results of injectsim.exe: MALICIOUS score 6.54 with the scanners that ran, five scored findings from the exit-time memory dump with their weights and why a weight was cut, the exit capture summary and the images extracted from memory" width="88%">
</p>

**Alerts with drilldown** — every detection of every engine in one table under
charts of the current filter, where a click on a slice, a bar or a band of the
engine → rule → process Sankey narrows both, and BACK walks the path back out
([Charts](docs/web-ui.md#charts)).

<p align="center">
  <img src="static/alerts_drilldown.png" alt="The Alerts tab after three drilldown steps: BACK and the path above the charts, 1,345 of 9,950 alerts, severity and engine pies, the two hours in bars of five minutes and the engine-rule-process Sankey" width="88%">
</p>

**Tracing** — a console per process with its verdict, a timeline split by event
type, the process tree with the alert count of every process in it, and the
table of rules that fired, each row with its raw event
([Tracing](docs/web-ui.md#tracing-console--alert-detail)).

<p align="center">
  <img src="static/tracing.png" alt="The Rustinel trace analysis console for MsMpEng.exe: verdict badge MALICIOUS 100/100, 760 events, a timeline per event type, the process tree with alert counts and the verdict table with rule, engine and details" width="88%">
</p>

**Process graph** — the processes around one process as a tree, each node with
its activity counters, the Sysmon events it triggered, the Windows events those
correspond to, its children, and a signature check one click away
([Process graph](docs/web-ui.md#process-graph)).

<p align="center">
  <img src="static/graph_tree.png" alt="The process graph focused on an explorer.exe instance: ancestors above, children below, and a detail panel with image, status, parent, activity counters, the Check who signed this button, the three children and the Sysmon events the process triggered with the Windows event IDs they correspond to" width="88%">
</p>

**Named pipes** — every pipe event Sysmon saw, with a column for the C2 family
a pipe name belongs to, and interception sessions that attach to a pipe or wait
for its name and then relay, hold, edit or drop every message
([Named pipes](docs/pipes.md)).

<p align="center">
  <img src="static/pipes_tab.png" alt="The Named Pipes tab: Sysmon pipe events with PID, process, pipe and the C2 family column (empty for these system pipes), and below them an interception session that relayed 58 messages of a detonation, each in hex and ASCII and marked PASSED" width="88%">
</p>

**Sysmon and ETW** — the Sysmon log with the Windows Event IDs each event
corresponds to, over charts that narrow the table to a time window, an image or
an event type, and twelve event-log channels with live threat highlighting in
the [ETW browser](docs/web-ui.md#etw-browser).

<p align="center">
  <img src="static/sysmon_events.png" alt="The Sysmon tab: events over time stacked by event type, a process to event type Sankey, the type counters and a table of events with their command lines and the Windows Event IDs they correspond to" width="88%">
</p>

**Firewall** — every connection a sample makes, by process and on a world map
with the owning network and country, a switch that blocks one endpoint or a
whole program in the Windows Firewall, and one button that cuts the whole
network ([Firewall](docs/firewall.md)).

<p align="center">
  <img src="static/firewall_tab.png" alt="The Firewall tab in MAP view with nothing isolated and 12 connections over the last hour: a process tree of three svchost.exe instances with green ALLOW switches and direct-ip tags, the world map with two orange arcs rising from a framed CHAMBER device (LOCATION NOT DETERMINED) to two labelled US endpoints, a summary with CONNECTIONS 12, BLOCKED 0, OPEN DECISIONS 0 and SAMPLES 0 above the top processes, endpoints and countries, and the NETWORK CUT card with its round red skull button CUT THE NETWORK" width="88%">
</p>

**ThreatScan** — ThreatCheck, DefenderCheck, EMBER2024 and capa against a
file, Aether, a memory dump or a sweep of the whole system against a running
process, and a history that keeps every scan with its score
([Live memory](docs/memory.md)).

<p align="center">
  <img src="static/live_memory.png" alt="The ThreatScan tab: the live process memory panel with Aether scan, memory dump, host baseline and whole-system sweep, and the scan history with the score history of 61 scans against the suspicious and malicious lines" width="88%">
</p>

**Hex and file map** — a hex editor with a data inspector and a structure map
of the bytes, the entropy and the PE structure of the whole file, with PE
analysis, ELF analysis and rizin one button away
([Binary analysis](docs/web-ui.md#binary-analysis-pe--elf)).

<p align="center">
  <img src="static/hex_editor.png" alt="The Hex tab: the structure map of bytes, entropy and sections above the dump, the selected byte at offset 0x40 decoded by the data inspector, and the PE analysis, ELF analysis and Rizin buttons" width="88%">
</p>

**Rizin** — rizin and rz-ghidra on the VM, driven from the browser: functions,
disassembly, decompiler and control-flow graph at one current address, a
console whose commands pass an allowlist on the server, and an emulator that
runs no process and never writes the original, with breakpoints, byte patches
and a patched copy for the Submit tab ([Rizin](docs/rizin.md)).

<p align="center">
  <img src="static/rizin.png" alt="The Rizin tab with pipesim.exe: the function list, the disassembly at the instruction that loads the pipe name, the control flow graph of that function and a console session that found the string and followed its reference" width="88%">
</p>

**Drivers** — every driver of the box, and any driver file you hand it, as one record with its BYOVD answer against the LOLDrivers catalog and a Code Integrity policy and with what reading its file found, from imports and strings in every inventory to DriverEntry, the IOCTL handler and its codes through rizin on request, each finding with an address and Open in Rizin ([Drivers](docs/drivers.md)); its neighbour, the EDR HUNTING tab, asks the same box about a product instead of a file: a protected process, its driver, minifilter and services, found by name and checked by signature ([EDR hunting](docs/edr-hunting.md)).

<p align="center">
  <img src="static/drivers_static.png" alt="The DRIVERS tab on the development Mac with the driver test fixtures, each analysed through its path: five uploaded records with their static-findings counts, and the dossier of code_x64_gs.sys - IDENTITY with a signature that cannot be verified off Windows, STATIC with both passes done and what the imports pass did not read, and the loudest finding, a high ioctl_code 0x22200f (METHOD_NEITHER, FILE_ANY_ACCESS) at 0x140001237 with Open in Rizin and its evidence opened; below, FINDINGS with the BYOVD answer and the static findings line by line, and CATALOG with the catalog and the policy read" width="88%">
</p>

**Logs** — the PowerShell, access, MCP, NetFlow, DNS, firewall and driver logs
of the VM under one Splunk-like query language, as events, as a table or as a
chart that SAVE keeps on a dashboard of your own ([Logs](docs/logs.md)).

<p align="center">
  <img src="static/logs_tab.png" alt="The LOGS tab running source=dns | top 10 query: the source chips with their counts, events over time, the field bar and the result as a sortable table" width="88%">
</p>

---

## Architecture

```mermaid
flowchart TB
    subgraph host["Host"]
        BROWSER["Browser"]
        MCP["MCP server"]
        MAKE["make / make.ps1"]
    end
    subgraph vm["Windows 11 VM, Hyper-V or VirtualBox x64, or UTM ARM64"]
        WEBUI["Web UI :9000<br/>Flask: REST and the single page"]
        AGENT["DetonatorAgent :8080"]
        LITTERBOX["LitterBox :1337"]
        SAMPLE["The sample process"]
        RUSTINEL["Rustinel: Sigma, YARA, IOC"]
        FIBRATUS["Fibratus: kernel ETW"]
        SYSMON["Sysmon"]
        SOURCES["Rustinel's NDJSON log files and<br/>Fibratus' events in the Windows event log"]
        EVTX["Sysmon's own event log"]
        MEMORY["Live memory against the PID, in this order:<br/>Hunt-Sleeping-Beacons, BeaconEye,<br/>Aether, Syscalls, Process Dump"]
        EXIT["Exit Capture: Windows dumps<br/>the process as it exits"]
    end
    BROWSER -->|"HTTP :9000"| WEBUI
    MCP -->|"HTTP :9000"| WEBUI
    MAKE -->|"HTTP :9000"| WEBUI
    WEBUI -->|"the sample"| AGENT
    WEBUI -->|"the sample"| LITTERBOX
    LITTERBOX -->|"static and dynamic results"| WEBUI
    AGENT -->|"runs it, answers its PID"| SAMPLE
    SAMPLE -.->|"what it does"| RUSTINEL
    SAMPLE -.-> FIBRATUS
    SAMPLE -.-> SYSMON
    RUSTINEL --> SOURCES
    FIBRATUS --> SOURCES
    SYSMON --> EVTX
    SOURCES -->|"read every 5 s"| WEBUI
    EVTX -->|"read when a view asks"| WEBUI
    WEBUI -->|"the PID"| MEMORY
    MEMORY -->|"findings"| WEBUI
    WEBUI -->|"armed for the image name"| EXIT
    EXIT -->|"the dump, analysed offline"| WEBUI
```

Everything but the browser, the MCP server and `make` runs inside the VM, and
the host reaches all of it through the Web UI on port 9000. The Web UI hands a
sample to DetonatorAgent, which runs it and answers its PID, and to LitterBox,
which analyses it; of the engines watching the process it reloads Rustinel's and
Fibratus' alerts every five seconds, while Sysmon's log is read whenever a view
asks for it. Against the PID it runs the live-memory tools itself, one after
another, and before the sample starts it arms Windows to dump the process as it
exits.

The chain of one detonation, stage by stage, is the diagram in
[Workflow](docs/workflow.md#data-flow); which rules the engines load and what
each of them can see is in [the guide's index](docs/README.md#detection-engines).

### Services

| Service | Port | Purpose | Technology |
|---------|------|---------|------------|
| **Web UI** | 9000 | Unified dashboard & API gateway | Python / Flask |
| **DetonatorAgent** | 8080 | Executes malware samples, returns PID | .NET 8.0 |
| **LitterBox** | 1337 | Static + dynamic analysis sandbox | Python / Flask |
| **Fibratus** | 8180 | Kernel ETW telemetry & behavior rules | Go |
| **Rustinel** | — | Sigma/YARA/IOC real-time detection | Rust |
| **Sysmon** | — | Windows event logging | Sysinternals |
| **Hunt-Sleeping-Beacons** | — | Sleeping C2 beacon callstack scanner | C++ / MSVC |
| **BeaconEye** | — | Cobalt Strike beacon config scanner | .NET |
| **Aether** | — | Live-process memory forensics scanner | Zig |
| **Process Dump** | — | Memory component dumper with clean-hash database | C++ |
| **theZoo-WebUI** | 8888 | Malware sample browser | PHP |
| **Detonator** | 5000/8000 | Orchestration UI + REST API | Python |

### Web UI Tabs

| Tab | Description |
|-----|-------------|
| **Dashboard** | Stats strip (alerts, processes, services, rules, tools; TOTAL ALERTS and PROCESSES TRACKED with 45-day sparklines), ALERT ACTIVITY with the SEVERITY and CATEGORY donuts of its range (see [Charts](docs/web-ui.md#charts)), service health cards, recent activity feed; each tile opens what it counts. Under the head a row of pages: SERVICES is all of that, beside it the dashboards of your own with the tiles saved in the LOGS tab (see [Own dashboards](docs/logs.md#own-dashboards)) |
| **Alerts** | Every alert in one table, newest first, under charts of the current filter (severity and engine pies, bars over time, an engine → rule → process Sankey), with severity (multi-select), engine and text filters, the time range, category, rule and process filters a chart click or a range drawn across the bars sets (each a chip with ×), a drilldown bar with BACK and the path of those steps (see [Charts](docs/web-ui.md#charts)) and an "n of m" count; a row opens the alert detail, the process name its process (only processes in the process list are links); the newest 2000 matches are listed |
| **Tracing** | Per-process console: verdict, timeline by event type, process tree, alerts with full raw events (Sigma match details) |
| **Graph** | Process tree around a process: isometric (the default), tree and force-directed layouts, landing page with samples and candidate processes, detail panel with Sysmon events, ACTIVITY MIX and children |
| **Pipes** | Named pipes: Sysmon pipe events (EID 17/18) with name/PID filters and C2-family hits, and interception sessions (attach to an existing pipe or arm for a name/prefix/regex; observe or hold messages to forward, edit or drop them; JSON export) |
| **Network** | The report of a pcap or pcapng (import one, or open a stored report; see [Network analysis](docs/web-ui.md#network-analysis)): OVERVIEW says what the rules and the evidence score (source `network`, apart from live memory) found, and what could *not* be decided (a rule that timed out, a spent regex or hash budget, a cut capture, a failed step: not the same as nothing found); findings the baseline knows and findings another finding absorbed are listed apart, and EVENTS BY TYPE has a CHART / TABLE switch. CONNECTIONS, DNS, HTTP, TLS, FILES (by hash and kind; never opened or run) and IOCs list the events, sortable. Capture baseline learns what a clean machine does on the wire. RECORD THE ADAPTER records every network card with Windows' own `pktmon` at one press and, at the stop, cuts a capture per submission out of that one recording: a submission's file holds the traffic from that submission to the next one or to the stop of the recording, not the detonation, and its window is marked in the report (see [The red record button](docs/web-ui.md#the-red-record-button)). A SESSION panel shows the running fake-internet session (time left, events, extensions) with STOP and EXTEND (see [Fake internet](docs/web-ui.md#fake-internet-the-isolated-session)). The Submit tab draws a Network panel from the report that a run's results carry |
| **Sysmon** | Sysmon event viewer with search, type/PID filters and Sysmon → Windows Event ID correlation; EVENTS OVER TIME and a process → event type Sankey narrow the table by time window, image or event type |
| **FIREWALL** | The chamber's connections (see [Firewall](docs/firewall.md)): a process tree with each process's endpoints, tags and activity (TDC's own processes and local addresses in groups of their own), MAP (arcs from the chamber to every public destination), LIST, ASN and DECISIONS (who decided what about a download, and when, over 24 h); ALLOW / DENY switches that write program-scoped `TDC-FW-*` rules (`?` while the rules are unknown), KILL for a selected process, TURN THE FIREWALL ON in the band that says it is off, `in LOGS ▸` for the selection, the ASK switch, CUT THE NETWORK, the panic button under the summary, and the ISOLATED switch in the head, one state (a press cuts without a confirmation, 8.8 s measured on a quiet VM, leaving asks first; `scripts/tdc-unisolate.ps1` as the way back), the decision toast on every tab (CUT + FETCH, CUT ONLY, ALLOW, with a countdown to the server's default; what TDC decided unattended stays until closed), a summary of connections, blocks, open decisions and secured samples (no byte figures: Sysmon has none), ready LOGS queries for the selection, and the secured samples with RIZIN, HEX and THREATSCAN |
| **LOGS** | Search the PowerShell, access, MCP, NetFlow, DNS, firewall and driver logs with a Splunk-like query (see [Logs](docs/logs.md)): source chips with their counts, EVENTS OVER TIME stacked by source (drag across the bars to zoom), a field bar with the top values, a COMMANDS card with the whole search language, a list of events that unfold to their fields and raw text, or a sortable table after `stats`, `top` and the like, or one chart of it (pie, bars, line, Sankey) that SAVE puts on a dashboard of your own; time range buttons, example and last searches, LIVE |
| **ThreatScan** | ThreatCheck, DefenderCheck, EMBER2024 and capa on a file, plus the **Live Process Memory** panel (Aether scan, memory dump, host baseline, system sweep) and the scan history with its SCORE HISTORY |
| **ETW** | Multi-channel Event Log browser with live threat highlighting (see [ETW Browser](docs/web-ui.md#etw-browser)) |
| **Hex** | Hex editor with data inspector, structure minimap, PE/ELF analysis and section inspection |
| **FileMap** | Byteplot / entropy / PE-ELF structure planes side by side, import/export trees, click-to-offset |
| **Rizin** | Reverse engineering with rizin and rz-ghidra on the VM, one session per browser tab (see [Rizin](docs/rizin.md)): OPEN a submitted sample, a dump, an upload or a VM path; FUNCTIONS, DISASSEMBLY, DECOMPILER and HEX beside the control flow GRAPH (tabs below 1400 px), all at one current address that a click, SEEK + GO, ◀ ▶ or a seek in the console moves; below, a CONSOLE for rizin commands (an allowlist on the server: no programs, no writing to the file, no real debugging), XREFS, STRINGS, IMPORTS and an EMULATION pane; **EMULATE** runs the code in rizin's ESIL emulator (no process, the file untouched) with a run strip, breakpoints in the gutter, an API-call assistant, byte patches from the right-click menu, re-analysis of what a run decrypted, and an export of the patched copy that can be handed to Submit; a right-click also renames a function or comments an address, kept in a project with the patches and breakpoints; `aaa` up to 20 MB, `aa` and a Full analysis button above; Rizin buttons in the Submit history, Process Dump, Exit Capture, ThreatScan (result and history) and the Hex tab open a file here |
| **SYSCALLS** | The map of every syscall of `ntdll.dll` and `win32u.dll` (why it exists and how to read it: [Syscall integrity](docs/memory.md#syscall-integrity); the routes are under [Syscalls](docs/api.md#syscalls)): one cell each in the order of its number, a band per module, from the NTSleuth baseline of this build and view; without a scan the baseline in one quiet tone, after SCAN of a chosen process each cell takes the state its stub was measured in (intact, hooked, patched, diverged, unreadable), counted in the legend, a single deviation standing out by its colour and a ring; a filter by name, number and module that dims what does not match, hover and click on a cell, the catalog under the map, notices for NTSleuth missing, no baseline and an x64 view that cannot be told from arm64; MAP / GRAPH, where GRAPH draws the import graph of `C:\Windows\System32` (3,999 binaries on the build this was measured on; read from the VM's own files and cached, offline) instead of the map: a layered path from an import down to a syscall number, an exploration node by node, and a table of figures over the whole stock. Every edge is derived from a binary except the curated ones, drawn dashed and marked `curated`: the last hop from a Win32 function to its Nt counterpart (from a hand-curated table; at most one per path) and the step from a `Zw` name of `ntdll` to its `Nt` name (a naming convention), in a path and in the syscall callers alike; a path that ends in an `Nt` name `ntdll` or `win32u` exports is derived throughout. More in [The binary graph](docs/memory.md#the-binary-graph) |
| **DRIVERS** | Every driver of this box as one row per file, merged over its SHA-256 out of the three system sources (loaded kernel modules, driver services, the `.sys` files of `System32\drivers`) and matched against the LOLDrivers catalog and the deny rules of a Code Integrity policy (see [Drivers](docs/drivers.md)): name, signer, the BYOVD state, the static-findings count (a dash where nothing was measured) and whether it is loaded, the loudest finding first, a filter that dims instead of removing. The state is `blocked` (a deny rule matched, and which one), *no rule matched* (a comparison was made and nothing matched — never "proven not blocked", and the BYOVD finding itself about a driver the catalog knows) or *nothing is known*, whose three causes stay apart: no deny rule, nothing comparable, a file the catalog does not know. FINDINGS says what the answer rests on, and keeps what *this file* could not answer (a digest that could not be computed, a signature nobody could ask about, a signature that was read and whose subject names no publisher this could take out of it) apart from what *the policy* could not be asked (a signer rule narrowed to file attributes or to an OEM id, a file-name rule scoped to a version window, a rule no signing scenario enforces — rules Code Integrity would not apply to this file, which must never read as *blocked*); a signer rule that narrows its root to one publisher *is* compared, by root and publisher together; a hash rule that is a page hash is in neither, because nothing in a policy marks one. STATIC reads the file twice, without running it: its imports and strings in every inventory, and on request (Analyse code) `DriverEntry`, the IOCTL handler and its codes through rizin on a copy of the file; every finding has an address, *Open in Rizin* goes there, and each pass names what it did not read. CATALOG holds the state of the two files recognition rests on. The banner is the posture of the box, read as it is, and turns red in the **workbench** posture, in which a sample behaves differently; every record keeps the posture it was taken under. A detonation in that posture is refused until it is acknowledged, and the posture is switched only by a script in the guest and a make target on the host, never from the tab. Nothing here loads, unloads or installs a driver yet |
| **EDR HUNTING** | An EDR as a product, not a file: an agent is a definition of the names its processes, drivers, services and minifilters carry and the signers its files should have. Microsoft Defender is built in and read only, and your own agents are named and stored by you, never guessed from a list of products. PARTS lists what the box has under those names, each with the rule that found it, its state (*running*, *loaded*, *present, not running*, *expected, not found* where the source was read and lacks it, *not read* with the reason where it could not be) and the verdict of its signature (*signed by* a listed signer, *Microsoft attestation only*, *signed by someone else* first of all, *unsigned*, *signature invalid*, and *signature not checked*, never read as a match), with the protection level of a process (`PPL Antimalware`, `none`, `not read`); BEHAVIOUR lists what Sysmon recorded of a running process you choose; HOOKS reads the stored syscall measurements for deviations that point into a module of the agent, naming whether there is no measurement, none names the agent or the history could not be read; INSIDE and KERNEL are closed, with their reasons and no button. The banner is the one of DRIVERS. Nothing here loads, unloads or ends anything |
| **LitterBox** | Files in the LitterBox sandbox with their static/dynamic/EDR results |
| **Submit** | Detonation with a Network mode (`online` as before, `isolated` or `isolated+passthrough`: TDC answers the sample's network for the length of a session; see [Fake internet](docs/web-ui.md#fake-internet-the-isolated-session)), stage-by-stage progress and combined verdict (EDR alerts, live memory, exit capture, network beaconing, LitterBox) with its VERDICT FLOW; the submission history with VERDICT HISTORY |

Every process in the UI is a process *instance*: Windows reuses PIDs, so the
newest process with a PID is addressed by the plain PID and earlier ones as
`<pid>@<start epoch>`. Alerts, events and children belong to the instance
that was running at the time.

---

## Quick Start

### Option A: Local UI Only (no VM)

The Web UI on its own, for development: every tab renders, the backend services
are absent.

```bash
make install        # venv with Flask and the rest
make run            # http://localhost:9000
```

```powershell
.\make.ps1 install  # Windows
.\make.ps1 run
```

### Option B: Full VM (recommended for analysis)

```bash
./scripts/setup-macos-utm.sh   # macOS on Apple Silicon: tools, VM, provisioning
make up                        # Linux with VirtualBox (or another Vagrant host)
make open                      # http://<vm-ip>:9000
```

```powershell
.\make.ps1 up                  # Windows with Hyper-V, as Administrator
.\make.ps1 open
```

> First boot takes ~20-30 minutes (Windows) or ~30-45 minutes (macOS ARM).

What the host needs first is in [Setup](docs/setup.md); the long way round —
provisioning, the manual install, every `make` target and deploying to a running
VM — is in [Installation](docs/installation.md).

---

## Platform support

Three hosts carry the VM: **Windows 10/11 on x86_64** with Hyper-V and
**Linux on x86_64** with VirtualBox, both from the same `Vagrantfile` and the same
Windows 11 x64 box, and **macOS on Apple Silicon**, where the guest is Windows 11
ARM64 — with UTM and the guided `scripts/setup-macos-utm.sh`, or over the
experimental headless Vagrant/QEMU path ([Setup](docs/setup.md)).

On ARM64 the OS, the execution agent and the runtimes are native; Fibratus,
Rustinel and the memory scanners have no ARM64 build and run under Windows'
x86_64 emulation — which is what the x64 samples do too. What that changes per
component is in [Setup](docs/setup.md#arm64-compatibility), what it costs in a
memory verdict in [Live memory](docs/memory.md#arm64-hosts).

---

## Documentation

The guide lives in [`docs/`](docs/README.md): one page per topic, and two reading
paths through them - set it up, or work with it.

The same pages are on the web: [the documentation website](https://benjitrapp.github.io/transportable-detonation-chamber/)
is built from `main` on every push - one address per page, and a search.

| Page | What it answers |
|---|---|
| [Setup](docs/setup.md) | What do I need before the VM, and what does ARM64 change? |
| [Installation](docs/installation.md) | How do I build, provision and deploy to the VM? |
| [Configuration](docs/configuration.md) | Which settings exist, how do I add my own rules, and how is the box kept safe? |
| [Workflow](docs/workflow.md) | How do I detonate a sample and analyse a binary? |
| [Live memory](docs/memory.md) | What does the chamber see in a running process? |
| [Named pipes](docs/pipes.md) | How do I watch and intercept named pipes? |
| [Rizin](docs/rizin.md) | How do I take a sample apart in the browser? |
| [Logs](docs/logs.md) | How do I search the logs of the VM, and save a search? |
| [Firewall](docs/firewall.md) | Whom does the sample talk to, and how do I cut it off? |
| [Drivers](docs/drivers.md) | Is this driver a known-vulnerable one, and is it blocked on this box? |
| [EDR hunting](docs/edr-hunting.md) | Which parts of an EDR does this box have, and does their signature say what their name says? |
| [Kernel views](docs/kernel-views.md) | What does a local kernel debugger say about this driver, and what does the inside view of a protected process wait for? |
| [Tool updates](docs/updates.md) | How do the tools on the VM stay current? |
| [Web UI](docs/web-ui.md) | What do the themes, the charts and every tab look like? |
| [API](docs/api.md) | Which routes and MCP tools can I call? |
| [API — Rizin](docs/api-rizin.md) | Which routes does the RIZIN tab serve? |
| [API — Drivers](docs/api-drivers.md) | What does a driver record hold, and what does its verdict not say? |
| [Development](docs/development.md) | How do I run the tests and change the code? |
| [Troubleshooting](docs/troubleshooting.md) | Nothing works - where do I look? |

Offline, with navigation and search: `make docs` (or `.\make.ps1 docs`) builds the
whole guide into `webui/static/wiki.html` - one file with every page, the
screenshots embedded and the diagrams drawn, and it opens without a network. The
Web UI's help links it and says when it was built; on the VM, which has no
internet at all, it is the documentation.

<p align="center">
  <img src="static/wiki.png" alt="The offline wiki: the navigation of every page on the left with the search box above it, and on the index page the end of the All pages table, the sentence about make docs and the architecture diagram drawn by the embedded Mermaid, with the prose that says it in words and the Detection Engines table under it" width="88%">
</p>

---

## Security Notes

> **This VM is designed for malware analysis — treat it as compromised.**

Snapshot before each detonation, keep the box on an isolated network, and know
that the Web UI has no login: `/api/submit` executes files by design. The whole
list (snapshots, Defender exclusions, Rustinel's active response, cross-site
requests, foreign `Host` headers, writes outside the detonation paths) is in
[Security Notes](docs/configuration.md#security-notes). Switching the box into the
workbench posture, after a snapshot, is in [Drivers](docs/drivers.md#switching-to-the-workbench-posture).

The isolated network modes are the guest's own firewall, not the hypervisor's: a
sample with administrator rights can remove the rule (the report is then marked
incomplete). What a session changes on the VM, and how to undo it, is in
[Troubleshooting](docs/troubleshooting.md#a-network-session-left-the-machine-changed).

---

## Credits

| Project | Role |
|---------|------|
| [dobin/detonator](https://github.com/dobin/detonator) | Orchestration framework |
| [dobin/DetonatorAgent](https://github.com/dobin/DetonatorAgent) | Execution agent |
| [rabbitstack/fibratus](https://github.com/rabbitstack/fibratus) | ETW detection engine |
| [Karib0u/rustinel](https://github.com/Karib0u/rustinel) | Sigma/YARA EDR agent |
| [BlackSnufkin/LitterBox](https://github.com/BlackSnufkin/LitterBox) | Payload analysis sandbox |
| [FutureComputing4AI/EMBER2024](https://github.com/FutureComputing4AI/EMBER2024) | ML malware classifier (thrember / LightGBM) |
| [mandiant/capa](https://github.com/mandiant/capa) | Static capability detection (ATT&CK / MBC) |
| [thefLink/Hunt-Sleeping-Beacons](https://github.com/thefLink/Hunt-Sleeping-Beacons) | Sleeping beacon callstack scanner |
| [0xsp-SRD/aether](https://github.com/0xsp-SRD/aether) | Live-process memory forensics (GPL-3.0; invoked as a separate binary) |
| [glmcdona/Process-Dump](https://github.com/glmcdona/Process-Dump) | Memory component dumper (MIT) |
| [xaitax/NTSleuth](https://github.com/xaitax/NTSleuth) | Extracts the syscall baseline of the SYSCALLS tab from `ntdll.dll` and `win32u.dll` (BSD-3-Clause; downloaded by `scripts/install-ntsleuth.ps1`, run as a separate binary) |
| [WinGraph](https://wingraph.m0n1x90.dev/) | Dependency graph of the System32 binaries by m0n1x90, linked from the SYSCALLS detail panel; only a link: the chamber never queries it and fetches nothing from it, takes no code or data from it, and the site states no licence |
| [ytisf/theZoo](https://github.com/ytisf/theZoo) | Malware sample repository |
| [kawaiipantsu/theZoo-WebUI](https://github.com/kawaiipantsu/theZoo-WebUI) | theZoo web frontend |
| [horsicq/DIE-engine](https://github.com/horsicq/DIE-engine) | Detect It Easy |
| [NationalSecurityAgency/ghidra](https://github.com/NationalSecurityAgency/ghidra) | Ghidra RE framework |
| [rizinorg/rizin](https://github.com/rizinorg/rizin) | Reverse engineering framework of the RIZIN tab (LGPL-3.0; run as a separate process) |
| [rizinorg/rz-ghidra](https://github.com/rizinorg/rz-ghidra) | Ghidra's decompiler as a rizin plugin (DECOMPILER) |
| [rizinorg/cutter](https://github.com/rizinorg/cutter) | Its Windows package supplies rizin and rz-ghidra |
| [Microsoft WinDbg](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/) | Windows debugger |
| [mermaid-js/mermaid](https://github.com/mermaid-js/mermaid) | Draws the diagrams of the offline wiki (MIT; version 10.9.3 vendored as `scripts/wiki/mermaid.min.js` with its licence, so `make docs` needs no network) |

---

## License

This repository is [MIT licensed](LICENSE). Every tool the chamber installs or
calls keeps the licence of its own project; the ones whose terms reach the way
they are used are named in [Credits](#credits) — Aether (GPL-3.0) and rizin
(LGPL-3.0) run as separate processes, Process Dump is MIT, NTSleuth
BSD-3-Clause, and the vendored Mermaid copy is MIT with its licence beside it.

---

<p align="center">
  <sub>Built for security research and EDR testing. Use responsibly.</sub>
</p>
