# Web UI

What the two themes look like, what the charts of every tab count, and what the
tabs draw - with the screenshots.

The tab-by-tab table is in the repository's [README](../README.md#web-ui-tabs);
this page is the detail behind it.

## Themes

The Web UI has two themes: **Cyberpunk** (the default: neon on deep violet)
and **Telemetry** (cyan, magenta and acid green on near-black blue, with a
fine grid and scanlines; it replaces the former blue Classic look, and a
browser that stored "classic" simply gets Telemetry). The screenshots below
were taken in Telemetry, except the one that says Cyberpunk. **✶** switches between
the themes at once, without reloading the page; the open tab, an open detail
view, filters and drilldown steps, sort orders, the graph and running pipe
interception sessions stay as they are. The choice is stored in the browser
(`localStorage`), so a browser without a stored choice starts in Cyberpunk. ✶
sits at the right end of the top bar, and again in the drawer, below
"? Help".

Both themes have the same window layout, with a top bar instead of a sidebar
and the content in the full width:

- **☰ PROCESSES** (with the number of tracked processes) opens the process
  list and the timeline in a drawer over the content. Esc, a click beside it or
  picking a process closes it.
- The tabs sit in the top bar. Tabs that do not fit into a narrow window move
  into a **"…"** menu; the active tab always stays in the bar.
- **n/m ONLINE** counts the five services of the status row (Rustinel,
  Sysmon, Fibratus, Agent, LitterBox) and opens a drop-down with the status of
  each. The SERVICES ONLINE tile on the dashboard counts six: it adds the
  Detonator.
- Tab heads get a large title in a head area of their own, and cards and
  tiles get neon borders (Cyberpunk) or a glowing accent bar at the top left
  (Telemetry).

The themes differ in colours and effects: Telemetry paints the page with a
40 px grid, glows at the top and left and fine scanlines (they never take a
click, and nothing moves), the cards with a gradient, the tab titles in a
cyan–violet–magenta gradient, the kicker line in acid green, and the active
tab and the primary buttons in cyan. Severities are red (critical), orange
(high), amber (medium), acid green (low) and cyan (info).

Both themes share the card controls:

- **(i)** beside a card or section title explains it in a sentence or two;
  Esc or a click elsewhere closes the explanation.
- **CHART / TABLE** shows the numbers of a chart as a table: the timeline
  in the drawer, the Tracing timeline and severity bar, the file structure of the
  PE/ELF binary analysis, the file map strip of the PE analysis and every
  chart card under [Charts](#charts) (not the sparklines in the tiles). The
  choice holds per card until the page is reloaded.
- **Sortable tables:** a click on a column head sorts ascending, a second
  click descending (↕ / ▲ / ▼). Numbers sort numerically, times
  chronologically, empty cells last. The order survives the table being
  rendered again: the Alerts tab when the alerts refresh (every 5 s) brings
  new ones, Sysmon and the pipe events after Refresh or a filter change. The
  Tracing event list sorts the same way.
- **Dashboard tiles** open what they count: TOTAL ALERTS the Alerts tab, its
  high / med / low counts the Alerts tab filtered by that severity (high
  includes critical, low includes info), PROCESSES TRACKED the process list,
  SERVICES ONLINE the service cards, DETECTION RULES the help on the detection
  rules and SCANNER TOOLS the ThreatScan tab.

Tiles and column heads also take Enter and Space. The **Alerts** tab (see the tab
table in the repository's [README](../README.md#web-ui-tabs)) exists in both themes.

## Charts

The Web UI draws its charts itself, as SVG (no chart library). They take
their colours from the theme, so ✶ recolours them at once, and every chart
card has an **(i)** and **CHART / TABLE** (the sparklines in the tiles are
not cards and have neither): the table lists the same numbers and sorts like
the other tables. Screenshots:
[Dashboard & Alerts Charts](#dashboard--alerts-charts).

| Where | Chart | Shows | Click / drag |
|-------|-------|-------|--------------|
| Dashboard | Sparklines in TOTAL ALERTS and PROCESSES TRACKED | Alerts and newly seen processes per day over the last 45 days | — |
| Dashboard | **ALERT ACTIVITY** | Alerts per hour, day or week, stacked by severity, for **24H / 7D / 30D / ALL** (default ALL) | A drag across the bars narrows the donuts to that range (a chip; its × goes back to the preset); a bar opens the Alerts tab filtered to its period |
| Dashboard | **SEVERITY**, **CATEGORY** | Donuts of the range with name, count and share; the six most frequent categories, the rest as *other categories* | A segment or a legend row opens the Alerts tab with that severity or category, within the range |
| Alerts | **SEVERITY**, **ENGINE** | Pies of the alerts the filters let through | A slice or a legend row shows only its severity (the chips in the filter bar switch severities on or off) or chooses its engine |
| Alerts | **OVER TIME** | The same alerts per hour, day or week, stacked by severity; a span of up to about 20 hours in steps of 1 s to 30 min (at most 40 bars) | A drag across the bars narrows the tab to the bars it covers, a click on a bar to its period |
| Alerts | **FLOW: ENGINE → RULE → PROCESS** | Sankey of the same alerts: the six most frequent rules and processes, the rest as *other rules* / *other processes* | A node sets its engine, rule or process, a band both of its ends |
| Sysmon | **EVENTS OVER TIME** | The loaded events per period (seconds, minutes or longer, by their span), stacked by event type | A bar sets a time window (Shift+click widens it to another bar), a legend row the event type |
| Sysmon | **PROCESS → EVENT TYPE** | Sankey image → event type: the six most frequent images, the rest as *other images* | A node sets its image or event type, a band both of its ends |
| ThreatScan | **SCORE HISTORY** | A point per scan, oldest left: Aether and Exit Capture at their evidence score, with dashed lines at SUSPICIOUS 2 and MALICIOUS 6; every other tool in the lane *no score* (EMBER2024's probability in the tooltip); coloured by verdict | A point opens its scan in the history list, scrolls to it and marks it |
| Submit | **VERDICT HISTORY** | A bar per submission, oldest left, as high as its verdict's score on the verdict's own scale (SUSPICIOUS from 1, MALICIOUS from 3) and in its colour; grey: *not evaluated* | A bar opens its results, as its Results button does |
| Submit, detail panel | **VERDICT FLOW** | Sankey of a detonation's findings: process → kind (LitterBox score, EDR alerts, live memory, exit capture, network beaconing, named pipes) → *counted* / *not counted* | — |
| Graph | **ACTIVITY MIX** | Donut in a process node's detail: the Sysmon activity of that process instance (network, DNS, file, registry, named pipes, the injections it made); its alerts as a number beside it, not part of the ring | — |

- **Click filters:** a time range, category, rule or process (Alerts) and a
  time window, image or event type (Sysmon) set by a click (in the Alerts
  tab also by a range drawn across OVER TIME) show as chips in the filter
  bar; the × of a chip takes that filter off, and in the Alerts tab BACK
  takes the last step back (see *Drilldown*). A severity or an engine sets
  the filter bar's own controls. The count of the table ("n of
  m" in the Alerts tab, "Showing n of m events" in Sysmon) is then exactly
  what the part counted. Some parts set no filter: a bucket (*other rules*,
  *other processes*, *other images*, *other categories*) and every band into
  or out of one (*other rules* → a process, *other images* → an event type),
  which stand for several names and would list more than they show; the
  alerts without an engine and a severity no chip names, which no control
  of the filter bar selects; and a bar without alerts or events, or a range
  drawn across such bars only, which would list nothing.
- **Drawing a range across OVER TIME:** press on the bars and drag by at
  least 5 px: a dashed box over their whole height snaps to whole bars, as
  on ALERT ACTIVITY. Letting go narrows the tab from the start of the first
  to the end of the last bar it covers, so the table lists exactly what
  those bars counted. The bars then divide the range anew: a day in 24 bars
  of an hour, 10:00–12:00 in 24 bars of 5 minutes. A range that does not
  begin and end on a full minute is named with seconds. New alerts (every
  5 s) do not redraw the bars while a range is being drawn; they are drawn
  once the button is up.
- **Drilldown (Alerts tab):** a click on SEVERITY, ENGINE, FLOW or a bar of
  OVER TIME, or a range drawn across OVER TIME, is a step when it changes a
  filter (the same slice clicked again is none); so is every jump from the
  dashboard with a filter. While there is a step, a bar between the head of
  the tab and the charts shows **‹ BACK** (its tooltip names where it
  goes), DRILLDOWN, the path and the count ("n of m alerts"). The path
  reads like
  `ALL ALERTS › 27 Jul › 27 Jul 10:00–12:00`, the current step last; of
  more than three steps the oldest fold into "…", whose tooltip names them,
  and a long name is cut (its tooltip has it in full). BACK takes the last
  step back: the filters it changed get the values they had before it. A
  step in the path jumps back to the state after it, ALL ALERTS takes every
  step back, and the bar disappears. What you set in the filter bar
  yourself (the severity chips, the engine choice, the search, the × of a
  chip) is no step, and BACK never undoes it: the steps forget a filter you
  change that way, and a step leaves the path only once it sets no filter,
  so the path names only what is still in effect (the step of a band,
  `Sigma · rule: Run Key`, stays as `rule: Run Key` when you choose the
  engine yourself). A jump from the dashboard (a high / med / low count of
  TOTAL ALERTS, a bar, a donut segment or legend row) starts a new path
  with one step, named `Dashboard: …` (for example
  `Dashboard: CRITICAL + HIGH`); BACK then shows all alerts and stays in
  the tab. TOTAL ALERTS itself sets no filter and makes no step. The steps
  last until the page is reloaded, as the filters do.
- **Charts and filters:** the charts of the Alerts and Sysmon tabs count
  everything the current filters let through (the Alerts table lists the
  newest 2000 of it, the charts all; Sysmon: all but its time window, which
  the bars mark; the window narrows the table). Both tabs scroll as a whole
  while the filter bar stays at the top (in the Alerts tab right under the
  drilldown bar); a click on the dashboard opens the Alerts tab at its top.
- **Times:** bars follow local hours and days. An alert or event without a
  readable time, or with one before 2000 or more than a day ahead (a sample
  can set the clock), is in no bar: a note under the bars counts those, and
  the pies, donuts and Sankeys of the same filter include them. Sigma's
  level `informational` counts as info.
- **Sankeys** are drawn by square roots, so small flows stay visible;
  **LINEAR** shows true proportions.
- **VERDICT FLOW** counts each finding once, as the results list it: every
  EDR alert (those beyond the 50 the server lists flow from *(not listed)*),
  the LitterBox score when it added points to the verdict (4 of 10 or more;
  it flows from *(sample file)*) and every memory finding by its source;
  *named pipes* counts the pipe findings, not the pipes the Named Pipes tab
  counts. A memory finding is *counted* while the memory evidence reaches
  SUSPICIOUS and it keeps a weight, also one marked "uncorroborated — weight
  reduced"; findings the host baseline suppressed, repeats capped at weight
  0 and all findings of an evidence below SUSPICIOUS are *not counted*.
- **Stored verdicts:** the server keeps a detonation's verdict (label and
  score) on its submission each time it computes the results: every poll
  of the Submit tab, every opening of the results, the MCP tools that read
  them. It goes to the submission of the run it was computed for: the
  sample run as that PID, without a PID the one of the sample that ran
  without (LitterBox only). Results for a PID none of the sample's
  submissions ran as, or without a PID for a sample that always ran with
  one (`tdc_detonation_results` with a hash only), are stored nowhere.
  VERDICT HISTORY shows the last verdict stored, so it can be provisional: if
  polling stopped early or services were offline then, it is the verdict of
  that moment. Opening the results again computes and stores it anew;
  submissions from before verdicts were stored stay grey until then.
- **Polling:** the charts of the dashboard and the Alerts tab count again
  only when the alerts or the range change, not on every refresh (the
  alerts every 5 s, the dashboard every 10 s), and not while their tab is
  hidden.

## Network analysis

The NETWORK tab turns a packet capture (pcap or pcapng) into a report: import
one, or open a stored report. The import takes a mode - *online* when the real
internet answered the sample, *isolated* when the chamber's own server did, so
an upload or a login there is an attempt and not a success - and optionally the
SHA256 of the detonated sample, whose detonation results then carry the newest
such report as `network` and score its findings in the verdict. The weights of
the network findings are proposed values, not yet calibrated on real runs; that
waits for Phase 3, whose C2 listener keeps a beacon alive long enough.

- **OVERVIEW** says what the rules in `rules/network/default.yaml` and the
  evidence model (source `network`, apart from live memory) found, and what
  could *not* be decided: a rule that timed out, a spent regex or hash budget,
  a capture cut by a cap, a step that failed. That is not the same as nothing
  found, and a verdict built on such a capture is marked INCOMPLETE. Findings
  the baseline knows and findings another finding absorbed are listed apart;
  EVENTS BY TYPE has a CHART / TABLE switch. The report of a session adds a
  SESSION block: the reasons it is incomplete, whose the events were (the
  sample's, scored, and what was set aside and why), the attempts the isolation
  blocked, what the session cannot see, the passthrough names (recorded, not
  forwarded), names without an address of their own, the ports held and bound
  on demand, the catch-all's profiles, the extensions and the clean-up. The
  report of a capture that a recording of the network cards left adds a
  RECORDING block instead: the recording it came out of, every reason that
  recording is not to be read as a complete one, and the window of every
  submission the report names
  ([The red record button](#the-red-record-button)).
- **CONNECTIONS, DNS, HTTP, TLS, FILES and IOCs** list the events, sortable.
  A session's tables also say whose each event is (its origin) and how its
  process was found. Files are shown by hash and kind only and are never opened
  or run.
- **Capture baseline** learns what a clean machine does on the wire from a
  capture of the clean VM, analysed without the baseline.

The Submit tab draws a Network panel from the report a run's results carry. The
routes are under [Network](api.md#network). Tracing shows a session's events
of the selected process and the processes it started; an imported capture
knows no processes, so its events are shown capture-wide.

### The red record button

**RECORD THE ADAPTER**, the red button above SESSION in the NETWORK tab, records
every network card of this machine with Windows' own `pktmon` — nothing is
installed for it, and no driver is added — and every sample submitted while it
runs comes out as a capture of its own, cut out of that one recording by time.
It records the wire beside a detonation and is no replacement for one: it may
run during an isolated session, and that session's own report still drives the
verdict. What it is worth beside an isolated session is measured and small —
that session's traffic never reaches a network card, see below.

One control, and its label is its stage: `RECORD THE ADAPTER` → `STARTING…` →
`RECORDING` → `STOPPING…` and back. The band beside it says what is happening
and either what a press would do or why there is none to make. The panel under
it is the recording itself: its id, ELAPSED and REMAINING, the submissions
counted, the FOLDER it writes into, one row per submission with its window as it
comes in, and after the stop the capture files to open in Wireshark with the
report of each one.

**What a submission's file holds — read this before using one.** A submission's
file holds **the traffic from that submission to the next one**, or to the stop
of the recording when it is the last. It is *not* the detonation's span, and
nothing here knows when a detonation ended. If the sample is still talking when
the next sample is submitted, the rest of its conversation is in the **next**
submission's file, under the next submission's name, and neither file says which
packet was whose.

In exact terms:

- A window **starts** at the moment its submission was sent, less up to 2 s of
  lead, so that the SYN of a connection begun just before it is in the file.
  *Up to*: the start is never before the recording itself, so a sample sent in
  the first seconds of a recording gets less lead than that, or none at all when
  it was sent at the press. That is why the panel's pill reads
  "up to 2 s of lead" and the report says "up to 2 s before its submission was
  sent", neither of them a flat two seconds, and why every row carries its own
  SENT (UTC) beside its WINDOW (UTC): the lead a window really had is read off
  those two rather than believed from either sentence.
- A window **ends** where the next window starts — the next submission's moment
  less the same lead — or at the stop of the recording for the last submission.
  Not at the next submission's own moment: the lead has to come out of
  somewhere, and taken out of nothing both files would hold those seconds, which
  is one packet in two files and a false statement about one of them.
- The windows are half-open, `[start, end)`, so adjacent windows meet exactly
  and are disjoint: no packet of the recording is in two files.
- Two submissions closer together than the lead leave the earlier window ending
  *before* its own submission was sent, so its file can hold nothing of what
  that submission did. That is said rather than hidden: the row's own note and
  the recording's INCOMPLETE name the submission that took the seconds and say
  that the traffic is in the window that follows, where it cannot be told from
  the traffic of the submission that one is named for.
- Whatever a window comes to, its packets are in `adapter.pcapng` as well, the
  capture of the whole recording: a window is a cut of that file and never the
  only copy of those packets.

**It cannot say whose traffic it was.** A recording gives the attribution no
Sysmon reader and accepts no connection of its own, so **no event of it carries
a process**, whoever sent it. The analysis is still the one a session runs and
never a bare import — TDC's own traffic is set aside by name and by pid, or the
sample's own upload (the browser is on the host, and the `POST /api/submit`
crosses the very wire being recorded) would stand in the sample's own report as
a file that crossed the wire. But events no process could be named for are not
scored: OVERVIEW says **COULD NOT DECIDE** with their count and the reason, and
a verdict built on such a report carries `Network analysis incomplete (...) -
not everything the sample did is in this verdict`. A CLEAN beside a recording
therefore does not say that nothing happened; it says that nothing could be
shown to be this sample's. "Whose traffic was this?" is asked in the report of a
submission's window and, today, cannot be answered there either. The one kind of
event scored without a process is a lookup through Windows' DNS Client service
to a name that is neither housekeeping nor one TDC itself contacts — those are
set aside first — which is scored whoever asked it, so that a sample's DGA
lookups do not vanish.

**A recording's report never displaces a session's.** A window's report carries
its sample's hash, so it is kept in that sample's index as an imported capture's
is, and the Submit tab's Network panel draws it when there is nothing else. The
newest report that is **not** a recording's wins, though: the session's richer
report — the attribution, the attempts the isolation blocked, its own reasons for
being incomplete — still drives the verdict, and beside an *isolated* session a
recording adds little to it (what it does and does not hold is below). Beside an
**online** detonation it is the one record of what really crossed the wire.

**Every file becomes a report.** The stop runs each capture through the analysis
an import goes through, so nothing in the analysis learns that a capture came
from here: one report of the whole recording (`kind` `adapter`) and one per
window that held a packet (`kind` `submission`), each opening in the NETWORK tab
like any other. The mode is `online` — these are the packets that really went
over the wire. A fake-internet session that ran beside the recording is a *note*
in the report and never its mode: what reached that session's names was answered
by TDC's own servers inside this machine — and those servers sit on addresses of
this machine, so that traffic went back through the stack over no network card.
The note says so, because it was measured twice: of the 44 and the 24
conversations two sessions' own generated captures held, the recording of the
same minute held two packets and then none at all. A recording beside an
isolated session is the wire that session is not talking on.

In OVERVIEW such a report carries a **RECORDING** block: the recording's id and
how long it ran, every reason that recording is not to be read as a complete one
(as INCOMPLETE, and a reason there can be another window's — what cut the
recording short is a reason for every file that came out of it), and the window
of every submission the report names: all of them in the report of the whole
recording, its own alone in a window's report. The block states the rule above
where a report is read — a window begins up to 2 s before its submission was
sent, never before the recording itself, so it is not that submission's own
span, and SENT (UTC) on a row is the moment it is counted back from.

**What it keeps.** Under `C:\dumps\network\rec-<time>\`: `adapter.etl` (pktmon's
own capture file, which no tool off Windows reads), `adapter.pcapng` (what
`pktmon etl2pcap` makes of it, and what every window is cut out of), one
`submission-<id>-<the first 16 hex digits of its SHA256>.pcap` per submission
whose window held a packet, and `recording.json`, the recording as its status
says it, so the folder says for itself what it holds. A window is a classic pcap
of one link type, which is why it is `.pcap` and not `.pcapng`. The panel's links
fetch `adapter.pcapng` and the windows one name at a time
(`GET /api/network/recording/file`): that route takes a name of the recording it
holds and no path of this machine, so no text of a client becomes a path on the
VM, and it serves what that recording wrote and nothing else — not the `.etl`,
which no tool off Windows reads, and nothing of a recording the recorder no
longer holds. The files are not locked behind those links, though: `C:\dumps` is
one of the folders `/api/file/download` serves
([Opening a file](rizin.md#opening-a-file) names them), and the recordings sit
under it, so a capture can be fetched by its path as well. **And by whoever
reaches the web UI, a detonated sample included.** This is a property of the
machine and not of the red button — the recording adds no readable folder,
`C:\dumps` was one already — but what it puts into that folder is the wire:
these routes have no login, and a request from inside the guest reaches them (a
`DELETE /api/network/session` from the loopback, the guest's own address or
`198.18.0.0/15` is carried out, and a sample without administrator rights can
make one). So a sample running in the guest can ask `/api/file/download` for a
recording's `adapter.pcapng` by path and read it — and what a recording holds is
the operator's own traffic too: the browser on the host talks to this web UI
over the very adapter being recorded, and that is the heaviest wire measured on
this chamber (the FIREWALL tab polling its connections, 288 MB a minute, below).
A sample that fetches the file reads the operator's own session with the web UI.
Serving fewer folders would not change it while `C:\Users` is one of them; a
login on `/api/file/download` would, and that is a question of that route.

**What to keep in mind:**

- **One recording at a time**, because `pktmon` has one capture: a second start
  is refused with 409, and none can start while one is being stopped or while
  the web UI is still taking back what a recording of a killed web UI left.
- Only on the chamber's Windows: off Windows, and without the network packages,
  the recording routes answer 503.
- **The start and the stop run in the background** (202, then follow the
  status), as a session's do: a request left open while pktmon starts, or while
  the whole recording is converted, cut and analysed, would never get its
  answer. The stop is the long one — it stops the capture, converts it, cuts
  every window out of it and makes every report before the recorder is idle
  again.
- It **stops itself** 60 min after its start, twice a session's hard cap of
  30 min: room enough for a whole session, including one that started after the
  recording did. It is no promise that a recording never ends in the middle of
  a session — one begun 50 min into a recording is still cut at the cap.
- **A sample with administrator rights can run `pktmon stop`.** The recording
  notices that its capture is gone, says so in INCOMPLETE and names the last
  moment it really holds — or says that how far it got cannot be told, when the
  capture holds no packet that can be read and dated — instead of claiming it
  recorded up to its own stop.
- **A stop is not told from whose it was.** These routes have no login, as the
  session's have none, and nothing of a recording notes where a request came
  from: the reason of a stop reads "the operator stopped it" whoever asked for
  it, a request from inside the guest included. A session's stop names the
  address it came from; a recording's does not.
- The capture file has a size limit, and reaching it is **worse than it was
  thought to be**: pktmon's log mode is circular (its own `start` says so), so
  what goes at the limit is the **oldest** packets, not the newest — and measured
  on the chamber a loaded capture does not always hold its whole span even below
  its limit (with a small limit two came out holding no packet at all, with a
  large one the same load came through whole). The limit is therefore set large
  (`SIZE_MB`, below). If it is reached anyway, INCOMPLETE says so, names the last
  moment the recording holds — or says that how far it got cannot be told — and
  says that the beginning is what is missing, because a submission anywhere in
  such a recording would otherwise read as having been quiet.
- **What a recording of an isolated session does and does not hold.** The red
  button may be pressed while the fake internet runs, and it records — but not
  that session's traffic. Its servers sit on this machine's own `198.18`
  addresses, so the packets never reach a network card: measured twice, of the
  44 and the 24 conversations the session's own generated `capture.pcap` held,
  the recording of the same minute held **two packets** (a SYN and its
  retransmission) and then **none at all**, and neither run held either of two
  marked UDP datagrams. `--comp all` makes no difference (it only logs every
  packet four times). So a recording beside an isolated session is the wire
  that session is not talking on; it is a recording of an **online** detonation
  that holds what crossed the wire. Nothing in the report says this for itself —
  read it here.
- **Nothing is invented.** A window with no packet in it gets no file (an empty
  capture reads to every tool as "nothing happened on the wire"), and a file
  whose analysis failed gets no report — each with its reason on the row or in
  INCOMPLETE. A conversion that failed leaves the `.etl` and is said in both
  shapes it comes in: with no converted capture there is nothing to cut from, so
  no window is cut and no report is stored; where the conversion began and broke
  off part-way, the windows *are* cut out of as much of it as was written, and
  every report of that recording says the recording is not a whole one.
- A submission the clock could not time gets no window, and one that was sent
  inside a recording but reached the recorder only after that recording had
  stopped has a window in no recording at all: the panel lists it as sent while
  a recording ran and noted only after it had stopped, and names the folder
  whose capture of the whole recording holds its traffic.
- **What a killed web UI left is taken back when the next one starts**: a
  capture still running is stopped (nothing owns it any more, and until it is
  stopped nothing can record), and the folders of recordings that never stopped
  are named and left as they are — their capture file may hold a detonation's
  traffic.
- **The disk.** Only the newest few recording folders are kept, and of those only
  as many as a byte budget holds — all of them counted together, the newest
  included. All three numbers are measured (`webui/net_record.py`). What a minute
  of recording **costs the disk**, folder and all: **4.0 to 8.4 MB** on a quiet
  wire (three recordings: 4.0, 8.0 and 8.4 MB a minute), **29 and 105 MB** in two
  runs through the button with a detonation beside it — the same length and the
  same sample, the wire differing — and **288 MB** when
  the operator's own FIREWALL tab is polling its connections over the recorded
  adapter — the heaviest wire measured on this chamber, and TDC's own traffic
  (that last figure is the two files of a raw capture, so it is a floor for a
  folder of that wire). Of
  that, the `.etl` itself is 1.0 to 2.0, 9.0, 44.1 and 142.8 MB a minute; the
  converted capture is 1.01 to 3.12 times the `.etl`, and a whole folder is
  **2.4 to 5.4 times** it — the top of that range when a submission's window
  covers much of the recording, because that cut is a second copy of what it
  holds (the largest measured was 24 % of its folder). Hence `SIZE_MB = 10240` (a large limit, see above), `KEEP = 5` folders
  and `BUDGET_BYTES = 24 GiB` for all of them together — which holds two whole
  recordings of the longest a session may run at that heaviest rate **with that
  cut share allowed for**, so the one before the current is not pruned away for
  being long. The newest is never removed, so a folder bigger than the whole
  budget leaves only itself.

### Fake internet: the isolated session

![The NETWORK tab while a fake-internet session runs: the SESSION panel says isolated RUNNING with the time left, the events so far, the sample and its SHA256, the extension it took for first contact, and EXTEND and STOP; under it the report the session before it left, with its counts, the one reason it is incomplete and the addresses it blocked and never answered](../static/fake_internet.png)

A run of it, 29 s: the Submit tab's Network field, a real isolated detonation of
a harmless probe, the session from starting through running to its own end, and
the report it leaves with every pane of it —
[fake_internet.gif](../static/fake_internet.gif), or
[fake_internet.mp4](../static/fake_internet.mp4). What both of them show is
under [What the recording shows](#what-the-recording-shows).

How it works and what to keep in mind, 45 s with a caption on each step:
[fake_internet_howto.gif](../static/fake_internet_howto.gif). It is recorded
live as well, a second isolated run of the same probe: the Network field, the
FIREWALL tab's ISOLATED left open (looked at, not pressed), the submission,
the SESSION panel counting down with EXTEND and STOP, the quiet end after 2:09
with everything given back, and the report with its one reason for INCOMPLETE,
the probe's blocked `203.0.113.7` and the IOCs.

**What to keep in mind:**

- `online` is the default and changes nothing. `isolated+passthrough` records
  its names in the report and, in this phase, forwards nothing.
- Switch the FIREWALL tab's ISOLATED or CUT off first: under it a session (an
  isolated submission included) is refused with 409.
- One session at a time: a second start, and an online submission, is refused
  with 409 while one is under way.
- At its end (quiet, STOP or the cap) the session gives everything back: the
  adapter's addressing, the isolation rule, the fake internet's addresses, the
  session CA, the system proxy and the audit setting. What could not be taken
  back is named in the SESSION panel.
- A sample with administrator rights can remove the isolation: it is the
  guest's own firewall, not the hypervisor's. The report is then incomplete.
- A stop from inside the guest is carried out (the routes have no login), and
  the report is marked incomplete.
- What crossed the wire is kept as `files\*.bin` and never opened or run.

The Submit tab's **Network** field says who answers the sample's network:

| Mode | What happens |
|------|--------------|
| `online` (default) | Nothing changes: the VM talks to the real internet, no session starts. While a session is under way (or the recovery at the web UI's start runs) an online submission is refused (409): its sample would run in the isolated network. |
| `isolated` | TDC answers every outgoing connection itself (DNS, HTTP, HTTPS, SMTP, FTP, IMAP, POP3, a catch-all for the rest), so an upload or a login is an attempt and not a success. |
| `isolated+passthrough` | As `isolated`, with a free field of names (`host` or `ip:port`, separated by commas, spaces or new lines). In this phase the names are recorded in the report and nothing is forwarded: the lookup gets no answer and the isolation blocks every other way out. The report says so. |

Every name the sample looks up gets an address of its own from `198.18.0.0/15`
(registered on the VM's adapter when it is first asked for), so the server knows
which name was meant. While a session runs the VM is cut off from the real
network: a firewall rule (`TDC-NET-ISOLATE`) blocks everything but that range
and the loopback.

**One session at a time.** A second start (a submission in an isolated mode
included) is refused with 409 while one runs, starts or stops. A submission in an
isolated mode starts its session before the agent is called.

**Not under the FIREWALL tab's ISOLATED or CUT.** A session (a submission in an
isolated mode included) is refused with 409 while the FIREWALL tab holds
ISOLATED or CUT in any stage but open, and the Submit tab shows the reason:
switch ISOLATED/CUT off first. The tab's ISOLATED or CUT press is refused with
409 while a session is starting, running, stopping or recovering (the FIREWALL
tab shows why); leaving ISOLATED always works. Measured on the VM: under
ISOLATED the sample does not reach the fake servers on the guest's own `198.18`
addresses (only loopback), and the stop gives the adapter back to DHCP while
DHCP is blocked, which left the VM on `169.254` without network.

**The start and the stop run in the background.** A request that is open while
the session writes its isolation rule or switches the adapter never gets its
answer (measured on the VM: the start, the stop and the submission all timed
out, though the guest had finished). So `POST` and `DELETE /api/network/session`
answer 202 at once, and an isolated submission answers 202 with the id of the
submission; the work starts once that answer has gone out. The Submit tab then
says that the session is starting and follows `GET /api/network/session` until
the submission is done, and draws its results as for an online submission (an
error when the session could not be started, and the sample was not run, or the
agent failed, and the session was stopped). The NETWORK tab's STOP says
"Stopping" and shows the end (the report, what the take-back left undone) once
the session is idle. An online submission answers at its end, as before.

#### What the recording shows

The recording is a real run, not an arrangement: the probe is
`scripts/smoke/phase2-probe` of the Phase 2 smoke test, which only talks to the
network and exits, submitted through `/api/submit` with `netmode=isolated`. The
session went `starting` → `running` → `stopping` → `idle` by itself and left the
report the second half walks through. Every number below is read back from that
report, not from the picture:

| In the recording | Read back from the report |
|------------------|---------------------------|
| 284 packets, 44 flows, 75 events | `packet_count`, `flow_count`, and 26 conn, 21 dns, 15 http, 13 tls |
| 27 the sample's, 48 set aside | `in_tree`: 27 true, 48 false; by `origin` 27 the sample's, 40 housekeeping of Windows, 8 unattributed |
| INCOMPLETE, one reason | four ports of the fake internet (1337, 8000, 8080, 8888) are held on that machine by TDC's own services, so addresses of it got no listener of their own there and connections to them are **not** recorded |
| BLOCKED, NOT ANSWERED (2) | `203.0.113.7`, the probe's hard-coded TEST-NET-3 address with no lookup before it, one attempt; and `172.211.123.250` of a process outside the tree, five attempts. Both `answered: false` |
| EXTENSIONS (1) | reason `first contact`, +60.9 s |
| 11 indicators, 0 findings, 0 files | `iocs` 11, no rule hit and no active finding, which the OVERVIEW says is not the same as nothing found |
| CLEAN-UP | `firewall_removed`, `adapter_restored` and `ca_removed` true, `addresses_left` 0, `connections_closed` 0, nothing `failed` |

The still above is of a different run of the same probe, caught while its
session was still running: 289 packets in 36 flows, 67 events, ended quiet after
2:37.

**How long a session lasts** (the NETWORK tab's **SESSION** panel shows the time
left, the events and every extension with its reason):

- It starts with a budget of 300 s.
- It ends by itself when the sample goes quiet: 60 s without a network event,
  never before 90 s. After a first contact the deadline is at least that contact
  plus 360 s, and a periodic pattern (a beacon) extends it to four intervals
  from the first contact, so that a beacon with 300 s sleep is measured and not
  cut after one check-in.
- The hard cap is 30 min after the start; nothing extends past it.
- **STOP** ends the session at once and takes everything back; **EXTEND**
  (by 60 s, 300 s or 600 s) adds time, up to the cap, and holds the quiet end
  off until the new deadline.

**A stop or an extension from inside the guest.** The session routes have no
login, and the isolation lets the loopback through, so a program in the VM
without admin rights can stop or extend the session itself. Such a request
(from the loopback, the guest's own address or `198.18.0.0/15`) is carried
out, since an operator at the VM's console may do the same, but the stop ends
the session as `guest` instead of `operator`, the log and the report's
`session.controls` name the address it came from, and the report is
incomplete ("the session was stopped from inside the guest ... possibly by the
sample"). A stop or an extension from the host's browser is recorded with its
address too and changes nothing else.

**The sample does not outlive the isolation.** Before the stop takes the
isolation back, it ends the sample's processes: the pid the agent said it
started the sample as, and every member of the sample's process tree that has a
pid. It never ends one of TDC's own processes (the web UI, the agent and the
other services found at the start), one of Windows' own (`svchost.exe`,
`explorer.exe`, `lsass.exe` and the like, by the exact folder the running
program is in: System32 or SysWOW64, `%SystemRoot%` itself for `explorer.exe`, a
package of SystemApps, Defender's platform folder; a `svchost.exe` in
`C:\Users\Public`, `C:\Windows\Temp` or `System32\Tasks` is the sample's and is
ended), or a process the sample only injected into; a pid that belongs to
another program by now (another image, or started before the session) is left
alone. The report lists each one under `session.sample_processes` (ended, no
longer running, not the sample's, spared, failed). Every member of the tree that
is left running makes the report incomplete ("... may still run, now with the
real network"), and the panel's SAMPLE PROCESSES block shows it as a warning:
an injected-into host still runs the sample's code. If one cannot be ended, the
stop says so loudly: the step `sample` is in what the take-back left undone, and the
isolation is still taken back, because the VM must never be left without its
network. A sample whose processes are ended this way is no longer there for a
memory scan after the session; the scans start at the submission, so they run
before.

**Session CA.** For HTTPS the session makes a certificate authority and puts it
into the machine's trusted roots *only while the session runs*; it is removed at
the stop and, if one was left, at the next start. The store is the machine's:
Windows' own clients accept it too during that time.

**What it keeps.** Under `C:\dumps\network\<time>_<sha256-prefix>\`: `capture.pcap`
(written by TDC: what the sample sent, as a real network would show it),
`events.json` (every event with all its fields), `report.json`, `files\*.bin`
(what went over the wire; never opened or run) and `session.log`. The newest 20
folders are kept. The report is also stored and opens in the NETWORK tab like an
imported one.

**What is scored.** Everything is recorded, but only the events of the sample's
process tree count in the verdict. TDC's own services, Windows' housekeeping
(connectivity check, update, time) and traffic no process could be named for are
kept in the report and `events.json`, counted and explained, and not scored. A
report is marked **incomplete** (and the verdict says so) when it could not be
the whole story: the isolation rule was removed during the run, events had no
process, events of processes outside a tree that is not known in full were set
aside, the capture or the recorder dropped something, or the capture was cut.

**What it does not see (accepted gaps).**

- **UDP is a gap.** Only ports bound in advance are served: 53, 69, 123, 137,
  161, 443, 500, 1194, 1900, 4500, 5353 and 51820. DNS (53) and NTP (123) are
  answered; the datagrams on the others are logged as `udp` events and not
  answered. UDP to any other port is dropped by Windows before a server sees it
  and is not in the capture. A datagram that is not DNS is received on a
  socket bound to every address, so in the capture its destination is the shared
  address, not the one the sample sent it to (a named gap).
- **The system proxy** is set for the session as well: WinINet machine-wide
  and WinHTTP point at the fake internet's proxy on `127.0.0.1:8899` (bypassing
  only `<local>` and the loopback), so a program that follows it (WinINet,
  WinHTTP, .NET) reaches the fake servers even without a DNS lookup of its own. A
  request in absolute form (`GET http://name/...`) is answered as the HTTP server
  answers that name, and `CONNECT name:port` as TLS with a certificate for that
  name; the name gets its own address like a looked-up one and the capture shows
  the connection to that address. `report.session.proxy` says whether the proxy
  was set and which names went through it. Its registry values are kept in the
  adapter's note before they change and given back byte for byte at the stop,
  after a failed start and by the recovery; a proxy that could not be read,
  bound or set leaves the report `incomplete`. See
  [Troubleshooting](troubleshooting.md#a-network-session-left-the-machine-changed).
- **A hard-coded IP address** (no DNS, no proxy) is seen and blocked, never
  answered. The address, port and process come from two sources: the SYN_SENT
  rows of the TCP table, read during the session (that Windows shows a
  connection the firewall blocks as SYN_SENT is not verified: on the test VM it
  never did), and the Windows Filtering
  Platform's audit of the connections it blocked (Security event 5157). For the
  session the failure audit of the subcategory Filtering Platform Connection
  (`{0CCE9226-69AE-11D9-BED3-505054503030}`) is switched on; its setting before
  is kept in the adapter's note and put back at the stop, after a failed start
  and by the recovery at the web UI's start. The events of the session's span
  (outbound, to an address outside `198.18.0.0/15` and the loopback; multicast,
  broadcast and link-local ones, Windows' own LLMNR, mDNS, SSDP and NetBIOS,
  are only counted as `local_set_aside`; at most
  5000, oldest first; a read that reaches the cap makes the report
  `incomplete`) are read at the stop and merged with the SYN_SENT rows by
  address, port and pid; each attempt says which source saw it (`sources`
  `syn-sent`, `wfp-audit`). With the audit read, an empty list is "none seen" by
  both; without it (the setting could not be read or changed, the log could not
  be read) the note says why and that the SYN_SENT rows alone cannot say "none
  made". The sample's attempts
  are indicators of the report (`ip`, with the port, the process and the source
  `blocked`), listed in IOCs and in the Submit panel; those of other processes
  are listed in the session block of OVERVIEW only.
- **A sample with administrator rights** can remove the isolation rule: the
  isolation is the guest's own firewall, not the hypervisor's, and the sample can
  also see the fake servers. The report is then `incomplete`. A hard isolation
  is the hypervisor's (QEMU `restrict=on`, a private Hyper-V switch), set at
  boot and not per detonation. See
  [Troubleshooting](troubleshooting.md#a-network-session-left-the-machine-changed).

## Syscalls

The map of every syscall of `ntdll.dll` and `win32u.dll`, one cell each, from
the NTSleuth baseline of this build. **What the tab is for, what a measurement
can and cannot prove, and every reading it refuses to make is
[Syscall integrity](memory.md#syscall-integrity)**, which is far longer than
this and is where the substance lives. This page is only the screen: what you
see and how you drive it.

![The SYSCALLS tab with the measurement of a detonated sample on the map: the PAST MEASUREMENT band says it was measured 2026-12-03 14:48:37 by the chamber's clock and is not a scan of now, PID 2208 (injectsim.exe), x64, build 26200.9974, no deviations of 490 stubs, CLEAN 0.00; the legend reads intact 490, hooked 0, patched 0, diverged 0, unreadable 0; the map shows the 490 ntdll.dll cells with one selected; DEVIATIONS says no deviations, every stub measured is as the baseline has it; KNOWN HOOKS is empty under the warning that recording hooks is only for a host you believe is clean; and DETAIL shows NtCreateFile as INTACT with number 0x55 (85), module ntdll.dll, RVA 0x2FC7A0, NTSTATUS, stdcall, the baseline stub bytes with 20 bytes compared and the note that the bytes read are not kept with a past measurement, eleven parameters with their types and SAL annotations, and the C signature with a COPY button](../static/syscalls.png)

**Three things to drive.** The **filter** narrows the map and the catalog under
it by name, number or module. A **cell** opens DETAIL beside it, which carries
the baseline's entry for that syscall and, at its foot, a link to
[ntdoc](https://ntdoc.m417z.com/) built for *that* name — for the cell above,
`ntdoc.m417z.com/ntcreatefile` — and one to WinGraph. Both open in a new tab and
need a network, which a chamber under isolation does not have. The two
**dropdowns** are what gets drawn: the left one a live process to SCAN, the right
one a measurement the history kept, a detonation's among them.

**The picture above is a past measurement, and the band says so.** That is the
shape of every replay here: the moment it was taken, by the chamber's clock and
without a time zone, and that it is not a scan of now — the process may have
changed since, or be gone. DETAIL adds what a replay cannot have, that the bytes
read are not kept with it.

**A map with no colour is a reading, not an empty screen.** Ten processes scanned
on the project's VM on 03.12.2026, build 26200.9974: every readable one reads 490
intact and nothing else — `fibratus`, `rustinel`, `svchost`, `SearchIndexer`, the
web UI's own Python and the detonated sample itself; Defender's three services
and Sysmon refused the read, and the tab says `cannot read process 4340` rather
than calling them clean. The sample in the picture, `injectsim.exe`, is
**MALICIOUS** on its detonation — from the memory evidence of a reflective load
in its own process, not from this tab. A sample can be malicious and leave
`ntdll` alone, and both readings belong side by side.

▶ **Watch the tab** — 30 s, no sound:
[syscalls.gif](../static/syscalls.gif), or
[syscalls.mp4](../static/syscalls.mp4). The map of all 1,991 syscalls of this
build, filtered down to one name, NTSleuth's entry for it with the stub bytes
and the parameters, the ntdoc link built for that syscall, the detonation's own
measurement put on the map with the band above it, and one query in the GRAPH
view at the end: `shell32.dll` asked for `VirtualAlloc` draws
`shell32.dll` → the api set → `kernelbase.dll!VirtualAlloc` →
`ntdll.dll!NtAllocateVirtualMemory` at `0x18`, with the last step dashed and
marked `curated`, because it is the hand-curated Win32-to-Nt table and not read
from any binary — which the answer says in those words above the drawing. What it does **not** show is a live scan: the process tracker on that
machine held no live process at the time (5,472 entries, every one with an exit
time), so the live list was empty, and the honest way to show a measurement was
the one the history had kept.

## ETW Browser

The ETW tab provides a multi-channel Windows Event Log viewer with automatic threat classification:

| Feature | Details |
|---------|---------|
| **12 Channels** | Sysmon, Security, PowerShell, Defender, WMI, Task Scheduler, BITS, DNS, Firewall, AppLocker, WinRM, Application |
| **Availability Probe** | Channels show ● ACTIVE / ○ NO DATA status on load |
| **Auto-Refresh** | Polls every 5s (toggleable), keyword filter across all fields |
| **Threat Highlighting** | Malicious events highlighted red with threat classification badge |
| **Expandable Details** | Click any event to inspect all data fields; suspicious values marked red |

Threat detection rules cover:

- **Encoded/obfuscated PowerShell** (base64, IEX, downloadstring, bypass, hidden)
- **LOLBin abuse** (certutil, mshta, regsvr32, rundll32, bitsadmin, wmic)
- **Credential access** (LSASS access, mimikatz, sekurlsa, procdump)
- **Persistence** (registry Run keys, scheduled tasks, services, WMI subscriptions)
- **Defense evasion** (AMSI bypass, ETW patching, process tampering)
- **Lateral movement** (explicit credential logon, WinRM, net use)
- **C2 indicators** (suspicious ports, .onion/.tk domains, DNS tunneling)
- **Sysmon IOCs** (CreateRemoteThread, DLL sideloading, ADS creation, process tampering)

## Binary Analysis (PE / ELF)

| Capability | Details |
|-----------|---------|
| **PE Header Analysis** | DOS/COFF/Optional headers, ASLR/DEP/SEH/CFG detection |
| **DiE-Style Detection** | Compiler, packer, protector, linker identification with assessment |
| **Entropy Heatmap** | 64-block Shannon entropy visualization (red >= 7.0 = packed) |
| **Section Layout** | Visual section diagram with RWX permission flagging |
| **ELF Security Audit** | PIE, NX stack, RELRO, stack canary, Fortify, stripped detection |
| **Suspicious Imports** | Categorized: injection, evasion, credential access, networking, crypto |
| **IOC Flags (clickable)** | Expandable detail panels showing matched APIs, detection rules, and explanations |
| **Packer Detection** | UPX, Themida, VMProtect, ASPack, MPRESS via section + heuristic matching |
| **TLS Callbacks** | Anti-debug indicator detection |
| **File Map** | Per-byte class plot, local entropy and structure regions (headers, sections, data directories, overlay, entry point) mapped onto file offsets |
| **Import / Export Trees** | DLL → function trees with suspicious APIs tagged; ELF `DT_NEEDED` + dynamic symbols |

## Reverse Engineering Tools

| Tool | Purpose |
|------|---------|
| **Detect It Easy (DiE)** | PE/ELF/Mach-O identification — packers, compilers, protectors |
| **WinDbg (Preview)** | Kernel/user-mode debugger — crash dumps, live debugging, TTD |
| **Ghidra** | NSA RE framework — disassembly, decompilation, scripting |
| **rizin + rz-ghidra** | Reverse engineering in the browser ([Rizin](rizin.md) tab): analysis, disassembly, control flow graph, decompiler, console |

---

## Demo

Screenshots from the ARM64 UTM VM with the test samples used during development
(`shortlived.exe`, `injectsim.exe`, `beaconsim.exe`, `pipesim.exe` — harmless
programs that mimic implant behaviour).

### Service Dashboard (Telemetry theme)

![Dashboard in the Telemetry theme](../static/dashboard.png)

> Stats strip (alerts by severity, tracked processes, services online, loaded
> Sigma/YARA rules, scanner tools), where each tile opens what it counts;
> TOTAL ALERTS and PROCESSES TRACKED carry 45-day sparklines. Below it
> **ALERT ACTIVITY** on ALL: the 9,950 alerts per week from 13 Jul to 16 Nov
> (5 without a time), stacked by severity, beside the **SEVERITY** and
> **CATEGORY** donuts of that range (238 critical, 2,983 high, 6,720 medium,
> 9 low; registry, process, api, file, module). Then one card per service:
> Rustinel, DetonatorAgent and LitterBox, below them Sysmon, Fibratus and the
> AV/AMSI scanner (EMBER2024 and capa follow further down). An offline service
> is struck through and can be launched from its card; all of them are online
> here. The top bar holds ☰ PROCESSES (362 tracked processes; the process list
> and the alert timeline, the 60 newest alerts coloured by severity, which
> TABLE lists as a table, sit in the drawer behind it), the tabs, the service
> summary, Help and ✶, which switches to Cyberpunk.

---

### Cyberpunk Theme (default)

![Dashboard in the Cyberpunk theme](../static/theme_cyberpunk.png)

> The same dashboard in the **Cyberpunk** theme, which a browser without a
> stored choice starts in. The top bar holds ☰ PROCESSES
> (362 tracked processes, opens the process list and the timeline in a
> drawer), the logo, the tabs (Dashboard to Submit, LOGS among them) with the
> active one in magenta, the service summary, the time of the last update,
> Help and ✶, which switches to Telemetry. The summary *5/5 ONLINE* counts the
> five services of the status row (a click lists them); the SERVICES ONLINE
> tile shows *6/6* because it also counts the Detonator. Below
> the head area the stats tiles carry a coloured edge; a click on a tile opens
> what it counts, a click on *3221 high* the critical and high alerts. The
> charts follow in the theme's colours: ALERT ACTIVITY on ALL (its switch
> 24H / 7D / 30D / ALL at the top right), the SEVERITY and CATEGORY donuts,
> then the service cards.

---

### Alerts

![Alerts tab filtered by severity and engine](../static/alerts_tab.png)

> The **Alerts** tab (Telemetry) filtered to the critical and high alerts of
> the fibratus engine: *9 of 9950*. The charts above the filter bar count
> the same nine: SEVERITY 1 critical and 8 high, OVER TIME bars between
> 28 Oct and 16 Nov (under the bars the hint how to use them), ENGINE
> fibratus alone, and FLOW from fibratus through seven rules (six named, the
> rest as *other rules*) to the processes they ran in (a click on a part would
> narrow the list further). The severity chips and the engine are set in the
> filter bar itself, which is no drilldown step, so no drilldown bar shows.
> Below the bar the rows, newest first, each with its time, severity, engine,
> rule, process and PID, and the rule's description. A click on a row opens
> the alert detail; process names that are in the process list (here
> `XtaCache.exe` and `powershell.exe`) are links to the process. Column heads
> sort the table.

---

### Dashboard & Alerts Charts

![Dashboard charts with a range drawn across ALERT ACTIVITY](../static/dashboard_charts.png)

> The dashboard (Telemetry) with a range drawn across **ALERT ACTIVITY**:
> the bars of ALL show the 9,950 alerts per week from 13 Jul to 16 Nov,
> stacked by severity; the range 20 Jul – 16 Aug is marked on them and
> stands as a chip before 24H / 7D / 30D / ALL, whose × goes back to ALL.
> **SEVERITY** and **CATEGORY** count that range only: 6,215 alerts (7
> critical, 1,767 high, 4,441 medium), in three categories (registry 4,441,
> process 1,648, api 126). The TOTAL ALERTS and PROCESSES TRACKED tiles carry their
> 45-day sparklines. A click on a bar or a segment opens the Alerts tab
> filtered to it.

![Alerts tab with its chart strip and the engine, rule and process Sankey](../static/alerts_charts.png)

> The **Alerts** tab with all 9,950 alerts: **SEVERITY** and **ENGINE** as
> pies beside their legends (Sigma 9,694, Yara 237, fibratus 14, litterbox 5),
> **OVER TIME** per week stacked by severity (the week of 27 Jul has 3,372 alerts)
> with the hint how to draw a range below it, and **FLOW: ENGINE → RULE →
> PROCESS** drawn by square roots. It shows the noise at a glance: the
> Run-key rule alone has 6,150 of the alerts, and `MsMpEng.exe` alone has
> 6,190. The six most frequent rules and processes stand on
> their own, the rest as *other rules* (95) and *other processes* (534). A
> click on a slice, a bar, a node or a band, or a range drawn across the
> bars, narrows the tab by a step; no filter is set here (*9950 of 9950* in
> the filter bar), so no drilldown bar shows.

![Alerts tab narrowed in three drilldown steps, with BACK and the path above the charts](../static/alerts_drilldown.png)

> The **Alerts** tab (Telemetry) after three steps: a click on the week
> 27 Jul – 02 Aug in OVER TIME, a click on its day 27 Jul, then a range
> drawn across the hours 10:00 and 11:00. The drilldown bar above the charts
> shows **‹ BACK**, the path
> `ALL ALERTS › 27 Jul – 02 Aug › 27 Jul › 27 Jul 10:00–12:00` (a click on a
> step goes back to it) and *1,345 of 9,950 alerts*. OVER TIME divides the
> two hours into 24 bars of 5 minutes; the busiest, 10:30–10:35, has 373
> alerts. SEVERITY counts 6 critical, 784 high and 555 medium, ENGINE Sigma
> 1,339 and Yara 6, and FLOW leads Suspicious Encoded PowerShell Command
> Line (766) to `powershell.exe` (767 in all) and Registry Run Key
> Persistence (506) mostly to `MsMpEng.exe` (539 in all). The range stands
> as a chip under the filter bar (*1345 of 9950*), and the table lists those
> alerts, newest first.

---

### Own Dashboard Tiles

![An own dashboard page with four tiles in the Cyberpunk theme](../static/dashboards.png)

> The dashboard page **Log watch** (Cyberpunk), *4 of 12 tiles*, each one a
> search of the LOGS tab saved with SAVE. The page row above it holds
> SERVICES, this page and + NEW. **REQUESTS BY PATH** draws
> `source=access | stats count by path` as a pie of the twelve largest paths
> plus *other*, **DNS NAMES** `source=dns | top query` as bars beside their
> legend, **SOURCES OVER TIME** `* | timechart span=5m count by source` as a
> line per source — with the warning line that only the newest 10,000
> matches went into the pipes — and **FIREWALL FLOW**
> `source=firewall | stats count by action, protocol` as a Sankey from the
> verdict to the protocol. Table, line and Sankey tiles take a whole row,
> pies and bars half of one. Each head carries the range (`last 24 h`), the
> time its numbers are from, **↻** for that tile alone and **⋯** for its
> menu; the foot shows the query it runs.

---

### Detonation Results

![Detonation results: injectsim.exe](../static/detonation_results.png)

> `injectsim.exe` is **MALICIOUS (6.54)**. It exited before the
> live scan, so the verdict comes from its exit-time memory dump: a PE image in
> private memory (reflective load), a `beacon.x64.dll` string and a private RWX
> region. Every finding shows its evidence class, confidence and why its weight
> was reduced (uncorroborated, group cap). Below: the exit dump summary
> (modules, regions, emulation on ARM64) and the images extracted from memory,
> each with Map/Hex shortcuts.

![Detonation results: beaconsim.exe](../static/detonation_beaconing.png)

> `beaconsim.exe` is **SUSPICIOUS (3.8)**: Sysmon network events show
> 8 connections to the same endpoint every 2.0 s (robust CoV 0.00), and that
> rhythm corroborates the in-memory signature hits from Aether (3 of 3 samples)
> and the exit dump.

The memory scans of a run are found through its submission: the results of a run of days ago still show them, and a later run of the same file under the same PID does not lend it its own.

---

### Tracing Console & Alert Detail

![Tracing console](../static/tracing.png)

> The Tracing console for a process with 760 events: verdict badge,
> a timeline split by event type, the process tree with alert counts ("time
> from start"), and the verdict table. Tabs filter HTTP, connections, DNS,
> files, registry, artifacts and modules.

![Alert detail](../static/alert_detail.png)

> A Sigma alert ("Suspicious Encoded PowerShell Command Line") with
> the decoded rule description, pivots to the process and its parent in the
> graph (opened at the alert's time, so a reused PID does not lead to the wrong
> process), the full command lines and the Sigma match details (condition,
> matched fields and patterns), loaded on demand.

---

### Process Graph

![Graph landing page](../static/graph_landing.png)

> The landing page lists submitted and scanned samples with their
> scan verdicts (executed samples open their process tree) and the processes
> worth investigating — only processes attributed to a submission are marked
> *detonated*.

A sample whose run Sysmon no longer holds opens the tree saved during the run (*saved run*).
A run is saved only when the agent gave its sample's PID while Sysmon runs on the box, and only where the web UI runs on the VM;
it is watched for at most 30 minutes from the start of the run, and the newest 200 saved runs are kept.
The process of a run shows the memory scans of that run (MEMORY SCANS in its detail panel), with a button to its full results.

![Process tree with detail panel](../static/graph_tree.png)

> Process tree around an `explorer.exe` instance
> (`7420@1785739535` — an earlier holder of PID 7420): ancestors above, children
> below. The detail panel shows image, status, activity counters, signature
> check and the children.

![Isometric view](../static/graph_isometric.png)

![Force-directed view](../static/graph_force.png)

> The same kind of tree in the isometric view (sibling spines,
> hexagon nodes coloured by detonation/severity, foldable subtrees, activity
> icons per process; remote threads are drawn as raised bridges) and as a
> force-directed layout.

---

### PE Analysis, Hex Editor & File Map

![PE header analysis](../static/pe_header_analyzer.png)

> **PE header analysis** of `injectsim.exe`, scrolled to the lower part of the
> panel: the last three IOC flags (code-injection APIs, a `.tls` section
> matching a packer name, two TLS callbacks), file/optional headers with an
> invalid checksum, security features, and the start of the section table
> with its entropy bars.

![Packing analysis](../static/pe_packing_analysis.png)

> **Packing analysis** of `capa.exe` (a PyInstaller bundle, 35 MB): Detect-It-Easy
> style cards (linker, 36 MB data overlay at entropy 8.00), entropy map and
> file layout — almost the whole file is overlay.

![Section inspection](../static/pe_section_inspect.png)

> **Section inspection:** `.text` of `injectsim.exe` with hex dump and
> extracted strings (`beacon.x64.dll`).

![Hex editor](../static/hex_editor.png)

> **Hex editor:** structure minimap above the dump (sections and data
> directories), selected byte at offset 0x40 decoded by the data inspector.

![File map](../static/file_map.png)

> **File map:** byteplot, local entropy and PE structure planes of
> `injectsim.exe` side by side with the legend; clicking a plane jumps to the
> offset in the hex editor.

---

### Rizin (Reverse Engineering)

![Rizin tab: pipesim.exe at the instruction that loads the pipe name string, in DISASSEMBLY and GRAPH, the console after iz~msagent, axt and a seek](../static/rizin.png)

> The **Rizin** tab (Telemetry) with `pipesim.exe`, the harmless named-pipe
> test program, opened from its path in `C:\Users\Public\Downloads` on the VM
> (the OPEN ▾ menu also takes a submitted sample, a dump or an upload). The
> toolbar shows the path, *PE64 · x86-64 · 186.5 KB*, the shortened SHA256 and
> *analysed (aaa) 3.3 s*; FUNCTIONS lists the 127 functions Rizin found, with
> `fcn.140001000` marked. DISASSEMBLY shows that function around 0x1400010a7
> (marked, SEEK says the same): the `lea r8` that loads the pipe-name string
> `\\.\pipe\msagent_%04x%02x`, among calls (pink), the imports of
> `KERNEL32.dll` and the C runtime (amber). GRAPH beside it draws the
> function's 31 blocks, here the block that starts at 0x140001067 (marked).
> Below, the CONSOLE shows how the view got there: `iz~msagent` finds the
> string at 0x140026056, `s 0x140026056` seeks to it, `axt` lists its only
> reference (`fcn.140001000` at 0x1400010a7) and `s 0x1400010a7` follows it;
> the prompt `[0x1400010a7]>` stands at the place the views show.

![Rizin tab after reopening beaconsim.exe: the EMULATION pane offers Restore the run, and the WAITING group holds the patch at 0x14002f054 that was set over bytes an emulation run wrote](../static/rizin_emulation.png)

> The same tab after a session was **reopened**, which is what the emulator's
> patching is for. Earlier, `beaconsim.exe` was emulated from `entry0`, stepped
> five times past `mov dword [rax], 0x00` at 0x1400016c1 — the write that puts
> four bytes into `.data` at 0x14002f054 — and that address was then patched to
> `90909090`. Here the file is open again: the toolbar reads *PE64 · x86-64 ·
> 184.5 KB*, `200b246f…fcbb307e`, *analysed (aaa)*, and FUNCTIONS lists 119
> functions with `entry0` (37 bytes) marked. DISASSEMBLY shows `entry0` with the
> gutter down its left edge: a faint `○` on every line, so the column can be
> seen and aimed at, and one click there sets a breakpoint. GRAPH draws the
> function's single block.
>
> The **EMULATION** pane below carries the way back. **Restore the run** is
> offered, because the project kept the recipe of that session — seven actions
> and two ranges the SHA-256 covers — and the write cache holds nothing but
> what the open applied. The notice says what the open did: *"Held back, not
> applied: 1 saved patch over bytes an emulation run wrote (0x14002f054). The
> file's own bytes there are still encrypted, and a patch written into them
> would be decrypted over by the next run."* PATCHES has the three groups:
> **SET BY HAND · 0**, because nothing was written into the cache; **WAITING ·
> 1**, the patch itself (`0x14002f054`, 4 B · `90909090`) with its reason and
> the `✕` that takes it out of the project — *Apply now* is absent, since no
> run's bytes lie under it yet; and **WRITTEN BY THE RUN · 0**, the bytes that
> end with the session.

---

### Live Process Memory

![Live process memory](../static/live_memory.png)

> The **LIVE PROCESS MEMORY** panel of the ThreatScan tab with the **SCAN
> HISTORY** under it. The panel takes a PID, or a name to look up, and offers
> Aether scan (set to 3 samples, 3 s apart), Dump memory, the host
> baseline (explorer.exe, svchost.exe, msedge.exe, with CAPTURE and CLEAR; the
> baseline holds 575 keys, updated 2026-10-20) and the whole-system sweep
> buttons; no scan is running. Below, the score history plots every scan of
> the history as a point (clean 29, suspicious 12, detected 3, no verdict 17
> of the 61 entries; the dashed lines mark SUSPICIOUS at 2 and MALICIOUS at
> 6), and the list gives each entry's time, scanner, target and verdict with
> its score. A click on an entry or a point opens its details. An Aether
> result as the scan shows it (hits by category, the baseline, MITRE
> techniques) is drawn in the detonation results (LIVE MEMORY above) and
> after a scan started here.

---

### Named Pipes

![Pipes tab: events and an interception session](../static/pipes_tab.png)

> **Pipes tab:** PIPE EVENTS lists the Sysmon pipe events of the last hour on
> the VM (12 events on 2 pipes when the screenshot was taken: `powershell.exe`
> connecting to `\wkssvc` and `\DAV RPC SERVICE`; the pipe events of the
> `pipesim.exe` detonation are no longer in the Sysmon log, so a filter on
> its pipe finds none). Below, the interception session list and
> the session `\msagent_5e62b5` (pattern `\msagent_`, armed with a prefix
> match before the detonation, mode observe, 10:51:35 to 10:53:05): it took
> the new pipe and relayed the whole run (1 connection, 58 messages, 446 B
> recorded; `beacon n` client → server and `task n` server → client, hex and
> ASCII, every one PASSED), and the sample exited normally. The notice
> above the messages says the upstream connect landed on the proxy's own
> instance once and was retried.

![Detonation results: NAMED PIPES section](../static/detonation_pipes.png)

> **NAMED PIPES** in the detonation results of `pipesim.exe` (the run of
> 11 Nov): one pipe, `\msagent_4872a0`, created by the sample (PID 7824) and
> connected by PID 7184, flags *C2 default name*, *cross-process* and
> *random name*, family Cobalt Strike. The 3 findings enter the memory
> evidence (source `sysmon-pipes`, verdict **MALICIOUS** together with the
> memory findings), and **Intercept** opens the Pipes tab with an attach form
> for this pipe.

---

### Sysmon & ETW

![Sysmon events](../static/sysmon_events.png)

![Sysmon event correlation](../static/sysmon_correlation.png)

> **Sysmon:** the 500 newest events. **EVENTS OVER TIME** stacks
> them by event type in bars of a few seconds, **PROCESS → EVENT TYPE** shows
> who raised them (`python.exe`, the web UI itself, 395, nearly all of them
> pipe events; then `wevtutil.exe` 45, `tasklist.exe` 33, `sc.exe` 20,
> `powershell.exe` 6 and `rustinel.exe` 1). Under the filter
> bar the type counters (PipeConnected 201, PipeCreated 198, ProcessCreate
> 100, FileCreate 1) and the table with command lines and the Windows
> Event IDs each Sysmon event corresponds to; the detail view (the second image,
> for a `wevtutil.exe` ProcessCreate) lists the correlated Security events 4688
> and 4689.

![ETW browser](../static/etw_browser.png)

> **ETW browser:** the Sysmon channel with one event expanded (a Process
> Create of `wevtutil.exe`); all fields of the event are shown, suspicious
> values are highlighted.

---

### Firewall

![FIREWALL tab in the MAP view: process tree, destinations on the world map, summary and the CUT THE NETWORK card](../static/firewall_tab.png)

> **FIREWALL tab:** 12 connections over the last hour, nothing isolated. The
> tree on the left holds three `svchost.exe` instances (PIDs 4052, 3964 and
> 3008) with their ALLOW switches, `direct-ip` tags and endpoints; the map shows
> two arcs from the framed CHAMBER device to `72.145.35.97` and
> `48.209.133.15`; the summary counts 12 connections (22 single ones), BLOCKED
> 0, and the CUT THE NETWORK card sits under it, with HUNT FURTHER and SECURED
> SAMPLES at the bottom.

![FIREWALL tab in the LIST view: 14 connections as a table with PROCESS, PID, DESTINATION, ADDRESS, PORT, PROTO, CC, AS, TAGS, CONN., FW (ENDPOINT) and STATE](../static/firewall_list.png)

> **LIST view:** the same flows as a table, 14 connections: `svchost.exe` TCP
> rows to Microsoft and Fastly address blocks on 443 and 80, tagged
> `direct-ip` and in state ALLOW, and UDP rows to multicast addresses and to
> `hackepeter-2` on 53 and 67.

![FIREWALL tab with the network cut: a red band, CUT SECURING on the header switch and the skull card, 17 connections](../static/firewall_cut.png)

> **The panic cut in force:** the red band says one outbound Block rule for
> every program stands and TDC cannot secure a sample in this state; the header
> switch and the skull card both read `CUT · SECURING…`. The summary shows
> BLOCKED 0 all the same, because that counter holds TDC's per-endpoint and
> per-process rules and the cut is one catch-all rule instead. What each switch
> writes, what the cut stages mean and how to leave are in
> [Firewall](firewall.md).

**Next:** [API](api.md)
