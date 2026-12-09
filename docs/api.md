# API Reference

Which routes the Web UI serves on port 9000, and which tools the MCP server
offers to an MCP client.

Responses are JSON.

## Core

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/alerts` | All detection alerts (Rustinel + Fibratus + LitterBox). gzip + ETag; `raw` omits fields duplicated at top level (`raw_trimmed: true`). Filters: `severity`, `engine`, `pid`, `since` (ISO-8601), `detonated=true`, `limit` (newest first) |
| GET | `/api/alerts/<id>` | One alert with its complete raw event |
| GET | `/api/processes` | Tracked processes with activity counts. Params: `max` (0 = all), `min_threats` (default 1), `sort` (`threats`/`recent`/`severity`), `detonated`, `include_parents` |
| GET | `/api/processes/<key>` | One process instance with its alerts. `<pid>` = newest process with that PID, `<pid>@<start epoch>` = an earlier one |
| GET | `/api/sessions` | Alerts grouped into activity bursts (summaries + alert ids). Params: `gap` (s, default 600), `limit` |
| GET | `/api/status` | Service health status (all components) |
| GET | `/api/health` | Liveness probe |
| GET | `/api/wiki` | Whether the offline wiki `static/wiki.html` is on this machine, and the file's last modification in UTC: `present`, `built` (ISO-8601, `null` without the file). The stamp is that copy's mtime, which a deploy can renew — the date the file was built from and the commit it was built at are in the wiki's own footer. The help asks this; `make docs` builds the file |
| POST | `/api/service/launch` | Start a service/tool. Param: `service` |
| GET | `/api/service/configs` | Detected service launch configurations |
| GET | `/api/rustinel` | Rustinel engine info (rules, version) |
| GET | `/api/submissions` | Submission history (last 200) |

## Submission & Detonation

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/submit` | Submit sample (multipart). Params: `file`, `target` (agent/litterbox/both), `netmode` (`online` (default, also when absent), `isolated`, `isolated+passthrough`), `passthrough` (names for `isolated+passthrough`, split at commas, white space and new lines), `acknowledge_posture` (`1`, `true`, `yes` or `on`, in any case: detonate although the box stands in the workbench posture). The posture is checked first: while a switch a sample can see is on (test signing, kernel debugging, a loaded MakeMePPL; `stance` `workbench` of `GET /api/posture`) a submission without `acknowledge_posture` is 409 (`posture_refused`: true, `error` naming each such switch, `stance`, `visible`, `posture`: the `/api/posture` object), before the file is read or the network mode looked at, and nothing runs or is recorded; an unread switch does not refuse. Every submission record carries `posture` (`stance`, `visible`, `capable`, `unread`, `read_at`, `switches`) and `posture_acknowledged`. `online` starts no session and answers as it always did, at the end of the submission; it is 409 (`busy`, `session` with its `phase`) while a network session is starting, running or stopping or the recovery at the web UI's start runs, whatever the target, because its sample would run inside the isolated network. An isolated mode (target agent or both) is checked at once (an unknown mode or bad names are 400, another session under way is 409 (`busy`, `session`), and so is the FIREWALL tab holding ISOLATED or CUT (`error`, `firewall`: refused, as for `POST /api/network/session`), nothing runs) and answers **202** with `Connection: close`: `submission` (`id`, `phase` `pending`, `session_id`), `network_session` (`id`, `mode`, `passthrough`, `started`) and `file_info`. The session's start, the agent and the rest of the submission then run in the background (a request open while the session takes the adapter over gets no answer, measured on the VM); follow `GET /api/network/session`, whose `submission` is that one: `phase` `pending`, then `done` with `results` (what the answer of a submission holds: `network_session` with `deadline`, `remaining`, `hard_cap_at`, `agent`, `file_info` ...; it is in the submission history as well), or `failed` with `error`, `status` (500: the machine refused the session and the sample was not run; 502: the agent failed to start it and the session was stopped, `results.network_session.stopped`, `report_id`) and `results` |
| GET | `/api/detonation/results` | Poll results. Params: `sha256`, `pid`, `litterbox_hash`, `filename`. With a network report imported for the sample: `network`, the newest one still kept, without its events (`event_count` instead; fetch them from `/api/network/report`), its findings scored in the verdict. `submission_posture`: the `posture` of the submission the verdict is kept on (the newest of this `sha256` run as this `pid`), null without one and for a submission recorded before submissions carried their posture |

## Process Graph

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/process-graph` | Ancestors + descendants of a process with network, DNS, file, registry, injection and named pipe (`pipes`, `pipes_truncated`, `pipes_error`) events. Params: `pid` (PID or instance key), `at` (ISO time: the process that had the PID then), `down_depth` (0 = all), `up_depth`, `max_nodes` |
| GET | `/api/process-graph/roots` | Candidate focus processes (detonated / most alerts) |
| GET | `/api/graph/samples` | Submitted and scanned files with their scan verdicts |
| GET | `/api/pipes` | Sysmon named pipe events (EID 17/18) with catalog family. Params: `pid`, `key` (process instance key; window defaults to its lifetime), `since` (default: one hour ago), `until`, `name` (case-insensitive substring; a leading `\` anchors it at the start of the pipe name), `max` |

## Named Pipe Interception

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/pipes/intercept` | Interception sessions (live and ended), newest first |
| POST | `/api/pipes/intercept` | Start a session → 201 session (state `starting` until the first upstream is open, then `active`; `armed` while an arm session waits) / 400 error. JSON: `pattern` (required), `mode` (`observe`/`hold`), `how` (`attach`/`arm`), `match` (`exact`/`prefix`/`regex`), `squat` (arm + exact only), `max_duration` (default 600 s, at most 3600), `hold_timeout` (default 30 s, at most `max_duration`; both finite), `pipe_mode` (`byte`/`message`; skips probing the real server). Refused (400): `\lsass`, `\ntsvcs`, `\protected_storage`, `\lsarpc`, `\samr`, `\netlogon`, `\svcctl`, `\epmapper`, `\InitShutdown`; arm + exact for a pipe that already exists. 429 with 16 live sessions; 413 for a body over 2 MiB |
| GET | `/api/pipes/intercept/<sid>` | One session (state, target, connection and message counts, `self_connect_retries`: upstream connects that landed on the proxy's own instance and were retried) |
| DELETE | `/api/pipes/intercept/<sid>` | End a session; held messages are forwarded, both ends are closed |
| GET | `/api/pipes/intercept/<sid>/messages` | Recorded messages (`seq`, `conn`, `dir` `c2s`/`s2c`, `data_b64`, `state`: `held`, `passed`, `auto_passed`, `edited`, `dropped`, or `write_failed` when relaying a decided message failed). Params: `after` (seq), `limit` (default 200, max 1000) |
| POST | `/api/pipes/intercept/<sid>/messages/<seq>` | Decide a held message. JSON: `action` (`forward`/`drop`/`edit`), `data_b64` (for `edit`) |
| POST | `/api/pipes/intercept/<sid>/release` | Forward every held message → `{"released": n}` |
| GET | `/api/pipes/intercept/<sid>/export` | Session and all messages as a JSON attachment |

Windows hands a connecting client the oldest free instance of a pipe, whoever owns it. Once a session is `active` the proxy keeps that a proxy instance: when a client arrives it first creates its next listening instance and only then connects upstream for this client, so the connect takes the real server's current spare and the server's next spare is younger than the proxy's. Only before the first client is an upstream opened in advance (that is what the `starting` state waits for); it consumes the server instance that predates the session, and right after the first client one more upstream is opened and closed at once to consume the spare the server created for it. After that the server never holds an idle proxy connection. If an upstream connect lands on the proxy's own instance instead (the instance's client process id is the web UI's), the proxy closes it, gives the server a moment to create its next instance (backing off up to 1 s) and retries with a fresh instance; each such episode counts once in `self_connect_retries`. Without `pipe_mode`, the proxy reads the real server's pipe mode from a throw-away instance of its own (Windows gives every instance the type of the first one), so the probe never takes one of the server's instances; passing `pipe_mode` skips it. Only one live session may own a pipe: a second session for the same exact name is refused (400), and armed prefix/regex watchers skip pipes another session owns, because one session's upstream connect could otherwise land on the other's listening instance. Not intercepted are connections that existed before the session started or were made while it was `starting`, and a client that connects in the instant in which no proxy instance is listening (during a self-connect retry, or while the real server had no free instance).

## Hex Editor & Binary Analysis

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/file/hex` | Hex dump. Params: `path`, `offset`, `bytes` |
| POST | `/api/file/hex/upload` | Upload file for hex viewing |
| POST | `/api/file/hex/write` | Patch bytes (JSON: `path`, `offset`, `bytes`); analysis folders only |
| GET | `/api/file/download` | Download a file as attachment. Param: `path` |
| GET | `/api/file/signature` | Authenticode signer and trust. Param: `path` |
| GET | `/api/file/pe/section` | One PE section: hex dump and strings. Params: `path`, `index`, `max_bytes` |
| GET | `/api/file/pe` | PE header analysis. Param: `path` |
| GET | `/api/file/elf` | ELF binary analysis. Param: `path` |

## Rizin

The RIZIN tab serves 32 routes of its own, 37 rows, enough that they have their
own page: [API Reference — Rizin](api-rizin.md).

## Sysmon

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/sysmon` | Sysmon events. Params: `max`, `event_id`, `pid`, `parent_pid`, `since`, `until` |
| GET | `/api/sysmon/stats` | Sysmon statistics and diagnostics |

## ETW Browser

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/etw/channels` | List available channels. Param: `probe=true` adds availability status |
| GET | `/api/etw/events` | Query events. Params: `channel`, `max`, `since`, `filter` |

## Scanner

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/scan/threatcheck` | ThreatCheck scan. Params: `file`/`path`, `engine`, `type` |
| POST | `/api/scan/defendercheck` | DefenderCheck scan. Params: `file`/`path` |
| POST | `/api/scan/ember` | EMBER2024 ML score. Params: `file`/`path`, `model`, `threshold` |
| POST | `/api/scan/capa` | capa capability detection (ATT&CK/MBC). Params: `file`/`path` |
| GET | `/api/scan/status` | Tool availability (ThreatCheck, DefenderCheck, EMBER2024, capa, Hunt-Sleeping-Beacons, BeaconEye, Aether, Process Dump, Exit Capture) |
| GET | `/api/scan/history` | Static scan timeline, newest first; each entry's `exists` says whether its file (`result.filepath`) is still there for the RIZIN tab (inside the folders the download serves, not empty). Param: `limit` |
| POST | `/api/scan/history/clear` | Clear the scan timeline |
| POST | `/api/scan/beacons` | Hunt-Sleeping-Beacons. Param: `pid` (omit for all) |
| POST | `/api/scan/beaconeye` | BeaconEye (Cobalt Strike configs). Param: `pid` (omit for all) |

## Live Memory

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/scan/aether` | Aether scan of a PID, scored. Params: `pid`, `samples` (1-10), `interval` (s) |
| POST | `/api/scan/processdump` | Dump a PID's memory components. Params: `pid` or `system`, `ignore_clean_db` |
| POST | `/api/memory/evidence` | Re-score all cached memory results for a PID across sources. Params: `pid` |
| GET / DELETE | `/api/memory/baseline` | Host memory baseline statistics / clear it. `stale: true` means it was built with an older key scheme and is ignored until captured again |
| POST | `/api/memory/baseline/capture` | Record findings of named processes as baseline. Params: `names`, `samples` |
| POST / GET | `/api/memory/sweep` | Background sweep of every process (`aether`, `processdump`, `syscalls` (opt-in, off unless `true`), `baseline`) / status + result |
| GET / POST | `/api/processdump/baseline` | Process Dump clean-hash database status / build it (`mode`: `gen`, `genquick`) |
| GET | `/api/process/lookup` | Running PIDs by image name. Params: `name` |
| GET | `/api/file/visualize` | File map planes + structure + import/export trees. Params: `path`, `cols`, `rows` |

## Network

The NETWORK tab: a packet capture turned into a report of events, rule hits and scored findings, and the network baseline of the clean VM ([Network analysis](web-ui.md#network-analysis)).

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/network/import` | Analyze an uploaded pcap or pcapng and keep the report. Form fields: `file`, `mode` (`online` default, or `isolated`), `process`, `sha256` (optional: the SHA256 of the detonated sample the capture belongs to, 64 hex digits, else 400; `/api/detonation/results` of that sample then carries the newest such report as `network`, without its events). Returns the report (events, rule hits, findings, IOCs, files; passwords masked) with `id`, `filename`, `timestamp`, `sample_sha256`; `events_capped` / `flows_capped` / `text_budget_spent` / `decoded_capped` / `dns_answers_capped` when the capture held more events, body text, decoded values or DNS answers than one analysis reads (listed in `incomplete`, which the combined verdict carries as `incomplete` / `incomplete_reasons`), `report_text_cut` when the report keeps only part of the text the analysis read; 400 for a file that is not a pcap, 413 over 256 MB, 503 (with the `pip install` to run) when the network packages are missing |
| GET | `/api/network/report` | A stored network report. Params: `id` (as returned by the import) |
| GET | `/api/network/reports` | Stored network reports, newest first: `id`, `filename`, `timestamp`, `mode` and a `summary` (counts, `verdict`, `score`, and `incomplete`: what the analysis could not read, [] when nothing), not the report |
| GET | `/api/network/baseline` | What the network baseline of this VM holds (`count`, `by_type`, the DNS `resolvers` it learned, whose answers alone a capture analysed with the baseline believes (a session also believes its own DNS server's; a baseline whose only resolvers were loopback ones, a session's, learned none and an imported capture is judged by its own share rule); `stale: true` when built with an older key scheme) |
| POST | `/api/network/baseline/capture` | Record what a pcap of the clean VM holds as the network baseline (it is analyzed without the baseline). Form field: `file`; or, instead, `report` (form field or JSON): the id of a stored fake-internet session's report, whose `capture.pcap` in its artifacts folder is learned, so a session run with no sample re-records the baseline of the VM (400 for an id that is none, a file given as well, a report that is no session's or whose folder is not a session folder in the artifact root; 404 when the report or its `capture.pcap` is no longer kept (`NETWORK_KEEP` prunes folders); 409 when the session ran a sample: its traffic would be learned as the clean VM's). Never learned: an event to an address of the fake internet (198.18.0.0/15, which every session hands out anew in the same order) and a loopback resolver (the session's own); the names are learned, and such entries in an existing baseline are ignored at once and dropped on the next save. Returns `added`, `count`, what was `learned`, `skipped_fake_internet` (events to such addresses plus loopback resolvers not learned), `report` (the id learned from, or null), and `truncated` / `errors` / `note` when the capture was cut short or a step failed (it is learned anyway) |
| POST / GET / DELETE | `/api/network/session` | A fake-internet session: the isolated detonation whose network answers are made here; one at a time. POST starts it: JSON `mode` (required: `isolated` or `isolated+passthrough`; a missing mode and `online` are 400 and nothing is started), `process`, `sha256` (empty or 64 hex), `passthrough` (a list of names, only with `isolated+passthrough`). It answers **202** at once, with `Connection: close` and the status below (`phase` `starting`), and the session starts in the background once the answer has gone out: a request that is open while the isolation rule is written or the adapter is switched never gets its answer (measured on the VM), so follow GET. A start the machine refuses (what was done is taken back; also when no adapter carries an IPv4 default route, the session's adapter being the one of `0.0.0.0/0` with the lowest metric) ends `idle` with the machine's own text in `last_start_error` and its log's folder in `last_start_dir`. 400 for bad input, 409 (`busy`, `session`: the one under way) while another runs or is being started or stopped, 409 (`error`, `firewall`: `isolated`, `cut`, `outbound` (a `DefaultOutboundAction Block` set outside TDC) or `unknown` (the cut rule, read once when the rule list is not cached, or the profiles could not be read), nothing changed) while the FIREWALL tab holds ISOLATED or CUT in any stage but open: refused, because measured on the VM the sample then does not reach the fake servers on the guest's own `198.18` addresses (only loopback) and the stop gives the adapter back to DHCP while DHCP is blocked, leaving the VM on `169.254` (switch ISOLATED/CUT off first), 503 with the `pip install` to run when the network packages are missing. GET answers 200 always (but for that 503): `phase` (`idle`, `starting`, `running`, `stopping`, `recovering`), `running`, `busy`; while one is under way `id`, `mode`, `process`, `sha256`, `passthrough`, `dir`, `started`; once it runs `remaining`, `deadline`, `hard_cap_at` (epoch seconds), `events`, `log` (every extension, with its reason), `incomplete`, `network`; always `last` (the session that ended: `id`, `report_id` (read it from `/api/network/report`), `dir` (the artifacts), `reason`, `stored` (false when the report could not be kept), `incomplete`, `source` (the address the stop was asked from, null when TDC itself stopped it), `failed`: every step of the take-back that did not work, by name (`sample` when a process of the sample could not be ended before the isolation was taken back); the whole take-back is the report's `cleanup` in its `session` block), `last_start_error`, `last_start_dir`, `last_stop_error` (a stop that failed outright), `submission` (the isolated submission under way or the last one, see `/api/submit`), `recovery` (what the web UI took back at its start of what a session of a killed web UI left: `ran`, `at` (epoch seconds), `taken_back` (`step` `addresses`, `rule`, `adapter`, `proxy`, `audit` or `ca`, and `what`), `failed` (`step`, `error`), `warnings` ("DHCP may fail while outbound is blocked" when the adapter went back to DHCP while outbound was blocked; also the stop's `last.warnings` and the report's `session.cleanup.warnings`), each step tried whatever another did; while it runs the phase is `recovering`, a POST is 409 and a DELETE 404); `message` when none runs. DELETE stops it, takes everything back and keeps the report: **202** at once with `Connection: close`, the status (`phase` `stopping`) and `session_id`; the stop runs in the background, and once GET is `idle` its `last` is that session; a DELETE from inside the guest (the loopback, the guest's own address or `198.18.0.0/15`, which a sample without admin rights can reach) is carried out, but the session ends as `guest` and its report is `incomplete` (Ruling 195); 404 without a session, 409 while it is still being started or stopped |
| POST | `/api/network/session/extend` | Give the running session more time. JSON `seconds` (a positive number). 200 with `granted`, `requested`, `capped` (the hard cap of 30 min came first: `granted` is then less than `requested`), `remaining`, `deadline`, `hard_cap_at`, `cap_remaining`; 409 with `cap_remaining` and an `error` when nothing is left to grant or the session is being stopped, and 409 (`busy`, `session`) while it is not yet running; 404 without a session; 400 for bad `seconds`. One from inside the guest is granted, logged with the reason `guest (a request from <address>)` and makes the report `incomplete` |
| POST / GET / DELETE | `/api/network/recording` | The recording of every network card of this machine with Windows' own `pktmon` (the red record button of the NETWORK tab); one at a time, because pktmon has one capture. POST takes no body and answers **202** at once, with `Connection: close` and the status below (`phase` `starting`), and starts it in the background: a request open while pktmon starts never gets its answer, so follow GET. A start the machine refuses ends `idle` with its reason in `last_start_error`. 409 (`busy`, `recording`: the one under way) while one is starting, running or stopping or the recovery at the web UI's start runs, 503 with the `pip install` to run when the network packages are missing, 503 off Windows, where there is no pktmon. GET answers 200 always (but for that 503): `phase` (`idle`, `starting`, `running`, `stopping`, `recovering`), and of the recording that runs or the last one that ran `id`, `dir` (its folder), `started`, `stopped`, `elapsed`, `remaining` of `cap_s` (60 min, twice a session's hard cap), `lead_s` (2 s: a submission's window begins **up to** that much before it was sent, so the SYN of a connection that began just before it is in the file - up to, because the start is never before the recording itself, so a submission sent in the first 2 s of one has less lead than that, or none), `reason` (why it stopped), `submissions` (one per submission sent while it ran: `id`, `sha256`, `filename`, `submitted_at`, the window `at` to `until` (`until` is the next submission's window start, or the stop for the last one, so the file holds the traffic from that submission to the next one and not the detonation), `file`, `packets` and a `note`; `until`, `file` and `packets` are null until the stop, which is when the window's end is known), `sessions` (the fake-internet sessions seen beside it), `reports` (one row per report the stop made: `kind` (`adapter` or `submission`), `id` (read it from `/api/network/report`), `file`, `sample_sha256`, `submission`), `incomplete` (every reason this recording is not to be read as a complete one), `cleanup` (what the stop did and what of it failed), `last_start_error`, `recovery` (what the web UI took back at its start of what a recording of a killed web UI left: a capture still running is stopped, the folder of a recording that never stopped is named and kept), `orphans` / `orphans_total` (submissions sent while a recording ran that reached the recorder only after it had stopped: they have a window in no recording, and the row names the one whose capture holds their traffic), and `message` when none runs. DELETE stops it, converts the capture (`pktmon etl2pcap`), cuts one `.pcap` per submission out of it by time and makes a report of every file: **202** at once with `Connection: close`, `accepted` (`stop`: the stop was taken on and nothing of it has run yet), `recording_id` and the status as it stood **before** the work was handed to the background, so its `phase` still reads `running` (there is one `stop()` and no claim to take in between); a poll of GET shows `stopping`, and then `idle` with its `reports` naming the reports and its files to fetch below. A step that failed is in `cleanup.failed` and in `incomplete`, never a 500: a conversion that failed keeps the `.etl` and invents nothing - with no converted capture no window is cut and no report stored, and one that broke off part-way is cut as far as it got, with every report of it saying so. 404 without a recording, 409 while one is starting, stopping or being recovered, 500 when the background work could not be started (nothing changed, the recording runs on) |
| GET | `/api/network/recording/file` | One capture file of the recording `GET /api/network/recording` names, to open in Wireshark. Params: `id` (that recording's id), `name` (one of the file names its status lists: `adapter.pcapng`, the converted capture of every card, or `submission-<id>-<sha256[:16]>.pcap`, one submission's window). Served as an attachment. 404 for anything else - a name the recording does not list, a name of another recording, a path from the client, a file no longer on disk - because the name is looked up among the names that recording wrote and is never joined onto a folder: no text of the client becomes a path here, which is what this narrow route is for. It is not a folder kept out of reach: `C:\dumps` is one of the folders `/api/file/download` serves and `C:\dumps\network` lies inside it, so a recording's files, and a fake-internet session's, can be fetched by path there as well (measured on the VM) |

## Syscalls

Read-only measurement of the syscall stubs of a process against a baseline NTSleuth extracted from this system's ntdll and win32u. `view` is `arm64`, `x64` or `x86` (default: this host's own); a baseline exists for the first two. A request without a baseline for this build answers `503` (`400` for a scan) and starts the extraction in the background: `--no-symbols` when the symbol server cannot be reached, which leaves the parameter table incomplete and the measurement as it was. An x64 extraction whose RVAs and stub bytes equal the arm64 baseline's is not stored.

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/syscalls/status` | `installed` and `path` of NTSleuth, `executables` per view, the system `build`, `baselines` (`build`, `view`, `current`, `symbols`, a `note` when the parameters are incomplete) and the background `extraction` (`running`, `failed` with `reason` and `indistinguishable`: true when the x64 extraction was the arm64 view, so no x64 baseline is stored and the host cannot measure emulated x64 samples) |
| GET | `/api/syscalls/baseline` | The syscall catalog, paged. Params: `view`, `query` (name substring or number), `module`, `offset`, `limit` (max 500), `lean` (`1`: each item is only its `name`, `module` and `number`, which is what the map reads; the default is the full item with `parameters` and `stub_hex`) |
| GET | `/api/syscalls/<name>` | One syscall with parameters, stub bytes and the compared `prefix_len`, found under its `Nt` or its `Zw` name: the baseline holds one of the two, whichever NTSleuth listed first, and a stub hit names it by its `Nt` name. Param: `view`. `404` for an unknown name |
| POST | `/api/syscalls/scan` | Measure a PID against the baseline of its view (read from the image, not from the request); scored in the evidence model and added to the scan history. Params: `pid`, `modules` (`ntdll.dll`, `win32u.dll`). `504` after 120 s |
| POST | `/api/syscalls/stubs` | Search for syscall stubs outside ntdll: in a process's private executable memory (`pid`) or in a file (`path` inside the readable folders, with `view`). Each hit names its syscall, by its `Nt` name also where the baseline of the view holds it under its `Zw` name (one number, one stub), so one syscall is one finding in either view. `import_present` is `false` when the sample's import table, widened through the curated Win32-to-Nt table (`webui/win32_to_nt.json`), holds no path to it: a proven bypass. A stub that is the body of an export under its own Nt or Zw name (a copy of `ntdll`) is `true`: one that starts at the export's address or less than one stub's read length after it (20 bytes on arm64, 32 on x64); no other export counts; such a hit carries `own_export: true` (every file hit carries the key). It is `true` when the sample imports the function as well, and `null` where no curated row leads to the syscall, the file is no PE whose import, delay-load and export directories can be read, one of those tables was cut short when it was read, or the `view` is not the file's own machine (`FileHeader.Machine`): the export table describes the file's native view, so on an ARM64X image searched in the x64 view no stub can be matched against it and no absence is claimed. For a `pid` the denominator is the union of the doors every loaded module imports, not the image's table alone, since private memory is not the image's alone: `false` only when the binary graph of this system (`binary-graph-<build>-<arch>.json`) holds every loaded module and none of them, the image included, imports a door to the syscall; `true` when one of them does; `null` when a module the graph does not hold is loaded (a sample's own DLL, a runtime or hook engine outside System32, a DLL of a System32 name loaded from elsewhere), there is no graph, the process runs in another view than the graph's, or the module list cannot be read again after the search. The union is over the module lists read before and after the search. An import by ordinal is named through the graph, in both modes; one it cannot name allows no `false`. `doors_complete` says whether the denominator was complete (for a file: every import by ordinal named, no table cut short and the view the file's own machine) and `doors_note` why not; a scan never starts building the graph. `imports_read` says whether the import table was read. `partial` says the search did not cover all it set out to |
| GET | `/api/syscalls/measurements` | The syscall scans the scan history kept, newest first, to put one on the map: `id`, `at`, `pid`, `process` (the file name), `build`, `view`, `counts`, `partial`. The list names a measurement; it does not carry one |
| GET | `/api/syscalls/measurement` | One of them, in exactly the shape of `/api/syscalls/scan` so the map needs no second way to read it, with `live` `false` and `measured_at` set: nothing here may read as a scan of now. Param: `id`. `states` is rebuilt from the recorded `deviations` against the baseline of the measurement's own build and view - the history keeps no states, and `deviations` holds every state that is not intact, so each measured syscall they do not name was intact. It is rebuilt only when the count adds up: as many intact stubs as `counts` says, and no deviation the baseline does not hold. Otherwise `states` is `null` and `problem` says why (no baseline of that build and view on this system, an unusable one, or a count that does not place), while the `counts`, `deviations`, `partial` and notes the scan recorded still travel: they are the measurement's own either way. An intact stub is rebuilt from the baseline alone and carries no bytes, because none were kept. `400` without a usable `id`, `404` when the history has no such measurement |
| GET / POST / DELETE | `/api/syscalls/hook-baseline` | The hooks known on this host, as (syscall, owner) pairs per build and view / record the hooks of a PID (`pid`; only on a host known to be clean, and only a jump into a module, never a patch) / forget one set (`build` and `view` together) or all. Known hooks stay in the scan but no longer score |
| POST | `/api/syscalls/rule` | Draft a detection rule and write nothing. Params: a `hit` of `/api/syscalls/stubs` (optionally with `sample`), with `view` and `build` (default: this system's), gives a YARA rule `{kind, name, text, target}` that names its build and view; a `deviation` of `/api/syscalls/scan` with `view` gives an entry for `webui/syscall_signatures.json` and the catalog entries that already cover it. A known hook is refused, and so is a hit whose `stub_hex` is not exactly one stub of its view loading its `number` |
| POST | `/api/syscalls/rule/apply` | Write a YARA draft (the body of the draft, nothing else is accepted) as `<name>.yar` into the directory Rustinel reads (`C:\tools\detection-rules\yara-combined\tdc`); it should be loaded within about two seconds (hot reload, not yet verified on a VM). `409` when the rule is already there, `403` outside that directory, `507` when it holds 200 rule files, `500` when `tdc` is a link or junction. Only a rule `check_draft` could have made, of a stub of its view, is written |
| GET | `/api/binary-graph/query` | One query over the import graph of this system's System32, as `nodes` (`id`, `label`, `kind`, `in_degree`, `category`), `edges` (`source`, `target`, `kind`, `origin`, `label`), `roots`, `truncated`, `total` (how many importers, chains or modules there were before the cut), `partial` (a table the answer read was cut short when it was read, so a negative or a count is not certain: any table (import, delay-load or export) of the module itself for `imports` and `forwarders`, either binary's for `shared`, the tables on the chain for `path-to-syscall`, and any binary's for `importers`, `syscall-callers` and the `metric` lists that read the tables of every binary (`edges`, `api_sets_resolved`, `forwarders`, `isolated`, `circular_pairs`, `most_imported`), which read every binary; the same word as `partial` of a binary and of a chain) and a `note` in prose, with the `build`, `arch` and `created` of the graph. Params: `q` (`importers` with `module` and optionally `function`, `imports` with `module`, `syscall-callers` with `syscall`, `forwarders` with `module`, `shared` with `module` and `other`, compared after api-set resolution, `path-to-syscall` with `module` and `function`: the import of `function` followed over forwarders and api sets to the export that defines it, and from there to the syscall number of this build's baseline, the syscall node naming its module and number. The edge `reaches_syscall` from a Win32 function to its syscall has `origin` `curated`: it is the word of the curated Win32 to Nt table, not read from any binary, and it is the only curated edge of a path to a syscall, at most one per path and always the last (the rows of the table that `metric=curated_transitions` lists are curated edges too, each the table's word, and `q=syscall-callers` draws the step from a `Zw` export of ntdll to its `Nt` syscall as a `curated` edge labelled `curated: zw-alias`, a naming convention). Where the chain ends in an Nt stub that ntdll or win32u exports and the baseline holds, the whole path is `derived` and has none. If the graph holds `module` and its import table holds `function`, the path starts at `module` with a `derived` `imports` edge (a binary that both imports and exports the name is read as the exporter, with no such edge); a sample outside the graph does not descend by itself: give the DLL it imports the function from, such as `kernel32.dll`, as `module`, and a `module` the graph does not know is not drawn as importing anything: the function node is the root, there is no edge, and the `note` says the import could not be confirmed. A binary the graph holds that neither imports nor exports `function` gives an empty answer with a `note`, not a function node. A `Zw` name of ntdll reaches the syscall of its `Nt` name by a `curated` edge labelled `curated: zw-alias`: that the one name is the other is a naming convention, not read from any binary. A path that cannot be followed to the end is drawn as far as it goes and its `note` says which end it was: the chain reaches no definition at all, the table has no entry for the function it ends at, the table's Nt name is no syscall of the baseline, there is no baseline (named first, whatever the table holds) or no table, and, with any of them, that a table on the chain was cut short when it was read, so the end is not certain; `metric` with `metric`, the name of a figure of `/api/binary-graph/metrics`: the list behind it, as `nodes` that are its rows and a `total` of how many there are, cut at 400 nodes like any answer: `binaries`, `edges` (each import with both ends), `api_sets_resolved`, `forwarders` (the forwarded exports), `isolated`, `circular_pairs` (both binaries of each pair, joined by their two edges), `curated_transitions` (the rows of the table, each a `curated` edge), `most_imported`, `skipped` (each file with its reason) and `partial` (the binaries whose table was cut short); a figure of zero, or a table that cannot be read, gives an empty answer with a `note`, and an unknown name is `400`), `metric`. An answer over 400 nodes is cut and says so. A missing parameter is `400` before any graph is read or built. `404` with `cache: null` and the reason when there is no usable graph for this build and architecture (the architecture is the registry's); a missing one or one that does not load is then built in the background (`building`), and a failed build is named in `failed` (`reason`, `at`, `attempts`, `retry_at`, UTC) and not tried again for ten minutes; after three failures in a row it is not tried again at all (`retry_at` null) until a usable cache appears: rebuild it by hand with `scripts\build-binary-graph.ps1 -Force` |
| GET | `/api/binary-graph/node` | What the import graph knows of one name: `is` (`binary`, `api-set`), `kind`, `machine`, `in_degree`, `partial`, `imports`, `exports`, `forwarders` (each with its `raw` string and where it resolves) and the `hosts` of an api set. Param: `name`. `404` for a name that is neither, and with `cache: null` when there is no graph |
| GET | `/api/binary-graph/metrics` | The figures of the whole stock of the import graph, as numbers: `binaries`, `edges` (the imports of every binary, one for each module it imports, delay-loads included), `api_sets_resolved` (the api sets some binary imports and the map has a host for), `forwarders` (forwarded exports), `isolated` (nothing imports it and it imports nothing else of System32), `circular_pairs` (two binaries that import each other, counted as pairs), `curated_transitions` (the rows of the Win32 to Nt table; `null` where it cannot be read, never 0), `most_imported` (a list of `name` and `in_degree`), `skipped` (files that could not be read) and `partial` (binaries with a table cut short when it was read, an import, delay-load or export table: with any, a count that reads tables is a lower bound and `isolated` an upper one), with the `build`, `arch`, `created` and `cache` of the graph. The list behind each is `/api/binary-graph/query?q=metric`. `404` as for the query |
| GET | `/api/syscalls/rule/download` | A YARA draft as a file, to be committed under `rules/yara/` so it is version-controlled and reviewable (the applied copy is lost with the VM; whether a committed rule is loaded again after a rebuild is not yet verified). Params: `name` and `text` of the draft |

## Drivers

The BYOVD question about a `.sys`: is this a known-vulnerable driver, and is it blocked on this machine? The catalog (LOLDrivers) and the deny rules (a Code Integrity policy XML) are two files under `C:\tools\loldrivers`, and `missing` or `unreadable` is a state of them and never an empty catalog: without either, every driver is `unknown`, which says nothing about it. `blocklist` is reported as the matcher made it, whole - its `unknown` has three causes (no deny rule to check against, nothing that could be compared, a file the catalog does not know) and only `policy_source` with an empty `basis` tells them apart, and its `complete` (what *this file* could not answer) is a different statement from its `uncompared` (which kinds of rule *this policy* carries that nothing here can be held against).

The one row per route of this tab (`/api/posture`, `/api/drivers` and its sub-routes), what each field of a record holds, what `allowed` and `unknown` do *not* say, and which rules of a policy produce no verdict at all are on the page of this tab's API: [API Reference — Drivers](api-drivers.md#the-routes). The tab itself is [Drivers](drivers.md).

### EDR hunting

An EDR as the box has it: an agent is a definition (`processes`, `drivers`, `services`, `minifilters`, `paths`, `signers`, `modules`), and its parts are found by those names in one snapshot of the processes, services and minifilters of the box and in the DRIVERS records - never by signer, which would draw all of Windows into Defender. Each part carries its `basis` (the rule that found it), a `state` (`running`, `loaded`, `present` - with a `state_reason` where the part was found but its state could not be read, so it is not said to be stopped; `expected` where the source was read and does not have it; `unread` with `unread_reason` where the source could not be read or left entries out) and a `signature` verdict held against the definition's `signers` (`match` naming the signer it matched, `attested`, `mismatch`, `unsigned`, `invalid`, `unread` with why, `n/a` for a minifilter). A signature nobody checked is `unread`, never `match`; a service whose ImagePath is an absolute path this box cannot open — a share `\\host\share\x.sys`, a device `\\.\PhysicalDrive0` — keeps its `path` and is neither opened nor verified, while a value that is no absolute path at all has no `path` and carries `path_reason`, which says **which** way it is missing: a bare image name (the process could not be opened) is a name and not a path, an ImagePath with a `%VAR%` nothing here expands was never looked for, and a single-backslash `\Device\HarddiskVolume3\...` path needs the drive letter map. Its signature detail is that same sentence, never "no file path was read", which would send a reader looking for a source that failed; an `UnknownError` or `unknown` status or a valid signature with no subject is `unread` too, never `invalid` or `mismatch`. Signatures are asked in one Authenticode batch and kept per path, size and mtime. Microsoft Defender is built in; own agents are stored in `webui/edr_results/agents.json`.

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/edr/agents` | Every agent, Defender first, as `{id, name, builtin, summary}` - `summary` with `found`, `expected`, `unread`, the `protection` of the first running process (`not read` or `no process running` where there is none), the `loudest` signature verdict and `matched`, the signer where that verdict is `match` and every matching part matched one and the same signer (else `null`: the row then says no more than it knows) - all out of one snapshot, with its `read_at` and `sources` (`processes`, `services`, `minifilters`, `drivers`: `null` or why it could not be read). A store that cannot be read still lists Defender and names why the own agents are missing in `agents_error` |
| GET | `/api/edr/agents/<id>` | The dossier of one agent as `dossier`: `agent` (the definition), `parts`, `summary`, `hooks` (the deviations of the stored syscall measurements whose `target_owner` is one of the definition's `modules`: `state` `found`, `none-names-this-agent`, `no-measurement` or `unread`, with `count` (the hits), `measurements` (how many stored measurements were looked at; 0 for `no-measurement` and `unread`), `hits` and `detail`), `closed` (why the inside and kernel views are closed, with what the posture adds), `read_at`, `sources` and `signature_error` (why the batch left a file without an answer, or `null`). `400` for an id that is not 1 to 40 characters of `a-z`, `0-9` and `-`, `404` for an unknown one. Where the store of own agents cannot be read, Defender's dossier carries the reason as a top-level `agents_error` and any other id is a `404` that says it could not be read (with `agents_error`), never a `500` |
| POST | `/api/edr/agents` | Create an own agent, or replace one where the body names its `id` (else the id is derived from `name`, and an agent that already has that id is **not** replaced: `409` naming it and saying to send its `id`). Answers `{agent}`, the definition as stored. `400 {error}` with the reason for a definition that is not valid (a list of more than 32 entries, an entry of more than 512 characters, a name with a path separator, a path that is not a drive path such as `C:\dir\file.exe`, nothing to look for) or when the store already holds 32 agents, `409` also for the id `defender` and where the store **cannot be read** - its state conflicts with the request, the operator fixes it in one command, and it is left as it is, never overwritten - and `500` only where the store read fine and the machine refused the write |
| DELETE | `/api/edr/agents/<id>` | Delete an own agent: `{deleted: id}`. `409` for the built-in agent, `404` for an unknown id, `400` for a malformed one, `409` where the store cannot be read (left as it is), `500` where it read fine and the machine refused the write. A GET of the same broken store answers `404`: a read cannot say that there is no such agent, while a write is refused by the store's own state |

### Protected processes

What the inside view of a protected process waits for. **Nothing of it works on an arm64 box**, and the state says why rather than "not supported": MakeMePPL is x64-only upstream and ships no release, and a kernel driver has no compatibility mode on arm64. The reasons, the three files and the emulated-x64 way around it are in [Kernel views](kernel-views.md).

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/ppl/status` | `artifact` (the architecture, the directory `prebuilt/makemeppl/<arch>/`, the three expected files each with `present`, a `state` of `ready`, `incomplete`, `absent` or `unsupported_arch`, whether the driver is `loaded` - `null` where nobody could read it, which is not `false` - the `build` and whether the artifact knows it, and the `reason`), `posture` (`secure_boot`, `testsigning`, `hvci`, `makemeppl`) and `closed`, the sentences the INSIDE panel shows |

### Kernel debugger

What a local kernel debugger says about a driver, a minifilter and the callbacks of the box. Whether local kernel debugging works here is **measured** by `scripts\probe-local-kd.ps1`, which writes `C:\tools\kd\probe.json`; these routes read that marker and never guess, so no marker is `unprobed` - which is not "does not work". One session per box, a positive allowlist of read-only commands (a local session may write to kernel memory), and the four symbol-hungry queries are **not asked** without a matching `ntoskrnl.pdb`. The five states, the queries, the symbols and what a local session cannot do at all are in [Kernel views](kernel-views.md).

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/kd/status` | `arch`, `exe`, `posture` (`secure_boot`, `kernel_debug`), `probe` (the marker as measured: `verdict` `works`, `refused`, `unavailable`, `error` or `unprobed`, with `reason`, `stale_build` and the evidence it kept, including the raw `bcdedit` output it never parsed), `symbols` (`ok`, `stale`, `missing` or `unread`, with both signatures and the reason), `queries` (per named query: `available` and why not) and `session`. It opens nothing |
| POST | `/api/kd/open` | Open the one local session. `409` with `probe` while the verdict is not `works` - nothing is started then - `409 {busy}` where one is already open, `500` with what kd printed where it refuses, `504` where it never announced itself |
| POST | `/api/kd/query` | `{session, name, argument?}`: one named query, as `{name, command, output}`. `400` for an unknown name or a bad argument, `409 {unavailable, reason}` where the status says it cannot be asked - checked **before** kd is asked - `404` for a session that is not open, `504` on a timeout (the session is ended), `500` where kd died or the answer passed the cap |
| POST | `/api/kd/command` | `{session, command}`: one command from the console, as `{output}`. `400 {refused}` with the reason for anything not on the read-only allowlist, and kd never sees it; otherwise the codes of `/api/kd/query` |
| POST | `/api/kd/close` | Close the session: `{closed: id}`. `404` where none is open or the id is another one |

## Proxy Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET/POST | `/api/litterbox/<path>` | Proxy to LitterBox API (:1337): `<path>` is LitterBox's own route, tried at its root and then under `/api/`. A POST to `analyze/dynamic/...` (also as `api/analyze/dynamic/...`) runs the sample on this box, so it passes the posture gate of `/api/submit`: while the box stands in the workbench posture it is 409 (`posture_refused`, `error`, `stance`, `visible`, `posture`) and nothing is sent, unless `acknowledge_posture` (`1`, `true`, `yes` or `on`) comes as a query parameter, a form field or a JSON key |
| GET/POST | `/api/agent/<path>` | Proxy to DetonatorAgent (:8080): `<path>` is the agent's route under its `/api/`. A POST to `execute` or `execute/...` runs the sample on this box and passes the same posture gate as `/api/submit`: 409 with `posture_refused` in the workbench posture unless `acknowledge_posture` comes as a query parameter, a form field or a JSON key |
| GET/POST/PUT/DELETE | `/api/detonator/<path>` | Proxy to Detonator: `<path>` is the Detonator's route under its `/api/`. The Detonator starts detonations through its submissions API, so every POST and PUT passes the posture gate of `/api/submit`: 409 with `posture_refused` in the workbench posture unless `acknowledge_posture` comes as a query parameter, a form field or a JSON key; GET and DELETE are not gated |

The three passthroughs (`/api/litterbox/`, `/api/agent/`, `/api/detonator/`) resolve the dot segments of `<path>` (`.`, `..`, empty segments; `\` counts as `/`) before they check it, and send the resolved path, quoted, so the path the posture gate checked is the path that runs; a path with more `..` than segments before them is 400. The run of a passthrough is the service's own, so its result does not carry the posture, and the refusal's `error` says so ("the run's own result does not carry the posture; this acknowledgement is kept in LOGS"); an acknowledged passthrough detonation in the workbench posture writes one `drivers` event to LOGS instead: `finding` `posture_acknowledged`, `path` (the resolved path), `stance`, `visible` (the switches, joined by `, `) and `read_at` (when the posture was read). The `drivers` source is held in memory, not on disk.

Proxied responses are only relayed as data (JSON, text, binary); HTML is served as plain text.

## Tool Updates

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/updates` | Update state: `mode` (`idle`/`checking`/`updating`), `checked_at`, one entry per tool (`installed`, `available`, `status`, `pinned`, `detail`, `log`), `progress`, `last_run` |
| POST | `/api/updates/check` | Start an update check in the background (202; 409 while a check or install runs) |
| POST | `/api/updates/apply` | Install updates. Body: `tools` (list of tool ids or `"all"` alone), `include_pinned` (default `false`). 202; 400 for a bad body, unknown ids or `"all"` mixed into a list; 409 with the reason while a detonation, memory sweep or process dump runs. While an install runs, POST/PUT/PATCH/DELETE requests elsewhere answer 503 (`maintenance: true`) |

## Logs

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/logs/search` | Search the log store with an SPL-like query. Params: `q` (default `*`), `earliest` (default `-24h`; `-15m`, `-2h`, `now` or ISO-8601), `latest`, `limit` (1-1000, default 200). 200 with `type` (`events`, `table` or `timechart`), `events`, `columns`, `rows`, `count`, `matched`, `truncated`, `histogram`, `fields` and `took_ms`; 400 with `error` and `pos` (index in the query) for a query or time that cannot be read; 500 with a general `error` for anything else. Every request is itself logged (`access`; `mcp` too when the MCP server made it), polling paths with `poll=true` |
| GET | `/api/logs/event/<id>` | One event of the log store in full (`id`, `time`, `source`, `message`, `fields`). A search response cuts every string at 64 KB and marks the event with `truncated_fields: true`; this route has the whole text. 404 with `error` when the event has left the store |
| GET | `/api/logs/sources` | The seven sources (`powershell`, `access`, `mcp`, `netflow`, `dns`, `firewall`, `drivers`): `count`, `last_time`, `status` (`ok` or `unavailable`) and `hint` (why a source is unavailable) |

## Dashboards

Own dashboards of the Dashboard tab: a tile is a saved log search. Nothing is computed
on the server — the browser fetches every tile's numbers from `/api/logs/search`. Kept in
`webui/dashboards.json`; at most 10 dashboards, 12 tiles each, name 1-60 characters without
control characters, query at most 4000 characters, `earliest`/`latest` at most 40. A body that is
not a JSON object, carries an unknown field (it is named) or breaks a limit answers 400 with
`error`; an id that is gone 404 `Dashboard not found.` / `Panel not found.`; a write that fails 500
`The dashboards could not be saved; see the web UI log.`

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/dashboards` | Every dashboard in order: `id` (`d-` and 12 hex characters), `name`, `created` (ISO-8601 Z) and `panels`, each tile with `id` (`p-`), `name`, `query`, `form`, `earliest`, `latest` and `created`. A damaged file reads as what is still readable, never as an error |
| POST | `/api/dashboards` | Add a dashboard → 201 `{"dashboard": {...}}`. JSON: `name` (required). Names may repeat, the `id` is the key |
| PATCH | `/api/dashboards/<id>` | Rename a dashboard → `{"dashboard": {...}}`. JSON: `name` (required) |
| DELETE | `/api/dashboards/<id>` | Delete a dashboard and all its tiles → `{"deleted": true}` |
| POST | `/api/dashboards/<id>/panels` | Save a search as a tile → 201 `{"panel": {...}}`. JSON: `name`, `query`, `form` (`table`, `pie`, `bars`, `line` or `sankey`), `earliest`, `latest` (both optional, default empty = the whole store) |
| PATCH | `/api/dashboards/<id>/panels/<pid>` | Change a tile → `{"panel": {...}}`. JSON: `name`, `form`, `move` (`up`/`down`; at the end of the list it does nothing); at least one of them. Query and time range do not change — that is a new tile |
| DELETE | `/api/dashboards/<id>/panels/<pid>` | Delete one tile → `{"deleted": true}` |

## Firewall

Times are ISO-8601 UTC text; a flow's `times` is a list of epoch seconds. Errors are `{"error": ...}` with 400 (malformed), 404, 409 (refused: the Windows Firewall is off, a lockout, a block that could not be verified) or 500. Every action is an `access` event in the LOGS tab — the ones TDC takes by itself under `/internal/firewall/block`, `/internal/firewall/decide` and `/internal/firewall/fetch`, each with `by` (`detector`, `analyst` or `deadline`), the endpoint, the URL, the User-Agent that was sent and the outcome.

ISOLATED blocks the default way out and switches off Windows' own outbound Allow rules; what still gets out is in `allowed_out`. TDC's own fetch is let out one address at a time, only while it runs (`TDC-FW-ISO-fetch-*`, one rule per binary the fetch can run as, removed when the fetch ends, retried at every collector round, and swept at start-up and once a minute for a rule a crash left behind); what that leaves open is in `residual` of `GET /api/firewall/isolate`. A rule that could not be removed again is named in `fetch_paths_open` there, on the capture (`allow_closed`: `true` gone, `false` still standing with `close_problem` saying why, `null` nothing to close because ISOLATED is off, or because ISOLATED is on but the fetch gave up waiting for a sweep (or for the removal of that endpoint's rules) and opened none, with `allow_problem` saying so) and as an `/internal/firewall/allow` event in LOGS.

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/firewall/connections` | Bundled flows with `tags`, `severity`, `geo` (`scope`, `cc`, `country`, `lat`, `lon`, `asn`, `as_org`), `state` (`allowed`, `blocked`, `pending`), `rule_id`, `capture_ids`. Params: `since`, `until` (ISO-8601 or epoch), `process` (substring of the image), `tag`, `state`, `max` (1-5000, default 500). Also `count`, `truncated`, `rules_error` (why the rules could not be read; nothing is then claimed as blocked), `isolated`, `ask_mode`, `sources` |
| GET | `/api/firewall/summary` | Totals, blocked and pending flows, top processes, endpoints and countries of the same window, plus `open_decisions`, `captures_total`, `geo_available` |
| GET | `/api/firewall/geo` | One offline lookup: `ip` gives `{ip, geo, available}` |
| GET | `/api/firewall/rules` | The `TDC-FW-*` rules that stand, one entry per rule: `rule_id`, `kind`, `image`, `ip`, `port`, `protocol`, `key`, `blocking`, `cuts` (true only for `TDC-FW-ISO-cut` standing as the catch-all Block) |
| POST | `/api/firewall/block` | `{scope, image, ip, port, protocol}`. `endpoint`: this program to `ip`; `endpoint_all`: every program, TDC's fetcher included; `process`: `image` anywhere. 409 while a firewall profile is off |
| POST | `/api/firewall/unblock` | `{rule_id}`; every rule that shares its key is removed |
| GET / POST | `/api/firewall/isolate` | GET: `isolated`, `stage` (`open`, `cut`, `isolated`, `cut_policy`), `converging` (the background worker runs), `converge_note` (what its last round said, or why it failed), `verified` (`null` while not isolated; in `cut` and `cut_policy` the cut rule read back and, read again within 10 s, still standing as written; in `isolated` Block in force on every profile and `allowed_out` empty; false in every stage while a profile is off or unreadable), `can_fetch` (always `false` in `cut` and `cut_policy`; `null` when not known), `outbound_before`, `isolated_since`, `profiles_off`, `startup`, `residual`, `allowed_out` (in `isolated` and `cut_policy`: Windows' own outbound Allow rules still enabled, read back, each `{name, display, group, source, local}`; `null` while ISOLATED is off, in stage `cut` on purpose, or when `allowed_out_error` says it could not be read), `allow_disabled` (how many rules ISOLATED holds switched off), `fetch_paths_open`, `fetches_in_flight`. The PowerShell reads behind it are cached: `profiles_off` for 60 s, but for 10 s while ISOLATED is on or after an error; `allowed_out` for 10 s; in the cut stages the read of the cut rule for 10 s (the rule list the tab polls counts as one). `profiles_off` and `allowed_out` are read again after every enforcement route. POST `{on: true}`: cut (409 while a profile is off; 409, nothing changed, while a network session is starting, running, stopping or recovering: refused because, measured on the VM, under ISOLATED a sample does not reach the fake servers on the guest's own `198.18` addresses (only loopback) and the session's stop gives the adapter back to DHCP while DHCP is blocked, leaving the VM on `169.254`; `{on: false}` is always allowed); answers after the cut with `stage: "cut"`, `rule_id`, `verified` (the cut rule read back by this press), `converging`, `outbound_before`, `note` and `state` (the GET above). POST `{on: false}`: leave from any stage, stopping the worker at its next step (the answer can wait for the call it is in); the answer has `cut_removed`, `outbound_after`, `allow_disabled` (rules that would not switch on again), `note` and `state` |
| GET | `/api/firewall/pending` | `pending` (open decisions with `remaining` seconds and `can_fetch`: `false` while the cut stands or a block for every program stands on the endpoint, so CUT + FETCH is refused and the deadline only blocks; `null` when the rules cannot be read) and `history` (the last 24 h), `ask_mode`, `decide_seconds`, `isolated`, `startup` (`{id, announce, note}` of this server start, `null` until it was read: the toast on every tab) |
| POST | `/api/firewall/decide` | Exactly `{id, action}` (`allow`, `block`, `block_fetch`); no URL is ever taken. An id works once, a second answer gets the decision that was taken. `block_fetch` is refused with 409 while the cut stands (no Allow exception gets through the catch-all Block rule) or a block for every program stands on the endpoint |
| POST | `/api/firewall/ask` | `{mode}`: `detonation`, `all` or `off` (kept on the server) |
| POST | `/api/firewall/enable` | `{}`: switch the Windows Firewall on for every profile (TDC never does it by itself: it changes what the sample sees). `{enabled, profiles_off, state}`; 500 when a profile stays off |
| POST | `/api/firewall/kill` | `{pid}`: `taskkill /PID <pid> /F` for a process with connections in the tab, never one of TDC's own (409). `{pid, killed, image}`; 500 when taskkill fails |
| GET | `/api/firewall/captures` | The secured samples, newest first |
| GET | `/api/firewall/capture/<id>` | One capture with its metadata and whether its file still exists |

## MCP Server

`mcp/server.py` exposes the lab to MCP clients (Claude Code, Claude Desktop, ...)
over stdio (53 tools). It talks to the web UI API, so the VM must be reachable.

```bash
make mcp-setup        # creates mcp/.venv (Python >= 3.10) from mcp/requirements.txt
```

`.mcp.json` in the repository root registers it for Claude Code; set `TDC_URL`
there if the VM is not at `http://192.168.64.4:9000`.

| Area | Tools |
|------|-------|
| Status | `tdc_status`, `tdc_service_launch`, `tdc_tools_status`, `tdc_rustinel_info` |
| Tool updates | `tdc_updates_status`, `tdc_updates_check`, `tdc_updates_apply` |
| Detonation | `tdc_submit_file`, `tdc_submissions`, `tdc_detonation_results`, `tdc_detonation_memory` |
| Posture (read-only) | `tdc_posture` |
| Alerts | `tdc_alerts`, `tdc_alert_detail`, `tdc_sessions`, `tdc_search` |
| Processes | `tdc_processes`, `tdc_process_detail`, `tdc_process_graph`, `tdc_process_lookup`, `tdc_powershell_activity` |
| Events | `tdc_sysmon_events`, `tdc_sysmon_stats`, `tdc_etw_events`, `tdc_etw_channels` |
| Static analysis | `tdc_scan_ember`, `tdc_scan_capa`, `tdc_scan_threatcheck`, `tdc_scan_defendercheck`, `tdc_scan_history` |
| Files (paths in the VM) | `tdc_pe_analyze`, `tdc_pe_section`, `tdc_elf_analyze`, `tdc_file_signature`, `tdc_file_hex`, `tdc_file_map` |
| Named pipes (read-only) | `tdc_pipes`, `tdc_pipe_sessions` |
| Logs | `tdc_logs_search` |
| Firewall (read-only) | `tdc_firewall_connections`, `tdc_firewall_captures` |
| Drivers | `tdc_drivers_list`, `tdc_driver_report` (read-only), `tdc_driver_analyze` (reads the code of one stored driver; writes only its own result) |
| Live memory | `tdc_memory_scan`, `tdc_memory_dump`, `tdc_memory_evidence`, `tdc_memory_baseline`, `tdc_memory_sweep`, `tdc_memory_sweep_status`, `tdc_processdump_baseline`, `tdc_scan_beacons`, `tdc_scan_beaconeye` |

`tdc_posture` reads `GET /api/posture` and prints the stance with a line of what it
means, the six switches with their group and value (`on`, `off`, or `not read:` and
the reason, never `off` for a switch nothing could read) and, where a switch stands
on its workbench value, what that does; then when it was read. No tool changes the
posture. `tdc_submit_file(file_path, target, acknowledge_posture=False)` answers the
`409` of a box in the workbench posture as text, not as an error: the stance, the
switches a sample can see and what each means, and that calling again with
`acknowledge_posture=True` (sent as the form field `acknowledge_posture=1`)
detonates anyway and the result carries the posture. Every other error of the
route, the busy `409` included, still raises.

Every request of the MCP server carries `X-TDC-Client: mcp` and
`X-TDC-MCP-Tool: <tool name>`; the web UI logs them as `mcp` events, so a search
such as `source=mcp | stats count by tool` shows what an MCP client did.

Not exposed on purpose: byte patching (`/api/file/hex/write`), clearing the
scan history, starting, stopping or steering pipe interception (forward, drop,
edit), the raw service proxies, and everything of the FIREWALL tab that acts
(block, unblock, ISOLATED, the ASK switch, answering a decision, KILL, turning
the firewall on): a model must not take the chamber off the network or lift a
block on its own.

The DRIVERS tab is read-only here for a reason of its own: `tdc_drivers_list`
and `tdc_driver_report` answer the BYOVD question and the static findings of a
file that is already on the box, and nothing starts an inventory run (240 s, and
an entry in the shared scan timeline — that is a press in the tab).
`tdc_driver_analyze(sha256)` is the one tool that does work: it posts to
`/api/drivers/analyze`, so rizin reads the code of one *stored* driver, on a copy
in the rizin upload folder, in a session of its own, one driver at a time (it
can take minutes; a `504` is answered as "still running", the pass goes on and
`tdc_driver_report` shows its result afterwards). It answers the findings of both
passes loudest first and capped, each with severity, type, address and detail
and "needs corroboration" where it is a lead, and the limits of both passes;
a `409` names the driver whose pass is running. It takes a digest and never a
path, so an agent cannot point it at a file. There is deliberately **no** tool
for loading or unloading a driver and none for a kernel debugger: an agent does
not put code in a kernel. The states the tools report are the API's own, with
what each of them does *not* say written beside it — see
[API Reference — Drivers](api-drivers.md).

**Next:** [API Reference — Rizin](api-rizin.md)
