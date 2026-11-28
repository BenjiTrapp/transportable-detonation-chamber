# Wave B2 report: G8, G12, G17 (Rulings 179, 182)

Status: DONE. Full suite: 8053 passed, 2 skipped (994 s, `webui/.venv/bin/python -m pytest -o addopts="" -q`).
TDD: every new test failed before its change, except the regression guards (negative cases that already held).

## G8 (Ruling 179): 5c3dba9

`webui/app.py` `_net_sample_tree` adds a process to the tree when both of these hold:

- its parent is WMI's provider host (`WmiPrvSE.exe`, `why` "wmi") or the Task Scheduler (`why` "task": `taskhostw.exe` / `taskhost.exe` / `taskeng.exe`, or an `svchost.exe` whose command line holds `-s Schedule`). The parent's command line comes from the parent's own EID 1 when the read has it, otherwise from the child's `ParentCommandLine`. `_read_sysmon_events` now also passes that field on as `parent_commandline`. An svchost whose command line is unknown is never taken for the scheduler.
- a tree member that started no later than the process had a command line that starts something that way, and that command line names the process's program. The names are matched by file name with or without `.exe`, at word boundaries, so `pd.exe` does not match `upd.exe` and `upd.exe.mui` does not match either. The task patterns are `schtasks … /create|/run|/change`, `Register-/Start-/Set-ScheduledTask`, `New-ScheduledTaskAction`, `RegisterTaskDefinition` and `Schedule.Service`. The WMI patterns are `process call create`, `Win32_Process` (which covers Invoke-CimMethod, Invoke-WmiMethod and `[wmiclass]`) and `CommandLineEventConsumer`. PowerShell `-EncodedCommand` arguments are decoded (base64 of UTF-16LE) before matching.

The search repeats until nothing new is added, together with the injection loop. A program added this way brings its descendants in as "child", and its own command lines can add further processes. WmiPrvSE and taskhostw themselves never join.

The shell-opened case (explorer.exe as parent) is **not linked**. explorer's children belong to the user, and no record names the member that asked for one. The docstring says so.

Tests in `tests/test_net_api.py` use realistic EID 1 records (`_eid1`):
- schtasks /create → svchost Schedule child is "task", and its child is "child"
- wmic and Invoke-CimMethod Win32_Process → "wmi"
- Register-ScheduledTask inside -EncodedCommand → a beacon under taskhostw
- a Schedule svchost that is not in the read, known only by ParentCommandLine
- conservative cases that are not linked:
  - a Windows task
  - a name given only by a non-task command
  - the right name under a non-Schedule svchost
  - a WMI child that nothing asked for
  - a namesake started before the schtasks
  - a name that only contains the scheduled name

## G12 (Ruling 182): 54c9667

`POST /api/network/baseline/capture` accepts `report=<id>` as a JSON field, a form field or a query parameter, in place of `file`. The new `_net_analyze_session_capture` analyses `<artifact root>/<session folder>/capture.pcap` without the baseline, and the usual learning follows. The response adds `report`. The request is refused in these cases:

| Status | When |
|--------|------|
| 400 | the id is not a valid report id |
| 400 | a file is given as well |
| 400 | the report is not a session's (it has no `session.dir`) |
| 400 | the folder is not a `_FOLDER` name directly under the runner's (or the module's) `ARTIFACT_ROOT` |
| 404 | the report, or its pcap, is no longer kept |
| 409 | the session ran a sample: its traffic would be learned as the clean VM's |

A form is read under the upload's size limit, so the existing tests for body size still hold. `docs/api.md` has been updated.

## G17 (Ruling 182): d4b9733

- **Session start under ISOLATED or CUT.** The start is noted, not refused. `_net_claim_start`, which both the route and `/api/submit` go through, records `_net_firewall_state()` from memory only, with no PowerShell call:
  - "cut" when `_fw_cut_may_stand()` holds, or when the cached rule list names `TDC-FW-ISO-cut`
  - "isolated" when `_fw_settings.isolated` is set (DefaultOutboundAction Block)

  The runner stores its report through `_net_with_firewall`, which adds `session.firewall`:
  - `at_start` and `at_stop` (`state` and `note`; `at_stop`'s note only when the state changed during the session)
  - `ask_skipped` and `ask_skipped_more`

  Those notes are appended to the report's `note`, and none of them is a reason the report is incomplete. In `isolated+passthrough` mode the note adds that the passthrough names could not get out.
- **ASK and detonation-mode download blocking.** `_fw_scan_downloads` skips a finding whose `dst_ip` is in 198.18.0.0/15 while `net_runner.SessionRunner.under_way()` is true. `under_way()` is new: it reads only the phase, which is starting, running or stopping. A skipped finding gets no decision and no loader block. It is named once per finding: in a LOGS `access` event at `/internal/firewall/skip`, and in the report (url, dst_ip, dst_port, pid, image, source, observed_at). Real addresses during a session, and 198.18 without a session, are asked about exactly as before. Each of those cases has a test.
- Tests are in `tests/test_firewall_api.py`. `docs/troubleshooting.md` has a new paragraph, "The FIREWALL tab beside a session".

## Concerns

1. G17: it has not been measured whether the fake servers on the machine's own 198.18 addresses can still be reached while CUT's catch-all Block rule or DefaultOutboundAction Block is on. I assume Windows Firewall exempts traffic to the machine's own addresses (it is routed over loopback), but that is not verified. A Block rule beats the session's Allow rule, so if the assumption is wrong a session under CUT would see no contact at all. The report note and the troubleshooting paragraph tell the analyst to switch ISOLATED off and rerun if that happens. This should be added to Task 20's VM checks.
2. G8: a Windows task that happens to start the same program a member scheduled (for example powershell.exe) after the member's command would be linked. Requiring the name and the time order narrows this, but cannot rule it out.
3. G8: the svchost Schedule host is recognised by its command line. Windows versions where Schedule shares `-k netsvcs` without `-s Schedule` are not recognised (conservative), and on those only taskhostw/taskeng children are linked.
4. No seam operations (net_system) were touched, so Ruling 191 is not affected.

## Fix round 1

Status: DONE. All tests were written failing first. Full suite: 8065 passed, 2 skipped (994 s).

- **I1, G8 over-linking.**
  - The program name is now looked up in a member's command line without its own argv[0] (`_net_split_program` / `_net_command_text`). So `cmd.exe /c schtasks …` no longer names cmd.exe, and `powershell.exe -c Register-ScheduledTask …` no longer names powershell.exe.
  - The start pattern (schtasks, Win32_Process …) is still read in the whole command line, because schtasks.exe is its own argv[0].
  - For the common hosts (`_NET_COMMON_HOSTS`: cmd, powershell, pwsh, rundll32, regsvr32, mshta, wscript, cscript, conhost), the child's own arguments must also appear in the member's text. Both are compared after lowercasing, removing quotes and collapsing whitespace. A host started with no arguments is never linked.
  - Tests: a cmd.exe schtasks member and a powershell Register-ScheduledTask member, followed by a Windows task's cmd.exe and powershell.exe under the Schedule svchost: neither links. A scheduled `powershell.exe -nop -w hidden -c iex(…)` links, while a Windows powershell.exe with other arguments or none does not.
- **I2, WMI recon counted as a start.** `_NET_STARTS_BY_WMI` now needs a create: `process call create`, `Win32_Process … Create` (which covers `[wmiclass]…Create(`), `Invoke-(Cim|Wmi)Method … Win32_Process`, or `CommandLineEventConsumer`. `\bcreate\b` does not match `CreationDate`.
  - Tests: Get-CimInstance Win32_Process with a filter on notepad.exe, and `wmic process where name='mmc.exe' get`, link nothing. The three create forms, parametrized, each link.
- **I3, G12.** The capture is also refused (409) when a `process` or `sha256` is set in the report or in its session block, or when `session.traffic.tree.members` is not empty. Tests cover all three cases.
- **M1.** The JSON branch now also reads `?report=`. Test added.
- **M2.** `_net_fw["seen"]` is an insertion-ordered dict capped at `_NET_FW_SEEN_MAX` (2000), oldest dropped first. The report's list stays capped at 200 plus a count. Test added.
- **M3.** The `_net_fw_skip` docstring now says that a skip after the report was stored (session still `stopping`) goes to LOGS only.
- **M4.** A quoted `-enc "…"` is decoded too, and so is an `-enc` that comes straight after argv[0]. At most `_NET_ENCODED_MAX` (4) arguments are decoded per command line. Test added.

**Unmeasured:** whether the fake servers on the machine's own 198.18 addresses can be reached while the FIREWALL tab's CUT (catch-all Block `TDC-FW-ISO-cut`) or ISOLATED (DefaultOutboundAction Block) is on during a session. Nothing was added to `scripts/smoke-phase2.py`, as instructed. It belongs to the VM run (Task 20 / G16).
