# Fix 205 report: a session is refused under the FIREWALL tab's ISOLATED/CUT, and the press is refused under a session

Ruling 205 (binding), from the incident of 29.11. (progress.md, "ZWISCHENFALL 29.11."): under ISOLATED a sample does not
reach the fake servers on the guest's own 198.18 addresses (only loopback), and the stop gave the adapter back to DHCP
while DHCP was blocked, so the VM ended up on 169.254 with no network.

## What changed

1. **A session does not start under ISOLATED/CUT** (`webui/app.py` `_net_claim_start`, `_net_firewall_refusal`).
   The routes and the isolated `/api/submit` both claim here. While `_net_firewall_state()` says `isolated` or `cut`
   (any stage but open: `isolated`, `cut`, `cut_policy`, converging, a press under way (`_fw_pressing`), or a cut rule
   left in the cached rule list without its marker), the answer is 409 straight away with
   `{"error": ..., "firewall": "isolated"|"cut"}`. The error gives the measured reason and says "Switch ISOLATED/CUT
   off first". Nothing is claimed and nothing changes. An online submission is unchanged, because it starts no
   session.
2. **The isolate press is refused under a session** (`api_firewall_isolate`, `_net_isolate_refusal`).
   `{on:true}` gets a 409 while the runner's `status()["busy"]` holds (starting, running, stopping or recovering).
   The check comes before `_fw_converge_cancel` and before any PowerShell call: no op, no worker, no press counted.
   `{on:false}` is always allowed.
   **Race:** a new `_net_fw_gate` lock covers the session's check plus `claim_start`, and the press's check plus its
   `_fw_pressing` mark. The web UI's startup claim of the recovery takes the same lock. The lock order is always
   gate → `_net_runner_lock` → the runner's lock or `_fw_converge_lock`.
3. **Defense in depth** (`webui/net_runner.py`). `SessionRunner(outbound_blocked=callable)` is wired in the app to
   `_net_outbound_blocked`. That function only reads: first the tab's state in memory, then on Windows the cached
   profile read `_fw_outbound_blocking()` (DefaultOutboundAction Block set outside TDC). It never changes the tab.
   It is checked just before the adapter goes back to an original whose `dhcp` is True:
   - **Stop/take-back:** the addressing is still restored. `cleanup["warnings"]` (also `session.cleanup.warnings` in
     the report), the report's `note`, `status().last.warnings` and the session log name "DHCP may fail while
     outbound is blocked". A `[network] WARNING:` line goes to the web UI's log.
   - **`recover()`:** the same, through `recovery["warnings"]` and the `adapter` step's `what`.
   - A check that raises gives no warning, and the take-back goes on.
4. **The report's at_stop note** (`_NET_FW_NOTE`) now gives the measured reason and no longer says "the session ran".
   `session.firewall` and the ASK skip for 198.18 are kept.
5. **UI.** The Submit tab shows the server's `error` as text (`submitErrorText`, set with `textContent`, so it is
   escaped). The FIREWALL tab already showed `r.error` in an escaped toast, and a test now checks that. `app.js?v=177`
   → `178`, with a test that the old version is gone. Help rows in `index.html` were updated.
6. **Docs.**
   - `docs/firewall.md`, `docs/troubleshooting.md` and `docs/api.md` now say "refused" with the measured reason; the
     api.md change covers the session, submit and isolate rows and the warnings.
   - `docs/web-ui.md` has a new paragraph saying the same.
   - The spec has a German Nachtrag (29.11., Ruling 205) under "Abschottung". It replaces the G17/Ruling 182 rule; the
     spec had no G17 note of its own to remove.
   - `tests/test_docs.py` checks all of this.

## Tests replaced, not weakened

These tests in `tests/test_firewall_api.py` asserted Ruling 182's "noted, not refused", which is the opposite of the
binding Ruling 205. They were replaced by tests of the new rule:
- `test_a_session_started_while_isolated_or_cut_runs_and_its_report_says_so` →
  `test_a_session_does_not_start_while_isolated_or_cut_is_on`, for the same three stages.
- `test_a_cut_rule_left_without_its_marker_is_named_as_the_cut_at_a_sessions_start` →
  `test_a_cut_rule_left_without_its_marker_refuses_a_sessions_start`.
- `test_the_session_runner_stores_its_report_with_the_firewall_tabs_section` now claims with the tab open and switches
  ISOLATED on from outside during the run. It asserts at_start None, at_stop "isolated", and the note naming ISOLATED
  and DHCP.

New tests:
- Refusal under converging, under a press in flight, through the session route, and through the isolated submit.
- Online is not refused.
- The press is refused in each of 4 phases; leaving is allowed; pressing works again after the session.
- Start and press in both orders.
- `_net_outbound_blocked` and the runner's wiring.
- Five DHCP-warning tests in `tests/test_net_runner.py` (stop, no warning, the check fails, recovery, recovery open).
- UI and docs tests.

The `_Runner` fake gained `status()` and `release_claim()`, and `SUBMIT_FNS` gained `submitErrorText`: both are test
harness only.

## Verification

- Covering files: test_net_api, test_net_ui, test_firewall*, test_docs, test_net_runner and test_net_session:
  1969 passed.
- Full suite (`webui/.venv/bin/python -m pytest -o addopts="" -q`): **8254 passed, 2 skipped** (17:41).
- Nothing was run on the VM.

## Concerns

- Not checked on the VM: the 409s, and the warning text in a real stop. The VM was unreachable after the incident.
- `_net_firewall_state()` still fails open, returning None on an exception, so the start would then not be refused.
  It reads only memory, so this is unlikely. A fail-closed check would block every session whenever the settings
  cannot be read.
- If ISOLATED is switched on from outside TDC during a session, the report notes it at stop but is not marked
  `incomplete`, even though the measurement says the sample could not reach the servers. That may be worth a ruling.
- On non-Windows hosts (the tests), the outside-TDC DefaultOutboundAction read is skipped (`os.name != "nt"`). Only the
  tab's own state is used there.

## Addendum: Ruling 206 (outbound blocked during or at the stop of a session makes the report incomplete)

Ruling 206 answers the third concern above, which is now closed.

- **`webui/net_runner.py`**
  - `SessionRunner.note_outbound_blocked(what, at=None)` records the first finding while a session is starting,
    running or stopping. With no session under way it is ignored.
  - At the stop, `_check_outbound_at_stop()` asks `outbound_blocked()` before anything is taken back. It runs inside a
    nested `try/finally`, so the take-back always runs. A check that fails is no finding.
  - `_section` then adds this reason to `session.incomplete`: "outbound was blocked during the session; the sample may
    not have reached the fake servers (<what>, found <N s into the session | at the stop>)". The same reason therefore
    appears in the report's `incomplete` and in `last.incomplete`.
  - The new field `session.outbound_blocked` holds `{what, at, found}`, or null.
- **`webui/app.py`**
  - Every FIREWALL sweep calls `_net_fw_watch`. While a session is under way it tells the runner when outbound is
    found blocked: the tab's ISOLATED or CUT, or a cached DefaultOutboundAction Block. It reads memory only, with no
    PowerShell call.
  - `_net_with_firewall` adds the same reason once when `at_start` or `at_stop` holds ISOLATED or CUT and the runner
    has not already named it. It then recomputes `report["incomplete"]`.
- **Tests (written first, failed first)**
  - 5 in `tests/test_net_runner.py`: blocked at the stop, seen during the session (first kept), open throughout, a
    check that raises, a note without a session.
  - 3 new in `tests/test_firewall_api.py`: the sweep tells a running session, the sweep tells nothing without one, no
    second reason.
  - The report-store test there now also asserts the reason.
- **Docs:** `docs/troubleshooting.md`, `docs/firewall.md` and the spec addendum (Ruling 206 sentence) now say this.
- **Verification**
  - Covering files (test_net_api, test_net_ui, test_firewall*, test_docs, test_net_runner, test_net_session): 1977
    passed.
  - Full suite: **8262 passed, 2 skipped** (17:28).
  - Nothing was run on the VM.

## Fix round 1

This round fixes review IMPORTANT 1 and Minors 1, 3 and 4 under Ruling 207.

**IMPORTANT 1: a cut rule without its marker was missed when the rule cache was cold. Fixed by Ruling 207 (a).**
- New in `webui/firewall_rules.py`: `cut_rule_present(run)`. It runs one `Get` and returns True when `TDC-FW-ISO-cut`
  is there and enabled, whatever its shape. It returns None when the rule cannot be read.
- New in `webui/app.py`: `_net_cut_rule_read()` answers from the cached rule list when that knows. When the cache is
  cold, it reads the rule once.
- Before a start, `_net_claim_start` runs `_net_firewall_refusal() or _net_machine_refusal()` outside the gate, then
  repeats the in-memory check inside the gate.
  - A rule that stands is refused with 409 `firewall: "cut"`.
  - A rule that cannot be read is refused with 409 `firewall: "unknown"` ("could not be read"), so the check no longer
    fails open.
- `_net_outbound_blocked`, which feeds the take-back's DHCP warning and the stop's incomplete reason, has the same
  fallback. A standing rule is named as CUT. A rule that cannot be read is named as "could not be read, so outbound may
  be blocked".

**Minor 1: a DefaultOutboundAction Block set outside TDC did not refuse a start. Fixed by Ruling 207 (b).**
`_net_machine_refusal` reads the profiles through `_fw_outbound_blocking()` (cached).
- Any profile on Block: 409 `firewall: "outbound"`, which names the profiles.
- Profiles that cannot be read: 409 `firewall: "unknown"`.

**Where the reads run.** They run only where `_net_fw_reads_machine()` is true, which is Windows (`os.name == "nt"`).
Off Windows there is no Windows Firewall to read. The tests switch the reads on against the fake firewall.

**Minor 3: a press at web UI start could pass before the recovery claimed its phase.**
- `_start_net_recovery` sets `_net_recovery_pending = True` before it starts the thread. If the thread cannot be
  started, it clears the flag again.
- The thread clears the flag inside the gate, right after `claim_recovery`, or when the claim fails. From then on the
  runner's busy check holds.
- `_net_isolate_refusal` refuses while the flag is set, with "about to recover ...".

**Minor 4: two `outbound_blocked()` reads before the take-back.**
- `_check_outbound_at_stop` keeps its single read in `_outbound_at_stop`, which is reset per session.
- The take-back's `_dhcp_warning(..., known=...)` reuses it. The recovery still reads once for itself.

**Tests, written first and seen failing (10 new):**
- `tests/test_firewall_api.py`:
  - cold cache with a standing cut rule refused (one `Get`)
  - cut rule that cannot be read refused
  - cold cache, no rule, outbound open: starts (one `Get`, no writes)
  - warm cache: no `Get`
  - outside DefaultOutboundAction Block refused through the route
  - profiles that cannot be read refused
  - `_net_outbound_blocked` with a cold cache: standing, gone, unreadable
  - press refused while the recovery is pending, then recovering, then allowed
  - pending is set before the thread starts
- `tests/test_net_runner.py`: one read of `outbound_blocked()` per stop.

**Verification**
- Covering files (test_net_api, test_net_ui, test_firewall*, test_docs, test_net_runner, test_net_session): 1987
  passed.
- Full suite: **8272 passed, 2 skipped** (17:20).
- Nothing was run on the VM.

**Docs:** `docs/firewall.md`, `docs/troubleshooting.md` and `docs/api.md` now cover the outside Block, a firewall that
cannot be read, and the cold-cache read.

**Concerns**
- The start's machine reads run outside the gate, so they could change after the read. A cut written in that window
  comes from a press, which raises `_fw_pressing`, and the in-gate check sees that. An outside change in the same
  window is still possible, and only Ruling 206's report flag covers it.
- On Windows each start now costs up to two PowerShell calls (`Get` when the cache is cold, `Profiles` when that cache
  is stale). As Ruling 207 accepts, a firewall whose profiles cannot be read blocks sessions.
- At the stop, a cut rule that cannot be read is treated as "outbound may be blocked". That marks the report incomplete
  and warns about DHCP when the original addressing was DHCP. This is fail-closed by design, but a PowerShell hiccup at
  the stop now flags the report.
