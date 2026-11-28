# Task 13 report: the mode field in the Submit tab

Status: DONE_WITH_CONCERNS. BASE 044c688. Commit: see `git log` (`feat(net): the Submit tab chooses online, isolated or isolated+passthrough ...`).

## What changed
### webui/app.py
- `_net_start_session(mode, process, sha256, passthrough)` (new, beside the session routes): the start with the
  route's former try/except (busy -> 409 via `_net_session_busy`, ValueError -> 400, SystemOpsError -> 500 with its text,
  other -> 500), masks the process. `POST /api/network/session` now calls it (behaviour unchanged, its tests pass).
- `/api/submit`: reads the file and its SHA-256 first, then `_submit_network_mode(target, filename, sha256)`:
  `netmode` (absent = online; anything not online/isolated/isolated+passthrough, empty included = 400), `passthrough`
  (form field, once or repeated; every value split at **commas, white space and new lines**). Validation of the isolated
  modes is `_net_session_params` itself (same rules as the route: <=100 names, no control chars ...), not a second validator.
  Order: validate -> start the session -> IOC feed -> exit-capture arm -> agent call. A refused submission leaves no trace
  (no IOC feed, no arm, nothing recorded).
- `_submit_session_summary`, `_submit_agent_failed` (new helpers).
- Online (absent or "online"): no session, nothing added to the answer, no code path changed.

### /api/submit: request additions
`netmode`: `online` (default) | `isolated` | `isolated+passthrough`; `passthrough`: names (only with `isolated+passthrough`;
with `online` or `isolated` and names = 400). The process of the session is the file name (path stripped, cut at 260),
its sha256 the file's.
### response additions
- 200 with an isolated mode: `network_session` = `{id, mode, passthrough, started, deadline, remaining, hard_cap_at, dir}`.
- 400 `{error}` unknown netmode / bad names / isolated with target `litterbox` (decision: a session for a sample nobody runs
  would cut the VM off for nothing) - nothing ran.
- 409 `{error, busy: true, session}` while another session is starting/running/stopping - nothing ran.
- 500 `{error, dir}` the machine refused the session (text unchanged), 503 the session packages are missing
  (isolated only) - Ruling 160: the agent is never called.
- 502 `{error, agent, network_session: {..., stopped, report_id, reason, failed | stop_error}, file_info}` when the agent call
  failed (exception **or** a non-2xx answer) after the session started: exit capture disarmed, session stopped (everything
  taken back), LitterBox not called, no submission recorded. If the stop itself fails, `stop_error` and the error text says
  to stop it from the Network tab.

### webui/templates/index.html
`#submit-netmode` (Online selected / Isolated / Isolated + passthrough, `onchange="submitNetmodeChanged()"`, `data-info`),
`#submit-passthrough-group` (label, `hidden`) with `#submit-passthrough` (text input), placed after Target; the dead
`#submit-edr` removed. `?v=` style.css 98->99, theme-layout 13->14, theme-cyberpunk 39->40, app.js 166->167.
Help table row of `/api/submit` names the new params.
### webui/static/js/app.js
`submitPassthroughNames(text)` (split), `submitNetmodeChanged()` (shows the group only for isolated+passthrough);
`submitSample` appends `netmode` and, only for isolated+passthrough, one `passthrough` field per name; the results get a
"Network session" stage card (no colours of its own: theme's `det-stage ok`). The style sheets are untouched (only versions bumped,
as the brief says); the new field uses existing classes.
### docs/api.md
`/api/submit` row: params, statuses, `network_session`.
### tests
tests/test_net_ui.py (brief's six names verbatim + extras), tests/test_docs.py (`test_the_submit_row_names_the_network_mode_in_the_reference_and_in_the_help`).
The submit behaviour tests use the `machine` fixture of test_net_api (fake machine) with `requests.post` mocked as the
existing submit tests do; the ordering test records `session`, `arm`, `agent` in one list and the session's state at the
agent call (phase running, mode, firewall rule present). Extras: passthrough splitting, 8 bad inputs (400, nothing ran),
busy 409, failed start (SystemOpsError / unexpected), agent exception and agent 500 -> stopped session + 502, online
with failed agent unchanged, 503 without packages, password in the file name not in the session answer/status, JS split
and show/hide via node, no #submit-edr in html or js, versions floor.

## TDD evidence
RED (tests written, no implementation):
```
$ webui/.venv/bin/python -m pytest tests/test_net_ui.py tests/test_docs.py -q
FAILED test_the_mode_field_offers_three_modes_with_online_selected / ..._passthrough_field_is_only_shown_... /
 test_the_dead_submit_edr_control_is_gone / test_asset_versions_are_bumped / test_the_script_sends_the_mode_... /
 test_the_names_are_split_... / test_a_started_session_is_shown_... / test_submitting_with_isolated_starts_a_session_before_the_agent_is_called /
 test_the_passthrough_names_are_split_and_reach_the_session / test_an_unknown_mode_or_bad_names_... x8 /
 test_a_busy_session_refuses_... / test_a_failed_session_start_fails_the_submission... / test_an_unexpected_failure_... /
 test_a_failed_agent_call_stops_the_session... / test_an_agent_that_answers_with_an_error_status... /
 test_without_the_session_packages_... / test_a_password_in_the_file_name_... / test_docs::test_the_submit_row_names_...
26 failed (test_submitting_with_online_starts_no_session passed: online is unchanged, as it must be)
```
GREEN:
```
$ webui/.venv/bin/python -m pytest tests/test_net_*.py tests/test_docs.py tests/test_frontend.py tests/test_theme.py
2716 passed, 1 skipped in 64.88s
```
Other test files (test_syscalls, test_web_security, ...): see end of this file. Run without `-W error` (urllib3 warning).
Test fixes during GREEN (tests, not code): `_tab_block("submit")` cannot find the end of the last tab (own `_submit_block`); the
info text had to be <=300 chars and <=2 sentences (test_theme); `NET_SESSION_ERROR` is None unless the import failed (patched in the 503 test).

## Concerns
1. `mcp/server.py` `tdc_submit_file` sends no `netmode` (so it is online); not extended - not in the brief.
2. `file_info.name` in the submit answer is the raw file name as before (unmasked); only the session's own fields are masked.
3. Isolated + target `litterbox` is a 400 (my decision, above).
4. Not exercised against a real DetonatorAgent or on Windows; session start happens before the IOC feed on purpose, so a refused isolated submission does not feed the hash.
5. The session keeps running after a successful submit (its own deadline/reaper); the Submit tab shows only the stage card, the live panel is Task 14.

Other test files (everything except test_net_*, test_docs, test_frontend, test_theme): 4719 passed, 1 skipped in 881.50s.

---

# Fix report, round 1 (I1 + Ruling 162)

## I1: the passthrough group was never hidden in a browser
Cause as reviewed: `.option-group { display: flex }` beats the user agent's `[hidden]` rule. Neither theme file sets a
display on `.option-group` (grepped, and now asserted).
- webui/static/css/style.css: `.option-group[hidden] { display: none; }` right after `.option-group`.
- webui/static/js/app.js: `initUpload()` calls `submitNetmodeChanged()` once, so a select the browser restored on reload
  (or back) shows/hides the field; it also registers it for `pageshow` (page back from the bfcache).
- index.html: style.css `?v=` 99 -> 100, app.js 167 -> 168 (both changed again after the first bump).
Tests (tests/test_net_ui.py):
- `test_the_hidden_passthrough_group_is_hidden_by_the_style_sheets_too` (the rule exists, comes after `.option-group {`, no theme sets display on it)
- `test_the_mode_is_synced_once_at_init_for_a_select_the_browser_restored` (node: select restored as isolated+passthrough, markup says hidden -> init shows it; `pageshow` re-syncs to hidden for online; exactly one pageshow listener)

## Ruling 162: several netmode values
webui/app.py `_submit_network_mode`: `request.form.getlist("netmode")`; more than one value (even the same twice) -> 400
`netmode may be given once only, not N times`, before the session, the IOC feed, the arm and the agent. No value = online, as before.
Test: `test_more_than_one_netmode_is_a_400_and_nothing_runs` x5 ([online, isolated], [isolated, online], [isolated, isolated],
[online, online], three values): 400, agent never called, no IOC feed, no session, no machine call, `order == []`.

## TDD evidence
RED (the three source files stashed, new tests against the old code):
```
FAILED tests/test_net_ui.py::test_the_hidden_passthrough_group_is_hidden_by_the_style_sheets_too
FAILED tests/test_net_ui.py::test_the_mode_is_synced_once_at_init_for_a_select_the_browser_restored
FAILED tests/test_net_ui.py::test_more_than_one_netmode_is_a_400_and_nothing_runs[modes0..modes4]
7 failed, 115 deselected in 0.96s       (the netmode cases: assert 200 == 400)
```
GREEN (without -W error):
```
$ webui/.venv/bin/python -m pytest tests/test_net_*.py tests/test_docs.py tests/test_frontend.py tests/test_theme.py
2723 passed, 1 skipped in 60.86s
```
The first GREEN run of the init test failed only because its node stub lacked `submitSample`/`handleFileSelect` (referenced by `initUpload`); stubs added to the test.
