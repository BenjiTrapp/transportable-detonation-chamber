# Paketmitschnitt (der rote Knopf) – Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A big red record button in the NETWORK tab captures the whole adapter with `pktmon`, and every submission that falls into the recording comes out as its own pcapng beside the adapter's, with its window marked in the report.

**Architecture:** A recorder owns everything with a lifetime, after the pattern of `net_runner.Runner`: it starts one `pktmon` capture, keeps the moments the submissions came in, and on stop converts the `.etl` to pcapng, cuts one file per submission out of it by time, analyses each the way an import is analysed, and takes the capture session back. Every system call goes through `net_system.SystemOps`, so the tests run off Windows. The cut uses `net_flows`' own pcapng block reader and `dpkt`'s writer; nothing in the analysis learns that a capture came from here.

**Tech Stack:** Python 3.9, `pktmon` (in Windows), `dpkt` (writing), `net_flows` (reading), Flask routes in `webui/app.py`, vanilla JS in `webui/static/js/app.js`.

**Spec:** `docs/superpowers/specs/2026-12-01-packet-capture-design.md`

## Global Constraints

Exact values from the spec. Every task's requirements implicitly include this section.

- **Python 3.9-compatible.** The test venv is 3.9.6, the guest runs 3.12. No `match`, no `X | Y` type syntax, no `dict | dict`.
- **`pktmon` is the only source.** Measured on the VM: `C:\WINDOWS\system32\PktMon.exe` is present, `etl2pcap` writes **pcapng**, and `dumpcap` / `tshark` / Npcap are **not** present. No driver is installed.
- **One capture at a time.** `pktmon` has one `start`, one `stop`, one `status`. A second start is refused with 409, after the pattern of `/api/network/session`.
- **The capture command:** `pktmon start --capture --comp nics --pkt-size 0 --file-name <path> --file-size <MB>`, never `--log-mode circular`.
- **`--pkt-size 0`** logs the whole packet (the default is 128 bytes).
- **The capture chooses no adapter.** `--comp nics` records every network card and takes none;
  the design's decision 3 ("the adapter is the one with the default route") is **withdrawn** —
  naming one claimed a choice the capture never makes. On this VM that is interface 7 and
  nothing else, but that is a property of the machine.
- **Every system call goes through `net_system.SystemOps`**, with `FakeSystemOps` in the tests and `WindowsSystemOps` on the machine.
- **A submission's window** runs from its `submitted_at` minus 2 s of lead to the **next window's
  start** (that is, the next submission's `submitted_at` minus the same lead) or to the stop of the
  recording, whichever comes first — so adjacent windows meet exactly and no packet is in two
  files. The lead is named in the report, so a window never looks more precise than it is.
- **TDC's own traffic is set aside**: the analysis is called with `own_hosts`, `attribute` and `classify`, as a session calls it — never as a bare import.
- **A recording's report never displaces a session's** in `_net_report_for_sample`.
- **Artifacts** live under `C:\dumps\network\rec-<time>\`: `adapter.etl`, `adapter.pcapng`, `submission-<id>-<sha8>.pcap`, `recording.json`.
- **Nothing raises into a route.** A step that fails is recorded with its reason and the recording goes on or stops cleanly, as `net_runner` does.

## Review Focus

Five things the spec implies that no task's tests exercise on their own. Each line's test is added to the task that owns the code.

1. **The sample stops the capture.** A sample with admin rights can run `pktmon stop`. The recording must *notice* that its capture is gone and mark the report incomplete with that reason, rather than claim it recorded the whole window. Test in Task 3.
2. **The `.etl` hit its size limit.** ~~Not circular, so the end is missing, not the start~~ — **corrected by
   Task 8's measurement (02.12.2026): `pktmon`'s log mode is circular by default and `pktmon start` prints
   `Protokollierungsmodus: Circular` on every start, including the recorder's, so what goes at the limit is the
   **oldest** of the recording, and `--file-size` is neither an upper bound (4 MB left 7.3 MB) nor a predictor of
   the span (two runs at 32 and 64 MB were far below their limit and still missing their oldest 12 s). The
   requirement stands and is stronger for it: the report must say the recording was cut, which end went, and
   that how much is missing cannot be told from there — or a submission anywhere in the recording reads as
   having been quiet. Test in Task 3.
3. **A submission whose window holds no packet.** An empty cut must produce *no* file and say so, not a 24-byte pcapng that reads as "nothing happened on the wire". Test in Task 4.
4. **Two submissions in the same second.** The windows must stay disjoint and ordered; neither may swallow the other's packets. Test in Task 4.
5. **`etl2pcap` fails or writes nothing.** The `.etl` is kept, the report says the conversion failed with its reason, and the submission files are not invented from an absent capture. Test in Task 5.

---

### Task 1: The capture seam

**Files:**
- Modify: `webui/net_system.py` (`SystemOps`, `FakeSystemOps`, `WindowsSystemOps`)
- Test: `tests/test_net_system.py`

**Interfaces:**
- Consumes: `SystemOps.run` (the `(returncode, stdout, stderr)` runner `WindowsSystemOps` already takes), `SystemOps.default_routes`.
- Produces, on `SystemOps`:
  - `capture_start(path, size_mb) -> None` — starts the one capture, whole packets, NICs only.
  - `capture_stop() -> None` — stops it; a capture that is not running is not an error.
  - `capture_running() -> bool` — whether `pktmon` reports one.
  - `capture_to_pcapng(etl_path, out_path) -> None` — `etl2pcap`.
  - Each raises `SystemOpsError` with the program's first line when the command fails.
  - `FakeSystemOps` records `("capture_start", path, size_mb)`, `("capture_stop",)`, `("capture_to_pcapng", etl, out)`; `capture_running` answers from `capture_is_running` (a bool a test can change between polls), and `fail` works on all four as it does on the other methods.

- [ ] **Step 1: Write the failing test**

```python
def test_the_fake_records_the_capture_calls_and_answers_whether_one_runs():
    ops = net_system.FakeSystemOps()
    ops.capture_start(r"C:\dumps\network\rec-1\adapter.etl", 512)
    ops.capture_to_pcapng(r"C:\x\adapter.etl", r"C:\x\adapter.pcapng")
    ops.capture_stop()
    assert ops.calls == [
        ("capture_start", r"C:\dumps\network\rec-1\adapter.etl", 512),
        ("capture_to_pcapng", r"C:\x\adapter.etl", r"C:\x\adapter.pcapng"),
        ("capture_stop",),
    ]
    assert ops.capture_running() is False
    ops.capture_is_running = True
    assert ops.capture_running() is True


def test_a_capture_call_that_fails_raises_after_it_was_recorded():
    ops = net_system.FakeSystemOps(fail={"capture_start": net_system.SystemOpsError("pktmon: boom")})
    with pytest.raises(net_system.SystemOpsError):
        ops.capture_start("p", 1)
    assert ops.calls == [("capture_start", "p", 1)]
```

- [ ] **Step 2: Run it and watch it fail** — `pytest tests/test_net_system.py -k capture -v`, expected `AttributeError`.
- [ ] **Step 3: Implement the four methods.** On `SystemOps` as `NotImplementedError` bodies; on `FakeSystemOps` recording as above; on `WindowsSystemOps` through its own `run`, with the argument lists of the Global Constraints. `capture_running` parses `pktmon status`: it is running unless the output holds the "not running" line, and an output it cannot read counts as running (the safe direction: a stop is then attempted).
- [ ] **Step 4: Tests pass.**
- [ ] **Step 5: Commit.**

---

### Task 2: The time cut

**Files:**
- Modify: `webui/net_flows.py` (one new public function)
- Create: `webui/net_cut.py`
- Test: `tests/test_net_cut.py`

**Interfaces:**
- Consumes: `net_flows._ng_records`, `net_flows._records`, `net_flows.PcapResult` (the magic-byte dispatch of `read_pcap`).
- Produces:
  - `net_flows.read_packets(path) -> (PcapResult, iterator of (ts, frame, linktype))` — the raw records `read_pcap` consumes, for a caller that wants the packets and not the flows. `read_pcap` is refactored onto it, so one dispatch decides the format.
  - `net_cut.cut(source, out, start, end) -> CutResult` — writes every packet of `source` whose timestamp is in `[start, end)` to `out` as a classic pcap of the link type the packets carry. `CutResult` has `written` (int), `read` (int), `linktypes` (a sorted tuple of what was seen), `format` (the source's), `truncated` (bool), `failed` (bool: the cut itself failed, which may leave a short file when the failure came after the first packets), `note` (str).
  - A cut that would write nothing writes **no file** and answers `written == 0`.
  - A source holding more than one link type writes the first and names the others in `note`: a pcap file has one link type, and silently mixing them would produce frames the reader decodes as the wrong protocol.

- [ ] **Step 1: Write the failing test**

```python
def test_a_cut_holds_exactly_the_packets_of_its_window(tmp_path):
    source = _pcap(tmp_path / "all.pcap", [(100.0, b"a"), (101.5, b"b"), (103.0, b"c")])
    out = tmp_path / "window.pcap"
    result = net_cut.cut(str(source), str(out), 101.0, 103.0)
    assert result.written == 2 and result.read == 3 and result.note == ""
    assert [ts for ts, _frame, _link in net_flows.read_packets(str(out))[1]] == [101.5, 102.0]


def test_an_empty_window_writes_no_file(tmp_path):
    source = _pcap(tmp_path / "all.pcap", [(100.0, b"a")])
    out = tmp_path / "window.pcap"
    result = net_cut.cut(str(source), str(out), 200.0, 300.0)
    assert result.written == 0 and not out.exists()
    assert "no packet" in result.note


def test_a_source_with_two_link_types_keeps_the_first_and_says_so(tmp_path):
    source = _pcapng_two_links(tmp_path / "two.pcapng")
    result = net_cut.cut(str(source), str(tmp_path / "o.pcap"), 0.0, 1e12)
    assert result.linktypes == (1, 101) and "101" in result.note
```

(`_pcap` writes a classic pcap with `dpkt.pcap.Writer`; `_pcapng_two_links` writes two interface description blocks with different link types. The second test's expected timestamps are the fixture's; use the fixture's own values, not these.)

- [ ] **Step 2: Run it and watch it fail** — `pytest tests/test_net_cut.py -v`, expected `ModuleNotFoundError`.
- [ ] **Step 3: Add `net_flows.read_packets` and refactor `read_pcap` onto it.** `read_pcap` keeps its behaviour and its tests; the dispatch (magic bytes, `format`, the two record generators) moves into `read_packets`.
- [ ] **Step 4: Run the existing capture tests** — `pytest tests/test_net_flows.py -q`, expected PASS: the refactor changes nothing for its callers.
- [ ] **Step 5: Implement `net_cut.cut`.** Write with `dpkt.pcap.Writer(fh, linktype=<first seen>)`. Decide pcap over pcapng and write the reason in the module docstring: one link type is what a cut of one adapter has, and a classic pcap is what every reader takes.
- [ ] **Step 6: Tests pass** — `pytest tests/test_net_cut.py tests/test_net_flows.py -q`.
- [ ] **Step 7: Commit.**

**Review Focus 3 and 4 live here:** the empty-window test above is 3. For 4, add:

```python
def test_two_windows_that_begin_in_the_same_second_stay_disjoint(tmp_path):
    source = _pcap(tmp_path / "all.pcap", [(100.0, b"a"), (100.4, b"b"), (100.9, b"c")])
    first = net_cut.cut(str(source), str(tmp_path / "1.pcap"), 100.0, 100.5)
    second = net_cut.cut(str(source), str(tmp_path / "2.pcap"), 100.5, 101.0)
    assert first.written == 2 and second.written == 1      # the halves add up to the whole
```

---

### Task 3: The recorder

**Files:**
- Create: `webui/net_record.py`
- Test: `tests/test_net_record.py`

**Interfaces:**
- Consumes: `net_system.SystemOps` (Task 1), `net_cut.cut` (Task 2), `net_runner.ARTIFACT_ROOT`.
- Produces:
  - `net_record.Recorder(ops, root=ARTIFACT_ROOT, clock=time.time, keep=KEEP, size_mb=SIZE_MB, cap_s=CAP_S)`
  - `claim_start() -> dict` and `run_start() -> dict` — the two halves, so a route can answer between them (the convention `net_runner.start` names as Ruling 187).
  - `note_submission(submission_id, sha256, filename) -> None` — records that a submission came in now; ignored when no recording runs.
  - `stop() -> dict` — stops the capture, converts, cuts one file per submission, and answers `status()`.
  - `status() -> dict` with `phase` (`idle` / `starting` / `running` / `stopping`), `id`, `dir`, `started`, `elapsed`, `remaining`, `submissions` (a list of `{id, sha256, filename, at, until, file, packets}`), `incomplete` (a list of reasons), `cleanup`.
  - `recover() -> dict` — at the web UI's start: stops a capture that is still running and names what it took back.
  - `RecorderBusy` — raised by `claim_start` while one runs.
  - Module constants `KEEP`, `SIZE_MB`, `CAP_S`, with `CAP_S >= net_session.HARD_CAP_S` (1800) so that a recording has room for a whole session — room, not a promise that none ever ends in the middle of one, which no cap can give: a session begun late in a recording is still cut at the cap.

- [ ] **Step 1: Write the failing test**

```python
def test_a_recording_notes_its_submissions_and_cuts_one_file_for_each(tmp_path):
    ops = net_system.FakeSystemOps()
    clock = _Clock(1000.0)
    rec = net_record.Recorder(ops, root=str(tmp_path), clock=clock)
    rec.claim_start(); rec.run_start()
    clock.at(1010.0); rec.note_submission("aaa", "11" * 32, "a.exe")
    clock.at(1020.0); rec.note_submission("bbb", "22" * 32, "b.exe")
    clock.at(1030.0)
    _plant_pcapng(rec.status()["dir"], [(1005.0, b"x"), (1012.0, b"y"), (1025.0, b"z")])
    status = rec.stop()
    assert status["phase"] == "idle"
    first, second = status["submissions"]
    assert (first["at"], first["until"]) == (1008.0, 1018.0)      # 2 s of lead, up to the next one
    assert (second["at"], second["until"]) == (1018.0, 1030.0)    # up to the stop
    assert first["packets"] == 1 and second["packets"] == 1
    assert os.path.basename(first["file"]) == "submission-aaa-1111111111111111.pcap"


def test_a_second_recording_is_refused_while_one_runs(tmp_path):
    rec = net_record.Recorder(net_system.FakeSystemOps(), root=str(tmp_path))
    rec.claim_start()
    with pytest.raises(net_record.RecorderBusy):
        rec.claim_start()


def test_a_capture_the_sample_stopped_is_noticed_and_said(tmp_path):
    ops = net_system.FakeSystemOps()
    ops.capture_is_running = True
    rec = net_record.Recorder(ops, root=str(tmp_path))
    rec.claim_start(); rec.run_start()
    ops.capture_is_running = False                    # a sample with admin rights ran pktmon stop
    status = rec.stop()
    assert any("no longer running" in r for r in status["incomplete"])


def test_a_capture_that_hit_its_size_limit_says_from_when_it_is_cut(tmp_path):
    ...  # the .etl at the limit: `incomplete` names the limit and the last packet's time
```

- [ ] **Step 2: Run it and watch it fail** — `pytest tests/test_net_record.py -v`, expected `ModuleNotFoundError`.
- [ ] **Step 3: Implement `webui/net_record.py`.** The phase machine and the two-half start follow `net_runner.Runner` (`webui/net_runner.py:353-520`); the artifact folder and its pruning follow `net_runner`'s, with `KEEP` of its own and a byte budget. A `pktmon status` that says the capture is gone while the phase is `running` adds the reason of Review Focus 1 to `incomplete`.
- [ ] **Step 4: Tests pass.**
- [ ] **Step 5: Commit.**

---

### Task 4: The reports

**Files:**
- Modify: `webui/net_record.py` (the analysis of what was cut)
- Test: `tests/test_net_record.py`

**Interfaces:**
- Consumes: `net_analyze.analyze_pcap`, and the `attribute` / `classify` / `own_hosts` arguments a session passes it (`webui/net_runner.py:1733-1737`).
- Produces: `Recorder.stop()`'s `reports`, a list of `{kind, id, file, sample_sha256, submission}` — `kind` is `"adapter"` for the whole recording and `"submission"` for a cut; `sample_sha256` is set only on a submission's.
- Each report carries `recording` — `{id, started, stopped, lead_s, submissions: [...]}` — so the adapter's report names every window inside it, which is the marking of Goal 4.

- [ ] **Step 1: Write the failing test**

```python
def test_the_adapter_report_names_every_window_and_a_submission_report_only_its_own():
    ...  # the adapter report's `recording.submissions` holds both ids with their
         # `at`/`until`; the first submission's report carries `sample_sha256`
         # and `recording.submissions` of length 1


def test_the_analysis_is_called_the_way_a_session_calls_it_not_as_a_bare_import():
    ...  # the recorded call carries own_hosts, attribute and classify; a bare
         # import passes none of them, and the sample's own upload would then be
         # read as a file that crossed the wire
```

- [ ] **Step 2: Run them and watch them fail.**
- [ ] **Step 3: Implement the analysis step.** One call per file, with the session's arguments; `mode="online"` for both, and a note in the report when an isolated session ran during the recording.
- [ ] **Step 4: Tests pass.**
- [ ] **Step 5: Commit.**

**Review Focus 5 lives here:**

```python
def test_a_conversion_that_fails_keeps_the_etl_and_invents_nothing():
    ops = net_system.FakeSystemOps(fail={"capture_to_pcapng": net_system.SystemOpsError("etl2pcap: boom")})
    ...  # `incomplete` names the failure, the .etl is still on disk, `reports` is empty
         # and `submissions` carry no `file`
```

---

### Task 5: The routes

**Files:**
- Modify: `webui/app.py`
- Test: `tests/test_net_record_routes.py`

**Interfaces:**
- Consumes: `net_record.Recorder` (Tasks 3 and 4), `_net_store_report` (`webui/app.py:9041`), `_net_session_json` for the masking.
- Produces:
  - `POST /api/network/recording` — 202 with `status()` (phase `starting`), work in the background; 409 while one runs; 503 when the packages are missing, the shape `_net_session_unavailable` uses.
  - `GET /api/network/recording` — `status()`.
  - `DELETE /api/network/recording` — 202, stops in the background; the reports are stored through `_net_store_report` with a `kind` that keeps them out of `_net_report_for_sample`.
  - `GET /api/network/recording/file?id=<recording>&name=<file>` — the narrow download: only the names that recording's own `status()` lists, never a path from the client; 404 for anything else.
  - `_record_submission` calls `Recorder.note_submission` (one line, after the entry is written).
  - The recorder is recovered at the web UI's start, beside the session's recovery.

- [ ] **Step 1: Write the failing test**

```python
def test_the_routes_start_stop_and_report_a_recording(client, tdc): ...
def test_a_second_start_is_refused_with_409(client, tdc): ...
def test_the_download_serves_only_the_names_that_recording_lists(client, tdc):
    ...  # name=adapter.pcapng works; name=../../app.py and a name of another
         # recording are 404
def test_a_recordings_report_does_not_become_the_samples_network_report(client, tdc):
    ...  # with a session report and a recording report for one sha256,
         # /api/detonation/results still carries the session's
def test_a_submission_is_noted_in_a_running_recording(client, tdc): ...
```

- [ ] **Step 2: Run them and watch them fail.**
- [ ] **Step 3: Implement the five routes, the `_record_submission` line and the recovery.**
- [ ] **Step 4: Tests pass.**
- [ ] **Step 5: Commit.**

---

### Task 6: The red button

**Files:**
- Modify: `webui/templates/index.html` (the NETWORK tab, above `#net-session`)
- Modify: `webui/static/js/app.js`
- Modify: `webui/static/css/style.css`
- Test: `tests/test_network_ui.py`

**Interfaces:**
- Consumes: the routes of Task 5.
- Produces: `#net-record` (the button), `#net-record-panel` (its state), and in `app.js` `networkRecordState`, `networkRecordPoll()`, `networkRecordStart()`, `networkRecordStop()`, `networkRecordHtml(status)`.
- The button's stages follow the pattern `CUT THE NETWORK` already uses (`#firewall-cut`, `.btn-skull`): one control, its stage in its own label, and a band beside it that says what it cannot do.

- [ ] **Step 1: Write the failing test**

```python
def test_the_record_button_is_in_the_network_tab_above_the_session():
    tab = _tab_markup("network")
    assert 'id="net-record"' in tab
    assert tab.index('id="net-record"') < tab.index('id="net-session"')


@needs_node
def test_the_button_says_its_stage_and_what_was_recorded():
    ...  # idle -> RECORD THE ADAPTER; running -> RECORDING with the elapsed time
         # and the submissions counted; stopping -> STOPPING; and after the stop
         # the reports are offered with their file names
```

- [ ] **Step 2: Run them and watch them fail.**
- [ ] **Step 3: Implement the markup, the state and the CSS.** The button is red and large, in the shape of `.btn-skull`; the panel lists the submissions of the running recording as they come in.
- [ ] **Step 4: Tests pass.**
- [ ] **Step 5: Bump the asset versions** in `webui/templates/index.html` (`app.js?v=`, `style.css?v=`).
- [ ] **Step 6: Commit.**

---

### Task 7: The documentation

**Files:**
- Modify: `docs/web-ui.md` (a section under *Network analysis*)
- Modify: `docs/api.md` (the five routes)
- Modify: `README.md` (the Network row of the tab table)
- Test: `tests/test_docs.py`, `tests/test_site.py`

**Interfaces:** none produced.

- [ ] **Step 1: Write the documentation**, with the window rule said plainly: a submission's file holds the traffic *from that submission to the next one or to the stop*, not "the detonation", and it says so in the report too.
- [ ] **Step 2: Run the documentation tests** — `pytest tests/test_docs.py tests/test_site.py -q`, expected PASS (a picture named and missing, or an HTML entity in a guide page, fails here).
- [ ] **Step 3: Commit.**

---

### Task 8: The measurement on the VM

**Files:**
- Create: `scripts/measure-recording.py`
- Modify: `docs/superpowers/specs/2026-12-01-packet-capture-design.md` (the four numbers)

**Interfaces:** none produced. The script drives the VM over WinRM from the host, the way `scripts/smoke-phase2.py` does.

- [ ] **Step 1: Write the script.** It records for a measured minute, submits the Phase 2 probe (`scripts/smoke/phase2-probe`) in `isolated` during it, stops, and reports: the bytes per minute of `.etl` and of `adapter.pcapng`; the time `pktmon start` and `stop` each took; whether the adapter capture holds the same conversations as the session's generated `capture.pcap`; and whether the UDP datagrams the session's own report says it cannot see are in it.
- [ ] **Step 2: Run it against the VM** and write the four numbers into the spec, replacing *"Was nachgemessen werden muss"* with what was measured.
- [ ] **Step 3: Set `SIZE_MB`, `KEEP` and the byte budget** from number 1, in `webui/net_record.py`, with the measurement in the comment.
- [ ] **Step 4: If `--comp nics` does not see the traffic to the machine's own `198.18` addresses**, change it to `--comp all` and write why — Goal 6 depends on it, and this is the measurement that decides it, not an assumption.
- [ ] **Step 5: Commit.**

---

## Self-Review

**Spec coverage.** Goal 1 → Task 6. Goal 2 → Task 1 (`--comp nics`, `default_routes`) and Task 8 Step 4. Goal 3 → Tasks 2 and 3. Goal 4 → Task 4 (`recording.submissions` in the adapter's report). Goal 5 → Task 4. Goal 6 → Task 4 (the note) and Task 8 Step 1 (the cross-check). Goal 7 → Task 1. Assistant decisions 1, 2, 3 → Task 1; 4 and 4b → Task 3; 5 → Tasks 3 and 8; 6 → Tasks 3 and 5; 7 → Task 5; 8, 9, 10 → Tasks 4 and 5; 11 → Task 1; 12 → Tasks 3 and 8; 13 → Task 5. Anti-goals 1 and 2 → Review Focus 1, 2, 3, 5. Anti-goal 3 → Task 3's budget and Task 8. Anti-goal 4 → Task 3's `recover`.

**Gap found and closed:** the spec's *"Was offen bleibt"* leaves the time limit to the builder but constrains it (`>= HARD_CAP_S`); that is now a named constant in Task 3's Interfaces rather than a line in prose.

**Type consistency.** `status()`'s keys are used under the same names in Tasks 3, 4, 5 and 6. `CutResult.written` / `.read` / `.failed` / `.note` are used as defined in Task 2 by Task 3; `failed` was added in Task 3's fix round, additively, because a module's contract may not be carried by prose another module parses. The `format` Task 3 reads is `net_flows.PcapResult`'s and not `CutResult`'s: its fix round 2 asks `net_flows.read_packets` whether the converted capture is a capture at all, and that format is decided by the file's magic bytes, while `net_cut` keeps a `format` of its own for the source of a cut. `note_submission(submission_id, sha256, filename)` is called with those three in Task 5.

**Proportion.** 374 lines of plan against 302 of spec — longer, not shorter, which my first reading of it claimed wrongly. The excess is the test code of eight tasks, and the only bodies are the ones the spec pins (the `pktmon` arguments, the window arithmetic). No step carries a function body its signature and tests already determine; where a test is sketched with `...`, the sketch names the condition and the expected reading, which is what the implementer needs and all they need.
