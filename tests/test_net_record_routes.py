"""The HTTP routes of the recording of the adapter (the red record button): ``webui/app.py``.

The recorder itself is held to its behaviour in ``tests/test_net_record.py``; these tests are about the five things
the web UI does with it. What they hold them to:

  * **the routes are the session's routes, in their idiom**: POST answers 202 with the status (phase ``starting``)
    and starts the recording in the background, GET is the status, DELETE answers 202 and stops it behind the
    answer, and a second start is 409 naming the recording under way. A machine without the packages, or without
    the pktmon the recording needs, is a 503 that names the fix and never a 500 the operator has to interpret
  * **every file the stop leaves becomes a stored report**: fetchable from ``/api/network/report`` and listed by
    ``/api/network/reports``, exactly as an imported capture's is
  * **a recording's report never displaces a session's** (Ruling 17): with both for one sha256,
    ``/api/detonation/results`` carries the session's - the attribution, the blocked attempts and its own reasons
    are only there - and with a recording's alone it carries that one, because an absent panel would read as "no
    network analysis for this sample" while the window's pcap and its report exist
  * **no text of the client reaches the file system**: the download takes a recording id and a file name, compares
    the id with the one the recorder holds and looks the name up among the names that recording's own ``status()``
    lists, so a path from the client, an absolute path and a name of another recording are the same 404. That, and
    only that, is what the narrow route of the spec's decision 13 is worth: the files themselves are reachable by
    path through ``/api/file/download`` as well, because ``PROCESSDUMP_DIR`` (``C:\\dumps``) is a readable root and
    ``C:\\dumps\\network`` lies inside it (measured on the VM). Both halves are pinned below
  * **a submission inside a recording is noted in it**: ``_record_submission`` files it, and the window is in
    ``status()["submissions"]`` with its lead; one outside a recording is noted nowhere, and a recorder that
    raises never reaches the submit route
  * **a recording that reaches its cap stops itself**: ``should_stop()`` has no other caller, so the start puts a
    watchdog behind it; a recording nobody stops would run until the disk is full
  * **a conversion that failed answers cleanly**: with ``etl2pcap`` failing and nothing written, the stop is still
    a 202, the status names the failure, no report is stored and the download then has no name to serve. That is
    this file's scenario, and the whole of what it holds: a conversion that broke off *part-way* leaves a capture
    the windows are cut out of all the same (``net_record``'s ``CONVERTED_IN_PART``), which is Task 4's and lives
    in ``tests/test_net_record.py`` (Review Focus 5 at the route level)

Everything runs against ``net_system.FakeSystemOps``, so none of it touches Windows. The fake writes no files - the
capture and its conversion are pktmon's - so a test that wants a capture to cut from plants it itself, as the
recorder's own tests do (``_plant_pcapng``, ``_plant_etl``).
"""

import os
import sys
import threading
import types

import pytest

import net_record
import net_system
from test_api_payloads import _results_without_the_vm
from test_net_default_rules import Capture
from test_net_record import _Clock, _plant_etl, _plant_pcapng

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

RECORDING = "/api/network/recording"
FILE = "/api/network/recording/file"
REPORT = "/api/network/report"
REPORTS = "/api/network/reports"

SAMPLE = "ab" * 32
OTHER = "cd" * 32
STARTED = 1000.0                # the clock the recorder is given starts here


def _settle():
    """Wait for the background work of the routes: the start and the stop answer 202 and work behind it."""
    assert sys.modules["app"]._net_jobs_wait(30), "the background work of a recording route did not end"


class _Runner:
    """A session runner that is already there, for the recorder's session hook: only its ``status()`` is read."""

    def __init__(self, status):
        self.answer = status
        self.asked = 0

    def status(self):
        self.asked += 1
        return dict(self.answer)


class _NoThread:
    """``threading.Thread`` as the test of the web UI's start-up block needs it: made and started, running nothing -
    so that block's one thread stays out of the test, and nothing of it can land in a later assertion."""

    def __init__(self, *args, **kwargs):
        pass

    def start(self):
        pass


@pytest.fixture
def recorder(tdc, tmp_path, monkeypatch):
    """The module's one recorder replaced by one on a fake machine, with the root and the clock of the test's own.

    ``ops_`` is that machine and ``clock_`` the clock, as the session tests' ``machine`` fixture names them.
    ``watched`` takes what the start asked a watchdog for instead of a thread, after ``conftest``'s way with the
    FIREWALL tab's convergence worker: the test takes the watchdog's looks itself, driven by its clock and never
    by waiting.
    """
    ops = net_system.FakeSystemOps(capture_is_running=True)
    clock = _Clock(STARTED)
    rec = net_record.Recorder(ops, root=str(tmp_path / "network"), clock=clock,
                              rules=tdc._net_rules_file(), baseline=tdc._net_baseline,
                              own_hosts=tdc._net_own_hosts(), session_status=tdc._net_record_session_status)
    rec.ops_, rec.clock_, rec.watched = ops, clock, []
    monkeypatch.setattr(tdc, "_net_recorder", rec)
    monkeypatch.setattr(tdc, "_net_record_watch_spawn",
                        lambda recorder, recording: rec.watched.append((recorder, recording)))
    yield rec
    _settle()


def _started(client):
    """A recording started through the route: 202 at once, then running, as GET says."""
    r = client.post(RECORDING)
    assert r.status_code == 202, r.get_json()
    _settle()
    status = client.get(RECORDING).get_json()
    assert status["phase"] == "running", status
    return status


def _traffic(at, host="drop.top"):
    """``(ts, frame)`` pairs of one errand on the recorded adapter, around ``at``, for the analysis to read."""
    cap = Capture()
    cap.get(at, host, "/a.bin", b"MZ" + b"\x00" * 200, "application/octet-stream")
    return sorted(cap.packets, key=lambda packet: packet[0])


def _stop(client, recorder, at, packets=None, etl_bytes=4096):
    """The recording stopped through the route at ``at``, with the capture pktmon would have left planted first
    (the fake writes none): the status of the recording that ended.

    The 202 is asserted here, and with it what it says it took on: there is one ``stop()`` and no claim to take
    between the answer and the work, so the status in that answer is the reading from *before* the stop was handed
    over and its ``phase`` still says ``running`` - which is why ``accepted`` says what was accepted.
    """
    recording = client.get(RECORDING).get_json()
    directory = recording["dir"]
    recorder.clock_.at(at)
    if etl_bytes is not None:
        _plant_etl(directory, etl_bytes)
    if packets is not None:
        _plant_pcapng(directory, packets)
    r = client.delete(RECORDING)
    assert r.status_code == 202, r.get_json()
    answer = r.get_json()
    assert answer["accepted"] == "stop" and answer["recording_id"] == recording["id"]
    assert answer["phase"] == "running" and r.headers["Connection"] == "close"
    _settle()
    return client.get(RECORDING).get_json()


def _submit(tdc, filename, sha256):
    """A submission as ``/api/submit`` records it, which is where the recording is told of one."""
    return tdc._record_submission(filename, sha256, 4096, "agent", {})


def _fetch(client, recording, name):
    """The download of one file of a recording, with the response closed: the file wrapper of a served file left
    open is a ResourceWarning in the output of a project that keeps its output clean."""
    r = client.get(FILE, query_string={"id": recording, "name": name})
    body = r.data
    r.close()
    return r.status_code, body, r.headers


# --- the five routes ------------------------------------------------------------------------------------------------

def test_the_routes_start_a_recording_note_a_submission_and_report_every_file_of_it(client, tdc, recorder):
    """The whole way through: the start answers 202 before the machine is touched, the status says what runs, a
    submission owns a window of it, and the stop leaves one report per file where every network report is kept."""
    seen = []
    real = recorder.run_start

    def run_start():
        seen.append(list(recorder.ops_.calls))          # what pktmon had been asked when the answer was made
        return real()

    recorder.run_start = run_start
    r = client.post(RECORDING)
    assert r.status_code == 202 and r.headers["Connection"] == "close"
    answer = r.get_json()
    assert answer["phase"] == "starting" and answer["id"] and answer["cap_s"] == net_record.CAP_S
    _settle()
    assert seen == [[]]                                 # nothing: the answer is made before the capture starts

    running = client.get(RECORDING).get_json()
    assert running["phase"] == "running" and running["id"] == answer["id"]
    directory = running["dir"]
    assert recorder.ops_.calls == [("capture_start", os.path.join(directory, net_record.ETL_NAME),
                                    net_record.SIZE_MB)]

    recorder.clock_.at(STARTED + 10.0)
    entry = _submit(tdc, "evil.exe", SAMPLE)
    noted = client.get(RECORDING).get_json()["submissions"]
    assert [(s["id"], s["sha256"], s["filename"], s["submitted_at"], s["at"]) for s in noted] \
        == [(entry["id"], SAMPLE, "evil.exe", STARTED + 10.0, STARTED + 8.0)]       # 2 s of lead

    done = _stop(client, recorder, STARTED + 20.0, packets=_traffic(STARTED + 12.0))
    assert done["phase"] == "idle" and done["reason"] == net_record.BY_OPERATOR
    window = done["submissions"][0]
    assert window["until"] == STARTED + 20.0 and window["packets"] > 0
    # one report per file the recording left: the whole adapter and the one window that came out of it
    assert [(row["kind"], row["submission"], os.path.basename(row["file"])) for row in done["reports"]] \
        == [("adapter", None, net_record.PCAPNG_NAME),
            ("submission", entry["id"], os.path.basename(window["file"]))]
    assert [row["sample_sha256"] for row in done["reports"]] == [None, SAMPLE]
    # and each of them is kept as an import's is: fetched by its id and listed with the rest
    for row in done["reports"]:
        report = client.get(REPORT, query_string={"id": row["id"]}).get_json()
        assert report["id"] == row["id"] and report["mode"] == net_record.REPORT_MODE
        assert report["filename"] == os.path.basename(row["file"])
        assert report["sample_sha256"] == row["sample_sha256"]
        assert report["recording"]["id"] == answer["id"]            # what a recording adds to an import
        assert report["recording"]["lead_s"] == net_record.LEAD_S
    assert {r["id"] for r in client.get(REPORTS).get_json()["reports"]} == {row["id"] for row in done["reports"]}
    # the report of the whole adapter names every window inside it, the window's report only its own
    adapter, window_report = (client.get(REPORT, query_string={"id": row["id"]}).get_json()
                              for row in done["reports"])
    assert [s["id"] for s in adapter["recording"]["submissions"]] == [entry["id"]]
    assert [s["id"] for s in window_report["recording"]["submissions"]] == [entry["id"]]


def test_a_second_start_is_refused_with_409_naming_the_recording_under_way(client, tdc, recorder):
    """One capture at a time, because pktmon has one: the 409 says which recording runs, and the one that runs is
    untouched."""
    first = _started(client)
    r = client.post(RECORDING)
    assert r.status_code == 409
    body = r.get_json()
    assert body["busy"] is True
    assert first["id"] in body["error"] and "is running" in body["error"]
    assert body["recording"]["id"] == first["id"] and body["recording"]["dir"] == first["dir"]
    assert body["recording"]["started"] == STARTED and body["recording"]["phase"] == "running"
    # nothing was started beside it: one capture, one folder
    assert client.get(RECORDING).get_json()["id"] == first["id"]
    assert [call[0] for call in recorder.ops_.calls] == ["capture_start"]
    assert os.listdir(os.path.dirname(first["dir"])) == [os.path.basename(first["dir"])]


def test_a_stop_without_a_recording_is_404_and_one_that_is_starting_is_409(client, tdc, recorder):
    r = client.delete(RECORDING)
    assert r.status_code == 404 and r.get_json()["error"] == tdc._NET_NO_RECORDING
    assert client.get(RECORDING).get_json()["message"] == tdc._NET_NO_RECORDING
    recorder.claim_start()                              # a claim whose second half has not run: starting
    try:
        r = client.delete(RECORDING)
        assert r.status_code == 409 and r.get_json()["busy"] is True
        assert "starting" in r.get_json()["error"]
    finally:
        assert recorder.release_claim() is True
    assert recorder.ops_.calls == []


def test_a_failure_before_the_background_work_started_gives_the_claim_back(client, tdc, recorder, monkeypatch):
    """The claim is taken and then the thread cannot be started. Given nothing back, the recorder would refuse
    every start for the life of the process (Task 3's hand-off: ``release_claim()`` on every path between the two
    halves of the start), and a stop that was never started must leave the recording running."""
    real = tdc._net_background

    def no_thread(work):
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(tdc, "_net_background", no_thread)
    r = client.post(RECORDING)
    assert r.status_code == 500 and "can't start new thread" in r.get_json()["error"]
    assert "nothing was changed" in r.get_json()["error"]
    assert recorder.status()["phase"] == "idle" and recorder.ops_.calls == []

    monkeypatch.setattr(tdc, "_net_background", real)
    started = _started(client)                          # what a claim nobody gave back would have refused
    monkeypatch.setattr(tdc, "_net_background", no_thread)
    r = client.delete(RECORDING)
    assert r.status_code == 500 and "can't start new thread" in r.get_json()["error"]
    assert "the recording runs on" in r.get_json()["error"]
    assert recorder.status()["phase"] == "running" and recorder.status()["id"] == started["id"]
    monkeypatch.setattr(tdc, "_net_background", real)


def test_a_stop_whose_answer_fails_gives_no_other_requests_claim_back(client, tdc, recorder, monkeypatch):
    """A stop takes no claim of its own, so it must give none back. The interleaving that makes the difference: the
    stop is accepted from a status read a moment earlier, and before its answer is made that recording ends and
    another request claims the next start. ``_net_accepted_or_release`` would hand *that* request's claim back -
    and its ``run_start()`` would then raise ``NoRecording`` - so the stop path uses ``_net_accepted`` and a 500 of
    its own."""
    _started(client)
    claimed = []

    def between(work):
        claimed.append(recorder.stop())                 # the recording the DELETE was about ends here
        claimed.append(recorder.claim_start())          # and another request claims the next start
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(tdc, "_net_background", between)
    r = client.delete(RECORDING)
    assert r.status_code == 500
    assert len(claimed) == 2 and claimed[1]["phase"] == "starting"
    # the other request's claim is still there, which is the whole point: it is theirs to run or to give back
    status = recorder.status()
    assert status["phase"] == "starting" and status["id"] == claimed[1]["id"]
    assert recorder.release_claim() is True


def test_a_claimed_start_that_cannot_be_run_says_so_in_the_log(client, tdc, recorder, capsys):
    """The one way a start can fail that the recorder records nowhere: ``run_start`` raises ``NoRecording`` from its
    guard when the claim is gone between the two halves, and unlike a machine failure that sets no
    ``last_start_error`` and writes no line of its own. Without the line the operator would get a 202 and then an
    idle recorder with the reason nowhere at all."""
    def gone():
        assert recorder.release_claim() is True         # the claim is given back between the halves...
        raise net_record.NoRecording("there is no claimed start to run (claim_start first); the recorder is idle")

    recorder.run_start = gone
    r = client.post(RECORDING)
    assert r.status_code == 202 and r.get_json()["phase"] == "starting"
    _settle()
    status = client.get(RECORDING).get_json()
    assert status["phase"] == "idle" and status["last_start_error"] is None     # the recorder recorded nothing
    said = capsys.readouterr().out
    assert "the recording could not be started: NoRecording: there is no claimed start to run" in said
    assert recorder.ops_.calls == []


def test_the_download_serves_only_the_names_that_recording_lists(client, tdc, recorder, tmp_path):
    """The narrow route of the spec's decision 13: a recording id and a file name, never a path. The name is looked
    up among the names that recording's own status lists and the bytes sent are the ones that recording wrote, so
    a path from the client, an absolute path and a name that belongs to an earlier recording are all 404."""
    earlier = _started(client)
    recorder.clock_.at(STARTED + 10.0)
    first = _submit(tdc, "early.exe", OTHER)
    gone = _stop(client, recorder, STARTED + 20.0, packets=_traffic(STARTED + 12.0, host="early.top"))
    earlier_dir, earlier_window = gone["dir"], os.path.basename(gone["submissions"][0]["file"])
    assert gone["id"] == earlier["id"] and first["id"] in earlier_window

    recorder.clock_.at(STARTED + 100.0)
    _started(client)
    recorder.clock_.at(STARTED + 110.0)
    second = _submit(tdc, "late.exe", SAMPLE)
    now = _stop(client, recorder, STARTED + 120.0, packets=_traffic(STARTED + 112.0, host="late.top"))
    assert now["dir"] != earlier_dir and second["id"] in os.path.basename(now["submissions"][0]["file"])
    with open(os.path.join(now["dir"], net_record.PCAPNG_NAME), "rb") as fh:
        want = fh.read()

    status, body, headers = _fetch(client, now["id"], net_record.PCAPNG_NAME)
    assert status == 200 and body == want                    # the bytes of *this* recording's own capture
    assert headers["Content-Disposition"].startswith("attachment")
    assert headers["Content-Type"] == "application/octet-stream"
    assert headers["Content-Security-Policy"] == "sandbox; default-src 'none'"
    # every window the status names is served too, and nothing else of the folder
    window = os.path.basename(now["submissions"][0]["file"])
    with open(now["submissions"][0]["file"], "rb") as fh:
        assert _fetch(client, now["id"], window)[:2] == (200, fh.read())
    refused = ["../../app.py", "..\\..\\app.py", "..", ".", "", net_record.ETL_NAME, net_record.STATE_NAME,
               os.path.join(now["dir"], net_record.PCAPNG_NAME),
               os.path.join(earlier_dir, net_record.PCAPNG_NAME),
               earlier_window,                              # a window of the recording before it
               net_record.PCAPNG_NAME + " ", net_record.PCAPNG_NAME.upper()]
    for name in refused:
        r = client.get(FILE, query_string={"id": now["id"], "name": name})
        assert r.status_code == 404, (name, r.status_code)
        assert r.get_json()["error"] == tdc._NET_RECORD_NO_FILE
    # and the recording this web UI no longer holds is a 404 whatever its name was, though its files are on disk
    assert os.path.isfile(os.path.join(earlier_dir, net_record.PCAPNG_NAME))
    for name in (net_record.PCAPNG_NAME, earlier_window):
        assert client.get(FILE, query_string={"id": earlier["id"], "name": name}).status_code == 404, name
    assert client.get(FILE, query_string={"id": "", "name": net_record.PCAPNG_NAME}).status_code == 404
    assert client.get(FILE).status_code == 404
    # a name the status does list whose file is gone - pruned, or removed by hand - is the route's other refusal,
    # and it is this route's own 404 and not the one send_from_directory would raise
    os.remove(os.path.join(now["dir"], net_record.PCAPNG_NAME))
    r = client.get(FILE, query_string={"id": now["id"], "name": net_record.PCAPNG_NAME})
    assert r.status_code == 404 and r.get_json()["error"] == tdc._NET_RECORD_NO_FILE
    # Nothing of the client's text reached the file system through this route, which is what it is for. What it is
    # not is a folder kept out of reach, and both halves are held here, because three documents now say the second
    # one: the recording added no readable root of its own, and it did not have to - `C:\dumps` is one already, so
    # these files are fetchable by path through /api/file/download (measured on the VM: 200 and the whole pcapng).
    # If `_readable_roots()` ever stops holding `C:\dumps`, this line fails, and docs/api.md, docs/web-ui.md and
    # `_net_recording_files` are to be corrected with it.
    assert os.path.isfile(os.path.join(ROOT, "webui", "app.py"))
    roots = [os.path.normpath(p) for p in tdc._readable_roots()]
    assert str(net_record.ARTIFACT_ROOT) not in roots
    inside = [r for r in roots if str(net_record.ARTIFACT_ROOT).lower().startswith(r.lower() + "\\")]
    assert inside == [tdc.PROCESSDUMP_DIR], inside


def test_a_recordings_report_does_not_displace_a_sessions_but_is_the_answer_when_it_is_the_only_one(
        client, tdc, recorder, monkeypatch):
    """Ruling 17: ``_net_report_for_sample`` prefers the newest report that is not a recording's, because a
    session's holds the attribution, the blocked attempts and its own reasons; a recording's is the answer when it
    is the only one there, because an absent panel would read as "no network analysis for this sample" while the
    window's pcap and its own report exist."""
    session = tdc._net_store_report({"id": "ab" * 16, "filename": "capture.pcap", "sample_sha256": SAMPLE,
                                     "mode": "isolated", "events": [],
                                     "session": {"id": "s1", "mode": "isolated", "dir": "C:\\dumps\\network\\s1"}})
    _started(client)
    recorder.clock_.at(STARTED + 10.0)
    _submit(tdc, "evil.exe", SAMPLE)
    recorder.clock_.at(STARTED + 20.0)
    _submit(tdc, "other.exe", OTHER)
    done = _stop(client, recorder, STARTED + 30.0,
                 packets=_traffic(STARTED + 12.0) + _traffic(STARTED + 22.0, host="second.top"))
    of_sample = next(row for row in done["reports"] if row["sample_sha256"] == SAMPLE)
    of_other = next(row for row in done["reports"] if row["sample_sha256"] == OTHER)

    _results_without_the_vm(tdc, monkeypatch)
    # the recording's report is the newest of the sample - "newest wins" would have taken it - and in the index
    assert tdc._net_reports.lookup("netsample", sha256=SAMPLE)["ids"] == [of_sample["id"], session["id"]]
    got = client.get("/api/detonation/results?sha256=" + SAMPLE).get_json()
    assert got["network"]["id"] == session["id"] and got["network"]["filename"] == "capture.pcap"
    assert got["network"]["session"]["id"] == "s1" and "recording" not in got["network"]
    # and the sample whose only network report is a recording's still shows one, with what it says of itself
    only = client.get("/api/detonation/results?sha256=" + OTHER).get_json()
    assert only["network"]["id"] == of_other["id"]
    assert only["network"]["recording"]["id"] == done["id"]
    assert only["network"]["mode"] == net_record.REPORT_MODE
    # a session's report stored after the recording's is preferred as well: the preference is not about the order
    newer = tdc._net_store_report({"id": "ef" * 16, "filename": "second.pcap", "sample_sha256": OTHER,
                                   "mode": "isolated", "events": [], "session": {"id": "s2", "mode": "isolated"}})
    assert client.get("/api/detonation/results?sha256=" + OTHER).get_json()["network"]["id"] == newer["id"]


def test_a_submission_is_noted_in_a_running_recording_and_none_outside_one(client, tdc, recorder):
    """``_record_submission``'s own line: a submission while a recording runs owns a window of it from its moment
    less the lead, and one outside a recording is noted nowhere - a submission nobody recorded is not the
    recorder's to claim."""
    outside = _submit(tdc, "early.exe", OTHER)
    assert client.get(RECORDING).get_json()["submissions"] == []

    _started(client)
    recorder.clock_.at(STARTED + 10.0)
    entry = _submit(tdc, "evil.exe", SAMPLE)
    recorder.clock_.at(STARTED + 15.0)
    second = _submit(tdc, "evil2.exe", SAMPLE)
    rows = client.get(RECORDING).get_json()["submissions"]
    assert [(s["id"], s["sha256"], s["filename"], s["submitted_at"], s["at"]) for s in rows] \
        == [(entry["id"], SAMPLE, "evil.exe", STARTED + 10.0, STARTED + 8.0),
            (second["id"], SAMPLE, "evil2.exe", STARTED + 15.0, STARTED + 13.0)]
    assert outside["id"] not in [s["id"] for s in rows]
    # the window's end is known at the stop and not before, and the submission's own entry is untouched by all of it
    assert [s["until"] for s in rows] == [None, None]
    assert (entry["filename"], entry["sha256"], entry["size"]) == ("evil.exe", SAMPLE, 4096)


def test_a_submission_a_stopped_recording_could_not_name_reaches_the_client_whole(client, tdc, recorder):
    """What the client is shown of ``orphans``: the row as the recorder keeps it, its folder and its reason and all.

    A submission timed while one recording ran that reaches the recorder only after that recording had stopped has
    a window in neither recording (net_record's ``_orphan``), and the row is the only thing that names it. It
    carries the stopped recording's folder, because that is where its traffic is - the same kind of server path
    that ``dir``, a submission's ``file`` and a report's already carry to the operator's own browser, as a
    session's status carries its ``dir`` and its ``last.dir`` - and the row's reason names that folder in its own
    prose besides. So the answer holds it back nowhere: a row without the one thing the operator needs in order to
    find the traffic would be a row for nothing. Everything goes through the same masking as a session's status.
    """
    started = _started(client)
    stopped = []

    def hook():
        # inside the submission's own read, the recording it is being timed in ends: the row can go into no
        # recording's list after that, so the recorder keeps it (its own tests drive this the same way)
        state = recorder.status()
        if not stopped and state["phase"] == net_record.RUNNING and state["submissions"] == []:
            stopped.append(recorder.stop())
        return None

    recorder.session_status = hook
    recorder.clock_.at(STARTED + 10.0)
    entry = _submit(tdc, "evil.exe", SAMPLE)
    assert stopped and stopped[0]["id"] == started["id"] and stopped[0]["submissions"] == []

    got = client.get(RECORDING).get_json()
    assert got["submissions"] == [] and got["orphans_total"] == 1
    orphan, = got["orphans"]
    assert (orphan["id"], orphan["sha256"], orphan["filename"]) == (entry["id"], SAMPLE, "evil.exe")
    assert (orphan["submitted_at"], orphan["recording"]) == (STARTED + 10.0, started["id"])
    assert orphan["dir"] == started["dir"] and started["dir"] in orphan["reason"]
    assert "no file of its own anywhere" in orphan["reason"]


def test_a_recorder_that_raises_never_reaches_the_submit_route(client, tdc, recorder, monkeypatch):
    """A recording is the cross-check beside a detonation and never a reason one fails: what the recorder raises is
    said in the web UI's log and the submission is recorded as it always was."""
    _started(client)

    def boom(*args, **kwargs):
        raise RuntimeError("the recorder is broken")

    monkeypatch.setattr(recorder, "note_submission", boom)
    entry = _submit(tdc, "evil.exe", SAMPLE)
    assert entry["sha256"] == SAMPLE and entry["filename"] == "evil.exe"
    assert client.get(RECORDING).get_json()["submissions"] == []


def test_a_recording_that_reaches_its_cap_stops_itself(client, tdc, recorder):
    """``should_stop()`` has no other caller, so the start puts a watchdog behind the recording: without it a
    recording nobody stops runs until the disk is full (the spec's third anti-goal). Driven by the clock, never by
    waiting."""
    started = _started(client)
    assert recorder.watched == [(recorder, started["id"])]      # the start asked for one, for this recording
    _plant_etl(started["dir"], 4096)
    _plant_pcapng(started["dir"], _traffic(STARTED + 5.0))

    recorder.clock_.at(STARTED + net_record.CAP_S - 1.0)
    assert tdc._net_record_watch(recorder, started["id"], sleep=lambda s: None, rounds=1) is False
    assert client.get(RECORDING).get_json()["phase"] == "running"

    recorder.clock_.at(STARTED + net_record.CAP_S)
    assert tdc._net_record_watch(recorder, started["id"], sleep=lambda s: None, rounds=1) is True
    done = client.get(RECORDING).get_json()
    assert done["phase"] == "idle"
    assert done["reason"] == net_record.AT_THE_CAP % int(net_record.CAP_S)
    assert ("capture_stop",) in recorder.ops_.calls
    # a recording the watchdog stopped keeps its reports, as the operator's own stop does
    assert [row["kind"] for row in done["reports"]] == ["adapter"]
    assert client.get(REPORT, query_string={"id": done["reports"][0]["id"]}).status_code == 200
    # and a watchdog whose recording has ended ends too: it is no watchdog of the one that follows
    assert tdc._net_record_watch(recorder, started["id"], sleep=lambda s: None, rounds=1) is False
    later = _started(client)
    assert later["id"] != started["id"]
    assert tdc._net_record_watch(recorder, started["id"], sleep=lambda s: None, rounds=1) is False
    assert client.get(RECORDING).get_json()["phase"] == "running"


def test_a_stop_whose_conversion_failed_answers_cleanly_and_the_download_has_nothing_to_serve(client, tdc, recorder):
    """Review Focus 5 at the route level (the conversion itself is Task 4's): a stop whose ``etl2pcap`` failed is
    still a 202, the status names the failure, no report is stored, no submission file is invented from a capture
    that is not there - and the download has no name to serve for that recording."""
    recorder.ops_.fail["capture_to_pcapng"] = net_system.SystemOpsError("etl2pcap: No space left on device")
    started = _started(client)
    recorder.clock_.at(STARTED + 10.0)
    _submit(tdc, "evil.exe", SAMPLE)
    done = _stop(client, recorder, STARTED + 20.0)              # the .etl is planted, nothing is converted
    assert done["phase"] == "idle"
    assert {"step": "convert", "error": "etl2pcap: No space left on device"} in done["cleanup"]["failed"]
    assert done["cleanup"]["converted"] is False and done["cleanup"]["cuts"] == 0
    assert any(net_record.STEP_FAILED % ("convert", "etl2pcap: No space left on device") == reason
               for reason in done["incomplete"])
    assert any(net_record.PCAPNG_NAME in reason and "not a quiet wire" in reason for reason in done["incomplete"])
    # nothing is invented from a capture that is not there
    assert done["reports"] == [] and client.get(REPORTS).get_json()["reports"] == []
    assert [(s["file"], s["packets"]) for s in done["submissions"]] == [(None, None)]
    assert os.path.isfile(os.path.join(done["dir"], net_record.ETL_NAME))       # pktmon's own is kept
    assert not os.path.isfile(os.path.join(done["dir"], net_record.PCAPNG_NAME))
    for name in (net_record.PCAPNG_NAME, net_record.ETL_NAME):
        assert client.get(FILE, query_string={"id": done["id"], "name": name}).status_code == 404, name


# --- the recorder itself, the hook and the recovery -----------------------------------------------------------------

def test_the_recorder_is_made_once_with_the_analysiss_three_and_a_hook_that_builds_no_session(tdc, monkeypatch):
    """The analysis is called the way a session calls it, so the recorder gets the three a session gets
    (``_net_new_runner``): the rules, the baseline and the names TDC itself contacts. An empty ``own_hosts`` would
    set aside nothing by name, and the ``POST /api/submit`` that carries the sample's own bytes over the recorded
    adapter would land in the sample's own report as a file that crossed the wire.

    And the session hook only reads a runner that is already there: making one reads the machine through
    PowerShell, and the first submission inside a recording would pay for it."""
    monkeypatch.setattr(tdc, "_net_recorder", None)
    monkeypatch.setattr(tdc.net_system, "WindowsSystemOps", net_system.FakeSystemOps)
    rec = tdc._net_record_recorder()
    assert isinstance(rec, net_record.Recorder) and tdc._net_record_recorder() is rec
    assert rec.root == net_record.ARTIFACT_ROOT and isinstance(rec.ops, net_system.FakeSystemOps)
    assert rec.rules == tdc._net_rules_file() and rec.baseline is tdc._net_baseline
    assert rec.own_hosts == tuple(tdc._net_own_hosts()) and rec.own_hosts
    assert rec.own_hosts == tuple(tdc._net_new_runner().own_hosts)       # the session's names, as they are

    monkeypatch.setattr(tdc, "_net_runner", None)
    assert rec.session_status() is None and tdc._net_runner is None      # no runner is built to answer this
    runner = _Runner({"phase": "running", "id": "s1", "mode": "isolated"})
    monkeypatch.setattr(tdc, "_net_runner", runner)
    assert rec.session_status()["id"] == "s1" and runner.asked == 1


def test_the_recorder_is_recovered_at_the_web_uis_start_beside_the_sessions(tdc, recorder):
    """A capture a killed web UI left running keeps every recording from starting (pktmon has one), so the next web
    UI takes it back; off Windows there is no pktmon and nothing is started."""
    recorder.ops_.capture_is_running = True
    thread = tdc._start_net_record_recovery(windows=True)
    thread.join(20)
    assert recorder.ops_.calls == [("capture_stop",)]
    recovery = recorder.status()["recovery"]
    assert recovery["ran"] is True and recovery["failed"] == []
    assert [taken["step"] for taken in recovery["taken_back"]] == ["capture"]
    assert "pktmon" in recovery["taken_back"][0]["what"]
    assert recorder.status()["phase"] == "idle"
    assert tdc._net_record_recovery_pending is False        # and a start is free again
    assert tdc._start_net_record_recovery(windows=False) is None


def test_a_start_while_the_recovery_is_still_claiming_is_refused_with_409_naming_it(client, tdc, recorder,
                                                                                   monkeypatch):
    """The window the recorder's own phase cannot close: ``recover()`` claims ``recovering`` itself, a moment after
    its thread is started, and a start that claimed first would make the recorder refuse the recovery - leaving the
    dead web UI's capture unowned, which is the one capture pktmon has, so every start of this process would then
    fail. ``_net_record_recovery_pending`` is set before the thread runs, and the start is refused while it is."""
    recorder.ops_.capture_is_running = True
    reading, release = threading.Event(), threading.Event()
    real = recorder.recover

    def slow_recover():
        reading.set()
        release.wait(10)
        return real()

    recorder.recover = slow_recover
    thread = tdc._start_net_record_recovery(windows=True)
    try:
        assert reading.wait(10)
        # the recovery is under way and has claimed nothing yet: the recorder itself still says idle
        assert tdc._net_record_recovery_pending is True
        assert recorder.status()["phase"] == net_record.IDLE
        r = client.post(RECORDING)
        assert r.status_code == 409 and r.get_json()["busy"] is True
        assert "recovery" in r.get_json()["error"] and "pktmon has" in r.get_json()["error"]
        assert r.get_json()["recording"]["phase"] == "recovering"
        assert recorder.status()["phase"] == net_record.IDLE        # that start claimed nothing
    finally:
        release.set()
        thread.join(10)
    # so the recovery got the recorder after all, and only then is a start free
    assert recorder.ops_.calls == [("capture_stop",)]
    assert tdc._net_record_recovery_pending is False
    assert _started(client)["phase"] == "running"


def test_the_watchdog_runs_in_a_daemon_thread_of_its_own_and_dies_in_no_other_way(tdc, recorder, capsys):
    """The spawn the start really uses, which every other test here replaces by a list: a daemon thread (the web UI
    must be able to exit while a recording runs), named for itself in a process full of threads, and whatever it
    raises said rather than taken anywhere."""
    thread = tdc._net_record_watch_thread(recorder, "a recording that is not the one this recorder holds")
    thread.join(10)
    assert thread.daemon and thread.name == "net-recording-watch"
    assert not thread.is_alive()                # another recording's id: it has nothing to watch and ends

    def boom():
        raise RuntimeError("the status cannot be read")

    recorder.status = boom
    thread = tdc._net_record_watch_thread(recorder, "x")
    thread.join(10)
    assert not thread.is_alive()
    assert "the watchdog of recording x failed: RuntimeError: the status cannot be read" in capsys.readouterr().out


def test_the_web_uis_start_runs_that_recovery_beside_the_sessions(tdc):
    """The one wiring no request can reach, and it has to be run rather than read: the block
    ``TDC_NO_BACKGROUND`` governs is executed with every starter in it replaced by one that records being called.
    A substring search over the source would be satisfied by a comment, a string or a line under ``if False``
    (the reasoning is ``test_binary_graph.py``'s, where an adversarial review proved it). Nothing of the block is
    really started: its one thread is made by a stand-in that runs nothing."""
    import inspect
    source = inspect.getsource(tdc)
    block = source[source.index("if not _background_disabled"):]
    start = block[:block.index("if __name__ ==")]
    called = []
    scope = {"threading": types.SimpleNamespace(Thread=_NoThread), "_background_disabled": False,
             "_is_reloader_child": True, "_reloader_active": False}
    for name in ("alert_loader_thread", "_start_update_check_thread", "_start_log_collector_thread",
                 "_start_firewall", "_start_net_recovery", "_start_net_record_recovery", "_binary_graph_preload"):
        scope[name] = (lambda n: lambda *a, **k: called.append(n))(name)
    exec(compile(start, "<the background block>", "exec"), scope)
    assert "_start_net_record_recovery" in called and "_start_net_recovery" in called, called
    # and inside the guard, not beside it: a test imports this module and starts no recovery of either
    called.clear()
    scope["_background_disabled"] = True
    exec(compile(start, "<the background block>", "exec"), scope)
    assert called == []


@pytest.mark.parametrize("method, url", [("post", RECORDING), ("get", RECORDING), ("delete", RECORDING),
                                         ("get", FILE)])
def test_a_machine_the_recorder_cannot_be_made_on_answers_503_and_never_500(client, tdc, monkeypatch, method, url):
    """Nothing raises into a route: a machine without the pktmon the recording needs (every machine but the
    chamber) is a 503 that says so, not a 500 the operator has to interpret. Without the packages the same four
    routes answer the 503 of the fix, which the import failure itself drives in
    ``test_net_api.py::test_the_routes_answer_503_naming_the_fix_when_a_dependency_is_missing``."""
    monkeypatch.setattr(tdc, "_net_recorder", None)

    def no_windows(*args, **kwargs):
        raise RuntimeError("WindowsSystemOps needs Windows; use FakeSystemOps")

    monkeypatch.setattr(tdc.net_system, "WindowsSystemOps", no_windows)
    r = getattr(client, method)(url)
    assert r.status_code == 503
    assert "pktmon" in r.get_json()["error"] and "needs Windows" in r.get_json()["error"]
