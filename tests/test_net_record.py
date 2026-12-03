"""One recording of the whole adapter, from the red button to the files it leaves (webui/net_record.py).

The recorder owns a pktmon capture for its lifetime, the moments the submissions came in while it ran, and the
windows it cuts out of the converted capture when it stops. What these tests hold it to:

  * **the windows are the submissions', and they are disjoint**: one file per submission, from its ``submitted_at``
    less the lead to the next window's start, or to the stop for the last one - so no packet is in two files and
    none is missing between them
  * **one recording at a time**, because pktmon has one capture: a second claim is ``RecorderBusy``, and a claim
    nobody runs can be given back
  * **it never reads as complete when it is not**: a capture the sample stopped, a capture file at its size limit, a
    capture file that is not there, a capture file that could not even be read, a conversion that failed, a
    converted capture that is no capture, a cut that could not be written, a cut broken off part-way that left a
    short file, a window that ends before its own submission and a submission the clock could not time each put
    their own reason in ``incomplete``, and the readings that need a time name the last moment the recording holds
    rather than the stop
  * **a submission it was told of is named somewhere**: one timed while a recording ran that reaches the recorder
    only after that recording had stopped is a window of neither recording, so the recorder keeps the row itself
    and ``status()`` shows it, with the recording that holds its traffic named - dropped, it would be named
    nowhere at all while the phase read ``running`` and named a recording that will never mention it
  * **a clock is read or it is not**: one that raises and one that answers NaN or an infinity are the same
    unreadable clock, because a moment every comparison is false against would have the recorder dating, ordering
    and ending things by it
  * **a step that fails does not stop the ones after it** and never raises into a route: the recording stops, the
    failure is in ``cleanup["failed"]`` and in ``incomplete``, and the phase is idle again
  * **nothing is invented**: without a converted capture no window is cut and no file is claimed, and a window with
    nothing in it has no file either (``net_cut`` writes none)
  * **what a web UI that died left is taken back at the next start**: a capture still running is stopped (pktmon has
    only one, so the next recording could not start), and the folders of recordings that never stopped are named
  * **the disk cannot be filled unseen**: the newest ``KEEP`` recordings are kept, and only as many as the byte
    budget holds
  * **every file it leaves becomes a report**, one per call of the analysis, and what a recording adds to an import
    is the marking: the report of the whole adapter names every window inside it, a window's report names its own.
    Both are ``online``, because an adapter capture holds what really went over the wire; a session of the fake
    internet beside the recording is a note in the report and never the mode
  * **the analysis is called the way a session calls it**, with ``own_hosts`` and the session's own attribution and
    classification, and never as ``POST /api/network/import`` calls it: the operator's browser talks to the guest
    over the very adapter being recorded and the ``POST /api/submit`` carries the sample's own bytes across it, so
    without TDC's own traffic set aside the sample would be in its own report as a file that crossed the wire

Everything runs against ``net_system.FakeSystemOps``, so none of it touches Windows. The fake writes no files - the
capture and its conversion are pktmon's - so a test that wants a capture to cut from plants it itself
(``_plant_pcapng``, ``_plant_etl``), which is also how the size limit of the ``.etl`` is driven.
"""

import json
import math
import os
import threading
import time

import dpkt
import pytest

import memory_evidence
import net_analyze
import net_flows
import net_record
import net_runner
import net_session
import net_system
from test_net_cut import _pcapng
from test_net_default_rules import Capture

OWN_HOST = "updates.tdc.test"       # a name TDC itself contacts, as ``own_hosts`` names them


class _Clock:
    """The recording's clock, the test's to move: ``clock()`` is now, ``at(t)`` sets it."""

    def __init__(self, now=0.0):
        self.now = float(now)

    def __call__(self):
        return self.now

    def at(self, now):
        self.now = float(now)
        return self.now


class _BreakingClock(_Clock):
    """A clock of the caller's that stops being readable: ``break_it()`` and every read after it raises."""

    def __init__(self, now=0.0):
        super().__init__(now)
        self.broken = False

    def __call__(self):
        if self.broken:
            raise OSError("the clock cannot be read")
        return self.now

    def break_it(self):
        self.broken = True


def _plant_pcapng(directory, packets):
    """``adapter.pcapng`` in a recording's folder, as ``pktmon etl2pcap`` would have left it.

    ``FakeSystemOps.capture_to_pcapng`` records the call and writes nothing - the conversion is Windows' - so a test
    that wants a converted capture to cut from plants it here: one Ethernet interface at the default microsecond
    clock, from ``(ts, frame)`` pairs.
    """
    return _pcapng(os.path.join(directory, net_record.PCAPNG_NAME), [(1, None)],
                   [(0, int(round(ts * 10 ** 6)), frame) for ts, frame in packets])


def _plant_etl(directory, size):
    """``adapter.etl`` of ``size`` bytes, as pktmon would have left it (the fake writes none either)."""
    path = os.path.join(directory, net_record.ETL_NAME)
    with open(path, "wb") as fh:
        fh.truncate(size)
    return path


def _own_and_sample_traffic():
    """``(ts, frame)`` pairs of two errands on the recorded adapter, for the analysis to read.

    The first is TDC's own tool-update check, whose name is in ``own_hosts``. The second is a 4000-byte upload
    that nothing on this machine can be shown to have sent, which is the shape the sample's own bytes have when
    ``POST /api/submit`` carries them over the very adapter that is being recorded.
    """
    cap = Capture()
    cap.get(1012.0, OWN_HOST, "/releases/latest", b"{}", "application/json")
    cap.post(1013.0, "drop.top", "/upload", os.urandom(4000), "application/octet-stream")
    return sorted(cap.packets, key=lambda packet: packet[0])


def _stamp(ts):
    """``ts`` as the reasons write a moment (``net_runner``'s format, UTC)."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def _running(tmp_path, clock=None, ops=None, **kw):
    """A recording that runs, on a machine whose capture runs: the ordinary case to start from."""
    ops = ops if ops is not None else net_system.FakeSystemOps(capture_is_running=True)
    rec = net_record.Recorder(ops, root=str(tmp_path), clock=clock or _Clock(1000.0), **kw)
    rec.claim_start()
    rec.run_start()
    return rec, ops


def _packets(path):
    """The ``(ts, frame)`` pairs of a capture, read back."""
    _result, records = net_flows.read_packets(path)
    try:
        return [(ts, frame) for ts, frame, _linktype in records]
    finally:
        records.close()


class _Unspeakable:
    """A value of the session hook that cannot be rendered: the hook is the caller's, and so is what it answers."""

    def __str__(self):
        raise RuntimeError("this session id cannot be rendered")


class _PartialConversion(net_system.FakeSystemOps):
    """A machine whose conversion writes part of a capture and then fails, as a full disk during ``etl2pcap`` does.

    ``FakeSystemOps.fail`` raises before the method has any effect, so it can never leave a file behind - and a
    conversion that leaves one is the case a finding of the recording must not call absent.
    """

    def __init__(self, packets, **kw):
        super().__init__(**kw)
        self.packets = list(packets)

    def capture_to_pcapng(self, etl_path, out_path):
        self.calls.append(("capture_to_pcapng", etl_path, out_path))
        _pcapng(out_path, [(1, None)], [(0, int(round(ts * 10 ** 6)), frame) for ts, frame in self.packets])
        raise net_system.SystemOpsError("etl2pcap: No space left on device")


def _folder(root, name, etl_bytes=0, finished=False, mtime=None):
    """An earlier recording's folder, for the pruning and the recovery.

    ``mtime`` is set explicitly where the order matters: the pruning sorts by it, and folders made in one test are
    made in one instant.
    """
    directory = os.path.join(str(root), name)
    os.makedirs(directory)
    with open(os.path.join(directory, net_record.ETL_NAME), "wb") as fh:
        fh.truncate(etl_bytes)
    if finished:
        with open(os.path.join(directory, net_record.STATE_NAME), "w", encoding="utf-8") as fh:
            json.dump({"id": name}, fh)
    if mtime is not None:
        os.utime(directory, (mtime, mtime))
    return directory


# --- the brief's behaviours -----------------------------------------------------------------------------------------

def test_a_recording_notes_its_submissions_and_cuts_one_file_for_each(tmp_path):
    ops = net_system.FakeSystemOps()
    clock = _Clock(1000.0)
    rec = net_record.Recorder(ops, root=str(tmp_path), clock=clock)
    rec.claim_start()
    rec.run_start()
    clock.at(1010.0)
    rec.note_submission("aaa", "11" * 32, "a.exe")
    clock.at(1020.0)
    rec.note_submission("bbb", "22" * 32, "b.exe")
    clock.at(1030.0)
    _plant_pcapng(rec.status()["dir"], [(1005.0, b"x"), (1012.0, b"y"), (1025.0, b"z")])
    status = rec.stop()
    assert status["phase"] == "idle"
    first, second = status["submissions"]
    assert (first["at"], first["until"]) == (1008.0, 1018.0)      # 2 s of lead, up to the next one
    assert (second["at"], second["until"]) == (1018.0, 1030.0)    # up to the stop
    assert first["packets"] == 1 and second["packets"] == 1
    assert os.path.basename(first["file"]) == "submission-aaa-1111111111111111.pcap"
    # and each file holds that window's packet and no other: the packet before the recording's first window
    # (1005.0) is in neither, and neither file holds the other's
    assert _packets(first["file"]) == [(1012.0, b"y")]
    assert _packets(second["file"]) == [(1025.0, b"z")]
    # the capture is started and stopped and nothing else is asked of pktmon: no .etl was planted here, so there
    # was no capture file to convert, and a conversion of one that is not there is never attempted
    assert ops.calls == [("capture_start", os.path.join(status["dir"], net_record.ETL_NAME), net_record.SIZE_MB),
                         ("capture_stop",)]


def test_a_second_recording_is_refused_while_one_runs(tmp_path):
    rec = net_record.Recorder(net_system.FakeSystemOps(), root=str(tmp_path))
    rec.claim_start()
    with pytest.raises(net_record.RecorderBusy):
        rec.claim_start()


def test_a_capture_the_sample_stopped_is_noticed_and_said(tmp_path):
    ops = net_system.FakeSystemOps()
    ops.capture_is_running = True
    rec = net_record.Recorder(ops, root=str(tmp_path))
    rec.claim_start()
    rec.run_start()
    ops.capture_is_running = False                    # a sample with admin rights ran pktmon stop
    status = rec.stop()
    assert any("no longer running" in r for r in status["incomplete"])
    # and the stop is attempted all the same: a capture that is not running is not an error (net_system)
    assert ("capture_stop",) in ops.calls and status["cleanup"]["capture_was_running"] is False


def test_a_capture_that_hit_its_size_limit_says_from_when_it_is_cut(tmp_path):
    """The ``.etl`` at its limit: pktmon's log mode is circular, so what goes is the *oldest* - and measured on the
    VM a loaded capture does not always hold its whole span even below its limit (Measurement 1). ``incomplete``
    must name the limit and the last moment the recording holds - without it a submission anywhere in the recording
    reads as having been quiet."""
    clock = _Clock(1000.0)
    rec, ops = _running(tmp_path, clock=clock, size_mb=1)
    clock.at(1010.0)
    rec.note_submission("aaa", "11" * 32, "a.exe")
    clock.at(1030.0)
    directory = rec.status()["dir"]
    _plant_etl(directory, 1024 * 1024)                          # the file pktmon stopped at its --file-size of 1 MB
    _plant_pcapng(directory, [(1009.0, b"x"), (1012.0, b"y")])   # and nothing in it after 1012
    status = rec.stop()
    # the limit this recorder was made with is the limit pktmon was given, not the module's default
    assert ops.calls[0] == ("capture_start", os.path.join(directory, net_record.ETL_NAME), 1)
    cut = [r for r in status["incomplete"] if "limit" in r]
    assert len(cut) == 1, status["incomplete"]
    assert "1 MB" in cut[0] and "1048576" in cut[0]
    # the last moment the recording holds, not the moment it was stopped: the recording ends at its last packet
    assert _stamp(1012.0) in cut[0] and _stamp(1030.0) not in cut[0]
    # the numbers the judgement was made on are in the report too, so it can be checked rather than believed
    assert status["cleanup"]["etl_bytes"] == 1024 * 1024
    assert status["cleanup"]["etl_limit_bytes"] == 1024 * 1024
    # and what is in the file is still cut out: a recording missing part of itself is not a recording of nothing
    assert status["submissions"][0]["packets"] == 2


# --- a recording that has nothing to say ----------------------------------------------------------------------------

def test_a_recording_whose_capture_ran_throughout_claims_nothing_and_says_nothing(tmp_path):
    clock = _Clock(1000.0)
    rec, ops = _running(tmp_path, clock=clock)
    clock.at(1010.0)
    rec.note_submission("aaa", "11" * 32, "a.exe")
    clock.at(1030.0)
    directory = rec.status()["dir"]
    _plant_etl(directory, 4096)
    _plant_pcapng(directory, [(1012.0, b"y")])
    status = rec.stop()
    assert status["incomplete"] == []
    assert status["cleanup"]["failed"] == []
    assert status["cleanup"]["capture_stopped"] is True and status["cleanup"]["converted"] is True
    assert status["cleanup"]["cuts"] == 1
    assert status["elapsed"] == 30.0 and status["remaining"] == net_record.CAP_S - 30.0
    assert status["lead_s"] == 2.0 and status["reason"] == net_record.BY_OPERATOR
    # the capture is stopped before it is converted: a file still being written is not one to convert
    assert ops.calls[-2:] == [("capture_stop",),
                              ("capture_to_pcapng", os.path.join(directory, net_record.ETL_NAME),
                               os.path.join(directory, net_record.PCAPNG_NAME))]


def test_the_finished_recording_is_on_disk_as_recording_json(tmp_path):
    clock = _Clock(1000.0)
    rec, _ops = _running(tmp_path, clock=clock)
    clock.at(1010.0)
    rec.note_submission("aaa", "11" * 32, "a.exe")
    clock.at(1030.0)
    directory = rec.status()["dir"]
    _plant_etl(directory, 4096)
    _plant_pcapng(directory, [(1012.0, b"y")])
    status = rec.stop()
    with open(os.path.join(directory, net_record.STATE_NAME), encoding="utf-8") as fh:
        document = json.load(fh)
    assert document["id"] == status["id"] and document["started"] == 1000.0 and document["stopped"] == 1030.0
    assert document["lead_s"] == 2.0
    assert [(s["id"], s["at"], s["until"], s["packets"]) for s in document["submissions"]] \
        == [("aaa", 1008.0, 1030.0, 1)]


# --- the reports of what was recorded -------------------------------------------------------------------------------

def test_the_adapter_report_names_every_window_and_a_submission_report_only_its_own(tmp_path):
    """Every file a recording leaves becomes a report, and what a recording adds to an import is the marking: the
    report of the whole adapter names every window inside it, a window's report names its own and carries the
    sample it belongs to."""
    clock = _Clock(1000.0)
    rec, _ops = _running(tmp_path, clock=clock)
    clock.at(1010.0)
    rec.note_submission("aaa", "11" * 32, "a.exe")
    clock.at(1020.0)
    rec.note_submission("bbb", "22" * 32, "b.exe")
    clock.at(1030.0)
    directory = rec.status()["dir"]
    _plant_etl(directory, 4096)
    _plant_pcapng(directory, [(1012.0, b"y"), (1025.0, b"z")])
    status = rec.stop()
    first = status["submissions"][0]
    assert [(r["kind"], r["submission"]) for r in status["reports"]] \
        == [("adapter", None), ("submission", "aaa"), ("submission", "bbb")]

    adapter = status["reports"][0]
    assert adapter["file"] == os.path.join(directory, net_record.PCAPNG_NAME)
    assert adapter["sample_sha256"] is None     # the whole adapter is no one sample's
    marked = adapter["report"]["recording"]
    assert (marked["id"], marked["started"], marked["stopped"]) == (status["id"], 1000.0, 1030.0)
    assert marked["lead_s"] == 2.0              # a window is never read as the submission's own span
    # the marking of the whole recording: both windows, each with the span its file holds
    assert [(s["id"], s["at"], s["until"]) for s in marked["submissions"]] \
        == [("aaa", 1008.0, 1018.0), ("bbb", 1018.0, 1030.0)]

    own = status["reports"][1]
    assert own["file"] == first["file"] and own["sample_sha256"] == "11" * 32
    assert own["report"]["sample_sha256"] == "11" * 32
    assert own["report"]["filename"] == os.path.basename(first["file"])
    inside = own["report"]["recording"]
    assert [(s["id"], s["at"], s["until"]) for s in inside["submissions"]] == [("aaa", 1008.0, 1018.0)]
    assert (inside["id"], inside["lead_s"]) == (status["id"], 2.0)
    assert [(s["id"], s["at"], s["until"]) for s in status["reports"][2]["report"]["recording"]["submissions"]] \
        == [("bbb", 1018.0, 1030.0)]

    # an adapter capture shows what really went over the wire, so both are online; the ids are the reports' own
    assert [r["report"]["mode"] for r in status["reports"]] == ["online", "online", "online"]
    assert len({r["id"] for r in status["reports"]}) == 3
    # and the recording itself names its reports without carrying them, so a poll stays small (net_runner's way)
    assert [(r["kind"], r["id"], r["file"], r["sample_sha256"], r["submission"])
            for r in rec.status()["reports"]] \
        == [(r["kind"], r["id"], r["file"], r["sample_sha256"], r["submission"]) for r in status["reports"]]
    assert all("report" not in row for row in rec.status()["reports"])
    with open(os.path.join(directory, net_record.STATE_NAME), encoding="utf-8") as fh:
        assert [r["id"] for r in json.load(fh)["reports"]] == [r["id"] for r in status["reports"]]
    # and every report is plain JSON: the web UI keeps them where it keeps an import's
    assert json.loads(json.dumps(adapter["report"]))["recording"]["id"] == status["id"]


def test_the_analysis_is_called_the_way_a_session_calls_it_not_as_a_bare_import(tmp_path, monkeypatch):
    """A recording of the adapter holds TDC's own traffic: the operator's browser sits on the host and talks to the
    guest over the very adapter being recorded, and the ``POST /api/submit`` carries the sample's own bytes across
    it. So the analysis is called as a session calls it - with ``own_hosts`` and the session's own attribution and
    classification - and never as ``POST /api/network/import`` calls it, which passes none of the three. Called
    that way the sample's own upload is a file that crossed the wire, which is a false statement about the
    sample."""
    clock = _Clock(1000.0)
    rec, _ops = _running(tmp_path, clock=clock, own_hosts=(OWN_HOST,))
    clock.at(1010.0)
    rec.note_submission("aaa", "11" * 32, "a.exe")
    clock.at(1030.0)
    directory = rec.status()["dir"]
    _plant_etl(directory, 4096)
    _plant_pcapng(directory, _own_and_sample_traffic())
    calls = []
    whole = net_analyze.analyze_pcap

    def watched(path, **kw):
        calls.append(dict(kw, path=path))
        return whole(path, **kw)

    with monkeypatch.context() as patched:
        patched.setattr(net_analyze, "analyze_pcap", watched)
        status = rec.stop()

    window = status["submissions"][0]["file"]
    # one call per file, each told it is a capture of the wire
    assert [c["path"] for c in calls] == [os.path.join(directory, net_record.PCAPNG_NAME), window]
    assert [c["mode"] for c in calls] == ["online", "online"]
    for call in calls:
        # the session's own two hooks, not a bare import's None, and the names TDC contacts behind the classifier
        assert isinstance(call["attribute"].__self__, net_session.Attribution)
        assert isinstance(call["classify"].__self__, net_session.Traffic)
        assert call["classify"].__self__.own_hosts == (OWN_HOST,)
        assert os.getpid() in call["classify"].__self__.own_pids
    # the sample's own process name goes with its window's report, and nothing of it with the whole adapter's
    assert [c["process"] for c in calls] == ["", "a.exe"]

    report = status["reports"][1]["report"]
    # TDC's own errand is set aside by its name, and the reason says which name did it: that is own_hosts biting
    errand = [e for e in report["events"] if e.get("dest") == OWN_HOST]
    assert errand, [e.get("dest") for e in report["events"]]
    assert all(e["origin"] == "housekeeping" for e in errand)
    assert all("a name TDC itself contacts" in e["origin_reason"] for e in errand)
    # the upload no process can be named for is kept, and set aside rather than scored
    upload = [e for e in report["events"] if e["type"] == "upload"]
    assert len(upload) == 1 and upload[0]["origin"] == "unattributed"
    assert [f["kind"] for f in report["evidence_findings"]] == []
    # and the report SAYS what it set aside, or that empty findings list would read as "nothing was on the wire":
    # the counts, the reason no process could be named, and the sentence a session's report carries
    traffic = report["recording"]["traffic"]
    assert (traffic["scored"], traffic["set_aside"]) == (1, {"own": 0, "housekeeping": 3, "unattributed": 3})
    assert traffic["unattributed"]["without_process"] == 3
    assert "events" not in traffic             # they are report["events"]; a report holds them once
    assert "1 event(s) are the sample's and were scored" in report["note"]
    assert "3 unattributed (3 without a process" in report["note"]
    reason = "3 event(s) could not be attributed to any process and were not scored"
    assert any(reason in r for r in report["recording"]["incomplete"])
    assert any(reason in r for r in report["incomplete"])
    # the path a reason points at resolves from the report's root, which is where a reader of one stands
    assert any("recording.traffic.unattributed.reasons" in r for r in report["incomplete"])
    # and it survives the recompute every reader of a report makes, so it reaches the list and the verdict
    assert any(reason in r for r in memory_evidence.network_incomplete(report))
    # what the recording still says about the sample: the lookup it could not attribute to anyone else counts, so
    # the name and the address are indicators (Ruling 166) - setting TDC's own aside blinds nothing
    assert "drop.top" in [i["value"] for i in report["iocs"]]
    assert OWN_HOST not in [i["value"] for i in report["iocs"]]

    # and the bare import that /api/network/import makes of the same file, with none of the three
    bare = whole(window, mode="online")
    assert all(e.get("origin") is None for e in bare["events"])          # everything is scored
    assert any(f["kind"] == "exfil_upload" for f in bare["evidence_findings"])
    assert OWN_HOST in [i["value"] for i in bare["iocs"]]                # and TDC's own errand is an indicator


def test_the_adapter_report_counts_what_it_set_aside_without_claiming_a_sample(tmp_path):
    """The whole adapter is no one sample's, so its report may not say "all N event(s) are the sample's and were
    scored" - the sentence a session's report carries, and the one field of this the web UI already renders. The
    report of a submission's window does name a sample, and keeps the session's own words."""
    clock = _Clock(1000.0)
    rec, _ops = _running(tmp_path, clock=clock, own_hosts=(OWN_HOST,))
    clock.at(1010.0)
    rec.note_submission("aaa", "11" * 32, "a.exe")
    clock.at(1030.0)
    directory = rec.status()["dir"]
    _plant_etl(directory, 4096)
    _plant_pcapng(directory, _own_and_sample_traffic())
    status = rec.stop()
    adapter, window = [r["report"] for r in status["reports"]]

    assert adapter["sample_sha256"] is None
    assert "the sample's" not in adapter["note"]
    assert "names no one sample" in adapter["note"]
    # the same counts as the window's report, said without attributing any of them to anybody
    assert "1 event(s) were scored" in adapter["note"] and "6 were set aside" in adapter["note"]
    assert "3 housekeeping of Windows" in adapter["note"]
    assert "3 that no process could be named for" in adapter["note"]
    assert adapter["recording"]["traffic"]["scored"] == 1
    reason = [r for r in adapter["recording"]["incomplete"] if "could not be attributed" in r]
    assert len(reason) == 1, adapter["recording"]["incomplete"]
    assert "may be the sample's" not in reason[0]
    assert "this report names no sample" in reason[0]

    # the window's report names one, so the session's own sentences are exact there and are what it says
    assert window["sample_sha256"] == "11" * 32
    assert "1 event(s) are the sample's and were scored" in window["note"]
    assert any("they may be the sample's" in r for r in window["recording"]["incomplete"])

    # and neither report describes itself as a session or as the fake internet: a session that ran beside the
    # recording has a Sysmon reader of its own, so those words would be false of the one a report names
    for report in (adapter, window):
        said = report["recording"]["traffic"]
        reasons = [r["reason"] for r in said["unattributed"]["reasons"]]
        assert reasons == [net_record.NO_PROCESS_HERE]
        assert "the session" not in reasons[0] and "fake internet" not in reasons[0]
        assert "a recording of the adapter" in reasons[0]
        assert "the session" not in said["tree"]["note"]
        assert net_record.NO_TREE_HERE in said["tree"]["note"]


def test_a_classification_that_failed_leaves_the_adapters_note_with_no_zeros_and_a_reason(tmp_path, monkeypatch):
    """``net_analyze`` catches a ``classify`` that raises and then strips ``origin`` from **every** event, so the
    summary counts all of them as scored and as ``unclassified`` and ``set_aside`` stays all-zero. The ordinary
    sentence of the whole adapter would then state three absences nothing measured - "0 of TDC's own", on a
    capture of the adapter TDC's own traffic crosses whenever the operator's browser talks to this web UI, and
    with the same fixture counting 3 housekeeping events in the test above - and it would name one rule as the
    reason every event was scored, where the reason is that the classification failed. The window's report has
    said it right all along (``net_session._traffic_note`` has the branch); the whole adapter's says it in this
    module's own words, and the recording carries a reason of its own, so what reaches the verdict is not the
    analysis error alone.
    """
    def raises(self, events, ends):
        raise RuntimeError("the classification cannot be made")

    monkeypatch.setattr(net_session.Traffic, "classify_events", raises)
    clock = _Clock(1000.0)
    rec, _ops = _running(tmp_path, clock=clock, own_hosts=(OWN_HOST,))
    clock.at(1010.0)
    rec.note_submission("aaa", "11" * 32, "a.exe")
    clock.at(1030.0)
    directory = rec.status()["dir"]
    _plant_etl(directory, 4096)
    _plant_pcapng(directory, _own_and_sample_traffic())
    status = rec.stop()
    adapter, window = [r["report"] for r in status["reports"]]

    # what the note is written from: every event scored, every one unclassified, and nothing decided
    traffic = adapter["recording"]["traffic"]
    assert (traffic["scored"], traffic["unclassified"]) == (7, 7)
    assert traffic["set_aside"] == {"own": 0, "housekeeping": 0, "unattributed": 0}
    assert [e for e in adapter["errors"] if e.startswith("classification: ")], adapter["errors"]

    # the note names the failure, and names no rule as the reason those events were scored
    assert "7 event(s) were not classified (see errors) and were all scored, whoever's they are" in adapter["note"]
    assert "Ruling 164" not in adapter["note"]
    # and it claims none of the three zeros, because nothing of this recording was decided either way
    assert "nothing could be set aside" in adapter["note"] and "is not decided here" in adapter["note"]
    for zero in ("0 of TDC's own", "0 housekeeping of Windows", "0 that no process could be named for",
                 "were set aside -"):
        assert zero not in adapter["note"], adapter["note"]

    # the recording carries its own reason, and it survives the recompute every reader of a report makes
    reason = [r for r in adapter["recording"]["incomplete"] if "were not classified" in r]
    assert len(reason) == 1, adapter["recording"]["incomplete"]
    assert "recording.traffic.unclassified" in reason[0] and "none of them could be set aside" in reason[0]
    assert reason[0] in adapter["incomplete"]
    assert reason[0] in memory_evidence.network_incomplete(adapter)

    # the window's report names a sample, so the session's own sentence is exact there and is what it says
    assert window["note"] == "7 event(s) were not classified (see errors) and were all scored, whoever's they are"


def test_two_submissions_timed_out_of_order_keep_the_order_of_the_clock(tmp_path):
    """A submission's moment is read before the lock is taken, so the later of two can reach the list first: the
    session hook of the earlier one is the caller's and may take as long as it likes. Appended in that order, the
    earlier window would close before it began, its traffic would be in the later one's file, and the later one
    would read as quiet with a gap of minus ten seconds for a reason.

    The hook does the interleaving here, which is also a second proof that the lock is not held while it runs: a
    ``threading.Lock`` is not reentrant, so this call could not come back in at all if it were.
    """
    clock = _Clock(1000.0)
    asked = []

    def hook():
        asked.append(1)
        if len(asked) == 2:             # the start asked once; this is the first submission's own read
            clock.at(1020.0)
            rec.note_submission("bbb", "22" * 32, "b.exe")      # noted whole, with the later moment, first
        return None

    ops = net_system.FakeSystemOps(capture_is_running=True)
    rec = net_record.Recorder(ops, root=str(tmp_path), clock=clock, session_status=hook)
    rec.claim_start()
    rec.run_start()
    clock.at(1010.0)
    rec.note_submission("aaa", "11" * 32, "a.exe")              # timed at 1010, filed after bbb was
    assert [s["id"] for s in rec.status()["submissions"]] == ["aaa", "bbb"]

    clock.at(1030.0)
    directory = rec.status()["dir"]
    _plant_etl(directory, 4096)
    _plant_pcapng(directory, [(1012.0, b"of aaa"), (1025.0, b"of bbb")])
    status = rec.stop()
    first, second = status["submissions"]
    assert [(s["id"], s["submitted_at"]) for s in status["submissions"]] == [("aaa", 1010.0), ("bbb", 1020.0)]
    # the windows are in order, adjacent and disjoint, and neither of them is empty
    assert (first["at"], first["until"]) == (1008.0, 1018.0)
    assert (second["at"], second["until"]) == (1018.0, 1030.0)
    assert _packets(first["file"]) == [(1012.0, b"of aaa")]
    assert _packets(second["file"]) == [(1025.0, b"of bbb")]
    # and nothing reads as quiet and no reason names a window that ended before its own submission
    assert status["incomplete"] == []
    assert [s["note"] for s in status["submissions"]] == ["", ""]


def test_a_submission_timed_in_one_recording_is_no_submission_of_the_next(tmp_path):
    """Between the phase check and the lock a recording can stop and the next one start. A moment taken while one
    recording ran is no submission of another - its window would begin in a recording that was not running when it
    was sent - and the recording it was taken in has closed its windows by then. So it is in neither recording's
    list, and the recorder keeps the row itself: dropped, the submission would be named nowhere at all, while its
    traffic sits in the stopped recording's own capture of the whole adapter and the phase reads ``running`` and
    names the recording that will never mention it."""
    clock = _Clock(1000.0)
    asked, swapped, ended = [], [], []

    def hook():
        asked.append(1)
        if len(asked) == 2 and not swapped:     # inside the first submission's own read
            swapped.append(1)
            ended.append(rec.stop())            # the recording it was timed in ends here
            rec.claim_start()
            rec.run_start()                     # and another one begins before it can be filed
        return None

    ops = net_system.FakeSystemOps(capture_is_running=True)
    rec = net_record.Recorder(ops, root=str(tmp_path), clock=clock, session_status=hook)
    rec.claim_start()
    rec.run_start()
    stopped_dir = rec.status()["dir"]
    clock.at(1010.0)
    rec.note_submission("aaa", "11" * 32, "a.exe")
    running = rec.status()
    assert ended[0]["id"] != running["id"] and running["phase"] == "running"
    assert ended[0]["submissions"] == []        # the recording it was timed in closed without it
    assert running["submissions"] == []         # and the one that followed claims nothing of it
    # and it is named all the same, on the recorder and in neither recording
    orphan, = running["orphans"]
    assert (orphan["id"], orphan["sha256"], orphan["filename"]) == ("aaa", "11" * 32, "a.exe")
    assert (orphan["submitted_at"], orphan["recording"], orphan["dir"]) == (1010.0, ended[0]["id"], stopped_dir)
    assert running["orphans_total"] == 1
    assert orphan["reason"] == net_record.SUBMISSION_ORPHANED % ("aaa", ended[0]["id"], net_record.STATE_NAME,
                                                                stopped_dir)
    # the reason says the two things the operator has no other way of learning: which recording holds that
    # traffic, and that no file anywhere is this submission's own
    assert ended[0]["id"] in orphan["reason"] and stopped_dir in orphan["reason"]
    assert "no file of its own anywhere" in orphan["reason"]
    assert net_record.ORPHAN_NOT_TIMED not in orphan["reason"]       # the clock was readable for this one
    # the row is the recorder's and not a recording's, so no recording.json carries it
    with open(os.path.join(stopped_dir, net_record.STATE_NAME), encoding="utf-8") as fh:
        document = json.load(fh)
    assert document["submissions"] == [] and "orphans" not in document
    # and the recording that runs now takes the submissions that are its own, and keeps the row beside them
    clock.at(1020.0)
    rec.note_submission("bbb", "22" * 32, "b.exe")
    assert [s["id"] for s in rec.status()["submissions"]] == ["bbb"]
    assert [o["id"] for o in rec.status()["orphans"]] == ["aaa"] and rec.status()["orphans_total"] == 1


def test_an_orphaned_submission_is_named_when_no_recording_followed_either(tmp_path):
    """The same row when the recording simply stopped and nothing took its place. There is then no recording at
    all to ask about it - the phase reads ``idle`` - so the row on the recorder is the only thing in this web UI
    that names the submission, and the only thing that says where its traffic is."""
    clock = _Clock(1000.0)
    stop_next, ended = [False], []

    def hook():
        if stop_next[0] and rec.status()["phase"] == net_record.RUNNING:
            stop_next[0] = False                # only the submission's own read stops it
            ended.append(rec.stop())
        return None

    ops = net_system.FakeSystemOps(capture_is_running=True)
    rec = net_record.Recorder(ops, root=str(tmp_path), clock=clock, session_status=hook)
    rec.claim_start()
    rec.run_start()
    stopped_dir = rec.status()["dir"]
    clock.at(1010.0)
    stop_next[0] = True
    rec.note_submission("aaa", "11" * 32, "a.exe")
    idle = rec.status()
    assert idle["phase"] == "idle" and idle["submissions"] == [] and ended[0]["submissions"] == []
    orphan, = idle["orphans"]
    assert (orphan["id"], orphan["submitted_at"]) == ("aaa", 1010.0)
    assert (orphan["recording"], orphan["dir"]) == (ended[0]["id"], stopped_dir)
    assert idle["orphans_total"] == 1


def test_an_orphaned_submission_the_clock_could_not_time_is_still_a_row_that_says_so(tmp_path):
    """The two ways a submission loses its window at once: the clock could not be read at its moment *and* the
    recording it came in during had stopped before the row could be filed. ``SUBMISSION_NOT_TIMED``, the reason
    that would have been written, cannot go into a recording that has already closed - so the row carries it, with
    no moment of its own and saying that it has none."""
    clock = _BreakingClock(1000.0)
    stop_next, ended = [False], []

    def hook():
        if stop_next[0] and rec.status()["phase"] == net_record.RUNNING:
            stop_next[0] = False
            ended.append(rec.stop())
        return None

    ops = net_system.FakeSystemOps(capture_is_running=True)
    rec = net_record.Recorder(ops, root=str(tmp_path), clock=clock, session_status=hook)
    rec.claim_start()
    rec.run_start()
    clock.at(1010.0)
    clock.break_it()                            # the submission's own moment cannot be read either
    stop_next[0] = True
    rec.note_submission("aaa", "11" * 32, "a.exe")
    status = rec.status()
    assert status["submissions"] == [] and ended[0]["submissions"] == []
    orphan, = status["orphans"]
    assert orphan["id"] == "aaa" and orphan["submitted_at"] is None      # no moment, and None says so
    assert orphan["recording"] == ended[0]["id"]
    assert net_record.ORPHAN_NOT_TIMED in orphan["reason"]
    assert "no file of its own anywhere" in orphan["reason"]
    # and the recording it was timed in says nothing of it: it had stopped before the row existed
    assert not any("aaa" in reason for reason in ended[0]["incomplete"])


def test_the_orphan_rows_are_capped_and_say_how_many_there_were(tmp_path):
    """``orphans`` is the recorder's for its whole lifetime and not one recording's, so it is capped - and a
    capped list that said nothing of what it dropped would read as the whole count."""
    clock = _Clock(1000.0)
    stop_next = [False]

    def hook():
        if stop_next[0] and rec.status()["phase"] == net_record.RUNNING:
            stop_next[0] = False
            rec.stop()
            rec.claim_start()
            rec.run_start()
        return None

    ops = net_system.FakeSystemOps(capture_is_running=True)
    rec = net_record.Recorder(ops, root=str(tmp_path), clock=clock, session_status=hook)
    rec.claim_start()
    rec.run_start()
    total = net_record.MAX_ORPHANS + 2
    for n in range(total):
        clock.at(1010.0 + n)
        stop_next[0] = True                     # every one of them races the stop of its own recording
        rec.note_submission("sub-%d" % n, "%02x" % n * 32, "s%d.exe" % n)
    status = rec.status()
    assert status["orphans_total"] == total                              # every one there has been
    assert len(status["orphans"]) == net_record.MAX_ORPHANS              # of which the newest are kept
    assert [o["id"] for o in status["orphans"]] == ["sub-%d" % n for n in range(2, total)]


def test_a_submission_outside_a_recording_asks_nothing_of_the_session_hook(tmp_path):
    """Every submission of this machine comes through ``note_submission``, recording or no recording: a hook on
    the submission path that is read when there is nothing to note it in is a cost nobody asked for."""
    asked = []

    def hook():
        asked.append(1)
        return {"phase": "running", "id": "ses-1", "mode": "isolated"}

    rec = net_record.Recorder(net_system.FakeSystemOps(), root=str(tmp_path), clock=_Clock(1000.0),
                              session_status=hook)
    rec.note_submission("aaa", "11" * 32, "a.exe")      # nothing records: nothing to note it in, nothing to ask
    assert asked == []
    rec.claim_start()
    rec.note_submission("bbb", "22" * 32, "b.exe")      # the capture has not started yet either
    assert asked == []
    rec.run_start()                                      # the start asks once
    assert len(asked) == 1
    rec.note_submission("ccc", "33" * 32, "c.exe")       # and a submission with a recording to go in asks
    assert len(asked) == 2
    assert [s["id"] for s in rec.status()["sessions"]] == ["ses-1"]


def test_a_session_that_ran_during_the_recording_is_a_note_and_not_the_mode(tmp_path):
    """A recording during an isolated session is allowed, and what it is worth beside one is what Measurement 3
    found: that session's own servers answered inside this machine, over no network card, so the note says the
    session ran *and* that its traffic is not in here - never the mode, because what is in an adapter capture went
    over the wire."""
    clock = _Clock(1000.0)
    session = {"phase": "running", "id": "ses-1", "mode": "isolated"}
    rec, _ops = _running(tmp_path, clock=clock, session_status=lambda: dict(session))
    clock.at(1010.0)
    rec.note_submission("aaa", "11" * 32, "a.exe")
    clock.at(1030.0)
    directory = rec.status()["dir"]
    _plant_etl(directory, 4096)
    _plant_pcapng(directory, [(1012.0, b"y")])
    session.update({"phase": "idle", "id": None, "mode": None})     # it ended before the recording was stopped
    status = rec.stop()
    assert [(s["id"], s["mode"]) for s in status["sessions"]] == [("ses-1", "isolated")]
    assert status["reports"]
    for row in status["reports"]:
        assert row["report"]["mode"] == "online"
        note = row["report"]["note"]
        assert "ses-1" in note and "isolated" in note and "no cross-check" in note
        # and it never reads as the cross-check it was planned to be, which the measurement took away
        assert "is the cross-check" not in note


def test_a_recording_beside_no_session_says_nothing_about_one(tmp_path):
    clock = _Clock(1000.0)
    rec, _ops = _running(tmp_path, clock=clock, session_status=lambda: {"phase": "idle", "id": None})
    clock.at(1010.0)
    rec.note_submission("aaa", "11" * 32, "a.exe")
    clock.at(1030.0)
    directory = rec.status()["dir"]
    _plant_etl(directory, 4096)
    _plant_pcapng(directory, [(1012.0, b"y")])
    status = rec.stop()
    assert status["sessions"] == []
    assert status["reports"] and all("cross-check" not in r["report"]["note"] for r in status["reports"])


def test_a_session_status_that_raises_is_absorbed_like_the_clock(tmp_path):
    """The hook is the caller's, and a route's thread is on the other side of the start, the submission and the
    stop. None of them may hand the caller back an exception of it, and the reports still come. The value it
    answers is the caller's too: an id that cannot even be rendered is absorbed where the hook itself is."""
    def gone():
        raise RuntimeError("the session runner is not there")

    clock = _Clock(1000.0)
    rec, _ops = _running(tmp_path, clock=clock, session_status=gone)
    clock.at(1010.0)
    rec.note_submission("aaa", "11" * 32, "a.exe")
    clock.at(1030.0)
    directory = rec.status()["dir"]
    _plant_etl(directory, 4096)
    _plant_pcapng(directory, [(1012.0, b"y")])
    status = rec.stop()
    assert status["phase"] == "idle" and status["sessions"] == []
    assert [r["kind"] for r in status["reports"]] == ["adapter", "submission"]
    assert all("cross-check" not in r["report"]["note"] for r in status["reports"])


def test_a_session_whose_id_cannot_be_rendered_is_absorbed_too(tmp_path):
    clock = _Clock(1000.0)
    rec, _ops = _running(tmp_path, clock=clock,
                         session_status=lambda: {"phase": "running", "id": _Unspeakable(), "mode": "isolated"})
    clock.at(1010.0)
    rec.note_submission("aaa", "11" * 32, "a.exe")      # the id is read here, where it raises
    clock.at(1030.0)
    directory = rec.status()["dir"]
    _plant_etl(directory, 4096)
    _plant_pcapng(directory, [(1012.0, b"y")])
    status = rec.stop()
    assert status["phase"] == "idle" and status["sessions"] == []
    assert [r["kind"] for r in status["reports"]] == ["adapter", "submission"]


def test_the_session_hook_is_never_read_under_the_recorders_lock(tmp_path):
    """``SessionRunner.status`` takes the runner's lock and, while a session runs, the session's and the network's
    as well. Held across that, this recorder's lock would make every submission, every poll of the NETWORK tab and
    the stop itself wait on three other locks. So the hook is read before the lock and never under it, and a poll
    that arrives while it is being read is answered."""
    polled = []

    def hook():
        answered = []
        asker = threading.Thread(target=lambda: answered.append(rec.status()["phase"]), daemon=True)
        asker.start()
        asker.join(timeout=10.0)
        polled.append(answered[0] if answered else "the poll blocked")
        return {"phase": "running", "id": "ses-1", "mode": "isolated"}

    clock = _Clock(1000.0)
    ops = net_system.FakeSystemOps(capture_is_running=True)
    rec = net_record.Recorder(ops, root=str(tmp_path), clock=clock, session_status=hook)
    rec.claim_start()
    rec.run_start()                                     # the hook of the start
    clock.at(1010.0)
    rec.note_submission("aaa", "11" * 32, "a.exe")      # the hook of a submission: the one that was under the lock
    clock.at(1030.0)
    directory = rec.status()["dir"]
    _plant_etl(directory, 4096)
    _plant_pcapng(directory, [(1012.0, b"y")])
    status = rec.stop()                                 # the hook of the stop
    # the three moments this recorder asks, and a poll answered during every one of them
    assert polled == ["starting", "running", "stopping"]
    assert [s["id"] for s in status["sessions"]] == ["ses-1"]


def test_a_note_that_cannot_name_every_session_counts_the_rest(tmp_path):
    """A note that named some of the sessions and said nothing of the others would read as the whole list."""
    clock = _Clock(1000.0)
    running = {"phase": "running", "id": "ses-0", "mode": "isolated"}
    rec, _ops = _running(tmp_path, clock=clock, session_status=lambda: dict(running))
    for n in range(1, net_record.MAX_SESSIONS_NAMED + 3):        # one session apiece, the start's already noted
        running["id"] = "ses-%d" % n
        clock.at(1000.0 + 10.0 * n)
        rec.note_submission("s%d" % n, "11" * 32, "a.exe")
    clock.at(2000.0)
    directory = rec.status()["dir"]
    _plant_etl(directory, 4096)
    _plant_pcapng(directory, [(1500.0, b"y")])
    status = rec.stop()
    assert [s["id"] for s in status["sessions"]] \
        == ["ses-%d" % n for n in range(0, net_record.MAX_SESSIONS_NAMED + 3)]
    note = status["reports"][0]["report"]["note"]
    assert "ses-%d" % (net_record.MAX_SESSIONS_NAMED - 1) in note        # the last one it names
    assert "ses-%d" % net_record.MAX_SESSIONS_NAMED not in note          # and the ones it does not
    assert "and 3 more" in note


def test_a_file_whose_analysis_failed_gets_no_report_and_the_other_files_still_do(tmp_path, monkeypatch):
    """A report nobody could make is not invented, and one file's failure takes no other file's report with it."""
    clock = _Clock(1000.0)
    rec, _ops = _running(tmp_path, clock=clock)
    clock.at(1010.0)
    rec.note_submission("aaa", "11" * 32, "a.exe")
    clock.at(1030.0)
    directory = rec.status()["dir"]
    _plant_etl(directory, 4096)
    _plant_pcapng(directory, [(1012.0, b"y")])
    whole = net_analyze.analyze_pcap

    def refuse(path, **kw):
        if os.path.basename(path) == net_record.PCAPNG_NAME:
            raise MemoryError("the analysis ran out of memory")
        return whole(path, **kw)

    with monkeypatch.context() as patched:
        patched.setattr(net_analyze, "analyze_pcap", refuse)
        status = rec.stop()
    assert [r["kind"] for r in status["reports"]] == ["submission"]
    reason = [r for r in status["incomplete"] if "could not be analyzed" in r]
    assert len(reason) == 1, status["incomplete"]
    assert net_record.PCAPNG_NAME in reason[0] and "ran out of memory" in reason[0]
    assert "in no report" in reason[0]
    assert [f["step"] for f in status["cleanup"]["failed"]] == ["report of %s" % net_record.PCAPNG_NAME]


# --- what the recorder refuses to claim -----------------------------------------------------------------------------

def test_a_window_that_ends_before_its_own_submission_says_where_the_traffic_went(tmp_path):
    """Two submissions closer together than the lead collapse the earlier window back past the moment it is named
    for: its file can hold only traffic from *before* that submission, and the submission's own traffic is in the
    next window. The windows stay disjoint (that is a constraint), so what is owed is the disclosure - without it
    an operator reads the first file as "this submission was quiet"."""
    clock = _Clock(1000.0)
    rec, _ops = _running(tmp_path, clock=clock)
    clock.at(1010.0)
    rec.note_submission("aaa", "11" * 32, "a.exe")
    clock.at(1011.0)                                # one second later, inside the 2 s of lead
    rec.note_submission("bbb", "22" * 32, "b.exe")
    clock.at(1030.0)
    directory = rec.status()["dir"]
    _plant_etl(directory, 4096)
    _plant_pcapng(directory, [(1008.5, b"before"), (1010.5, b"of aaa")])
    status = rec.stop()
    first, second = status["submissions"]
    assert (first["at"], first["until"]) == (1008.0, 1009.0)     # it ends a second before aaa was sent
    assert (second["at"], second["until"]) == (1009.0, 1030.0)
    # the recording says it, and so does the row of the submission whose file it is
    reason = [r for r in status["incomplete"] if "submission aaa" in r]
    assert len(reason) == 1, status["incomplete"]
    assert "none of its own traffic can be in it" in reason[0]
    assert "bbb" in reason[0] and "1 s after it" in reason[0]    # what shortened it, and by how much
    assert reason[0] in first["note"]
    # and the files bear it out: aaa's holds only the packet from before it was sent, and its own is in bbb's
    assert _packets(first["file"]) == [(1008.5, b"before")]
    assert _packets(second["file"]) == [(1010.5, b"of aaa")]


def test_two_submissions_in_the_same_instant_do_not_read_as_one_quiet_one(tmp_path):
    clock = _Clock(1000.0)
    rec, _ops = _running(tmp_path, clock=clock)
    rec.note_submission("aaa", "11" * 32, "a.exe")
    rec.note_submission("bbb", "22" * 32, "b.exe")              # the same instant: aaa's window is empty
    clock.at(1030.0)
    directory = rec.status()["dir"]
    _plant_etl(directory, 4096)
    _plant_pcapng(directory, [(1005.0, b"y")])
    status = rec.stop()
    first, second = status["submissions"]
    assert first["at"] == first["until"] == second["at"] == 1000.0   # clamped to the recording's own start
    assert first["packets"] == 0 and first["file"] is None
    # 0 packets and "no packet to write" alone would read as a quiet wire; the window's own reason is in front of it
    assert first["note"].startswith("the window of submission aaa")
    assert "no packet" in first["note"]
    assert any("submission aaa" in r for r in status["incomplete"])


def test_a_cut_that_could_not_be_written_is_a_reason_not_only_a_note(tmp_path):
    """A full disk during the cuts - the case BUDGET_BYTES exists for - comes back from net_cut as written == 0
    with failed True. The recording's own answer to "is this complete?" must carry it, or a window that could not
    be written reads exactly like a window that held nothing."""
    clock = _Clock(1000.0)
    rec, _ops = _running(tmp_path, clock=clock)
    clock.at(1010.0)
    rec.note_submission("aaa", "11" * 32, "a.exe")
    clock.at(1030.0)
    directory = rec.status()["dir"]
    _plant_etl(directory, 4096)
    _plant_pcapng(directory, [(1012.0, b"y")])
    # the name the cut will want, taken by a directory: the write cannot be done
    os.makedirs(os.path.join(directory, "submission-aaa-1111111111111111.pcap"))
    status = rec.stop()
    assert status["submissions"][0]["packets"] == 0 and status["submissions"][0]["file"] is None
    reason = [r for r in status["incomplete"] if "could not be cut" in r]
    assert len(reason) == 1, status["incomplete"]
    assert "could not write the cut" in reason[0] and net_record.PCAPNG_NAME in reason[0]
    assert "no packet" not in reason[0]             # the window held one; it is the cut that failed
    assert status["cleanup"]["cuts"] == 0


def test_a_cut_broken_off_half_way_says_its_file_is_short_and_does_not_count_it(tmp_path, monkeypatch):
    """A write that fails part-way - the ordinary shape of a full disk, where the error surfaces after the first
    packets are through - leaves the file on disk and short, because ``net_cut`` removes an output only when no
    packet went into it. The reason must then not say "in no file of its own" about a file that is right there,
    and a short file is not a window that came out."""
    clock = _Clock(1000.0)
    rec, _ops = _running(tmp_path, clock=clock)
    clock.at(1010.0)
    rec.note_submission("aaa", "11" * 32, "a.exe")
    clock.at(1030.0)
    directory = rec.status()["dir"]
    _plant_etl(directory, 4096)
    _plant_pcapng(directory, [(1012.0, b"one"), (1013.0, b"two"), (1014.0, b"three")])
    whole = dpkt.pcap.Writer.writepkt
    done = []

    def no_space(self, frame, ts=None):
        if done:
            raise OSError(28, "No space left on device")
        done.append(frame)
        return whole(self, frame, ts)

    with monkeypatch.context() as patched:
        patched.setattr(dpkt.pcap.Writer, "writepkt", no_space)
        status = rec.stop()
    submission = status["submissions"][0]
    # the file is there and holds the first packet of the three its window held
    assert submission["packets"] == 1
    assert submission["file"] is not None and os.path.isfile(submission["file"])
    assert _packets(submission["file"]) == [(1012.0, b"one")]
    assert status["cleanup"]["cuts"] == 0           # a short file is not a window that came out
    reason = [r for r in status["incomplete"] if "broken off" in r]
    assert len(reason) == 1, status["incomplete"]
    assert "after 1 packet(s)" in reason[0] and "No space left on device" in reason[0]
    assert "but short" in reason[0] and net_record.PCAPNG_NAME in reason[0]
    assert "in no file of its own" not in reason[0]      # that file exists; saying otherwise would be the false one


def test_a_converted_capture_that_is_no_capture_is_said_once(tmp_path):
    clock = _Clock(1000.0)
    rec, _ops = _running(tmp_path, clock=clock)
    clock.at(1010.0)
    rec.note_submission("aaa", "11" * 32, "a.exe")
    clock.at(1011.0)
    rec.note_submission("bbb", "22" * 32, "b.exe")
    clock.at(1030.0)
    directory = rec.status()["dir"]
    _plant_etl(directory, 4096)
    with open(os.path.join(directory, net_record.PCAPNG_NAME), "wb") as fh:
        fh.write(b"etl2pcap wrote this and it is not a capture")
    status = rec.stop()
    said = [r for r in status["incomplete"] if "could not be read as a capture" in r]
    assert len(said) == 1, status["incomplete"]     # once for the recording, not once per submission
    assert "not a quiet wire" in said[0]
    assert [s["packets"] for s in status["submissions"]] == [0, 0]
    assert [s["file"] for s in status["submissions"]] == [None, None]


def test_a_converted_capture_that_is_no_capture_is_said_without_a_submission(tmp_path):
    """The reading belongs to the recording, not to a cut: a recording nobody submitted into has no cut to run
    into the garbage, and its report must still say the capture cannot be read."""
    clock = _Clock(1000.0)
    rec, _ops = _running(tmp_path, clock=clock)
    clock.at(1030.0)
    directory = rec.status()["dir"]
    _plant_etl(directory, 4096)
    with open(os.path.join(directory, net_record.PCAPNG_NAME), "wb") as fh:
        fh.write(b"etl2pcap wrote this and it is not a capture")
    status = rec.stop()
    assert status["submissions"] == []
    said = [r for r in status["incomplete"] if "could not be read as a capture" in r]
    assert len(said) == 1, status["incomplete"]


def test_a_capture_file_that_could_not_be_measured_is_not_called_empty(tmp_path, monkeypatch):
    """A reading that failed is not the reading "there is no capture file": the first says nothing about the
    recording's contents, the second says it holds no packet at all."""
    clock = _Clock(1000.0)
    rec, _ops = _running(tmp_path, clock=clock)
    clock.at(1010.0)
    rec.note_submission("aaa", "11" * 32, "a.exe")
    clock.at(1030.0)
    _plant_etl(rec.status()["dir"], 4096)           # it is there; it is the reading that fails

    def refuse(_path):
        raise OSError(13, "Permission denied")

    with monkeypatch.context() as patched:
        patched.setattr(net_record.os.path, "getsize", refuse)
        status = rec.stop()
    assert status["cleanup"]["etl_measured"] is False and status["cleanup"]["etl_bytes"] is None
    assert [f["step"] for f in status["cleanup"]["failed"]] == ["capture_file"]
    assert any("could not be read" in r and "only that it could not be looked at" in r
               for r in status["incomplete"])
    assert not any("holds no packet at all" in r for r in status["incomplete"])


def test_a_capture_file_that_is_not_there_is_said_and_no_window_is_invented(tmp_path):
    clock = _Clock(1000.0)
    rec, ops = _running(tmp_path, clock=clock)
    clock.at(1010.0)
    rec.note_submission("aaa", "11" * 32, "a.exe")
    clock.at(1030.0)
    status = rec.stop()                 # nothing planted: pktmon wrote neither the .etl nor its conversion
    assert any(net_record.ETL_NAME in r and "not there" in r for r in status["incomplete"])
    assert status["cleanup"]["converted"] is False
    assert [c for c in ops.calls if c[0] == "capture_to_pcapng"] == []   # nothing is asked of pktmon
    submission = status["submissions"][0]
    assert submission["file"] is None and submission["packets"] is None
    assert os.listdir(status["dir"]) == [net_record.STATE_NAME]


def test_a_conversion_that_fails_is_said_and_the_recording_still_stops(tmp_path):
    clock = _Clock(1000.0)
    ops = net_system.FakeSystemOps(capture_is_running=True,
                                   fail={"capture_to_pcapng": net_system.SystemOpsError("etl2pcap: boom")})
    rec, _ops = _running(tmp_path, clock=clock, ops=ops)
    clock.at(1010.0)
    rec.note_submission("aaa", "11" * 32, "a.exe")
    clock.at(1030.0)
    _plant_etl(rec.status()["dir"], 4096)
    status = rec.stop()
    assert status["phase"] == "idle"
    assert [f["step"] for f in status["cleanup"]["failed"]] == ["convert"]
    assert "etl2pcap: boom" in status["cleanup"]["failed"][0]["error"]
    assert any("etl2pcap: boom" in r for r in status["incomplete"])
    assert any(net_record.PCAPNG_NAME in r for r in status["incomplete"])
    assert status["submissions"][0]["file"] is None
    assert status["cleanup"]["capture_stopped"] is True     # the steps before it ran, and the capture is stopped
    # and the folder's own record carries the failure: it is written after the steps that can fail before it
    with open(os.path.join(status["dir"], net_record.STATE_NAME), encoding="utf-8") as fh:
        assert any("etl2pcap: boom" in r for r in json.load(fh)["incomplete"])


def test_a_conversion_that_fails_keeps_the_etl_and_invents_nothing(tmp_path):
    """Nothing was converted, so there is nothing to cut a window from and nothing to analyse: the failure is named
    with its reason, the ``.etl`` stays on disk - it is the only file that holds this recording at all - and
    neither submission gets a file and neither gets a report."""
    clock = _Clock(1000.0)
    ops = net_system.FakeSystemOps(capture_is_running=True,
                                   fail={"capture_to_pcapng": net_system.SystemOpsError("etl2pcap: boom")})
    rec, _ops = _running(tmp_path, clock=clock, ops=ops)
    clock.at(1010.0)
    rec.note_submission("aaa", "11" * 32, "a.exe")
    clock.at(1020.0)
    rec.note_submission("bbb", "22" * 32, "b.exe")
    clock.at(1030.0)
    directory = rec.status()["dir"]
    etl = _plant_etl(directory, 4096)
    status = rec.stop()
    assert status["reports"] == [] and rec.status()["reports"] == []
    assert os.path.isfile(etl) and os.path.getsize(etl) == 4096      # what holds the recording is not thrown away
    assert sorted(os.listdir(directory)) == sorted([net_record.ETL_NAME, net_record.STATE_NAME])
    assert [s["file"] for s in status["submissions"]] == [None, None]
    assert [s["packets"] for s in status["submissions"]] == [None, None]    # None, which is not what 0 says
    assert [f["step"] for f in status["cleanup"]["failed"]] == ["convert"]
    assert any("etl2pcap: boom" in r for r in status["incomplete"])
    assert any(net_record.PCAPNG_NAME in r and "nothing a window of it could be cut out of" in r
               for r in status["incomplete"])


def test_a_conversion_that_broke_off_part_way_is_not_called_absent(tmp_path):
    """``converted`` is set only once the conversion has returned, so a conversion that wrote part of a file and
    then raised leaves the flag False beside a file that is right there - and the windows are cut out of it. The
    reason must then not say "there is no converted capture ... so no window was cut out of it" about a file the
    cuts came from: what is on disk decides which statement is true, as it already does for a cut that failed."""
    clock = _Clock(1000.0)
    ops = _PartialConversion([(1012.0, b"y"), (1025.0, b"z")], capture_is_running=True)
    rec, _ops = _running(tmp_path, clock=clock, ops=ops)
    clock.at(1010.0)
    rec.note_submission("aaa", "11" * 32, "a.exe")
    clock.at(1020.0)
    rec.note_submission("bbb", "22" * 32, "b.exe")
    clock.at(1030.0)
    directory = rec.status()["dir"]
    _plant_etl(directory, 4096)
    status = rec.stop()
    # the file is there, the flag says the conversion did not finish, and both windows came out of it
    assert os.path.isfile(os.path.join(directory, net_record.PCAPNG_NAME))
    assert status["cleanup"]["converted"] is False and status["cleanup"]["cuts"] == 2
    assert [s["packets"] for s in status["submissions"]] == [1, 1]
    assert not any("there is no converted capture" in r for r in status["incomplete"])
    said = [r for r in status["incomplete"] if "did not finish" in r]
    assert len(said) == 1, status["incomplete"]
    assert net_record.PCAPNG_NAME in said[0]
    # and it says it of the file, not of the cuts: the reason is written in the step before them, so a sentence
    # about what the cuts did would be made before they were made
    assert "the only capture a window of this recording could be cut out of" in said[0]
    assert "what each one came to is on its row" in said[0]
    # and the reports of that part carry it, so none of them reads as a report of a whole recording
    assert [r["kind"] for r in status["reports"]] == ["adapter", "submission", "submission"]
    assert all(said[0] in r["report"]["recording"]["incomplete"] for r in status["reports"])
    assert all(said[0] in r["report"]["incomplete"] for r in status["reports"])


def test_a_window_with_nothing_in_it_has_no_file_of_its_own(tmp_path):
    clock = _Clock(1000.0)
    rec, _ops = _running(tmp_path, clock=clock)
    clock.at(1010.0)
    rec.note_submission("aaa", "11" * 32, "a.exe")
    clock.at(1030.0)
    directory = rec.status()["dir"]
    _plant_etl(directory, 4096)
    _plant_pcapng(directory, [(1005.0, b"x")])              # before the window, which starts at 1008
    status = rec.stop()
    submission = status["submissions"][0]
    assert submission["packets"] == 0 and submission["file"] is None
    assert "no packet" in submission["note"]
    assert sorted(os.listdir(directory)) == sorted([net_record.ETL_NAME, net_record.PCAPNG_NAME,
                                                    net_record.STATE_NAME])
    # it has no report of its own either - there is no file to make one of - and the adapter's report names its
    # window all the same: the marking is of every window, not only of the ones that came out
    assert [r["kind"] for r in status["reports"]] == ["adapter"]
    assert [(s["id"], s["file"]) for s in status["reports"][0]["report"]["recording"]["submissions"]] \
        == [("aaa", None)]


def test_a_submission_id_that_could_leave_the_folder_is_kept_inside_it(tmp_path):
    clock = _Clock(1000.0)
    rec, _ops = _running(tmp_path, clock=clock)
    clock.at(1010.0)
    rec.note_submission("../../evil", "11" * 32, "a.exe")
    clock.at(1030.0)
    directory = rec.status()["dir"]
    _plant_etl(directory, 4096)
    _plant_pcapng(directory, [(1012.0, b"y")])
    status = rec.stop()
    written = status["submissions"][0]["file"]
    assert os.path.dirname(written) == directory
    assert os.path.basename(written) == "submission-evil-1111111111111111.pcap"


def test_two_submissions_that_would_take_one_file_name_keep_their_own(tmp_path):
    clock = _Clock(1000.0)
    rec, _ops = _running(tmp_path, clock=clock)
    clock.at(1010.0)
    rec.note_submission("a/a/a", "11" * 32, "a.exe")         # both make the same safe name
    clock.at(1020.0)
    rec.note_submission("aaa", "11" * 32, "a.exe")
    clock.at(1030.0)
    directory = rec.status()["dir"]
    _plant_etl(directory, 4096)
    _plant_pcapng(directory, [(1012.0, b"y"), (1025.0, b"z")])
    status = rec.stop()
    first, second = status["submissions"]
    assert os.path.basename(first["file"]) == "submission-aaa-1111111111111111.pcap"
    assert os.path.basename(second["file"]) == "submission-aaa-1111111111111111-2.pcap"
    assert _packets(first["file"]) == [(1012.0, b"y")] and _packets(second["file"]) == [(1025.0, b"z")]


# --- the phases -----------------------------------------------------------------------------------------------------

def test_a_submission_outside_a_recording_is_ignored(tmp_path):
    rec = net_record.Recorder(net_system.FakeSystemOps(), root=str(tmp_path), clock=_Clock(1000.0))
    rec.note_submission("aaa", "11" * 32, "a.exe")          # nothing records: there is nothing to note it on
    assert rec.status()["submissions"] == []
    rec.claim_start()
    rec.note_submission("bbb", "22" * 32, "b.exe")          # the capture has not started yet either
    assert rec.status()["submissions"] == []
    rec.run_start()
    rec.note_submission("ccc", "33" * 32, "c.exe")
    assert [s["id"] for s in rec.status()["submissions"]] == ["ccc"]


def test_a_start_that_fails_leaves_no_recording_and_says_why(tmp_path):
    ops = net_system.FakeSystemOps(fail={"capture_start": net_system.SystemOpsError("pktmon: not elevated")})
    rec = net_record.Recorder(ops, root=str(tmp_path), clock=_Clock(1000.0))
    rec.claim_start()
    with pytest.raises(net_system.SystemOpsError):
        rec.run_start()
    status = rec.status()
    assert status["phase"] == "idle" and status["id"] is None
    assert "not elevated" in status["last_start_error"]
    assert os.listdir(str(tmp_path)) == []                  # the folder of a start that did nothing is not kept
    rec.claim_start()                                       # and a recording can be started again


def test_a_claim_nobody_runs_can_be_given_back(tmp_path):
    rec = net_record.Recorder(net_system.FakeSystemOps(), root=str(tmp_path))
    rec.claim_start()
    assert rec.release_claim() is True
    assert rec.status()["phase"] == "idle"
    assert rec.release_claim() is False                     # nothing to give back
    rec.claim_start()                                       # a claim nobody ran does not keep the recorder busy


def test_a_start_nobody_claimed_is_refused(tmp_path):
    ops = net_system.FakeSystemOps()
    rec = net_record.Recorder(ops, root=str(tmp_path), clock=_Clock(1000.0))
    with pytest.raises(net_record.NoRecording):
        rec.run_start()
    rec.claim_start()
    rec.run_start()
    with pytest.raises(net_record.NoRecording):              # a second one would be a second capture
        rec.run_start()
    assert [c for c in ops.calls if c[0] == "capture_start"] == \
        [("capture_start", os.path.join(rec.status()["dir"], net_record.ETL_NAME), net_record.SIZE_MB)]


def test_a_stop_without_a_recording_is_refused(tmp_path):
    rec = net_record.Recorder(net_system.FakeSystemOps(), root=str(tmp_path))
    with pytest.raises(net_record.NoRecording):
        rec.stop()
    rec.claim_start()
    with pytest.raises(net_record.RecorderBusy):             # it is starting: there is no capture to stop yet
        rec.stop()


def test_a_clock_that_cannot_be_read_at_the_stop_does_not_escape_into_a_route(tmp_path):
    """The clock is the caller's. A stop that raised out of this module would reach a route, and the recording
    would be left running with its capture open."""
    clock = _BreakingClock(1000.0)
    rec, ops = _running(tmp_path, clock=clock)
    clock.at(1010.0)
    rec.note_submission("aaa", "11" * 32, "a.exe")
    clock.break_it()
    status = rec.stop()                                      # no exception out of it
    assert status["phase"] == "idle"
    assert [f["step"] for f in status["cleanup"]["failed"]] == ["stopped"]
    assert status["stopped"] == 1010.0                       # the last moment the recording knows of
    assert status["submissions"][0]["until"] == 1010.0
    assert any("no time of its own" in r for r in status["incomplete"])
    assert ("capture_stop",) in ops.calls                    # and the capture is still given back


def test_a_clock_that_raises_escapes_none_of_the_public_methods(tmp_path):
    """The clock is the caller's, and a route's thread is on the other side of every one of these. None of them may
    hand the caller back an exception of its own clock - and none of them may invent a moment either."""
    clock = _BreakingClock(1000.0)
    clock.break_it()
    ops = net_system.FakeSystemOps(capture_is_running=True)
    rec = net_record.Recorder(ops, root=str(tmp_path), clock=clock)
    assert rec.recover()["at"] is None                       # the recovery: no moment, and no exception
    assert rec.status()["phase"] == "idle"
    status = rec.claim_start()                               # the claim: the machine's clock times the start
    assert status["phase"] == "starting" and status["started"] is not None
    assert rec.run_start()["dir"] is not None
    rec.note_submission("aaa", "11" * 32, "a.exe")           # a submission nobody can time gets no window
    assert rec.status()["submissions"] == []
    assert rec.should_stop() == (False, None)                # and it is never ended on a moment nobody can name
    running = rec.status()
    assert running["elapsed"] is None and running["remaining"] is None      # unknown says None, not a number
    status = rec.stop()
    assert status["phase"] == "idle"
    assert any("the machine's own clock timed the start" in r for r in status["incomplete"])
    assert any("submission aaa" in r and "no window" in r for r in status["incomplete"])
    assert ("capture_stop",) in ops.calls


def test_a_clock_that_answers_nan_is_a_clock_that_could_not_be_read(tmp_path):
    """A clock that answers NaN raises nothing and ``float()`` keeps it, so every reading of it would otherwise be
    a reading that was made - and NaN is the worst value to have believed, because every comparison against it is
    false. The start would be dated NaN, a submission's window would clamp to the recording's own start and
    collapse the window before it with "came nan s after it" for a reason, ``should_stop`` would read it as past
    every cap, and the stop would be dated NaN with nothing saying so. A moment that is not a real finite number
    is no moment, and this module already has a stand-in and a reason for every clock it cannot read."""
    clock = _Clock(float("nan"))
    ops = net_system.FakeSystemOps(capture_is_running=True)
    rec = net_record.Recorder(ops, root=str(tmp_path), clock=clock)
    status = rec.claim_start()
    assert math.isfinite(status["started"])                  # the machine's own clock timed the start instead
    assert rec.run_start()["dir"] is not None
    rec.note_submission("aaa", "11" * 32, "a.exe")           # a submission nobody can time gets no window
    assert rec.status()["submissions"] == []
    assert rec.should_stop() == (False, None)                # and the recording is not ended on one either
    assert rec.should_stop(float("nan")) == (False, None)    # nor on one a caller hands in
    assert rec.should_stop(float("inf")) == (False, None)
    running = rec.status()
    assert running["elapsed"] is None and running["remaining"] is None       # unknown says None, not a number
    status = rec.stop()
    assert status["phase"] == "idle"
    assert math.isfinite(status["stopped"])                  # the last moment the recording knows of
    assert any("the machine's own clock timed the start" in r for r in status["incomplete"])
    assert any("submission aaa" in r and "no window" in r for r in status["incomplete"])
    assert any("no time of its own" in r for r in status["incomplete"])
    # and the stop is a failed step, because the reason for it points its reader at one
    assert [f["step"] for f in status["cleanup"]["failed"]] == ["stopped"]
    assert "no moment of any clock" in status["cleanup"]["failed"][0]["error"]
    assert ("capture_stop",) in ops.calls                    # and the capture is still given back


def test_a_submission_the_clock_timed_as_nan_takes_no_other_windows_seconds(tmp_path):
    """What a believed NaN would do to the recording around it, which is why it is no moment. The row would stay
    where it was put whatever its value (every comparison against it is false), its ``at`` would clamp to the
    recording's own start, and the window before it would be closed there - before its own submission was sent -
    and say "submission bbb came nan s after it" for a reason, while the submission that was timed read as quiet
    and its traffic went into a file named for one nobody could time."""
    clock = _Clock(1000.0)
    rec, _ops = _running(tmp_path, clock=clock)
    clock.at(1010.0)
    rec.note_submission("aaa", "11" * 32, "a.exe")
    clock.at(float("nan"))
    rec.note_submission("bbb", "22" * 32, "b.exe")           # a moment nobody can name is no window
    clock.at(1030.0)
    directory = rec.status()["dir"]
    _plant_etl(directory, 4096)
    _plant_pcapng(directory, [(1012.0, b"of aaa"), (1025.0, b"of aaa too")])
    status = rec.stop()
    row, = status["submissions"]                             # the one that was timed, and only it
    assert row["id"] == "aaa" and (row["at"], row["until"]) == (1008.0, 1030.0)
    assert _packets(row["file"]) == [(1012.0, b"of aaa"), (1025.0, b"of aaa too")]
    assert row["note"] == ""                                 # its window did not collapse
    assert status["incomplete"] == [net_record.SUBMISSION_NOT_TIMED % "bbb"]
    assert not any("nan" in reason for reason in status["incomplete"])


def test_a_recording_can_hold_a_whole_session_and_says_when_it_is_over_its_time(tmp_path):
    assert net_record.CAP_S >= net_session.HARD_CAP_S
    clock = _Clock(1000.0)
    rec, _ops = _running(tmp_path, clock=clock)
    assert rec.should_stop() == (False, None)
    clock.at(1000.0 + net_record.CAP_S - 1.0)
    assert rec.should_stop() == (False, None)
    assert rec.status()["remaining"] == 1.0
    clock.at(1000.0 + net_record.CAP_S)
    over, reason = rec.should_stop()
    assert over is True and str(int(net_record.CAP_S)) in reason
    assert rec.status()["remaining"] == 0.0
    status = rec.stop(reason)
    assert status["reason"] == reason
    assert rec.should_stop() == (False, None)               # nothing runs any more


# --- what a web UI that died left -----------------------------------------------------------------------------------

def test_a_capture_still_running_at_the_web_uis_start_is_stopped(tmp_path):
    ops = net_system.FakeSystemOps(capture_is_running=True)
    rec = net_record.Recorder(ops, root=str(tmp_path), clock=_Clock(1000.0))
    recovery = rec.recover()
    assert ops.calls == [("capture_stop",)]
    assert recovery["ran"] is True and recovery["failed"] == []
    assert [t["step"] for t in recovery["taken_back"]] == ["capture"]
    assert "pktmon" in recovery["taken_back"][0]["what"]
    assert rec.status()["phase"] == "idle" and rec.status()["recovery"]["at"] == 1000.0


def test_a_recovery_with_nothing_left_only_reads(tmp_path):
    ops = net_system.FakeSystemOps()
    rec = net_record.Recorder(ops, root=str(tmp_path))
    recovery = rec.recover()
    assert ops.calls == []
    assert recovery["taken_back"] == [] and recovery["failed"] == []


def test_the_folder_of_a_recording_that_never_stopped_is_named_and_kept(tmp_path):
    _folder(tmp_path, "rec-20261201T120000Z", etl_bytes=2048)
    _folder(tmp_path, "rec-20261201T130000Z", etl_bytes=4096, finished=True)
    rec = net_record.Recorder(net_system.FakeSystemOps(), root=str(tmp_path))
    recovery = rec.recover()
    named = [t["what"] for t in recovery["taken_back"] if t["step"] == "recording"]
    assert len(named) == 1 and "rec-20261201T120000Z" in named[0] and "2048" in named[0]
    assert os.path.isfile(os.path.join(str(tmp_path), "rec-20261201T120000Z", net_record.ETL_NAME))


def test_a_recovery_while_a_recording_runs_is_refused(tmp_path):
    rec, ops = _running(tmp_path)
    with pytest.raises(net_record.RecorderBusy):
        rec.recover()                   # it would stop the capture of the recording that runs
    assert ("capture_stop",) not in ops.calls


def test_a_capture_that_cannot_be_stopped_at_the_web_uis_start_says_so(tmp_path):
    ops = net_system.FakeSystemOps(capture_is_running=True,
                                   fail={"capture_stop": net_system.SystemOpsError("pktmon stop failed (1)")})
    rec = net_record.Recorder(ops, root=str(tmp_path))
    recovery = rec.recover()
    assert [f["step"] for f in recovery["failed"]] == ["capture"]
    assert "pktmon stop failed (1)" in recovery["failed"][0]["error"]
    assert rec.status()["phase"] == "idle"          # and the recorder is not left recovering for good


# --- the space it may take ------------------------------------------------------------------------------------------

def test_only_the_newest_recordings_are_kept(tmp_path):
    for n in range(1, 5):
        _folder(tmp_path, "rec-2026120%dT120000Z" % n, etl_bytes=16, finished=True, mtime=100.0 * n)
    clock = _Clock(1000.0)
    rec, _ops = _running(tmp_path, clock=clock, keep=3)
    clock.at(1030.0)
    rec.stop()
    kept = sorted(f for f in os.listdir(str(tmp_path)) if f.startswith("rec-"))
    assert len(kept) == 3                           # the two newest of the four, and the one just made
    assert "rec-20261203T120000Z" in kept and "rec-20261204T120000Z" in kept


def test_recordings_beyond_the_byte_budget_are_dropped(tmp_path):
    for n in range(1, 4):
        _folder(tmp_path, "rec-2026120%dT120000Z" % n, etl_bytes=100000, finished=True, mtime=100.0 * n)
    clock = _Clock(1000.0)
    rec, _ops = _running(tmp_path, clock=clock, keep=20, budget_bytes=150000)
    clock.at(1030.0)
    rec.stop()
    kept = sorted(f for f in os.listdir(str(tmp_path)) if f.startswith("rec-"))
    # the newest of the three fits beside the new recording; the two older ones do not, and the count kept none out
    assert len(kept) == 2 and "rec-20261203T120000Z" in kept


def test_the_limits_hold_together():
    """The three numbers Measurement 1 of the spec set, in the relations that must hold whatever it measured."""
    # a recording that ended mid-session would cut a detonation in half (the spec's open question)
    assert net_record.CAP_S >= net_session.HARD_CAP_S
    # a recording folder holds an .etl, its conversion and the cuts; a session folder holds a generated capture
    assert net_record.KEEP < net_runner.NETWORK_KEEP
    # the budget covers the newest folder too (``_prune`` charges it first), so one that reached the .etl's own
    # limit would leave no room for a single older one
    assert net_record.BUDGET_BYTES > net_record.SIZE_MB * 1024 * 1024
    assert net_record.LEAD_S > 0
