"""The memory scans of a run: found through its submission instead of an age, and shown on its process in the graph."""

import datetime

from conftest import make_alert, make_sysmon_create
from test_process_instances import _with_sysmon
from test_run_trees import AGENT, SAMPLE, S, SUBMITTED, _saved_run, _submission, _ts

SHA = "ab" * 32
AETHER = {"tool": "Aether", "summary": {}, "report": {"findings": []}, "evidence": {"label": "MALICIOUS", "score": 72}}


def _put_at(tdc, monkeypatch, epoch, tool, value, pid, sha256):
    with monkeypatch.context() as m:
        m.setattr(tdc.time, "time", lambda: epoch)
        tdc._beacon_results_cache.put(tool, value, pid=pid, sha256=sha256)


def _offline(tdc, monkeypatch):
    monkeypatch.setattr(tdc, "_fetch_many", lambda specs: {})
    monkeypatch.setattr(tdc, "_litterbox_online", lambda: False)
    monkeypatch.setattr(tdc, "_is_fibratus_running", lambda: False)
    monkeypatch.setattr(tdc, "_is_rustinel_running", lambda: False)
    monkeypatch.setattr(tdc, "_network_beaconing_for_pid", lambda pid: {"available": False})


def _local(epoch):
    """A submission timestamp: naive local time, as _record_submission writes it."""
    return datetime.datetime.fromtimestamp(epoch).isoformat()


def test_memory_of_an_old_run_is_found_through_its_submission(tdc, client, monkeypatch):
    _offline(tdc, monkeypatch)
    stored = datetime.datetime.now().timestamp() - 3 * 24 * 3600
    _put_at(tdc, monkeypatch, stored, "aether", AETHER, 4072, SHA)

    monkeypatch.setattr(tdc, "_load_submissions", lambda: [_submission(timestamp=_local(stored - 120))])
    d = client.get(f"/api/detonation/results?sha256={SHA}&pid=4072").get_json()
    assert d["aether"]["evidence"]["score"] == 72

    monkeypatch.setattr(tdc, "_load_submissions", lambda: [])
    d = client.get(f"/api/detonation/results?sha256={SHA}&pid=4072").get_json()
    assert "aether" not in d, "without its submission the result of a run three days ago is past the 6 h"


def test_memory_of_a_later_run_is_not_shown_for_the_earlier(tdc, client, monkeypatch):
    now = datetime.datetime.now().timestamp()
    first = _submission(id="first", timestamp=_local(now - 3600))
    second = _submission(id="second", timestamp=_local(now - 600))
    monkeypatch.setattr(tdc, "_load_submissions", lambda: [second, first])
    _put_at(tdc, monkeypatch, now - 300, "aether", AETHER, 4072, SHA)

    earlier = client.get("/api/detonation/memory?submission=first")
    assert earlier.status_code == 200
    assert earlier.get_json() == {"submission": "first"}
    later = client.get("/api/detonation/memory?submission=second").get_json()
    assert later["submission"] == "second" and later["aether"]["evidence"]["score"] == 72
    assert client.get("/api/detonation/memory?submission=nosuch").status_code == 404


def test_the_results_of_a_named_submission_are_that_runs(tdc, client, monkeypatch):
    """Full results of the earlier of two runs of the same file as the same PID: its memory window, its alerts and
    its verdict, not those of the newest run."""
    _offline(tdc, monkeypatch)
    now = datetime.datetime.now().timestamp()
    first = _submission(id="first", timestamp=_local(now - 3600))
    second = _submission(id="second", timestamp=_local(now - 600))
    subs = [second, first]
    monkeypatch.setattr(tdc, "_load_submissions", lambda: [dict(s) for s in subs])
    kept = {}
    monkeypatch.setattr(tdc, "_save_submissions", lambda new: kept.update({s["id"]: s.get("verdict") for s in new}))
    _put_at(tdc, monkeypatch, now - 300, "aether", AETHER, 4072, SHA)
    with tdc.store_lock:
        tdc.events_store["alerts"] = [
            dict(make_alert(1, 4072, _local(now - 3500), r"C:\x\sample.exe"), timestamp=_local(now - 3500)),
            dict(make_alert(2, 4072, _local(now - 500), r"C:\x\sample.exe"), timestamp=_local(now - 500)),
        ]

    earlier = client.get(f"/api/detonation/results?sha256={SHA}&pid=4072&submission=first").get_json()
    assert "aether" not in earlier, "the later run's scan is not the earlier run's"
    assert [a["id"] for a in earlier["fibratus_alerts"]] == [tdc.events_store["alerts"][0]["id"]]
    assert kept["first"] and kept["second"] is None, "the verdict is kept on the run it was computed for"

    newest = client.get(f"/api/detonation/results?sha256={SHA}&pid=4072").get_json()
    assert newest["aether"]["evidence"]["score"] == 72
    assert [a["id"] for a in newest["fibratus_alerts"]] == [tdc.events_store["alerts"][1]["id"]]

    other = client.get(f"/api/detonation/results?sha256={'cd' * 32}&pid=4072&submission=first").get_json()
    assert "aether" not in other, "a submission of another file is not taken"


def test_the_run_window_ends_at_the_next_run_of_the_same_file_as_the_same_pid(tdc):
    first = _submission(id="first", timestamp=_local(S))
    other_pid = _submission(id="other_pid", timestamp=_local(S + 100), agent_pid=5000)
    other_file = _submission(id="other_file", timestamp=_local(S + 200), sha256="cd" * 32)
    second = _submission(id="second", timestamp=_local(S + 900))
    third = _submission(id="third", timestamp=_local(S + 1800))
    subs = [third, second, other_file, other_pid, first]
    assert tdc._run_window(subs, first) == (S, S + 900)
    assert tdc._run_window(subs, third) == (S + 1800, None)


def test_a_graph_node_knows_its_run(tdc, client, monkeypatch):
    rascal = r"C:\Users\Public\Downloads\rascal-windows-amd64.exe"
    sub_rascal = _submission(id="rascal", timestamp=_local(S + 7200), agent_pid=6100, sha256="cd" * 32,
                             filename="rascal-windows-amd64.exe")
    monkeypatch.setattr(tdc, "_load_submissions", lambda: [sub_rascal, _submission()])
    hashed = "SHA256=" + SHA.upper()
    _with_sysmon(tdc, monkeypatch, [
        dict(make_sysmon_create(4072, _ts(1), SAMPLE, 2964, AGENT), hashes=hashed),
        dict(make_sysmon_create(4100, _ts(10), SAMPLE, 4072, SAMPLE), hashes=hashed),     # another PID
        dict(make_sysmon_create(4072, _ts(660), SAMPLE, 2964, AGENT), hashes=hashed),     # 11 min after
    ])
    tdc._store_alerts([make_alert(1, 6100, _ts(7230), rascal)])       # alert only: no hashes, 30 s after its run

    sample = client.get("/api/process-graph", query_string={"pid": "4072", "at": _ts(2)}).get_json()
    root = sample["processes"][sample["root_pid"]]
    assert root["run"] == {"submission_id": "sub1", "submitted_at": SUBMITTED.isoformat(), "filename": "sample.exe",
                           "sha256": SHA, "agent_pid": 4072}
    child = next(p for p in sample["processes"].values() if p["pid"] == "4100")
    assert child["run"] is None

    late = client.get("/api/process-graph", query_string={"pid": "4072", "at": _ts(700)}).get_json()
    assert late["processes"][late["root_pid"]]["run"] is None

    alert_only = client.get("/api/process-graph?pid=6100").get_json()
    node = alert_only["processes"][alert_only["root_pid"]]
    assert node["source"] == "alert" and node["run"]["submission_id"] == "rascal"


def test_the_run_rule_wants_the_file_and_the_window(tdc):
    sub = _submission()
    node = {"pid": "4072", "started": _ts(1), "image": SAMPLE, "hashes": "SHA256=" + SHA}
    assert tdc._run_of(node, [sub])["submission_id"] == "sub1"
    assert tdc._run_of(dict(node, started=_ts(-61)), [sub]) is None
    assert tdc._run_of(dict(node, started=_ts(-59)), [sub]) is not None
    assert tdc._run_of(dict(node, hashes="SHA256=" + "cd" * 32), [sub]) is None, "another file under the same name"
    assert tdc._run_of(dict(node, hashes="", image=r"C:\x\other.exe"), [sub]) is None
    assert tdc._run_of(dict(node, hashes="", started=None, first_seen=_ts(30)), [sub]) is not None
    assert tdc._run_of(node, [_submission(agent_pid=None)]) is None


def test_the_run_of_a_late_stamped_submission_starts_with_its_agent(tdc):
    late = _submission(timestamp=_local(S + 301), agent_started_at=_local(S))
    node = {"pid": "4072", "started": _ts(1), "image": SAMPLE, "hashes": "SHA256=" + SHA}
    assert tdc._run_of(node, [late])["submission_id"] == "sub1"
    del late["agent_started_at"]
    assert tdc._run_of(node, [late]) is None


def test_the_run_window_starts_and_ends_with_the_agent_starts(tdc):
    first = _submission(id="first", timestamp=_local(S + 300), agent_started_at=_local(S))
    second = _submission(id="second", timestamp=_local(S + 1200), agent_started_at=_local(S + 900))
    old = _submission(id="old", timestamp=_local(S - 3600))
    subs = [second, first, old]
    assert tdc._run_window(subs, first) == (S, S + 900)
    assert tdc._run_window(subs, old) == (S - 3600, S)


def test_a_saved_run_marks_its_sample_with_its_run(tdc, client):
    record = _saved_run(tdc, [make_sysmon_create(4072, _ts(1), SAMPLE, 2964, AGENT)])
    key = tdc._run_root_key(tdc._run_process_map(record), record)
    d = client.get(f"/api/process-graph?run=sub1&pid={key}").get_json()
    assert d["processes"][key]["run"] == {"submission_id": "sub1", "submitted_at": SUBMITTED.isoformat(),
                                          "filename": "sample.exe", "sha256": SHA, "agent_pid": 4072}
