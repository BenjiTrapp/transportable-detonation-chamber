"""Saved run trees: the Sysmon events of a detonated sample's process tree, kept per submission."""

import datetime
import json
import os

from conftest import ROOT, make_alert, make_sysmon_create

import run_trees


T0 = "2026-12-14T08:00:00+00:00"


def _at(seconds):
    import datetime
    return (datetime.datetime.fromisoformat(T0) + datetime.timedelta(seconds=seconds)).isoformat()


def _record(i):
    sub = {"id": f"sub{i}", "sha256": f"{i:064x}", "filename": f"sample{i}.exe", "agent_pid": 4072,
           "timestamp": _at(i * 60)}
    return run_trees.new_record(sub, now=0)


def _tree(tdc, events):
    return run_trees.tree_events(events, "4072", tdc._process_map_from, instances_from=tdc._PidInstances)


def _sample():
    return make_sysmon_create(4072, T0, r"C:\Users\Public\sample.exe", 2964, r"C:\DetonatorAgent\DetonatorAgent.exe")


def test_store_round_trip_and_limit(tmp_path):
    store = run_trees.RunTreeStore(str(tmp_path), limit=2)
    for i in range(3):
        store.save(_record(i))
    assert [r["submission_id"] for r in store.all()] == ["sub2", "sub1"]
    assert store.load("sub1")["filename"] == "sample1.exe"
    assert store.load("sub0") is None
    assert not os.path.exists(tmp_path / "sub0.json")
    assert [n for n in os.listdir(tmp_path) if n.endswith(".tmp")] == []
    assert [r["submission_id"] for r in store.watching()] == ["sub2", "sub1"]


def test_new_record_has_the_fields_of_the_design():
    rec = _record(1)
    assert rec == {"submission_id": "sub1", "sha256": f"{1:064x}", "filename": "sample1.exe", "agent_pid": 4072,
                   "started_at": _at(60), "state": "watching", "ended_reason": None, "last_read": None,
                   "quiet_since": None, "ancestors": [], "events": [], "alerts": {}}


def test_merge_drops_duplicates_by_record_id():
    rec = _record(1)
    events = [dict(make_sysmon_create(4072, T0, r"C:\x\sample.exe", 2964), record_id=10),
              {"event_id": 3, "pid": "4072", "timestamp": _at(1), "record_id": 11},
              {"event_id": 11, "pid": "4072", "timestamp": _at(2), "record_id": 12}]
    assert run_trees.merge_events(rec, [dict(e) for e in events]) == 3
    assert run_trees.merge_events(rec, [dict(e) for e in events]) == 0
    assert len(rec["events"]) == 3


def test_merge_without_record_id_compares_the_event():
    rec = _record(1)
    ev = {"event_id": 3, "pid": "4072", "timestamp": _at(1), "image": r"C:\x\sample.exe", "record_id": None}
    assert run_trees.merge_events(rec, [dict(ev), dict(ev)]) == 1
    assert run_trees.merge_events(rec, [dict(ev, timestamp=_at(2))]) == 1
    assert len(rec["events"]) == 2


def test_tree_keeps_children_and_their_activity(tdc):
    events = [
        _sample(),
        make_sysmon_create(5000, _at(2), r"C:\Windows\System32\cmd.exe", 4072, r"C:\Users\Public\sample.exe"),
        {"event_id": 3, "pid": "5000", "timestamp": _at(3), "dst_ip": "10.0.0.1", "dst_port": "443"},
        {"event_id": 11, "pid": "4072", "timestamp": _at(4), "target": r"C:\Users\Public\drop.txt"},
        make_sysmon_create(6000, _at(-3600), r"C:\Windows\System32\svchost.exe", 600),
        {"event_id": 3, "pid": "6000", "timestamp": _at(5), "dst_ip": "10.9.9.9", "dst_port": "53"},
    ]
    kept = {(e["event_id"], e["pid"]) for e in _tree(tdc, events)}
    assert kept == {(1, "4072"), (1, "5000"), (3, "5000"), (11, "4072")}


def test_a_later_holder_of_a_tree_pid_is_not_saved(tdc):
    events = [
        _sample(),
        make_sysmon_create(5000, _at(2), r"C:\Windows\System32\cmd.exe", 4072, r"C:\Users\Public\sample.exe"),
        {"event_id": 5, "pid": "5000", "timestamp": _at(10), "image": r"C:\Windows\System32\cmd.exe"},
        make_sysmon_create(5000, _at(600), r"C:\Windows\System32\notepad.exe", 700, r"C:\Windows\explorer.exe"),
        {"event_id": 3, "pid": "5000", "timestamp": _at(605), "dst_ip": "10.0.0.2", "dst_port": "80"},
    ]
    kept = _tree(tdc, events)
    assert [(e["event_id"], e["pid"], e["timestamp"]) for e in kept] == [
        (1, "4072", T0), (1, "5000", _at(2)), (5, "5000", _at(10))]


def test_an_injection_into_an_outside_process_is_kept(tdc):
    events = [
        _sample(),
        make_sysmon_create(900, _at(-86400), r"C:\Windows\explorer.exe", 600),
        {"event_id": 8, "pid": "4072", "timestamp": _at(5), "source_pid": "4072", "target_pid": "900",
         "target_image": r"C:\Windows\explorer.exe"},
        {"event_id": 3, "pid": "900", "timestamp": _at(6), "dst_ip": "10.0.0.3", "dst_port": "443"},
    ]
    kept = {(e["event_id"], e["pid"]) for e in _tree(tdc, events)}
    assert kept == {(1, "4072"), (8, "4072")}


def test_an_unknown_root_keeps_nothing(tdc):
    assert run_trees.tree_events([_sample()], "9999", tdc._process_map_from, instances_from=tdc._PidInstances) == []


def test_an_id_that_is_not_a_file_name_is_not_loaded(tmp_path):
    store = run_trees.RunTreeStore(str(tmp_path / "runs"))
    assert store.load("../submissions") is None
    assert store.mtime_ns("../submissions") is None and store.mtime_ns("nosuch") is None
    assert store.all() == []


def test_the_run_results_are_ignored_and_deployed():
    gitignore = open(os.path.join(ROOT, ".gitignore"), encoding="utf-8").read().splitlines()
    assert "webui/run_results/" in gitignore
    utm = open(os.path.join(ROOT, "scripts", "deploy-utm.py"), encoding="utf-8").read()
    make = open(os.path.join(ROOT, "Makefile"), encoding="utf-8").read()
    ps1 = open(os.path.join(ROOT, "make.ps1"), encoding="utf-8").read()
    places = {
        "Makefile deploy": make[make.index("\ndeploy:"):make.index("\n.PHONY: deploy-app")],
        "Makefile deploy-app": make[make.index("\ndeploy-app:"):make.index("\n.PHONY: restart")],
        "make.ps1 deploy": ps1[ps1.index("'deploy' {"):ps1.index("'deploy-app' {")],
        "make.ps1 deploy-app": ps1[ps1.index("'deploy-app' {"):ps1.index("'restart' {")],
    }
    for module in ("run_trees.py", "win_procs.py", "ppl_kd.py", "ppl_helper.py"):
        assert f'"webui/{module}": r"C:\\DetonationChamberUI\\{module}"' in utm, module
        for where, text in places.items():
            wanted = (f"vagrant upload webui/{module} C:\\\\DetonationChamberUI\\\\{module}"
                      if where.startswith("Makefile")
                      else f"'webui\\{module}' -Destination 'C:\\DetonationChamberUI\\{module}'")
            assert wanted in text, (module, where)


# --- the watcher ---------------------------------------------------------------------------------

SUBMITTED = datetime.datetime(2026, 12, 14, 9, 0, 0)          # naive local, as _record_submission writes it
S = SUBMITTED.timestamp()
SAMPLE = r"C:\Users\Public\sample.exe"
AGENT = r"C:\DetonatorAgent\DetonatorAgent.exe"


def _ts(seconds):
    """A Sysmon timestamp `seconds` after the submission (local time with its offset, as _read_sysmon_events)."""
    return datetime.datetime.fromtimestamp(S + seconds).astimezone().isoformat()


def _ev(record_id, event):
    return dict(event, record_id=record_id)


def _submission(**extra):
    return dict({"id": "sub1", "timestamp": SUBMITTED.isoformat(), "agent_pid": 4072, "sha256": "ab" * 32,
                 "filename": "sample.exe"}, **extra)


def _watch_record():
    return run_trees.new_record(_submission(), S)


def _reader(run_events, creates=()):
    """A fake _read_sysmon_events: the ProcessCreate read of the ancestors gets `creates`, every other read
    `run_events`; `calls` holds the arguments of each read."""
    calls = []

    def read(**kw):
        calls.append(kw)
        return [dict(e) for e in (creates if kw.get("event_ids") == [1] else run_events)]
    read.calls = calls
    return read


def _agent():
    return _ev(1, make_sysmon_create(2964, _ts(-86400), AGENT, 700, r"C:\Windows\explorer.exe"))


def _sample_run():
    return _ev(10, make_sysmon_create(4072, _ts(1), SAMPLE, 2964, AGENT))


def _child():
    return _ev(11, make_sysmon_create(5000, _ts(3), r"C:\Windows\System32\cmd.exe", 4072, SAMPLE))


def test_a_step_saves_the_tree_and_its_alerts(tdc):
    run = [_sample_run(), _child(),
           _ev(12, {"event_id": 3, "pid": "5000", "timestamp": _ts(4), "dst_ip": "10.0.0.1", "dst_port": "443"}),
           _ev(13, {"event_id": 3, "pid": "6000", "timestamp": _ts(5), "dst_ip": "10.9.9.9", "dst_port": "53"})]
    tdc._store_alerts([make_alert(1, 4072, _ts(5), SAMPLE, ppid=2964, parent_name="DetonatorAgent.exe",
                                  detonated=True)])
    read = _reader(run, creates=[_agent(), _sample_run()])
    record = tdc._run_tree_step(_watch_record(), S + 10, read=read, alive=lambda *a: True)

    assert record["state"] == "watching"
    assert sorted((e["event_id"], e["pid"]) for e in record["events"]) == [(1, "4072"), (1, "5000"), (3, "5000")]
    assert [e["pid"] for e in record["ancestors"]] == ["2964"]
    saved = record["alerts"]["4072"]
    assert saved["detonated"] is True
    assert saved["alerts"] == [{"severity": "high", "rule_name": "rule 1", "engine": "sigma", "timestamp": _ts(5)}]
    assert set(record["alerts"]) == {"4072"}
    first = read.calls[0]
    assert {k: v for k, v in first.items() if k != "since"} == {
        "max_events": 5000, "event_ids": list(run_trees.RUN_EIDS), "newest_first": False}
    assert tdc._to_epoch(first["since"]) == S - 60
    assert read.calls[1] == {"max_events": 20, "event_ids": [1], "pid": 2964,
                             "until": tdc._to_epoch(_sample_run()["timestamp"]) + 1}, "the parent is asked by its PID"
    # the saved alerts are what the process map takes as its alert tree
    procs = tdc._process_map_from(record["ancestors"] + record["events"], alert_procs=record["alerts"])
    assert procs["4072"]["detonated"] is True and procs["4072"]["alerts_count"] == 1
    assert procs["4072"]["severity"] == "high"


def test_the_ancestors_are_walked_up_by_their_pids_however_old(tdc):
    """The agent started at boot, weeks before: its start is not among the newest ProcessCreate events. The chain is
    read parent by parent (its PID, before the child started), so it reaches back to explorer.exe; a later holder of
    a parent's PID (started after the child) and one running another program are not taken."""
    explorer = _ev(2, make_sysmon_create(700, _ts(-30 * 86400 - 60), r"C:\Windows\explorer.exe", 650,
                                         r"C:\Windows\System32\userinit.exe"))
    agent = _ev(1, make_sysmon_create(2964, _ts(-30 * 86400), AGENT, 700, r"C:\Windows\explorer.exe"))
    later_2964 = _ev(3, make_sysmon_create(2964, _ts(30), r"C:\x\other.exe", 1))
    wrong_700 = _ev(4, make_sysmon_create(700, _ts(-40 * 86400), r"C:\x\notexplorer.exe", 1))
    creates = [explorer, agent, later_2964, wrong_700]
    calls = []

    def read(**kw):
        calls.append(kw)
        if kw.get("event_ids") != [1]:
            return [dict(e) for e in [_sample_run(), _child()]]
        if kw.get("pid") is None:
            return []                                   # the newest starts: neither the agent nor explorer
        until = tdc._to_epoch(kw.get("until")) if kw.get("until") is not None else None
        return [dict(e) for e in creates if str(e["pid"]) == str(kw["pid"])
                and (until is None or tdc._to_epoch(e["timestamp"]) < until)]

    record = tdc._run_tree_step(_watch_record(), S + 10, read=read, alive=lambda *a: True)
    assert [(e["pid"], e["image"]) for e in record["ancestors"]] == [("2964", AGENT), ("700", r"C:\Windows\explorer.exe")]
    assert all(c.get("pid") is not None for c in calls if c.get("event_ids") == [1]), "the ancestors are asked by PID"
    procs = tdc._process_map_from(record["ancestors"] + record["events"], alert_procs={})
    root = tdc._run_root_key(procs, record)
    assert procs[procs[procs[root]["parent_key"]]["parent_key"]]["name"] == "explorer.exe"


def test_the_next_step_reads_from_the_last_one_and_keeps_its_events(tdc):
    record = tdc._run_tree_step(_watch_record(), S + 10, read=_reader([_sample_run(), _child()]),
                                alive=lambda *a: True)
    later = _ev(20, {"event_id": 11, "pid": "5000", "timestamp": _ts(35), "target": r"C:\Users\Public\x.txt"})
    read = _reader([_child(), later])
    record = tdc._run_tree_step(record, S + 40, read=read, alive=lambda *a: True)
    assert tdc._to_epoch(read.calls[0]["since"]) == S + 10 - 60
    assert [c["event_ids"] for c in read.calls] == [list(run_trees.RUN_EIDS)]       # the ancestors are read once
    assert sorted(e["record_id"] for e in record["events"]) == [10, 11, 20]


def test_the_sample_is_the_agent_pid_started_with_its_submission(tdc):
    hashed = _ev(10, dict(make_sysmon_create(4072, _ts(1), SAMPLE, 2964, AGENT), hashes="SHA256=" + "CD" * 32))
    old = _ev(9, make_sysmon_create(4072, _ts(-3600), SAMPLE, 2964, AGENT))
    record = tdc._run_tree_step(_watch_record(), S + 10, read=_reader([old, hashed]), alive=lambda *a: True)
    assert record["events"] == [] and record["state"] == "watching"
    same = _ev(10, dict(make_sysmon_create(4072, _ts(1), SAMPLE, 2964, AGENT), hashes="SHA256=" + "AB" * 32))
    record = tdc._run_tree_step(record, S + 40, read=_reader([same]), alive=lambda *a: True)
    assert [e["record_id"] for e in record["events"]] == [10]


def test_a_sample_not_seen_yet_keeps_the_watch_open(tdc):
    record = tdc._run_tree_step(_watch_record(), S + 100, read=_reader([]), alive=lambda *a: False)
    record = tdc._run_tree_step(record, S + 200, read=_reader([]), alive=lambda *a: False)
    assert record["state"] == "watching"
    record = tdc._run_tree_step(record, S + 300, read=_reader([_sample_run()]), alive=lambda *a: True)
    assert [e["pid"] for e in record["events"]] == ["4072"]


def test_the_watch_ends_when_the_tree_is_dead_and_quiet(tdc):
    read = _reader([_sample_run(), _child()])
    record = tdc._run_tree_step(_watch_record(), S + 10, read=read, alive=lambda *a: False)
    assert record["state"] == "watching"
    record = tdc._run_tree_step(record, S + 40, read=read, alive=lambda *a: False)
    assert record["state"] == "watching"
    record = tdc._run_tree_step(record, S + 71, read=read, alive=lambda *a: False)
    assert (record["state"], record["ended_reason"]) == ("done", "exited")


def test_a_tree_process_that_may_live_keeps_the_watch_open(tdc):
    read = _reader([_sample_run(), _child()])
    asked = []
    record = tdc._run_tree_step(_watch_record(), S + 10, read=read, alive=lambda *a: False)
    record = tdc._run_tree_step(record, S + 71, read=read,
                                alive=lambda pid, started: asked.append((pid, started)) or None)
    assert record["state"] == "watching"
    assert asked[0] in {(4072, tdc._to_epoch(_ts(1))), (5000, tdc._to_epoch(_ts(3)))}


def test_the_watch_ends_after_30_minutes(tdc):
    record = tdc._run_tree_step(_watch_record(), S + 1801, read=_reader([_sample_run()]), alive=lambda *a: True)
    assert (record["state"], record["ended_reason"]) == ("done", "timeout")
    assert [e["pid"] for e in record["events"]] == ["4072"]                     # the last read is still kept


def test_a_failed_read_marks_the_run_failed(tdc):
    read = _reader([{"error": "Sysmon event query timed out"}])
    record = tdc._run_tree_step(_watch_record(), S + 10, read=read, alive=lambda *a: True)
    assert record["state"] == "failed" and "timed out" in record["ended_reason"]


def test_a_pass_that_no_longer_sees_an_alert_process_keeps_its_alerts(tdc):
    read = _reader([_sample_run(), _child()])
    tdc._store_alerts([make_alert(1, 4072, _ts(5), SAMPLE, ppid=2964, parent_name="DetonatorAgent.exe",
                                  detonated=True)])
    record = tdc._run_tree_step(_watch_record(), S + 10, read=read, alive=lambda *a: True)
    with tdc.store_lock:
        tdc.events_store["processes"] = {}               # a restart, before the alerts are loaded again
    record = tdc._run_tree_step(record, S + 40, read=read, alive=lambda *a: True)
    assert record["alerts"]["4072"]["detonated"] is True
    assert [a["rule_name"] for a in record["alerts"]["4072"]["alerts"]] == ["rule 1"]


def test_a_full_read_is_continued_from_its_newest_event(tdc):
    full = [_sample_run()] + [
        _ev(100 + i, {"event_id": 11, "pid": "4072", "timestamp": _ts(2 + i * 0.02), "target": rf"C:\x\{i}.txt"})
        for i in range(tdc._RUN_TREE_READ_MAX - 1)]
    newest = tdc._to_epoch(full[-1]["timestamp"])
    record = tdc._run_tree_step(_watch_record(), S + 300, read=_reader(full), alive=lambda *a: False)
    assert tdc._to_epoch(record["last_read"]) == newest
    assert record["state"] == "watching"
    read = _reader([])
    tdc._run_tree_step(record, S + 330, read=read, alive=lambda *a: False)
    assert tdc._to_epoch(read.calls[0]["since"]) == newest - 60


def test_a_failed_watch_is_in_the_log(tdc, capsys):
    tdc._run_tree_step(_watch_record(), S + 10, read=_reader([{"error": "Sysmon event query timed out"}]),
                       alive=lambda *a: True)
    assert "[runs] the watch of submission sub1 failed: Sysmon event query timed out" in capsys.readouterr().out

    def read(**kw):
        raise RuntimeError("the event log is gone")
    tdc._run_tree_step(_watch_record(), S + 10, read=read, alive=lambda *a: True)
    assert "[runs] the watch of submission sub1 failed: the event log is gone" in capsys.readouterr().out


def test_a_watch_whose_record_cannot_be_read_ends_in_the_log(tdc, monkeypatch, capsys):
    def broken(submission_id):
        raise OSError("the disk is gone")
    monkeypatch.setattr(tdc._run_trees, "load", broken)
    tdc._run_tree_watch("sub1")
    assert "[runs] could not load the run of sub1: the disk is gone" in capsys.readouterr().out


def test_a_failing_step_marks_the_run_failed(tdc):
    def read(**kw):
        raise RuntimeError("the event log is gone")
    record = tdc._run_tree_step(_watch_record(), S + 10, read=read, alive=lambda *a: True)
    assert (record["state"], record["ended_reason"]) == ("failed", "the event log is gone")


def test_a_later_holder_of_a_tree_pid_read_later_is_not_saved(tdc):
    record = tdc._run_tree_step(_watch_record(), S + 10, read=_reader([_sample_run(), _child()]),
                                alive=lambda *a: True)
    holder = _ev(30, make_sysmon_create(5000, _ts(30), r"C:\Windows\System32\notepad.exe", 700,
                                        r"C:\Windows\explorer.exe"))
    record = tdc._run_tree_step(record, S + 40, read=_reader([holder]), alive=lambda *a: True)
    # two reads on, the holder's ProcessCreate is out of the read window, its connection is not
    net = _ev(31, {"event_id": 3, "pid": "5000", "timestamp": _ts(200), "dst_ip": "10.0.0.2", "dst_port": "80"})
    record = tdc._run_tree_step(record, S + 210, read=_reader([net]), alive=lambda *a: True)
    assert sorted(e["record_id"] for e in record["events"]) == [10, 11]


class _Threads:
    """threading.Thread, counted: `started` holds the (target, args) of every thread started, none of them runs."""

    def __init__(self):
        self.started = []
        outer = self

        class Thread:
            def __init__(self, target=None, args=(), daemon=None, **kw):
                self.target, self.args = target, args

            def start(self):
                outer.started.append((self.target, self.args))
        self.Thread = Thread

    def watches(self, tdc):
        return [args for target, args in self.started if target is tdc._run_tree_watch]


def test_resume_closes_a_watch_past_its_deadline(tdc, monkeypatch):
    threads = _Threads()
    monkeypatch.setattr(tdc.threading, "Thread", threads.Thread)
    tdc._run_trees.save(_watch_record())
    tdc._run_trees_resume(now=S + 1900)
    assert threads.watches(tdc) == []
    record = tdc._run_trees.load("sub1")
    assert (record["state"], record["ended_reason"]) == ("done", "restart")


def test_resume_continues_a_running_watch(tdc, monkeypatch):
    threads = _Threads()
    monkeypatch.setattr(tdc.threading, "Thread", threads.Thread)
    tdc._run_trees.save(_watch_record())
    done = run_trees.new_record(_submission(id="sub0"), S)
    done.update(state="done", ended_reason="exited")
    tdc._run_trees.save(done)
    tdc._run_trees_resume(now=S + 100)
    assert threads.watches(tdc) == [("sub1",)]
    assert tdc._run_trees.load("sub1")["state"] == "watching"
    assert tdc._run_trees.load("sub0")["ended_reason"] == "exited"


def test_the_watch_saves_after_every_step_until_it_ends(tdc, monkeypatch):
    tdc._run_trees.save(_watch_record())
    monkeypatch.setattr(tdc, "_RUN_TREE_INTERVAL", 0)
    steps = []

    def step(record, now):
        steps.append(now)
        record = dict(record, events=record["events"] + [{"event_id": 1, "record_id": len(steps)}])
        if len(steps) == 2:
            record.update(state="done", ended_reason="exited")
        assert tdc._run_trees.load("sub1")["events"] == record["events"][:-1]
        return record
    monkeypatch.setattr(tdc, "_run_tree_step", step)
    tdc._run_tree_watch("sub1")
    assert len(steps) == 2
    saved = tdc._run_trees.load("sub1")
    assert saved["state"] == "done" and len(saved["events"]) == 2


class _Agent:
    ok, status_code, text = True, 200, ""

    def __init__(self, data):
        self.data = data

    def json(self):
        return self.data


def _submit(tdc, monkeypatch, agent_data):
    threads = _Threads()
    monkeypatch.setattr(tdc.threading, "Thread", threads.Thread)
    monkeypatch.setattr(tdc, "_is_sysmon_running", lambda: True)
    monkeypatch.setattr(tdc.requests, "post", lambda url, **kw: _Agent(agent_data))
    monkeypatch.setattr(tdc, "_exit_capture_arm", lambda name: (False, "not in the test"))
    monkeypatch.setattr(tdc, "_add_hash_to_ioc", lambda *a, **kw: {"status": "test"})
    monkeypatch.setattr(tdc, "_run_memory_scans_async", lambda *a: None)
    results, status = tdc._submit_run({}, "agent", "sample.exe", b"MZ", "ab" * 32, None, {})
    assert status == 200
    return threads.watches(tdc)


def test_submit_starts_a_watch_only_with_an_agent_pid(tdc, monkeypatch):
    started = _submit(tdc, monkeypatch, {"pid": 4072, "status": "ok"})
    assert len(started) == 1
    record = tdc._run_trees.load(started[0][0])
    assert record["agent_pid"] == 4072 and record["state"] == "watching" and record["sha256"] == "ab" * 32
    assert _submit(tdc, monkeypatch, {"status": "ok"}) == []


def _late_submission(**extra):
    """A submission stamped after LitterBox finished, 5 min after its agent started the sample (at S + 1)."""
    return _submission(timestamp=(SUBMITTED + datetime.timedelta(seconds=301)).isoformat(),
                       agent_started_at=SUBMITTED.isoformat(), **extra)


def test_the_run_starts_when_the_agent_started_the_sample(tdc):
    record = run_trees.new_record(_late_submission(), S + 301)
    assert record["started_at"] == SUBMITTED.isoformat()
    read = _reader([_sample_run(), _child()])
    record = tdc._run_tree_step(record, S + 310, read=read, alive=lambda *a: True)
    assert tdc._to_epoch(read.calls[0]["since"]) == S - 60
    assert sorted(e["record_id"] for e in record["events"]) == [10, 11]
    tdc._run_trees.save(record)
    assert tdc._saved_sample_run("sub1", "ab" * 32)[:2] == ("sub1", "4072")


def test_a_submission_without_its_agent_start_keeps_its_timestamp(tdc):
    late = _late_submission()
    del late["agent_started_at"]
    record = run_trees.new_record(late, S + 301)
    assert record["started_at"] == late["timestamp"]
    record = tdc._run_tree_step(record, S + 310, read=_reader([_sample_run(), _child()]), alive=lambda *a: True)
    assert record["events"] == []


def test_submit_records_when_the_agent_started_the_sample(tdc, monkeypatch):
    threads = _Threads()
    monkeypatch.setattr(tdc.threading, "Thread", threads.Thread)
    monkeypatch.setattr(tdc, "_is_sysmon_running", lambda: True)
    monkeypatch.setattr(tdc, "_exit_capture_arm", lambda name: (False, "not in the test"))
    monkeypatch.setattr(tdc, "_add_hash_to_ioc", lambda *a, **kw: {"status": "test"})
    monkeypatch.setattr(tdc, "_run_memory_scans_async", lambda *a: None)
    litterbox_at = []

    class _Down:
        ok, status_code, text = False, 503, "down"

    def post(url, **kw):
        if url.endswith("/api/execute/exec"):
            return _Agent({"pid": 4072})
        litterbox_at.append(datetime.datetime.now())
        return _Down()
    monkeypatch.setattr(tdc.requests, "post", post)
    tdc._submit_run({}, "both", "sample.exe", b"MZ", "ab" * 32, None, {})
    with open(tdc.SUBMISSIONS_FILE, encoding="utf-8") as f:
        entry = json.load(f)[0]
    started = datetime.datetime.fromisoformat(entry["agent_started_at"])
    assert started <= litterbox_at[0] and started.tzinfo is None
    assert tdc._run_trees.load(entry["id"])["started_at"] == entry["agent_started_at"]

    monkeypatch.setattr(tdc.requests, "post", lambda url, **kw: _Agent({"status": "ok"}))
    tdc._submit_run({}, "agent", "sample.exe", b"MZ", "ab" * 32, None, {})
    with open(tdc.SUBMISSIONS_FILE, encoding="utf-8") as f:
        assert json.load(f)[0]["agent_started_at"] is None


def test_submit_does_not_fail_when_the_watch_cannot_start(tdc, monkeypatch):
    def broken(*a, **kw):
        raise RuntimeError("no more threads")
    monkeypatch.setattr(tdc.threading, "Thread", broken)
    monkeypatch.setattr(tdc, "_is_sysmon_running", lambda: True)
    monkeypatch.setattr(tdc.requests, "post", lambda url, **kw: _Agent({"pid": 4072}))
    monkeypatch.setattr(tdc, "_exit_capture_arm", lambda name: (False, "not in the test"))
    monkeypatch.setattr(tdc, "_add_hash_to_ioc", lambda *a, **kw: {"status": "test"})
    monkeypatch.setattr(tdc, "_run_memory_scans_async", lambda *a: None)
    results, status = tdc._submit_run({}, "agent", "sample.exe", b"MZ", "ab" * 32, None, {})
    assert status == 200 and results["agent"]["data"]["pid"] == 4072


def test_the_run_results_of_a_test_are_its_own(tdc, tmp_path):
    assert tdc._run_trees.directory == str(tmp_path / "run_results")


# --- the graph reads the saved run -----------------------------------------------------------------

def _saved_run(tdc, events, alerts=None, **fields):
    record = _watch_record()
    record.update(ancestors=[_agent()], events=events, alerts=alerts or {}, last_read=_ts(60), **fields)
    tdc._run_trees.save(record)
    return record


def _alert_proc(**extra):
    return dict({"pid": "4072", "name": "sample.exe", "image": SAMPLE, "parent_pid": "2964",
                 "parent_name": "DetonatorAgent.exe", "first_seen": _ts(5), "detonated": True,
                 "activity": {"threats": 1}, "detonation_sources": ["submission"],
                 "alerts": [{"severity": "high", "rule_name": "rule 1", "engine": "sigma", "timestamp": _ts(5)}]},
                **extra)


def _pipe(record_id, pid, seconds, name=r"\msagent_42"):
    return _ev(record_id, {"event_id": 17, "type": "PipeCreated", "pid": str(pid), "timestamp": _ts(seconds),
                           "image": SAMPLE, "pipe": name})


def test_graph_reads_a_saved_run_with_its_environment(tdc, client):
    record = _saved_run(tdc, [
        _sample_run(), _child(),
        _ev(12, {"event_id": 3, "pid": "5000", "timestamp": _ts(4), "dst_ip": "10.0.0.1", "dst_port": "443"}),
        _pipe(13, 4072, 6),
    ], alerts={"4072": _alert_proc()})
    key = next(k for k, p in tdc._run_process_map(record).items() if p.get("image") == SAMPLE)

    r = client.get(f"/api/process-graph?run=sub1&pid={key}")
    assert r.status_code == 200
    d = r.get_json()
    assert (d["source"], d["run"], d["saved_at"]) == ("saved run", "sub1", _ts(60))
    by_name = {p["name"]: p for p in d["processes"].values()}
    assert by_name["DetonatorAgent.exe"]["is_ancestor"] is True
    assert by_name["cmd.exe"]["parent_key"] == key
    sample = d["processes"][key]
    assert sample["detonated"] is True and sample["severity"] == "high"
    assert [n["dst_ip"] for n in d["network"]] == ["10.0.0.1"]
    assert [(p["key"], p["pipe"], p["action"]) for p in d["pipes"]] == [(key, r"\msagent_42", "created")]


def test_graph_of_an_unknown_run_is_not_found(tdc, client):
    r = client.get("/api/process-graph?run=nosuchrun&pid=4072")
    assert r.status_code == 404
    assert r.get_json()["processes"] == {}


def test_graph_is_the_same_for_live_and_saved(tdc, client, monkeypatch):
    from test_process_instances import _with_sysmon
    events = [_agent(), _sample_run(), _child(),
              _ev(12, {"event_id": 3, "pid": "5000", "timestamp": _ts(4), "dst_ip": "10.0.0.1", "dst_port": "443",
                       "dst_hostname": "", "protocol": "tcp"}),
              _ev(13, {"event_id": 11, "pid": "4072", "timestamp": _ts(5), "target": r"C:\Users\Public\drop.txt"}),
              _ev(14, {"event_id": 8, "pid": None, "timestamp": _ts(6), "source_pid": "5000", "target_pid": "4072",
                       "target_image": SAMPLE})]
    _submitted(tdc, monkeypatch)                          # a saved run always has its submission
    tdc._store_alerts([make_alert(1, 4072, _ts(5), SAMPLE, detonated=True)])
    _with_sysmon(tdc, monkeypatch, events)
    live = client.get("/api/process-graph?pid=4072").get_json()

    proc_map = tdc._process_map_from(events)
    alerts = tdc._run_tree_alerts(proc_map, tdc._run_tree_keys(proc_map, "4072"))
    _saved_run(tdc, events[1:], alerts=alerts)
    with tdc.store_lock:
        tdc.events_store["processes"] = {}
    monkeypatch.setattr(tdc, "_read_sysmon_events", lambda **kw: [])
    saved = client.get("/api/process-graph?run=sub1&pid=4072").get_json()

    assert live["processes"]["4072"]["detonated"] is True
    assert live["processes"]["4072"]["run"]["submission_id"] == "sub1"
    for part in ("processes", "network", "files", "injections"):
        assert saved[part] == live[part], part
    assert len(live["injections"]) == 1 and len(live["files"]) == 1


def _submitted(tdc, monkeypatch):
    sub = _submission(target="agent")
    monkeypatch.setattr(tdc, "_load_submissions", lambda: [sub])
    return sub


def test_samples_open_the_saved_run_when_sysmon_forgot_it(tdc, client, monkeypatch):
    _submitted(tdc, monkeypatch)
    _saved_run(tdc, [_sample_run(), _child()])
    s = client.get("/api/graph/samples").get_json()["samples"][0]
    assert (s["executed"], s["run"], s["pid"], s["os_pid"]) == (True, "sub1", "4072", "4072")

    from test_process_instances import _with_sysmon
    live = dict(make_sysmon_create(4072, _ts(1), SAMPLE, 2964, AGENT), hashes="SHA256=" + "AB" * 32)
    _with_sysmon(tdc, monkeypatch, [live])
    s = client.get("/api/graph/samples").get_json()["samples"][0]
    assert (s["executed"], s["run"], s["pid"]) == (True, None, "4072")


def test_samples_without_a_saved_tree_stay_static(tdc, client, monkeypatch):
    _submitted(tdc, monkeypatch)
    _saved_run(tdc, [])
    s = client.get("/api/graph/samples").get_json()["samples"][0]
    assert (s["executed"], s["run"], s["pid"]) == (False, None, None)


def test_samples_open_an_older_run_when_the_newest_has_no_tree(tdc, client, monkeypatch):
    newest = _submission(id="sub2", agent_pid=None, target="litterbox",
                         timestamp=(SUBMITTED + datetime.timedelta(hours=1)).isoformat())
    monkeypatch.setattr(tdc, "_load_submissions", lambda: [newest, _submission(target="agent")])
    _saved_run(tdc, [_sample_run(), _child()])
    s = client.get("/api/graph/samples").get_json()["samples"][0]
    assert (s["executed"], s["run"], s["pid"]) == (True, "sub1", "4072")
    assert s["submitted_at"] == newest["timestamp"]


def test_samples_read_an_unchanged_saved_run_once(tdc, client, monkeypatch):
    _submitted(tdc, monkeypatch)
    record = _saved_run(tdc, [_sample_run(), _child()])
    real_load, loads = tdc._run_trees.load, []
    monkeypatch.setattr(tdc._run_trees, "load", lambda sid: loads.append(sid) or real_load(sid))
    for _ in range(2):
        s = client.get("/api/graph/samples").get_json()["samples"][0]
        assert (s["run"], s["pid"], s["os_pid"]) == ("sub1", "4072", "4072")
    assert loads == ["sub1"]

    record["events"] = []
    tdc._run_trees.save(record)
    os.utime(tdc._run_trees._path("sub1"), ns=(1, tdc._run_trees.mtime_ns("sub1") + 10 ** 9))
    s = client.get("/api/graph/samples").get_json()["samples"][0]
    assert loads == ["sub1", "sub1"] and (s["run"], s["pid"]) == (None, None)


def test_the_saved_runs_read_for_the_samples_are_bounded(tdc, monkeypatch):
    monkeypatch.setattr(tdc, "_SAVED_SAMPLE_RUNS_MAX", 2)
    for i in range(3):
        tdc._run_trees.save(run_trees.new_record(_submission(id=f"sub{i}"), S))
        tdc._saved_sample_run(f"sub{i}", "ab" * 32)
    assert [sid for sid, _ in tdc._saved_sample_runs] == ["sub1", "sub2"]


def test_sysmon_list_filters_a_saved_run(tdc, client, monkeypatch):
    def no_wevtutil(**kw):
        raise AssertionError("a saved run is not read from the event log")
    monkeypatch.setattr(tdc, "_read_sysmon_events", no_wevtutil)
    monkeypatch.setattr(tdc, "_is_sysmon_running", lambda: True)
    net = _ev(12, {"event_id": 3, "pid": "5000", "timestamp": _ts(4), "dst_ip": "10.0.0.1", "dst_port": "443"})
    _saved_run(tdc, [_sample_run(), _child(), net])

    children = client.get("/api/sysmon?run=sub1&parent_pid=4072&event_id=1").get_json()
    assert [(e["event_id"], e["pid"]) for e in children] == [(1, "5000")]
    own = client.get("/api/sysmon?run=sub1&pid=5000").get_json()
    assert [e["record_id"] for e in own] == [12, 11]                        # newest first
    assert client.get("/api/sysmon", query_string={"run": "sub1", "pid": 5000, "since": _ts(4)}).get_json() == [net]
    until = client.get("/api/sysmon", query_string={"run": "sub1", "until": _ts(3)}).get_json()
    assert [e["record_id"] for e in until] == [10]
    assert len(client.get("/api/sysmon?run=sub1&max=1").get_json()) == 1
    assert client.get("/api/sysmon?run=nosuchrun").status_code == 404


def test_a_saved_run_is_served_here_and_an_unknown_one_asks_the_vm(tdc, client, monkeypatch):
    asked = []

    class Answer:
        status_code = 200

        def json(self):
            return {"from": "vm"}

    def vm_get(path, **kw):
        asked.append((path, dict(kw.get("params") or {})))
        return Answer()
    monkeypatch.setattr(tdc, "VM_WEBUI_URL", "http://vm")
    monkeypatch.setattr(tdc, "_vm_get", vm_get)
    _saved_run(tdc, [_sample_run(), _child()])

    assert client.get("/api/process-graph?run=sub1&pid=4072").get_json()["source"] == "saved run"
    assert [e["pid"] for e in client.get("/api/sysmon?run=sub1&event_id=1").get_json()] == ["5000", "4072"]
    assert asked == []
    assert client.get("/api/process-graph?run=other&pid=4072").get_json() == {"from": "vm"}
    assert client.get("/api/sysmon?run=other").get_json() == {"from": "vm"}
    assert [(p, q.get("run")) for p, q in asked] == [("/api/process-graph", "other"), ("/api/sysmon", "other")]
