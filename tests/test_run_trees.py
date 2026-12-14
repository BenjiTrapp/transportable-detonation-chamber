"""Saved run trees: the Sysmon events of a detonated sample's process tree, kept per submission."""

import os

from conftest import ROOT, make_sysmon_create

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
    assert '"webui/run_trees.py": r"C:\\DetonationChamberUI\\run_trees.py"' in utm
    for where, text in places.items():
        wanted = ("vagrant upload webui/run_trees.py C:\\\\DetonationChamberUI\\\\run_trees.py"
                  if where.startswith("Makefile")
                  else "'webui\\run_trees.py' -Destination 'C:\\DetonationChamberUI\\run_trees.py'")
        assert wanted in text, where
