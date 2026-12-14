"""The web UI's status checks: asked through the Windows API instead of starting sc.exe and tasklist.exe."""

import sys

import pytest

from conftest import make_sysmon_create

import win_procs


@pytest.mark.skipif(sys.platform == "win32", reason="the answers off Windows")
def test_win_procs_answer_none_off_windows():
    assert win_procs.service_state("Sysmon64") is None
    assert win_procs.image_running("rustinel.exe") is None
    assert win_procs.process_alive(4072, 1000.0) is None


def test_process_alive_rejects_a_reused_pid(monkeypatch):
    monkeypatch.setattr(win_procs, "_WINDOWS", True)
    monkeypatch.setattr(win_procs, "_start_time", lambda pid: 1000.0)
    assert win_procs.process_alive(4072, 1001.5) is True
    assert win_procs.process_alive(4072, None) is True
    # the PID belongs to a process that started later: the one asked for has gone
    assert win_procs.process_alive(4072, 990.0) is False
    # Sysmon's TimeCreated comes after the real start, at times by seconds: an earlier real start is the same process
    assert win_procs.process_alive(4072, 1010.0) is True
    monkeypatch.setattr(win_procs, "_start_time", lambda pid: None)
    assert win_procs.process_alive(4072, 1000.0) is False


def test_process_alive_cannot_tell_when_windows_does_not_answer(monkeypatch):
    def denied(pid):
        raise OSError(5, "Access is denied")
    monkeypatch.setattr(win_procs, "_WINDOWS", True)
    monkeypatch.setattr(win_procs, "_start_time", denied)
    assert win_procs.process_alive(4, 1000.0) is None
    assert win_procs.process_alive("4072?", 1000.0) is None


def test_image_running_compares_without_case(monkeypatch):
    monkeypatch.setattr(win_procs, "_WINDOWS", True)
    monkeypatch.setattr(win_procs, "_process_images", lambda: ["System", "Rustinel.EXE"])
    assert win_procs.image_running("rustinel.exe") is True
    assert win_procs.image_running("fibratus.exe") is False


def test_service_state_is_none_when_the_query_fails(monkeypatch):
    def failing(name):
        raise OSError(5, "Access is denied")
    monkeypatch.setattr(win_procs, "_WINDOWS", True)
    monkeypatch.setattr(win_procs, "_query_service", failing)
    assert win_procs.service_state("Sysmon64") is None
    monkeypatch.setattr(win_procs, "_query_service", lambda name: "running")
    assert win_procs.service_state("Sysmon64") == "running"


def test_the_watcher_asks_win_procs(app_module, monkeypatch):
    asked = []
    monkeypatch.setattr(app_module.win_procs, "process_alive", lambda pid, started: asked.append((pid, started)) or False)
    assert app_module._process_alive(4072, 1000.0) is False
    assert asked == [(4072, 1000.0)]


def _counting_sc(monkeypatch, m, stdout="STATE : 4 RUNNING"):
    calls = []

    def run(args, timeout=None, **kwargs):
        calls.append(list(args))
        return type("Done", (), {"stdout": stdout, "stderr": "", "returncode": 0})()
    monkeypatch.setattr(m, "_run_cmd", run)
    return calls


def test_sysmon_check_runs_no_sc_when_the_api_answers(app_module, monkeypatch):
    m = app_module
    monkeypatch.setattr(m, "_sysmon_proc_cache", {"online": False, "checked_at": 0})
    monkeypatch.setattr(m.win_procs, "service_state", lambda name: "running")
    calls = _counting_sc(monkeypatch, m)
    assert m._is_sysmon_running() is True
    assert calls == []


def test_sysmon_check_falls_back_to_sc_and_caches_60s(app_module, monkeypatch):
    m = app_module
    now = [1_000_000.0]
    monkeypatch.setattr(m.time, "time", lambda: now[0])
    monkeypatch.setattr(m, "_sysmon_proc_cache", {"online": False, "checked_at": 0})
    monkeypatch.setattr(m.win_procs, "service_state", lambda name: None)
    calls = _counting_sc(monkeypatch, m)
    assert m._is_sysmon_running() is True
    now[0] += 30
    assert m._is_sysmon_running() is True
    assert len(calls) == 1 and calls[0][:2] == ["sc", "query"]
    now[0] += 31
    assert m._is_sysmon_running() is True
    assert len(calls) == 2


def test_sysmon_check_says_no_without_sc_when_no_service_is_installed(app_module, monkeypatch):
    m = app_module
    monkeypatch.setattr(m, "_sysmon_proc_cache", {"online": True, "checked_at": 0})
    monkeypatch.setattr(m.win_procs, "service_state", lambda name: "missing" if name == "Sysmon64a" else "stopped")
    calls = _counting_sc(monkeypatch, m)
    assert m._is_sysmon_running() is False
    assert calls == []


def test_rustinel_and_fibratus_checks_run_no_tasklist_when_the_api_answers(app_module, monkeypatch):
    m = app_module
    monkeypatch.setattr(m, "_rustinel_proc_cache", {"online": False, "checked_at": 0})
    monkeypatch.setattr(m, "_fibratus_proc_cache", {"online": False, "checked_at": 0})
    monkeypatch.setattr(m.win_procs, "image_running", lambda image: image == "rustinel.exe")
    monkeypatch.setattr(m.win_procs, "service_state", lambda name: "stopped")
    calls = _counting_sc(monkeypatch, m)
    assert m._is_rustinel_running() is True
    assert m._is_fibratus_running() is False
    monkeypatch.setattr(m.win_procs, "service_state", lambda name: "running")
    assert m._is_fibratus_running() is True
    assert calls == []


def test_rustinel_check_falls_back_to_tasklist_and_caches_60s(app_module, monkeypatch):
    m = app_module
    now = [1_000_000.0]
    monkeypatch.setattr(m.time, "time", lambda: now[0])
    monkeypatch.setattr(m, "_rustinel_proc_cache", {"online": False, "checked_at": 0})
    monkeypatch.setattr(m.win_procs, "image_running", lambda image: None)
    calls = _counting_sc(monkeypatch, m, stdout="rustinel.exe    1234 Services    0    20,000 K")
    assert m._is_rustinel_running() is True
    now[0] += 59
    assert m._is_rustinel_running() is True
    assert len(calls) == 1 and calls[0][0] == "tasklist"
    now[0] += 2
    m._is_rustinel_running()
    assert len(calls) == 2


def test_process_map_is_read_once_within_5s(tdc, monkeypatch):
    now = [1_000_000.0]
    monkeypatch.setattr(tdc.time, "time", lambda: now[0])
    reads = []
    events = [make_sysmon_create(4072, "2026-12-14T08:00:00+00:00", r"C:\Users\Public\sample.exe", 2964,
                                 r"C:\DetonatorAgent\DetonatorAgent.exe")]
    monkeypatch.setattr(tdc, "_is_sysmon_running", lambda: True)
    monkeypatch.setattr(tdc, "_read_sysmon_events", lambda **kw: reads.append(kw) or list(events))
    first, _ = tdc._build_full_process_map()
    first["4072"]["children"].append("x")
    first["4072"]["activity"]["file"] = 99
    first.pop("2964", None)
    now[0] += 4
    second, second_events = tdc._build_full_process_map()
    assert len(reads) == 1
    # each caller gets a map of its own: what the first one changed is not in the second
    assert second["4072"]["children"] == [] and second["4072"]["activity"]["file"] == 0
    assert "2964" in second and second_events == events
    now[0] += 2
    tdc._build_full_process_map()
    assert len(reads) == 2
