"""The routes of one inside session: open, read, dump, close - one at a time, only in the workbench posture.

What these tests hold the routes to:

  * a grant in the detonation posture, or one the box is not ready for: 409 with the reason, nothing started.
  * a grant for any process: only a running process of an agent of EDR HUNTING (400 otherwise).
  * two grants at once: one session at a time (409 busy).
  * a session nobody closes: the reaper closes it when it expires, and the web UI's start clears one that was
    left by a web UI that died.
  * an agent driving it: no MCP tool names these routes.
"""

import os

import pytest


class FakeSession:
    def __init__(self, target):
        self.target = target
        self.closed = 0
        self.dumps = []
        self.is_expired = False

    def open(self):
        return {"helper": 7432, "expires_at": 1300.0}

    def expired(self):
        return self.is_expired

    def busy(self):
        return False

    def reader(self):
        return "reader"

    def dump(self, path):
        self.dumps.append(path)
        return {"path": path, "size": 4096}

    def close(self):
        self.closed += 1
        return True


@pytest.fixture
def inside(tdc, monkeypatch):
    made = []

    def new_session(target, via):
        session = FakeSession(target)
        made.append((session, via))
        return session

    state = {"posture": {"secure_boot": False, "testsigning": True, "hvci": False, "blocklist": False, "kernel_debug": True, "makemeppl": False}, "grant": {"via": "kd", "ready": True, "reason": None},
             "agent_pids": {4224}}
    monkeypatch.setattr(tdc, "_posture", lambda: dict(state["posture"]))
    monkeypatch.setattr(tdc, "_ppl_grant_route", lambda artifact=None, posture=None: dict(state["grant"]))
    monkeypatch.setattr(tdc, "_ppl_agent_process", lambda agent, pid: pid in state["agent_pids"])
    monkeypatch.setattr(tdc, "_ppl_new_session", new_session)
    monkeypatch.setattr(tdc, "_ppl_inside_view", lambda session: {"modules": [{"name": "ntdll.dll"}],
                                                                  "measurement": {"deviations": []}})
    state["made"] = made
    return state


def _open(client, pid=4224, agent="defender"):
    return client.post("/api/ppl/inside", json={"agent": agent, "pid": pid})


def test_open_read_dump_and_close(inside, client):
    opened = _open(client)
    assert opened.status_code == 200, opened.get_json()
    body = opened.get_json()
    assert body["via"] == "kd" and body["expires_at"] == 1300.0 and body["session"]
    sid = body["session"]
    read = client.get(f"/api/ppl/inside/{sid}").get_json()
    assert read["modules"] == [{"name": "ntdll.dll"}] and read["measurement"] == {"deviations": []}
    dumped = client.post(f"/api/ppl/inside/{sid}/dump").get_json()
    assert dumped["path"].startswith("C:\\tools\\ppl\\dumps\\") and dumped["path"].endswith(".dmp")
    closed = client.delete(f"/api/ppl/inside/{sid}")
    assert closed.status_code == 200 and closed.get_json() == {"cleared": True}
    assert client.get(f"/api/ppl/inside/{sid}").status_code == 404


def test_outside_the_workbench_posture_nothing_is_started(inside, client):
    inside["posture"] = {"secure_boot": True, "testsigning": False, "hvci": False, "blocklist": True, "kernel_debug": False, "makemeppl": False}
    answer = _open(client)
    assert answer.status_code == 409 and answer.get_json()["stance"] == "capable"
    assert inside["made"] == []


def test_a_grant_that_is_not_ready_says_why(inside, client):
    inside["grant"] = {"via": "kd", "ready": False, "reason": "the spike said A"}
    answer = _open(client)
    assert answer.status_code == 409 and "the spike said A" in " ".join(answer.get_json()["closed"])
    assert inside["made"] == []


@pytest.mark.parametrize("body", [{"agent": "defender", "pid": 999}, {"agent": "defender"}, {"pid": 4224},
                                  {"agent": "defender", "pid": "4224; x"}, {"agent": "defender", "pid": True}])
def test_only_a_process_of_an_agent_is_granted(inside, client, body):
    answer = client.post("/api/ppl/inside", json=body)
    assert answer.status_code == 400 and inside["made"] == []


def test_one_inside_session_at_a_time(inside, client):
    assert _open(client).status_code == 200
    second = _open(client)
    assert second.status_code == 409 and second.get_json().get("busy") is True
    assert len(inside["made"]) == 1


def test_the_reaper_closes_an_expired_session(inside, tdc, client):
    sid = _open(client).get_json()["session"]
    session = inside["made"][0][0]
    tdc._ppl_reap()
    assert session.closed == 0
    session.is_expired = True
    tdc._ppl_reap()
    assert session.closed == 1 and client.get(f"/api/ppl/inside/{sid}").status_code == 404
    assert _open(client).status_code == 200, "after the reaper a new session can open"


def test_an_unknown_session_is_404(inside, client):
    assert client.get("/api/ppl/inside/nosuch").status_code == 404
    assert client.delete("/api/ppl/inside/nosuch").status_code == 404
    assert client.post("/api/ppl/inside/nosuch/dump").status_code == 404


def test_no_mcp_tool_reaches_the_inside_routes():
    server = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "mcp", "server.py"),
                  encoding="utf-8").read()
    assert "/api/ppl/inside" not in server and "ppl_grant" not in server


def test_a_refused_grant_is_409_and_leaves_no_session(inside, tdc, client, monkeypatch):
    import ppl_grant

    class Refusing(FakeSession):
        def open(self):
            raise ppl_grant.GrantRefused("offset check failed: the System process holds 0 at +0x6ba")

    monkeypatch.setattr(tdc, "_ppl_new_session", lambda target, via: Refusing(target))
    answer = _open(client)
    assert answer.status_code == 409 and "offset check failed" in answer.get_json()["error"]
    monkeypatch.setattr(tdc, "_ppl_new_session", lambda target, via: FakeSession(target))
    assert _open(client).status_code == 200, "a refused grant does not hold the one session"


def test_a_makemeppl_grant_is_501_until_it_is_wired(inside, client):
    inside["grant"] = {"via": "makemeppl", "ready": True, "reason": None}
    answer = _open(client)
    assert answer.status_code == 501 and inside["made"] == []


def test_the_view_without_a_syscall_baseline_has_its_modules_and_says_why_there_is_no_measurement(tdc, monkeypatch):
    """Measured on the box: build 26300.10251 had no NTSleuth baseline yet, and the session did not even open.
    The baseline is the measurement's, not the session's."""
    class Reader:
        def modules(self):
            return [{"name": "ntdll.dll", "base": 1, "size": 1, "path": "x"}]

    class Session:
        target = 4224

        def reader(self):
            return Reader()

    def no_baseline(pid):
        raise tdc._SyscallRouteError("no syscall baseline for build 26300.10251, view arm64")

    monkeypatch.setattr(tdc, "_syscall_target", no_baseline)
    view = tdc._ppl_inside_view(Session())
    assert view["modules"][0]["name"] == "ntdll.dll" and view["measurement"] is None
    assert "no syscall baseline" in view["measurement_error"]


def test_the_reaper_waits_for_a_question_that_is_being_answered(inside, tdc, client):
    """Measured on the box: a dump of MsMpEng (749 MB) took 16 minutes, and the reaper closed the session in the
    middle of it at five. A session is not reaped while the helper is answering."""
    _open(client)
    session = inside["made"][0][0]
    session.is_expired = True
    session.busy = lambda: True
    tdc._ppl_reap()
    assert session.closed == 0
    session.busy = lambda: False
    tdc._ppl_reap()
    assert session.closed == 1


def test_a_session_whose_clear_failed_is_kept_logged_and_tried_again(inside, tdc, client, capsys):
    sid = _open(client).get_json()["session"]
    session = inside["made"][0][0]
    session.is_expired = True
    results = iter([False, True])
    session.close = lambda: (setattr(session, "closed", session.closed + 1), next(results))[1]
    tdc._ppl_reap()
    assert session.closed == 1 and "could not be cleared" in capsys.readouterr().out
    assert client.get(f"/api/ppl/inside/{sid}").status_code == 200, "it is still the one session"
    tdc._ppl_reap()
    assert session.closed == 2 and client.get(f"/api/ppl/inside/{sid}").status_code == 404


def test_a_busy_answer_names_the_open_session_so_a_page_can_take_it_up(inside, client):
    """Measured on the box: a second click while the first grant ran (about 4 s through kd) got the 409, and the
    page lost the session the first click had opened - every click after it got the same 409, and nothing closed
    it before the reaper did. The 409 names the session: its id, agent, process, way and end."""
    sid = _open(client).get_json()["session"]
    busy = _open(client).get_json()
    assert busy["busy"] is True
    assert busy["session"] == {"session": sid, "agent": "defender", "pid": 4224, "via": "kd", "expires_at": 1300.0}


def test_the_status_names_the_open_session_and_none_without_one(inside, client, tdc, monkeypatch):
    monkeypatch.setattr(tdc, "_ppl_artifact", lambda: ({"state": "unsupported_arch"}, dict(inside["posture"])))
    assert client.get("/api/ppl/status").get_json()["session"] is None
    sid = _open(client).get_json()["session"]
    status = client.get("/api/ppl/status").get_json()
    assert status["session"] == {"session": sid, "agent": "defender", "pid": 4224, "via": "kd", "expires_at": 1300.0}
    client.delete(f"/api/ppl/inside/{sid}")
    assert client.get("/api/ppl/status").get_json()["session"] is None
