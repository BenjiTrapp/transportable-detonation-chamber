"""One inside session: one raised helper, at most five minutes, cleared whatever happens.

What these tests hold the session to:

  * a helper left raised. `close` clears the grant before it ends the helper (a PPL process cannot be
    ended by TDC), also after a failure in the session, and a session the web UI did not close (it died)
    is cleared at the next start from the file the session wrote.
  * a helper that runs unraised, or raised and never resumed. `open` is start, grant, resume - and a
    failed grant ends the helper without resuming it.
  * a grant the box is not ready for. kd is the way only in the workbench posture and after a spike that
    said B; a complete MakeMePPL artifact comes first.
"""

import json
import os

import pytest

import ppl_grant


class Helper:
    def __init__(self, pid=7432, answers=None):
        self.pid = pid
        self.calls = []
        self.lines = []
        self.answers = answers or {"modules": {"modules": [], "complete": True}}

    def write_line(self, line):
        self.lines.append(line)

    def read_line(self):
        return json.dumps(self.answers.get(self.lines[-1].split()[0], {"error": "no"}))

    def resume(self):
        self.calls.append("resume")

    def kill(self):
        self.calls.append("kill")


class Grant:
    def __init__(self, fail=None):
        self.fail = fail
        self.calls = []

    def grant(self, pid, image):
        self.calls.append(("grant", pid, image))
        if self.fail:
            raise ppl_grant.GrantRefused(self.fail)
        return {"pid": pid, "eprocess": 0x1000, "offset": 0x6ba, "original": 0}

    def clear(self, token, image="python.exe"):
        self.calls.append(("clear", token["pid"]))
        return True


def _session(tmp_path, helper=None, grant=None, clock=None, order=None):
    helper = helper or Helper()
    grant = grant or Grant()
    clock = clock or [1000.0]
    started = []

    def start_helper(target):
        started.append(target)
        if order is not None:
            order.append("start")
        return helper

    session = ppl_grant.GrantSession(4224, grant, start_helper, str(tmp_path / "session.json"),
                                     now=lambda: clock[0], limit=300)
    return session, helper, grant, clock, started


def test_open_starts_grants_and_resumes_in_that_order(tmp_path):
    session, helper, grant, clock, started = _session(tmp_path)
    opened = session.open()
    assert started == [4224] and grant.calls == [("grant", 7432, "python.exe")] and helper.calls == ["resume"]
    assert opened["helper"] == 7432 and opened["expires_at"] == 1300.0
    kept = json.loads((tmp_path / "session.json").read_text())
    assert kept["token"]["pid"] == 7432 and kept["target"] == 4224


def test_a_refused_grant_ends_the_helper_without_resuming_it(tmp_path):
    session, helper, grant, _, _ = _session(tmp_path, grant=Grant(fail="offset check failed"))
    with pytest.raises(ppl_grant.GrantRefused):
        session.open()
    assert helper.calls == ["kill"] and not (tmp_path / "session.json").exists()


def test_close_clears_before_it_ends_the_helper_and_forgets_the_session(tmp_path):
    session, helper, grant, _, _ = _session(tmp_path)
    session.open()
    order = []
    grant.clear = lambda token, image="python.exe": order.append("clear") or True
    helper.kill = lambda: order.append("kill")
    assert session.close() is True
    assert order == ["clear", "kill"] and not (tmp_path / "session.json").exists()
    assert session.close() is True and order == ["clear", "kill"], "a second close does nothing"


def test_close_ends_the_helper_even_when_the_clear_fails(tmp_path):
    session, helper, grant, _, _ = _session(tmp_path)
    session.open()

    def broken(token, image="python.exe"):
        raise RuntimeError("kd died")
    grant.clear = broken
    assert session.close() is False
    assert "kill" not in helper.calls, "a helper still raised cannot be ended: it is left for the start-up clear"
    assert (tmp_path / "session.json").exists()


def test_the_reader_asks_the_helper_until_the_session_expires(tmp_path):
    session, helper, _, clock, _ = _session(tmp_path)
    session.open()
    reader = session.reader()
    assert reader.modules() == []
    clock[0] = 1301.0
    assert session.expired() and reader.modules() is None


def test_a_dump_goes_through_the_helper(tmp_path):
    helper = Helper(answers={"dump": {"dump": {"path": r"C:\tools\ppl\dumps\a.dmp", "size": 10}}})
    session, helper, _, _, _ = _session(tmp_path, helper=helper)
    session.open()
    assert session.dump(r"C:\tools\ppl\dumps\a.dmp") == {"path": r"C:\tools\ppl\dumps\a.dmp", "size": 10}
    assert helper.lines[-1] == r"dump C:\tools\ppl\dumps\a.dmp"


def test_a_session_left_open_is_cleared_at_start(tmp_path):
    path = tmp_path / "session.json"
    path.write_text(json.dumps({"target": 4224, "helper": 7432, "started_at": 1000.0,
                                "token": {"pid": 7432, "eprocess": 0x1000, "offset": 0x6ba, "original": 0}}))
    grant, ended = Grant(), []
    assert ppl_grant.clear_left_open(str(path), grant, end=ended.append) is True
    assert grant.calls == [("clear", 7432)] and ended == [7432] and not path.exists()
    assert ppl_grant.clear_left_open(str(path), grant, end=ended.append) is None, "nothing left: nothing done"


def test_a_session_file_that_cannot_be_cleared_stays(tmp_path):
    path = tmp_path / "session.json"
    path.write_text(json.dumps({"target": 4224, "helper": 7432, "started_at": 1000.0,
                                "token": {"pid": 7432, "eprocess": 0x1000, "offset": 0x6ba, "original": 0}}))
    grant = Grant()
    grant.clear = lambda token, image="python.exe": False
    ended = []
    assert ppl_grant.clear_left_open(str(path), grant, end=ended.append) is False
    assert ended == [] and path.exists()


# --- which way a grant goes, and whether it is ready ------------------------------------------

READY_ARTIFACT = {"state": "ready", "arch": "x64"}
NO_ARTIFACT = {"state": "unsupported_arch", "arch": "arm64"}


def test_a_complete_artifact_comes_first():
    route = ppl_grant.grant_route(READY_ARTIFACT, {"stance": "workbench"}, {"verdict": "B"})
    assert route == {"via": "makemeppl", "ready": True, "reason": None}


def test_kd_is_the_way_on_arm64_after_a_spike_that_said_b():
    route = ppl_grant.grant_route(NO_ARTIFACT, {"stance": "workbench"}, {"verdict": "B", "build": 26300})
    assert route["via"] == "kd" and route["ready"] is True


@pytest.mark.parametrize("posture,spike,why", [
    ({"stance": "capable"}, {"verdict": "B"}, "workbench"),
    ({"stance": "workbench"}, None, "make ppl-spike"),
    ({"stance": "workbench"}, {"verdict": "A"}, "said A"),
    ({"stance": "workbench"}, {"verdict": None, "partial": True}, "make ppl-spike"),
    ({"stance": "workbench"}, {"verdict": "stop"}, "said stop"),
])
def test_kd_is_not_ready_and_says_why(posture, spike, why):
    route = ppl_grant.grant_route(NO_ARTIFACT, posture, spike)
    assert route["via"] == "kd" and route["ready"] is False and why in route["reason"]


def test_an_artifact_outside_the_workbench_posture_is_not_ready():
    route = ppl_grant.grant_route(READY_ARTIFACT, {"stance": "capable"}, None)
    assert route["via"] == "makemeppl" and route["ready"] is False and "workbench" in route["reason"]


def test_a_session_is_busy_while_the_helper_answers(tmp_path):
    session, helper, _, _, _ = _session(tmp_path)
    session.open()
    seen = []
    helper.read_line = lambda: (seen.append(session.busy()), '{"view": "arm64"}')[1]
    assert session.reader().view() == "arm64"
    assert seen == [True] and session.busy() is False
