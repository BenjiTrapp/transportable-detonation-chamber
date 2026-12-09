"""The routes of the kernel debugger: a state that is read, and a session that is not opened lightly.

What these tests hold the routes to:

  * **Nothing is guessed.** Without a marker the status is `unprobed` and names the script;
    `open` is refused and starts no process at all.
  * **A question that cannot be asked is not asked.** A query that needs symbols is answered
    with `409` before kd hears a word of it, and the fake debugger's log proves it.
  * **A refused command never reaches kd**, and a refusal does not end the session.
  * **Every failure has its own code**: a timeout is `504`, a dead debugger `500`, a second
    session `409`, an unknown session `404`.
"""

import json
import os
import sys

import pytest

FAKE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fake_kd.py")
WORKS = {"verdict": "works", "reason": "kd answered with a driver object", "arch": "arm64"}
SIG = {"guid": "3A2B1C4D5E6F7A8B9C0D1E2F3A4B5C6D", "age": 1, "name": "ntkrnlmp.pdb"}


@pytest.fixture
def kdbox(tdc, tmp_path, monkeypatch):
    """A box whose kd is the fake one, whose marker and symbol store are the test's own."""
    monkeypatch.setattr(tdc, "KD_PROBE_FILE", str(tmp_path / "kd" / "probe.json"))
    monkeypatch.setattr(tdc, "SYMBOL_DIR", str(tmp_path / "kd" / "symbols"))
    monkeypatch.setattr(tdc, "_kd_sessions", None)
    monkeypatch.setattr(tdc, "KD_EXE", [sys.executable, FAKE])
    monkeypatch.setenv("FAKE_KD_LOG", str(tmp_path / "kd.log"))
    monkeypatch.setattr(tdc, "_kd_signature", lambda: None)
    monkeypatch.setattr(tdc, "_kd_store_signature", lambda: None)

    class Box:
        log = tmp_path / "kd.log"

        def marker(self, record):
            path = tmp_path / "kd" / "probe.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(record if isinstance(record, str) else json.dumps(record))

        def symbols(self, expected=SIG, found=SIG):
            monkeypatch.setattr(tdc, "_kd_signature", lambda: expected)
            monkeypatch.setattr(tdc, "_kd_store_signature", lambda: found)

        def asked(self):
            return self.log.read_text() if self.log.exists() else ""

        def arch(self, value):
            monkeypatch.setattr(tdc.binary_graph, "host_arch", lambda: value)

        def exe(self, value):
            """What `KD_EXE` is. None is the branch where the status names a default path."""
            monkeypatch.setattr(tdc, "KD_EXE", value)
            monkeypatch.delenv(tdc.kd_session.KD_EXE_ENV, raising=False)

    box = Box()
    yield box
    if tdc._kd_sessions is not None:
        tdc._kd_sessions.close_all()


def test_status_without_a_marker_is_unprobed_and_opens_nothing(kdbox, client):
    out = client.get("/api/kd/status").get_json()
    assert out["probe"]["verdict"] == "unprobed"
    assert "probe-local-kd.ps1" in out["probe"]["reason"]
    assert out["session"] is None
    assert not any(entry["available"] for entry in out["queries"].values())
    assert kdbox.asked() == "", "reading the status starts no debugger"


def test_status_names_the_architecture_the_symbols_and_the_posture(kdbox, client):
    kdbox.marker(WORKS)
    kdbox.symbols(SIG, None)
    out = client.get("/api/kd/status").get_json()
    assert out["probe"]["verdict"] == "works" and out["probe"]["arch"] == "arm64"
    assert out["symbols"]["state"] == "missing" and "make symbols" in out["symbols"]["reason"]
    assert set(out["posture"]) == {"secure_boot", "kernel_debug"}
    assert out["exe"]


def test_open_is_refused_while_the_probe_did_not_say_works(kdbox, client):
    kdbox.marker({"verdict": "refused", "reason": "Secure Boot is on, so bcdedit /debug on is refused"})
    answer = client.post("/api/kd/open")
    assert answer.status_code == 409
    assert "Secure Boot" in answer.get_json()["error"]
    assert answer.get_json()["probe"]["verdict"] == "refused"
    assert kdbox.asked() == "", "a refusal starts no debugger"


def test_open_is_refused_when_nothing_measured_the_box(kdbox, client):
    assert client.post("/api/kd/open").status_code == 409
    assert kdbox.asked() == ""


def test_a_session_opens_answers_a_query_and_closes(kdbox, client):
    kdbox.marker(WORKS)
    sid = client.post("/api/kd/open").get_json()["session"]
    assert client.get("/api/kd/status").get_json()["session"] == sid
    out = client.post("/api/kd/query", json={"session": sid, "name": "driver_object",
                                             "argument": "WdFilter"}).get_json()
    assert out["command"] == "!drvobj WdFilter 7" and "Dispatch routines" in out["output"]
    assert client.post("/api/kd/close", json={"session": sid}).get_json()["closed"] == sid
    assert client.get("/api/kd/status").get_json()["session"] is None


def test_a_query_that_needs_symbols_is_409_before_kd_is_asked(kdbox, client):
    kdbox.marker(WORKS)
    kdbox.symbols(SIG, None)
    sid = client.post("/api/kd/open").get_json()["session"]
    answer = client.post("/api/kd/query", json={"session": sid, "name": "process_callbacks"})
    assert answer.status_code == 409 and answer.get_json()["unavailable"] is True
    assert "symbol" in answer.get_json()["reason"].lower()
    assert "PspCreateProcessNotifyRoutine" not in kdbox.asked()


def test_a_query_that_needs_no_symbols_still_answers_without_them(kdbox, client):
    kdbox.marker(WORKS)
    kdbox.symbols(SIG, None)
    sid = client.post("/api/kd/open").get_json()["session"]
    out = client.post("/api/kd/query", json={"session": sid, "name": "minifilters"})
    assert out.status_code == 200 and "WdFilter" in out.get_json()["output"]


def test_a_symbol_query_answers_once_the_store_matches(kdbox, client):
    kdbox.marker(WORKS)
    kdbox.symbols(SIG, SIG)
    sid = client.post("/api/kd/open").get_json()["session"]
    out = client.post("/api/kd/query", json={"session": sid, "name": "process_callbacks"})
    assert out.status_code == 200 and "WdFilter" in out.get_json()["output"]


@pytest.mark.parametrize("body,code", [({"name": "nope"}, 400), ({"name": "driver_object"}, 400),
                                       ({"name": "driver_object", "argument": "Wd; g"}, 400),
                                       ({}, 400)])
def test_a_query_that_is_not_one_is_400(kdbox, client, body, code):
    kdbox.marker(WORKS)
    sid = client.post("/api/kd/open").get_json()["session"]
    body = dict(body, session=sid)
    assert client.post("/api/kd/query", json=body).status_code == code
    assert "; g" not in kdbox.asked()


def test_a_write_command_is_400_and_kd_never_sees_it(kdbox, client):
    kdbox.marker(WORKS)
    sid = client.post("/api/kd/open").get_json()["session"]
    for bad in ("ed nt!KdDebuggerEnabled 0", ".shell -ci whoami", "g", "bp nt!NtCreateFile"):
        answer = client.post("/api/kd/command", json={"session": sid, "command": bad})
        assert answer.status_code == 400, bad
        assert answer.get_json()["refused"]
    asked = kdbox.asked()
    for token in ("ed nt!", ".shell", "bp nt!"):
        assert token not in asked, token
    assert client.get("/api/kd/status").get_json()["session"] == sid


def test_a_read_command_answers(kdbox, client):
    kdbox.marker(WORKS)
    sid = client.post("/api/kd/open").get_json()["session"]
    out = client.post("/api/kd/command", json={"session": sid, "command": "version"})
    assert out.status_code == 200 and "Windows" in out.get_json()["output"]


def test_a_second_open_is_409_busy(kdbox, client):
    kdbox.marker(WORKS)
    client.post("/api/kd/open")
    answer = client.post("/api/kd/open")
    assert answer.status_code == 409 and answer.get_json().get("busy") is True


def test_a_command_on_a_session_that_is_not_open_is_404(kdbox, client):
    kdbox.marker(WORKS)
    assert client.post("/api/kd/command", json={"session": "nope", "command": "lm"}).status_code == 404
    assert client.post("/api/kd/query", json={"session": "nope", "name": "minifilters"}).status_code == 404


def test_close_without_a_session_is_404(kdbox, client):
    assert client.post("/api/kd/close", json={"session": "nope"}).status_code == 404
    assert client.post("/api/kd/close").status_code == 404


def test_a_debugger_that_hangs_is_504_and_the_session_is_gone(kdbox, client, tdc, monkeypatch):
    kdbox.marker(WORKS)
    monkeypatch.setenv("FAKE_KD_SLOW", "version:30")
    monkeypatch.setattr(tdc, "KD_COMMAND_TIMEOUT", 1.0)
    sid = client.post("/api/kd/open").get_json()["session"]
    answer = client.post("/api/kd/command", json={"session": sid, "command": "version"})
    assert answer.status_code == 504 and answer.get_json()["error"]
    assert client.get("/api/kd/status").get_json()["session"] is None


def test_a_debugger_that_dies_is_500_and_the_session_is_gone(kdbox, client, monkeypatch):
    kdbox.marker(WORKS)
    monkeypatch.setenv("FAKE_KD_CRASH", "version")
    sid = client.post("/api/kd/open").get_json()["session"]
    answer = client.post("/api/kd/command", json={"session": sid, "command": "version"})
    assert answer.status_code == 500 and answer.get_json()["error"]
    assert client.get("/api/kd/status").get_json()["session"] is None


def test_a_box_that_refuses_local_kernel_debugging_is_500_with_what_it_said(kdbox, client, monkeypatch):
    kdbox.marker(WORKS)
    monkeypatch.setenv("FAKE_KD_NO_KL", "1")
    answer = client.post("/api/kd/open")
    assert answer.status_code == 500
    assert "local kernel debugging" in answer.get_json()["error"].lower()


def test_a_marker_from_another_build_is_unprobed_again(kdbox, client, tdc, monkeypatch):
    kdbox.marker(dict(WORKS, build="26100.1"))
    monkeypatch.setattr(tdc, "_kd_build", lambda: "26220.5770")
    out = client.get("/api/kd/status").get_json()
    assert out["probe"]["verdict"] == "unprobed" and out["probe"]["stale_build"] is True
    assert client.post("/api/kd/open").status_code == 409


@pytest.mark.parametrize("text", ["{not json", "", '{"verdict": "fine"}'])
def test_a_marker_that_says_nothing_usable_is_unprobed(kdbox, client, text):
    kdbox.marker(text)
    assert client.get("/api/kd/status").get_json()["probe"]["verdict"] == "unprobed"


@pytest.mark.parametrize("arch,where", [("arm64", "arm64"), ("x64", "x64")])
def test_the_status_names_the_debugger_of_this_architecture_before_any_session(kdbox, client, arch, where):
    """KV-4: the path was the arm64 one whatever the box was, and no test drove this branch.

    `/api/kd/status` answers before any session exists, so this is the path a reader is told
    to look at - and `install-debuggers.ps1` installs the one of the OS architecture.
    """
    kdbox.arch(arch)
    kdbox.exe(None)
    out = client.get("/api/kd/status").get_json()
    assert out["arch"] == arch
    assert out["exe"] and ("\\Debuggers\\%s\\" % where) in out["exe"], out["exe"]


@pytest.mark.parametrize("arch", ["arm64", "x64"])
def test_the_status_and_the_manager_name_the_same_debugger(kdbox, client, tdc, arch):
    """Critical 1: the status read `host_arch()` and the manager guessed `platform.machine()`.

    On the arm64 box, where this project's Python may be an emulated x64 build, the two
    answered different paths - and `/api/kd/status` changed its answer the moment a session
    existed, because then it reports the manager's. One decision, in `_kd_exe`.
    """
    kdbox.arch(arch)
    kdbox.exe(None)
    said = client.get("/api/kd/status").get_json()["exe"]
    assert said and arch in said, said
    assert " ".join(tdc._kd_manager().describe()["exe"].split()) == said


def test_an_architecture_this_build_has_no_name_for_names_no_debugger_path(kdbox, client):
    """The reachable form: `host_arch` answers a word `KD_EXE_ARCHES` does not know.

    An invented path is a claim about where a debugger is, so the status names none - and the
    open that follows says why instead of raising out of its own error handler.
    """
    kdbox.arch("riscv64")
    kdbox.exe(None)
    out = client.get("/api/kd/status").get_json()
    assert out["exe"] in (None, ""), out["exe"]
    # The open checks the measurement first and refuses there, which is the right order: a box
    # nobody measured is not asked for a debugger at all.
    first = client.post("/api/kd/open")
    assert first.status_code == 409
    assert "measured" in (first.get_json().get("error") or "").lower()
    # With a measurement that says yes, the architecture is what is left in the way, and it
    # says so instead of raising out of its own error handler (Minor 15).
    # WORKS carries no posture, so marker_posture_matches leaves it alone
    kdbox.marker(WORKS)
    second = client.post("/api/kd/open")
    assert second.status_code == 500, second.get_json()
    assert "architecture" in (second.get_json().get("error") or "").lower()


def test_the_reaper_thread_of_a_closed_manager_does_not_outlive_it(kdbox, client, tdc):
    """The route side of the same defect: conftest resets `_kd_sessions` per test, so every
    test that touched it left another `kd-reaper` asleep. Seventeen were alive in one run."""
    import threading
    import time as clock
    before = sum(1 for t in threading.enumerate() if t.name == "kd-reaper" and t.is_alive())
    for _ in range(3):
        tdc._kd_sessions = None
        tdc._kd_manager()
        tdc._kd_sessions.close_all()
    for _ in range(40):
        alive = sum(1 for t in threading.enumerate() if t.name == "kd-reaper" and t.is_alive())
        if alive <= before:
            break
        clock.sleep(0.05)
    assert alive <= before, f"{alive - before} reaper threads outlived their managers"
