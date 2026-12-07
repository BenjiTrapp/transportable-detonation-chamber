"""One local kd session: bounded, framed, reaped - and never a second one.

What these tests hold the session to, defect by defect:

  * a refused command reaching kd anyway. The allowlist is checked here too, and `fake_kd`
    logs every line it receives, so a test can prove kd never saw it.
  * a hanging kd hanging the web UI. A command has a deadline; exceeding it ends the session
    with a reason instead of blocking a request for ever.
  * an answer of any size being read into memory. Over the cap the answer is refused by name
    and the session survives, because the session is not what went wrong.
  * two sessions. The kernel allows one local debugger, so the second `open` is refused.
  * a box that will not do local kernel debugging at all being reported as a crash. It is a
    named error with the reason kd printed.
"""

import os
import sys

import pytest

from kd_session import (KdBusy, KdDied, KdNotOpen, KdRefused, KdSessions, KdTooLarge, KdTimeout)

FAKE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fake_kd.py")


@pytest.fixture
def log(tmp_path, monkeypatch):
    """Every line fake_kd received, so a test can prove what kd was never asked."""
    path = tmp_path / "kd.log"
    monkeypatch.setenv("FAKE_KD_LOG", str(path))

    class Log:
        def read(self):
            return path.read_text() if path.exists() else ""

    return Log()


def sessions(**kwargs):
    """A manager that runs fake_kd instead of kd.exe, with test-sized bounds."""
    kwargs.setdefault("command_timeout", 10.0)
    kwargs.setdefault("start_timeout", 20.0)
    return KdSessions(exe=[sys.executable, FAKE], **kwargs)


@pytest.fixture
def kd(log):
    manager = sessions()
    yield manager
    manager.close_all()


def test_a_session_opens_with_the_banner_of_the_debugger(kd):
    opened = kd.open()
    assert opened["session"] and opened["started_at"]
    assert "local kernel" in opened["banner"].lower()
    assert kd.describe()["session"] == opened["session"]


def test_a_session_answers_a_named_query(kd):
    sid = kd.open()["session"]
    out = kd.query(sid, "driver_object", "WdFilter")
    assert out["name"] == "driver_object" and out["command"] == "!drvobj WdFilter 7"
    assert "Dispatch routines" in out["output"]


def test_the_answer_carries_no_framing_of_its_own(kd, log):
    sid = kd.open()["session"]
    out = kd.command(sid, "!fltkd.filters")
    assert "WdFilter" in out
    assert ".echo" not in out and "tdc-" not in out
    assert ".echo" in log.read(), "the frame marker is how the answer's end is found"


def test_two_answers_in_a_row_do_not_bleed_into_each_other(kd):
    sid = kd.open()["session"]
    first = kd.command(sid, "!drvobj WdFilter 7")
    second = kd.command(sid, "version")
    assert "Dispatch routines" in first and "Dispatch routines" not in second
    assert "Windows" in second


def test_only_one_session_at_a_time(kd):
    kd.open()
    with pytest.raises(KdBusy) as exc:
        kd.open()
    assert "one" in str(exc.value).lower()


def test_a_closed_session_lets_the_next_one_open(kd):
    first = kd.open()["session"]
    kd.close(first)
    assert kd.describe()["session"] is None
    assert kd.open()["session"] != first


def test_a_refused_command_never_reaches_kd(kd, log):
    sid = kd.open()["session"]
    for bad in (".shell -ci whoami", "ed nt!KdDebuggerEnabled 0", "g", "lm\n.crash"):
        with pytest.raises(KdRefused):
            kd.command(sid, bad)
    received = log.read()
    for token in (".shell", "ed nt!", "crash"):
        assert token not in received, token
    assert kd.describe()["session"] == sid, "a refusal is not a reason to end the session"


def test_a_refused_query_argument_never_reaches_kd(kd, log):
    sid = kd.open()["session"]
    with pytest.raises(KdRefused):
        kd.query(sid, "driver_object", "Wd; g")
    assert "g" not in log.read().replace("!drvobj", "").replace(".echo", "")


def test_a_command_that_hangs_ends_the_session_with_a_reason(log, monkeypatch):
    monkeypatch.setenv("FAKE_KD_SLOW", "lm:30")
    manager = sessions(command_timeout=1.0)
    try:
        sid = manager.open()["session"]
        with pytest.raises(KdTimeout) as exc:
            manager.command(sid, "lm")
    finally:
        manager.close_all()
    assert "1" in str(exc.value) and manager.describe()["session"] is None


def test_an_answer_over_the_cap_is_named_and_the_session_lives(log, monkeypatch):
    monkeypatch.setenv("FAKE_KD_HUGE", "lm:200000")
    manager = sessions(answer_max=4096)
    try:
        sid = manager.open()["session"]
        with pytest.raises(KdTooLarge):
            manager.command(sid, "lm")
        assert manager.describe()["session"] == sid
        assert "Windows" in manager.command(sid, "version"), "the session still answers"
    finally:
        manager.close_all()


def test_kd_that_dies_is_a_named_error_not_a_hang(log, monkeypatch):
    monkeypatch.setenv("FAKE_KD_CRASH", "lm")
    manager = sessions()
    try:
        sid = manager.open()["session"]
        with pytest.raises(KdDied):
            manager.command(sid, "lm")
        assert manager.describe()["session"] is None
    finally:
        manager.close_all()


def test_a_box_that_refuses_local_kernel_debugging_is_a_named_error(log, monkeypatch):
    monkeypatch.setenv("FAKE_KD_NO_KL", "1")
    manager = sessions()
    try:
        with pytest.raises(KdDied) as exc:
            manager.open()
    finally:
        manager.close_all()
    assert "local kernel debugging" in str(exc.value).lower()
    assert manager.describe()["session"] is None


def test_the_session_is_started_for_local_kernel_debugging(kd, log):
    kd.open()
    assert "-kl" in log.read()


def test_an_idle_session_is_reaped(log):
    manager = sessions(idle_seconds=0.0)
    sid = manager.open()["session"]
    try:
        assert manager.reap() == [sid]
        assert manager.describe()["session"] is None
    finally:
        manager.close_all()


def test_a_busy_session_is_not_reaped_while_it_was_just_used(kd):
    sid = kd.open()["session"]
    kd.command(sid, "version")
    assert kd.reap() == []
    assert kd.describe()["session"] == sid


@pytest.mark.parametrize("sid", ["", "nope", None, 7])
def test_a_command_on_a_session_that_is_not_open_says_so(kd, sid):
    with pytest.raises(KdNotOpen):
        kd.command(sid, "lm")
    with pytest.raises(KdNotOpen):
        kd.query(sid, "minifilters")


def test_closing_what_is_not_open_says_so(kd):
    with pytest.raises(KdNotOpen):
        kd.close("nope")


def test_describe_says_what_is_there_without_opening_anything(kd, log):
    out = kd.describe()
    assert out["session"] is None and out["exe"]
    assert log.read() == "", "describing starts no debugger"


# --- the symbols the session tells kd about -------------------------------------------------

def test_the_session_tells_kd_where_the_symbols_are_and_nowhere_else(log, tmp_path, monkeypatch):
    """`_NT_SYMBOL_PATH` is the local store, with no symbol server behind it.

    The box has no real internet: a debugger that reached for msdl.microsoft.com would hang on
    every command instead of saying it has no symbols.
    """
    seen = tmp_path / "env.txt"
    monkeypatch.setenv("FAKE_KD_ENV_LOG", str(seen))
    manager = sessions(symbol_path=r"C:\vagrant\prebuilt\symbols")
    try:
        manager.open()
    finally:
        manager.close_all()
    written = seen.read_text()
    assert r"C:\vagrant\prebuilt\symbols" in written
    for forbidden in ("srv*", "msdl.microsoft.com", "http"):
        assert forbidden not in written, forbidden


def test_a_box_without_a_store_gets_no_inherited_symbol_path(log, tmp_path, monkeypatch):
    """An inherited `_NT_SYMBOL_PATH` is whoever started the web UI, not this box's answer."""
    seen = tmp_path / "env.txt"
    monkeypatch.setenv("FAKE_KD_ENV_LOG", str(seen))
    monkeypatch.setenv("_NT_SYMBOL_PATH", "srv*https://msdl.microsoft.com/download/symbols")
    manager = sessions()
    try:
        manager.open()
    finally:
        manager.close_all()
    assert seen.read_text().strip() in ("", "None")


def test_describe_says_which_store_the_session_would_use(log):
    manager = sessions(symbol_path=r"C:\x\symbols")
    try:
        assert manager.describe()["symbol_path"] == r"C:\x\symbols"
    finally:
        manager.close_all()
