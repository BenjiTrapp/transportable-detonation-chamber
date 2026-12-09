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
import time

import pytest

import kd_session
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
    """KV-5: this asserted that the letter `g` is absent from the log, which almost any log
    satisfies. What matters is that nothing of the refused argument was written at all."""
    sid = kd.open()["session"]
    with pytest.raises(KdRefused):
        kd.query(sid, "driver_object", "Wd; g")
    written = log.read()
    assert "Wd" not in written, "the argument reached kd"
    assert "!drvobj" not in written, "the query was built and sent"
    assert ";" not in written, "a second statement reached the debugger's line"
    # and the session is still the one that was opened, with nothing of this in it
    assert kd.describe()["session"] == sid


def test_a_command_that_hangs_ends_the_session_with_a_reason(log, monkeypatch):
    monkeypatch.setenv("FAKE_KD_SLOW", "lm:30")
    manager = sessions(command_timeout=1.0)
    try:
        sid = manager.open()["session"]
        with pytest.raises(KdTimeout) as exc:
            manager.command(sid, "lm")
    finally:
        manager.close_all()
    # KV-5: "1" is in almost any message. The timeout has to be named as a time.
    said = str(exc.value)
    assert "1.0 s" in said or "1 s" in said or "1.0 seconds" in said, said
    assert "lm" in said, "the command that hung is named"
    assert manager.describe()["session"] is None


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


# --- the deferred minors: the paths no test drove -------------------------------------------

def test_a_second_command_while_one_runs_is_refused_and_the_first_still_answers(log, monkeypatch):
    """KV-1: `KdBusy` out of `_ask` and the whole `gate_wait` were never exercised.

    One kd reads one command at a time. Two requests arriving together must not interleave
    their writes into its stdin - the second would read the first's answer as its own - so the
    second waits `gate_wait` and is then refused, and the first comes back whole.
    """
    import threading
    monkeypatch.setenv("FAKE_KD_SLOW", "lm:1.5")
    manager = sessions(command_timeout=10.0, gate_wait=0.2)
    try:
        sid = manager.open()["session"]
        first, second = {}, {}

        def slow():
            try:
                first["out"] = manager.command(sid, "lm")
            except Exception as exc:                    # noqa: BLE001 - the test asserts on it
                first["error"] = exc

        def quick():
            time.sleep(0.3)
            try:
                second["out"] = manager.command(sid, "version")
            except Exception as exc:                    # noqa: BLE001
                second["error"] = exc

        threads = [threading.Thread(target=slow), threading.Thread(target=quick)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(20)
    finally:
        manager.close_all()
    assert isinstance(second.get("error"), KdBusy), second
    assert "answering another command" in str(second["error"])
    assert "out" in first and first["out"], "the first command's answer was lost"
    assert "Couldn't resolve" not in first["out"]


def test_a_second_command_that_waits_long_enough_is_served(log, monkeypatch):
    """The other side of `gate_wait`: it is a wait, not an immediate refusal."""
    import threading
    monkeypatch.setenv("FAKE_KD_SLOW", "lm:0.4")
    manager = sessions(command_timeout=10.0, gate_wait=5.0)
    try:
        sid = manager.open()["session"]
        out = {}

        def slow():
            manager.command(sid, "lm")

        def patient():
            time.sleep(0.1)
            out["second"] = manager.command(sid, "version")

        threads = [threading.Thread(target=slow), threading.Thread(target=patient)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(20)
    finally:
        manager.close_all()
    assert out.get("second"), "a caller that waits long enough is served, not refused"


def test_a_multi_line_answer_over_the_cap_ends_the_session_and_says_which(log, monkeypatch):
    """KV-2: `fake_kd` answered on one line, so the line-by-line read over the cap was
    reasoned about and never measured.

    A real answer is many lines. Over the cap, the rest has to be read away before the next
    command, or the next answer would begin with this one's tail; where that cannot be done,
    the session is ended and the message says so instead of claiming it lives.
    """
    monkeypatch.setenv("FAKE_KD_LINES", "lm:400:1000")
    manager = sessions(answer_max=5000, command_timeout=10.0)
    try:
        sid = manager.open()["session"]
        with pytest.raises(KdTooLarge) as exc:
            manager.command(sid, "lm")
        said = str(exc.value)
        assert "5000" in said
        # Measured, not reasoned: the flush reads the remaining 395 lines away, so the session
        # lives and the message says so.
        assert "the session is open" in said, said
        assert manager.describe()["session"] == sid
        again = manager.command(sid, "version")
        assert "A" * 100 not in again, "the next answer began with this one's tail"
        assert "Kernel Version" in again
    finally:
        manager.close_all()


def test_an_over_cap_answer_that_cannot_be_read_away_ends_the_session_and_says_that(log, monkeypatch):
    """The other branch of the same cap, and the one that must not lie.

    kd dies in the middle of an over-cap answer, so the rest can never be read away. Saying
    "the session is open" there would send the next command into a dead process.
    """
    monkeypatch.setenv("FAKE_KD_CUT", "lm:40")
    manager = sessions(answer_max=5000, command_timeout=5.0)
    try:
        sid = manager.open()["session"]
        with pytest.raises(KdTooLarge) as exc:
            manager.command(sid, "lm")
        said = str(exc.value)
        assert "could not be read away" in said, said
        assert "the session was ended" in said, said
        assert manager.describe()["session"] is None, "it said it ended the session"
    finally:
        manager.close_all()


@pytest.mark.parametrize("arch,where", [
    ("arm64", "arm64"), ("ARM64", "arm64"),
    ("x64", "x64"), ("AMD64", "x64"), ("x86_64", "x64"),
])
def test_the_default_debugger_is_the_one_of_this_architecture(arch, where):
    """KV-4: the default was the arm64 path, whatever the box is.

    `/api/kd/status` shows it before any session exists, so an x64 box was told to look in
    `Debuggers\\arm64` for a debugger that is not there - and `install-debuggers.ps1` installs
    the one of the OS architecture.
    """
    out = kd_session.default_exe(arch)
    assert out.endswith(r"\kd.exe")
    assert "\\Debuggers\\%s\\" % where in out, out


@pytest.mark.parametrize("arch", [None, "", "riscv64", 7])
def test_an_architecture_nobody_read_gets_no_invented_path(arch):
    """A path for an architecture nobody read would be a claim about where a debugger is."""
    assert kd_session.default_exe(arch) is None


def test_a_manager_without_an_exe_names_no_path_and_says_so_when_asked_to_open(log, monkeypatch):
    """Critical 1 / Minor 15: `_command` guessed from `platform.machine()`.

    This project has one reader of the system architecture - `binary_graph.host_arch`, out of
    the registry - and it says in so many words why: the web UI's Python can be an x64 build
    under emulation on ARM64, and there `platform.machine()` answers "AMD64". A second reader
    here named `Debuggers\\x64\\kd.exe` on the arm64 box, where install-debuggers.ps1 installs
    the arm64 one. So this module stops guessing: without an exe it names no path, and the
    refusal is a sentence rather than an IndexError out of the error handler.
    """
    monkeypatch.delenv(kd_session.KD_EXE_ENV, raising=False)
    manager = kd_session.KdSessions()
    try:
        assert manager.exe == []
        assert manager.describe()["exe"] == ""
        with pytest.raises(KdDied) as exc:
            manager.open()
        said = str(exc.value)
        assert "architecture" in said and "no debugger path" in said, said
    finally:
        manager.close_all()


@pytest.mark.parametrize("arch,where", [("arm64", "arm64"), ("x64", "x64"), ("x86", "x86")])
def test_every_directory_the_installer_can_make_has_a_name_here(arch, where):
    """Minor 15: install-debuggers.ps1 also installs `Debuggers\\x86`, which had no name."""
    out = kd_session.default_exe(arch)
    assert out and ("\\Debuggers\\%s\\" % where) in out, (arch, out)


def test_this_module_does_not_read_the_architecture_at_all():
    """The guess is unavailable, not merely unused: `platform` is not imported here."""
    source = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "webui",
                               "kd_session.py"), encoding="utf-8").read()
    code = "\n".join(line for line in source.splitlines() if not line.strip().startswith("#"))
    assert "import platform" not in code
    assert "platform.machine" not in code


def test_the_cap_says_what_it_counts(log, monkeypatch):
    """Review Minor 18: `size += len(line)` counts characters on a text stream, and the message
    and the constant both said bytes. A number in a sentence has to be the number measured."""
    monkeypatch.setenv("FAKE_KD_LINES", "lm:400:1000")
    manager = sessions(answer_max=5000, command_timeout=10.0)
    try:
        sid = manager.open()["session"]
        with pytest.raises(KdTooLarge) as exc:
            manager.command(sid, "lm")
        said = str(exc.value)
        assert "characters" in said, said
        assert "bytes" not in said, said
    finally:
        manager.close_all()


def test_closing_a_session_while_it_answers_says_it_was_closed(log, monkeypatch):
    """Review Minor 19: `close()` did not take the session's lock.

    A CLOSE while a query ran made the reader's readline hit EOF, which came back as "the
    kernel debugger ended while it was answering" - a 500 about a debugger that died, for a
    session the user closed from here. It waits for the answer now, as every other caller does.
    """
    import threading
    monkeypatch.setenv("FAKE_KD_SLOW", "lm:0.6")
    manager = sessions(command_timeout=10.0, gate_wait=5.0)
    try:
        sid = manager.open()["session"]
        out = {}

        def ask():
            try:
                out["answer"] = manager.command(sid, "lm")
            except Exception as exc:                    # noqa: BLE001
                out["error"] = exc

        def shut():
            time.sleep(0.1)
            try:
                out["closed"] = manager.close(sid)
            except Exception as exc:                    # noqa: BLE001
                out["close_error"] = exc

        threads = [threading.Thread(target=ask), threading.Thread(target=shut)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(20)
    finally:
        manager.close_all()
    assert "error" not in out, out.get("error")
    assert out.get("answer"), "the command that was already running still answered"
    assert out.get("closed"), "and the close went through"
    assert manager.describe()["session"] is None


def test_a_close_during_a_long_command_does_not_wait_for_it(log, monkeypatch):
    """Review Minor 19: the close is bounded. The user pressed it; a query may run for minutes."""
    import threading
    monkeypatch.setenv("FAKE_KD_SLOW", "lm:8")
    manager = sessions(command_timeout=30.0, gate_wait=0.3)
    try:
        sid = manager.open()["session"]
        threading.Thread(target=lambda: _swallow(manager.command, sid, "lm"), daemon=True).start()
        time.sleep(0.5)
        started = time.time()
        assert manager.close(sid) == sid
        assert time.time() - started < 3.0, "the close waited for the command"
        assert manager.describe()["session"] is None
    finally:
        manager.close_all()


def _swallow(call, *args):
    try:
        call(*args)
    except Exception:                                   # noqa: BLE001 - the thread is a prop
        pass


def test_close_all_stops_the_reaper_that_watches_the_sessions(log):
    """`close_all()` ended the session and left its reaper thread running for ever.

    Measured: five managers, each closed, left five live `kd-reaper` threads. In the web UI
    that is one thread for the life of the process and harmless; in the tests it accumulates
    (seventeen were alive in one run's timeout dump), and either way `close_all` did not mean
    what its name says. A manager that is closed is finished with.
    """
    manager = sessions()
    assert not manager.stopped.is_set()
    manager.open()
    manager.close_all()
    assert manager.stopped.is_set()
    # and a reaper loop written against it ends at once instead of sleeping out its interval
    assert manager.stopped.wait(0.1) is True


def test_a_manager_that_was_closed_opens_nothing_more(log):
    """The other half of what `stopped` has to mean: it is not a pause."""
    manager = sessions()
    manager.close_all()
    with pytest.raises(KdDied) as exc:
        manager.open()
    assert "closed" in str(exc.value).lower(), str(exc.value)
