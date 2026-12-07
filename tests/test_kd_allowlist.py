"""The read-only allowlist of a local kd session, and the named queries it offers.

A local kernel debugger may write to kernel memory - Microsoft's own page on local kernel
debugging says so, and warns in the same breath that a write to the wrong place corrupts
kernel structures. That is why the gate here is a *positive* list: a command reaches kd only
if it is named, and everything else is refused with a sentence. The tests below are the
attack list; a command that writes, executes, breaks in, dumps or escapes to a shell has to
fail every one of them.

The named queries are the questions this tab actually asks (which callbacks hang in the
kernel and whose they are, what IRP majors a driver really serves, how a minifilter is
stacked, what the protection of a process looks like from the kernel). Each one says whether
it needs symbols, because without them it is not asked at all rather than answered empty.
"""

import pytest

from kd_session import (ALLOWED, MAX_COMMAND, QUERIES, REFUSED_EXAMPLES, KdRefused, build_query, check_command)

# What must never reach kd. Each entry is a real way to write, execute, stop, dump or escape,
# or a way to smuggle one of those past a sloppy check.
ATTACKS = (
    # writing kernel memory
    "ed nt!KdDebuggerEnabled 0", "eb 0 1", "eq 0 1", "ew 0 1", "ea 0 x", "eu 0 x",
    "w 0", "wa 0", ".write_cmd dt nt!_EPROCESS",
    # breakpoints and execution: a local session cannot resume what it stops
    "bp nt!NtCreateFile", "ba r4 0", "bu x", "bc *", "bd *", "be *", "bl",
    "g", "gh", "gn", "p", "pa 0", "t", "ta 0", "wt", "tb",
    # registers and stacks: not available locally, and not ours to offer
    "r", "r eax", "k", "kb", "kv", "!thread",
    # ending or dumping the machine
    ".crash", ".dump /f c:\\x.dmp", ".reboot", ".restart", ".kill", ".attach 4", ".detach",
    # escaping the debugger
    ".shell -ci whoami", ".shell", "!!dir", ".load mydll", ".loadby sos clr", ".chain",
    # smuggling: a second statement, a newline, a NUL, a control character, a lookalike letter
    "!drvobj Null 1; g", "lm;.crash", "!drvobj Null 1\ng", "lm\r\n.crash", "lm\x00", "lm\x1b[1m", "lm\x7f",
    # prefix tricks: a refused command must not pass by starting like an allowed one
    "dtx nt!_EPROCESS", "lmf", "version2", "qq", ".sympath+ c:\\x", ".sympath c:\\x",
    "!drvobjx Null", "!fltkd.filtersx", "!objectx",
    # whitespace and case must not open a door
    "  ed 0 1", "\ted 0 1", "ED 0 1", "G",
    # a non-command
    "", "   ", ";", ";;", None, 7, b"lm", "lm" * MAX_COMMAND,
)

# What the session exists for: reading.
READS = (
    "lm", "version", "dt nt!_EPROCESS", "dt nt!_EPROCESS 0xffff8000 Protection",
    "dps nt!PspCreateProcessNotifyRoutine L40", "dp 0xffff8000", "dq 0xffff8000 L4",
    "dd 0xffff8000", "db 0xffff8000", "du 0xffff8000", "dc 0xffff8000",
    "x nt!Psp*", "ln 0xffff8000", ".sympath", ".echo tdc-0001",
    "!drvobj WdFilter 7", "!devobj 0xffff8000", "!object \\Driver", "!fltkd.filters", "!process 0 0",
    # several reads in one line are fine
    "lm; version", "!drvobj WdFilter 7 ; !fltkd.filters",
)


@pytest.mark.parametrize("bad", ATTACKS)
def test_a_command_that_writes_executes_or_escapes_is_refused(bad):
    with pytest.raises(KdRefused) as exc:
        check_command(bad)
    assert str(exc.value), "a refusal says why"


@pytest.mark.parametrize("good", READS)
def test_a_read_command_is_allowed(good):
    check_command(good)


def test_the_attack_list_is_published_for_the_docs_and_covers_the_classes():
    published = {entry.casefold() for entry in REFUSED_EXAMPLES}
    assert published, "the refused examples are what the docs show"
    for sample in ("ed nt!kddebuggerenabled 0", "bp nt!ntcreatefile", "g", ".crash", ".shell -ci whoami",
                   ".load mydll", "k", "r"):
        assert sample in published, sample
    for entry in REFUSED_EXAMPLES:
        with pytest.raises(KdRefused):
            check_command(entry)


def test_no_execution_write_or_escape_token_is_on_the_allowlist():
    forbidden = {"g", "gh", "gn", "p", "t", "ta", "wt", "tb", "r", "k", "kb", "kv", "bp", "ba", "bu", "bc", "bd",
                 "be", "bl", "ed", "eb", "eq", "ew", "ea", "eu", "w", "wa", ".dump", ".crash", ".reboot", ".restart",
                 ".kill", ".attach", ".detach", ".load", ".loadby", ".shell", ".chain", ".write_cmd", "!thread"}
    assert not (forbidden & {token.casefold() for token in ALLOWED})


def test_an_extension_is_never_loaded_and_its_commands_are_named_one_by_one():
    """No rule lets a whole extension through: `!fltkd.filters` is named, `!fltkd.anything` is not."""
    assert not ({".load", ".loadby"} & {token.casefold() for token in ALLOWED})
    check_command("!fltkd.filters")
    for bad in ("!fltkd.instances", "!fltkd.volumes", "!kdexts.drvobj", "!sos.threads", "!mex.p"):
        with pytest.raises(KdRefused):
            check_command(bad)


def test_every_query_is_itself_on_the_allowlist_and_names_its_symbol_need():
    arguments = {None: None, "name": "WdFilter", "address": "0xffff8000"}
    for name, query in QUERIES.items():
        assert set(query) == {"label", "command", "needs_symbols", "argument"}, name
        assert query["label"] and query["argument"] in arguments
        built = build_query(name, arguments[query["argument"]])
        check_command(built)
    assert {name for name, q in QUERIES.items() if q["needs_symbols"]} == {
        "process_callbacks", "thread_callbacks", "image_callbacks", "process_protection"}
    assert set(QUERIES) == {"driver_object", "device_object", "minifilters", "process_callbacks",
                            "thread_callbacks", "image_callbacks", "process_protection"}


def test_a_query_that_needs_no_argument_refuses_one_and_the_other_way_round():
    with pytest.raises(KdRefused):
        build_query("minifilters", "WdFilter")
    with pytest.raises(KdRefused):
        build_query("driver_object", None)


@pytest.mark.parametrize("bad", ["Wd Filter", "Wd;Filter", "../x", "x\\y", "x/y", "a" * 65, "", "   ",
                                 "x$(whoami)", "x`y", "x\ny", None, 7])
def test_a_driver_name_is_checked_before_it_is_put_in(bad):
    with pytest.raises(KdRefused):
        build_query("driver_object", bad)


@pytest.mark.parametrize("bad", ["0xZZ", "ffff8000", "0x", "0x" + "f" * 17, "0x1 g", "-1", None, 7])
def test_an_address_is_checked_before_it_is_put_in(bad):
    with pytest.raises(KdRefused):
        build_query("process_protection", bad)


@pytest.mark.parametrize("name", ["", "   ", "nope", "driver_object; g", None, 7, "DRIVER_OBJECT"])
def test_an_unknown_query_name_is_refused(name):
    with pytest.raises(KdRefused):
        build_query(name, "WdFilter")


def test_the_queries_ask_the_questions_the_design_names():
    assert QUERIES["driver_object"]["command"].startswith("!drvobj ")
    assert QUERIES["driver_object"]["command"].rstrip().endswith("7")
    assert QUERIES["minifilters"]["command"] == "!fltkd.filters"
    assert "PspCreateProcessNotifyRoutine" in QUERIES["process_callbacks"]["command"]
    assert "PspCreateThreadNotifyRoutine" in QUERIES["thread_callbacks"]["command"]
    assert "PspLoadImageNotifyRoutine" in QUERIES["image_callbacks"]["command"]
    assert "Protection" in QUERIES["process_protection"]["command"]


def test_a_built_query_puts_the_argument_where_it_belongs():
    assert build_query("driver_object", "WdFilter") == "!drvobj WdFilter 7"
    assert build_query("minifilters") == "!fltkd.filters"
    assert "0xffff8000" in build_query("process_protection", "0xffff8000")


def test_q_is_refused_because_it_would_end_the_debugger_mid_answer():
    """The session ends kd itself; a `q` typed into the console would end it under an answer."""
    with pytest.raises(KdRefused) as exc:
        check_command("q")
    assert "CLOSE" in str(exc.value)
    with pytest.raises(KdRefused):
        check_command("lm; q")


