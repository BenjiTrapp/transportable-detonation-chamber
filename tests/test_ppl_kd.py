"""The kd commands of a PPL grant on the arm64 box, and the reading of their answers.

What these tests hold the module to:

  * the wrong process. The EPROCESS address comes only from the block whose own `Cid:` is the
    PID asked for - never from a `ParentCid:`, never from another block of the same answer.
  * a write of any other value. `write_command` builds `eb` only for 0x31 and for the byte the
    caller read before the grant; every other value is a ValueError before a command exists.
  * an answer kd could not give read as a value. A missing symbol, a localized error, an empty
    answer or none at all is None in every reader, never a guessed address or byte.
"""

import pytest

import ppl_kd

PROCESS_BLOCK = ("PROCESS ffffb10c`2a1e8080\n"
                 "    SessionId: 1  Cid: 1d08    Peb: 7ff6d000  ParentCid: 1a2c\n"
                 "    DirBase: 1ab2c3000  ObjectTable: ffff8a0c`12345680  HandleCount: 123.\n"
                 "    Image: python.exe\n")

TWO_BLOCKS = ("PROCESS ffffb10c`11110080\n"
              "    SessionId: 1  Cid: 1a2c    Peb: 7ff6d000  ParentCid: 1d08\n"
              "    Image: explorer.exe\n"
              "\n"
              "PROCESS ffffb10c2a1e8080\n"
              "    SessionId: 1  Cid: 1d08    Peb: 7ff6d000  ParentCid: 1a2c\n"
              "    Image: python.exe\n")

OFFSET = "nt!_EPROCESS\n   +0x5fa Protection : _PS_PROTECTION\n"

BYTE = "ffffb10c`2a1e867a  72                                               r\n"

UNREADABLE = ["Symbol nt!_EPROCESS not found.",
              "Fehler: Das Symbol nt!_EPROCESS wurde nicht gefunden.",
              "",
              None]


def test_the_constants():
    assert ppl_kd.PROTECTION_PPL_AM == 0x31
    assert ppl_kd.SYSTEM_PROTECTION == 0x72
    assert ppl_kd.SYSTEM_PID == 4
    assert ppl_kd.OFFSET_COMMAND == "dt nt!_EPROCESS Protection"


def test_process_command_and_eprocess():
    assert ppl_kd.process_command(0x1d08) == "!process 0n7432 0"
    assert ppl_kd.process_command(4) == "!process 0n4 0"
    assert ppl_kd.eprocess_of(PROCESS_BLOCK, 0x1d08) == 0xffffb10c2a1e8080
    assert ppl_kd.image_of(PROCESS_BLOCK) == "python.exe"
    assert ppl_kd.eprocess_of(PROCESS_BLOCK, 4) is None
    # a ParentCid is not the process's own Cid
    assert ppl_kd.eprocess_of(PROCESS_BLOCK, 0x1a2c) is None


def test_eprocess_comes_from_the_block_of_the_pid():
    assert ppl_kd.eprocess_of(TWO_BLOCKS, 0x1d08) == 0xffffb10c2a1e8080     # without the backtick
    assert ppl_kd.eprocess_of(TWO_BLOCKS, 0x1a2c) == 0xffffb10c11110080


@pytest.mark.parametrize("pid", [-1, True, "4", 4.0, None])
def test_process_command_refuses_what_is_not_a_pid(pid):
    with pytest.raises(ValueError):
        ppl_kd.process_command(pid)


def test_protection_offset():
    assert ppl_kd.protection_offset(OFFSET) == 0x5fa
    assert ppl_kd.protection_offset(OFFSET + "   +0x87a Protection : _PS_PROTECTION\n") is None


def test_byte_command_and_byte_at():
    assert ppl_kd.byte_command(0xffffb10c2a1e867a) == "db 0xffffb10c2a1e867a L1"
    assert ppl_kd.byte_at(BYTE, 0xffffb10c2a1e867a) == 0x72
    assert ppl_kd.byte_at(BYTE.replace("`", ""), 0xffffb10c2a1e867a) == 0x72
    assert ppl_kd.byte_at(BYTE, 0xffffb10c2a1e867b) is None
    assert ppl_kd.byte_at("ffffb10c`2a1e867a  ??\n", 0xffffb10c2a1e867a) is None


def test_byte_at():
    assert ppl_kd.byte_at(BYTE, 0xffffb10c2a1e867a) == 0x72


def test_write_command_only_writes_the_two_values():
    a = 0xffffb10c2a1e867a
    assert ppl_kd.write_command(a, 0x31, original=0) == "eb 0xffffb10c2a1e867a 31"
    assert ppl_kd.write_command(a, 0, original=0) == "eb 0xffffb10c2a1e867a 00"
    with pytest.raises(ValueError):
        ppl_kd.write_command(a, 0x72, original=0)
    with pytest.raises(ValueError):
        ppl_kd.write_command(a, 0x131, original=0x131)
    with pytest.raises(ValueError):
        ppl_kd.write_command(a, True, original=1)
    with pytest.raises(ValueError):
        ppl_kd.write_command(-1, 0x31, original=0)


@pytest.mark.parametrize("output", UNREADABLE)
def test_unreadable_answers_give_none(output):
    assert ppl_kd.eprocess_of(output, 0x1d08) is None
    assert ppl_kd.image_of(output) is None
    assert ppl_kd.protection_offset(output) is None
    assert ppl_kd.byte_at(output, 0xffffb10c2a1e867a) is None


# --- KdGrant: the fixed sequence of a grant and its clear -------------------------------------

import ppl_grant  # noqa: E402

SYSTEM_EP = 0xffffb10c00001040
HELPER_EP = 0xffffb10c2a1e8080
HELPER_PID = 0x1d08
OFF = 0x5fa


def _process(eprocess, pid, image):
    return (f"PROCESS {eprocess:016x}\n    SessionId: 1  Cid: {pid:04x}    Peb: 7ff6d000  ParentCid: 0004\n"
            f"    Image: {image}\n")


def _db(addr, value):
    return f"{addr >> 32:08x}`{addr & 0xffffffff:08x}  {value:02x}                                               .\n"


class FakeKd:
    """kd's answers to the grant's commands, and every command asked, in order."""

    def __init__(self, system_byte=0x72, helper_byte=0x00, helper_image="python.exe", second=None,
                 offset_answer=OFFSET):
        self.asked = []
        self.bytes = {SYSTEM_EP + OFF: system_byte, HELPER_EP + OFF: helper_byte}
        self.helper = (HELPER_EP, helper_image)
        self.second = second            # what the second !process of the helper answers instead
        self.offset_answer = offset_answer
        self.helper_asks = 0

    def __call__(self, command):
        self.asked.append(command)
        if command == ppl_kd.OFFSET_COMMAND:
            return self.offset_answer
        if command == ppl_kd.process_command(4):
            return _process(SYSTEM_EP, 4, "System")
        if command == ppl_kd.process_command(HELPER_PID):
            self.helper_asks += 1
            if self.helper_asks >= 2 and self.second is not None:
                return self.second
            return _process(self.helper[0], HELPER_PID, self.helper[1])
        if command.startswith("db "):
            addr = int(command.split()[1], 16)
            return _db(addr, self.bytes.get(addr, 0)) if addr in self.bytes else "??"
        if command.startswith("eb "):
            _, addr, value = command.split()
            self.bytes[int(addr, 16)] = int(value, 16)
            return ""
        return "unknown command"


def test_a_grant_writes_31_and_clear_writes_the_original():
    kd = FakeKd()
    grant = ppl_grant.KdGrant(kd)
    token = grant.grant(HELPER_PID, "python.exe")
    assert token == {"pid": HELPER_PID, "eprocess": HELPER_EP, "offset": OFF, "original": 0}
    assert kd.asked == [ppl_kd.OFFSET_COMMAND, ppl_kd.process_command(4), ppl_kd.byte_command(SYSTEM_EP + OFF),
                        ppl_kd.process_command(HELPER_PID), ppl_kd.byte_command(HELPER_EP + OFF),
                        ppl_kd.process_command(HELPER_PID), f"eb 0x{HELPER_EP + OFF:x} 31",
                        ppl_kd.byte_command(HELPER_EP + OFF)]
    assert kd.bytes[HELPER_EP + OFF] == 0x31 and kd.bytes[SYSTEM_EP + OFF] == 0x72
    kd.asked.clear()
    assert grant.clear(token) is True
    assert kd.asked == [ppl_kd.process_command(HELPER_PID), f"eb 0x{HELPER_EP + OFF:x} 00",
                        ppl_kd.byte_command(HELPER_EP + OFF)]
    assert kd.bytes[HELPER_EP + OFF] == 0


def _no_write(kd):
    return not any(c.startswith("eb ") for c in kd.asked)


def test_no_write_when_the_offset_check_fails():
    kd = FakeKd(system_byte=0x00)
    with pytest.raises(ppl_grant.GrantRefused, match="offset check failed"):
        ppl_grant.KdGrant(kd).grant(HELPER_PID, "python.exe")
    assert _no_write(kd)


def test_no_write_without_symbols():
    kd = FakeKd(offset_answer="Symbol nt!_EPROCESS not found.")
    with pytest.raises(ppl_grant.GrantRefused):
        ppl_grant.KdGrant(kd).grant(HELPER_PID, "python.exe")
    assert _no_write(kd)


@pytest.mark.parametrize("second", [_process(HELPER_EP + 0x1000, HELPER_PID, "python.exe"),
                                    _process(HELPER_EP, HELPER_PID, "notepad.exe"), ""])
def test_the_write_is_refused_when_the_process_changed(second):
    kd = FakeKd(second=second)
    with pytest.raises(ppl_grant.GrantRefused):
        ppl_grant.KdGrant(kd).grant(HELPER_PID, "python.exe")
    assert _no_write(kd)


def test_another_image_is_not_granted():
    kd = FakeKd(helper_image="notepad.exe")
    with pytest.raises(ppl_grant.GrantRefused):
        ppl_grant.KdGrant(kd).grant(HELPER_PID, "python.exe")
    assert _no_write(kd)


def test_an_already_protected_process_is_not_touched():
    kd = FakeKd(helper_byte=0x41)
    with pytest.raises(ppl_grant.GrantRefused, match="already protected"):
        ppl_grant.KdGrant(kd).grant(HELPER_PID, "python.exe")
    assert _no_write(kd)


def test_a_write_that_did_not_take_is_refused():
    kd = FakeKd()
    real = kd.__call__

    def ignore_writes(command):
        return "" if command.startswith("eb ") else real(command)

    with pytest.raises(ppl_grant.GrantRefused):
        ppl_grant.KdGrant(ignore_writes).grant(HELPER_PID, "python.exe")


def test_clear_of_a_process_that_is_gone_is_done():
    kd = FakeKd()
    grant = ppl_grant.KdGrant(kd)
    token = grant.grant(HELPER_PID, "python.exe")
    kd.helper_asks = 0
    kd.second = None
    kd.helper = (HELPER_EP, "python.exe")
    gone = lambda command: "" if command == ppl_kd.process_command(HELPER_PID) else kd(command)
    assert ppl_grant.KdGrant(gone).clear(token) is True
    assert kd.bytes[HELPER_EP + OFF] == 0x31, "a process that is gone is not written to"
    other = lambda command: (_process(HELPER_EP + 0x2000, HELPER_PID, "python.exe")
                             if command == ppl_kd.process_command(HELPER_PID) else kd(command))
    assert ppl_grant.KdGrant(other).clear(token) is True
    assert not any(c.startswith("eb ") and int(c.split()[1], 16) != HELPER_EP + OFF for c in kd.asked)


@pytest.mark.parametrize("command", ["eb 0x1 72", "ed 0xffffb10c2a1e867a 31", "!process 0 0; eb 0x1 31",
                                     "eb 0x1 31\n", "db 0x1 L100", "!process 0n4 7", "dt nt!_KPROCESS"])
def test_ask_fixed_refuses_other_commands(command):
    manager = kd_session.KdSessions(exe=["unused"])
    with pytest.raises(ValueError):
        manager.ask_fixed("no-session", command)


def test_ask_fixed_takes_the_grant_commands(monkeypatch):
    manager = kd_session.KdSessions(exe=["unused"])
    seen = []
    monkeypatch.setattr(manager, "_ask", lambda sid, command, timeout: seen.append((sid, command)) or "ok")
    for command in (ppl_kd.OFFSET_COMMAND, ppl_kd.process_command(7432), ppl_kd.byte_command(0xffffb10c2a1e867a),
                    "eb 0xffffb10c2a1e867a 31", "eb 0xffffb10c2a1e867a 00"):
        assert manager.ask_fixed("s1", command) == "ok"
    assert [c for _, c in seen][-1] == "eb 0xffffb10c2a1e867a 00"


def test_the_console_still_refuses_eb():
    with pytest.raises(kd_session.KdRefused):
        kd_session.check_command("eb 0x1 31")


import kd_session  # noqa: E402


def test_a_write_whose_read_back_is_wrong_is_taken_back():
    """A process raised to PPL cannot be ended by TDC any more: a grant that did not read back as 0x31
    writes the original back before it says so, so nothing is left half-raised."""
    kd = FakeKd()
    real = kd.__call__
    reads = {"n": 0}

    def wrong_read_back(command):
        if command == ppl_kd.byte_command(HELPER_EP + OFF):
            reads["n"] += 1
            if reads["n"] == 2:                 # the read back after the write
                return _db(HELPER_EP + OFF, 0x11)
        return real(command)

    with pytest.raises(ppl_grant.GrantRefused, match="did not take"):
        ppl_grant.KdGrant(wrong_read_back).grant(HELPER_PID, "python.exe")
    writes = [c for c in kd.asked if c.startswith("eb ")]
    assert writes == [f"eb 0x{HELPER_EP + OFF:x} 31", f"eb 0x{HELPER_EP + OFF:x} 00"]
    assert kd.bytes[HELPER_EP + OFF] == 0


# kd's answers as the arm64 box gave them (2026-12-15, build 26300.10251): the first line carries the prompt
REAL_PROCESS_4 = ("lkd> Searching for Process with Cid == 4\nPROCESS ffffb489446b2080\n"
                  "    SessionId: none  Cid: 0004    Peb: 00000000  ParentCid: 0000\n"
                  "    DirBase: 400aa000  ObjectTable: ffff8f00e3231080  HandleCount: 2353.\n    Image: System")
REAL_DB = "lkd> ffffb489`446b273a  72                                               r"


def test_the_answers_of_the_arm64_box_are_read():
    assert ppl_kd.eprocess_of(REAL_PROCESS_4, 4) == 0xffffb489446b2080
    assert ppl_kd.image_of(REAL_PROCESS_4) == "System"
    assert ppl_kd.byte_at(REAL_DB, 0xffffb489446b2080 + 0x6ba) == 0x72
    assert ppl_kd.byte_at("kd> " + BYTE, 0xffffb10c2a1e867a) == 0x72
    assert ppl_kd.protection_offset("lkd>    +0x6ba Protection : _PS_PROTECTION") == 0x6ba
    assert ppl_kd.eprocess_of("lkd> " + PROCESS_BLOCK, 0x1d08) == 0xffffb10c2a1e8080
    # a prompt does not make a number out of something else
    assert ppl_kd.byte_at("lkd> lkd> ffffb489`446b273a  72", 0xffffb489446b273a) is None
