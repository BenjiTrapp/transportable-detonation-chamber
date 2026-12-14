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
