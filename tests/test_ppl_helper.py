"""The helper of the inside view: it answers what `ppl_grant.HelperReader` asks, one JSON line each.

What these tests hold it to:

  * an answer HelperReader cannot read. The rundlauf through `HelperReader` must give the
    same syscall measurement as reading the process directly.
  * a helper that ends on the first bad line. An unknown command, a wrong argument or a read
    over 1 MiB is an `error` answer, and the next line is served.
  * a dump anywhere. Only under `C:\\tools\\ppl\\dumps\\`; any other path is refused unwritten.
"""

import json

import pytest

import ppl_grant
import ppl_helper
import syscall_scan

NTDLL_BASE = 0x7FFA00000000


class FakeReader(syscall_scan.ProcessReader):
    def __init__(self):
        self.memory = {NTDLL_BASE: b"\x4c\x8b\xd1\xb8\x18\x00\x00\x00"}

    def view(self):
        return "arm64"

    def build(self):
        return "26300.10251"

    def modules(self):
        return [{"name": "ntdll.dll", "base": NTDLL_BASE, "size": 0x200000,
                 "path": r"C:\Windows\System32\ntdll.dll"}]

    def modules_whole(self):
        return self.modules()

    def read(self, addr, size):
        data = self.memory.get(addr)
        return data[:size] if data is not None and len(data) >= size else None

    def region(self, addr):
        return syscall_scan.Region(state=0x1000, type=0x1000000, path=r"C:\Windows\System32\ntdll.dll",
                                   base=NTDLL_BASE, size=0x1000, protect=0x20)


def _serve(lines, dump=None):
    out = []
    ppl_helper.serve(FakeReader(), iter(lines), out.append, dump=dump or (lambda path: 4096))
    return [json.loads(line) for line in out]


def test_every_command_is_answered_with_one_json_line():
    answers = _serve(["view", "build", "modules", f"read {NTDLL_BASE} 4", f"region {hex(NTDLL_BASE)}",
                      r"dump C:\tools\ppl\dumps\msmpeng.dmp", "quit", "view"])
    assert answers[0] == {"view": "arm64"}
    assert answers[1] == {"build": "26300.10251"}
    assert answers[2]["complete"] is True and answers[2]["modules"][0]["name"] == "ntdll.dll"
    assert answers[3] == {"read": "4c8bd1b8"}
    assert answers[4]["region"] == {"state": 0x1000, "type": 0x1000000, "protect": 0x20, "base": NTDLL_BASE,
                                    "size": 0x1000, "path": r"C:\Windows\System32\ntdll.dll"}
    assert answers[5] == {"dump": {"path": r"C:\tools\ppl\dumps\msmpeng.dmp", "size": 4096}}
    assert len(answers) == 6, "quit ends the loop"


@pytest.mark.parametrize("line", ["frobnicate", "read", "read 0x10", "read x y", f"read {NTDLL_BASE} 2000000",
                                  "region", "dump", r"dump C:\Windows\Temp\x.dmp",
                                  r"dump C:\tools\ppl\dumps\..\..\x.dmp", ""])
def test_a_bad_line_is_an_error_and_the_next_is_served(line):
    answers = _serve([line, "view"])
    assert "error" in answers[0] and answers[1] == {"view": "arm64"}


def test_an_unreadable_read_is_an_error_not_an_empty_answer():
    assert "error" in _serve([f"read {NTDLL_BASE + 0x100} 4"])[0]


def test_a_failing_dump_is_an_error():
    def broken(path):
        raise OSError("MiniDumpWriteDump failed")
    assert "MiniDumpWriteDump failed" in _serve([r"dump C:\tools\ppl\dumps\a.dmp"], dump=broken)[0]["error"]


def test_the_dump_path_rule():
    assert ppl_helper.dump_path_allowed(r"C:\tools\ppl\dumps\a.dmp")
    assert ppl_helper.dump_path_allowed(r"c:\TOOLS\ppl\dumps\b.dmp")
    for path in (r"C:\tools\ppl\dumps", r"C:\tools\ppl\dumps\sub\a.dmp", r"C:\tools\ppl\dumps\..\a.dmp",
                 r"D:\tools\ppl\dumps\a.dmp", "a.dmp", None):
        assert not ppl_helper.dump_path_allowed(path), path


def test_helper_reader_through_the_helper_measures_what_a_direct_read_measures():
    reader = FakeReader()

    def run(args):
        out = []
        ppl_helper.serve(reader, iter([" ".join(args)]), out.append, dump=lambda path: 0)
        return out[0]

    through = ppl_grant.HelperReader(run)
    assert through.view() == "arm64" and through.build() == "26300.10251"
    assert through.modules() == reader.modules() and through.modules_whole() == reader.modules()
    assert through.read(NTDLL_BASE, 4) == reader.read(NTDLL_BASE, 4)
    assert through.region(NTDLL_BASE) == reader.region(NTDLL_BASE)
