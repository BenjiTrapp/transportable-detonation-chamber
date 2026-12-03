"""The driver inventory and the four sources it merges (webui/driver_inventory.py).

Pure logic: a fake machine goes in through the `SystemReader` contract and
inventory rows come out, so nothing here needs Windows - which is what the
contract exists for. Whether a file is a driver at all is decided against the two
PE fixtures in tests/samples/drivers; make_driver_samples.py there says how they
were made.
"""

import ntpath
import os
import sys

from conftest import make_pe
from driver_inventory import collect, identify

SAMPLES = os.path.join(os.path.dirname(__file__), "samples", "drivers")
sys.path.insert(0, SAMPLES)
import make_driver_samples                                          # noqa: E402 - after sys.path


def read_bytes(name):
    with open(os.path.join(SAMPLES, name), "rb") as f:
        return f.read()


def driver_pe(*imports):
    """A minimal PE with the native subsystem, importing the `(module, (function, ...))` pairs given."""
    return make_pe(subsystem=1, imports=imports)


def module(path=r"C:\a.sys", *, base=0xFFFFF80012340000, size=0x8000):
    """A loaded kernel module as `kernel_modules` reports one."""
    return {"name": ntpath.basename(path), "path": path, "base": base, "size": size}


def service(name="s", path=r"C:\s.sys", start=1):
    """A kernel service as `kernel_services` reports one."""
    return {"service": name, "image_path": path, "start": start}


class FakeReader:
    """A machine as data: the `SystemReader` the inventory reads everything through.

    `modules`, `services` and `files` are the three system sources. A path exists
    where `files`, `data` or `unreadable` names it; `unreadable` are the ones whose
    bytes cannot be had, `data` holds the bytes of a path and every other existing
    file reads as a two-byte stub, because `collect` only asks whether it can be
    read. Paths fold case, as a Windows file system does. `reads` is every path
    whose bytes were asked for, in order.
    """

    def __init__(self, *, modules=(), services=(), files=(), unreadable=(), data=None):
        self.modules, self.services, self.files = list(modules), list(services), list(files)
        self.unreadable, self.data = set(unreadable), dict(data or {})
        self.reads = []

    def kernel_modules(self):
        return [dict(m) for m in self.modules]

    def kernel_services(self):
        return [dict(s) for s in self.services]

    def driver_files(self):
        return list(self.files)

    def read_file(self, path):
        self.reads.append(path)
        if self._found(path, self.unreadable):
            raise PermissionError(f"access is denied: {path}")
        if self.stat(path) is None:
            raise FileNotFoundError(path)
        return self.data.get(self._found(path, self.data), b"MZ")

    def stat(self, path):
        key = self._found(path, self.data)
        if key:
            return {"size": len(self.data[key])}
        if self._found(path, set(self.files) | self.unreadable):
            return {"size": 2}
        return None

    def _found(self, path, paths):
        """The spelling of `path` in `paths`, None where it is not among them."""
        return next((p for p in paths if p.lower() == path.lower()), None)


# --- identify: is this a driver at all ------------------------------------------------------

def test_identify_names_a_wdm_driver():
    assert identify(read_bytes("tiny.sys"))["kind"] == "wdm"


def test_identify_reports_the_architecture_and_the_subsystem_it_read():
    assert identify(read_bytes("tiny.sys")) == {"kind": "wdm", "arch": "x64", "subsystem": 1, "detail": None}


def test_a_kmdf_driver_and_a_minifilter_are_told_apart_by_what_they_import():
    assert identify(driver_pe(("wdfldr.sys", ("WdfVersionBind",))))["kind"] == "kmdf"
    assert identify(driver_pe(("fltmgr.sys", ("FltRegisterFilter",))))["kind"] == "minifilter"
    assert identify(driver_pe(("hal.dll", ("KeQueryPerformanceCounter",))))["kind"] == "wdm"
    # a KMDF minifilter imports both; what it registers with says more than what it was built with
    both = driver_pe(("wdfldr.sys", ("WdfVersionBind",)), ("fltmgr.sys", ("FltRegisterFilter",)))
    assert identify(both)["kind"] == "minifilter"


def test_identify_refuses_a_renamed_dll_with_a_reason():     # Review Focus 2
    out = identify(read_bytes("renamed.sys"))
    assert out["kind"] == "unknown" and out["detail"]


def test_identify_refuses_a_native_image_that_imports_no_kernel_module():    # Review Focus 2
    """The subsystem alone is not a driver. A native image that resolves its
    kernel calls at run time imports none of the four and reads as unknown with
    the reason - never as a driver on the strength of its subsystem."""
    out = identify(make_pe(subsystem=1))
    assert out["kind"] == "unknown" and "ntoskrnl.exe" in out["detail"]
    assert (out["arch"], out["subsystem"]) == ("x64", 1)


def test_identify_survives_a_truncated_file():               # Review Focus 2
    assert identify(b"MZ")["kind"] == "unknown"
    out = identify(b"")                 # and the reason stands where there is no header to read a field from
    assert out["detail"] and (out["arch"], out["subsystem"]) == (None, None)


def test_without_pefile_nothing_is_a_driver_and_nothing_raises(monkeypatch):
    """`collect` finds the files without pefile; `identify` is the half that needs
    it, and without it the answer is unknown with that as the reason - never a
    kind, and never an exception out of a tab that is still worth opening."""
    import sys
    monkeypatch.setitem(sys.modules, "pefile", None)             # `import pefile` raises ImportError
    out = identify(read_bytes("tiny.sys"))
    assert (out["kind"], out["detail"]) == ("unknown", "pefile is not available")


def test_the_fixtures_are_the_pe_files_the_refusal_rests_on():
    """Refusing renamed.sys says something only because that file really is a PE
    and simply not a driver, and naming tiny.sys says something only because that
    one really is native and imports the kernel. Both are held to it here, so
    neither can decay into a blob that happens to pass."""
    import pefile
    facts = {}
    for name in ("tiny.sys", "renamed.sys"):
        pe = pefile.PE(data=read_bytes(name))
        try:
            facts[name] = (pe.OPTIONAL_HEADER.Subsystem,
                           {entry.dll.decode().lower() for entry in pe.DIRECTORY_ENTRY_IMPORT})
        finally:
            pe.close()
    assert facts == {"tiny.sys": (1, {"ntoskrnl.exe"}), "renamed.sys": (3, {"kernel32.dll"})}


# --- collect: the four sources -------------------------------------------------------------

def test_make_pe_defaults_still_write_the_committed_samples():
    for name, how in make_driver_samples.SAMPLES.items():
        assert make_pe(**how) == read_bytes(name)


def test_an_empty_machine_yields_no_rows():
    assert collect(FakeReader()) == []


def test_a_service_pointing_at_a_deleted_file_is_missing():  # Review Focus 4
    found = collect(FakeReader(services=[{"service": "ghost", "image_path": r"C:\gone.sys"}]))
    assert [f.state for f in found] == ["missing"]


def test_an_unreadable_file_is_unreadable_and_the_rest_continues():   # Review Focus 4
    found = collect(FakeReader(files=[r"C:\a.sys", r"C:\b.sys"], unreadable={r"C:\a.sys"}))
    assert {f.state for f in found} == {"unreadable", "ok"}
    # the row that failed carries the reason, and it did not take its neighbour with it
    assert [(f.path, bool(f.detail)) for f in found] == [(r"C:\a.sys", True), (r"C:\b.sys", False)]


def test_a_reader_that_answers_no_bytes_has_not_read_the_file():
    """A reader hands over bytes or raises. One that answers None has done
    neither, and `ok` would claim its file was read - so the row says
    `unreadable`, which is what happened."""
    class Silent(FakeReader):
        def read_file(self, path):
            return None

    found = collect(Silent(files=[r"C:\a.sys"]))
    assert [(f.state, bool(f.detail)) for f in found] == [("unreadable", True)]


def test_a_loaded_module_wins_over_the_same_path_on_disk():
    found = collect(FakeReader(modules=[{"name": "a.sys", "path": r"C:\a.sys", "base": 1, "size": 2}],
                               files=[r"C:\a.sys"]))
    assert [f.source for f in found] == ["loaded"]


def test_every_source_is_represented():
    found = collect(FakeReader(modules=[module()], files=[r"C:\d.sys"],
                               services=[{"service": "s", "image_path": r"C:\s.sys"}]),
                    dropped=[r"C:\drop.sys"], uploaded=[r"C:\up.sys"])
    assert {f.source for f in found} == {"loaded", "disk", "dropped", "uploaded"}


def test_a_service_names_the_row_it_points_at():
    found = collect(FakeReader(services=[service("vuln", r"C:\temp\vuln.sys")], files=[r"C:\temp\vuln.sys"]))
    assert [(f.source, f.service, f.state) for f in found] == [("disk", "vuln", "ok")]


def test_a_dropped_driver_that_is_loaded_keeps_both_facts():
    """One row per file, and the row loses nothing. `loaded` and `disk` are states
    of the machine that `base` and `size` still say; that a sample dropped this
    file is recorded nowhere else, so the drop is the source."""
    found = collect(FakeReader(modules=[module(r"C:\temp\vuln.sys")]), dropped=[r"C:\temp\vuln.sys"])
    assert [(f.source, f.base, f.size) for f in found] == [("dropped", 0xFFFFF80012340000, 0x8000)]


def test_a_loaded_module_whose_file_is_gone_is_missing_and_keeps_its_base():
    """The driver is in the kernel and its file was deleted behind it. `base` and
    `size` are the loaded image's and not the file's, so they stand while the row
    says that nothing is at the path any more."""
    found = collect(FakeReader(modules=[module(r"C:\temp\vuln.sys")]))
    assert [(f.state, f.base, f.size) for f in found] == [("missing", 0xFFFFF80012340000, 0x8000)]
    assert found[0].detail


def test_the_same_file_under_two_spellings_is_one_row_read_once():
    """A kernel service's image path carries the `\\??\\` prefix of the object
    namespace and whatever case somebody typed; a drop list carries the path as the
    file system spells it. One file, one row, one read - and the source that won
    says where the row's path came from, while the service name survives the merge."""
    reader = FakeReader(services=[service("vuln", r"\??\C:\Temp\VULN.sys")],
                        data={r"C:\temp\vuln.sys": read_bytes("tiny.sys")})
    found = collect(reader, dropped=[r"C:\temp\vuln.sys"])
    assert [(f.path, f.source, f.service, f.state) for f in found] == [
        (r"C:\temp\vuln.sys", "dropped", "vuln", "ok")]
    assert reader.reads == [r"C:\temp\vuln.sys"]


def test_an_uploaded_file_nobody_else_knows_is_its_own_row():
    found = collect(FakeReader(), uploaded=[r"C:\uploads\vuln.sys"],
                    dropped=[r"C:\temp\dropped.sys"])
    assert [(f.path, f.source, f.service, f.base) for f in found] == [
        (r"C:\temp\dropped.sys", "dropped", None, None),
        (r"C:\uploads\vuln.sys", "uploaded", None, None)]


def test_collect_and_build_call_check_before_every_row():
    """The inventory's deadline is cooperative: `check` is asked before each file is
    read, so a run that has overstayed stops at the next file and not at the end."""
    reader = FakeReader(files=[r"C:\a.sys", r"C:\b.sys"])
    seen = []
    collect(reader, check=lambda: seen.append(len(reader.reads)))
    assert seen == [0, 1]                     # once before each row, before its read


def test_a_check_that_raises_stops_collect_before_the_next_read():
    reader = FakeReader(files=[r"C:\a.sys", r"C:\b.sys"])

    def check():
        if reader.reads:
            raise TimeoutError("past the deadline")
    try:
        collect(reader, check=check)
    except TimeoutError:
        pass
    else:
        raise AssertionError("the check's exception was swallowed")
    assert reader.reads == [r"C:\a.sys"]
