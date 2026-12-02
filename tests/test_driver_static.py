"""The import pass over a driver's bytes (webui/driver_static.py).

Pure logic: the bytes of a driver go in and findings come out, so nothing here needs Windows or
Flask. The drivers are built per test by `conftest.make_pe` - native subsystem, importing from
ntoskrnl.exe - with the strings a test wants in a section behind the import data, so that this
repository carries no vendored binary. tiny.sys and renamed.sys in tests/samples/drivers are the
two committed ones.

The address a finding must carry is looked up by `iat` and `string_va`, which ask pefile and the
bytes themselves and share no arithmetic with the implementation: a test that computed the address
the way the code does would agree with it whatever it did.
"""

import os

import pefile
import pytest

from conftest import make_pe
from driver_static import (ACCESS_CHECKS, MEMORY_PRIMITIVES, MODEL_PRIMITIVES, PROCESS_PRIMITIVES,
                           RUNTIME_RESOLVERS, flag_severity, import_pass, make_flag, sorted_flags)

SAMPLES = os.path.join(os.path.dirname(__file__), "samples", "drivers")

PHYS_MEM = "\\Device\\PhysicalMemory"
SDDL_EVERYONE = "D:P(A;;GA;;;SY)(A;;GA;;;WD)"
ALL_LISTED_APIS = (*MEMORY_PRIMITIVES, *PROCESS_PRIMITIVES, *MODEL_PRIMITIVES, "ZwMapViewOfSection", "IoCreateDevice")


def read_bytes(name):
    with open(os.path.join(SAMPLES, name), "rb") as f:
        return f.read()


def driver(imports=(), strings=(), ascii_strings=(), overlay=None):
    """A native PE importing `imports` from ntoskrnl.exe, with `strings` (UTF-16LE) and `ascii_strings` in
    a second section and `overlay` (UTF-16LE) appended behind the last one."""
    blob = b"".join(s.encode("utf-16-le") + b"\0\0" for s in strings)
    blob += b"".join(s.encode("ascii") + b"\0" for s in ascii_strings)
    sections = ((".rdata", blob),) if blob else ()
    data = make_pe(subsystem=1, imports=(("ntoskrnl.exe", tuple(imports)),), sections=sections)
    return data + overlay.encode("utf-16-le") if overlay else data


def only(flags, type):
    found = [f for f in flags if f["type"] == type]
    assert len(found) == 1, (type, flags)
    return found[0]


def has(out, type):
    return any(f["type"] == type for f in out["flags"])


def iat(data, api):
    """The address of an API's IAT slot: ImageBase + FirstThunk + the slot's index in its module's table."""
    pe = pefile.PE(data=data)
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        for index, imp in enumerate(entry.imports):
            if imp.name == api.encode():
                return pe.OPTIONAL_HEADER.ImageBase + entry.struct.FirstThunk + 8 * index
    raise AssertionError(api)


def string_va(data, text, *, wide=True):
    """The address of a string: where its bytes sit in the file, and the section that holds them."""
    needle = text.encode("utf-16-le") if wide else text.encode("ascii")
    offset = data.find(needle)
    assert offset != -1 and data.find(needle, offset + 1) == -1, text
    pe = pefile.PE(data=data)
    return pe.OPTIONAL_HEADER.ImageBase + pe.get_rva_from_offset(offset)


def all_string_vas(data, text, *, wide):
    """Every address `text` has in the image, in file order."""
    needle = text.encode("utf-16-le") if wide else text.encode("ascii")
    pe = pefile.PE(data=data)
    base, found, at = pe.OPTIONAL_HEADER.ImageBase, [], data.find(needle)
    while at != -1:
        found.append(base + pe.get_rva_from_offset(at))
        at = data.find(needle, at + 1)
    return found


def inside_image(data, va):
    pe = pefile.PE(data=data)
    base = pe.OPTIONAL_HEADER.ImageBase
    return base <= va < base + pe.OPTIONAL_HEADER.SizeOfImage


def flag(severity, address="0x140001000"):
    return {"type": "t", "severity": severity, "detail": "", "address": address, "evidence": {}}


# --- the primitives ------------------------------------------------------------------------------


def test_a_memory_primitive_is_flagged_at_its_iat_slot():
    data = driver(imports=("MmMapIoSpace", "IoCreateDevice"))
    f = only(import_pass(data)["flags"], "memory_primitive")
    assert f["severity"] == "high" and f["address"] == hex(iat(data, "MmMapIoSpace"))
    assert f["evidence"]["basis"] == "import" and f["evidence"]["why"]


@pytest.mark.parametrize("table, type", [(MEMORY_PRIMITIVES, "memory_primitive"),
                                         (PROCESS_PRIMITIVES, "process_primitive"),
                                         (MODEL_PRIMITIVES, "model_primitive")])
def test_every_listed_primitive_is_flagged_with_its_severity_at_its_own_slot(table, type):
    data = driver(imports=tuple(table))
    flags = [f for f in import_pass(data)["flags"] if f["type"] == type]
    assert {f["evidence"]["api"]: f["severity"] for f in flags} == dict(table)
    for f in flags:
        assert f["address"] == hex(iat(data, f["evidence"]["api"])) and "needs_corroboration" not in f


def test_the_tables_are_the_briefs():
    assert MEMORY_PRIMITIVES == {"MmMapIoSpace": "high", "MmMapIoSpaceEx": "high", "MmCopyVirtualMemory": "high",
                                 "MmGetPhysicalAddress": "medium", "MmMapLockedPagesSpecifyCache": "low"}
    assert set(PROCESS_PRIMITIVES.values()) == {"medium"} and len(PROCESS_PRIMITIVES) == 5
    assert set(MODEL_PRIMITIVES.values()) == {"low"} and len(MODEL_PRIMITIVES) == 6
    assert ACCESS_CHECKS == ("SeAccessCheck", "SeSinglePrivilegeCheck", "SePrivilegeCheck", "SeTokenIsAdmin",
                             "IoIsSystemThread")
    assert RUNTIME_RESOLVERS == ("MmGetSystemRoutineAddress", "FltGetRoutineAddress")


def test_every_flag_has_an_address_inside_the_image():          # Anti-Ziel
    data = driver(imports=ALL_LISTED_APIS, strings=[PHYS_MEM, SDDL_EVERYONE])
    flags = import_pass(data)["flags"]
    assert len(flags) > 10
    for f in flags:
        assert inside_image(data, int(f["address"], 16)), f
        assert f["address"] == f["address"].lower() and f["evidence"]["why"] and f["evidence"]["basis"]


# --- ZwMapViewOfSection and the physical memory section ------------------------------------------


def test_zw_map_view_of_section_alone_is_no_finding():
    assert not import_pass(driver(imports=("ZwMapViewOfSection",)))["flags"]


def test_zw_map_view_of_section_with_physical_memory_points_at_the_string():
    data = driver(imports=("ZwMapViewOfSection",), strings=["\\Device\\PhysicalMemory"])
    f = only(import_pass(data)["flags"], "memory_primitive")
    assert f["address"] == hex(string_va(data, "\\Device\\PhysicalMemory")) and f["evidence"]["basis"] == "string"
    assert f["severity"] == "high"
    assert f["evidence"]["api"] == "ZwMapViewOfSection" and f["evidence"]["string"] == PHYS_MEM


def test_the_physical_memory_string_is_found_as_ascii_too():
    data = driver(imports=("ZwMapViewOfSection",), ascii_strings=[PHYS_MEM])
    f = only(import_pass(data)["flags"], "memory_primitive")
    assert f["address"] == hex(string_va(data, PHYS_MEM, wide=False)) and f["evidence"]["basis"] == "string"


def test_the_physical_memory_string_without_the_import_is_no_finding():
    assert not import_pass(driver(imports=("IoCreateDeviceSecure",), strings=[PHYS_MEM]))["flags"]


def test_several_physical_memory_strings_are_one_finding_at_the_first_address():
    data = driver(imports=("ZwMapViewOfSection",), strings=[PHYS_MEM, PHYS_MEM], ascii_strings=[PHYS_MEM])
    found = sorted(all_string_vas(data, PHYS_MEM, wide=True) + all_string_vas(data, PHYS_MEM, wide=False))
    assert len(found) == 3
    f = only(import_pass(data)["flags"], "memory_primitive")
    assert f["address"] == hex(found[0]) and f["evidence"]["also_at"] == [hex(va) for va in found[1:]]


def test_one_physical_memory_string_has_no_also_at():
    f = only(import_pass(driver(imports=("ZwMapViewOfSection",), strings=[PHYS_MEM]))["flags"], "memory_primitive")
    assert "also_at" not in f["evidence"]


def test_the_physical_memory_primitive_counts_for_no_access_check_at_the_string():
    data = driver(imports=("ZwMapViewOfSection",), strings=[PHYS_MEM])
    out = import_pass(data)
    f = only(out["flags"], "no_access_check")
    assert f["address"] == hex(string_va(data, PHYS_MEM)) and f["evidence"]["basis"] == "string"
    assert f["needs_corroboration"] is True and f["evidence"]["primitive"] == "ZwMapViewOfSection"
    assert PHYS_MEM in f["detail"]


def test_the_physical_memory_primitive_comes_after_the_memory_table_and_before_the_others():
    data = driver(imports=("ZwCreateFile", "ZwMapViewOfSection", "ZwOpenProcess"), strings=[PHYS_MEM])
    assert only(import_pass(data)["flags"], "no_access_check")["address"] == hex(string_va(data, PHYS_MEM))
    data = driver(imports=("ZwMapViewOfSection", "MmMapIoSpace"), strings=[PHYS_MEM])
    assert only(import_pass(data)["flags"], "no_access_check")["address"] == hex(iat(data, "MmMapIoSpace"))


def test_an_imported_check_spares_the_physical_memory_primitive_too():
    data = driver(imports=("ZwMapViewOfSection", "SeAccessCheck"), strings=[PHYS_MEM])
    assert not has(import_pass(data), "no_access_check")


def test_a_string_outside_every_section_is_no_finding_but_a_limit():
    data = driver(imports=("ZwMapViewOfSection",), overlay="\\Device\\PhysicalMemory")
    out = import_pass(data)
    assert not out["flags"] and out["limits"]
    assert any("PhysicalMemory" in line and "outside every section" in line for line in out["limits"])


# --- permissive_device ---------------------------------------------------------------------------


def test_an_sddl_giving_everyone_all_is_a_high_permissive_device():
    data = driver(imports=("IoCreateDevice",), strings=["D:P(A;;GA;;;SY)(A;;GA;;;WD)"])
    f = only(import_pass(data)["flags"], "permissive_device")
    assert f["severity"] == "high" and "needs_corroboration" not in f
    assert f["evidence"]["basis"] == "string" and f["evidence"]["sddl"] == "D:P(A;;GA;;;SY)(A;;GA;;;WD)"
    assert f["address"] == hex(string_va(data, "D:P(A;;GA;;;SY)(A;;GA;;;WD)"))


def test_an_sddl_in_ascii_is_read_too():
    data = driver(imports=("IoCreateDevice",), ascii_strings=[SDDL_EVERYONE])
    f = only(import_pass(data)["flags"], "permissive_device")
    assert f["severity"] == "high" and f["address"] == hex(string_va(data, SDDL_EVERYONE, wide=False))


@pytest.mark.parametrize("sddl", ["D:(A;;GW;;;WD)", "D:(A;;FA;;;WD)", "D:(A;;FW;;;WD)", "D:(A;;GA;;;S-1-1-0)",
                                  "D:(A;;0x1f01ff;;;WD)", "D:(A;;0x40000000;;;WD)", "D:(A;;0x2;;;WD)",
                                  "D:(A;;0x80000;;;WD)", "D:(A;;GRGW;;;WD)", "D:(A;;WD;;;WD)", "D:(A;;WO;;;WD)",
                                  "D:(A;;GRWD;;;S-1-1-0)", "D:(A;;WOGR;;;WD)"])
def test_every_write_right_to_everyone_is_high(sddl):
    f = only(import_pass(driver(imports=("IoCreateDevice",), strings=[sddl]))["flags"], "permissive_device")
    assert f["severity"] == "high", sddl


@pytest.mark.parametrize("sddl", ["D:(A;;GR;;;WD)", "D:(A;;FR;;;WD)", "D:(A;;GRGX;;;S-1-1-0)", "D:(A;;0x120089;;;WD)",
                                  "D:(A;;GX;;;WD)", "D:(A;;FX;;;WD)", "D:(A;;RC;;;WD)", "D:(A;;SD;;;WD)",
                                  "D:(A;;RP;;;WD)", "D:(A;;CC;;;WD)"])
def test_read_only_to_everyone_is_a_low_permissive_device(sddl):
    f = only(import_pass(driver(imports=("IoCreateDevice",), strings=[sddl]))["flags"], "permissive_device")
    assert f["severity"] == "low" and "needs_corroboration" not in f, sddl


def test_the_wording_says_what_the_string_says_not_what_the_device_does():
    for sddl, grant in (("D:(A;;GA;;;WD)", "write or full access"), ("D:(A;;GR;;;WD)", "read access")):
        f = only(import_pass(driver(imports=("IoCreateDevice",), strings=[sddl]))["flags"], "permissive_device")
        assert "an sddl string in the image grants everyone" in f["detail"].lower() and grant in f["detail"]
        assert "an sddl string in the image grants everyone" in f["evidence"]["why"].lower()
        assert "which call uses the string" in f["evidence"]["why"]
        for text in (f["detail"], f["evidence"]["why"]):
            assert "the device grants" not in text.lower() and "gives everyone" not in text.lower()


def test_a_deny_ace_for_everyone_keeps_the_finding_but_asks_for_corroboration():
    data = driver(imports=("IoCreateDevice",), strings=["D:(D;;GA;;;WD)(A;;GA;;;WD)"])
    f = only(import_pass(data)["flags"], "permissive_device")
    assert f["severity"] == "high" and f["needs_corroboration"] is True
    assert f["evidence"]["deny_ace"] == "(D;;GA;;;WD)" and "(D;;GA;;;WD)" in f["detail"]
    assert f["address"] == hex(string_va(data, "D:(D;;GA;;;WD)(A;;GA;;;WD)"))


def test_a_deny_ace_by_the_everyone_sid_is_named_too_and_a_read_grant_keeps_its_severity():
    data = driver(imports=("IoCreateDevice",), strings=["D:(D;;GW;;;S-1-1-0)(A;;GR;;;WD)"])
    f = only(import_pass(data)["flags"], "permissive_device")
    assert f["severity"] == "low" and f["needs_corroboration"] is True and f["evidence"]["deny_ace"] == "(D;;GW;;;S-1-1-0)"


def test_a_deny_ace_for_somebody_else_is_no_reason_to_doubt():
    data = driver(imports=("IoCreateDevice",), strings=["D:(D;;GA;;;BG)(A;;GA;;;WD)"])
    f = only(import_pass(data)["flags"], "permissive_device")
    assert "needs_corroboration" not in f and "deny_ace" not in f["evidence"]


def test_a_restrictive_sddl_is_no_permissive_device():           # Review Focus 2
    data = driver(imports=("IoCreateDevice",), strings=["D:P(A;;GA;;;SY)(A;;GA;;;BA)"])
    assert not [f for f in import_pass(data)["flags"] if f["type"] == "permissive_device"]


def test_a_write_right_for_somebody_else_does_not_count_for_everyone():
    data = driver(imports=("IoCreateDevice",), strings=["D:(A;;GA;;;BA)(A;;GR;;;WD)"])
    assert only(import_pass(data)["flags"], "permissive_device")["severity"] == "low"


def test_a_deny_ace_for_everyone_is_not_an_allow_and_is_said_to_be_unevaluated():
    data = driver(imports=("IoCreateDevice",), strings=["D:(D;;GA;;;WD)(A;;GA;;;SY)"])
    out = import_pass(data)
    assert not has(out, "permissive_device") and any("deny ACE" in line for line in out["limits"])


@pytest.mark.parametrize("wide", [True, False])
def test_d_colon_inside_a_word_is_no_sddl(wide):
    text = "ABCD:(A;;GA;;;WD)"
    data = driver(imports=("KeBugCheckEx",), **({"strings": [text]} if wide else {"ascii_strings": [text]}))
    assert not has(import_pass(data), "permissive_device")


@pytest.mark.parametrize("wide", [True, False])
@pytest.mark.parametrize("text", ["O:SYG:SYD:P(A;;GA;;;WD)", "O:S-1-5-18D:(A;;GA;;;WD)", "x=D:(A;;GA;;;WD)",
                                  "SDDL:D:(A;;GA;;;WD)", "G:SYD:(A;;GA;;;WD)"])
def test_a_dacl_after_an_owner_or_a_separator_is_still_read(text, wide):
    data = driver(imports=("KeBugCheckEx",), **({"strings": [text]} if wide else {"ascii_strings": [text]}))
    f = only(import_pass(data)["flags"], "permissive_device")
    assert f["severity"] == "high" and f["evidence"]["sddl"].startswith("D:")


@pytest.mark.parametrize("filler", ["D:", "D:(", "D:P(", "D:(A;;GA;;;WD"])
def test_a_file_packed_with_d_colon_is_answered_and_says_nothing_it_did_not_see(filler):
    data = driver(imports=("IoCreateDevice",), strings=[filler * 100_000], ascii_strings=[filler * 100_000])
    out = import_pass(data)
    assert out["state"] == "done"
    assert [f["severity"] for f in out["flags"] if f["type"] == "permissive_device"] == ["medium"]   # the bare lead


def test_an_sddl_longer_than_what_is_read_says_so_and_keeps_what_it_read():
    text = "D:(A;;GA;;;WD)" + "(A;;GR;;;BA)" * 1000
    out = import_pass(driver(imports=("IoCreateDevice",), strings=[text]))
    f = only(out["flags"], "permissive_device")
    assert f["severity"] == "high" and any("longer than" in line for line in out["limits"])


def test_io_create_device_without_any_sddl_needs_corroboration():
    data = driver(imports=("IoCreateDevice",))
    f = only(import_pass(data)["flags"], "permissive_device")
    assert f["severity"] == "medium" and f["needs_corroboration"] is True and "INF" in f["detail"]
    assert f["address"] == hex(iat(data, "IoCreateDevice")) and f["evidence"]["basis"] == "import"


def test_a_restrictive_sddl_also_spares_the_bare_io_create_device_lead():
    data = driver(imports=("IoCreateDevice",), strings=["D:P(A;;GA;;;SY)"])
    assert not has(import_pass(data), "permissive_device")


def test_an_sddl_with_no_io_create_device_is_still_read():
    data = driver(imports=("KeBugCheckEx",), strings=[SDDL_EVERYONE])
    assert only(import_pass(data)["flags"], "permissive_device")["severity"] == "high"


def test_text_that_is_not_an_sddl_is_not_one():
    data = driver(imports=("KeBugCheckEx",), strings=["D:\\drivers\\x.sys", "AD:(A)", "D:P(A;;GA)"])
    assert not has(import_pass(data), "permissive_device")


# --- no_access_check -----------------------------------------------------------------------------


def test_no_access_check_names_what_it_looked_for():
    f = only(import_pass(driver(imports=("MmMapIoSpace",)))["flags"], "no_access_check")
    assert f["needs_corroboration"] is True and f["evidence"]["checks_looked_for"] == list(ACCESS_CHECKS)
    assert f["severity"] == "medium" and "dispatch" in f["detail"] and f["evidence"]["basis"] == "import"


def test_no_access_check_points_at_the_first_primitive_in_table_order():
    data = driver(imports=("ZwCreateFile", "ZwOpenProcess", "MmMapIoSpaceEx"))
    f = only(import_pass(data)["flags"], "no_access_check")
    assert f["address"] == hex(iat(data, "MmMapIoSpaceEx"))
    data = driver(imports=("ZwCreateFile", "ZwOpenProcess"))
    assert only(import_pass(data)["flags"], "no_access_check")["address"] == hex(iat(data, "ZwOpenProcess"))


def test_an_imported_check_means_no_no_access_check():
    assert not has(import_pass(driver(imports=("MmMapIoSpace", "SeSinglePrivilegeCheck"))), "no_access_check")


@pytest.mark.parametrize("check", ACCESS_CHECKS)
def test_every_listed_check_counts(check):
    assert not has(import_pass(driver(imports=("MmMapIoSpace", check))), "no_access_check")


def test_no_primitive_means_no_no_access_check():
    assert not has(import_pass(driver(imports=("KeBugCheckEx", "ZwMapViewOfSection"))), "no_access_check")


def test_a_runtime_resolver_withholds_the_negative_finding_and_says_why():   # Review Focus 1
    out = import_pass(driver(imports=("MmMapIoSpace", "MmGetSystemRoutineAddress")))
    assert not has(out, "no_access_check")
    assert any("MmGetSystemRoutineAddress" in line for line in out["limits"])


def test_the_other_runtime_resolver_withholds_it_too():
    out = import_pass(driver(imports=("MmMapIoSpace", "FltGetRoutineAddress")))
    assert not has(out, "no_access_check") and any("FltGetRoutineAddress" in line for line in out["limits"])


def test_an_import_by_ordinal_is_a_limit_not_a_guess():
    data = make_pe(subsystem=1, imports=(("ntoskrnl.exe", ("MmMapIoSpace", 7)),))
    out = import_pass(data)
    assert any("ordinal" in line for line in out["limits"]) and has(out, "memory_primitive")


def test_a_delay_import_directory_is_a_limit_and_its_absence_is_not():
    delayed = make_pe(subsystem=1, imports=(("ntoskrnl.exe", ("MmMapIoSpace",)),), delay=(("fltmgr.sys", ("FltGetRoutineAddress",)),))
    out = import_pass(delayed)
    assert any("delay" in line.lower() and "not read" in line for line in out["limits"])
    assert has(out, "memory_primitive")
    assert not any("delay" in line.lower() for line in import_pass(driver(imports=("MmMapIoSpace",)))["limits"])


def test_import_names_are_matched_without_regard_to_the_module_and_it_says_so():
    elsewhere = make_pe(subsystem=1, imports=(("ntoskrnl.exe", ("KeBugCheckEx",)), ("other.sys", ("MmMapIoSpace",))))
    out = import_pass(elsewhere)
    assert has(out, "memory_primitive")
    assert any("without regard to the module" in line for line in out["limits"])
    assert not any("without regard to the module" in line for line in import_pass(driver(imports=("KeBugCheckEx",)))["limits"])


# --- the state -----------------------------------------------------------------------------------


def test_not_a_pe_is_skipped_with_a_reason():
    out = import_pass(b"MZ")
    assert out["state"] == "skipped" and out["detail"] and out["flags"] == []


def test_a_user_mode_pe_is_skipped():
    out = import_pass(read_bytes("renamed.sys"))
    assert out["state"] == "skipped" and "not a kernel image" in out["detail"]


def test_tiny_sys_is_read_and_flags_its_io_create_device():
    out = import_pass(read_bytes("tiny.sys"))
    assert out["state"] == "done" and [f["type"] for f in out["flags"]] == ["permissive_device"]


def test_a_done_pass_has_the_shape_of_every_pass_and_leaves_the_caller_its_two_fields():
    out = import_pass(read_bytes("tiny.sys"))
    assert set(out) == {"state", "detail", "limits", "analyzed_at", "posture", "flags"}
    assert out["analyzed_at"] is None and out["posture"] is None and out["detail"] is None
    assert out["limits"] and all(isinstance(line, str) for line in out["limits"])


def test_the_pass_reads_x64_and_arm64_alike():
    for machine in (0x8664, 0xAA64):
        data = make_pe(subsystem=1, machine=machine, imports=(("ntoskrnl.exe", ("MmMapIoSpace",)),))
        assert import_pass(data)["state"] == "done" and has(import_pass(data), "memory_primitive")


def test_a_pass_that_cannot_read_what_identify_could_is_failed_with_the_reason(monkeypatch):
    """`identify` and the pass parse the import directory with the same pefile call, so no PE reads for one
    and not the other. This lets the first call (identify's) through and makes the second (the pass's) raise,
    which is what a directory that goes bad between the two reads would look like."""
    original, calls = pefile.PE.parse_data_directories, []

    def fail_on_the_second(self, *args, **kwargs):
        calls.append(1)
        if len(calls) > 1:
            raise pefile.PEFormatError("the import directory is broken")
        return original(self, *args, **kwargs)

    monkeypatch.setattr(pefile.PE, "parse_data_directories", fail_on_the_second)
    out = import_pass(driver(imports=("MmMapIoSpace",)))
    assert out["state"] == "failed" and "the import directory is broken" in out["detail"]
    assert out["flags"] == [] and out["analyzed_at"] is None and out["posture"] is None


# --- the three helpers ---------------------------------------------------------------------------


def test_flag_severity_always_has_all_three_keys():
    assert flag_severity([]) == {"high": 0, "medium": 0, "low": 0}


def test_flag_severity_counts_each_severity():
    assert flag_severity([flag("high"), flag("low"), flag("low")]) == {"high": 1, "medium": 0, "low": 2}


def test_sorted_flags_puts_the_loudest_first():
    low, high, medium = flag("low"), flag("high"), flag("medium")
    assert [f["severity"] for f in sorted_flags([low, high, medium])] == ["high", "medium", "low"]


def test_sorted_flags_orders_a_severity_by_address():
    a, b, c = flag("high", "0x140002000"), flag("high", "0x140000100"), flag("high", "0x140001000")
    assert [f["address"] for f in sorted_flags([a, b, c])] == ["0x140000100", "0x140001000", "0x140002000"]


def test_make_flag_has_the_shape_of_api_file_pe_plus_an_address():
    f = make_flag("memory_primitive", "high", "d", 0x140001010, why="w", basis="import", api="MmMapIoSpace")
    assert f == {"type": "memory_primitive", "severity": "high", "detail": "d", "address": "0x140001010",
                 "evidence": {"why": "w", "basis": "import", "api": "MmMapIoSpace"}}
    assert make_flag("t", "low", "d", 0xABC, why="w", basis="string", needs_corroboration=True
                     )["needs_corroboration"] is True


def test_make_flag_refuses_a_severity_that_is_not_one():
    with pytest.raises(ValueError):
        make_flag("t", "critical", "d", 1, why="w", basis="import")
