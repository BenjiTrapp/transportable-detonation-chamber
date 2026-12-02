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
                                  "D:(A;;0x80000;;;WD)", "D:(A;;GRGW;;;WD)"])
def test_every_write_right_to_everyone_is_high(sddl):
    f = only(import_pass(driver(imports=("IoCreateDevice",), strings=[sddl]))["flags"], "permissive_device")
    assert f["severity"] == "high", sddl


@pytest.mark.parametrize("sddl", ["D:(A;;GR;;;WD)", "D:(A;;FR;;;WD)", "D:(A;;GRGX;;;S-1-1-0)", "D:(A;;0x120089;;;WD)"])
def test_read_only_to_everyone_is_a_low_permissive_device(sddl):
    f = only(import_pass(driver(imports=("IoCreateDevice",), strings=[sddl]))["flags"], "permissive_device")
    assert f["severity"] == "low" and "needs_corroboration" not in f, sddl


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


def test_the_pass_does_not_modify_or_depend_on_the_architecture():
    for machine in (0x8664, 0xAA64):
        data = make_pe(subsystem=1, machine=machine, imports=(("ntoskrnl.exe", ("MmMapIoSpace",)),))
        assert import_pass(data)["state"] == "done" and has(import_pass(data), "memory_primitive")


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
