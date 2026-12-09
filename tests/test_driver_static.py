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

import datetime
import functools
import os
import re
import struct

import pefile
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from conftest import make_pe
import driver_static as driver_static_module
from driver_static import (ACCESS_CHECKS, MEMORY_PRIMITIVES, MODEL_PRIMITIVES, PROCESS_PRIMITIVES,
                           RUNTIME_RESOLVERS, flag_severity, import_pass, make_flag, signature_facts, sorted_flags)

SAMPLES = os.path.join(os.path.dirname(__file__), "samples", "drivers")

PHYS_MEM = "\\Device\\PhysicalMemory"
SDDL_EVERYONE = "D:P(A;;GA;;;SY)(A;;GA;;;WD)"
NOW = "2026-12-02T00:00:00Z"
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
def test_read_only_to_everyone_is_a_medium_permissive_device(sddl):
    f = only(import_pass(driver(imports=("IoCreateDevice",), strings=[sddl]))["flags"], "permissive_device")
    assert f["severity"] == "medium" and "needs_corroboration" not in f, sddl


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
    assert f["severity"] == "medium" and f["needs_corroboration"] is True and f["evidence"]["deny_ace"] == "(D;;GW;;;S-1-1-0)"


def test_a_deny_ace_for_somebody_else_is_no_reason_to_doubt():
    data = driver(imports=("IoCreateDevice",), strings=["D:(D;;GA;;;BG)(A;;GA;;;WD)"])
    f = only(import_pass(data)["flags"], "permissive_device")
    assert "needs_corroboration" not in f and "deny_ace" not in f["evidence"]


def test_a_restrictive_sddl_is_no_permissive_device():           # Review Focus 2
    data = driver(imports=("IoCreateDevice",), strings=["D:P(A;;GA;;;SY)(A;;GA;;;BA)"])
    assert not [f for f in import_pass(data)["flags"] if f["type"] == "permissive_device"]


def test_a_write_right_for_somebody_else_does_not_count_for_everyone():
    data = driver(imports=("IoCreateDevice",), strings=["D:(A;;GA;;;BA)(A;;GR;;;WD)"])
    assert only(import_pass(data)["flags"], "permissive_device")["severity"] == "medium"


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


# --- a hostile file is bounded -------------------------------------------------------------------

REPEATED_SDDL = b"D:(A;;GA;;;WD)\0" * 200_000          # 3 MB of the same grant to Everyone


def test_three_megabytes_of_one_sddl_are_one_finding_and_a_small_answer():
    import json
    data = make_pe(subsystem=1, imports=(("ntoskrnl.exe", ("IoCreateDevice",)),),
                   sections=((".rdata", REPEATED_SDDL),))
    out = import_pass(data)
    devices = [f for f in out["flags"] if f["type"] == "permissive_device"]
    assert len(devices) == 1 and devices[0]["severity"] == "high"
    assert len(devices[0]["evidence"]["also_at"]) == 16 and devices[0]["evidence"]["also_count"] == 199_999
    assert len(out["flags"]) <= 256 and len(out["limits"]) <= 20
    assert len(json.dumps(out)) < 100_000


def test_three_megabytes_of_one_sddl_in_the_overlay_are_a_few_limit_lines():
    import json
    data = driver(imports=("IoCreateDevice",)) + REPEATED_SDDL
    out = import_pass(data)
    outside = [line for line in out["limits"] if line.startswith("An SDDL string")]
    assert len(outside) == 4
    assert any(line.startswith("… and 199996 more") for line in out["limits"])
    assert len(out["limits"]) <= 20 and len(json.dumps(out)) < 100_000


def test_many_physical_memory_strings_are_capped_too():
    data = driver(imports=("ZwMapViewOfSection",), strings=[PHYS_MEM] * 40,
                  overlay=PHYS_MEM * 40)
    out = import_pass(data)
    f = only(out["flags"], "memory_primitive")
    assert len(f["evidence"]["also_at"]) == 16 and f["evidence"]["also_count"] == 39
    assert len([line for line in out["limits"] if line.startswith("The string") and "PhysicalMemory" in line]) == 4
    assert any(line.startswith("… and 36 more") for line in out["limits"])


def test_distinct_sddl_texts_past_the_cap_are_cut_and_the_cut_is_said():
    texts = [f"D:(A;;GA;;;WD)(A;;GA;;;S-1-5-21-{n})" for n in range(400)]
    out = import_pass(driver(imports=("KeBugCheckEx",), ascii_strings=texts))
    assert len(out["flags"]) == 256
    assert any("144" in line and "256" in line for line in out["limits"])


def test_two_strings_with_the_same_text_and_verdict_are_one_finding():
    data = driver(imports=("KeBugCheckEx",), strings=[SDDL_EVERYONE], ascii_strings=[SDDL_EVERYONE])
    f = only(import_pass(data)["flags"], "permissive_device")
    assert f["evidence"]["also_count"] == 1 and len(f["evidence"]["also_at"]) == 1


# --- any local user ------------------------------------------------------------------------------


@pytest.mark.parametrize("trustee", ["BU", "AU", "IU", "S-1-5-32-545", "S-1-5-11", "S-1-5-4"])
def test_a_write_grant_to_any_local_user_is_high_and_names_the_trustee(trustee):
    data = driver(imports=("IoCreateDevice",), strings=[f"D:P(A;;GA;;;SY)(A;;GA;;;{trustee})"])
    f = only(import_pass(data)["flags"], "permissive_device")
    assert f["severity"] == "high" and f["evidence"]["trustee"] == trustee and trustee in f["detail"]


def test_a_read_grant_to_users_is_medium():
    f = only(import_pass(driver(imports=("IoCreateDevice",), strings=["D:(A;;GR;;;BU)"]))["flags"],
             "permissive_device")
    assert f["severity"] == "medium" and f["evidence"]["trustee"] == "BU"


def test_a_read_grant_to_everyone_says_what_it_reaches():
    f = only(import_pass(driver(imports=("IoCreateDevice",), strings=["D:(A;;GR;;;WD)"]))["flags"],
             "permissive_device")
    assert f["severity"] == "medium"
    assert ("can open the device for reading, which is enough for every IOCTL whose access is FILE_ANY_ACCESS "
            "or FILE_READ_ACCESS") in f["evidence"]["why"]
    assert "limited" not in f["evidence"]["why"]


# --- an IAT slot outside the image ---------------------------------------------------------------


def out_of_image(modules, which):
    """A driver importing `modules`, with the FirstThunk of module number `which` moved past SizeOfImage."""
    data = bytearray(make_pe(subsystem=1, imports=modules))
    pe = pefile.PE(data=bytes(data))
    descriptor = pe.DIRECTORY_ENTRY_IMPORT[which].struct.get_file_offset()
    struct.pack_into("<I", data, descriptor + 16, 0x00F00000)
    return bytes(data)


def test_an_import_whose_iat_slot_lies_outside_the_image_is_a_limit_that_names_it():
    data = out_of_image((("ntoskrnl.exe", ("KeBugCheckEx",)), ("hal.dll", ("MmMapIoSpace",))), 1)
    out = import_pass(data)
    assert not has(out, "memory_primitive")
    assert any("MmMapIoSpace" in line and "outside the image" in line for line in out["limits"])


def test_an_access_check_outside_the_image_still_counts_as_imported():
    data = out_of_image((("ntoskrnl.exe", ("MmMapIoSpace",)), ("hal.dll", ("SeAccessCheck",))), 1)
    out = import_pass(data)
    assert has(out, "memory_primitive") and not has(out, "no_access_check")
    assert any("SeAccessCheck" in line for line in out["limits"])


def test_many_imports_outside_the_image_are_capped():
    names = tuple(f"Fn{n}" for n in range(30))
    out = import_pass(out_of_image((("ntoskrnl.exe", ("KeBugCheckEx",)), ("x.sys", names)), 1))
    assert len([line for line in out["limits"] if "is imported, but its IAT slot" in line]) == 4
    assert any(line.startswith("… and 26 more") for line in out["limits"])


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


# --- signature_facts: the certificate chain a driver carries ------------------------------------------------------
#
# The signed driver is built here: a make_pe image, a WIN_CERTIFICATE behind it and the entry of data directory 4
# (a file offset and a size, not an RVA) written into the optional header. The PKCS#7 is a certificates-only bag
# `cryptography` serialises, so the test reads the same structure the code reads and not a copy of its arithmetic.
# `cryptography` refuses to sign with SHA-1, so a chain that really is SHA-1 comes from two committed
# certificates (tests/samples/drivers/sha1_*.pem, made as make_driver_samples.py says); the others are
# generated here with SHA-256, a leaf whose `not_after` the test sets.

DIRECTORY_4 = 0x40 + 24 + 0x70 + 4 * 8            # e_lfanew + "PE\0\0" and COFF header + optional header up to the directories


def pem(name):
    with open(os.path.join(SAMPLES, name), "rb") as f:
        return x509.load_pem_x509_certificate(f.read())


def utc(text):
    return datetime.datetime.strptime(text, "%Y-%m-%d")


@functools.lru_cache(maxsize=None)
def generated(not_after, usage):
    """A SHA-256 leaf, self-signed under its own key, valid from 2012-01-01 to `not_after` with `usage` as its EKU."""
    key = rsa.generate_private_key(65537, 2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"TDC Test {usage.dotted_string}")])
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(7).not_valid_before(utc("2012-01-01")).not_valid_after(utc(not_after))
            .add_extension(x509.ExtendedKeyUsage([usage]), critical=False).sign(key, hashes.SHA256()))


def signed_driver(*, not_after="2030-01-01", sha1=False, garble=False, extra=(), table=None):
    """A native PE with an attribute certificate table behind its image.

    sha1:   the chain is the committed SHA-1 CA and the SHA-1 leaf (valid 2012-01-01 to 2015-01-01)
    else:   the chain is signer.pem, a SHA-256 CA, and a generated SHA-256 leaf valid until `not_after`
    garble: the DER inside the WIN_CERTIFICATE is damaged, its header kept
    extra:  more certificates in the bag
    table:  (offset, size) written into directory 4 instead of where the certificate really is
    """
    image = make_pe(subsystem=1, imports=(("ntoskrnl.exe", ("IoCreateDevice",)),))
    leaf, ca = ((pem("sha1_leaf.pem"), pem("sha1_ca.pem")) if sha1
                else (generated(not_after, ExtendedKeyUsageOID.CODE_SIGNING), pem("signer.pem")))
    der = serialization.pkcs7.serialize_certificates([leaf, ca, *extra], serialization.Encoding.DER)
    if garble:
        der = der[:20] + bytes(b ^ 0xFF for b in der[20:60]) + der[60:]
    entry = struct.pack("<IHH", 8 + len(der), 0x0200, 0x0002) + der
    entry += bytes(-len(entry) % 8)
    offset, size = table or (len(image), len(entry))
    out = bytearray(image + entry)
    out[DIRECTORY_4:DIRECTORY_4 + 8] = struct.pack("<II", offset, size)
    return bytes(out)


def test_the_directory_entry_the_fixture_writes_is_the_one_pefile_reads():
    pe = pefile.PE(data=signed_driver())
    entry = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    assert entry.VirtualAddress == len(make_pe(subsystem=1, imports=(("ntoskrnl.exe", ("IoCreateDevice",)),)))
    assert entry.Size > 8


def test_an_unsigned_driver_has_no_certificates_and_says_so():
    f = signature_facts(read_bytes("tiny.sys"), signed_at=None, now=NOW)
    assert f["certificates"] == [] and f["facts_detail"] and f["revocation"] == "not_checked"


def test_every_key_is_there_whatever_was_found():
    keys = {"certificates", "valid_at_signing", "expired_now", "sha1_only", "revocation", "facts_detail",
            "facts_scope"}
    assert set(signature_facts(read_bytes("tiny.sys"), signed_at=None, now=NOW)) == keys
    assert set(signature_facts(signed_driver(), signed_at=None, now=NOW)) == keys
    assert set(signature_facts(b"not a pe at all", signed_at=None, now=NOW)) == keys


def test_an_unsigned_driver_claims_nothing_about_validity_or_algorithms():
    f = signature_facts(read_bytes("tiny.sys"), signed_at="2013-04-01T00:00:00Z", now=NOW)
    assert (f["valid_at_signing"], f["expired_now"], f["sha1_only"]) == (None, None, None)


def test_the_leaf_is_the_signer_and_the_ca_is_chain():
    f = signature_facts(signed_driver(), signed_at=None, now=NOW)
    assert sorted(c["role"] for c in f["certificates"]) == ["chain", "signer"]
    by_role = {c["role"]: c for c in f["certificates"]}
    assert "CN=Microsoft Windows Third Party Component CA 2014" in by_role["chain"]["subject"]
    assert by_role["signer"]["subject"].startswith("CN=TDC Test")


def test_a_certificate_names_its_subject_issuer_window_and_hash_algorithm():
    f = signature_facts(signed_driver(not_after="2030-01-01"), signed_at=None, now=NOW)
    signer = next(c for c in f["certificates"] if c["role"] == "signer")
    assert signer["not_before"] == "2012-01-01T00:00:00Z" and signer["not_after"] == "2030-01-01T00:00:00Z"
    assert signer["hash_algorithm"] == "sha256" and signer["issuer"] == signer["subject"]
    ca = next(c for c in f["certificates"] if c["role"] == "chain")
    assert ca["hash_algorithm"] == "sha256" and ca["issuer"] != ca["subject"]
    assert ca["not_after"].endswith("Z") and ca["not_before"].endswith("Z")


class _FloorDatetime(datetime.datetime):
    """``datetime.datetime`` with its ``fromisoformat`` narrowed to the three habits that decide ``_instant``.

    It is **not** Python 3.10's parser - that one differs from 3.12's in more ways than these, and modelling it
    whole would be a second implementation to keep right. It is 3.12's parser with the three habits of the floor
    that ``_instant``'s normalisation exists for, so that deleting any part of that normalisation is visible on
    any interpreter:

      * a trailing ``Z`` was not read (3.11 added it),
      * a fraction had to be exactly three or six digits (3.11 took any),
      * and one stray character ahead of an offset was swallowed rather than refused - which is why ``_instant``
        replaces *every* ``Z`` and not only a trailing one, since ``...00ZZ`` would otherwise become
        ``...00Z+00:00`` and read as a time.

    Measured 04.12.2026 on 3.9.6, the nearest interpreter to the floor on this machine: all three hold there,
    and the swallow turns ``2026-12-02T00:00:00Z+00:00`` into a valid time.
    """

    _OFFSET = re.compile(r"(.)([+-]\d{2}:\d{2})$")

    @classmethod
    def fromisoformat(cls, text):
        if text.endswith(("Z", "z")):
            raise ValueError("Invalid isoformat string: %r" % text)
        fraction = re.search(r"\.(\d+)", text)
        if fraction and len(fraction.group(1)) not in (3, 6):
            raise ValueError("Invalid isoformat string: %r" % text)
        try:
            return datetime.datetime.fromisoformat(text)
        except ValueError:
            # the swallow: the floor's parser dropped one character ahead of an offset
            stray = cls._OFFSET.search(text)
            if stray and not stray.group(1).isdigit():
                return datetime.datetime.fromisoformat(text[:stray.start(1)] + stray.group(2))
            raise


_real_datetime = datetime        # the name `datetime` inside a class body would find the attribute, not the module


class _FloorModule:
    """The ``datetime`` module as the floor has it: the class above, everything else passed through."""
    datetime = _FloorDatetime
    timezone = _real_datetime.timezone
    timedelta = _real_datetime.timedelta


def test_a_time_is_read_on_the_python_this_project_supports(monkeypatch):
    """``_instant`` on the floor's parser, so the test bites on any interpreter.

    Why the stand-in and not plain calls: ``fromisoformat`` learned a trailing ``Z`` and an odd fraction in 3.11,
    so on 3.11 and up - which CI pins, and which ``make install`` builds wherever a 3.11 or newer interpreter is
    on the machine - deleting the normalisation again passes every other test in this file. Measured 04.12.2026
    on 3.12.14, against the file as committed: this test is the only one of its 137 that notices, so a revert
    reads as 136 passed and 1 failed, and dropping this test as well reads as 137 passed. Taking the
    interpreter's help away is what makes the module's own normalisation the thing under test; each of the three
    habits above was mutated on its own and each mutation fails here.
    """
    from driver_static import _instant

    monkeypatch.setattr(driver_static_module, "datetime", _FloorModule)
    utc = datetime.datetime(2026, 12, 2, 0, 0, tzinfo=datetime.timezone.utc)
    # the spelling signature_facts documents for not_before/not_after
    assert _instant("2026-12-02T00:00:00Z") == utc
    # the one app._driver_stamp writes, and no zone at all
    assert _instant("2026-12-02T00:00:00+00:00") == utc
    assert _instant("2026-12-02T00:00:00") == utc
    # Windows writes seven fractional digits; the floor took three or six
    assert _instant("2026-12-02T00:00:00.1234567Z") == utc.replace(microsecond=123456)
    assert _instant("2026-12-02T00:00:00.12Z") == utc.replace(microsecond=120000)
    assert _instant("2026-12-02T00:00:00.123Z") == utc.replace(microsecond=123000)
    # an offset that is not UTC stays itself
    assert _instant("2026-12-02T02:00:00+02:00") == utc
    # and what is not a time is not one. The doubled Z is the assertion that holds
    # _instant to replacing *every* Z: with a trailing-only replacement this becomes
    # "...00Z+00:00", which the floor's parser accepts by swallowing the stray Z, and
    # a non-time would read as a time. Measured: that mutation fails here.
    for junk in ("2026-12-02T00:00:00ZZ", "", "   ", "not a time", "2026-13-02T00:00:00Z", None, 17):
        assert _instant(junk) is None, junk


def test_an_expired_leaf_valid_at_signing_is_the_loldriver_profile():
    f = signature_facts(signed_driver(sha1=True), signed_at="2013-04-01T00:00:00Z", now=NOW)
    signer = next(c for c in f["certificates"] if c["role"] == "signer")
    assert signer["not_after"] == "2015-01-01T00:00:00Z" and signer["hash_algorithm"] == "sha1"
    assert f["valid_at_signing"] is True and f["expired_now"] is True and f["sha1_only"] is True


def test_a_signing_time_outside_the_window_is_not_valid_at_signing():
    f = signature_facts(signed_driver(sha1=True), signed_at="2016-01-01T00:00:00Z", now=NOW)
    assert f["valid_at_signing"] is False and f["expired_now"] is True
    f = signature_facts(signed_driver(sha1=True), signed_at="2011-06-01T00:00:00Z", now=NOW)
    assert f["valid_at_signing"] is False


def test_the_edges_of_the_window_are_inside_it():
    for edge in ("2012-01-01T00:00:00Z", "2015-01-01T00:00:00Z"):
        assert signature_facts(signed_driver(sha1=True), signed_at=edge, now=NOW)["valid_at_signing"] is True


def test_a_leaf_that_has_not_expired_is_not_expired_now():
    f = signature_facts(signed_driver(not_after="2030-01-01"), signed_at="2020-01-01T00:00:00Z", now=NOW)
    assert f["expired_now"] is False and f["valid_at_signing"] is True


def test_expiry_is_read_against_now_given_and_not_the_clock():
    f = signature_facts(signed_driver(not_after="2030-01-01"), signed_at=None, now="2031-01-01T00:00:00Z")
    assert f["expired_now"] is True


def test_one_sha1_certificate_among_sha256_ones_is_not_sha1_only():
    f = signature_facts(signed_driver(not_after="2015-01-01"), signed_at=None, now=NOW)
    assert {c["hash_algorithm"] for c in f["certificates"]} == {"sha256"}
    assert f["sha1_only"] is False
    mixed = signed_driver(sha1=True, extra=(pem("signer.pem"),))
    assert signature_facts(mixed, signed_at=None, now=NOW)["sha1_only"] is False


def test_without_signed_at_validity_at_signing_is_not_claimed():
    assert signature_facts(signed_driver(), signed_at=None, now=NOW)["valid_at_signing"] is None


def test_a_signed_at_that_is_not_a_time_is_not_claimed_either_and_says_so():
    f = signature_facts(signed_driver(), signed_at="last Tuesday", now=NOW)
    assert f["valid_at_signing"] is None and "last Tuesday" in f["facts_detail"]
    assert f["certificates"]


def test_a_timestamping_certificate_is_a_timestamp_not_a_signer():
    stamp = generated("2030-01-01", ExtendedKeyUsageOID.TIME_STAMPING)
    f = signature_facts(signed_driver(extra=(stamp,)), signed_at=None, now=NOW)
    assert sorted(c["role"] for c in f["certificates"]) == ["chain", "signer", "timestamp"]


def test_the_signer_is_the_one_expiry_and_validity_are_read_from():
    stamp = generated("2014-01-01", ExtendedKeyUsageOID.TIME_STAMPING)
    f = signature_facts(signed_driver(not_after="2030-01-01", extra=(stamp,)), signed_at="2020-01-01T00:00:00Z", now=NOW)
    assert f["expired_now"] is False and f["valid_at_signing"] is True


def test_revocation_is_never_claimed_checked():
    assert signature_facts(signed_driver(), signed_at=None, now=NOW)["revocation"] == "not_checked"
    assert signature_facts(read_bytes("tiny.sys"), signed_at=None, now=NOW)["revocation"] == "not_checked"


def test_a_garbled_certificate_table_is_a_detail_not_an_exception():
    f = signature_facts(signed_driver(garble=True), signed_at=None, now=NOW)
    assert f["certificates"] == [] and f["facts_detail"]
    assert (f["valid_at_signing"], f["expired_now"], f["sha1_only"]) == (None, None, None)


def test_a_table_that_points_past_the_end_of_the_file_is_a_detail_not_an_exception():
    f = signature_facts(signed_driver(table=(10**6, 4096)), signed_at=None, now=NOW)
    assert f["certificates"] == [] and f["facts_detail"]


def test_a_table_whose_declared_length_overruns_it_is_a_detail_not_an_exception():
    data = bytearray(signed_driver())
    offset = struct.unpack_from("<I", data, DIRECTORY_4)[0]
    struct.pack_into("<I", data, offset, 10**6)
    f = signature_facts(bytes(data), signed_at=None, now=NOW)
    assert f["certificates"] == [] and f["facts_detail"]


def test_bytes_that_are_not_a_pe_are_a_detail_not_an_exception():
    for data in (b"", b"MZ", b"not a pe at all" * 100):
        f = signature_facts(data, signed_at=None, now=NOW)
        assert f["certificates"] == [] and f["facts_detail"]


# --- what the signature facts rest on --------------------------------------------------------------
#
# A real Authenticode signature is a SignedData with one SignerInfo, whose unsigned attributes may carry a nested
# signature (1.3.6.1.4.1.311.2.4.1, the SHA-256 one of a dual-signed driver) and an RFC 3161 timestamp token. Those
# are built here by hand: cryptography's builder signs, then a tiny DER rewrite adds the unsigned attribute.

NESTED_SIGNATURE = bytes.fromhex("2b0601040182370204 01".replace(" ", ""))   # 1.3.6.1.4.1.311.2.4.1


def tlv(tag, body):
    n = len(body)
    if n < 0x80:
        return bytes([tag, n]) + body
    size = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + body


def children(body):
    out, at = [], 0
    while at < len(body):
        tag, first = body[at], body[at + 1]
        if first < 0x80:
            start, n = at + 2, first
        else:
            k = first & 0x7F
            start, n = at + 2 + k, int.from_bytes(body[at + 2:at + 2 + k], "big")
        out.append((tag, body[start:start + n]))
        at = start + n
    return out


def signed_data(unsigned=None):
    """A SignedData over b"x", signed by a generated SHA-256 leaf; `unsigned` the OID of an unsigned attribute
    added to its SignerInfo."""
    from cryptography.hazmat.primitives.serialization import pkcs7
    key = rsa.generate_private_key(65537, 2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "TDC Signer")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(9).not_valid_before(utc("2012-01-01")).not_valid_after(utc("2030-01-01"))
            .sign(key, hashes.SHA256()))
    der = pkcs7.PKCS7SignatureBuilder().set_data(b"x").add_signer(cert, key, hashes.SHA256()).sign(
        serialization.Encoding.DER, [pkcs7.PKCS7Options.NoAttributes])
    if unsigned is None:
        return der
    (_, info), = children(der)
    oid, (_, explicit) = children(info)
    (_, sd), = children(explicit)
    parts = children(sd)
    infos = children(parts[-1][1])
    si = infos[0][1] + tlv(0xA1, tlv(0x30, tlv(0x06, unsigned) + tlv(0x31, tlv(0x04, b"nested"))))
    parts[-1] = (0x31, tlv(0x30, si))
    sd = b"".join(tlv(t, b) for t, b in parts)
    return tlv(0x30, tlv(oid[0], oid[1]) + tlv(0xA0, tlv(0x30, sd)))


def signed_with(der):
    image = make_pe(subsystem=1, imports=(("ntoskrnl.exe", ("IoCreateDevice",)),))
    entry = struct.pack("<IHH", 8 + len(der), 0x0200, 0x0002) + der
    entry += bytes(-len(entry) % 8)
    out = bytearray(image + entry)
    out[DIRECTORY_4:DIRECTORY_4 + 8] = struct.pack("<II", len(image), len(entry))
    return bytes(out)


def test_the_facts_say_what_they_rest_on():
    for data in (signed_driver(), read_bytes("tiny.sys")):
        scope = signature_facts(data, signed_at=None, now=NOW)["facts_scope"]
        assert "not verified" in scope and "outer SignedData" in scope
        assert "1.3.6.1.4.1.311.2.4.1" in scope and "RFC 3161" in scope


def test_a_signer_with_unsigned_attributes_claims_no_sha1_only():
    f = signature_facts(signed_with(signed_data(unsigned=NESTED_SIGNATURE)), signed_at=None, now=NOW)
    assert f["certificates"] and f["sha1_only"] is None
    assert "unsigned attributes" in f["facts_detail"]


def test_a_signer_without_unsigned_attributes_keeps_its_sha1_only():
    f = signature_facts(signed_with(signed_data()), signed_at=None, now=NOW)
    assert f["certificates"] and f["sha1_only"] is False


def test_a_ber_signature_is_read_without_a_warning_and_says_so():
    import warnings
    der = signed_data()
    (_, body), = children(der)
    ber = b"\x30\x80" + body + b"\x00\x00"
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        f = signature_facts(signed_with(ber), signed_at=None, now=NOW)
    assert f["certificates"] and "BER" in f["facts_scope"]
    assert f["sha1_only"] is False                         # the walk reads BER too
