"""The EDR HUNTING snapshot reader (webui/edr_system.py).

The Win32 calls cannot run off Windows, so what is tested here is what can: the filter entry decoder
(bytes in, a dict or None out, never an exception) and the snapshot's rule that a source which cannot be
read says why and never answers "nothing".
"""

import os
import struct

import pytest

import edr_system


# What FilterFindFirst/FilterFindNext (class 1) wrote on a real Windows box: the 24 header bytes in hex, and the
# name and altitude as UTF-16LE after them. The header carries no second Flags field.
REAL = {
    "bindflt": ("00000000 01000000 00000000 00000000 0e001800 0c002600", "bindflt", "409800", 0, 0),
    "WdFilter": ("00000000 01000000 00000000 06000000 10001800 0c002800", "WdFilter", "328010", 0, 6),
    "SysmonDrv": ("00000000 01000000 00000000 04000000 12001800 0c002a00", "SysmonDrv", "385201", 0, 4),
    "bfs": ("00000000 01000000 00000000 08000000 06001800 0c001e00", "bfs", "150000", 0, 8),
    "UCPD": ("00000000 01000000 00000000 06000000 08001800 10002000", "UCPD", "385250.5", 0, 6),
}


def real_entry(key):
    header, name, altitude, _, _ = REAL[key]
    return bytes.fromhex(header.replace(" ", "")) + name.encode("utf-16-le") + altitude.encode("utf-16-le")


def legacy_info(name, altitude=""):
    n, a = name.encode("utf-16-le"), altitude.encode("utf-16-le")
    head = struct.pack("<IIHHHH", 0, 2, len(n), 16, len(a), 16 + len(n))
    return head + n + a


@pytest.mark.parametrize("key", list(REAL))
def test_a_minifilter_entry_decodes_as_the_box_writes_it(key):
    _, name, altitude, frame, instances = REAL[key]
    assert len(real_entry(key)) == {"bindflt": 50, "WdFilter": 52, "SysmonDrv": 54, "bfs": 42, "UCPD": 48}[key]
    assert edr_system.decode_filter_info(real_entry(key)) == {
        "name": name, "altitude": altitude, "frame": frame, "instances": instances, "legacy": False}


def test_a_legacy_filter_entry_decodes_without_frame_and_instances():
    assert edr_system.decode_filter_info(legacy_info("OldFilter", "42")) == {
        "name": "OldFilter", "altitude": "42", "frame": None, "instances": None, "legacy": True}


@pytest.mark.parametrize("buf", [b"", b"\0" * 7, real_entry("WdFilter")[:20], real_entry("WdFilter")[:30],
                                 legacy_info("OldFilter", "42")[:12]])
def test_a_cut_entry_is_none_not_an_exception(buf):
    assert edr_system.decode_filter_info(buf) is None


def test_an_offset_outside_the_buffer_is_none():
    head = struct.pack("<IIIIHHHH", 0, 1, 0, 1, 16, 4000, 0, 24)
    assert edr_system.decode_filter_info(head + b"\0" * 8) is None


def test_an_entry_that_is_neither_minifilter_nor_legacy_is_none():
    assert edr_system.decode_filter_info(struct.pack("<IIIIHHHH", 0, 0, 0, 0, 0, 24, 0, 24)) is None


def test_the_service_states_are_named():
    assert edr_system.SERVICE_STATES[4] == "running" and edr_system.SERVICE_STATES[1] == "stopped"
    assert len(edr_system.SERVICE_STATES) == 7


class Api:
    def processes(self): return [{"pid": 4, "image": "System", "started": None, "protection": 0x72}]
    def services(self): raise edr_system.EdrSystemError("RegOpenKeyEx: access denied")
    def minifilters(self): return [{"name": "WdFilter", "altitude": "328010", "frame": 0, "instances": 6, "legacy": False}]


def test_one_failing_source_does_not_take_the_others():
    s = edr_system.snapshot(Api())
    assert s["processes"]["rows"] and s["minifilters"]["rows"]
    assert s["processes"]["error"] is None and s["minifilters"]["error"] is None
    assert s["services"] == {"rows": [], "error": "RegOpenKeyEx: access denied"}


def test_the_snapshot_says_when_it_was_read():
    s = edr_system.snapshot(Api(), clock=lambda: 0.0)
    assert s["read_at"] == "1970-01-01T00:00:00+00:00"


def test_off_windows_every_source_says_why(monkeypatch):
    monkeypatch.setattr(edr_system.os, "name", "posix")
    s = edr_system.snapshot()
    assert all(s[k]["rows"] == [] and s[k]["error"] for k in ("processes", "services", "minifilters"))


def test_a_constructor_that_refuses_gives_its_reason_to_all_three(monkeypatch):
    def refuse(*a, **k):
        raise edr_system.EdrSystemError("no kernel32 here")
    monkeypatch.setattr(edr_system, "Win32EdrApi", refuse)
    s = edr_system.snapshot()
    assert all(s[k] == {"rows": [], "error": "no kernel32 here"} for k in ("processes", "services", "minifilters"))


class SkippingApi(Api):
    skipped = {"services": {"count": 1, "detail": "Foo: access denied"},
               "service_states": {"count": 3, "detail": "the state of a service could not be queried"},
               "minifilters": {"count": 0, "detail": None}}

    def services(self): return [{"name": "WdFilter", "type": 2, "image_path": None, "state": None}]


def test_what_a_source_left_out_is_carried_with_its_rows_and_only_then():
    s = edr_system.snapshot(SkippingApi())
    assert s["services"] == {"rows": [{"name": "WdFilter", "type": 2, "image_path": None, "state": None}],
                             "error": None, "skipped": {"count": 4, "detail": "Foo: access denied"}}
    assert s["processes"] == {"rows": Api().processes(), "error": None}
    assert s["minifilters"] == {"rows": Api().minifilters(), "error": None}


def test_unread_states_alone_are_counted_for_the_services():
    api = SkippingApi()
    api.skipped = {"service_states": {"count": 2, "detail": "no scm"}}
    assert edr_system.snapshot(api)["services"]["skipped"] == {"count": 2, "detail": "no scm"}


def test_a_source_that_failed_has_no_skipped_key():
    assert "skipped" not in edr_system.snapshot(Api())["services"]


def test_a_fltlib_that_will_not_load_fails_only_the_minifilters(monkeypatch):
    def blocked(name):
        raise OSError("blocked by policy")
    monkeypatch.setattr(edr_system.os, "name", "nt")
    monkeypatch.setattr(edr_system, "_fltlib", None)
    monkeypatch.setattr(edr_system, "_windll", blocked)
    api = object.__new__(edr_system.Win32EdrApi)
    api.skipped = {}
    with pytest.raises(edr_system.EdrSystemError, match="fltlib could not be loaded: blocked by policy"):
        api.minifilters()
    api.processes = lambda: [{"pid": 4, "image": "System", "started": None, "protection": None}]
    api.services = lambda: []
    s = edr_system.snapshot(api)
    assert s["processes"]["error"] is None and s["services"]["error"] is None
    assert "fltlib could not be loaded" in s["minifilters"]["error"] and s["minifilters"]["rows"] == []


# --- the deferred minors: the three predicates the ctypes paths rest on ---------------------
#
# These checks could not be tested while they were expressions inside a Windows-only class.
# That is what let them stand: a wrong success test is invisible until a box answers the one
# status nobody tried. They are functions now, and these are the statuses.

@pytest.mark.parametrize("status,ok", [
    (0, True),                      # STATUS_SUCCESS
    (0x00000103, True),             # STATUS_PENDING: severity 0, a success
    (0x40000000, True),             # informational: NT_SUCCESS is true for it
    (0x4000000D, True),             # STATUS_SOME_NOT_MAPPED, informational
    (-1073741811, False),           # STATUS_INVALID_PARAMETER as c_int32 answers it
    (-2147483643, False),           # STATUS_BUFFER_OVERFLOW: a warning, not a success
])
def test_nt_success_is_the_sign_of_the_status_and_not_equality_with_zero(status, ok):
    """EDR-9: `status == 0` called every informational NTSTATUS a failure.

    NT_SUCCESS is `status >= 0`: severity 0 (success) and 1 (informational) both pass, and the
    value the call wrote is there to be read. Equality with zero threw it away.
    """
    assert edr_system._nt_success(status) is ok


@pytest.mark.parametrize("result,ok", [
    (0x00000000, True),             # S_OK
    (0x00000001, True),             # S_FALSE: a success that means "nothing more"
    (0x7FFFFFFF, True),             # severity bit clear
    (0x80070103, False),            # HRESULT_FROM_WIN32(ERROR_NO_MORE_ITEMS)
    (0x8007007A, False),            # HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER)
    (0x80004005, False),            # E_FAIL
])
def test_an_hresult_succeeds_by_its_severity_bit_not_by_being_zero(result, ok):
    """EDR-9, the other half: `result != 0` raised on S_FALSE, which is a success."""
    assert edr_system._hresult_ok(result) is ok


@pytest.mark.parametrize("needed,current,at_least", [
    (8192, 4096, 8192),             # the box said how much it wants
    (0, 4096, 8192),                # it said nothing: double, or the retry asks the same size again
    (4096, 4096, 8192),             # it named the size that was just refused: double
    (100, 4096, 8192),              # it named less than we had: double
])
def test_a_refused_buffer_always_grows(needed, current, at_least):
    """EDR-8: a box that answers ERROR_INSUFFICIENT_BUFFER without a size, or with one no
    larger than the buffer it just refused, would have been asked again at the same size -
    the same refusal, for ever or not at all."""
    assert edr_system._grow(needed, current) >= at_least
    assert edr_system._grow(needed, current) > current


@pytest.mark.parametrize("value,word", [
    (4, "running"), (1, "stopped"), (None, None),
])
def test_a_service_state_that_is_mapped_keeps_its_word(value, word):
    assert edr_system._service_word(value) == word


# every value Windows documents is mapped (1-7); these are the ones a later Windows, or a
# driver answering out of turn, could give
@pytest.mark.parametrize("value", [0, 8, 99, 4294967295])
def test_a_service_state_this_build_does_not_know_is_told_apart_from_one_nobody_asked(value):
    """EDR-9, as the review corrected it.

    The first version of this test asserted that `_service_word` answers a **sentence** for an
    unmapped state. That was wrong, and the test held it in place: `find_parts` keys its
    "whether it runs is not known" caveat off `state is None`, so a sentence there turned the
    caveat off and the part stayed `present` - whose row word is "present, not running". The
    distinction belongs beside the word, not inside it.
    """
    assert edr_system._service_word(value) is None, value
    assert edr_system._service_said(value) == value


@pytest.mark.parametrize("value", [0, 8, 99, 4294967295])
def test_an_unmapped_service_state_is_no_word_and_keeps_the_number(value):
    """Review Important 3: the word carried the "unknown" and the caller could not see it.

    `None` means "no state this build has a word for" - which `find_parts` already keys its
    caveat off - and the number the box answered travels beside it as evidence.
    """
    assert edr_system._service_word(value) is None
    assert edr_system._service_said(value) == value


@pytest.mark.parametrize("value,word", [(4, "running"), (1, "stopped"), (7, "paused")])
def test_a_mapped_service_state_keeps_its_word_and_says_nothing_extra(value, word):
    assert edr_system._service_word(value) == word
    assert edr_system._service_said(value) is None


def test_a_service_state_nobody_queried_has_neither():
    assert edr_system._service_word(None) is None and edr_system._service_said(None) is None


def test_the_protection_read_requires_that_a_byte_was_written():
    """Review Minor 8: `_nt_success` widened the test and nothing checked the output.

    `NtQueryInformationProcess` was called with `ReturnLength = None`, so an informational
    status that wrote nothing left `level.value == 0` - which `decode_protection` reads as
    "none", "a process that was read and is not protected". The call now asks how much it
    wrote and requires the one byte.
    """
    source = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "webui",
                               "edr_system.py"), encoding="utf-8").read()
    body = source[source.index("def _protection(handle)"):]
    body = body[:body.index("\n    @staticmethod")]
    assert "ctypes.byref(written)" in body or "byref(written)" in body, body
    assert "written.value" in body and "!= 1" in body, body
    assert "None, 1," not in body.replace(" ", ""), "ReturnLength is no longer None"
