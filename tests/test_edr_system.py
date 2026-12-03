"""The EDR HUNTING snapshot reader (webui/edr_system.py).

The Win32 calls cannot run off Windows, so what is tested here is what can: the filter entry decoder
(bytes in, a dict or None out, never an exception) and the snapshot's rule that a source which cannot be
read says why and never answers "nothing".
"""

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
