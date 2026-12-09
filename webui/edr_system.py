"""What the box has for the EDR HUNTING tab: processes, services and minifilters, read without a driver.

`snapshot` is the one call the tab makes. Each of the three sources is read on its own, and one that cannot
be read says why in its `error` and has no rows: "could not look" is never the answer "nothing there"
(`edr_agents` keeps `expected` and `unread` apart on exactly that). Everything is Win32 through ctypes and
winreg - no external binary, no driver of ours. A process's protection level is the raw `PS_PROTECTION` byte
that `NtQueryInformationProcess(ProcessProtectionInformation)` writes; `edr_agents.decode_protection` names it.

The ctypes declarations exist only on Windows, so the module imports anywhere; off Windows `Win32EdrApi`
refuses with an `EdrSystemError`, and `snapshot` carries that reason in all three sources.
"""

import ctypes
import os
import struct
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

SERVICE_STATES = {1: "stopped", 2: "start-pending", 3: "stop-pending", 4: "running",
                  5: "continue-pending", 6: "pause-pending", 7: "paused"}

SERVICES_KEY = r"SYSTEM\CurrentControlSet\Services"
EDR_WINDOWS_ONLY = "reading processes, services and minifilters needs Windows"

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
TH32CS_SNAPPROCESS = 0x2
ERROR_NO_MORE_FILES = 18
IMAGE_PATH_MAX = 32768          # characters: the longest path QueryFullProcessImageNameW can give
PROCESS_PROTECTION_INFORMATION = 61
SC_MANAGER_CONNECT = 0x0001
SERVICE_QUERY_STATUS = 0x0004
SC_STATUS_PROCESS_INFO = 0
FILTER_AGGREGATE_STANDARD_INFORMATION = 1
FILTER_BUFFER = 4096
HRESULT_NO_MORE_ITEMS = 0x80070103      # HRESULT_FROM_WIN32(ERROR_NO_MORE_ITEMS)
HRESULT_INSUFFICIENT_BUFFER = 0x8007007A    # HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER)
_EPOCH_AS_FILETIME = 116444736000000000     # 1970-01-01 in 100 ns units since 1601-01-01


class EdrSystemError(OSError):
    """A source of the snapshot that could not be read, with the reason."""


def _nt_success(status: int) -> bool:
    """`NT_SUCCESS(status)`: severity 0 (success) or 1 (informational).

    Equality with zero was wrong here, not merely strict: an informational NTSTATUS means the
    call did what was asked **and** has something to add, and the value it wrote is there to
    be read. Throwing that away turns a reading into "could not read", which is the one thing
    this project may not do by accident.
    """
    return status >= 0


def _hresult_ok(result: int) -> bool:
    """`SUCCEEDED(hr)` for an HRESULT already masked to 32 unsigned bits: the severity bit.

    `S_FALSE` is 1 and is a success. `result != 0` raised on it.
    """
    return (result & 0x80000000) == 0


def _grow(needed: int, current: int) -> int:
    """The size to retry a refused buffer with: what the box asked for, or twice what we had.

    A box that answers ERROR_INSUFFICIENT_BUFFER without a size - or with one no larger than
    the buffer it just refused - would otherwise be asked again at the same size, and answer
    the same refusal.
    """
    return max(int(needed or 0), 2 * current)


def _service_word(value: Optional[int]) -> Optional[str]:
    """The word for a service's `dwCurrentState`, or None where this build has none.

    None covers both "nobody asked" and "the box answered a number nobody mapped", and the
    caller tells them apart by `_service_said`. The word itself may not carry the difference:
    `find_parts` keys its caveat off `state is None`, and a sentence in this slot turned that
    caveat off - so a part stayed `present`, whose row word is "present, not running", while
    the fact row beside it said the state was unknown.
    """
    return SERVICE_STATES.get(value) if value is not None else None


def _service_said(value: Optional[int]) -> Optional[int]:
    """What the box answered where this build has no word for it, else None.

    The evidence behind a `state` of None: with it the reason can name the number a reader can
    look up, instead of "the state was not read" for something that was read.
    """
    if value is None or value in SERVICE_STATES:
        return None
    return value


def _text(raw: bytes, offset: int, length: int) -> Optional[str]:
    """UTF-16LE text at `offset` (from the start of the entry), None when it lies outside the buffer."""
    if length % 2 or offset < 0 or offset + length > len(raw):
        return None
    return raw[offset:offset + length].decode("utf-16-le", errors="replace")


def decode_filter_info(buf: bytes) -> Optional[Dict[str, Any]]:
    """One ``FILTER_AGGREGATE_STANDARD_INFORMATION`` as ``FilterFindFirst``/``FilterFindNext`` write it, or None.

    A minifilter entry (Flags & 1) is a 24-byte header: NextEntryOffset u32 @0, Flags u32 @4, FrameID u32 @8,
    NumberOfInstances u32 @12, then FilterNameLength, FilterNameBufferOffset, FilterAltitudeLength and
    FilterAltitudeBufferOffset as u16 @16..22. There is no second Flags field. A legacy filter (Flags & 2) is the
    same with the four u16 right after Flags (@8..14) and a header of 16. Offsets count from the start of the
    entry, lengths are bytes, the text is UTF-16LE. The minifilter layout is measured on a real Windows box
    (WdFilter, SysmonDrv, bfs, bindflt, UCPD); the legacy one is by analogy and unmeasured, since that box has
    no legacy filter.

    A buffer that is cut, an offset outside it, or a kind that is neither is None - never an exception, since the
    entry comes from the kernel and the caller counts a None."""
    raw = bytes(buf)
    if len(raw) < 8:
        return None
    flags = struct.unpack_from("<I", raw, 4)[0]
    if flags & 1:
        if len(raw) < 24:
            return None
        frame, instances, name_len, name_off, alt_len, alt_off = struct.unpack_from("<IIHHHH", raw, 8)
        legacy = False
    elif flags & 2:
        if len(raw) < 16:
            return None
        name_len, name_off, alt_len, alt_off = struct.unpack_from("<HHHH", raw, 8)
        frame = instances = None
        legacy = True
    else:
        return None
    name, altitude = _text(raw, name_off, name_len), _text(raw, alt_off, alt_len)
    if name is None or altitude is None:
        return None
    return {"name": name, "altitude": altitude, "frame": frame, "instances": instances, "legacy": legacy}


_kernel32 = _ntdll = _advapi32 = None
_fltlib = None        # loaded by `_load_fltlib` on the first minifilter read, so a box without it loses only that source
if os.name == "nt":
    class _FileTime(ctypes.Structure):
        _fields_ = [("low", ctypes.c_uint32), ("high", ctypes.c_uint32)]

    class _ProcessEntry32W(ctypes.Structure):
        _fields_ = [("dwSize", ctypes.c_uint32), ("cntUsage", ctypes.c_uint32),
                    ("th32ProcessID", ctypes.c_uint32), ("th32DefaultHeapID", ctypes.c_size_t),
                    ("th32ModuleID", ctypes.c_uint32), ("cntThreads", ctypes.c_uint32),
                    ("th32ParentProcessID", ctypes.c_uint32), ("pcPriClassBase", ctypes.c_long),
                    ("dwFlags", ctypes.c_uint32), ("szExeFile", ctypes.c_wchar * 260)]

    class _ServiceStatusProcess(ctypes.Structure):
        _fields_ = [("dwServiceType", ctypes.c_uint32), ("dwCurrentState", ctypes.c_uint32),
                    ("dwControlsAccepted", ctypes.c_uint32), ("dwWin32ExitCode", ctypes.c_uint32),
                    ("dwServiceSpecificExitCode", ctypes.c_uint32), ("dwCheckPoint", ctypes.c_uint32),
                    ("dwWaitHint", ctypes.c_uint32), ("dwProcessId", ctypes.c_uint32),
                    ("dwServiceFlags", ctypes.c_uint32)]

    _INVALID_HANDLE = ctypes.c_void_p(-1).value

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    _kernel32.CreateToolhelp32Snapshot.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
    _kernel32.Process32FirstW.restype = ctypes.c_int
    _kernel32.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_ProcessEntry32W)]
    _kernel32.Process32NextW.restype = ctypes.c_int
    _kernel32.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_ProcessEntry32W)]
    _kernel32.OpenProcess.restype = ctypes.c_void_p
    _kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    _kernel32.QueryFullProcessImageNameW.restype = ctypes.c_int
    _kernel32.QueryFullProcessImageNameW.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_wchar_p,
                                                     ctypes.POINTER(ctypes.c_uint32)]
    _kernel32.GetProcessTimes.restype = ctypes.c_int
    _kernel32.GetProcessTimes.argtypes = [ctypes.c_void_p] + [ctypes.POINTER(_FileTime)] * 4
    _kernel32.CloseHandle.restype = ctypes.c_int
    _kernel32.CloseHandle.argtypes = [ctypes.c_void_p]

    _ntdll = ctypes.WinDLL("ntdll")
    _ntdll.NtQueryInformationProcess.restype = ctypes.c_int32       # NTSTATUS: 0 is success
    _ntdll.NtQueryInformationProcess.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p,
                                                 ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]

    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    _advapi32.OpenSCManagerW.restype = ctypes.c_void_p
    _advapi32.OpenSCManagerW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
    _advapi32.OpenServiceW.restype = ctypes.c_void_p
    _advapi32.OpenServiceW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint32]
    _advapi32.QueryServiceStatusEx.restype = ctypes.c_int
    _advapi32.QueryServiceStatusEx.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p,
                                               ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]
    _advapi32.CloseServiceHandle.restype = ctypes.c_int
    _advapi32.CloseServiceHandle.argtypes = [ctypes.c_void_p]


def _windll(name: str):
    return ctypes.WinDLL(name)


def _load_fltlib():
    """fltlib, declared and cached on first use. A library that will not load is an `EdrSystemError` of the
    minifilter source alone - the module, the processes and the services do not depend on it."""
    global _fltlib
    if _fltlib is None:
        try:
            lib = _windll("fltlib")
        except OSError as exc:
            raise EdrSystemError(f"fltlib could not be loaded: {exc}") from exc
        lib.FilterFindFirst.restype = ctypes.c_int32                # HRESULT
        lib.FilterFindFirst.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32,
                                        ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_void_p)]
        lib.FilterFindNext.restype = ctypes.c_int32
        lib.FilterFindNext.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32,
                                       ctypes.POINTER(ctypes.c_uint32)]
        lib.FilterFindClose.restype = ctypes.c_int32
        lib.FilterFindClose.argtypes = [ctypes.c_void_p]
        _fltlib = lib
    return _fltlib


def _win_error(code: int, what: str) -> EdrSystemError:
    fmt = getattr(ctypes, "FormatError", None)
    text = fmt(code).strip() if fmt else f"error {code}"
    return EdrSystemError(f"{what} failed ({code}): {text}")


def _hresult_error(hresult: int, what: str) -> EdrSystemError:
    """An HRESULT in the Win32 facility carries the Win32 code in its low word."""
    hresult &= 0xFFFFFFFF
    if (hresult >> 16) == 0x8007:
        return _win_error(hresult & 0xFFFF, what)
    return EdrSystemError(f"{what} failed (0x{hresult:08X})")


def _registry_value(key, name):
    """One registry value, None where this key does not carry it; any other failure raises."""
    import winreg
    try:
        return winreg.QueryValueEx(key, name)[0]
    except FileNotFoundError:
        return None


class Win32EdrApi:
    """The three reads of the snapshot, one method each; each raises `EdrSystemError` off Windows.

    What a read had to leave out but could still answer without is counted in `skipped`, per source, as the
    driver reader does: a service key that is refused is a row that may be gone."""

    def __init__(self):
        if os.name != "nt" or _kernel32 is None:
            raise EdrSystemError(EDR_WINDOWS_ONLY)
        self.skipped: Dict[str, Dict[str, Any]] = {}

    def _skip(self, source: str, count: int, detail: Optional[str] = None) -> None:
        self.skipped[source] = {"count": int(count or 0), "detail": detail}

    @staticmethod
    def _started(handle) -> Optional[float]:
        times = [_FileTime() for _ in range(4)]
        if not _kernel32.GetProcessTimes(handle, *(ctypes.byref(t) for t in times)):
            return None
        created = (times[0].high << 32) | times[0].low
        return (created - _EPOCH_AS_FILETIME) / 1e7

    @staticmethod
    def _protection(handle) -> Optional[int]:
        """The PS_PROTECTION byte of a process, or None where it was not read.

        `ReturnLength` is asked for and the one byte is required: `_nt_success` accepts an
        informational status, and one that wrote nothing would leave this at 0 - which
        `decode_protection` reads as "none", a process that was read and is not protected.
        """
        level = ctypes.c_ubyte(0)
        written = ctypes.c_uint32(0)
        status = _ntdll.NtQueryInformationProcess(handle, PROCESS_PROTECTION_INFORMATION,
                                                  ctypes.byref(level), 1, ctypes.byref(written))
        if not _nt_success(status) or written.value != 1:
            return None
        return level.value

    @staticmethod
    def _image(handle) -> Optional[str]:
        buf = ctypes.create_unicode_buffer(IMAGE_PATH_MAX)
        size = ctypes.c_uint32(IMAGE_PATH_MAX)
        if _kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
            return buf.value
        return None

    def processes(self) -> List[Dict[str, Any]]:
        if os.name != "nt" or _kernel32 is None:
            raise EdrSystemError(EDR_WINDOWS_ONLY)
        snap = _kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if snap is None or snap == _INVALID_HANDLE:
            raise _win_error(ctypes.get_last_error(), "CreateToolhelp32Snapshot")
        rows = []
        try:
            entry = _ProcessEntry32W()
            entry.dwSize = ctypes.sizeof(_ProcessEntry32W)
            ok = _kernel32.Process32FirstW(snap, ctypes.byref(entry))
            if not ok:
                raise _win_error(ctypes.get_last_error(), "Process32FirstW")
            while ok:
                rows.append(self._process_row(entry.th32ProcessID, entry.szExeFile))
                ok = _kernel32.Process32NextW(snap, ctypes.byref(entry))
            code = ctypes.get_last_error()
            if code != ERROR_NO_MORE_FILES:
                raise _win_error(code, "Process32NextW")
        finally:
            _kernel32.CloseHandle(snap)
        return rows

    def _process_row(self, pid: int, listed_name: str) -> Dict[str, Any]:
        # `image` is the full path where the process could be opened, else the bare name Toolhelp lists;
        # `edr_agents` takes only an absolute one for the part's path and keeps the other as its name
        row = {"pid": pid, "image": listed_name, "started": None, "protection": None}
        handle = _kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return row
        try:
            row["image"] = self._image(handle) or listed_name
            row["started"] = self._started(handle)
            row["protection"] = self._protection(handle)
        finally:
            _kernel32.CloseHandle(handle)
        return row

    def services(self) -> List[Dict[str, Any]]:
        if os.name != "nt" or _advapi32 is None:
            raise EdrSystemError(EDR_WINDOWS_ONLY)
        import winreg
        found, skipped = [], []
        try:
            services = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SERVICES_KEY)
        except OSError as exc:
            raise EdrSystemError(f"RegOpenKeyEx(HKLM\\{SERVICES_KEY}): {exc}") from exc
        with services:
            for index in range(winreg.QueryInfoKey(services)[0]):
                try:
                    name = winreg.EnumKey(services, index)
                except OSError as exc:
                    skipped.append(f"the service key at index {index}: {exc}")
                    continue
                try:
                    with winreg.OpenKey(services, name) as key:
                        kind = _registry_value(key, "Type")
                        image_path = _registry_value(key, "ImagePath")
                except OSError as exc:
                    skipped.append(f"{name}: {exc}")
                    continue
                if kind is not None:
                    found.append((name, kind, image_path))
        self._skip("services", len(skipped), skipped[0] if skipped else None)
        states, said, unread = self._service_states([name for name, _, _ in found])
        self._skip("service_states", unread, "the state of a service could not be queried" if unread else None)
        return [{"name": name, "type": kind, "image_path": image_path, "state": states.get(name),
                  "state_said": said.get(name)}
                for name, kind, image_path in found]

    @staticmethod
    def _service_states(names: List[str]):
        """The state of each service by name, and how many could not be read (the whole lot when the service
        control manager will not open)."""
        scm = _advapi32.OpenSCManagerW(None, None, SC_MANAGER_CONNECT)
        if not scm:
            return {}, len(names)
        states, said, unread = {}, {}, 0
        try:
            for name in names:
                handle = _advapi32.OpenServiceW(scm, name, SERVICE_QUERY_STATUS)
                if not handle:
                    unread += 1
                    continue
                try:
                    status = _ServiceStatusProcess()
                    needed = ctypes.c_uint32(0)
                    if _advapi32.QueryServiceStatusEx(handle, SC_STATUS_PROCESS_INFO, ctypes.byref(status),
                                                      ctypes.sizeof(status), ctypes.byref(needed)):
                        states[name] = _service_word(status.dwCurrentState)
                        said[name] = _service_said(status.dwCurrentState)
                    else:
                        unread += 1
                finally:
                    _advapi32.CloseServiceHandle(handle)
        finally:
            _advapi32.CloseServiceHandle(scm)
        return states, said, unread

    def minifilters(self) -> List[Dict[str, Any]]:
        if os.name != "nt":
            raise EdrSystemError(EDR_WINDOWS_ONLY)
        fltlib = _load_fltlib()
        rows, cut = [], 0
        handle = ctypes.c_void_p()
        returned = ctypes.c_uint32(0)
        buf = ctypes.create_string_buffer(FILTER_BUFFER)

        def ask(call):
            nonlocal buf
            result = call(buf, len(buf))
            if (result & 0xFFFFFFFF) == HRESULT_INSUFFICIENT_BUFFER:
                buf = ctypes.create_string_buffer(_grow(returned.value, len(buf)))
                result = call(buf, len(buf))
            return result & 0xFFFFFFFF

        result = ask(lambda b, n: fltlib.FilterFindFirst(FILTER_AGGREGATE_STANDARD_INFORMATION, b, n,
                                                          ctypes.byref(returned), ctypes.byref(handle)))
        if result == HRESULT_NO_MORE_ITEMS:
            return rows
        if not _hresult_ok(result):
            raise _hresult_error(result, "FilterFindFirst")
        try:
            while True:
                entry = decode_filter_info(buf.raw[:returned.value])
                if entry is None:
                    cut += 1
                else:
                    rows.append(entry)
                result = ask(lambda b, n: fltlib.FilterFindNext(handle, FILTER_AGGREGATE_STANDARD_INFORMATION,
                                                                 b, n, ctypes.byref(returned)))
                if result == HRESULT_NO_MORE_ITEMS:
                    break
                if not _hresult_ok(result):
                    raise _hresult_error(result, "FilterFindNext")
        finally:
            fltlib.FilterFindClose(handle)
        self._skip("minifilters", cut, "a filter entry could not be decoded" if cut else None)
        return rows


def _iso(clock: Optional[Callable[[], float]]) -> str:
    seconds = (clock or time.time)()
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat()


def _skipped(api: Any, *sources: str) -> Optional[Dict[str, Any]]:
    """What the reader left out of one source, summed over the `skipped` entries it keeps for it: the count and
    the first reason. None when nothing was left out (or the api keeps no count, as a test's does)."""
    kept = getattr(api, "skipped", None) or {}
    entries = [kept[name] for name in sources if name in kept]
    count = sum(int(e.get("count") or 0) for e in entries)
    if count <= 0:
        return None
    detail = next((e["detail"] for e in entries if e.get("count") and e.get("detail")), None)
    return {"count": count, "detail": detail}


_SKIPPED_BY = {"processes": ("processes",), "services": ("services", "service_states"),
               "minifilters": ("minifilters",)}


def snapshot(api: Any = None, clock: Optional[Callable[[], float]] = None) -> Dict[str, Any]:
    """The processes, services and minifilters of the box, each source in its own try.

    `api` is anything with the three methods (a test gives its own); None builds `Win32EdrApi`, and a
    constructor that refuses gives its reason to all three sources. `clock` returns epoch seconds.

    A source that was read but had to leave entries out (a refused service key, a state that could not be
    queried, a filter entry that did not decode) carries `skipped: {"count", "detail"}` beside its rows, and
    only then: `edr_agents` reads a part missing from such a source as unread, not as expected."""
    names = ("processes", "services", "minifilters")
    out: Dict[str, Any] = {}
    if api is None:
        try:
            api = Win32EdrApi()
        except Exception as exc:
            reason = str(exc) or exc.__class__.__name__
            out = {name: {"rows": [], "error": reason} for name in names}
            out["read_at"] = _iso(clock)
            return out
    for name in names:
        try:
            out[name] = {"rows": list(getattr(api, name)()), "error": None}
            left_out = _skipped(api, *_SKIPPED_BY[name])
            if left_out:
                out[name]["skipped"] = left_out
        except Exception as exc:
            out[name] = {"rows": [], "error": str(exc) or exc.__class__.__name__}
    out["read_at"] = _iso(clock)
    return out
