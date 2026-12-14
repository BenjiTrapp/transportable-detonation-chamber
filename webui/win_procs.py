"""What Windows says about its services and processes, asked through its API instead of sc.exe or tasklist.exe.

Every answer is None off Windows and when Windows cannot tell; the callers then fall back to the commands. The
calls into Windows sit in the small `_query_service`, `_process_images` and `_start_time`, which the tests stub."""

import ctypes
import sys
from ctypes import wintypes

_WINDOWS = sys.platform == "win32"

_SC_MANAGER_CONNECT = 0x0001
_SERVICE_QUERY_STATUS = 0x0004
_SC_STATUS_PROCESS_INFO = 0
_ERROR_SERVICE_DOES_NOT_EXIST = 1060
_SERVICE_STATES = {1: "stopped", 2: "start_pending", 3: "stop_pending", 4: "running",
                   5: "continue_pending", 6: "pause_pending", 7: "paused"}

_TH32CS_SNAPPROCESS = 0x00000002
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
_ERROR_NO_MORE_FILES = 18

_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_ERROR_INVALID_PARAMETER = 87                # what OpenProcess says for a PID no process has
_STILL_ACTIVE = 259
_FILETIME_UNIX_OFFSET = 11644473600          # seconds from 1601-01-01 to 1970-01-01

_START_SLACK = 2                             # seconds a process may start after the start asked for and still be it


class _SERVICE_STATUS_PROCESS(ctypes.Structure):
    _fields_ = [("dwServiceType", wintypes.DWORD), ("dwCurrentState", wintypes.DWORD),
                ("dwControlsAccepted", wintypes.DWORD), ("dwWin32ExitCode", wintypes.DWORD),
                ("dwServiceSpecificExitCode", wintypes.DWORD), ("dwCheckPoint", wintypes.DWORD),
                ("dwWaitHint", wintypes.DWORD), ("dwProcessId", wintypes.DWORD),
                ("dwServiceFlags", wintypes.DWORD)]


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", wintypes.LONG),
                ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260)]


def service_state(name):
    """The state of the service `name`: "running", "stopped", "start_pending", ..., "missing" when no service has
    that name; None off Windows or when the query fails."""
    if not _WINDOWS:
        return None
    try:
        return _query_service(name)
    except OSError:
        return None


def image_running(image_name):
    """Whether a process runs the image `image_name` (a file name such as "rustinel.exe", any case); None off
    Windows or when the processes cannot be listed."""
    if not _WINDOWS:
        return None
    try:
        images = _process_images()
    except OSError:
        return None
    wanted = image_name.lower()
    return any(image.lower() == wanted for image in images)


def process_alive(pid, started_epoch):
    """Whether the process `pid` that started at `started_epoch` (Unix epoch, None: any start) still runs: False
    when no process has the PID or the one that has it started more than 2 s after `started_epoch` (it is another
    process that got the PID again). An earlier start is the same process: `started_epoch` is Sysmon's TimeCreated,
    written after the real start, at times seconds after. None off Windows or when Windows cannot tell."""
    if not _WINDOWS:
        return None
    try:
        started = _start_time(int(pid))
    except (OSError, TypeError, ValueError, ctypes.ArgumentError):
        return None
    if started is None:
        return False
    return started_epoch is None or started - started_epoch <= _START_SLACK


_dlls = {}


def _dll(name):
    """kernel32 or advapi32 with the argument and result types of the functions used here; an instance of this
    module's own, so the types set here meet no other code's."""
    dll = _dlls.get(name)
    if dll is not None:
        return dll
    dll = ctypes.WinDLL(name, use_last_error=True)
    if name == "advapi32":
        dll.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
        dll.OpenSCManagerW.restype = wintypes.HANDLE
        dll.OpenServiceW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD]
        dll.OpenServiceW.restype = wintypes.HANDLE
        dll.QueryServiceStatusEx.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                                             ctypes.POINTER(wintypes.DWORD)]
        dll.QueryServiceStatusEx.restype = wintypes.BOOL
        dll.CloseServiceHandle.argtypes = [wintypes.HANDLE]
        dll.CloseServiceHandle.restype = wintypes.BOOL
    else:
        dll.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        dll.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        for walk in (dll.Process32FirstW, dll.Process32NextW):
            walk.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
            walk.restype = wintypes.BOOL
        dll.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        dll.OpenProcess.restype = wintypes.HANDLE
        dll.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
        dll.GetProcessTimes.restype = wintypes.BOOL
        dll.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        dll.GetExitCodeProcess.restype = wintypes.BOOL
        dll.CloseHandle.argtypes = [wintypes.HANDLE]
        dll.CloseHandle.restype = wintypes.BOOL
    _dlls[name] = dll
    return dll


def _last_error():
    return ctypes.WinError(ctypes.get_last_error())


def _query_service(name):
    """QueryServiceStatusEx of the service `name` as a state name; OSError when Windows refuses."""
    advapi = _dll("advapi32")
    manager = advapi.OpenSCManagerW(None, None, _SC_MANAGER_CONNECT)
    if not manager:
        raise _last_error()
    try:
        service = advapi.OpenServiceW(manager, name, _SERVICE_QUERY_STATUS)
        if not service:
            error = ctypes.get_last_error()
            if error == _ERROR_SERVICE_DOES_NOT_EXIST:
                return "missing"
            raise ctypes.WinError(error)
        try:
            status = _SERVICE_STATUS_PROCESS()
            needed = wintypes.DWORD()
            if not advapi.QueryServiceStatusEx(service, _SC_STATUS_PROCESS_INFO, ctypes.byref(status),
                                               ctypes.sizeof(status), ctypes.byref(needed)):
                raise _last_error()
            return _SERVICE_STATES.get(status.dwCurrentState, "unknown")
        finally:
            advapi.CloseServiceHandle(service)
    finally:
        advapi.CloseServiceHandle(manager)


def _process_images():
    """The image file names of all running processes, from a Toolhelp snapshot; OSError when it cannot be taken."""
    kernel32 = _dll("kernel32")
    snapshot = kernel32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
    if not snapshot or snapshot == _INVALID_HANDLE_VALUE:
        raise _last_error()
    try:
        entry = _PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(entry)
        images = []
        more = kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
        while more:
            images.append(entry.szExeFile)
            more = kernel32.Process32NextW(snapshot, ctypes.byref(entry))
        error = ctypes.get_last_error()
        if error != _ERROR_NO_MORE_FILES:
            raise ctypes.WinError(error)
        return images
    finally:
        kernel32.CloseHandle(snapshot)


def _start_time(pid):
    """Creation time (Unix epoch) of the running process `pid`; None when no process runs with that PID; OSError
    when Windows cannot tell (access denied)."""
    kernel32 = _dll("kernel32")
    handle = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        error = ctypes.get_last_error()
        if error == _ERROR_INVALID_PARAMETER:
            return None
        raise ctypes.WinError(error)
    try:
        created, exited, kernel, user = (wintypes.FILETIME() for _ in range(4))
        if not kernel32.GetProcessTimes(handle, ctypes.byref(created), ctypes.byref(exited),
                                        ctypes.byref(kernel), ctypes.byref(user)):
            raise _last_error()
        code = wintypes.DWORD()
        if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
            raise _last_error()
        if code.value != _STILL_ACTIVE:
            return None
        return ((created.dwHighDateTime << 32) | created.dwLowDateTime) / 1e7 - _FILETIME_UNIX_OFFSET
    finally:
        kernel32.CloseHandle(handle)
