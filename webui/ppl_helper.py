"""The helper of the inside view: a process TDC starts suspended, raises to PPL and then asks.

The web UI never becomes PPL itself (a protected Flask would shut out every debugger and its own
tooling). It starts this script suspended, raises it to PPL-Antimalware (`ppl_grant.KdGrant`, or the
MakeMePPL artifact), lets it run and asks it questions about one protected process, the target it was
started for. It answers each line on stdin with exactly one JSON line on stdout, in the format
`ppl_grant.HelperReader` reads:

    view                  {"view": "arm64"}
    build                 {"build": "26300.10251"}
    modules               {"modules": [{name, base, size, path}, ...], "complete": true}
    read <addr> <size>    {"read": "<hex>"}            (at most 1 MiB, exactly `size` bytes)
    region <addr>         {"region": {state, type, protect, base, size, path}}
    dump <path>           {"dump": {"path", "size"}}   (only under C:\\tools\\ppl\\dumps\\)
    quit                  ends the loop

Anything else, a wrong argument or a failed read is `{"error": "..."}`, and the next line is served:
one bad question does not end the session. It reads only the PID it was started for.

    python ppl_helper.py --pid <target> --view <arm64|x64> --build <build>
"""

import argparse
import json
import ntpath
import os
import sys

READ_MAX = 1 << 20
DUMP_DIR = "C:\\tools\\ppl\\dumps"
# MiniDumpWithFullMemory | MiniDumpWithHandleData | MiniDumpWithThreadInfo
_DUMP_TYPE = 0x2 | 0x4 | 0x1000


def dump_path_allowed(path):
    """Whether `path` names a file directly in DUMP_DIR: no other directory, no `..`, no other drive."""
    if not isinstance(path, str) or not path.strip():
        return False
    norm = ntpath.normpath(path)
    if norm != path.replace("/", "\\") or ".." in path:
        return False
    folder, name = ntpath.split(norm)
    return bool(name) and folder.casefold() == DUMP_DIR.casefold()


def _number(text):
    return int(text, 16) if text.lower().startswith("0x") else int(text, 10)


def _answer(reader, line, dump):
    parts = line.split()
    if not parts:
        return {"error": "an empty line is not a question"}
    command, args = parts[0], parts[1:]
    if command == "view" and not args:
        return {"view": reader.view()}
    if command == "build" and not args:
        return {"build": reader.build()}
    if command == "modules" and not args:
        whole = reader.modules_whole()
        listed = whole if whole is not None else reader.modules()
        if listed is None:
            return {"error": "the module list could not be read"}
        return {"modules": listed, "complete": whole is not None}
    if command == "read" and len(args) == 2:
        try:
            addr, size = _number(args[0]), _number(args[1])
        except ValueError:
            return {"error": "read takes an address and a size"}
        if not 0 < size <= READ_MAX or addr < 0:
            return {"error": f"a read is 1 to {READ_MAX} bytes"}
        data = reader.read(addr, size)
        if data is None or len(data) != size:
            return {"error": f"{size} bytes at {addr:#x} could not be read"}
        return {"read": data.hex()}
    if command == "region" and len(args) == 1:
        try:
            addr = _number(args[0])
        except ValueError:
            return {"error": "region takes an address"}
        region = reader.region(addr)
        if region is None:
            return {"error": f"the region at {addr:#x} could not be queried"}
        return {"region": {"state": region.state, "type": region.type, "protect": region.protect,
                           "base": region.base, "size": region.size, "path": region.path}}
    if command == "dump" and len(args) == 1:
        path = args[0]
        if not dump_path_allowed(path):
            return {"error": f"a dump is written only directly into {DUMP_DIR}"}
        try:
            return {"dump": {"path": path, "size": dump(path)}}
        except (OSError, ValueError) as exc:
            return {"error": str(exc)}
    return {"error": f"{line!r} is not a question of this helper"}


def serve(reader, lines, write, dump):
    """Answer each of `lines` through `write`, one JSON line each, until `quit` or the end."""
    for raw in lines:
        line = raw.strip()
        if line == "quit":
            return
        try:
            answer = _answer(reader, line, dump)
        except Exception as exc:          # one bad question must not end the session
            answer = {"error": f"{type(exc).__name__}: {exc}"}
        write(json.dumps(answer))


def minidump(pid, path):
    """A full-memory minidump of `pid` at `path` (DUMP_DIR only). Its size in bytes."""
    if not dump_path_allowed(path):
        raise ValueError(f"a dump is written only directly into {DUMP_DIR}")
    import ctypes
    from ctypes import wintypes
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    dbghelp = ctypes.WinDLL("dbghelp", use_last_error=True)
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                     wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    dbghelp.MiniDumpWriteDump.restype = wintypes.BOOL
    dbghelp.MiniDumpWriteDump.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.HANDLE, wintypes.DWORD,
                                          ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    os.makedirs(DUMP_DIR, exist_ok=True)
    process = kernel32.OpenProcess(0x0400 | 0x0010, False, int(pid))   # QUERY_INFORMATION | VM_READ
    if not process:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        handle = kernel32.CreateFileW(path, 0x40000000, 0, None, 2, 0x80, None)   # GENERIC_WRITE, CREATE_ALWAYS
        if handle in (None, ctypes.c_void_p(-1).value):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if not dbghelp.MiniDumpWriteDump(process, int(pid), handle, _DUMP_TYPE, None, None, None):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            kernel32.CloseHandle(handle)
    finally:
        kernel32.CloseHandle(process)
    return os.path.getsize(path)


def main(argv=None):
    parser = argparse.ArgumentParser(description="The raised helper of the inside view")
    parser.add_argument("--pid", type=int, required=True)
    parser.add_argument("--view", required=True)
    parser.add_argument("--build", required=True)
    args = parser.parse_args(argv)
    import syscall_scan
    try:
        reader = syscall_scan.Win32Reader(args.pid, args.view, args.build)
    except OSError as exc:
        print(json.dumps({"error": f"process {args.pid} could not be opened: {exc}"}), flush=True)
        return 1

    def write(text):
        sys.stdout.write(text + "\n")
        sys.stdout.flush()

    with reader:
        serve(reader, sys.stdin, write, dump=lambda path: minidump(args.pid, path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
