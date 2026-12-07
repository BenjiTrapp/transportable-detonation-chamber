#!/usr/bin/env python3
"""Fetch the PDB of a box's own kernel into a local symbol store (run by `make symbols`).

The box has no real internet (see the fake-internet design), so the symbol store is built
here, on the host, and carried into the VM with `prebuilt/` (the Vagrant paths put it at
`C:\vagrant\prebuilt`). The web UI finds the store there and hands that directory to `kd` as
`_NT_SYMBOL_PATH` when a session opens, with no server fallback: a session either has the
symbols or says it has not.

**The signature is read, never guessed.** Which PDB a kernel needs is written in that kernel's
own debug directory - a GUID and an age. A build number is not that answer: two boxes on the
same build can carry different kernels, and a store built from a guess reports symbols that
belong to someone else's kernel. So this takes the kernel file, reads its CodeView record and
asks Microsoft's symbol server for exactly that one.

Windows moves the kernel on an update, and then the store no longer matches. That is not an
error here: `/api/kd/status` reports it as `symbols: stale` with both signatures, and `make
symbols` is run again.

Usage:
  python3 scripts/fetch-symbols.py --kernel path/to/ntoskrnl.exe [--out prebuilt/symbols] [--dry-run]

Without --kernel the script says where it expects one; copying the box's own
C:\\Windows\\System32\\ntoskrnl.exe to the host is the caller's job (the deploy paths can
fetch it, and the VM is the only place that knows which kernel is running).
"""

import argparse
import json
import os
import re
import struct
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_OUT = os.path.join(ROOT, "prebuilt", "symbols")
SYMBOL_SERVER = "https://msdl.microsoft.com/download/symbols"
TIMEOUT = 180

# IMAGE_DIRECTORY_ENTRY_DEBUG, and the one debug type that carries a PDB reference
_DEBUG_DIRECTORY = 6
_CODEVIEW = 2
# "RSDS" + GUID (16) + age (4) + a NUL-terminated name
_RSDS_HEAD = 4 + 16 + 4

# A PDB name comes out of a file, so it may name a file and nothing else.
_PDB_RE = re.compile(r"^[A-Za-z0-9._+-]{1,128}$")
_GUID_RE = re.compile(r"^[0-9A-Fa-f]{32}$")


def pdb_signature(data):
    """`{pdb, guid, age}` out of a PE's CodeView record, or None.

    None for anything that is not a PE, has no debug directory, or whose record is cut or of
    another kind. Never raises: the caller decides what a kernel without a signature is worth.
    """
    try:
        import pefile
    except ImportError:          # pragma: no cover - pefile is a dependency of the web UI
        return None
    try:
        parsed = pefile.PE(data=data, fast_load=True)
    except Exception:
        return None
    try:
        parsed.parse_data_directories(directories=[_DEBUG_DIRECTORY])
        for entry in getattr(parsed, "DIRECTORY_ENTRY_DEBUG", None) or []:
            if getattr(entry.struct, "Type", None) != _CODEVIEW:
                continue
            start = entry.struct.PointerToRawData
            size = entry.struct.SizeOfData
            record = parsed.__data__[start:start + size]
            found = _codeview(bytes(record))
            if found:
                return found
        return None
    except Exception:
        return None
    finally:
        parsed.close()


def _codeview(record):
    """The RSDS record: its GUID as the symbol server spells it, its age, its PDB name."""
    if len(record) <= _RSDS_HEAD or record[:4] != b"RSDS":
        return None
    data1, data2, data3 = struct.unpack_from("<IHH", record, 4)
    data4 = record[12:20]
    age = struct.unpack_from("<I", record, 20)[0]
    name = record[_RSDS_HEAD:].split(b"\0", 1)[0]
    if not name:
        return None
    try:
        pdb = os.path.basename(name.decode("utf-8").replace("\\", "/"))
    except UnicodeDecodeError:
        return None
    if not pdb:
        return None
    guid = "%08X%04X%04X%s" % (data1, data2, data3, data4.hex().upper())
    return {"pdb": pdb, "guid": guid, "age": age}


def symbol_key(signature):
    """`<GUID><age in hex>`, the directory the symbol server keys a PDB by."""
    pdb, guid, age = _checked(signature)
    del pdb
    return "%s%X" % (guid, age)


def symbol_url(signature):
    """Where that PDB lives on Microsoft's symbol server."""
    pdb, _, _ = _checked(signature)
    return "%s/%s/%s/%s" % (SYMBOL_SERVER, pdb, symbol_key(signature), pdb)


def store_path(out, signature):
    """Where it goes in the local store: `<out>/<pdb>/<GUID><age>/<pdb>`."""
    pdb, _, _ = _checked(signature)
    return os.path.join(out, pdb, symbol_key(signature), pdb)


def store_record(signature, kernel):
    """What the store says about itself, so a stale store can be told from a missing one."""
    pdb, guid, age = _checked(signature)
    return {"pdb": pdb, "guid": guid, "age": age, "key": symbol_key(signature),
            "kernel": kernel, "fetched_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "source": symbol_url(signature)}


def _checked(signature):
    """The three fields, or `ValueError`. A name out of a binary is checked before it is a path."""
    if not isinstance(signature, dict):
        raise ValueError("a signature is a dict of pdb, guid and age")
    pdb, guid, age = signature.get("pdb"), signature.get("guid"), signature.get("age")
    if not isinstance(pdb, str) or not _PDB_RE.match(pdb) or pdb in (".", ".."):
        raise ValueError(f"{pdb!r} is not a PDB file name")
    if not isinstance(guid, str) or not _GUID_RE.match(guid):
        raise ValueError(f"{guid!r} is not a PDB GUID")
    if not isinstance(age, int) or isinstance(age, bool) or age < 0:
        raise ValueError(f"{age!r} is not a PDB age")
    return pdb, guid.upper(), age


def fetch(url, destination):
    """Download `url` to `destination`, through a temporary file beside it."""
    os.makedirs(os.path.dirname(destination), exist_ok=True)
    temporary = destination + ".part"
    request = urllib.request.Request(url, headers={"User-Agent": "Microsoft-Symbol-Server/10.0.0.0"})
    with urllib.request.urlopen(request, timeout=TIMEOUT) as answer, open(temporary, "wb") as handle:
        while True:
            chunk = answer.read(1 << 20)
            if not chunk:
                break
            handle.write(chunk)
    os.replace(temporary, destination)
    return os.path.getsize(destination)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Fetch the PDB of a box's kernel into a local symbol store")
    parser.add_argument("--kernel", help="the box's own ntoskrnl.exe, copied to the host")
    parser.add_argument("--out", default=DEFAULT_OUT, help="the symbol store (default: prebuilt/symbols)")
    parser.add_argument("--dry-run", action="store_true", help="say what would be fetched and fetch nothing")
    args = parser.parse_args(argv)

    if not args.kernel:
        print("[!] --kernel is needed: copy the box's C:\\Windows\\System32\\ntoskrnl.exe to the host first.")
        print("    Only the VM knows which kernel is running, and this reads the signature out of that file.")
        return 2
    if not os.path.isfile(args.kernel):
        print(f"[!] {args.kernel} is not a file.")
        return 2
    with open(args.kernel, "rb") as handle:
        data = handle.read()
    signature = pdb_signature(data)
    if signature is None:
        print(f"[!] {args.kernel} carries no PDB signature (no CodeView record), so there is nothing to ask for.")
        return 1

    url = symbol_url(signature)
    destination = store_path(args.out, signature)
    print(f"[*] {signature['pdb']} {signature['guid']} age {signature['age']}")
    print(f"    from {url}")
    print(f"    to   {destination}")
    if args.dry_run:
        print("[*] dry run: nothing was written.")
        return 0

    try:
        size = fetch(url, destination)
    except (urllib.error.URLError, OSError) as exc:
        print(f"[!] the PDB could not be fetched: {exc}")
        return 1
    record = store_record(signature, kernel=os.path.abspath(args.kernel))
    with open(os.path.join(args.out, "store.json"), "w", encoding="utf-8") as handle:
        json.dump(record, handle, indent=2, sort_keys=True)
    print(f"[+] {size} bytes. The store is at {args.out}; it goes into the VM like prebuilt/ does.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
