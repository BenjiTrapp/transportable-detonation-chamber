"""The drivers on this machine, found before anything is matched against them.

`driver_catalog` says what a driver is; something has to find the drivers first,
and that is this module: the four sources of the DRIVERS tab merged into one row
per file, and the question whether a file is a driver at all.

Everything that decides lives above `SystemReader`, which only fetches - the
pattern of `syscall_scan.ProcessReader`. That is why there is no ctypes and no
Windows API here: the whole inventory runs in tests against a machine made of
dicts, and the one reader that does ask Windows is somebody else's file.

What the finding has to get right:

  * One row per file, and the row loses nothing. The four sources look at one
    machine, and the same driver is routinely in three of them: a loaded module,
    read from System32\\drivers, with a kernel service pointing at it. So paths
    are merged - case-folded, as a Windows file system compares them - and the
    strongest claim names the row's `source` and spells its `path` while the
    others fill in what it does not know. Strongest means `dropped`, `uploaded`,
    `loaded`, `disk`, in that order: that a module is loaded and that a file is on
    disk are states of the machine, which `base`, `size`, `service` and `state`
    still say, while "a sample dropped this file" and "somebody uploaded it" are
    recorded in no other field - a row that read `loaded` instead would lose them.
  * A failure is a row with a state, never an exception. The catch sits around one
    path, never around the inventory: a driver nobody may read and a driver the
    sample deleted behind itself each become a row that says so, and the rest of
    the machine is still inventoried. Reading is also all that `state` is about -
    `ok` says the bytes could be had and nothing about what they are.
  * `identify` never guesses. A driver is a native subsystem and an import of a
    kernel module; anything else is `unknown` with the reason in `detail`, and
    `arch` and `subsystem` still say what could be read. A `.sys` extension
    decides nothing, which is the whole point: a renamed DLL is not a driver.

What this module does not do: it computes no digest, reads no catalog, checks no
signature and builds no record. A `Found` is an inventory row - whoever identifies
and hashes a driver reads its bytes themselves, because a row is not a copy of the
file.

Three limits of this model:

  * `base` and `size` are the loaded image's, as the module list reports them, and
    a file that is not loaded has neither. The size of the file is not here; the
    row is about which driver this is, not about how long it is on disk.
  * A driver that resolves its kernel calls at run time (the
    `MmGetSystemRoutineAddress` trick) imports none of the four names and reads as
    `unknown` with that as the reason. The subsystem alone does not make a driver,
    and nothing here reads one into it.
  * A path is only normalised where that can be done without knowing the machine:
    the `\\??\\` prefix of the object namespace is syntax and is stripped, case is
    folded for the merge. `\\SystemRoot\\...` is the reader's to resolve - it knows
    where this Windows is, and this module must not guess.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Protocol

SUBSYSTEM_NATIVE = 1          # IMAGE_SUBSYSTEM_NATIVE: a kernel image, which no user-mode PE is
# the three machines a Windows driver is built for, as binary_graph.MACHINES spells them for images
_ARCHITECTURES = {0xAA64: "arm64", 0x8664: "x64", 0x14C: "x86"}
# what importing one of these says a driver is: a minifilter registers with the filter manager, a
# KMDF driver binds to the framework loader. ntoskrnl.exe and hal.dll every driver calls, so they
# say that it is one and nothing more.
_KERNEL_IMPORTS = {"fltmgr.sys": "minifilter", "wdfldr.sys": "kmdf",
                   "ntoskrnl.exe": "wdm", "hal.dll": "wdm"}
_KINDS = ("minifilter", "kmdf", "wdm")          # a KMDF minifilter is both; the narrower kind first
SOURCES = ("dropped", "uploaded", "loaded", "disk")       # the strongest claim about a file first
_OBJECT_PREFIX = "\\??\\"


class SystemReader(Protocol):
    """What `collect` needs from a machine. Read-only: nothing here changes it.

    Paths come back as the file system can open them (`C:\\Windows\\System32\\drivers\\x.sys`).
    A reader that has `\\SystemRoot\\...` from the registry or the kernel resolves it
    itself: it knows where this Windows is, and the inventory cannot."""

    def kernel_modules(self) -> list[dict]:
        """The modules loaded in the kernel: `name`, `path`, `base`, `size` each."""

    def kernel_services(self) -> list[dict]:
        """The kernel and file-system driver services: `service`, `image_path`, `start` each."""

    def driver_files(self) -> list[str]:
        """The paths of the driver files on disk (System32\\drivers)."""

    def read_file(self, path: str) -> bytes:
        """The whole file at `path`, raising whatever the file system raises."""

    def stat(self, path: str) -> dict | None:
        """What the file system says about `path` (at least its `size`), None where there
        is no file. `collect` asks only whether there is an answer."""


@dataclass(frozen=True)
class Found:
    path: str
    source: str            # "loaded" | "disk" | "dropped" | "uploaded"
    service: str | None    # the kernel service whose image this file is
    base: int | None       # where the loaded image sits, and how large it is there;
    size: int | None       # both None for a file that is not loaded
    state: str             # "ok" | "missing" | "unreadable"
    detail: str | None     # why, wherever the state is not "ok"


def collect(reader: SystemReader, *, dropped: Sequence[str] = (), uploaded: Sequence[str] = (),
            check: Callable[[], None] | None = None) -> list[Found]:
    """One row per driver file: the loaded modules, the kernel services, the files
    on disk, and what a sample dropped or somebody uploaded.

    Rows come in the order the sources are read, each file once, and every file is
    read once - a file two sources claim is merged before anything opens it.
    `check` is called before every row is read; what it raises ends the run there.
    """
    rows: dict[str, dict] = {}
    for claim in _claims(reader, dropped, uploaded):
        key = claim["path"].lower()
        rows[key] = _merged(rows[key], claim) if key in rows else claim
    out = []
    for claim in rows.values():
        if check is not None:
            check()
        state, detail = _reachable(reader, claim["path"])
        out.append(Found(path=claim["path"], source=claim["source"], service=claim["service"],
                         base=claim["base"], size=claim["size"], state=state, detail=detail))
    return out


def identify(data: bytes) -> dict:
    """`{"kind", "arch", "subsystem", "detail"}` for the bytes of a file.

    `kind` is what the driver registers with - `wdm`, `kmdf`, `minifilter` - or
    `unknown` with the reason in `detail`: a subsystem that is not
    `IMAGE_SUBSYSTEM_NATIVE`, no import of a kernel module, a PE whose headers or
    import directory cannot be read, no PE at all. It never raises, and `arch` and
    `subsystem` still carry what could be read when the answer is `unknown`.
    """
    arch, subsystem, imports, detail = _pe_facts(data)
    if detail:
        return _answer("unknown", arch, subsystem, detail)
    if subsystem != SUBSYSTEM_NATIVE:
        return _answer("unknown", arch, subsystem,
                       f"subsystem {subsystem} is not IMAGE_SUBSYSTEM_NATIVE "
                       f"({SUBSYSTEM_NATIVE}): not a kernel image")
    kinds = {_KERNEL_IMPORTS[name] for name in imports if name in _KERNEL_IMPORTS}
    if not kinds:
        return _answer("unknown", arch, subsystem,
                       "a native image that imports none of " + ", ".join(sorted(_KERNEL_IMPORTS)))
    return _answer(next(kind for kind in _KINDS if kind in kinds), arch, subsystem, None)


def _answer(kind: str, arch: str | None, subsystem: int | None, detail: str | None) -> dict:
    return {"kind": kind, "arch": arch, "subsystem": subsystem, "detail": detail}


def _pe_facts(data: bytes) -> tuple[str | None, int | None, frozenset[str], str | None]:
    """`(arch, subsystem, the modules it imports, the reason the rest could not be had)`.

    The bytes are a file off a machine under analysis, so every failure of pefile's
    own is caught: what could be read is answered, and what could not is a reason.
    A module name comes back lower case, as every file name compared here is."""
    try:
        import pefile
    except ImportError:
        return None, None, frozenset(), "pefile is not available"
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except Exception as exc:
        return None, None, frozenset(), f"not a PE this can read: {exc}"
    try:
        arch = _ARCHITECTURES.get(pe.FILE_HEADER.Machine)
        subsystem = pe.OPTIONAL_HEADER.Subsystem
        try:
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
            names = {(entry.dll or b"").decode("ascii", "replace").strip().lower()
                     for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", None) or ()}
        except Exception as exc:
            return arch, subsystem, frozenset(), f"the import directory cannot be read: {exc}"
        return arch, subsystem, frozenset(names - {""}), None
    except Exception as exc:
        return None, None, frozenset(), f"the PE headers cannot be read: {exc}"
    finally:
        pe.close()


def _claims(reader: SystemReader, dropped: Sequence[str], uploaded: Sequence[str]) -> list[dict]:
    """What every source says, source by source and nothing merged yet. A claim
    that names no path is left out: nothing could read, hash or open it."""
    claims = [_claim("loaded", module.get("path"), base=module.get("base"), size=module.get("size"))
              for module in reader.kernel_modules()]
    claims += [_claim("disk", service.get("image_path"), service=service.get("service"))
               for service in reader.kernel_services()]
    claims += [_claim("disk", path) for path in reader.driver_files()]
    claims += [_claim("dropped", path) for path in dropped]
    claims += [_claim("uploaded", path) for path in uploaded]
    return [claim for claim in claims if claim]


def _claim(source: str, path, *, service=None, base=None, size=None) -> dict | None:
    """One source's claim about one file, None where it named no path."""
    path = _path(path)
    if not path:
        return None
    return {"source": source, "path": path, "service": service or None, "base": base, "size": size}


def _path(value) -> str:
    """A path as the file system spells it, "" where there is none.

    The `\\??\\` of the object namespace is stripped: a kernel service carries it in
    its `ImagePath` (`sc create` writes `\\??\\C:\\temp\\vuln.sys`, the BYOVD case),
    and the same file in a drop list does not - unstripped they would be two rows."""
    text = value.strip() if isinstance(value, str) else ""
    return text[len(_OBJECT_PREFIX):].strip() if text.startswith(_OBJECT_PREFIX) else text


def _merged(held: dict, claim: dict) -> dict:
    """Two claims about one file as one row: the stronger source names the row and
    spells its path, the weaker only fills in what the stronger does not know."""
    first, second = sorted((held, claim), key=lambda one: SOURCES.index(one["source"]))
    merged = dict(first)
    for field in ("service", "base", "size"):
        if merged[field] is None:
            merged[field] = second[field]
    return merged


def _reachable(reader: SystemReader, path: str) -> tuple[str, str | None]:
    """`(state, detail)` for one path: whether its bytes can be had, and why not.

    Whatever a reader raises is caught here, around this one path - the file
    system's answer about one driver is not the inventory's fate."""
    try:
        if reader.stat(path) is None:
            return "missing", "no file at this path"
        data = reader.read_file(path)
    except Exception as exc:
        return "unreadable", f"cannot be read: {exc}"
    if data is None:                  # a reader that answers nothing has not read the file
        return "unreadable", "cannot be read: the reader gave no bytes"
    return "ok", None
