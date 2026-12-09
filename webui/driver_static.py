"""A driver's imports and strings read into findings, each with the address it was read at.

This is the import pass of the static analysis of a `.sys`: pefile and the bytes of
the file, no disassembly and no Rizin. It answers what the file *names* - the kernel
routines it imports and the strings its sections hold - and says so, because a name
is not a behaviour: an import shows that a driver can call `MmMapIoSpace`, not that
it does, with what argument, or for whom.

What it reports is the shape `/api/file/pe` already uses for its flags, extended by
an `address`:

    {type, severity, detail, address: "0x140001010",
     evidence: {why, basis: "import" | "string", ...}, needs_corroboration: True}

and two rules hold for every flag it makes. A finding names what it rests on
(`evidence.why`, `evidence.basis`) and never claims more than that. And a finding has
an address inside the image - the IAT slot of an import, the virtual address of a
string - or it is not a finding: a string that lies outside every section has no
address, so it becomes a line in `limits` and nothing else. Static flags do not reach
the verdict; nothing in `memory_evidence` reads them.

Two facts about drivers shape the rules:

  * `IoCreateDeviceSecure` is not in any import table. It comes from `wdmsec.lib`
    and is linked statically into the driver, so a device created with a security
    descriptor imports `IoCreateDevice` just as an unsecured one does. "Imports
    `IoCreateDevice` instead of `IoCreateDeviceSecure`" cannot be read from the
    table and would accuse every clean driver. What `wdmsec` does leave in the image
    is the SDDL string it was given, so `permissive_device` rests on that string,
    and the bare `IoCreateDevice` with no such string is only a lead
    (`needs_corroboration`): the device then gets the default DACL unless the INF or
    the device class sets another, and a file shows neither.
  * A driver that resolves kernel routines at run time (`MmGetSystemRoutineAddress`,
    `FltGetRoutineAddress`) calls things its import table does not list. The absence
    of an access check among its imports then proves nothing, so `no_access_check`
    is withheld and a line in `limits` says why. Even where it is made, it is a lead:
    the import table says nothing about the dispatch path, which this pass never reads.

Pure logic, importable without Flask and without Windows. The caller sets
`analyzed_at` and `posture` on the state this returns.
"""

from __future__ import annotations

import datetime
import re
import struct
import warnings

import pefile

try:
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import pkcs7
    from cryptography.x509.oid import ExtendedKeyUsageOID
except ImportError:            # not installed: the import pass does not need it, the signature facts say so
    x509 = pkcs7 = ExtendedKeyUsageOID = None

import driver_inventory

MEMORY_PRIMITIVES = {
    "MmMapIoSpace": "high",
    "MmMapIoSpaceEx": "high",
    "MmCopyVirtualMemory": "high",
    "MmGetPhysicalAddress": "medium",
    "MmMapLockedPagesSpecifyCache": "low",
}
PROCESS_PRIMITIVES = {
    "PsLookupProcessByProcessId": "medium",
    "ObOpenObjectByPointer": "medium",
    "KeStackAttachProcess": "medium",
    "ZwOpenProcess": "medium",
    "ZwTerminateProcess": "medium",
}
MODEL_PRIMITIVES = {
    "ZwOpenKey": "low",
    "ZwSetValueKey": "low",
    "ZwCreateFile": "low",
    "ObRegisterCallbacks": "low",
    "PsSetCreateProcessNotifyRoutineEx": "low",
    "CmRegisterCallback": "low",
}
ACCESS_CHECKS = (
    "SeAccessCheck",
    "SeSinglePrivilegeCheck",
    "SePrivilegeCheck",
    "SeTokenIsAdmin",
    "IoIsSystemThread",
)
RUNTIME_RESOLVERS = (
    "MmGetSystemRoutineAddress",
    "FltGetRoutineAddress",
)

SEVERITIES = ("high", "medium", "low")
_RANK = {severity: rank for rank, severity in enumerate(SEVERITIES)}

# What one pass may say at most. The bytes are a file off a machine under analysis, and every flag and every
# limit line is stored, logged and shown: a file packed with one string must not become a hundred megabytes of
# record. One flag per distinct fact, at most MAX_ALSO_AT further addresses of it (`also_count` counts them all),
# at most MAX_LIMITS_PER_KIND lines of one kind of limit and then one line for the rest, at most MAX_FLAGS flags.
MAX_FLAGS = 256
MAX_ALSO_AT = 16
MAX_LIMITS_PER_KIND = 4


class Limits(list):
    """The `limits` of a pass: a list of sentences, with `note(kind, line)` for a line that may come once per
    hit. At most MAX_LIMITS_PER_KIND of one kind are kept; `finish()` adds "… and N more <kind>" for the rest."""

    def __init__(self, lines=()):
        super().__init__(lines)
        self._kinds: dict[str, int] = {}

    def note(self, kind: str, line: str) -> None:
        count = self._kinds.get(kind, 0)
        self._kinds[kind] = count + 1
        if count < MAX_LIMITS_PER_KIND:
            self.append(line)

    def finish(self) -> list[str]:
        for kind, count in self._kinds.items():
            if count > MAX_LIMITS_PER_KIND:
                self.append(f"… and {count - MAX_LIMITS_PER_KIND} more {kind}.")
        self._kinds = {}
        return list(self)


def also_at(addresses: list[int]) -> dict:
    """`evidence.also_at` and `evidence.also_count` for the further addresses of one fact: the first
    MAX_ALSO_AT of them, and how many there are. Nothing where there are none."""
    if not addresses:
        return {}
    return {"also_at": [hex(va) for va in addresses[:MAX_ALSO_AT]], "also_count": len(addresses)}


def capped(flags: list[dict], limits: list[str]) -> list[dict]:
    """`flags` loudest first, at most MAX_FLAGS of them; a line in `limits` says how many were left out."""
    flags = sorted_flags(flags)
    if len(flags) > MAX_FLAGS:
        limits.append(f"{len(flags) - MAX_FLAGS} further findings were left out: a pass reports at most "
                      f"{MAX_FLAGS}, the loudest first.")
        flags = flags[:MAX_FLAGS]
    return flags

# The three primitive tables, in the order "the first primitive" is meant: the table order of the brief.
_PRIMITIVES = (
    ("memory_primitive", MEMORY_PRIMITIVES),
    ("process_primitive", PROCESS_PRIMITIVES),
    ("model_primitive", MODEL_PRIMITIVES),
)

_WHY = {
    "MmMapIoSpace": "maps a physical address range into kernel address space; a driver that lets a caller choose the "
                    "range gives that caller read and write access to physical memory",
    "MmMapIoSpaceEx": "maps a physical address range into kernel address space; a driver that lets a caller choose the "
                      "range gives that caller read and write access to physical memory",
    "MmCopyVirtualMemory": "copies memory between two processes; a driver that lets a caller choose the processes and "
                           "addresses reads and writes any process",
    "MmGetPhysicalAddress": "translates a virtual address to a physical one, the first half of reaching physical "
                            "memory directly",
    "MmMapLockedPagesSpecifyCache": "maps locked pages into an address space, which is how a driver hands its own "
                                    "memory to user mode",
    "PsLookupProcessByProcessId": "turns a process id into a process object, the first step of acting on a process "
                                  "a caller names",
    "ObOpenObjectByPointer": "opens a handle to an object from its pointer, which can hand a caller a handle it "
                             "could not open itself",
    "KeStackAttachProcess": "runs the calling thread inside another process's address space",
    "ZwOpenProcess": "opens a handle to a process by id",
    "ZwTerminateProcess": "terminates a process, including a security product's",
    "ZwOpenKey": "opens a registry key from kernel mode, past the access checks a user-mode caller would face",
    "ZwSetValueKey": "writes a registry value from kernel mode, past the access checks a user-mode caller would face",
    "ZwCreateFile": "opens or creates a file from kernel mode, past the access checks a user-mode caller would face",
    "ObRegisterCallbacks": "registers a callback on handle operations, the mechanism a driver uses to protect or "
                           "strip handles",
    "PsSetCreateProcessNotifyRoutineEx": "registers a callback on every process creation",
    "CmRegisterCallback": "registers a callback on every registry operation",
}

_PHYSICAL_MEMORY = "\\Device\\PhysicalMemory"
_SECTION_MAPPER = "ZwMapViewOfSection"
_DEVICE_CREATOR = "IoCreateDevice"
# The trustees any local user is, or is in: an allow ACE for one of them lets every local account open the device.
_ANY_LOCAL_USER = {
    "WD": "Everyone (WD)", "S-1-1-0": "Everyone (S-1-1-0)",
    "BU": "Users (BU)", "S-1-5-32-545": "Users (S-1-5-32-545)",
    "AU": "Authenticated Users (AU)", "S-1-5-11": "Authenticated Users (S-1-5-11)",
    "IU": "Interactive (IU)", "S-1-5-4": "Interactive (S-1-5-4)",
}

# GA, GW, FA, FW: generic and file all/write. WD, WO: WRITE_DAC and WRITE_OWNER as symbolic rights - whoever can
# rewrite a device's DACL or take it over owns the device, so they are as good as write.
_WRITE_RIGHTS = ("GA", "GW", "FA", "FW", "WD", "WO")
# GENERIC_WRITE, GENERIC_ALL, FILE_WRITE_DATA, FILE_APPEND_DATA, WRITE_DAC, WRITE_OWNER
_WRITE_BITS = 0x40000000 | 0x10000000 | 0x2 | 0x4 | 0x40000 | 0x80000

# How much of a string is read, and how far back from a `D:` its owner and group are looked for. The scan runs a
# regex over the bytes at each `D:` and never builds the text first, so a file packed with `D:` costs a bounded
# match per hit and nothing more.
_SDDL_CHARS = 1024
_LOOKBACK = 64
_BODY = rb"[\x20-\x27\x2a-\x7e]"                      # printable, and neither of the parentheses


def _wide(text: str) -> bytes:
    return b"".join(re.escape(bytes([c])) + b"\x00" for c in text.encode("ascii"))


_FLAGS = ("P", "AI", "AR", "NO_ACCESS_CONTROL")
_ASCII = (re.compile(rb"D:(?:" + b"|".join(f.encode() for f in _FLAGS) + rb")*((?:\(" + _BODY + rb"*\))+)"),
          re.compile(rb"\(" + _BODY + rb"*\)"))
_WIDE = (re.compile(_wide("D:") + b"(?:" + b"|".join(_wide(f) for f in _FLAGS) + b")*((?:" + _wide("(")
                    + b"(?:" + _BODY + rb"\x00)*" + _wide(")") + b")+)"),
         re.compile(_wide("(") + b"(?:" + _BODY + rb"\x00)*" + _wide(")")))
_ACE = re.compile(r"\(([^()]*)\)")
_OWNER_GROUP = re.compile(r"(?:O:(?:S-[0-9-]+|[A-Z]{2}))?(?:G:(?:S-[0-9-]+|[A-Z]{2}))?$")


def make_flag(type: str, severity: str, detail: str, address: int, *, why: str, basis: str,
              needs_corroboration: bool = False, **evidence) -> dict:
    """One finding in the shape the DRIVERS tab and `/api/file/pe` share.

    `address` is a virtual address as an int and goes out as lower-case hex. The
    key `needs_corroboration` is present only where it is true, as everywhere else."""
    if severity not in _RANK:
        raise ValueError(f"severity {severity!r} is not one of {SEVERITIES}")
    flag = {"type": type, "severity": severity, "detail": detail, "address": hex(address),
            "evidence": {"why": why, "basis": basis, **evidence}}
    if needs_corroboration:
        flag["needs_corroboration"] = True
    return flag


def flag_severity(flags: list[dict]) -> dict:
    """`{"high": n, "medium": n, "low": n}` - all three keys, also where nothing was found,
    because a count of zero and no count are two different statements."""
    counts = {severity: 0 for severity in SEVERITIES}
    for flag in flags:
        if flag.get("severity") in counts:
            counts[flag["severity"]] += 1
    return counts


def sorted_flags(flags: list[dict]) -> list[dict]:
    """The loudest first - high, medium, low - and within a severity by address."""
    return sorted(flags, key=lambda flag: (_RANK.get(flag.get("severity"), len(_RANK)),
                                           int(flag["address"], 16)))


def import_pass(data: bytes) -> dict:
    """The state of the import pass over the bytes of a file: `state`, `detail`, `limits`,
    `analyzed_at`, `posture` and `flags`.

    A file `driver_inventory.identify` reads as `unknown` is `skipped`, for the reason it
    gives. A file that identifies and then cannot be read is `failed`. `analyzed_at` and
    `posture` are the caller's to set."""
    identity = driver_inventory.identify(data)
    if identity["kind"] == "unknown":
        return _state("skipped", identity["detail"])
    try:
        import pefile
        pe = pefile.PE(data=data, fast_load=True)
    except Exception as exc:
        return _state("failed", f"the file cannot be read as a PE: {exc}")
    try:
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        return _read(pe, data)
    except Exception as exc:
        return _state("failed", f"the imports and strings cannot be read: {exc}")
    finally:
        pe.close()


def _state(state: str, detail: str | None, limits=(), flags=()) -> dict:
    return {"state": state, "detail": detail, "limits": list(limits), "analyzed_at": None, "posture": None,
            "flags": list(flags)}


# Every name this pass matches an import against.
_MATCHED = frozenset([*MEMORY_PRIMITIVES, *PROCESS_PRIMITIVES, *MODEL_PRIMITIVES, *ACCESS_CHECKS, *RUNTIME_RESOLVERS,
                      _SECTION_MAPPER, _DEVICE_CREATOR])


def _read(pe, data: bytes) -> dict:
    image = _Image(pe)
    limits = Limits(["Only the import table and the strings in the image's sections were read; no code was "
                     "decoded, so what a driver does with an import, and for whom, is not shown."])
    imports, by_ordinal, outside = _imports(pe, image)
    if by_ordinal:
        limits.append(f"{by_ordinal} import(s) are by ordinal and carry no name, so they are not matched against "
                      "any list.")
    for name in sorted(outside, key=lambda name: (name not in _MATCHED, name)):
        limits.note("imports whose IAT slot lies outside the image",
                    f"{name} is imported, but its IAT slot lies outside the image, so it has no address and no "
                    "finding is made from it.")
    if _delay_imports(pe):
        limits.append("The delay-load import directory is not empty and was not read, so a function imported that "
                      "way is not matched against any list.")
    if (imports.keys() | outside) & _MATCHED:
        limits.append("Import names are matched without regard to the module they are imported from, so a listed "
                      "name that another module exports counts as the kernel's.")
    flags, primitives = [], []

    for kind, table in _PRIMITIVES:
        for api, severity in table.items():
            if api in imports:
                flags.append(_primitive(kind, api, severity, imports[api]))
                primitives.append((api, imports[api], "import"))
        if kind == "memory_primitive" and (_SECTION_MAPPER in imports or _SECTION_MAPPER in outside):
            physical = _physical_memory(data, image, limits)
            if physical:
                flags.append(physical)
                primitives.append((_SECTION_MAPPER, int(physical["address"], 16), "string"))
    flags += _devices(data, image, imports, limits)
    flags += _no_access_check(primitives, imports.keys() | outside, limits)
    flags = capped(flags, limits)
    return _state("done", None, limits.finish(), flags)


def _delay_imports(pe) -> bool:
    directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    return len(directories) > 13 and bool(directories[13].VirtualAddress and directories[13].Size)


class _Image:
    """Where the image lies and how a file offset becomes an address in it."""

    def __init__(self, pe):
        self.base = pe.OPTIONAL_HEADER.ImageBase
        self.size = pe.OPTIONAL_HEADER.SizeOfImage
        self.sections = []
        for section in pe.sections:
            start = section.get_PointerToRawData_adj()
            mapped = section.SizeOfRawData
            if section.Misc_VirtualSize:
                mapped = min(mapped, section.Misc_VirtualSize)
            self.sections.append((start, mapped, section.get_VirtualAddress_adj()))

    def inside(self, va: int) -> bool:
        return self.base <= va < self.base + self.size

    def va(self, offset: int) -> int | None:
        """The address of a file offset, None where it lies in no section (the headers, the overlay,
        the certificate table, the padding after a section's mapped bytes)."""
        for start, mapped, rva in self.sections:
            if start <= offset < start + mapped:
                va = self.base + rva + (offset - start)
                return va if self.inside(va) else None
        return None


def _imports(pe, image: _Image) -> tuple[dict[str, int], int, set[str]]:
    """`{function name: the address of its IAT slot}` for the first import of each name, the number of
    imports by ordinal, and the names whose IAT slot lies outside the image - imported, with no address."""
    found, by_ordinal, outside = {}, 0, set()
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", None) or ():
        for imp in entry.imports:
            if not imp.name:
                by_ordinal += 1
                continue
            name = imp.name.decode("ascii", "replace")
            if name in found:
                continue
            if imp.address is not None and image.inside(imp.address):
                found[name] = imp.address
                outside.discard(name)
            else:
                outside.add(name)
    return found, by_ordinal, outside


def _primitive(kind: str, api: str, severity: str, address: int) -> dict:
    return make_flag(kind, severity,
                     f"{api} is imported: it {_WHY[api]}. Whether a caller can reach it was not read.",
                     address, why=f"The driver imports {api}, which {_WHY[api]}. An import names what a driver can "
                                  "call, not whether it does or for whom.",
                     basis="import", api=api)


def _literal(text: str, wide: bool) -> re.Pattern:
    raw = text.encode("ascii")
    if wide:
        return re.compile(_wide(text), re.IGNORECASE)
    return re.compile(re.escape(raw), re.IGNORECASE)


def _physical_memory(data: bytes, image: _Image, limits: list[str]) -> dict | None:
    """`ZwMapViewOfSection` is how a driver maps `\\Device\\PhysicalMemory`, and that section is the only
    thing that makes it a primitive here: the call alone is how a driver maps any section, so alone it
    is no finding.

    One finding however many times the string is there - UTF-16 and ASCII, a repeat - at the first address,
    with the next ones in `evidence.also_at` and their number in `also_count`: the same fact said twice is not two."""
    found = []
    for wide in (True, False):
        for match in _literal(_PHYSICAL_MEMORY, wide).finditer(data):
            va = image.va(match.start())
            if va is None:
                limits.note(f"copies of {_PHYSICAL_MEMORY} outside every section",
                            f"The string {_PHYSICAL_MEMORY} lies at file offset {hex(match.start())}, outside "
                            "every section of the image, so it has no address and is not reported.")
            else:
                found.append(va)
    if not found:
        return None
    found.sort()
    extra = also_at(found[1:])
    return make_flag(
        "memory_primitive", "high",
        f"{_SECTION_MAPPER} is imported and the string {_PHYSICAL_MEMORY} is in the image: the driver can "
        "map physical memory. Whether a caller can reach it was not read.",
        found[0], why=f"{_SECTION_MAPPER} maps a section into an address space, and {_PHYSICAL_MEMORY} is the "
                      "section of all physical memory; a driver that holds both can map it. The string is what "
                      "the finding rests on, not a call that was followed.",
        basis="string", api=_SECTION_MAPPER, string=_PHYSICAL_MEMORY, **extra)


def _printable_before(data: bytes, at: int, wide: bool) -> str:
    """The printable text that ends right before `at`, at most `_LOOKBACK` characters of it."""
    if wide:
        n = min(_LOOKBACK, at // 2)
        low, high = data[at - 2 * n:at:2], data[at - 2 * n + 1:at:2]
        k = 0
        while k < n and high[n - 1 - k] == 0 and 0x20 <= low[n - 1 - k] < 0x7F:
            k += 1
        return low[n - k:].decode("latin-1")
    chunk = data[max(0, at - _LOOKBACK):at]
    k = 0
    while k < len(chunk) and 0x20 <= chunk[len(chunk) - 1 - k] < 0x7F:
        k += 1
    return chunk[len(chunk) - k:].decode("latin-1")


def _is_a_dacl(data: bytes, at: int, wide: bool) -> bool:
    """A `D:` starts a DACL where it is not inside a word: after nothing, a separator, or the owner and group
    of the same descriptor (`O:SYG:SYD:...`). `ABCD:(...)` is the end of some other text."""
    before = _printable_before(data, at, wide)
    start = _OWNER_GROUP.search(before).start()
    return start == 0 or not (before[start - 1].isalnum() or before[start - 1] == "_")


def _sddl_strings(data: bytes):
    """`(offset, sddl text, the ACEs, whether more ACEs followed than were read)` for each SDDL string with a
    DACL, in either encoding."""
    for wide, needle, (sddl, ace) in ((True, b"D\x00:\x00", _WIDE), (False, b"D:", _ASCII)):
        step = 2 if wide else 1
        at = data.find(needle)
        while at != -1:
            end = at + _SDDL_CHARS * step
            match = sddl.match(data, at, end)
            if match and _is_a_dacl(data, at, wide):
                raw = match.group(0)[::step].decode("ascii")
                aces = [part.split(";") for part in _ACE.findall(raw)]
                if aces and all(len(part) >= 6 for part in aces):
                    yield at, raw, aces, bool(ace.match(data, match.end(), match.end() + _SDDL_CHARS * step))
            at = data.find(needle, at + 1)


def _grant(rights: str) -> str:
    """`"write"`, `"read"` or `""` for the rights field of an ACE: any of GA, GW, FA, FW, WD, WO or a hex mask
    with a write bit is write, any other right is read, nothing is nothing."""
    rights = rights.strip().upper()
    if not rights:
        return ""
    if rights.startswith("0X"):
        try:
            mask = int(rights, 16)
        except ValueError:
            return "read"
        return "write" if mask & _WRITE_BITS else ("read" if mask else "")
    tokens = [rights[i:i + 2] for i in range(0, len(rights), 2)]
    return "write" if any(token in _WRITE_RIGHTS for token in tokens) else "read"


def _local(ace: list[str]) -> bool:
    return ace[5].strip().upper() in _ANY_LOCAL_USER


def _who(aces: list[list[str]]) -> str:
    names = []
    for ace in aces:
        name = _ANY_LOCAL_USER[ace[5].strip().upper()]
        if name not in names:
            names.append(name)
    return ", ".join(names)


def _devices(data: bytes, image: _Image, imports: dict[str, int], limits: Limits) -> list[dict]:
    """What the SDDL strings in the image say about who may open a device, and the lead where there are none.

    The wording is the string's, not the device's: this pass sees that a string is in the image and not which
    call, if any, hands it to the device it creates. Everyone, Users, Authenticated Users and Interactive are
    each any local user, so a grant to any of them is read the same way, and the detail names which.

    One finding per distinct text, however often the image holds it: the first address, the next ones in
    `evidence.also_at`."""
    texts: dict[str, list] = {}           # sddl -> [aces, [addresses]], in the order first seen
    seen = 0
    for offset, sddl, aces, cut in _sddl_strings(data):
        va = image.va(offset)
        if va is None:
            limits.note("SDDL strings outside every section",
                        f"An SDDL string ({sddl[:200]}) lies at file offset {hex(offset)}, outside every section "
                        "of the image, so it has no address and is not reported.")
            continue
        seen += 1
        if cut:
            limits.note("SDDL strings longer than what is read",
                        f"The SDDL string at file offset {hex(offset)} is longer than {_SDDL_CHARS} characters; "
                        "only the ACEs within that were read.")
        texts.setdefault(sddl, [aces, []])[1].append(va)
    flags = []
    for sddl, (aces, addresses) in texts.items():
        flag = _device(sddl, aces, sorted(addresses), limits)
        if flag:
            flags.append(flag)
    if _DEVICE_CREATOR in imports and not seen:
        flags.append(make_flag(
            "permissive_device", "medium",
            f"{_DEVICE_CREATOR} is imported and the image holds no SDDL string: the device gets the default DACL "
            "unless the INF or the device class sets one, which a file does not show.",
            imports[_DEVICE_CREATOR],
            why=f"IoCreateDeviceSecure comes from wdmsec.lib and is linked statically, so a device made securely "
                f"imports {_DEVICE_CREATOR} as well; an image with no SDDL string is what is left to go on, and "
                "it is a lead, not a verdict.",
            basis="import", needs_corroboration=True, api=_DEVICE_CREATOR))
    return flags


def _device(sddl: str, aces: list[list[str]], addresses: list[int], limits: Limits) -> dict | None:
    """The finding of one SDDL text at its addresses, None where it grants any local user nothing."""
    grants = [(_grant(ace[2]), ace) for ace in aces if ace[0].upper() == "A" and _local(ace)]
    level = "write" if any(g == "write" for g, _ in grants) else ("read" if any(g == "read" for g, _ in grants)
                                                                    else "")
    deny_aces = [ace for ace in aces if ace[0].upper() == "D" and _local(ace)]
    denied = [f"({';'.join(ace)})" for ace in deny_aces]
    if not level:
        if denied:
            limits.note("SDDL strings with a deny ACE only",
                        f"The SDDL string {sddl[:200]} holds a deny ACE for {_who(deny_aces)}; the order of its "
                        "ACEs and the rights it denies were not evaluated.")
        return None
    granted = [a for g, a in grants if g == level]
    ace, who = ";".join(granted[0]), _who(granted)
    if level == "write":
        detail = f"An SDDL string in the image grants {who} write or full access: {sddl}."
        why = (f"An SDDL string in the image grants {who} write rights in an allow ACE. If the driver "
               "applies it to the device it creates, any local user can open the device and send it requests, "
               "whatever those requests then do.")
    else:
        detail = f"An SDDL string in the image grants {who} read access: {sddl}."
        why = (f"An SDDL string in the image grants {who} read rights only, in an allow ACE. If the driver "
               "applies it to the device it creates, any local user can open the device for reading, which is "
               "enough for every IOCTL whose access is FILE_ANY_ACCESS or FILE_READ_ACCESS.")
    why += " This pass did not see which call uses the string."
    extra = also_at(addresses[1:])
    if denied:
        extra.update(needs_corroboration=True, deny_ace=" ".join(denied))
        detail += (f" The string also holds a deny ACE for {_who(deny_aces)}, {' '.join(denied)}; the order of its "
                   "ACEs and the rights it denies were not evaluated, so the grant may not take effect.")
    return make_flag("permissive_device", "high" if level == "write" else "medium", detail, addresses[0],
                     why=why, basis="string", sddl=sddl, ace=ace, trustee=granted[0][5].strip().upper(), **extra)


def _no_access_check(primitives: list[tuple[str, int, str]], imports, limits: list[str]) -> list[dict]:
    """`primitives` are `(name, address, basis)` in table order, the physical memory mapping after the memory
    table: the first one is where the finding points. `imports` is every name imported, an import whose IAT slot
    lies outside the image included: an access check imported that way is still imported."""
    checked = any(check in imports for check in ACCESS_CHECKS)
    resolvers = [name for name in RUNTIME_RESOLVERS if name in imports]
    for name in resolvers:
        withheld = bool(primitives) and not checked
        limits.append(f"{name} is imported: the driver can look up kernel routines by name at run time, so its "
                      "import table is not the whole list of what it calls"
                      + ("; the absence of an access check among the imports proves nothing, and no_access_check "
                         "is not reported." if withheld else "."))
    if not primitives or checked or resolvers:
        return []
    first, address, basis = primitives[0]
    named = f"{first} is imported" if basis == "import" else \
        f"{first} is imported together with the string {_PHYSICAL_MEMORY}"
    return [make_flag(
        "no_access_check", "medium",
        f"{named} and none of {', '.join(ACCESS_CHECKS)} is. The dispatch path itself was not read, so "
        "a check made some other way, or none needed, is not ruled out.",
        address,
        why="A driver that imports a powerful routine and no routine that checks who is asking may let any caller "
            "use it; the import table cannot show a check made by comparing a token or an id by hand.",
        basis=basis, needs_corroboration=True, primitive=first, checks_looked_for=list(ACCESS_CHECKS))]


# --- the signature -------------------------------------------------------------------------------------------------
#
# The signature of a driver is not a flag. The attribute certificate table lies outside every section, so there is no
# address to give it, and a finding without an address is a claim (decision 1). What is read from it is a set of facts
# about the chain, and they extend `record["signature"]`. They are facts about the file's bytes: nothing here asks
# Windows whether the signature verifies, and nothing asks anybody whether a certificate was revoked.

# What every set of signature facts rests on, said with them: they are the file's bytes, which anybody can write.
SIGNATURE_SCOPE = ("The certificates were read from the file's bytes and not verified: any file can carry any "
                   "certificate. Only the certificate set of the outer SignedData was read; nested signatures "
                   "(1.3.6.1.4.1.311.2.4.1) and RFC 3161 timestamp tokens were not read.")
_BER_SCOPE = (" The PKCS#7 is not DER, so it was read through cryptography's BER fallback.")

_WIN_CERTIFICATE = struct.Struct("<IHH")        # dwLength, wRevision, wCertificateType - then the PKCS#7
_PKCS_SIGNED_DATA = 0x0002
_CERTIFICATE_TABLE = 4                           # IMAGE_DIRECTORY_ENTRY_SECURITY, a file offset and a size, not an RVA


def signature_facts(data: bytes, *, signed_at: str | None, now: str) -> dict:
    """The certificates a driver carries, the window of the one that signed it, and the algorithms they were signed with.

    Always the same keys:

      certificates      one per certificate in the table: role, subject, issuer, not_before, not_after (ISO-8601
                        UTC, ending in `Z`) and hash_algorithm, the one the certificate itself was signed with
                        ("sha1", "sha256", ... or "unknown"). `role` is `timestamp` for a certificate whose
                        extended key usage is time stamping (1.3.6.1.5.5.7.3.8), else `chain` for one that is a
                        CA (BasicConstraints ca=True), else `signer`
      valid_at_signing  the signer's `not_before <= signed_at <= not_after`; None without `signed_at`, because
                        the verifier gives it only on Windows and a guess would be a claim
      expired_now       the signer's `not_after < now`; None without a signer
      sha1_only         True when every certificate of the outer SignedData was signed with SHA-1; None without
                        certificates, and None where an outer SignerInfo carries unsigned attributes or the
                        SignerInfos could not be walked: a nested SHA-256 signature may be there, and it is not read
      revocation        always "not_checked": a file does not say whether a certificate was revoked
      facts_detail      why a fact is missing, None when nothing is
      facts_scope       what the facts rest on (SIGNATURE_SCOPE): the bytes, unverified, the outer SignedData only;
                        and that the BER fallback read it, where it did

    The signer is the first certificate of role `signer` in the table. A driver signed twice has two and only the
    first is read for the dates. Nothing here raises: bytes that are not a PE, a table that overruns the file and a
    PKCS#7 that does not parse are a `facts_detail` and no certificates.
    """
    facts = {"certificates": [], "valid_at_signing": None, "expired_now": None, "sha1_only": None,
             "revocation": "not_checked", "facts_detail": None, "facts_scope": SIGNATURE_SCOPE}
    if x509 is None:
        facts["facts_detail"] = "The cryptography package is not installed, so no certificate was read."
        return facts
    blobs, detail = _certificate_table(data)
    if detail:
        facts["facts_detail"] = detail
        return facts
    certificates: list[x509.Certificate] = []
    ber = False
    try:
        for blob in blobs:
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                loaded = pkcs7.load_der_pkcs7_certificates(blob)
            ber = ber or any("BER" in str(w.message) for w in caught)
            for certificate in loaded:
                if certificate not in certificates:
                    certificates.append(certificate)
    except Exception as e:
        facts["facts_detail"] = f"The certificate table does not hold a PKCS#7 that could be read ({type(e).__name__})."
        return facts
    if ber:
        facts["facts_scope"] = SIGNATURE_SCOPE + _BER_SCOPE
    if not certificates:
        facts["facts_detail"] = "The certificate table holds no certificates."
        return facts
    facts["certificates"] = [_certificate(c) for c in certificates]
    details = []
    unsigned = [_unsigned_attributes(blob) for blob in blobs]
    if None in unsigned:
        details.append("The SignerInfos of the signature could not be walked, so whether it carries a nested "
                       "signature or a timestamp is not known and sha1_only is not claimed.")
    elif any(unsigned):
        details.append("The outer SignerInfo carries unsigned attributes - a nested signature or a timestamp, "
                       "neither of which was read - so sha1_only is not claimed.")
    else:
        facts["sha1_only"] = all(c["hash_algorithm"] == "sha1" for c in facts["certificates"])
    signer = next((c for c, row in zip(certificates, facts["certificates"]) if row["role"] == "signer"), None)
    if signer is None:
        details.append("The table holds no signer certificate, so no validity window is read.")
    else:
        current = _instant(now)
        if current is None:
            details.append(f"The time to compare against is not a time ({now!r}), so expiry is not claimed.")
        else:
            facts["expired_now"] = signer.not_valid_after_utc < current
        if signed_at is not None:
            when = _instant(signed_at)
            if when is None:
                details.append(f"The signing time is not a time ({signed_at!r}), so validity at signing is not claimed.")
            else:
                facts["valid_at_signing"] = signer.not_valid_before_utc <= when <= signer.not_valid_after_utc
    facts["facts_detail"] = " ".join(details) or None
    return facts


def _certificate_table(data: bytes) -> tuple[list[bytes], str | None]:
    """The PKCS#7 blobs of the attribute certificate table, or why there are none.

    Data directory 4 holds a file offset: the table is not mapped, so `data[offset:offset + size]` is it and no RVA
    is translated. It is a run of WIN_CERTIFICATE entries, each padded to eight bytes, whose eight-byte header
    (length, revision, type) is cut off before the DER.
    """
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except Exception:
        return [], "The file is not a PE image, so it has no certificate table."
    try:
        directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        entry = directories[_CERTIFICATE_TABLE] if len(directories) > _CERTIFICATE_TABLE else None
        start, size = (entry.VirtualAddress, entry.Size) if entry else (0, 0)
    except Exception:
        return [], "The optional header could not be read, so the certificate table was not found."
    finally:
        pe.close()
    if not size:
        return [], "The driver carries no certificate table: it is not Authenticode-signed in the file."
    if start + size > len(data):
        return [], (f"The certificate table is declared at file offset {start:#x} for {size:#x} bytes and the file "
                    f"is {len(data):#x} bytes long, so it was not read.")
    blobs, position, end = [], start, start + size
    while position + _WIN_CERTIFICATE.size <= end:
        length, _revision, kind = _WIN_CERTIFICATE.unpack_from(data, position)
        if length < _WIN_CERTIFICATE.size or position + length > end:
            return [], (f"The certificate table entry at file offset {position:#x} declares a length of {length:#x} "
                        "that does not fit the table, so it was not read.")
        if kind == _PKCS_SIGNED_DATA:
            blobs.append(data[position + _WIN_CERTIFICATE.size:position + length])
        position += (length + 7) & ~7
    if not blobs:
        return [], "The certificate table holds no PKCS#7 signature (wCertificateType 0x0002)."
    return blobs, None


_DEPTH = 32


def _element(data: bytes, at: int, end: int, depth: int = 0):
    """`(tag, content start, content end, next)` of the BER element at `at`, None where there is none. An
    indefinite length runs to its end-of-contents octets, past every element inside it."""
    if depth > _DEPTH or at + 2 > end:
        return None
    tag, pos = data[at], at + 1
    if tag & 0x1F == 0x1F:                               # a tag number of several octets
        while pos < end and data[pos] & 0x80:
            pos += 1
        pos += 1
    if pos >= end:
        return None
    first, pos = data[pos], pos + 1
    if first == 0x80:
        if not tag & 0x20:
            return None
        inner = pos
        while inner + 2 <= end and data[inner:inner + 2] != b"\0\0":
            child = _element(data, inner, end, depth + 1)
            if child is None:
                return None
            inner = child[3]
        if inner + 2 > end:
            return None
        return tag, pos, inner, inner + 2
    if first & 0x80:
        k = first & 0x7F
        if not k or k > 4 or pos + k > end:
            return None
        length, pos = int.from_bytes(data[pos:pos + k], "big"), pos + k
    else:
        length = first
    if pos + length > end:
        return None
    return tag, pos, pos + length, pos + length


def _children(data: bytes, start: int, end: int, depth: int = 0):
    out, at = [], start
    while at < end:
        child = _element(data, at, end, depth)
        if child is None:
            return None
        out.append(child)
        at = child[3]
    return out


def _unsigned_attributes(blob: bytes) -> bool | None:
    """Whether a SignerInfo of the ContentInfo `blob` carries unsigned attributes (`[1]`), where a nested
    signature and a timestamp token live. None where the walk could not get to the SignerInfos."""
    top = _element(blob, 0, len(blob))
    if top is None or top[0] != 0x30:
        return None
    info = _children(blob, top[1], top[2])
    if not info or len(info) < 2 or info[0][0] != 0x06 or info[1][0] != 0xA0:
        return None
    explicit = _children(blob, info[1][1], info[1][2])
    if not explicit or explicit[0][0] != 0x30:
        return None
    signed = _children(blob, explicit[0][1], explicit[0][2])
    if not signed or len(signed) < 4 or signed[-1][0] != 0x31:
        return None
    signers = _children(blob, signed[-1][1], signed[-1][2])
    if signers is None:
        return None
    for signer in signers:
        if signer[0] != 0x30:
            return None
        parts = _children(blob, signer[1], signer[2])
        if parts is None:
            return None
        if any(part[0] == 0xA1 for part in parts):
            return True
    return False


def _certificate(certificate: x509.Certificate) -> dict:
    return {"role": _role(certificate), "subject": certificate.subject.rfc4514_string(),
            "issuer": certificate.issuer.rfc4514_string(),
            "not_before": _iso(certificate.not_valid_before_utc), "not_after": _iso(certificate.not_valid_after_utc),
            "hash_algorithm": _hash_algorithm(certificate)}


def _role(certificate: x509.Certificate) -> str:
    try:
        if ExtendedKeyUsageOID.TIME_STAMPING in certificate.extensions.get_extension_for_class(
                x509.ExtendedKeyUsage).value:
            return "timestamp"
    except x509.ExtensionNotFound:
        pass
    try:
        if certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            return "chain"
    except x509.ExtensionNotFound:
        pass
    return "signer"


def _hash_algorithm(certificate: x509.Certificate) -> str:
    try:
        algorithm = certificate.signature_hash_algorithm
    except Exception:                                  # an algorithm the library has no name for
        return "unknown"
    return algorithm.name if algorithm else "unknown"


def _iso(moment: datetime.datetime) -> str:
    return moment.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


_FRACTION = re.compile(r"\.(\d+)")


def _instant(text: str) -> datetime.datetime | None:
    """An ISO-8601 time as an aware datetime, None where it is not one. A time with no zone is read as UTC.

    Two spellings are normalised before ``fromisoformat`` reads them, because it only learned both in Python
    3.11 and this project supports 3.10 and up (``docs/setup.md``): a trailing ``Z``, and a fraction of other
    than three or six digits - Windows writes seven. Eight other places in this repository read an ISO time the
    same way; two of them do both of these (``firewall.epoch_of`` and ``log_store._sysmon_epoch``, whose comment
    names the same reason), five replace the ``Z`` alone (``app.py`` at 1763, 1764, 3546, 3769 and here in
    spirit at 1398), and ``app.py:1398`` and ``pipe_analysis._epoch`` cut a long fraction without padding a
    short one, so ``.12Z`` is still refused there on the floor.

    **What reaches this function today, measured 04.12.2026:** only ``now`` and ``signed_at``. ``now`` comes from
    ``app._driver_stamp``, which writes an aware UTC ``isoformat`` and therefore ``+00:00``, and ``signed_at`` is
    ``None`` on every path of ``app.py`` - the verifier gives a signing time only on Windows. So in the product
    no ``Z`` arrives here, and the mis-read this normalisation prevents was, before it, a mis-read of the tests
    alone. It is kept because the contract of ``signature_facts`` writes ``Z`` in ``not_before``/``not_after``
    and a caller that hands one of those back is the obvious next caller, and because a reader that cannot read
    the spelling its own module writes is a trap whatever reaches it now.

    Written as the siblings write it, down to replacing *every* ``Z`` rather than only a trailing one, and the
    difference is not cosmetic: on the floor's parser ``...00ZZ`` becomes ``...00Z+00:00`` under a trailing-only
    replacement and is then *accepted*, because ``fromisoformat`` before 3.11 swallows one stray character ahead
    of an offset. Replacing every ``Z`` turns it into ``...00+00:00+00:00``, which is refused. That stray-character
    hole is still open for other junk (``...00x+00:00`` reads as a time on 3.10) and is open in all six siblings
    too; it is named here because it was not closed, not because it was checked. A lowercase ``z`` is not read,
    for the same reason the siblings do not read one: nothing in this repository writes it.
    """
    if not isinstance(text, str):
        return None
    # three transformations, not two: the surrounding space goes as well, which is what every sibling does
    stripped = _FRACTION.sub(lambda m: "." + (m.group(1) + "000000")[:6],
                             text.strip().replace("Z", "+00:00"), count=1)
    try:
        moment = datetime.datetime.fromisoformat(stripped)
    except ValueError:              # a non-string returned above, so TypeError cannot arrive here
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=datetime.timezone.utc)
