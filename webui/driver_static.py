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

import re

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
_EVERYONE = ("WD", "S-1-1-0")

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
    limits = ["Only the import table and the strings in the image's sections were read; no code was decoded, so "
              "what a driver does with an import, and for whom, is not shown."]
    imports, by_ordinal = _imports(pe, image)
    if by_ordinal:
        limits.append(f"{by_ordinal} import(s) are by ordinal and carry no name, so they are not matched against "
                      "any list.")
    if _delay_imports(pe):
        limits.append("The delay-load import directory is not empty and was not read, so a function imported that "
                      "way is not matched against any list.")
    if imports.keys() & _MATCHED:
        limits.append("Import names are matched without regard to the module they are imported from, so a listed "
                      "name that another module exports counts as the kernel's.")
    flags, primitives = [], []

    for kind, table in _PRIMITIVES:
        for api, severity in table.items():
            if api in imports:
                flags.append(_primitive(kind, api, severity, imports[api]))
                primitives.append((api, imports[api], "import"))
        if kind == "memory_primitive" and _SECTION_MAPPER in imports:
            physical = _physical_memory(data, image, limits)
            if physical:
                flags.append(physical)
                primitives.append((_SECTION_MAPPER, int(physical["address"], 16), "string"))
    flags += _devices(data, image, imports, limits)
    flags += _no_access_check(primitives, imports, limits)
    return _state("done", None, limits, sorted_flags(flags))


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


def _imports(pe, image: _Image) -> tuple[dict[str, int], int]:
    """`{function name: the address of its IAT slot}` for the first import of each name, and the
    number of imports by ordinal."""
    found, by_ordinal = {}, 0
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", None) or ():
        for imp in entry.imports:
            if not imp.name:
                by_ordinal += 1
                continue
            name = imp.name.decode("ascii", "replace")
            if name not in found and imp.address is not None and image.inside(imp.address):
                found[name] = imp.address
    return found, by_ordinal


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
    with the others in `evidence.also_at`: the same fact said twice is not two."""
    found = []
    for wide in (True, False):
        for match in _literal(_PHYSICAL_MEMORY, wide).finditer(data):
            va = image.va(match.start())
            if va is None:
                limits.append(f"The string {_PHYSICAL_MEMORY} lies at file offset {hex(match.start())}, outside "
                              "every section of the image, so it has no address and is not reported.")
            else:
                found.append(va)
    if not found:
        return None
    found.sort()
    extra = {"also_at": [hex(va) for va in found[1:]]} if found[1:] else {}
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


def _devices(data: bytes, image: _Image, imports: dict[str, int], limits: list[str]) -> list[dict]:
    """What the SDDL strings in the image say about who may open a device, and the lead where there are none.

    The wording is the string's, not the device's: this pass sees that a string is in the image and not which
    call, if any, hands it to the device it creates."""
    flags, seen = [], 0
    for offset, sddl, aces, cut in _sddl_strings(data):
        va = image.va(offset)
        if va is None:
            limits.append(f"An SDDL string ({sddl}) lies at file offset {hex(offset)}, outside every section of "
                          "the image, so it has no address and is not reported.")
            continue
        seen += 1
        if cut:
            limits.append(f"The SDDL string at file offset {hex(offset)} is longer than {_SDDL_CHARS} characters; "
                          "only the ACEs within that were read.")
        grants = [(_grant(ace[2]), ace) for ace in aces if ace[0].upper() == "A" and ace[5].upper() in _EVERYONE]
        level = "write" if any(g == "write" for g, _ in grants) else ("read" if any(g == "read" for g, _ in grants)
                                                                        else "")
        denied = [f"({';'.join(ace)})" for ace in aces if ace[0].upper() == "D" and ace[5].upper() in _EVERYONE]
        if not level:
            if denied:
                limits.append(f"The SDDL string {sddl} holds a deny ACE for Everyone; the order of its ACEs and "
                              "the rights it denies were not evaluated.")
            continue
        ace = next(";".join(a) for g, a in grants if g == level)
        if level == "write":
            detail = f"An SDDL string in the image grants Everyone (WD) write or full access: {sddl}."
            why = ("An SDDL string in the image grants Everyone write rights in an allow ACE. If the driver "
                   "applies it to the device it creates, any local user can open the device and send it requests, "
                   "whatever those requests then do.")
        else:
            detail = f"An SDDL string in the image grants Everyone (WD) read access: {sddl}."
            why = ("An SDDL string in the image grants Everyone read rights only, in an allow ACE. If the "
                   "driver applies it to the device it creates, any local user can open the device; what it can do "
                   "with it is limited.")
        why += " This pass did not see which call uses the string."
        extra = {}
        if denied:
            extra = {"needs_corroboration": True, "deny_ace": " ".join(denied)}
            detail += (f" The string also holds a deny ACE for Everyone, {' '.join(denied)}; the order of its ACEs "
                       "and the rights it denies were not evaluated, so the grant may not take effect.")
        flags.append(make_flag("permissive_device", "high" if level == "write" else "low", detail, va, why=why,
                               basis="string", sddl=sddl, ace=ace, **extra))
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


def _no_access_check(primitives: list[tuple[str, int, str]], imports: dict[str, int], limits: list[str]) -> list[dict]:
    """`primitives` are `(name, address, basis)` in table order, the physical memory mapping after the memory
    table: the first one is where the finding points."""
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
