"""DriverEntry, the IOCTL handler and its codes, read from a rizin session's answers.

This is the code pass of the static analysis of a `.sys`. It asks a rizin session a
fixed set of commands - `iej`, `aflj`, `pdfj @ <addr>`, `af @ <addr>` - and reads
the JSON rizin answers, never the disassembly text. Three findings come out of it:

  driver_entry    the function the entry point leads to, with the `MajorFunction`
                  entries it stores into the DRIVER_OBJECT it is called with
  ioctl_dispatch  the function stored into `MajorFunction[IRP_MJ_DEVICE_CONTROL]`
  ioctl_code      each constant that handler (or a function it calls directly)
                  compares, decoded as a CTL_CODE

What it reads, per instruction, is the shape rizin 0.9.1 gives in `pdfj`:

  lea rax, [rip+X] / adr x8, X      type `lea`, `ptr` the absolute target
  mov qword [rcx+0xe0], rax         esil `rax,0xe0,rcx,+,=[8]`
  str x8, [x0, 0xe0]                esil `x8,224,x0,+,DUP,tmp,=,=[8]`
  cmp ecx, X / sub eax, X           `val` the immediate
  movz w9, X ; movk w9, Y, lsl 16   esil `X,w9,=` ; `mask,w9,&,Y<<16,|,w9,=`

A store to `[<DriverObject> + off]` with `0x70 <= off < 0x70 + 28*8` on an 8-byte
step is `MajorFunction[(off - 0x70) // 8]`. `DriverObject` is the first argument
register at entry (`rcx` on x64, `x0` on ARM64) and every register it is copied to;
the value stored is the `ptr` of the last `lea` into the source register. Other
architectures have no such pattern here: the pass is then done, names the entry
point and says so in `limits`.

What it does not read is said in `limits`, sentence by sentence: a KMDF driver's
dispatch lives behind `WdfIoQueueCreate`, a minifilter's in its FLT_REGISTRATION, a
table filled by a loop or a helper is not seen, nor a jump table in the handler. A
command rizin cannot answer, or answers in a shape this does not read, is a line in
`limits` that names the command - never an exception out of `analyze`.

Every finding carries an address inside the image or it is not made. The pass
issues only commands `rizin_sessions.check_console_command` permits (tests hold
every one against it) but does not import `rizin_sessions`: `ask` is the caller's.

Pure logic, importable without Flask and without Windows. The caller sets
`analyzed_at` and `posture` on the state this returns.
"""

from __future__ import annotations

import re
from typing import Callable

from driver_static import make_flag, sorted_flags

IRP_MJ: tuple[str, ...] = (
    "IRP_MJ_CREATE",
    "IRP_MJ_CREATE_NAMED_PIPE",
    "IRP_MJ_CLOSE",
    "IRP_MJ_READ",
    "IRP_MJ_WRITE",
    "IRP_MJ_QUERY_INFORMATION",
    "IRP_MJ_SET_INFORMATION",
    "IRP_MJ_QUERY_EA",
    "IRP_MJ_SET_EA",
    "IRP_MJ_FLUSH_BUFFERS",
    "IRP_MJ_QUERY_VOLUME_INFORMATION",
    "IRP_MJ_SET_VOLUME_INFORMATION",
    "IRP_MJ_DIRECTORY_CONTROL",
    "IRP_MJ_FILE_SYSTEM_CONTROL",
    "IRP_MJ_DEVICE_CONTROL",
    "IRP_MJ_INTERNAL_DEVICE_CONTROL",
    "IRP_MJ_SHUTDOWN",
    "IRP_MJ_LOCK_CONTROL",
    "IRP_MJ_CLEANUP",
    "IRP_MJ_CREATE_MAILSLOT",
    "IRP_MJ_QUERY_SECURITY",
    "IRP_MJ_SET_SECURITY",
    "IRP_MJ_POWER",
    "IRP_MJ_SYSTEM_CONTROL",
    "IRP_MJ_DEVICE_CHANGE",
    "IRP_MJ_QUERY_QUOTA",
    "IRP_MJ_SET_QUOTA",
    "IRP_MJ_PNP",
)
IRP_MJ_DEVICE_CONTROL = 0x0E

METHODS = ("METHOD_BUFFERED", "METHOD_IN_DIRECT", "METHOD_OUT_DIRECT", "METHOD_NEITHER")
ACCESSES = ("FILE_ANY_ACCESS", "FILE_READ_ACCESS", "FILE_WRITE_ACCESS", "FILE_READ_ACCESS | FILE_WRITE_ACCESS")

MAJOR_FUNCTION_OFFSET = 0x70          # DRIVER_OBJECT.MajorFunction on x64 and ARM64
POINTER_SIZE = 8
MAX_CALLEES = 8

# the register a driver's entry point gets its DRIVER_OBJECT in
_DRIVER_OBJECT = {"x64": "rcx", "arm64": "x0"}

LIMIT_KMDF = ("KMDF: the framework dispatches; EvtIoDeviceControl is registered through WdfIoQueueCreate "
              "and is not followed")
LIMIT_MINIFILTER = "minifilter: the callbacks are in the FLT_REGISTRATION and are not followed"
LIMIT_NO_STORE = ("DriverEntry stores no MajorFunction entry this pass recognises; a loop or a helper may fill "
                  "the table")
LIMIT_NO_DEVICE_CONTROL = ("DriverEntry stores no IRP_MJ_DEVICE_CONTROL entry this pass recognises; a loop or a "
                           "helper may fill it")
LIMIT_NO_CODES = "the handler compares no constant this pass reads as an IOCTL code; a jump table is not read"
TAIL_JUMP = "followed the entry point's tail jump"

# a call may overwrite every register the calling convention does not make the callee preserve
_CALLS = ("call", "ucall", "rcall", "icall", "ircall", "ccall", "uccall")
_CALLER_SAVED = {"x64": frozenset({"rax", "rcx", "rdx", "r8", "r9", "r10", "r11"}),
                 "arm64": frozenset({f"x{n}" for n in range(19)} | {"x30", "lr"})}
_WHY_CODE = {
    "compare": "the IOCTL handler compares this constant: a DeviceIoControl code the driver answers",
    "subtract": "the IOCTL handler subtracts it from the control code it switches on: a DeviceIoControl code the "
                "driver answers",
    "chain-compare": "the IOCTL handler compares the control code it switches on, less what it subtracted before, "
                     "with this value: a DeviceIoControl code the driver answers",
}
_ASSIGN = {"=", "+=", "-=", "*=", "/=", "%=", "^=", "&=", "|=", "<<=", ">>="}
_X64_REG = re.compile(r"^(?:r(?:[abcd]x|[sd]i|[bs]p|ip|\d{1,2}[dwb]?)|e(?:[abcd]x|[sd]i|[bs]p|ip)|[abcd]l)$")
_ARM_REG = re.compile(r"^(?:[xw](?:\d{1,2}|zr)|sp|lr|fp)$")
_X64_WIDE = {"eax": "rax", "ebx": "rbx", "ecx": "rcx", "edx": "rdx", "esi": "rsi", "edi": "rdi",
             "ebp": "rbp", "esp": "rsp", "eip": "rip", "al": "rax", "bl": "rbx", "cl": "rcx", "dl": "rdx"}


def decode_ioctl(code: int) -> dict:
    """A CTL_CODE split into its four fields: DeviceType, Function, Method, Access."""
    code &= 0xFFFFFFFF
    return {"code": hex(code), "device_type": (code >> 16) & 0xFFFF, "function": (code >> 2) & 0xFFF,
            "method": METHODS[code & 3], "access": ACCESSES[(code >> 14) & 3]}


def commands(entry: int) -> list[str]:
    """What `analyze` asks first, before it knows where to look further."""
    return ["iej", "aflj", f"pdfj @ {hex(entry)}"]


def analyze(ask: Callable[[str], object], *, arch: str | None, kind: str,
            image_base: int, size_of_image: int, entry: int) -> dict:
    """The code pass: `{"state", "detail", "limits", "analyzed_at", "posture", "flags", "commands"}`.

    `ask(cmd)` returns rizin's parsed JSON answer to `cmd` (`session.json`); `entry`
    is the entry point's virtual address (ImageBase + AddressOfEntryPoint). Never
    raises: what could not be asked or read is a line in `limits`, and the state is
    `failed` only where rizin answered nothing at all."""
    try:
        return _Pass(ask, arch, kind, image_base, size_of_image, entry).run()
    except Exception as exc:          # a last guard: the pass never takes the caller down with it
        return _state("failed", f"the code pass stopped: {type(exc).__name__}: {exc}", [], [], [])


def _state(state, detail, limits, flags, asked) -> dict:
    return {"state": state, "detail": detail, "limits": list(limits), "analyzed_at": None, "posture": None,
            "flags": sorted_flags(flags), "commands": list(asked)}


def _number(token):
    try:
        return int(token, 0)
    except (TypeError, ValueError):
        return None


class _Pass:
    def __init__(self, ask, arch, kind, image_base, size_of_image, entry):
        self.ask_fn, self.arch, self.kind = ask, arch, kind
        self.base, self.size, self.entry = image_base, size_of_image, entry
        self.limits, self.flags, self.asked = [], [], []
        self.starts, self.imports = set(), set()
        self.codes = set()

    # --- asking ---------------------------------------------------------------------------------

    def ask(self, cmd, valid):
        """rizin's answer to `cmd` if `valid(answer)`, else None and a line in `limits`."""
        self.asked.append(cmd)
        try:
            answer = self.ask_fn(cmd)
        except Exception as exc:
            self.limits.append(f"`{cmd}`: rizin gave no answer ({type(exc).__name__}: {exc})")
            return None
        if not valid(answer):
            self.limits.append(f"`{cmd}`: the answer is not in the shape this pass reads")
            return None
        return answer

    def inside(self, va):
        return isinstance(va, int) and self.base <= va < self.base + self.size

    def flag(self, type, severity, detail, address, **kw):
        if not self.inside(address):
            self.limits.append(f"{type} at {hex(address) if isinstance(address, int) else address!r} "
                               f"lies outside the image; no finding is made")
            return
        self.flags.append(make_flag(type, severity, detail, address, basis="code", **kw))

    def function_ops(self, addr):
        """The instructions of the function at `addr`, from `addr` on; None where rizin has none."""
        if addr not in self.starts:
            self.asked.append(f"af @ {hex(addr)}")
            try:
                self.ask_fn(f"af @ {hex(addr)}")
            except Exception as exc:
                self.limits.append(f"`af @ {hex(addr)}`: rizin gave no answer ({type(exc).__name__}: {exc})")
        answer = self.ask(f"pdfj @ {hex(addr)}", lambda a: isinstance(a, dict) and isinstance(a.get("ops"), list))
        if answer is None:
            return None
        ops = [op for op in answer["ops"] if isinstance(op, dict) and isinstance(op.get("offset"), int)]
        if answer.get("addr") != addr:
            at = next((i for i, op in enumerate(ops) if op["offset"] == addr), None)
            ops = ops[at:] if at is not None else [op for op in ops if op["offset"] >= addr]
        return ops

    # --- the pass -------------------------------------------------------------------------------

    def run(self):
        if self.kind == "kmdf":
            self.limits.append(LIMIT_KMDF)
        elif self.kind == "minifilter":
            self.limits.append(LIMIT_MINIFILTER)
        if self.arch not in _DRIVER_OBJECT:
            self.limits.append(f"no MajorFunction pattern for {self.arch or 'an unrecognised architecture'} "
                               f"in this release; driver_entry is the entry point only")
            self.flag("driver_entry", "low", f"the entry point at {hex(self.entry)}", self.entry,
                      why="the entry point the PE header names; for this architecture nothing behind it is read",
                      major_functions=[])
            return _state("done", None, self.limits, self.flags, self.asked)

        entries = self.ask("iej", lambda a: isinstance(a, list))
        functions = self.ask("aflj", lambda a: isinstance(a, list))
        if entries is None and functions is None:
            return _state("failed", "rizin answered neither `iej` nor `aflj`", self.limits, [], self.asked)
        self.read_entries(entries or [])
        for row in functions or []:
            if isinstance(row, dict) and isinstance(row.get("offset"), int):
                self.starts.add(row["offset"])
                if str(row.get("name", "")).startswith("sym.imp."):
                    self.imports.add(row["offset"])

        entry_ops = self.ask(f"pdfj @ {hex(self.entry)}",
                             lambda a: isinstance(a, dict) and isinstance(a.get("ops"), list))
        entry_ops = [op for op in entry_ops["ops"] if isinstance(op, dict) and isinstance(op.get("offset"), int)] \
            if entry_ops else []
        driver_entry, ops, detail = self.entry_function(entry_ops)
        if not ops:                       # the command's own limit says why; nothing was read to find no store in
            self.flag("driver_entry", "low", f"DriverEntry at {hex(driver_entry)}: its instructions could not be "
                      f"read", driver_entry, why="the entry point the PE header names; rizin gave none of its "
                      "instructions, so no MajorFunction entry is read", major_functions=[])
            return _state("done", None, self.limits, self.flags, self.asked)
        scan = _Scan(self.arch, {_DRIVER_OBJECT[self.arch]})
        scan.run(ops)
        majors = [{"index": index, "name": IRP_MJ[index], "handler": hex(handler) if handler is not None else None,
                   "store_at": hex(at)} for index, handler, at in scan.stores]
        evidence = {"major_functions": majors}
        if detail:
            evidence["basis_detail"] = detail
        self.flag("driver_entry", "low", f"DriverEntry at {hex(driver_entry)}: "
                  f"{len(majors)} MajorFunction entr{'y' if len(majors) == 1 else 'ies'} stored", driver_entry,
                  why="the function the entry point leads to; the MajorFunction entries are its stores into the "
                      "DRIVER_OBJECT it is called with", **evidence)
        if not majors:
            self.limits.append(LIMIT_NO_STORE)
        elif not any(index == IRP_MJ_DEVICE_CONTROL for index, _, _ in scan.stores):
            self.limits.append(LIMIT_NO_DEVICE_CONTROL)
        for index, handler, at in scan.stores:
            if handler is None:
                self.limits.append(f"MajorFunction[{IRP_MJ[index]}] is stored at {hex(at)} from a register "
                                   f"no lea this pass read loaded")
        dispatch = [(handler, at) for index, handler, at in scan.stores
                    if index == IRP_MJ_DEVICE_CONTROL and handler is not None]
        if dispatch:
            handler, at = dispatch[-1]
            if not self.inside(handler):
                self.limits.append(f"MajorFunction[IRP_MJ_DEVICE_CONTROL] is {hex(handler)}, outside the image; "
                                   f"the handler is not read")
            else:
                self.flag("ioctl_dispatch", "low", f"IRP_MJ_DEVICE_CONTROL is handled at {hex(handler)}", handler,
                          why="DriverEntry stores this function into MajorFunction[IRP_MJ_DEVICE_CONTROL]: it "
                              "receives every DeviceIoControl a caller sends to the driver's devices",
                          store_at=hex(at), driver_entry=hex(driver_entry))
                self.handler(handler)
        return _state("done", None, self.limits, self.flags, self.asked)

    def read_entries(self, entries):
        program = [row.get("vaddr") for row in entries if isinstance(row, dict) and row.get("type") == "program"]
        if program and program[0] != self.entry:
            self.limits.append(f"`iej`: rizin's entry point {program[0]!r} is not the header's {hex(self.entry)}; "
                               f"the header's is read")

    def entry_function(self, ops):
        """`(address, instructions, basis_detail)` of DriverEntry: entry0 itself, or where its tail jump lands."""
        target, prefix = None, []
        for op in ops:
            if op.get("type") in ("ret", "cjmp", "ujmp", "rjmp", "ijmp", "irjmp", "ucjmp", "trap"):
                break
            prefix.append(op)
            if op.get("type") == "jmp":
                if self.inside(op.get("jump")) and op["jump"] != self.entry:
                    target = op["jump"]
                break
        own = _Scan(self.arch, {_DRIVER_OBJECT[self.arch]})
        own.run(prefix)
        if own.stores:
            target = None
        if target is None:
            return self.entry, ops, None
        if target not in self.starts:
            at = next((i for i, op in enumerate(ops) if op["offset"] == target), None)
            if at is not None:            # rizin took the jumped-to code into entry0
                return target, ops[at:], TAIL_JUMP
        followed = self.function_ops(target)
        if followed is None:
            self.limits.append(f"the entry point's tail jump to {hex(target)} could not be followed; "
                               f"entry0 is read instead")
            return self.entry, ops, None
        return target, followed, TAIL_JUMP

    def handler(self, handler):
        ops = self.function_ops(handler)
        if ops is None:
            return
        found = self.read_codes(ops, handler)
        callees = []
        for op in ops:
            jump = op.get("jump")
            if op.get("type") == "call" and self.inside(jump) and jump != handler and jump not in self.imports \
                    and jump not in callees:
                callees.append(jump)
        if len(callees) > MAX_CALLEES:
            self.limits.append(f"the handler calls {len(callees)} functions directly; the first "
                               f"{MAX_CALLEES} are read")
        for callee in callees[:MAX_CALLEES]:
            callee_ops = self.function_ops(callee)
            if callee_ops is not None:
                found += self.read_codes(callee_ops, callee)
        if not found:
            self.limits.append(LIMIT_NO_CODES)

    def read_codes(self, ops, function):
        scan = _Scan(self.arch, set())
        scan.run(ops)
        found = 0
        for code, at, how in scan.codes:
            found += 1
            if code in self.codes:
                continue
            self.codes.add(code)
            decoded = decode_ioctl(code)
            neither, any_access = decoded["method"] == "METHOD_NEITHER", decoded["access"] == "FILE_ANY_ACCESS"
            # FILE_ANY_ACCESS alone is the default of nearly every IOCTL and stays low (the brief's test:
            # 0x222004, METHOD_BUFFERED with FILE_ANY_ACCESS, is low); METHOD_NEITHER alone is medium
            severity = "high" if neither and any_access else "medium" if neither else "low"
            why = [_WHY_CODE[how]]
            if neither:
                why.append("METHOD_NEITHER hands the handler the caller's raw user-mode pointers")
            if any_access:
                why.append("FILE_ANY_ACCESS lets any handle to the device send it")
            self.flag("ioctl_code", severity, f"IOCTL {decoded['code']}: device {hex(decoded['device_type'])}, "
                      f"function {hex(decoded['function'])}, {decoded['method']}, {decoded['access']}", at,
                      why="; ".join(why), **decoded, function_at=hex(function))
        return found


class _Scan:
    """One linear walk over a function's instructions: MajorFunction stores and compared constants."""

    def __init__(self, arch, driver_object):
        self.arch = arch
        self.driver_object = set(driver_object)
        self.lea, self.const, self.chain = {}, {}, {}
        self.stores, self.codes = [], []

    def run(self, ops):
        for op in ops:
            self.step(op)

    def emit(self, value, at, how):
        value &= 0xFFFFFFFF
        if (value >> 16) & 0xFFFF:
            self.codes.append((value, at, how))

    def step(self, op):
        esil, at, kind = op.get("esil"), op["offset"], op.get("type")
        effect = _effect(esil, self.arch)
        new = {}
        if effect[0] == "store":
            _, src, off, base = effect
            if base in self.driver_object and MAJOR_FUNCTION_OFFSET <= off < \
                    MAJOR_FUNCTION_OFFSET + len(IRP_MJ) * POINTER_SIZE and \
                    (off - MAJOR_FUNCTION_OFFSET) % POINTER_SIZE == 0:
                self.stores.append(((off - MAJOR_FUNCTION_OFFSET) // POINTER_SIZE, self.lea.get(src), at))
        if kind == "cmp":
            compared = _compared(esil, self.arch)
            value, source = (op["val"], None) if isinstance(op.get("val"), int) else (None, None)
            if value is None:
                source = next((r for r in compared if r in self.const), None)
                value = self.const.get(source)
            chained = next((r for r in compared if r != source and r in self.chain), None)
            if value is not None and chained is not None:      # sub eax, X; cmp eax, Y tests the code X + Y
                self.emit(self.chain[chained] + value, at, "chain-compare")
            elif value is not None:
                self.emit(value, at, "compare")
        if effect[0] in ("sub", "add", "sub3"):
            amount, dst, width = effect[1], effect[-2], effect[-1]
            if effect[0] == "add":
                amount = (1 << width) - amount if amount >= 1 << (width - 1) else None
            if amount is not None:
                start = self.chain.get(effect[2] if effect[0] == "sub3" else dst, 0)
                value = (start + amount) & 0xFFFFFFFF
                self.emit(value, at, "subtract")
                new["chain"] = (dst, value)
        if kind == "lea" and isinstance(op.get("ptr"), int):
            written = _written(esil, self.arch)
            if written:
                new["lea"] = (written[-1], op["ptr"])
        if effect[0] == "copy":
            new["copy"] = (effect[1], effect[2])
        elif effect[0] == "const":
            new["const"] = (effect[2], effect[1])
        elif effect[0] == "movk" and effect[3] in self.const:
            new["const"] = (effect[3], (self.const[effect[3]] & effect[1]) | effect[2])
        copied = {}
        if "copy" in new:
            src = new["copy"][0]
            copied = {"lea": self.lea.get(src), "const": self.const.get(src), "chain": self.chain.get(src),
                      "dobj": src in self.driver_object}
        clobbered = set(_written(esil, self.arch))
        if kind in _CALLS:
            clobbered |= _CALLER_SAVED.get(self.arch, frozenset())
        for reg in clobbered:
            self.lea.pop(reg, None)
            self.const.pop(reg, None)
            self.chain.pop(reg, None)
            self.driver_object.discard(reg)
        if "copy" in new:
            dst = new["copy"][1]
            for table in ("lea", "const", "chain"):
                if copied[table] is not None:
                    getattr(self, table)[dst] = copied[table]
            if copied["dobj"]:
                self.driver_object.add(dst)
        for table in ("lea", "const", "chain"):
            if table in new:
                reg, value = new[table]
                getattr(self, table)[reg] = value


def _register(token, arch):
    """`(the full register a token names, its width in bits)`, or None for a token that is no register."""
    if not isinstance(token, str):
        return None
    if arch == "arm64":
        if not _ARM_REG.match(token):
            return None
        return ("x" + token[1:], 32) if token.startswith("w") else (token, 64)
    if not _X64_REG.match(token):
        return None
    if token in _X64_WIDE:
        return _X64_WIDE[token], 32
    if token[0] == "r" and token[-1] in "dwb" and token[1:-1].isdigit():
        return token[:-1], 32
    return token, 64


def _tokens(esil):
    return esil.split(",") if isinstance(esil, str) and esil else []


def _written(esil, arch):
    tokens = _tokens(esil)
    out = []
    for i, token in enumerate(tokens[1:], 1):
        if token in _ASSIGN:
            reg = _register(tokens[i - 1], arch)
            if reg and reg[0] not in out:
                out.append(reg[0])
    return out


def _compared(esil, arch):
    tokens = _tokens(esil)
    end = tokens.index("==") if "==" in tokens else len(tokens)
    return [reg[0] for reg in (_register(t, arch) for t in tokens[:end]) if reg]


def _effect(esil, arch):
    """What one instruction's esil does, in the few shapes this pass reads; `("other",)` for the rest."""
    t = _tokens(esil)
    reg = [_register(x, arch) for x in t]
    num = [_number(x) for x in t]
    if len(t) >= 5 and t[-1] == "=[8]" and reg[0] and num[1] is not None and reg[2] and t[3] == "+" \
            and (len(t) == 5 or t[4:] == ["DUP", "tmp", "=", "=[8]"]):
        return ("store", reg[0][0], num[1], reg[2][0])
    if len(t) == 3 and t[2] == "=" and reg[0] and reg[1]:
        return ("copy", reg[0][0], reg[1][0])
    if len(t) == 3 and t[2] == "=" and num[0] is not None and reg[1]:
        return ("const", num[0], reg[1][0])
    if len(t) == 7 and t[2] == "&" and t[4] == "|" and t[6] == "=" and num[0] is not None and \
            num[3] is not None and reg[1] and reg[1] == reg[5]:
        return ("movk", num[0], num[3], reg[1][0])
    if len(t) >= 3 and t[2] in ("-=", "+=") and num[0] is not None and reg[1]:
        return ("sub" if t[2] == "-=" else "add", num[0], reg[1][0], reg[1][1])
    if len(t) >= 5 and t[2] == "-" and t[4] == "=" and num[0] is not None and reg[1] and reg[3]:
        return ("sub3", num[0], reg[1][0], reg[3][0], reg[3][1])
    return ("other",)
