"""DriverEntry, the IOCTL handler and its codes, read from a rizin session's answers.

This is the code pass of the static analysis of a `.sys`. It asks a rizin session a
fixed set of commands - `iej`, `aflj`, `pdfj @ <addr>`, `af @ <addr>` - and reads
the JSON rizin answers, never the disassembly text. Three findings come out of it:

  driver_entry    the function the entry point leads to, with the `MajorFunction`
                  entries it stores into the DRIVER_OBJECT it is called with
  ioctl_dispatch  the function stored into `MajorFunction[IRP_MJ_DEVICE_CONTROL]`
  ioctl_code      each constant that handler (or a function it calls directly and
                  hands the request) compares with the request's control code,
                  decoded as a CTL_CODE. The control code is traced: the IRP is the
                  handler's second argument (rdx, x1), [IRP + 0xB8] its current
                  stack location, the dword at [stack location + 0x18]
                  Parameters.DeviceIoControl.IoControlCode. A constant compared with
                  any other register - an NTSTATUS a callee returned has the shape
                  of a CTL_CODE - is counted in `limits`, never a finding

What it reads, per instruction, is the shape rizin 0.9.1 gives in `pdfj`:

  lea rax, [rip+X] / adr x8, X      type `lea`, `ptr` the absolute target
  mov qword [rcx+0xe0], rax         esil `rax,0xe0,rcx,+,=[8]`
  str x8, [x0, 0xe0]                esil `x8,224,x0,+,DUP,tmp,=,=[8]`
  cmp ecx, X / sub eax, X           `val` the immediate
  mov rax, [rdx+0xb8] / ldr x8, [x1, 0xb8]   esil `0xb8,rdx,+,[8],rax,=` / `184,x1,+,DUP,tmp,=,[8],x8,=`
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

from driver_static import Limits, capped, make_flag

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
# the register a dispatch routine gets its IRP in, its second argument
_IRP = {"x64": "rdx", "arm64": "x1"}
# where the control code is: IRP.Tail.Overlay.CurrentStackLocation, then IO_STACK_LOCATION.Parameters.
# DeviceIoControl.IoControlCode - the same offsets on x64 and ARM64
CURRENT_STACK_LOCATION = 0xB8
IO_CONTROL_CODE = 0x18
# the registers a function gets its arguments in: what a callee is handed of the control code
_ARGUMENTS = {"x64": ("rcx", "rdx", "r8", "r9"), "arm64": tuple(f"x{n}" for n in range(8))}

LIMIT_KMDF = ("KMDF: the framework dispatches; EvtIoDeviceControl is registered through WdfIoQueueCreate "
              "and is not followed")
LIMIT_MINIFILTER = "minifilter: the callbacks are in the FLT_REGISTRATION and are not followed"
LIMIT_NO_STORE = ("DriverEntry stores no MajorFunction entry this pass recognises; a loop or a helper may fill "
                  "the table")
LIMIT_NO_DEVICE_CONTROL = ("DriverEntry stores no IRP_MJ_DEVICE_CONTROL entry this pass recognises; a loop or a "
                           "helper may fill it")
LIMIT_NO_CODES = "the handler compares no constant this pass reads as an IOCTL code; a jump table is not read"
LIMIT_NOT_TRACED = ("the handler's control code was not traced: no load of Parameters.DeviceIoControl.IoControlCode "
                    "(the dword at +0x18 of the IO_STACK_LOCATION at +0xB8 of the IRP) was read, so no constant it "
                    "compares is read as an IOCTL code")
TAIL_JUMP = "followed the entry point's tail jump"

# a call may overwrite every register the calling convention does not make the callee preserve
_CALLS = ("call", "ucall", "rcall", "icall", "ircall", "ccall", "uccall")
_CALLER_SAVED = {"x64": frozenset({"rax", "rcx", "rdx", "r8", "r9", "r10", "r11"}),
                 "arm64": frozenset({f"x{n}" for n in range(19)} | {"x30", "lr"})}
_TRACED = ("the request's control code, traced from Parameters.DeviceIoControl.IoControlCode of the IRP's "
           "current stack location")
_WHY_CODE = {
    "compare": f"the IOCTL handler compares this constant with {_TRACED}: a control code the handler tests for",
    "subtract": f"the IOCTL handler subtracts it from {_TRACED}, and tests the rest: a control code the handler "
                "tests for",
    "chain-compare": f"the IOCTL handler tests {_TRACED}, less what it subtracted before, against this value: a "
                     "control code the handler tests for",
}
_WHY_CALLEE = ("read in a function the handler calls, which is handed the control code in {reg}; whether every "
               "caller of that function hands it the control code was not read")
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
    limits = limits if isinstance(limits, Limits) else Limits(limits)
    flags = capped(flags, limits)
    return {"state": state, "detail": detail, "limits": limits.finish(), "analyzed_at": None, "posture": None,
            "flags": flags, "commands": list(asked)}


def _number(token):
    try:
        return int(token, 0)
    except (TypeError, ValueError):
        return None


class _Pass:
    def __init__(self, ask, arch, kind, image_base, size_of_image, entry):
        self.ask_fn, self.arch, self.kind = ask, arch, kind
        self.base, self.size, self.entry = image_base, size_of_image, entry
        self.limits, self.flags, self.asked = Limits(), [], []
        self.starts, self.imports = set(), set()
        self.codes = set()
        self.handler_at = None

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
            self.limits.note(f"{type} findings outside the image",
                             f"{type} at {hex(address) if isinstance(address, int) else address!r} "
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
                self.limits.note("MajorFunction stores from an unread register",
                                 f"MajorFunction[{IRP_MJ[index]}] is stored at {hex(at)} from a register "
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
                self.handler_at = handler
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
        scan = self.read_codes(ops, handler, {_IRP[self.arch]: "irp"})
        found, traced, untraced = scan.found, scan.traced, scan.untraced
        callees, handed = [], {}
        for jump, arguments in scan.calls:
            if self.inside(jump) and jump != handler and jump not in self.imports:
                if jump not in callees:
                    callees.append(jump)
                handed.setdefault(jump, {}).update(arguments)
        if len(callees) > MAX_CALLEES:
            self.limits.append(f"the handler calls {len(callees)} functions directly; the first "
                               f"{MAX_CALLEES} are read")
        for callee in callees[:MAX_CALLEES]:
            if not handed.get(callee):
                continue                      # handed nothing of the request: nothing it compares is the code
            callee_ops = self.function_ops(callee)
            if callee_ops is not None:
                inner = self.read_codes(callee_ops, callee, handed[callee])
                found, traced, untraced = found + inner.found, traced or inner.traced, untraced + inner.untraced
        if not traced:
            self.limits.append(LIMIT_NOT_TRACED)
        if untraced:
            self.limits.append(f"{untraced} constant(s) the handler compares have the shape of a CTL_CODE but are "
                               "not compared with the traced control code, so they are not read as IOCTL codes "
                               "(an NTSTATUS a callee returned looks the same)")
        if not found:
            self.limits.append(LIMIT_NO_CODES)

    def read_codes(self, ops, function, seeds):
        scan = _Scan(self.arch, set(), seeds)
        scan.run(ops)
        scan.found = 0
        callee = function != self.handler_at
        for code, at, how, reg in scan.codes:
            scan.found += 1
            if code in self.codes:
                continue
            self.codes.add(code)
            decoded = decode_ioctl(code)
            neither, any_access = decoded["method"] == "METHOD_NEITHER", decoded["access"] == "FILE_ANY_ACCESS"
            # FILE_ANY_ACCESS alone is the default of nearly every IOCTL and stays low (the brief's test:
            # 0x222004, METHOD_BUFFERED with FILE_ANY_ACCESS, is low); METHOD_NEITHER alone is medium
            severity = "high" if neither and any_access else "medium" if neither else "low"
            why = [_WHY_CODE[how]]
            if callee:
                why.append(_WHY_CALLEE.format(reg=seeds_reg(seeds)))
            if neither:
                why.append("METHOD_NEITHER hands the handler the caller's raw user-mode pointers")
            if any_access:
                why.append("FILE_ANY_ACCESS lets any handle to the device send it")
            self.flag("ioctl_code", severity, f"IOCTL {decoded['code']}: device {hex(decoded['device_type'])}, "
                      f"function {hex(decoded['function'])}, {decoded['method']}, {decoded['access']}", at,
                      why="; ".join(why), needs_corroboration=callee, **decoded, function_at=hex(function))
        return scan


def seeds_reg(seeds):
    """The argument register a callee was handed the control code in, for its `why`."""
    return next((reg for reg, what in seeds.items() if what == "code"), None) or \
        next(iter(seeds), "an argument register")


class _Scan:
    """One linear walk over a function's instructions: MajorFunction stores and compared constants.

    `seeds` names what the function is handed, `{register: "irp" | "stack" | "code"}`: the IRP, its current
    stack location, the request's control code. The walk follows them through loads and copies - a load of
    [irp + 0xB8] is the stack location, a dword load of [stack + 0x18] the control code - and only a constant
    compared with the control code (or with what is left of it after a subtraction) is a code. Every other
    constant of a CTL_CODE's shape it compares is counted in `untraced`."""

    def __init__(self, arch, driver_object, seeds=None):
        self.arch = arch
        self.driver_object = set(driver_object)
        self.lea, self.const, self.chain = {}, {}, {}
        self.taint = dict(seeds or {})
        self.traced = "code" in self.taint.values()
        self.stores, self.codes, self.calls = [], [], []
        self.untraced = 0
        self.found = 0

    def run(self, ops):
        for op in ops:
            self.step(op)

    def emit(self, value, at, how, reg):
        value &= 0xFFFFFFFF
        if (value >> 16) & 0xFFFF:
            self.codes.append((value, at, how, reg))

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
        if effect[0] == "load":
            _, off, base, width, dst = effect
            if self.taint.get(base) == "irp" and off == CURRENT_STACK_LOCATION and width == 8:
                new["taint"] = (dst, "stack")
            elif self.taint.get(base) == "stack" and off == IO_CONTROL_CODE and width == 4:
                new["taint"] = (dst, "code")
                self.traced = True
        if kind == "cmp":
            compared = _compared(esil, self.arch)
            value, source = (op["val"], None) if isinstance(op.get("val"), int) else (None, None)
            if value is None:
                source = next((r for r in compared if r in self.const), None)
                value = self.const.get(source)
            code = next((r for r in compared if r != source and self.taint.get(r) == "code"), None)
            chained = next((r for r in compared if r != source and r in self.chain), None)
            if value is not None and code is not None:
                self.emit(value, at, "compare", code)
            elif value is not None and chained is not None:      # sub eax, X; cmp eax, Y tests the code X + Y
                self.emit(self.chain[chained] + value, at, "chain-compare", chained)
            elif value is not None and (value >> 16) & 0xFFFF:
                self.untraced += 1
        if effect[0] in ("sub", "add", "sub3"):
            amount, dst, width = effect[1], effect[-2], effect[-1]
            src = effect[2] if effect[0] == "sub3" else dst
            if effect[0] == "add":
                amount = (1 << width) - amount if amount >= 1 << (width - 1) else None
            # a chain starts on the control code itself and goes on from what is left of it, never from a
            # register some other value was loaded into
            start = self.chain.get(src, 0 if self.taint.get(src) == "code" else None)
            if amount is not None and start is not None:
                value = (start + amount) & 0xFFFFFFFF
                self.emit(value, at, "subtract", src)
                new["chain"] = (dst, value)
        if kind in _CALLS and isinstance(op.get("jump"), int):
            self.calls.append((op["jump"], {reg: self.taint[reg] for reg in _ARGUMENTS.get(self.arch, ())
                                            if reg in self.taint}))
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
                      "taint": self.taint.get(src), "dobj": src in self.driver_object}
        clobbered = set(_written(esil, self.arch))
        if kind in _CALLS:
            clobbered |= _CALLER_SAVED.get(self.arch, frozenset())
        for reg in clobbered:
            for table in (self.lea, self.const, self.chain, self.taint):
                table.pop(reg, None)
            self.driver_object.discard(reg)
        if "copy" in new:
            dst = new["copy"][1]
            for table in ("lea", "const", "chain", "taint"):
                if copied[table] is not None:
                    getattr(self, table)[dst] = copied[table]
            if copied["dobj"]:
                self.driver_object.add(dst)
        for table in ("lea", "const", "chain", "taint"):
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
    load = _load(t, reg, num)
    if load:
        return load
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


_LOAD_WIDTH = {"[1]": 1, "[2]": 2, "[4]": 4, "[8]": 8}


def _load(t, reg, num):
    """`("load", offset, base, width, dst)` for `dst = [base + offset]`: x64 `0xb8,rdx,+,[8],rax,=`, ARM64
    `184,x1,+,DUP,tmp,=,[8],x8,=`; None for anything else."""
    if len(t) == 6:
        head, tail = t[:3], t[3:]
    elif len(t) == 9 and t[3:6] == ["DUP", "tmp", "="]:
        head, tail = t[:3], t[6:]
    else:
        return None
    if head[2] != "+" or tail[0] not in _LOAD_WIDTH or tail[2] != "=":
        return None
    dst = reg[len(t) - 2]
    if not dst:
        return None
    if num[0] is not None and reg[1]:
        offset, base = num[0], reg[1][0]
    elif reg[0] and num[1] is not None:
        offset, base = num[1], reg[0][0]
    else:
        return None
    return ("load", offset, base, _LOAD_WIDTH[tail[0]], dst[0])
