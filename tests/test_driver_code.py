"""The code pass over a driver (webui/driver_code.py): DriverEntry, the IOCTL handler and its codes.

The pass asks a rizin session and reads the answers; here it is fed the answers rizin 0.9.1
gave for the four code_*.sys in tests/samples/drivers (frozen beside each as
`<name>.answers.json` by capture_rizin_answers.py), so no rizin is needed. A command the
frozen answers do not hold raises, as a rizin that cannot answer does.

The expected addresses are where the samples' bytes put things (make_driver_samples.py,
rizin's disassembly beside every instruction): code starts at VA 0x1400011C0, ImageBase
0x140000000. They are written down here from the bytes, not derived from the implementation.
"""

import copy
import functools
import json
import os
import shutil
import sys

import pefile
import pytest

import driver_code
import driver_inventory
import rizin_sessions
from driver_code import IRP_MJ, commands, decode_ioctl

SAMPLES = os.path.join(os.path.dirname(__file__), "samples", "drivers")
sys.path.insert(0, SAMPLES)
import capture_rizin_answers                                        # noqa: E402 - after sys.path

FIXTURES = ("code_x64.sys", "code_x64_gs.sys", "code_arm64.sys", "code_kmdf.sys")

ENTRY = 0x1400011C0                  # every sample's entry point: the first byte of its code
CREATE_X64 = 0x1400011E0             # code_x64.sys: MajorFunction[IRP_MJ_CREATE]
HANDLER_X64 = 0x1400011F0            # code_x64.sys: MajorFunction[IRP_MJ_DEVICE_CONTROL]
STORE_X64 = 0x1400011D2              # code_x64.sys: mov qword [rcx+0xe0], rax
HELPER_X64 = 0x140001230             # code_x64.sys: the function the handler calls
DRIVER_ENTRY_GS = 0x1400011F0        # code_x64_gs.sys: where GsDriverEntry's tail jmp lands
HANDLER_GS = 0x140001220
HANDLER_ARM64 = 0x1400011F0
CMP_ARM64 = 0x140001200              # code_arm64.sys: cmp w8, w9 (w9 = movz 0x2004; movk 0x22, lsl 16)

SUB_CHAIN_CODES = {"0x222010": "low", "0x222014": "low"}       # sub eax, 0x222010; je; sub eax, 4
CALLEE_CODES = {"0x226003": "medium"}                          # METHOD_NEITHER, FILE_READ_ACCESS, in the helper


def read_bytes(name):
    with open(os.path.join(SAMPLES, name), "rb") as f:
        return f.read()


@functools.lru_cache(maxsize=None)
def frozen_answers(name):
    with open(os.path.join(SAMPLES, name.replace(".sys", ".answers.json")), encoding="utf-8") as f:
        return json.load(f)


def ask_from(name, answers=None):
    """An `ask` over the answers frozen for `name`, or over `answers`."""
    answers = frozen_answers(name) if answers is None else answers

    def ask(cmd):
        if cmd not in answers:
            raise RuntimeError(f"rizin cannot answer {cmd!r}")
        return copy.deepcopy(answers[cmd])
    return ask


def ask_missing(prefix, name="code_x64.sys"):
    def ask(cmd):
        if cmd.startswith(prefix):
            raise RuntimeError(f"rizin cannot answer {cmd!r}")
        return ask_from(name)(cmd)
    return ask


def image(name):
    pe = pefile.PE(data=read_bytes(name), fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    return {"image_base": base, "size_of_image": pe.OPTIONAL_HEADER.SizeOfImage,
            "entry": base + pe.OPTIONAL_HEADER.AddressOfEntryPoint}


def inside_image(data, va):
    pe = pefile.PE(data=data, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    return base <= va < base + pe.OPTIONAL_HEADER.SizeOfImage


def run(name, ask=None, **kw):
    identity = driver_inventory.identify(read_bytes(name))
    how = {"arch": identity["arch"], "kind": identity["kind"], **image(name), **kw}
    return driver_code.analyze(ask or ask_from(name), **how)


def only(flags, type):
    found = [f for f in flags if f["type"] == type]
    assert len(found) == 1, (type, flags)
    return found[0]


def has(out, type):
    return any(f["type"] == type for f in out["flags"])


def codes_of(out):
    return {f["evidence"]["code"] for f in out["flags"] if f["type"] == "ioctl_code"}


def reads(answer):
    """Only the fields `analyze` reads out of an answer: the rest (costs, xrefs, signatures) may drift."""
    if isinstance(answer, dict) and "ops" in answer:
        return {"addr": answer.get("addr"),
                "ops": [{k: op.get(k) for k in ("offset", "type", "esil", "ptr", "val", "jump")}
                        for op in answer["ops"]]}
    if isinstance(answer, list):
        return [{k: row.get(k) for k in ("offset", "size", "name", "vaddr", "type")} for row in answer]
    return answer


def live_answers(name):
    commands = list(frozen_answers(name))
    return {cmd: reads(answer) for cmd, answer in
            capture_rizin_answers.live(os.path.join(SAMPLES, name), commands).items()}


# --- the fixtures ---------------------------------------------------------------------------------


def test_the_code_samples_start_executing_at_their_code():
    for name in FIXTURES:
        pe = pefile.PE(data=read_bytes(name))
        assert pe.OPTIONAL_HEADER.AddressOfEntryPoint == 0x11C0, name
        assert pe.sections[0].Characteristics == 0x60000020, name


# --- decoding -------------------------------------------------------------------------------------


def test_decode_ioctl_splits_a_ctl_code():
    assert decode_ioctl(0x22200F) == {"code": "0x22200f", "device_type": 0x22, "function": 0x803,
                                      "method": "METHOD_NEITHER", "access": "FILE_ANY_ACCESS"}


def test_decode_ioctl_of_a_buffered_code_and_of_both_access_bits():
    assert decode_ioctl(0x222004) == {"code": "0x222004", "device_type": 0x22, "function": 0x801,
                                      "method": "METHOD_BUFFERED", "access": "FILE_ANY_ACCESS"}
    assert decode_ioctl(0x22E001)["access"] == "FILE_READ_ACCESS | FILE_WRITE_ACCESS"
    assert decode_ioctl(0x22E001)["method"] == "METHOD_IN_DIRECT"


def test_irp_mj_names_the_28_major_functions():
    assert len(IRP_MJ) == 28 and IRP_MJ[0] == "IRP_MJ_CREATE" and IRP_MJ[0x0E] == "IRP_MJ_DEVICE_CONTROL"
    assert IRP_MJ[0x1B] == "IRP_MJ_PNP"


# --- the pass -------------------------------------------------------------------------------------


def test_the_pass_asks_first_what_commands_says():
    out = run("code_x64.sys")
    assert out["commands"][:3] == commands(ENTRY) == ["iej", "aflj", "pdfj @ 0x1400011c0"]


def test_every_command_the_pass_issues_is_allowlisted():
    for name in FIXTURES:
        for cmd in run(name)["commands"]:
            assert rizin_sessions.check_console_command(cmd) is None, cmd


def test_the_frozen_answers_hold_every_command_the_pass_asks():
    for name in FIXTURES:
        assert run(name)["commands"] == list(frozen_answers(name)), name


def test_the_pass_state_has_the_shared_shape():
    out = run("code_x64.sys")
    assert out["state"] == "done" and out["detail"] is None
    assert out["analyzed_at"] is None and out["posture"] is None
    assert isinstance(out["limits"], list)


def test_x64_driver_entry_and_its_major_functions():
    f = only(run("code_x64.sys")["flags"], "driver_entry")
    assert {m["name"] for m in f["evidence"]["major_functions"]} == {"IRP_MJ_CREATE", "IRP_MJ_DEVICE_CONTROL"}


def test_a_major_function_names_its_index_handler_and_store():
    f = only(run("code_x64.sys")["flags"], "driver_entry")
    assert f["address"] == hex(ENTRY) and f["severity"] == "low" and f["evidence"]["basis"] == "code"
    assert sorted(f["evidence"]["major_functions"], key=lambda m: m["index"]) == [
        {"index": 0, "name": "IRP_MJ_CREATE", "handler": hex(CREATE_X64), "store_at": "0x1400011c7"},
        {"index": 0x0E, "name": "IRP_MJ_DEVICE_CONTROL", "handler": hex(HANDLER_X64), "store_at": hex(STORE_X64)},
    ]


def test_the_ioctl_dispatch_points_at_the_handler():
    f = only(run("code_x64.sys")["flags"], "ioctl_dispatch")
    assert f["address"] == hex(HANDLER_X64) and f["evidence"]["store_at"]
    assert f["evidence"]["store_at"] == hex(STORE_X64) and f["severity"] == "low"


def test_method_neither_with_any_access_is_high():
    codes = {f["evidence"]["code"]: f["severity"] for f in run("code_x64.sys")["flags"] if f["type"] == "ioctl_code"}
    assert codes == {"0x222004": "low", "0x22200f": "high"} | SUB_CHAIN_CODES | CALLEE_CODES


def test_an_ioctl_code_sits_at_its_comparing_instruction_and_names_its_function():
    flags = {f["evidence"]["code"]: f for f in run("code_x64.sys")["flags"] if f["type"] == "ioctl_code"}
    assert flags["0x222004"]["address"] == "0x1400011ff"
    assert flags["0x222004"]["evidence"]["function_at"] == hex(HANDLER_X64)
    assert flags["0x222004"]["evidence"]["function"] == 0x801                 # the CTL_CODE's own field
    assert flags["0x222014"]["address"] == "0x140001218"                 # sub eax, 4
    assert flags["0x226003"]["evidence"]["function_at"] == hex(HELPER_X64)
    assert flags["0x22200f"]["evidence"]["method"] == "METHOD_NEITHER"


def test_the_flags_come_loudest_first():
    flags = run("code_x64.sys")["flags"]
    assert [f["severity"] for f in flags] == sorted((f["severity"] for f in flags),
                                                    key=("high", "medium", "low").index)


def test_the_gs_driver_entry_tail_jump_is_followed_once():
    f = only(run("code_x64_gs.sys")["flags"], "driver_entry")
    assert f["address"] == hex(DRIVER_ENTRY_GS) and "tail jump" in f["evidence"]["basis_detail"]


def test_the_gs_driver_still_finds_its_handler():
    out = run("code_x64_gs.sys")
    assert only(out["flags"], "ioctl_dispatch")["address"] == hex(HANDLER_GS)
    assert {"0x222004", "0x22200f"} <= codes_of(out)


def test_a_driver_entry_that_stores_is_not_followed():
    f = only(run("code_x64.sys")["flags"], "driver_entry")
    assert "basis_detail" not in f["evidence"]


def test_arm64_reads_the_same_shapes():
    out = run("code_arm64.sys")
    assert has(out, "ioctl_dispatch") and "0x222004" in codes_of(out)


def test_arm64_follows_the_driver_object_through_a_register_copy_and_reads_movz_movk():
    out = run("code_arm64.sys")
    assert only(out["flags"], "ioctl_dispatch")["address"] == hex(HANDLER_ARM64)
    code = only(out["flags"], "ioctl_code")
    assert code["address"] == hex(CMP_ARM64) and code["severity"] == "low"


def test_kmdf_has_no_dispatch_and_says_why():                    # Review Focus 5
    out = run("code_kmdf.sys")
    assert has(out, "driver_entry") and not has(out, "ioctl_dispatch") and not has(out, "ioctl_code")
    assert any(line.startswith("KMDF:") for line in out["limits"])


def test_the_named_limits_are_the_brief_s_sentences():
    out = run("code_kmdf.sys")
    assert "KMDF: the framework dispatches; EvtIoDeviceControl is registered through WdfIoQueueCreate " \
           "and is not followed" in out["limits"]
    assert "DriverEntry stores no MajorFunction entry this pass recognises; a loop or a helper may fill " \
           "the table" in out["limits"]
    out = run("code_x64.sys", kind="minifilter")
    assert "minifilter: the callbacks are in the FLT_REGISTRATION and are not followed" in out["limits"]


def test_a_handler_without_constants_says_so():
    answers = copy.deepcopy(frozen_answers("code_x64.sys"))
    for cmd, answer in answers.items():
        if isinstance(answer, dict) and answer.get("ops") and cmd != f"pdfj @ {hex(ENTRY)}":
            answer["ops"] = [op for op in answer["ops"] if op.get("type") not in ("cmp", "sub")]
    out = run("code_x64.sys", ask=ask_from("code_x64.sys", answers))
    assert has(out, "ioctl_dispatch") and not has(out, "ioctl_code")
    assert "the handler compares no constant this pass reads as an IOCTL code; a jump table is not read" \
        in out["limits"]


def test_an_add_of_a_negative_immediate_counts_as_a_sub():
    answers = copy.deepcopy(frozen_answers("code_x64.sys"))
    ops = answers[f"pdfj @ {hex(HANDLER_X64)}"]["ops"]
    sub4 = next(op for op in ops if op["offset"] == 0x140001218)
    sub4.update(type="add", esil="4294967292,eax,+=,31,$o,of,:=", val=4294967292, ptr=None)
    assert "0x222014" in codes_of(run("code_x64.sys", ask=ask_from("code_x64.sys", answers)))
    sub4.update(esil="4,eax,+=,31,$o,of,:=", val=4)
    assert "0x222014" not in codes_of(run("code_x64.sys", ask=ask_from("code_x64.sys", answers)))


def test_an_unknown_architecture_is_a_limit_not_a_refusal():
    out = driver_code.analyze(ask_from("code_x64.sys"), arch="x86", kind="wdm", **image("code_x64.sys"))
    assert out["state"] == "done" and any("x86" in line for line in out["limits"])


def test_an_unknown_architecture_says_the_global_sentence_and_keeps_the_entry_point():
    out = driver_code.analyze(ask_from("code_x64.sys"), arch="x86", kind="wdm", **image("code_x64.sys"))
    assert "no MajorFunction pattern for x86 in this release; driver_entry is the entry point only" in out["limits"]
    assert only(out["flags"], "driver_entry")["address"] == hex(ENTRY)
    assert not has(out, "ioctl_dispatch")


def test_every_code_flag_has_an_address_inside_the_image():      # Anti-Ziel
    for name in FIXTURES:
        for f in run(name)["flags"]:
            assert inside_image(read_bytes(name), int(f["address"], 16)), (name, f)
            assert f["evidence"]["basis"] == "code" and f["address"] == f["address"].lower()


def test_a_handler_outside_the_image_is_a_limit_and_no_flag():
    answers = copy.deepcopy(frozen_answers("code_x64.sys"))
    lea = next(op for op in answers[f"pdfj @ {hex(ENTRY)}"]["ops"] if op["offset"] == 0x1400011cb)
    lea["ptr"] = 0x150000000
    out = run("code_x64.sys", ask=ask_from("code_x64.sys", answers))
    assert not has(out, "ioctl_dispatch") and not has(out, "ioctl_code")
    assert any("0x150000000" in line for line in out["limits"])


def test_a_command_rizin_cannot_answer_is_a_limit():
    out = driver_code.analyze(ask_missing("pdfj"), arch="x64", kind="wdm", **image("code_x64.sys"))
    assert out["state"] == "done" and out["limits"]


def test_a_limit_for_a_failed_command_names_the_command():
    out = driver_code.analyze(ask_missing("pdfj"), arch="x64", kind="wdm", **image("code_x64.sys"))
    assert any(f"pdfj @ {hex(ENTRY)}" in line for line in out["limits"])


def test_an_ill_shaped_answer_is_a_limit_never_an_exception():
    shapes = (None, 7, "text", [], {}, [1, 2], {"ops": "no"}, {"ops": [None, 3, {"offset": "x"}]})
    for shape in shapes:
        out = driver_code.analyze(lambda cmd, shape=shape: shape, arch="x64", kind="wdm", **image("code_x64.sys"))
        assert out["state"] in ("done", "failed") and isinstance(out["limits"], list), shape
        for f in out["flags"]:
            assert inside_image(read_bytes("code_x64.sys"), int(f["address"], 16))


def test_nothing_answered_at_all_is_failed():
    def ask(cmd):
        raise RuntimeError("rizin died")
    out = driver_code.analyze(ask, arch="x64", kind="wdm", **image("code_x64.sys"))
    assert out["state"] == "failed" and out["flags"] == [] and out["detail"]


def test_a_code_from_a_sub_chain_says_it_is_subtracted_not_compared():
    flags = {f["evidence"]["code"]: f for f in run("code_x64.sys")["flags"] if f["type"] == "ioctl_code"}
    assert "subtracts it" in flags["0x222014"]["evidence"]["why"]
    assert "compares" not in flags["0x222014"]["evidence"]["why"]
    assert "compares this constant" in flags["0x222004"]["evidence"]["why"]


def test_a_cmp_after_a_sub_chain_compares_against_the_chain_plus_its_immediate():
    answers = copy.deepcopy(frozen_answers("code_x64.sys"))
    answers[f"pdfj @ {hex(HANDLER_X64)}"]["ops"] = [
        op(0x1400011e9, "mov", "0xb8,rdx,+,[8],rax,="),                               # mov rax, [rdx+0xb8]
        op(0x1400011ed, "mov", "0x18,rax,+,[4],rcx,="),                               # mov ecx, [rax+0x18]
        op(0x1400011f0, "mov", "ecx,rax,="),                                           # mov eax, ecx
        op(0x1400011f2, "sub", "2236416,eax,-=,$z,zf,:=", val=2236416, ptr=2236416),  # sub eax, 0x222000
        op(0x1400011f7, "cmp", "8,eax,==,$z,zf,:=", val=8, ptr=8),                    # cmp eax, 8
        op(0x1400011fa, "ret", "rsp,[8],rip,=,8,rsp,+="),
    ]
    flags = {f["evidence"]["code"]: f for f in run("code_x64.sys", ask=ask_from("code_x64.sys", answers))["flags"]
             if f["type"] == "ioctl_code"}
    assert flags["0x222008"]["address"] == "0x1400011f7"
    assert "0x222000" in flags


# --- DriverEntry, read or not ---------------------------------------------------------------------


def test_a_driver_entry_that_stores_no_device_control_entry_says_so():
    answers = copy.deepcopy(frozen_answers("code_x64.sys"))
    entry = answers[f"pdfj @ {hex(ENTRY)}"]
    entry["ops"] = [o for o in entry["ops"] if o["offset"] != STORE_X64]           # only Create is stored
    out = run("code_x64.sys", ask=ask_from("code_x64.sys", answers))
    assert {m["name"] for m in only(out["flags"], "driver_entry")["evidence"]["major_functions"]} == {"IRP_MJ_CREATE"}
    assert not has(out, "ioctl_dispatch")
    assert "DriverEntry stores no IRP_MJ_DEVICE_CONTROL entry this pass recognises; a loop or a helper may " \
           "fill it" in out["limits"]


def test_a_driver_entry_rizin_could_not_disassemble_is_not_read_and_not_storeless():
    out = run("code_x64.sys", ask=ask_missing(f"pdfj @ {hex(ENTRY)}"))
    f = only(out["flags"], "driver_entry")
    assert f["address"] == hex(ENTRY) and "could not be read" in f["detail"]
    assert driver_code.LIMIT_NO_STORE not in out["limits"]
    assert any(f"pdfj @ {hex(ENTRY)}" in line for line in out["limits"])


# --- calls ----------------------------------------------------------------------------------------


def op(offset, type, esil, **kw):
    return {"offset": offset, "type": type, "esil": esil, **kw}


def entry_answers(arch, ops):
    """Synthetic answers for a driver whose entry0 is `ops`, in the shapes rizin 0.9.1 gives."""
    return {"iej": [{"vaddr": ENTRY, "type": "program"}],
            "aflj": [{"offset": ENTRY, "name": "entry0", "size": 64}, {"offset": 0x140001300, "name": "fcn", "size": 4}],
            f"pdfj @ {hex(ENTRY)}": {"addr": ENTRY, "ops": ops}}


def synthetic(arch, ops):
    return driver_code.analyze(ask_from(None, entry_answers(arch, ops)), arch=arch, kind="wdm",
                               **image("code_x64.sys"))


def test_a_call_clobbers_the_caller_saved_registers():
    out = synthetic("x64", [
        op(0x1400011c0, "lea", "0x19,rip,+,rax,=", ptr=CREATE_X64),          # lea rax, Create
        op(0x1400011c7, "mov", "rax,0x70,rcx,+,=[8]"),                         # mov [rcx+0x70], rax
        op(0x1400011cb, "call", "5368714000,rip,8,rsp,-=,rsp,=[],rip,=", jump=0x140001300),
        op(0x1400011d0, "mov", "rax,0xe0,rcx,+,=[8]"),                         # mov [rcx+0xe0], rax
        op(0x1400011d7, "ret", "rsp,[8],rip,=,8,rsp,+="),
    ])
    assert not has(out, "ioctl_dispatch")
    assert [m["name"] for m in only(out["flags"], "driver_entry")["evidence"]["major_functions"]] == ["IRP_MJ_CREATE"]


@pytest.mark.parametrize("arch, ops", [
    ("x64", [op(0x1400011c0, "mov", "rcx,rbx,="),                                   # mov rbx, rcx
             op(0x1400011c3, "lea", "0x19,rip,+,r12,=", ptr=HANDLER_X64),           # lea r12, Handler
             op(0x1400011ca, "call", "5368714000,rip,8,rsp,-=,rsp,=[],rip,=", jump=0x140001300),
             op(0x1400011cf, "mov", "r12,0xe0,rbx,+,=[8]"),                         # mov [rbx+0xe0], r12
             op(0x1400011d6, "ret", "rsp,[8],rip,=,8,rsp,+=")]),
    ("arm64", [op(0x1400011c0, "mov", "x0,x19,="),                                  # mov x19, x0
               op(0x1400011c4, "lea", "5368713712,x20,=", ptr=HANDLER_X64),         # adr x20, Handler
               op(0x1400011c8, "call", "pc,lr,=,5368714000,pc,=", jump=0x140001300),   # bl
               op(0x1400011cc, "store", "x20,224,x19,+,DUP,tmp,=,=[8]"),            # str x20, [x19, 0xe0]
               op(0x1400011d0, "ret", "lr,pc,=")]),
])
def test_a_callee_saved_register_survives_a_call(arch, ops):
    out = synthetic(arch, ops)
    assert only(out["flags"], "ioctl_dispatch")["address"] == hex(HANDLER_X64)


@pytest.mark.skipif(not shutil.which("rizin"), reason="rizin is not installed here")
def test_the_frozen_answers_are_still_what_rizin_says():
    assert live_answers("code_x64.sys") == {cmd: reads(a) for cmd, a in frozen_answers("code_x64.sys").items()}


# --- what counts as a control code ----------------------------------------------------------------
#
# A constant is an IOCTL code only where it is compared with the request's control code: the register that
# holds Parameters.DeviceIoControl.IoControlCode, the dword at +0x18 of the IRP's current stack location, which
# is the pointer at +0xB8 of the IRP the handler gets as its second argument (rdx, x1).

HANDLER = 0x140001300
IRP_LOADS = [op(HANDLER, "mov", "0xb8,rdx,+,[8],rax,="),                    # mov rax, [rdx+0xb8]
             op(HANDLER + 7, "mov", "0x18,rax,+,[4],rcx,=")]                # mov ecx, [rax+0x18]


def handler_answers(handler_ops, extra=None):
    """A DriverEntry that stores HANDLER into MajorFunction[IRP_MJ_DEVICE_CONTROL], and HANDLER's `ops`."""
    answers = {"iej": [{"vaddr": ENTRY, "type": "program"}],
               "aflj": [{"offset": ENTRY, "name": "entry0", "size": 16},
                        {"offset": HANDLER, "name": "fcn.handler", "size": 64},
                        {"offset": 0x140001400, "name": "fcn.helper", "size": 16}],
               f"pdfj @ {hex(ENTRY)}": {"addr": ENTRY, "ops": [
                   op(ENTRY, "lea", "0x139,rip,+,rax,=", ptr=HANDLER),
                   op(ENTRY + 7, "mov", "rax,0xe0,rcx,+,=[8]"),
                   op(ENTRY + 14, "ret", "rsp,[8],rip,=,8,rsp,+=")]},
               f"pdfj @ {hex(HANDLER)}": {"addr": HANDLER, "ops": handler_ops}}
    answers.update(extra or {})
    return answers


def run_handler(handler_ops, extra=None):
    return driver_code.analyze(ask_from(None, handler_answers(handler_ops, extra)), arch="x64", kind="wdm",
                               **image("code_x64.sys"))


def cmp(offset, reg, value):
    return op(offset, "cmp", f"{value},{reg},==,$z,zf,:=", val=value)


def test_an_ntstatus_compare_is_no_ioctl_code():
    out = run_handler(IRP_LOADS + [
        op(HANDLER + 10, "call", "5368714240,rip,8,rsp,-=,rsp,=[],rip,=", jump=0x140001400),
        cmp(HANDLER + 15, "eax", 0xC0000023),                                  # cmp eax, STATUS_BUFFER_TOO_SMALL
        op(HANDLER + 20, "ret", "rsp,[8],rip,=,8,rsp,+=")],
        {f"pdfj @ {hex(0x140001400)}": {"addr": 0x140001400, "ops": [op(0x140001400, "ret", "rsp,[8],rip,=")]}})
    assert not has(out, "ioctl_code")
    assert any("not compared with the traced control code" in line for line in out["limits"])


def test_a_compare_of_the_traced_control_code_is_one():
    out = run_handler(IRP_LOADS + [cmp(HANDLER + 10, "ecx", 0x22200F),
                                   op(HANDLER + 16, "ret", "rsp,[8],rip,=,8,rsp,+=")])
    f = only(out["flags"], "ioctl_code")
    assert f["evidence"]["code"] == "0x22200f" and f["severity"] == "high"
    assert "needs_corroboration" not in f
    assert "IoControlCode" in f["evidence"]["why"]


def test_a_compare_without_the_irp_loads_is_not_read_as_an_ioctl_and_says_so():
    out = run_handler([cmp(HANDLER, "ecx", 0x22200F), op(HANDLER + 6, "ret", "rsp,[8],rip,=,8,rsp,+=")])
    assert not has(out, "ioctl_code")
    assert any("control code was not traced" in line for line in out["limits"])


def test_a_sub_chain_starts_only_on_the_traced_control_code():
    out = run_handler(IRP_LOADS + [
        op(HANDLER + 10, "const", "0x140002000,rax,="),                         # mov rax, <something>
        op(HANDLER + 17, "sub", "2236432,eax,-=", val=2236432),                 # sub eax, 0x222010
        op(HANDLER + 22, "ret", "rsp,[8],rip,=,8,rsp,+=")])
    assert not has(out, "ioctl_code")
    out = run_handler(IRP_LOADS + [
        op(HANDLER + 10, "mov", "ecx,rax,="),
        op(HANDLER + 12, "sub", "2236432,eax,-=", val=2236432),
        op(HANDLER + 17, "ret", "rsp,[8],rip,=,8,rsp,+=")])
    assert codes_of(out) == {"0x222010"}


def test_a_code_read_in_a_callee_needs_corroboration():
    flags = {f["evidence"]["code"]: f for f in run("code_x64.sys")["flags"] if f["type"] == "ioctl_code"}
    assert flags["0x226003"]["needs_corroboration"] is True
    assert flags["0x222004"].get("needs_corroboration") is None


def test_the_why_says_what_was_traced():
    flags = {f["evidence"]["code"]: f for f in run("code_x64.sys")["flags"] if f["type"] == "ioctl_code"}
    for f in flags.values():
        assert "a DeviceIoControl code the driver answers" not in f["evidence"]["why"]


def test_the_arm64_handler_traces_the_control_code_from_x1():
    code = only(run("code_arm64.sys")["flags"], "ioctl_code")
    assert code["evidence"]["code"] == "0x222004" and "IoControlCode" in code["evidence"]["why"]


def test_a_handler_comparing_thousands_of_codes_keeps_256_findings_and_says_how_many_it_left_out():
    ops = list(IRP_LOADS)
    for n in range(300):
        ops.append(cmp(HANDLER + 10 + 6 * n, "ecx", 0x220000 | (n << 2)))
    ops.append(op(HANDLER + 10 + 6 * 300, "ret", "rsp,[8],rip,=,8,rsp,+="))
    out = run_handler(ops)
    assert len(out["flags"]) == 256
    assert any("further findings were left out" in line for line in out["limits"])
