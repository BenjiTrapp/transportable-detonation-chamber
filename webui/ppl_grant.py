"""The PPL contract: the place an artifact would go, and the way a scanner would be raised.

MakeMePPL grants Protected Process Light to a process, which is what it takes to look inside
a protected one - the memory, the modules, a dump of `MsMpEng.exe`. This module is the whole
TDC side of that, built against the artifact's contract, and on an arm64 box it will stay a
contract:

  * MakeMePPL's own README requires a **Windows x64 test VM**, names Windows 11 24H2/25H2 as
    its tested target, and ships **no release** - it has to be built, with VS2022 and the WDK.
  * A kernel driver has **no compatibility mode** on arm64: Microsoft's own words are that
    kernel drivers must be built as native Arm64. The x64 emulation of Windows on ARM covers
    user mode only, so an x64 `MakeMePPL.sys` never loads on this box.
  * The `PS_PROTECTION` offset MakeMePPL writes comes from a table per NT build that is x64.
    Deriving an arm64 one would be a fork of that project, which the workbench design names
    an anti-goal - and a wrong offset writes into a field nobody chose.

So `artifact_state` answers an arm64 box with `unsupported_arch` **and the reason**, not with
"not supported": a reader who knows why can decide what to do about it (the design's third
way: an emulated x64 workbench VM, where the upstream artifact works as shipped).

Everything here is pure: the caller brings what it read, this decides. The grant is returned
as data, so the order - suspended, set, verify, resume, and clear whatever happens - is
testable without a driver.
"""

import json
import os

import syscall_scan

# The three files `install-makemeppl.ps1` expects, in the order a reader checks them.
ARTIFACT_FILES = ("MakeMePPL.sys", "PplCtl.exe", "ppl_test.cer")
ARTIFACT_ROOT = os.path.join("prebuilt", "makemeppl")
# PsProtectedSignerAntimalware-Light: what a scanner is raised to, and the only value that counts.
PROTECTION_ANTIMALWARE = 0x31

UPSTREAM_X64_ONLY = ("MakeMePPL is x64-only upstream (its README requires a Windows x64 test VM) and ships no "
                     "release, so there is no arm64 artifact to install; a kernel driver has no compatibility "
                     "mode on arm64, where Microsoft requires every driver to be built as native Arm64")
_NO_ARCH = ("the architecture of this box could not be read, and an artifact is per architecture: "
            + UPSTREAM_X64_ONLY)

STATES = ("ready", "incomplete", "absent", "unsupported_arch")


def artifact_state(arch, present, loaded, build, supported_builds=None):
    """What this box has of the MakeMePPL artifact, and what that means.

    `present` is `{file name: whether it is there}`, `loaded` whether the driver is in the
    kernel (**None** where nobody could read it, which is not `False`), `build` the NT build
    this box runs, `supported_builds` the ones the artifact knows, where that is known.
    """
    files = [{"name": name, "present": bool(present.get(name)) if isinstance(present, dict) else False}
             for name in ARTIFACT_FILES]
    complete = all(entry["present"] for entry in files)
    directory = os.path.join(ARTIFACT_ROOT, arch if isinstance(arch, str) and arch.strip() else "<arch>")
    answer = {"arch": arch, "dir": directory, "files": files, "complete": False, "loaded": loaded,
              "build": build, "build_supported": None, "state": "unsupported_arch", "reason": ""}

    if not isinstance(arch, str) or not arch.strip():
        answer["reason"] = _NO_ARCH
        return answer
    if arch.strip().lower() != "x64":
        answer["reason"] = UPSTREAM_X64_ONLY
        return answer

    answer["complete"] = complete
    answer["build_supported"] = _build_supported(build, supported_builds)
    if not complete:
        missing = [entry["name"] for entry in files if not entry["present"]]
        answer["state"] = "absent" if len(missing) == len(files) else "incomplete"
        answer["reason"] = (f"{', '.join(missing)} {'is' if len(missing) == 1 else 'are'} missing from "
                            f"{directory}: the artifact is built on a Windows x64 host with VS2022 and the WDK "
                            "(upstream's own Build.ps1, New-TestCert.ps1 and Sign-Driver.ps1) and copied there")
        return answer

    answer["state"] = "ready"
    answer["reason"] = _ready_reason(directory, loaded, build, answer["build_supported"])
    return answer


def _ready_reason(directory, loaded, build, supported):
    parts = [f"the artifact is in {directory}"]
    if loaded is None:
        parts.append("whether the driver is loaded could not be read, which is not the same as not loaded")
    else:
        parts.append("the driver is loaded" if loaded else "the driver is not loaded")
    if supported is False:
        parts.append(f"this box runs build {build}, which the artifact does not know: it answers "
                     "STATUS_NOT_SUPPORTED rather than writing at a guessed offset")
    elif supported is None and build:
        parts.append(f"whether build {build} is one the artifact knows was not read")
    return "; ".join(parts)


def _build_supported(build, supported_builds):
    if not isinstance(build, str) or not build.strip() or not supported_builds:
        return None
    return build.strip() in {str(entry).strip() for entry in supported_builds}


def grant_steps(pid):
    """The grant as data: suspended, set, verify, resume - and clear, whatever happened.

    The name filter of MakeMePPL is deliberately unused: it grants about 100 ms after the
    process is created, through a thread of the driver, and loses the race against the first
    `OpenProcess` of the tool being raised. So the process is started suspended, raised,
    checked, and only then resumed.
    """
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        raise ValueError(f"{pid!r} is not a pid")
    return (
        {"step": "set", "command": f"PplCtl.exe set --pid {pid} --signer am", "expect": None, "always": False},
        {"step": "query", "command": f"PplCtl.exe query --pid {pid}", "expect": hex(PROTECTION_ANTIMALWARE),
         "always": False},
        {"step": "resume", "command": None, "expect": None, "always": False},
        {"step": "clear", "command": f"PplCtl.exe clear --pid {pid}", "expect": None, "always": True},
    )


def verify_protection(answer):
    """Whether `answer` confirms `0x31`. Anything else is False - "looks fine" is not a check."""
    if not isinstance(answer, str):
        return False
    wanted = f"{PROTECTION_ANTIMALWARE:02x}"
    for token in answer.lower().replace("(", " ").replace(")", " ").split():
        token = token.strip(":,;")
        if token.startswith("0x") and token[2:] == wanted:
            return True
    return False


class HelperReader(syscall_scan.ProcessReader):
    """A `ProcessReader` that asks a short-lived, raised helper process instead of reading itself.

    The web UI never becomes PPL: a Flask process on PPL would shut itself off from every
    debugger and from its own tooling. The helper is started suspended, raised to
    PPL-Antimalware, resumed, asked one question, and cleared - and it answers JSON.

    `run(args) -> str` is the seam: the caller brings the way a helper is started, a test
    brings a function. Anything unusable is None, for every method: a reader that cannot look
    says so, and never returns an empty list that reads as "nothing there".
    """

    def __init__(self, run):
        self._run = run

    def _ask(self, *args):
        try:
            answer = self._run(list(args))
        except Exception:
            return None
        if not isinstance(answer, str) or not answer.strip():
            return None
        try:
            parsed = json.loads(answer)
        except ValueError:
            return None
        return parsed if isinstance(parsed, dict) else None

    def view(self):
        answer = self._ask("view")
        value = answer.get("view") if answer else None
        return value if isinstance(value, str) and value.strip() else None

    def build(self):
        answer = self._ask("build")
        value = answer.get("build") if answer else None
        return value if isinstance(value, str) and value.strip() else None

    def modules(self):
        answer = self._ask("modules")
        value = answer.get("modules") if answer else None
        return value if isinstance(value, list) else None

    def modules_whole(self):
        """The module list only where the helper says it left none out."""
        answer = self._ask("modules")
        if not answer or answer.get("complete") is not True:
            return None
        value = answer.get("modules")
        return value if isinstance(value, list) else None

    def read(self, addr, size):
        """Exactly `size` bytes, or None: a short read is not an answer to what was asked."""
        answer = self._ask("read", str(addr), str(size))
        value = answer.get("read") if answer else None
        if not isinstance(value, str):
            return None
        try:
            data = bytes.fromhex(value)
        except ValueError:
            return None
        return data if len(data) == size else None

    def region(self, addr):
        """The region around `addr` as the seam declares it: a `syscall_scan.Region`.

        The seam is a NamedTuple of **integers** (`state`, `type`, `protect` are the values
        VirtualQueryEx answers with), and the inherited `owner_of` reads those attributes. A
        dict of words here would raise on the first call and make every address ownerless -
        "nobody owns this" where in fact every region is an image, which is the one answer
        this project must never give by accident.
        """
        answer = self._ask("region", str(addr))
        value = answer.get("region") if answer else None
        if not isinstance(value, dict):
            return None
        state, kind = _as_int(value.get("state")), _as_int(value.get("type"))
        if state is None or kind is None:
            return None
        path = value.get("path")
        return syscall_scan.Region(state=state, type=kind,
                                   path=path if isinstance(path, str) and path else None,
                                   base=_as_int(value.get("base")) or 0,
                                   size=_as_int(value.get("size")) or 0,
                                   protect=_as_int(value.get("protect")) or 0)


def _as_int(value):
    """An integer out of what a helper wrote: a number, or a hex or decimal string. None otherwise.

    A helper's JSON carries what Windows answered; a value this cannot read is not guessed at.
    """
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip():
        text = value.strip()
        try:
            return int(text, 16) if text.lower().startswith("0x") else int(text, 10)
        except ValueError:
            return None
    return None
