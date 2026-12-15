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
import threading
import time

import ppl_kd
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


class GrantRefused(Exception):
    """A grant that was not made, with the reason. Nothing was written when this is raised."""


class KdGrant:
    """PPL-Antimalware for TDC's own helper through the local kernel debugger: one byte, and back.

    `ask(command) -> str` hangs on an open kd session (`KdSessions.ask_fixed`); a test brings a
    function. Every rule that keeps this write to the one byte it is for is checked here, before
    `eb` is built, and a failed check raises `GrantRefused` with nothing written:

      * the offset of `Protection` comes from the kernel's own PDB (`dt`), and at that offset the
        System process holds 0x72 - otherwise the offset is not this kernel's;
      * the process is the one asked for, by PID and image, and is still the same EPROCESS right
        before the write (a PID that changed hands in between is not written to);
      * it is not protected already (a byte other than 0x00 is left alone);
      * the write took: read back, the byte is 0x31.

    `clear` writes back the byte read before the grant, to the same EPROCESS only. A helper that is
    gone, or a PID that now names another process, has nothing left to clear: True, nothing written.
    """

    def __init__(self, ask):
        self._ask = ask
        self._offset = None

    def _text(self, command):
        answer = self._ask(command)
        return answer if isinstance(answer, str) else ""

    def offset(self):
        if self._offset is not None:
            return self._offset
        offset = ppl_kd.protection_offset(self._text(ppl_kd.OFFSET_COMMAND))
        if offset is None:
            raise GrantRefused("the offset of EPROCESS.Protection could not be read: are the kernel's symbols loaded?")
        system = ppl_kd.eprocess_of(self._text(ppl_kd.process_command(ppl_kd.SYSTEM_PID)), ppl_kd.SYSTEM_PID)
        if system is None:
            raise GrantRefused("offset check failed: the System process was not found")
        found = ppl_kd.byte_at(self._text(ppl_kd.byte_command(system + offset)), system + offset)
        if found != ppl_kd.SYSTEM_PROTECTION:
            raise GrantRefused(f"offset check failed: the System process holds {found!r} at +{offset:#x}, "
                               f"not {ppl_kd.SYSTEM_PROTECTION:#04x}")
        self._offset = offset
        return offset

    def _eprocess(self, pid, image):
        answer = self._text(ppl_kd.process_command(pid))
        eprocess = ppl_kd.eprocess_of(answer, pid)
        if eprocess is None:
            return None
        found = ppl_kd.image_of(answer)
        if not isinstance(found, str) or found.casefold() != str(image).casefold():
            return None
        return eprocess

    def _byte(self, addr):
        return ppl_kd.byte_at(self._text(ppl_kd.byte_command(addr)), addr)

    def grant(self, pid, image):
        offset = self.offset()
        eprocess = self._eprocess(pid, image)
        if eprocess is None:
            raise GrantRefused(f"process {pid} is not {image}")
        target = eprocess + offset
        original = self._byte(target)
        if original is None:
            raise GrantRefused(f"the protection byte of process {pid} could not be read")
        if original != 0:
            raise GrantRefused(f"process {pid} is already protected ({original:#04x})")
        if self._eprocess(pid, image) != eprocess:
            raise GrantRefused(f"process {pid} changed between the check and the write")
        self._text(ppl_kd.write_command(target, ppl_kd.PROTECTION_PPL_AM, original=original))
        if self._byte(target) != ppl_kd.PROTECTION_PPL_AM:
            # whatever the byte is now, it goes back: a process left raised cannot be ended by TDC
            self._text(ppl_kd.write_command(target, original, original=original))
            raise GrantRefused(f"the write to process {pid} did not take; the original byte was written back")
        return {"pid": pid, "eprocess": eprocess, "offset": offset, "original": original}

    def clear(self, token, image="python.exe"):
        pid, eprocess = token["pid"], token["eprocess"]
        target = eprocess + token["offset"]
        if self._eprocess(pid, image) != eprocess:
            return True
        self._text(ppl_kd.write_command(target, token["original"], original=token["original"]))
        return self._byte(target) == token["original"]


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


SESSION_LIMIT = 300
HELPER_IMAGE = "python.exe"


class GrantSession:
    """One inside session: one helper, raised once, asked everything, cleared at the end.

    `grant` is a `KdGrant` (or what grants through the MakeMePPL artifact), `start_helper(target)` starts
    `ppl_helper.py` for the protected process `target`, suspended, and returns an object with `pid`,
    `write_line(text)`, `read_line() -> str`, `resume()` and `kill()`. The session writes its grant to
    `store_path` while it is open, so a web UI that dies with a helper raised can clear it at the next
    start (`clear_left_open`).

    The order is the point. `open`: start (suspended), grant, write the file, resume - a refused grant ends
    the helper without it ever running. `close`: clear first, then end the helper. A process that is still
    PPL cannot be ended by TDC, so a failed clear leaves the helper and the file for the start-up clear,
    rather than calling a raised process ended. After `limit` seconds the reader answers nothing more.
    """

    def __init__(self, target_pid, grant, start_helper, store_path, now=time.time, limit=SESSION_LIMIT,
                 image=HELPER_IMAGE):
        self.target = target_pid
        self._grant, self._start, self._path = grant, start_helper, store_path
        self._now, self.limit, self._image = now, limit, image
        self._helper = self._token = None
        self.started_at = None
        self._lock = threading.Lock()

    def open(self):
        helper = self._start(self.target)
        try:
            token = self._grant.grant(helper.pid, self._image)
        except BaseException:
            helper.kill()
            raise
        self._helper, self._token, self.started_at = helper, token, self._now()
        _write_json(self._path, {"target": self.target, "helper": helper.pid, "started_at": self.started_at,
                                 "token": token})
        helper.resume()
        return {"helper": helper.pid, "expires_at": self.started_at + self.limit}

    def expired(self):
        return self.started_at is not None and self._now() - self.started_at >= self.limit

    def busy(self):
        """Whether the helper is answering a question now (a dump of a protected process takes minutes)."""
        return self._lock.locked()

    def _ask(self, line):
        if self._helper is None or self.expired():
            raise RuntimeError("the inside session is closed or has expired")
        with self._lock:
            self._helper.write_line(line)
            return self._helper.read_line()

    def reader(self):
        return HelperReader(lambda args: self._ask(" ".join(str(a) for a in args)))

    def dump(self, path):
        answer = json.loads(self._ask(f"dump {path}"))
        if "dump" not in answer:
            raise RuntimeError(answer.get("error") or "the helper wrote no dump")
        return answer["dump"]

    def close(self):
        """True when nothing of the session is left raised. Idempotent."""
        if self._helper is None:
            return True
        try:
            cleared = bool(self._grant.clear(self._token, self._image))
        except Exception:
            cleared = False
        if not cleared:
            return False
        try:
            self._helper.kill()
        finally:
            self._helper = self._token = None
            _remove(self._path)
        return True


def clear_left_open(store_path, grant, end, image=HELPER_IMAGE):
    """At the web UI's start: clear the grant of a session that was never closed, then end its helper.

    None when there is no such session, True when it was cleared and ended, False when the clear failed -
    then the file stays, and so does the helper, because a raised process cannot be ended by TDC."""
    try:
        with open(store_path, "r", encoding="utf-8") as handle:
            kept = json.load(handle)
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        _remove(store_path)
        return None
    try:
        cleared = bool(grant.clear(kept["token"], image))
    except Exception:
        cleared = False
    if not cleared:
        return False
    try:
        end(kept["helper"])
    except Exception:
        pass
    _remove(store_path)
    return True


def grant_route(artifact, posture, spike):
    """`{via, ready, reason}`: how PPL would be granted on this box, and whether it can be now.

    A complete MakeMePPL artifact comes first (a driver call per grant). Without one, the local kernel
    debugger: only after `make ppl-spike` measured on this box that it carries (verdict B). Either way only
    in the workbench posture - the detonation posture never grants."""
    workbench = isinstance(posture, dict) and posture.get("stance") == "workbench"
    no_posture = ("the box is not in the workbench posture (set-workbench-mode.ps1 -On), and the detonation "
                  "posture never grants PPL")
    if isinstance(artifact, dict) and artifact.get("state") == "ready":
        return {"via": "makemeppl", "ready": workbench, "reason": None if workbench else no_posture}
    verdict = spike.get("verdict") if isinstance(spike, dict) else None
    if not workbench:
        reason = no_posture
    elif verdict is None:
        reason = ("whether a grant through the local kernel debugger carries on this box has not been measured: "
                  "make ppl-spike")
    elif verdict != "B":
        reason = (f"the spike said {verdict} (C:\\tools\\kd\\ppl-spike.json): a grant through the local kernel "
                  "debugger does not carry on this box")
    else:
        reason = None
    return {"via": "kd", "ready": reason is None, "reason": reason}


def _write_json(path, value):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(value, handle)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)


def _remove(path):
    try:
        os.remove(path)
    except OSError:
        pass
