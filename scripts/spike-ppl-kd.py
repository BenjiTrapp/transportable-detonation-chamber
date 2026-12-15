#!/usr/bin/env python3
"""The PPL spike: whether a grant through the local kernel debugger carries on this box.

Run in the VM, as Administrator, in the workbench posture (Secure Boot off, `bcdedit /debug on`,
the kernel's symbols in the store), with the web UI's own Python:

    C:\\DetonationChamberUI\\venv\\Scripts\\python.exe C:\\tdc\\scripts\\spike-ppl-kd.py

`make ppl-spike` on the host does exactly that. The spike measures, and stops at the first no:

  1 kd_works             `kd -kl` opens and answers
  2 offset_from_pdb      `dt nt!_EPROCESS Protection` names the offset (symbols loaded)
  3 offset_check         the System process holds 0x72 at that offset (nothing is written before)
  4 write_test_process   notepad.exe, started suspended by the spike, is raised to 0x31, and an
                         unprotected process (this one) can no longer open it for reading
  5 read_msmpeng         TDC's helper, started suspended and raised, reads ntdll.dll inside
                         MsMpEng.exe - the case the inside view exists for
  6 restored_and_stable  every grant was cleared, and the box still answers 10 minutes later

Before the six, the posture: Secure Boot off and kernel debugging on for this boot, read from the web UI's
/api/posture. Without both the spike stops with `incomplete` and does not start kd.

The verdict: `B` when all six passed (the inside view goes through kd), `A` when kd does not answer
or the write does not take (the MakeMePPL fork is next), `stop` when the byte is set and MsMpEng
still cannot be read (no driver would change that), `incomplete` when the posture is not the one
needed or steps 2 or 3 fail (switch the posture, or load the symbols with `make symbols`, and run it
again). Every grant is cleared in `finally`, and both
processes the spike started are ended. Nothing else is written.

The result goes to C:\\tools\\kd\\ppl-spike.json and to stdout.
"""

import json
import os
import subprocess
import sys
import time

WEBUI = os.environ.get("TDC_WEBUI_DIR", r"C:\DetonationChamberUI")
if WEBUI not in sys.path:
    sys.path.insert(0, WEBUI)

import ppl_grant  # noqa: E402

STEPS = ("kd_works", "offset_from_pdb", "offset_check", "write_test_process", "read_msmpeng",
         "restored_and_stable")
RESULT = r"C:\tools\kd\ppl-spike.json"
STABLE_SECONDS = 600


POSTURE_STEP = ("Secure Boot has to be off and kernel debugging on for this boot: in UTM the TPM 2.0 device off, "
                "then set-workbench-mode.ps1 -On -Reboot in the guest; the spike measured nothing")


def spike(open_kd, start, can_open, ask_helper, msmpeng_pid, still_alive, sleep=time.sleep, posture=None,
          on_step=None):
    """The six steps and the verdict, with every effect on the box behind a parameter.

    `open_kd() -> grant` (a `ppl_grant.KdGrant` on an open session, which also has `raw_offset()`);
    `start(kind, target=None) -> process` with `pid`, `image`, `resume()`, `kill()`, started
    suspended (`kind` is "test" for notepad or "helper" for TDC's helper of `target`);
    `can_open(pid) -> bool`: whether this unprotected process can open `pid` for reading;
    `ask_helper(process, line) -> dict`; `msmpeng_pid() -> int`; `still_alive() -> bool`;
    `posture() -> {secure_boot, kernel_debug}` as /api/posture reads them; `on_step(result)` gets the result
    so far after every step, so a box that stops in the middle (measured: the workbench posture of the UTM box
    stopped 5 to 8 minutes after boot) still leaves what was measured.

    The posture comes first: with Secure Boot on or kernel debugging off, kd refuses whatever TDC does,
    and a verdict taken then is a verdict about the posture (measured on 2026-12-15, it said A). Only
    `False` and `True` count - a posture nobody could read is not the one needed."""
    steps, grants, started = [], [], []

    def step(name, ok, detail=""):
        steps.append({"name": name, "ok": bool(ok), "detail": str(detail)})
        if on_step is not None:
            try:
                on_step({"steps": list(steps), "verdict": None})
            except Exception:
                pass
        return ok

    def result(verdict):
        return {"steps": steps, "verdict": verdict}

    try:
        held = posture() if posture is not None else {}
    except Exception as exc:
        held, why = {}, exc
    else:
        why = None
    held = held if isinstance(held, dict) else {}
    if held.get("secure_boot") is not False or held.get("kernel_debug") is not True:
        step("posture", False, f"secure_boot={held.get('secure_boot')!r}, kernel_debug={held.get('kernel_debug')!r}"
                               + (f" ({why})" if why else "") + ". " + POSTURE_STEP)
        return result("incomplete")
    step("posture", True, "Secure Boot off, kernel debugging on")

    try:
        grant = open_kd()
    except Exception as exc:
        step("kd_works", False, exc)
        return result("A")
    step("kd_works", True, "kd -kl answered")

    try:
        raw = grant.raw_offset()
    except Exception as exc:
        raw = None
        why = exc
    else:
        why = "dt nt!_EPROCESS Protection named no offset"
    if raw is None:
        step("offset_from_pdb", False, why)
        return result("incomplete")
    step("offset_from_pdb", True, f"+{raw:#x}")
    try:
        offset = grant.offset()
    except ppl_grant.GrantRefused as exc:
        step("offset_check", False, exc)
        return result("incomplete")
    step("offset_check", True, f"System holds 0x72 at +{offset:#x}")

    verdict = "B"
    try:
        test = start("test")
        started.append(test)
        try:
            token = grant.grant(test.pid, test.image)
            grants.append(token)
        except ppl_grant.GrantRefused as exc:
            step("write_test_process", False, exc)
            return result("A")
        if can_open(test.pid):
            step("write_test_process", False, "the byte reads 0x31, but an unprotected process still opens it")
            return result("A")
        step("write_test_process", True, f"notepad {test.pid} raised to 0x31 and closed to unprotected readers")

        target = msmpeng_pid()
        helper = start("helper", target)
        started.append(helper)
        try:
            grants.append(grant.grant(helper.pid, helper.image))
            helper.resume()
            modules = ask_helper(helper, "modules")
            ntdll = next((m for m in (modules.get("modules") or []) if str(m.get("name")).lower() == "ntdll.dll"),
                         None)
            if ntdll is None:
                raise RuntimeError(f"no module list of MsMpEng {target}: {modules.get('error', modules)}")
            read = ask_helper(helper, f"read {ntdll['base']} 16")
            if "read" not in read:
                raise RuntimeError(f"ntdll.dll in MsMpEng {target} could not be read: {read.get('error', read)}")
            step("read_msmpeng", True, f"read 16 bytes of ntdll.dll at {int(ntdll['base']):#x} in MsMpEng {target}")
        except Exception as exc:
            step("read_msmpeng", False, exc)
            verdict = "stop"
    finally:
        cleared = True
        for token in reversed(grants):
            try:
                cleared = grant.clear(token) and cleared
            except Exception:
                cleared = False
        for process in started:
            try:
                process.kill()
            except Exception:
                pass
    if verdict != "B":
        return result(verdict)
    sleep(STABLE_SECONDS)
    alive = still_alive()
    step("restored_and_stable", cleared and alive,
         f"grants cleared: {cleared}, the box answers {STABLE_SECONDS} s later: {alive}")
    return result("B" if cleared and alive else "stop")


# --- the box: everything below runs only in the VM ------------------------------------------------

class _Process:
    """A process started suspended, with pipes, ended in `kill`."""

    CREATE_SUSPENDED = 0x00000004

    def __init__(self, args, image, env=None):
        self.image = image
        self.popen = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                                      creationflags=self.CREATE_SUSPENDED, env=env)
        self.pid = self.popen.pid

    def resume(self):
        import ctypes
        ntdll = ctypes.WinDLL("ntdll")
        ntdll.NtResumeProcess.argtypes = [ctypes.c_void_p]
        status = ntdll.NtResumeProcess(ctypes.c_void_p(int(self.popen._handle)))
        if status != 0:
            raise OSError(f"NtResumeProcess failed: {status:#x}")

    def kill(self):
        if self.popen.poll() is None:
            self.popen.kill()
            self.popen.wait(timeout=10)


def _start(kind, target=None):
    if kind == "test":
        return _Process([r"C:\Windows\System32\notepad.exe"], "notepad.exe")
    # the base interpreter, not the venv's launcher: the launcher would start the real
    # python.exe as a child the grant never reaches
    python = getattr(sys, "_base_executable", None) or sys.executable
    env = dict(os.environ, PYTHONPATH=WEBUI)
    import binary_graph
    arch = binary_graph.host_arch()
    build = sys.getwindowsversion().build
    return _Process([python, os.path.join(WEBUI, "ppl_helper.py"), "--pid", str(target), "--view", arch,
                     "--build", str(build)], os.path.basename(python), env)


def _ask_helper(process, line):
    process.popen.stdin.write(line + "\n")
    process.popen.stdin.flush()
    answer = process.popen.stdout.readline()
    return json.loads(answer) if answer.strip() else {"error": "the helper gave no answer"}


def _can_open(pid):
    import ctypes
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.restype = ctypes.c_void_p
    handle = kernel32.OpenProcess(0x0010, False, int(pid))      # PROCESS_VM_READ
    if handle:
        kernel32.CloseHandle(ctypes.c_void_p(handle))
        return True
    return False


def _posture():
    """What the web UI on this box reads of its posture (/api/posture): the same reading the page shows."""
    import urllib.request
    with urllib.request.urlopen("http://127.0.0.1:9000/api/posture", timeout=30) as answer:
        return json.load(answer)


def _msmpeng_pid():
    out = subprocess.run(["tasklist", "/FI", "IMAGENAME eq MsMpEng.exe", "/FO", "CSV", "/NH"],
                         capture_output=True, text=True).stdout
    for line in out.splitlines():
        parts = [p.strip('"') for p in line.split('","')]
        if len(parts) > 1 and parts[0].lower() == "msmpeng.exe":
            return int(parts[1])
    raise RuntimeError("MsMpEng.exe is not running")


def _keep(result):
    """The result so far, on disk at once (written beside it, then put in its place)."""
    os.makedirs(os.path.dirname(RESULT), exist_ok=True)
    with open(RESULT + ".tmp", "w", encoding="utf-8") as handle:
        json.dump(dict(result, partial=True, measured_at=time.strftime("%Y-%m-%dT%H:%M:%S%z")), handle, indent=2)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(RESULT + ".tmp", RESULT)


class _Grant(ppl_grant.KdGrant):
    def raw_offset(self):
        import ppl_kd
        return ppl_kd.protection_offset(self._text(ppl_kd.OFFSET_COMMAND))


def main():
    import binary_graph
    import kd_session
    sessions = None
    sid = {}

    def open_kd():
        nonlocal sessions
        stores = (r"C:\vagrant\prebuilt\symbols", r"C:\tdc\prebuilt\symbols", r"C:\tools\kd\symbols")
        store = next((d for d in stores if os.path.isfile(os.path.join(d, "store.json"))), None)
        sessions = kd_session.KdSessions(exe=kd_session.default_exe(binary_graph.host_arch()), symbol_path=store)
        sid["id"] = sessions.open()["session"]
        return _Grant(lambda command: sessions.ask_fixed(sid["id"], command))

    def still_alive():
        # a fresh session: the one of the steps may have been ended by kd in the ten minutes
        try:
            sessions.close_all()
            return open_kd().raw_offset() is not None
        except Exception:
            return False

    try:
        result = spike(open_kd, _start, _can_open, _ask_helper, _msmpeng_pid, still_alive, posture=_posture,
                       on_step=_keep)
    finally:
        if sessions is not None:
            sessions.close_all()
    result["build"] = sys.getwindowsversion().build
    result["measured_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    os.makedirs(os.path.dirname(RESULT), exist_ok=True)
    with open(RESULT, "w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=2)
    print(json.dumps(result, indent=2))
    return 0 if result["verdict"] in ("A", "B", "stop") else 1


if __name__ == "__main__":
    sys.exit(main())
