"""The PPL spike: whether a grant through the local kernel debugger carries on this box.

What these tests hold the spike to:

  * a verdict the measurements do not carry. `B` only when all six steps passed; `A` when kd
    does not answer or the write does not take; `stop` when the byte is set and the protected
    process still cannot be read; `incomplete` when the symbols are missing.
  * a grant left behind. Every grant is cleared in `finally`, also when a step raises.
  * a spike nobody can run. `make ppl-spike` reaches it through deploy-utm.py.
"""

import importlib.util
import os
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC = importlib.util.spec_from_file_location("spike_ppl_kd", os.path.join(ROOT, "scripts", "spike-ppl-kd.py"))
spike_ppl_kd = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(spike_ppl_kd)


class Proc:
    def __init__(self, pid, image):
        self.pid, self.image = pid, image
        self.resumed = self.killed = False

    def resume(self):
        self.resumed = True

    def kill(self):
        self.killed = True


class FakeGrant:
    def __init__(self, offset=0x5fa, offset_error=None, write_takes=True, grant_error=None):
        self._offset, self.offset_error, self.write_takes, self.grant_error = offset, offset_error, write_takes, grant_error
        self.granted, self.cleared = [], []

    def raw_offset(self):
        return self._offset

    def offset(self):
        if self.offset_error:
            raise spike_ppl_kd.ppl_grant.GrantRefused(self.offset_error)
        return self._offset

    def grant(self, pid, image):
        if self.grant_error:
            raise self.grant_error
        if not self.write_takes:
            raise spike_ppl_kd.ppl_grant.GrantRefused("the write did not take")
        self.granted.append(pid)
        return {"pid": pid, "eprocess": 0x1000, "offset": self._offset, "original": 0}

    def clear(self, token, image="python.exe"):
        self.cleared.append(token["pid"])
        return True


WORKBENCH = {"secure_boot": False, "kernel_debug": True}


def run(grant=None, kd_ok=True, can_open=lambda pid: False, helper_answers=None, alive=True, posture=WORKBENCH):
    grant = grant or FakeGrant()
    procs, opened = [], []

    def open_kd():
        opened.append(True)
        if not kd_ok:
            raise OSError("local kernel debugging is not enabled")
        return grant

    def start(kind, target=None):
        proc = Proc(1000 + len(procs), "notepad.exe" if kind == "test" else "python.exe")
        procs.append(proc)
        return proc

    answers = helper_answers if helper_answers is not None else {
        "modules": {"modules": [{"name": "ntdll.dll", "base": 0x7ffa0000, "size": 0x1000, "path": "x"}],
                    "complete": True},
        "read": {"read": "4c8bd1b8"}}

    def ask_helper(proc, line):
        return answers.get(line.split()[0], {"error": "no"})

    seen = []
    result = spike_ppl_kd.spike(open_kd, start, can_open, ask_helper, msmpeng_pid=lambda: 3412,
                                still_alive=lambda: alive, sleep=lambda s: None, posture=lambda: posture,
                                on_step=lambda r: seen.append([s["name"] for s in r["steps"]]))
    run.seen = seen
    run.opened = opened
    return result, grant, procs


def _steps(result):
    return {step["name"]: step["ok"] for step in result["steps"]}


def test_all_steps_give_b():
    result, grant, procs = run()
    assert [s["name"] for s in result["steps"]] == ["posture"] + list(spike_ppl_kd.STEPS)
    assert all(_steps(result).values()) and result["verdict"] == "B"
    assert sorted(grant.cleared) == sorted(grant.granted) == [1000, 1001]
    assert all(p.killed for p in procs) and procs[1].resumed


def test_kd_that_does_not_answer_gives_a_and_stops():
    result, grant, procs = run(kd_ok=False)
    assert result["verdict"] == "A" and [s["name"] for s in result["steps"]] == ["posture", "kd_works"]
    assert procs == []


def test_a_write_that_does_not_take_gives_a():
    result, grant, _ = run(grant=FakeGrant(write_takes=False))
    assert result["verdict"] == "A" and _steps(result)["write_test_process"] is False


def test_a_test_process_still_readable_gives_a():
    result, _, _ = run(can_open=lambda pid: True)
    assert result["verdict"] == "A" and _steps(result)["write_test_process"] is False


def test_set_byte_but_unreadable_msmpeng_gives_stop():
    result, grant, procs = run(helper_answers={"modules": {"error": "access denied"}})
    assert result["verdict"] == "stop" and _steps(result)["read_msmpeng"] is False
    assert 1001 in grant.cleared and procs[1].killed


def test_missing_symbols_give_incomplete():
    result, grant, procs = run(grant=FakeGrant(offset=None, offset_error="no symbols"))
    assert result["verdict"] == "incomplete" and _steps(result)["offset_from_pdb"] is False
    assert grant.granted == [] and procs == []


def test_a_failed_offset_check_gives_incomplete_and_writes_nothing():
    result, grant, procs = run(grant=FakeGrant(offset_error="offset check failed: 0x00"))
    assert result["verdict"] == "incomplete" and _steps(result)["offset_check"] is False
    assert grant.granted == [] and procs == []


def test_an_exception_mid_grant_still_clears_and_kills():
    grant = FakeGrant()
    calls = {"n": 0}
    real = grant.grant

    def second_raises(pid, image):
        calls["n"] += 1
        token = real(pid, image)
        if calls["n"] == 2:
            raise RuntimeError("boom after the write")
        return token

    grant.grant = second_raises
    result, grant, procs = run(grant=grant)
    assert result["verdict"] == "stop" or _steps(result)["read_msmpeng"] is False
    assert all(p.killed for p in procs)


def test_an_unstable_box_is_not_b():
    result, _, _ = run(alive=False)
    assert _steps(result)["restored_and_stable"] is False and result["verdict"] != "B"


def test_make_ppl_spike_runs_it_through_deploy_utm():
    out = subprocess.run(["make", "-n", "ppl-spike", "DEPLOY_MODE=utm"], cwd=ROOT, capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    assert "deploy-utm.py" in out.stdout and "--action ppl-spike" in out.stdout
    ps1 = open(os.path.join(ROOT, "make.ps1"), encoding="utf-8").read()
    assert "'ppl-spike' {" in ps1 and "spike-ppl-kd.py" in ps1
    utm = open(os.path.join(ROOT, "scripts", "deploy-utm.py"), encoding="utf-8").read()
    assert '"ppl-spike"' in utm and "spike-ppl-kd.py" in utm


@pytest.mark.parametrize("posture", [{"secure_boot": True, "kernel_debug": False},
                                     {"secure_boot": False, "kernel_debug": False},
                                     {"secure_boot": None, "kernel_debug": True},
                                     {"secure_boot": False, "kernel_debug": None}, {}])
def test_a_box_not_in_the_posture_is_incomplete_and_kd_is_not_asked(posture):
    """Measured on the box on 2026-12-15: the spike ran with Secure Boot on and said A - a verdict about a
    posture, not about kd. Without Secure Boot off and kernel debugging on for this boot it measures nothing."""
    result, grant, procs = run(posture=posture)
    assert result["verdict"] == "incomplete"
    assert [s["name"] for s in result["steps"]] == ["posture"] and result["steps"][0]["ok"] is False
    assert run.opened == [] and procs == [] and grant.granted == []
    assert "set-workbench-mode.ps1" in result["steps"][0]["detail"]


def test_every_step_is_kept_as_it_is_measured():
    """Measured on 2026-12-15: in the workbench posture the box stopped by itself 5 to 8 minutes after boot. A
    result written only at the end would be lost in the ten-minute wait; each step is handed on as it is taken."""
    result, _, _ = run()
    assert run.seen[0] == ["posture"] and run.seen[-1] == [s["name"] for s in result["steps"]]
    assert len(run.seen) == len(result["steps"])
