"""A fake-internet session wired end to end (webui/net_runner.py), without sockets: what the runner owes the machine
(the adapter's original addressing survives a crash, one session at a time, a cleanup that runs every step whatever
one does, a start that takes back what it did) and what it owes the report (recorder events on the path of the
capture's own, nothing claimed that did not happen, every reason a report is incomplete).

Everything runs against ``net_system.FakeSystemOps``, strict like Windows, with tmp paths for the artifacts and the
notes. The three tests of the plan are in tests/test_net_session.py; ``_runner`` comes from there.
"""

import json
import os
import threading
import time
import types

import pytest

import memory_evidence
import net_analyze
import net_divert
import net_runner
import net_servers
import net_session
import net_system
from test_net_servers import _Client, _client_hello
from test_net_session import _RUNNERS, _runner, _stop_what_is_left  # noqa: F401 - the fixture stops what is left

SHA = "ab" * 32
GUEST = "192.168.64.4"
DHCP = {"index": 7, "dhcp": True,
        "addresses": [{"address": GUEST, "mask": "255.255.255.0", "skip_as_source": False}],
        "gateway": "192.168.64.1", "dns": ["192.168.64.1"], "dns_static": []}
# What a session that crashed on that DHCP adapter leaves: static with the lease's address, DNS pointed at us.
LEFT_STATIC = {"index": 7, "dhcp": False,
               "addresses": [{"address": GUEST, "mask": "255.255.255.0", "skip_as_source": False}],
               "gateway": "192.168.64.1", "dns": ["127.0.0.1"], "dns_static": ["127.0.0.1"]}


SAMPLE_PID, SVCHOST_PID, AGENT_PID = 4242, 900, 3100


class _SampleOwns(net_system.FakeSystemOps):
    """A machine whose TCP table names the sample, x.exe, as the owner of every connection a test makes without
    naming one: its events are the sample's and are scored (Task 16)."""

    def __init__(self, **kw):
        kw.setdefault("images", {SAMPLE_PID: r"C:\Users\Public\x.exe"})
        super().__init__(**kw)

    def tcp_owner(self, owner_ip, owner_port, peer_ip, peer_port):
        found = super().tcp_owner(owner_ip, owner_port, peer_ip, peer_port)
        return SAMPLE_PID if found is None else found


def _start(r, mode="isolated", passthrough=(), sha256=SHA, process="x.exe"):
    return r.start(mode=mode, process=process, sha256=sha256, passthrough=list(passthrough))


def _note(tmp_path):
    with open(str(tmp_path / "session_adapter.json")) as f:
        return json.load(f)


def _log(out):
    with open(os.path.join(out["dir"], "session.log"), encoding="utf-8") as f:
        return f.read()


def _calls(ops, method):
    return [c for c in ops.calls if c[0] == method]


def _get(host, path="/", method="GET", body=b""):
    head = "%s %s HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n" % (method, path, host, len(body))
    return head.encode() + body


# --- the adapter's original addressing (R95, R100) ------------------------------------------------------------------

def test_the_adapters_addressing_is_noted_before_it_is_changed_and_marked_cleaned_after_the_stop(tmp_path):
    seen = []

    class Ops(net_system.FakeSystemOps):
        def set_static(self, *args):
            seen.append(_note(tmp_path))
            super().set_static(*args)

    r = _runner(tmp_path, ops=Ops(addressing=DHCP))
    _start(r)
    assert seen and seen[0]["addressing"] == DHCP and seen[0]["cleaned"] is False and seen[0]["index"] == 7
    r.stop()
    assert _note(tmp_path)["cleaned"] is True
    assert _calls(r.ops, "restore_addressing")[-1][1:] == (7, DHCP)


def test_after_a_crash_the_next_session_restores_the_recorded_original_and_not_what_the_adapter_reads(tmp_path):
    with open(str(tmp_path / "session_adapter.json"), "w") as f:
        json.dump({"index": 7, "addressing": DHCP, "cleaned": False}, f)
    ops = net_system.FakeSystemOps(addressing=LEFT_STATIC)
    r = _runner(tmp_path, ops=ops)
    _start(r)
    assert _note(tmp_path)["addressing"] == DHCP          # a second crash still knows the lease
    out = r.stop()
    assert _calls(ops, "restore_addressing")[-1][1:] == (7, DHCP)
    assert _note(tmp_path)["cleaned"] is True
    assert "did not finish" in _log(out)


def test_a_note_marked_cleaned_is_not_an_original_any_more(tmp_path):
    with open(str(tmp_path / "session_adapter.json"), "w") as f:
        json.dump({"index": 7, "addressing": DHCP, "cleaned": True}, f)
    ops = net_system.FakeSystemOps(addressing=LEFT_STATIC)
    r = _runner(tmp_path, ops=ops)
    _start(r)
    r.stop()
    assert _calls(ops, "restore_addressing")[-1][1:] == (7, LEFT_STATIC)


@pytest.mark.parametrize("content", ["", "{", "[]", '{"index": 7, "cleaned": false}',
                                     '{"index": 7, "addressing": {"dhcp": "yes"}, "cleaned": false}',
                                     '{"index": 7, "addressing": %s, "cleaned": "no"}' % json.dumps(DHCP)])
def test_a_note_that_cannot_be_read_refuses_the_start_loudly_and_changes_nothing(tmp_path, content):
    path = tmp_path / "session_adapter.json"
    path.write_text(content)
    ops = net_system.FakeSystemOps(addressing=DHCP)
    r = _runner(tmp_path, ops=ops)
    with pytest.raises(net_system.SystemOpsError) as e:
        _start(r)
    assert str(path) in str(e.value) and "Nothing was changed" in str(e.value)
    assert ops.calls == [] and path.read_text() == content
    assert r.status()["running"] is False and r.status()["last_start_error"] == str(e.value)


def test_a_note_of_another_adapter_refuses_the_start(tmp_path):
    with open(str(tmp_path / "session_adapter.json"), "w") as f:
        json.dump({"index": 3, "addressing": dict(DHCP, index=3), "cleaned": False}, f)
    ops = net_system.FakeSystemOps(addressing=DHCP)
    with pytest.raises(net_system.SystemOpsError) as e:
        _start(_runner(tmp_path, ops=ops))
    assert "adapter 3" in str(e.value) and ops.calls == []


def test_the_adapter_note_and_its_temporary_are_ignored_by_git():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, ".gitignore")) as f:
        lines = [line.strip() for line in f]
    assert "webui/session_adapter.json" in lines and "webui/session_adapter.json.tmp" in lines
    assert net_runner.DEFAULT_STATE_PATH.endswith(os.path.join("webui", "session_adapter.json"))


# --- what a dead session left is taken back when TDC starts (Task 19, Ruling 173) -----------------------------------

_READING = ("read_addressing", "network_profile")


def _killed_session(tmp_path, ops):
    """A session started and never stopped, as a killed web UI leaves it: the adapter static with our DNS and the
    fake internet's addresses on it, the rule written, the CA in the store, both notes on disk. The machine is then
    read as Windows would read it after the kill."""
    dead = _runner(tmp_path, ops=ops)
    _start(dead)
    added = [dead.address_for("c2.evil"), dead.address_for("cdn.evil")]
    ops.addressing = dict(LEFT_STATIC, addresses=LEFT_STATIC["addresses"] + [
        {"address": a, "mask": "255.255.0.0", "skip_as_source": True} for a in ["198.18.0.1"] + added])
    assert ops.rules and ops.cas and _note(tmp_path)["cleaned"] is False
    return added


def test_a_start_of_tdc_takes_back_what_a_killed_session_left(tmp_path, capsys):
    ops = net_system.FakeSystemOps(addressing=DHCP)
    added = _killed_session(tmp_path, ops)
    before = len(ops.calls)
    r = _runner(tmp_path, ops=ops)
    recovery = r.recover()
    calls = ops.calls[before:]
    assert ops.rules == {} and ops.cas == {}
    removed = {c[2] for c in calls if c[0] == "remove_address"}
    assert removed == {"198.18.0.1"} | set(added) and GUEST not in removed
    assert [c[1:] for c in calls if c[0] == "restore_addressing"] == [(7, DHCP)]     # the note's, not LEFT_STATIC
    assert _note(tmp_path)["cleaned"] is True and _note(tmp_path)["addressing"] == DHCP
    assert not (tmp_path / "session_ca.json").exists()
    assert recovery["ran"] is True and recovery["failed"] == [] and recovery["at"] is not None
    steps = {t["step"] for t in recovery["taken_back"]}
    assert steps == {"addresses", "rule", "adapter", "proxy", "audit", "ca"}
    assert r.status()["recovery"] == recovery and r.status()["phase"] == "idle"
    assert "[network] recovery" in capsys.readouterr().out
    _start(r)                                       # and a session starts on what was given back
    assert r.status()["running"] is True and _calls(ops, "set_static")[-1][2] == GUEST


def test_a_start_of_tdc_with_nothing_left_changes_nothing(tmp_path):
    ops = net_system.FakeSystemOps(addressing=DHCP)
    r = _runner(tmp_path, ops=ops)
    assert r.status()["recovery"] == {"ran": False, "at": None, "taken_back": [], "failed": []}
    recovery = r.recover()
    assert [c for c in ops.calls if c[0] not in _READING] == []
    assert recovery["ran"] is True and recovery["taken_back"] == [] and recovery["failed"] == []
    assert sorted(os.listdir(str(tmp_path))) == []                  # no note written either
    # a note marked cleaned is nothing left either
    with open(str(tmp_path / "session_adapter.json"), "w") as f:
        json.dump({"index": 7, "addressing": DHCP, "cleaned": True}, f)
    r.recover()
    assert [c for c in ops.calls if c[0] not in _READING] == []


def test_a_session_cannot_start_while_the_recovery_runs(tmp_path):
    seen = []
    release = threading.Event()

    class Ops(net_system.FakeSystemOps):
        def read_addressing(self, index):
            if not seen:
                try:
                    _start(r)
                except net_session.SessionBusy as e:
                    seen.append(e)
                seen.append(r.status())
                release.wait(10)
            return super().read_addressing(index)

    r = _runner(tmp_path, ops=Ops(addressing=DHCP))
    thread = r.recover(background=True)
    assert r.status()["busy"] is True                       # taken before recover() returned, not in the thread
    with pytest.raises(net_session.SessionBusy) as e:
        _start(r)
    assert "recover" in str(e.value)
    release.set()
    thread.join(10)
    assert not thread.is_alive()
    assert isinstance(seen[0], net_session.SessionBusy) and "recover" in str(seen[0])
    assert seen[1]["phase"] == "recovering" and seen[1]["busy"] is True
    assert _calls(r.ops, "set_static") == []                # nothing of a session ran during the recovery
    assert r.status()["recovery"]["ran"] is True and r.status()["phase"] == "idle"
    _start(r)
    assert r.status()["running"] is True


@pytest.mark.parametrize("failing", ["remove_address", "remove_firewall_rules", "restore_addressing", "remove_ca"])
def test_a_failed_step_of_the_recovery_does_not_skip_the_others(tmp_path, capsys, failing):
    ops = net_system.FakeSystemOps(addressing=DHCP)
    _killed_session(tmp_path, ops)
    ops.fail[failing] = net_system.SystemOpsError("%s: access denied" % failing)
    before = len(ops.calls)
    recovery = _runner(tmp_path, ops=ops).recover()
    calls = [c[0] for c in ops.calls[before:]]
    step = {"remove_address": "addresses", "remove_firewall_rules": "rule", "restore_addressing": "adapter",
            "remove_ca": "ca"}[failing]
    assert [f["step"] for f in recovery["failed"]] == [step]
    assert "%s: access denied" % failing in recovery["failed"][0]["error"]
    for method in ("remove_address", "remove_firewall_rules", "restore_addressing", "remove_ca"):
        assert method in calls, method                      # every step was attempted
    if failing != "remove_firewall_rules":
        assert ops.rules == {}
    if failing != "remove_ca":
        assert ops.cas == {}
    else:
        assert (tmp_path / "session_ca.json").exists()      # kept for the next start
    assert _note(tmp_path)["cleaned"] is (failing != "restore_addressing")
    out = capsys.readouterr().out
    assert "[network] recovery" in out and "%s: access denied" % failing in out


def test_an_unreadable_note_at_the_start_of_tdc_leaves_the_adapter_and_says_so_and_the_rest_is_taken_back(
        tmp_path, capsys):
    ops = net_system.FakeSystemOps(addressing=DHCP)
    _killed_session(tmp_path, ops)
    (tmp_path / "session_adapter.json").write_text("{")
    before = len(ops.calls)
    r = _runner(tmp_path, ops=ops)
    recovery = r.recover()
    calls = [c[0] for c in ops.calls[before:]]
    assert "restore_addressing" not in calls and (tmp_path / "session_adapter.json").read_text() == "{"
    assert ops.rules == {} and ops.cas == {}
    [failure] = recovery["failed"]
    assert failure["step"] == "adapter" and str(tmp_path / "session_adapter.json") in failure["error"]
    assert "WARNING" in capsys.readouterr().out
    with pytest.raises(net_system.SystemOpsError):          # a start still refuses, as it did
        _start(r)


def test_a_static_adapter_without_a_note_is_not_touched_by_the_recovery(tmp_path):
    ops = net_system.FakeSystemOps(addressing=LEFT_STATIC)
    recovery = _runner(tmp_path, ops=ops).recover()
    assert [c for c in ops.calls if c[0] not in _READING] == [] and recovery["failed"] == []


# --- the adapter given back to DHCP while outbound is blocked (Ruling 205 (3), measured 29.11.) --------------------
#
# Defense in depth: the web UI refuses a session under the FIREWALL tab's ISOLATED or CUT, but should outbound be
# blocked all the same when the adapter goes back to DHCP, the lease cannot be renewed and the VM ends on 169.254.
# The take-back still restores the addressing (a static one would be worse), names it, and says it loudly.

BLOCKED = "the default outbound action Block on Domain, Private, Public"


def test_a_stop_while_outbound_is_blocked_still_gives_dhcp_back_and_says_dhcp_may_fail(tmp_path, capsys):
    asked = []
    r = _runner(tmp_path, ops=net_system.FakeSystemOps(addressing=DHCP),
                outbound_blocked=lambda: asked.append(1) or BLOCKED)
    _start(r)
    out = r.stop()
    assert _calls(r.ops, "restore_addressing")[-1][1:] == (7, DHCP)          # the addressing is restored all the same
    [warning] = out["cleanup"]["warnings"]
    assert "DHCP may fail while outbound is blocked" in warning and BLOCKED in warning
    assert warning in out["report"]["note"] and out["report"]["session"]["cleanup"]["warnings"] == [warning]
    assert r.status()["last"]["warnings"] == [warning]
    assert "WARNING" in capsys.readouterr().out and "DHCP may fail" in _log(out)
    assert asked and out["cleanup"]["failed"] == []


def test_a_stop_with_outbound_open_or_a_static_original_has_no_dhcp_warning(tmp_path):
    r = _runner(tmp_path, ops=net_system.FakeSystemOps(addressing=DHCP), outbound_blocked=lambda: None)
    _start(r)
    out = r.stop()
    assert out["cleanup"]["warnings"] == [] and "DHCP may fail" not in (out["report"].get("note") or "")
    static = dict(LEFT_STATIC, dns=["192.168.64.1"], dns_static=["192.168.64.1"])
    (tmp_path / "static").mkdir()
    r = _runner(tmp_path / "static", ops=net_system.FakeSystemOps(addressing=static), outbound_blocked=lambda: BLOCKED)
    _start(r)
    assert r.stop()["cleanup"]["warnings"] == []                              # no DHCP to give back


def test_a_check_of_outbound_that_fails_does_not_stop_the_take_back(tmp_path):
    def broken():
        raise RuntimeError("the profiles cannot be read")
    r = _runner(tmp_path, ops=net_system.FakeSystemOps(addressing=DHCP), outbound_blocked=broken)
    _start(r)
    out = r.stop()
    assert _calls(r.ops, "restore_addressing")[-1][1:] == (7, DHCP)
    assert out["cleanup"]["failed"] == [] and out["cleanup"]["warnings"] == []


def test_the_recovery_while_outbound_is_blocked_still_gives_dhcp_back_and_says_dhcp_may_fail(tmp_path, capsys):
    ops = net_system.FakeSystemOps(addressing=DHCP)
    _killed_session(tmp_path, ops)
    before = len(ops.calls)
    recovery = _runner(tmp_path, ops=ops, outbound_blocked=lambda: BLOCKED).recover()
    assert [c[1:] for c in ops.calls[before:] if c[0] == "restore_addressing"] == [(7, DHCP)]
    [warning] = recovery["warnings"]
    assert "DHCP may fail while outbound is blocked" in warning and BLOCKED in warning
    [adapter] = [t for t in recovery["taken_back"] if t["step"] == "adapter"]
    assert "DHCP may fail while outbound is blocked" in adapter["what"]
    assert recovery["failed"] == [] and "WARNING" in capsys.readouterr().out


def test_the_recovery_with_outbound_open_has_no_warning(tmp_path):
    ops = net_system.FakeSystemOps(addressing=DHCP)
    _killed_session(tmp_path, ops)
    recovery = _runner(tmp_path, ops=ops, outbound_blocked=lambda: None).recover()
    assert recovery["warnings"] == [] and recovery["failed"] == []


# --- outbound blocked during or at the stop of a session makes its report incomplete (Ruling 206) -----------------

OUTBOUND_REASON = "outbound was blocked during the session; the sample may not have reached the fake servers"


def test_outbound_blocked_at_the_stop_makes_the_report_incomplete(tmp_path):
    r = _runner(tmp_path, ops=net_system.FakeSystemOps(addressing=DHCP), outbound_blocked=lambda: BLOCKED)
    _start(r)
    out = r.stop()
    [reason] = [i for i in out["report"]["session"]["incomplete"] if OUTBOUND_REASON in i]
    assert BLOCKED in reason
    assert reason in out["report"]["incomplete"] and reason in r.status()["last"]["incomplete"]
    assert out["report"]["session"]["outbound_blocked"]["what"] == BLOCKED
    assert _calls(r.ops, "restore_addressing")[-1][1:] == (7, DHCP)          # the take-back is not held up


def test_outbound_blocked_seen_during_the_session_makes_the_report_incomplete(tmp_path):
    state = {"what": None}
    r = _runner(tmp_path, ops=net_system.FakeSystemOps(addressing=DHCP), outbound_blocked=lambda: state["what"])
    _start(r)
    assert r.note_outbound_blocked("the FIREWALL tab's ISOLATED, switched on outside TDC") is True
    assert r.note_outbound_blocked("again") is False                         # the first one is kept
    out = r.stop()                                                           # open again at the stop
    [reason] = [i for i in out["report"]["incomplete"] if OUTBOUND_REASON in i]
    assert "switched on outside TDC" in reason and "again" not in reason


def test_outbound_open_throughout_leaves_the_report_as_it_was(tmp_path):
    r = _runner(tmp_path, ops=net_system.FakeSystemOps(addressing=DHCP), outbound_blocked=lambda: None)
    _start(r)
    out = r.stop()
    assert not any(OUTBOUND_REASON in i for i in out["report"]["incomplete"])
    assert out["report"]["session"]["outbound_blocked"] is None


def test_a_check_of_outbound_that_fails_at_the_stop_is_no_reason_and_no_failure(tmp_path):
    def broken():
        raise RuntimeError("the profiles cannot be read")
    r = _runner(tmp_path, ops=net_system.FakeSystemOps(addressing=DHCP), outbound_blocked=broken)
    _start(r)
    out = r.stop()
    assert not any(OUTBOUND_REASON in i for i in out["report"]["incomplete"]) and out["cleanup"]["failed"] == []


def test_the_stop_reads_outbound_once_before_the_take_back(tmp_path):
    """Fix round 1 (Minor 4): the check for the report and the DHCP warning share one read."""
    asked = []
    r = _runner(tmp_path, ops=net_system.FakeSystemOps(addressing=DHCP),
                outbound_blocked=lambda: asked.append(1) or BLOCKED)
    _start(r)
    out = r.stop()
    assert len(asked) == 1
    assert out["cleanup"]["warnings"] and any(OUTBOUND_REASON in i for i in out["report"]["incomplete"])


def test_outbound_noted_without_a_session_is_ignored(tmp_path):
    r = _runner(tmp_path, ops=net_system.FakeSystemOps(addressing=DHCP), outbound_blocked=lambda: None)
    assert r.note_outbound_blocked("ISOLATED") is False
    _start(r)
    out = r.stop()
    assert not any(OUTBOUND_REASON in i for i in out["report"]["incomplete"])



# --- the adapter of the default route, and the recovery without an index (Task 19 fix, Ruling 176) -----------------

ROUTE_7 = {"index": 7, "alias": "Ethernet", "next_hop": "192.168.64.1", "route_metric": 0, "interface_metric": 25}
ROUTE_12 = {"index": 12, "alias": "Ethernet 2", "next_hop": "10.0.3.1", "route_metric": 0, "interface_metric": 35}


def test_a_runner_without_an_index_takes_the_adapter_of_the_default_route_with_the_lowest_metric(tmp_path, capsys):
    ops = net_system.FakeSystemOps(addressing=DHCP, default_routes=[ROUTE_12, dict(ROUTE_7, route_metric=5)])
    r = net_session.SessionRunner(ops=ops, artifact_root=str(tmp_path / "network"),
                                  state_path=str(tmp_path / "session_adapter.json"),
                                  ca_state_path=str(tmp_path / "session_ca.json"), network=None)
    _RUNNERS.append(r)
    assert r.index == 7                                     # 0 + 25 + 5 = 30 against 0 + 35
    out = capsys.readouterr().out
    assert "adapter 7" in out and "12" in out and "Ethernet 2" in out   # the log names every one
    assert ops.calls == [("default_routes",)]               # found at construction, a read and nothing else
    _start(r)
    assert _calls(ops, "set_static")[-1][1] == 7


def test_without_a_default_route_a_start_fails_naming_it_and_changes_nothing(tmp_path):
    ops = net_system.FakeSystemOps(addressing=DHCP, default_routes=[])
    r = net_session.SessionRunner(ops=ops, artifact_root=str(tmp_path / "network"),
                                  state_path=str(tmp_path / "session_adapter.json"),
                                  ca_state_path=str(tmp_path / "session_ca.json"), network=None)
    _RUNNERS.append(r)
    assert r.index is None
    with pytest.raises(net_system.SystemOpsError) as e:
        _start(r)
    assert "default route" in str(e.value) and "0.0.0.0/0" in str(e.value) and "Nothing was changed" in str(e.value)
    assert [c[0] for c in ops.calls] == ["default_routes", "default_routes"]    # tried again at the start
    assert ops.cas == {} and r.status()["last_start_error"] == str(e.value)


def test_a_failed_read_of_the_routes_at_construction_is_tried_again_at_the_start(tmp_path, capsys):
    ops = net_system.FakeSystemOps(addressing=DHCP, default_routes=[ROUTE_7],
                                   fail={"default_routes": net_system.SystemOpsError("Get-NetRoute: not ready")})
    r = net_session.SessionRunner(ops=ops, artifact_root=str(tmp_path / "network"),
                                  state_path=str(tmp_path / "session_adapter.json"),
                                  ca_state_path=str(tmp_path / "session_ca.json"), network=None)
    _RUNNERS.append(r)
    assert r.index is None and "Get-NetRoute: not ready" in capsys.readouterr().out
    del ops.fail["default_routes"]
    _start(r)
    assert r.index == 7 and r.status()["running"] is True


def test_without_an_index_the_recovery_uses_the_notes_and_removes_the_rule_unread(tmp_path):
    ops = net_system.FakeSystemOps(addressing=DHCP)
    _killed_session(tmp_path, ops)
    ops.default_routes_rows = []                            # the adapter lost its route: static with our DNS
    before = len(ops.calls)
    r = net_session.SessionRunner(ops=ops, artifact_root=str(tmp_path / "network"),
                                  state_path=str(tmp_path / "session_adapter.json"),
                                  ca_state_path=str(tmp_path / "session_ca.json"), network=None)
    _RUNNERS.append(r)
    assert r.index is None
    recovery = r.recover()
    assert recovery["failed"] == [] and ops.rules == {} and ops.cas == {}
    assert [c[1:] for c in ops.calls[before:] if c[0] == "restore_addressing"] == [(7, DHCP)]
    assert {c[2] for c in ops.calls[before:] if c[0] == "remove_address"} >= {"198.18.0.1"}


def test_with_no_index_and_nothing_left_the_recovery_only_removes_a_rule_that_is_not_there(tmp_path):
    ops = net_system.FakeSystemOps(addressing=DHCP, default_routes=[])
    r = net_session.SessionRunner(ops=ops, artifact_root=str(tmp_path / "network"),
                                  state_path=str(tmp_path / "session_adapter.json"),
                                  ca_state_path=str(tmp_path / "session_ca.json"), network=None)
    _RUNNERS.append(r)
    recovery = r.recover()
    # no index: the rule's state cannot be read, and removing a rule that is not there is harmless
    assert [c for c in ops.calls if c[0] not in _READING + ("default_routes",)] == [
        ("remove_firewall_rules", "TDC-NET-ISOLATE")]
    assert recovery["taken_back"] == [] and recovery["failed"] == []
    ops.add_firewall_rule("TDC-NET-ISOLATE", {"direction": "out", "action": "block", "remote_address": ["8.8.8.8"]})
    assert [t["step"] for t in r.recover()["taken_back"]] == ["rule"] and ops.rules == {}


def test_a_stop_while_the_recovery_runs_says_there_is_no_session_and_why(tmp_path):
    seen = []

    class Ops(net_system.FakeSystemOps):
        def read_addressing(self, index):
            try:
                r.stop()
            except (net_session.NoSession, net_session.SessionBusy) as e:
                seen.append(e)
            return super().read_addressing(index)

    r = _runner(tmp_path, ops=Ops(addressing=DHCP))
    r.recover()
    assert isinstance(seen[0], net_session.NoSession) and "recover" in str(seen[0])


def test_a_note_of_another_adapter_is_named_as_such_by_the_recovery(tmp_path):
    with open(str(tmp_path / "session_adapter.json"), "w") as f:
        json.dump({"index": 3, "addressing": dict(DHCP, index=3), "cleaned": False}, f)
    ops = net_system.FakeSystemOps(addressing=DHCP)
    recovery = _runner(tmp_path, ops=ops).recover()
    [failure] = recovery["failed"]
    assert failure["step"] == "adapter" and "adapter 3" in failure["error"]
    assert "the default route is on adapter 7" in failure["error"] and "this session" not in failure["error"]
    assert _calls(ops, "restore_addressing") == []


def test_the_recovery_says_why_it_leaves_the_addresses_when_the_adapter_lives_in_the_range(tmp_path, capsys):
    own = dict(DHCP, addresses=[{"address": "198.18.5.5", "mask": "255.254.0.0", "skip_as_source": False},
                                {"address": "198.18.1.1", "mask": "255.255.0.0", "skip_as_source": True}])
    ops = net_system.FakeSystemOps(addressing=own)
    recovery = _runner(tmp_path, ops=ops).recover()
    assert _calls(ops, "remove_address") == [] and recovery["failed"] == []
    assert "198.18.5.5" in capsys.readouterr().out


def test_the_notes_are_kept_outside_the_web_ui_folder_on_windows(tmp_path, monkeypatch):
    import net_ca
    monkeypatch.delenv("ProgramData", raising=False)
    monkeypatch.setattr(net_system, "_is_windows", lambda: True)
    r = net_session.SessionRunner(ops=net_system.FakeSystemOps(), index=7, network=None)
    assert r.state_path == r"C:\ProgramData\TDC\network\session_adapter.json"
    assert net_ca._default_state_path() == r"C:\ProgramData\TDC\network\session_ca.json"


# --- one session (R99) ----------------------------------------------------------------------------------------------

def test_two_threads_starting_at_once_make_one_session_and_one_session_busy(tmp_path):
    r = _runner(tmp_path)
    barrier = threading.Barrier(2)
    results = []

    def go():
        barrier.wait()
        try:
            results.append(_start(r)["id"])
        except net_session.SessionBusy as e:
            results.append(e)

    threads = [threading.Thread(target=go) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    started = [x for x in results if isinstance(x, str)]
    busy = [x for x in results if isinstance(x, net_session.SessionBusy)]
    assert len(started) == 1 and len(busy) == 1
    assert started[0] in str(busy[0])
    assert len(_calls(r.ops, "set_static")) == 1 and len(_calls(r.ops, "install_ca")) == 1


def test_a_start_or_a_stop_while_a_start_is_under_way_is_busy(tmp_path):
    seen = {}

    class Ops(net_system.FakeSystemOps):
        def set_static(self, *args):
            for what, call in (("start", lambda: _start(r)), ("stop", r.stop)):
                try:
                    call()
                except net_session.SessionBusy as e:
                    seen[what] = str(e)
            super().set_static(*args)

    r = _runner(tmp_path, ops=Ops())
    _start(r)
    assert "starting" in seen["start"] and "starting" in seen["stop"]
    assert r.status()["running"] is True


def test_a_start_while_the_stop_is_under_way_is_busy_and_after_it_one_may_start(tmp_path):
    seen = []

    class Ops(net_system.FakeSystemOps):
        def remove_ca(self, thumbprint):
            try:
                _start(r)
            except net_session.SessionBusy as e:
                seen.append(str(e))
            return super().remove_ca(thumbprint)

    r = _runner(tmp_path, ops=Ops())
    _start(r)
    r.stop()
    assert seen and "stopping" in seen[0]
    _start(r)
    assert r.status()["running"] is True


def test_stopping_without_a_session_says_so(tmp_path):
    with pytest.raises(net_session.NoSession):
        _runner(tmp_path).stop()


# --- the start: what fails is said as it is, and what was done is taken back (R102) ----------------------------------

def test_a_system_ops_error_of_the_ca_install_is_shown_unchanged_in_the_error_and_the_log(tmp_path, capsys):
    text = ("certutil -addstore failed (5): Access is denied. Run 'certutil -store Root' and remove "
            "'TDC fake internet, session CA'.")
    ops = net_system.FakeSystemOps(fail={"install_ca": net_system.SystemOpsError(text)})
    r = _runner(tmp_path, ops=ops)
    with pytest.raises(net_system.SystemOpsError) as e:
        _start(r)
    assert str(e.value) == text
    status = r.status()
    assert status["last_start_error"] == text and status["running"] is False
    assert status["last_start_dir"] is None                 # the folder held only the log: it is in the web UI's
    assert text in capsys.readouterr().out                  # log (stdout), and nothing is left on disk
    assert not os.path.exists(str(tmp_path / "network")) or os.listdir(str(tmp_path / "network")) == []
    assert _calls(ops, "set_static") == [] and ops.rules == {}


def test_an_unreadable_ca_note_refuses_the_start_with_its_repair_commands_unchanged(tmp_path):
    (tmp_path / "session_ca.json").write_text("{")
    ops = net_system.FakeSystemOps()
    r = _runner(tmp_path, ops=ops)
    with pytest.raises(net_system.SystemOpsError) as e:
        _start(r)
    assert "certutil -delstore Root" in str(e.value)
    assert r.status()["last_start_error"] == str(e.value)
    assert _calls(ops, "set_static") == []


@pytest.mark.parametrize("failing", ["set_dns", "add_firewall_rule", "set_static"])
def test_a_start_that_fails_halfway_takes_back_the_ca_the_adapter_and_the_rule(tmp_path, failing):
    boom = net_system.SystemOpsError("%s: access denied" % failing)
    ops = net_system.FakeSystemOps(addressing=DHCP, fail={failing: boom})
    r = _runner(tmp_path, ops=ops)
    with pytest.raises(net_system.SystemOpsError) as e:
        _start(r)
    assert e.value is boom
    assert ops.cas == {} and ops.rules == {}
    if failing != "set_static":
        assert _calls(ops, "restore_addressing")[-1][1:] == (7, DHCP)
    assert _note(tmp_path)["cleaned"] is True
    del ops.fail[failing]
    _start(r)
    assert r.status()["running"] is True


def test_a_start_whose_cleanup_fails_keeps_the_note_for_the_next_start(tmp_path):
    ops = net_system.FakeSystemOps(addressing=DHCP, fail={
        "set_dns": net_system.SystemOpsError("set_dns failed"),
        "restore_addressing": net_system.SystemOpsError("restore failed")})
    with pytest.raises(net_system.SystemOpsError):
        _start(_runner(tmp_path, ops=ops))
    assert _note(tmp_path) == {"index": 7, "addressing": DHCP, "cleaned": False,
                               "written": _note(tmp_path)["written"], "session": _note(tmp_path)["session"],
                               "audit": {"guid": net_system.WFP_CONNECTION_AUDIT, "value": 0},
                               "audit_restored": True,      # the setting was never changed: nothing to put back
                               "proxy": ops.read_proxy(), "proxy_restored": True}       # nor the system proxy


def test_only_the_isolated_modes_are_the_runners(tmp_path):
    r = _runner(tmp_path)
    for mode in ("online", "", "isolated+online"):
        with pytest.raises(ValueError):
            _start(r, mode=mode)
    with pytest.raises(ValueError):
        _start(r, mode="isolated", passthrough=["c2.evil"])
    with pytest.raises(ValueError):
        _start(r, sha256="not a hash")
    assert r.ops.calls == []


# --- the stop: every step whatever one does --------------------------------------------------------------------------

def _break(r, step, monkeypatch):
    boom = RuntimeError("%s broke" % step)
    if step == "connections":
        r.servers["http"].begin_exchange(("198.18.0.1", 80), (GUEST, 49200))     # left open, and its write fails
        monkeypatch.setattr(r.writer, "conversation", lambda *a, **k: (_ for _ in ()).throw(boom))
    elif step == "capture":
        monkeypatch.setattr(r.writer, "close", lambda: (_ for _ in ()).throw(boom))
    elif step == "addresses":
        r.address_for("c2.evil")
        r.ops.fail["remove_address"] = net_system.SystemOpsError("netsh delete address failed")
    elif step == "firewall":
        r.ops.fail["remove_firewall_rules"] = net_system.SystemOpsError("Remove-NetFirewallRule failed")
    elif step == "adapter":
        r.ops.fail["restore_addressing"] = net_system.SystemOpsError("netsh set address failed")
    elif step == "ca":
        r.ops.fail["remove_ca"] = net_system.SystemOpsError("certutil -delstore failed")
    elif step == "analysis":
        monkeypatch.setattr(net_analyze, "analyze_pcap", lambda *a, **k: (_ for _ in ()).throw(boom))
    elif step == "store":
        r.store = lambda report: (_ for _ in ()).throw(boom)
    elif step == "prune":
        monkeypatch.setattr(r, "_prune", lambda: (_ for _ in ()).throw(boom))


STEPS = {"connections": "connections", "capture": "capture", "addresses": "diverter", "firewall": "diverter",
         "adapter": "diverter", "ca": "ca", "analysis": "analysis", "store": "store", "prune": "prune"}


@pytest.mark.parametrize("broken", sorted(STEPS))
def test_a_stop_in_which_one_step_fails_runs_every_other_and_says_which_failed(tmp_path, monkeypatch, broken):
    r = _runner(tmp_path, ops=net_system.FakeSystemOps(addressing=DHCP))
    _start(r)
    writer = r.writer
    _break(r, broken, monkeypatch)
    out = r.stop()
    monkeypatch.undo()
    writer.close()                                      # the one a broken close left open
    cleanup = out["cleanup"]
    assert [f["step"] for f in cleanup["failed"]] == [STEPS[broken]]
    assert cleanup["failed"][0]["error"]
    assert cleanup["ca_removed"] is (broken != "ca")
    assert (r.ops.cas == {}) is (broken != "ca")
    assert cleanup["firewall_removed"] is (broken != "firewall")
    assert cleanup["adapter_restored"] is (broken != "adapter")
    assert _calls(r.ops, "restore_addressing")
    assert cleanup["capture_closed"] is (broken != "capture")
    assert (cleanup["addresses_left"] == 0) is (broken != "addresses")
    assert os.path.exists(os.path.join(out["dir"], "report.json"))
    assert os.path.exists(os.path.join(out["dir"], "events.json"))
    assert STEPS[broken] in _log(out)
    assert (len(r.stored) == 1) is (broken != "store")
    assert r.status()["running"] is False
    if broken == "analysis":
        assert any("analysis" in e for e in out["report"]["errors"])
    if broken == "adapter":
        assert _note(tmp_path)["cleaned"] is False             # the next start restores the original
    else:
        assert _note(tmp_path)["cleaned"] is True


def test_a_connection_left_open_is_closed_by_the_stop_and_is_in_the_capture(tmp_path):
    r = _runner(tmp_path)
    _start(r)
    conn = r.servers["http"].begin_exchange((r.address_for("c2.evil"), 80), (GUEST, 49200))
    conn.feed(b"GET /half")                                 # the request never finished
    out = r.stop()
    assert conn.closed and out["cleanup"]["connections_closed"] == 1
    report = net_analyze.analyze_pcap(os.path.join(out["dir"], "capture.pcap"))
    assert report["errors"] == [] and report["event_summary"].get("conn") == 1


# --- the recorder's events on the capture's path (R107, R119, R122, R123) --------------------------------------------

def _https(r, name, request, sport=49300):
    conn = r.servers["http"].begin_exchange((r.address_for(name), 443), (GUEST, sport))
    client = _Client(r.ca.pem, name)
    client.handshake(conn)
    client.request(conn, request)
    conn.close()


def _https_post_gate(r):
    _https(r, "c2.evil", _get("c2.evil", "/gate.php", "POST", b"id=42&st=ok"))


def _requests():
    return [("c2.evil", _get("c2.evil", "/gate.php", "POST", b"id=42&st=ok")),
            ("api.ipify.org", _get("api.ipify.org", "/?format=json"))]


def _rule_ids(report):
    return sorted(h["rule_id"] for h in report["rule_hits"])


def _kinds(report):
    return sorted(f["kind"] for f in report["evidence_findings"])


def test_a_decrypted_https_request_reaches_the_events_the_rules_and_the_evidence_as_a_captured_one(tmp_path):
    tls = _runner(tmp_path / "tls", ops=_SampleOwns())
    _start(tls)
    for i, (name, request) in enumerate(_requests()):
        _https(tls, name, request, 49300 + i)
    a = tls.stop()["report"]
    plain = _runner(tmp_path / "plain", ops=_SampleOwns())
    _start(plain)
    for i, (name, request) in enumerate(_requests()):
        plain.servers["http"].handle(request, (plain.address_for(name), 80), (GUEST, 49400 + i))
    b = plain.stop()["report"]
    https = [e for e in a["events"] if e["type"] == "http"]
    http = [e for e in b["events"] if e["type"] == "http"]
    assert all(e["tls"] is True and e["url"].startswith("https://") for e in https)
    assert [e["dest"] for e in https] == [e["dest"] for e in http] == ["c2.evil", "api.ipify.org"]
    assert a["event_summary"]["tls"] == 2 and a["event_summary"]["http"] == 2
    assert "net.gate_post" in _rule_ids(a) and "net.ip_lookup" in _rule_ids(a)
    assert _rule_ids(a) == _rule_ids(b)
    assert _kinds(a) == _kinds(b) and "recon_service" in _kinds(a)
    with open(os.path.join(tls.status()["last"]["dir"], "events.json")) as f:
        written = json.load(f)
    assert [e["type"] for e in written if e["type"] in ("http", "tls")] == ["tls", "http"] * 2


def test_a_decrypted_request_parsed_at_once_is_never_before_the_handshake_that_carried_it(tmp_path, monkeypatch):
    frozen = types.SimpleNamespace(monotonic=lambda: 1000.0, time=time.time, sleep=time.sleep)
    monkeypatch.setattr(net_servers, "time", frozen)        # no time passes between the open and the request
    r = _runner(tmp_path)
    _start(r)
    _https_post_gate(r)
    report = r.stop()["report"]
    [tls] = [e for e in report["events"] if e["type"] == "tls"]
    [http] = [e for e in report["events"] if e["type"] == "http"]
    assert tls["ts"] <= http["ts"]
    assert [e["type"] for e in report["events"] if e["type"] in ("http", "tls")] == ["tls", "http"]


def test_a_recorder_event_is_rendered_as_a_captured_name_is(tmp_path):
    r = _runner(tmp_path)
    _start(r)
    _https_post_gate(r)
    event = dict(r.recorded[0], dest="c2\x07evil")
    r.recorded[:] = [event]
    report = r.stop()["report"]
    [http] = [e for e in report["events"] if e["type"] == "http"]
    assert http["dest"] == net_analyze.render_name("c2\x07evil") == "c2\\007evil"


def test_the_recorder_is_bounded_and_counts_what_it_dropped(tmp_path, monkeypatch):
    monkeypatch.setattr(net_runner, "MAX_RECORDED_EVENTS", 3)
    r = _runner(tmp_path)
    _start(r)
    _https_post_gate(r)
    [event] = r.recorded
    for i in range(4):
        r.ctx.recorder(dict(event, ts=event["ts"] + i + 1))
    out = r.stop()
    recorder = out["report"]["session"]["recorder"]
    assert recorder == {"events": 3, "dropped": 2, "cap": 3}
    assert out["report"]["event_summary"]["http"] == 3
    assert any("recorder" in reason for reason in out["report"]["incomplete"])
    assert "2 recorder event(s) dropped" in _log(out)


# --- what the report says, and nothing more ----------------------------------------------------------------------------

def test_an_empty_blocked_attempts_is_none_seen_with_its_source_and_its_unproven_visibility(tmp_path):
    # without the WFP audit (Ruling 188: it could not be switched on) the SYN-SENT rows are the one source
    why = net_system.SystemOpsError("auditpol: access denied")
    r = _runner(tmp_path, ops=net_system.FakeSystemOps(fail={"set_audit_policy": why}))
    _start(r)
    blocked = r.stop()["report"]["session"]["blocked"]
    assert blocked["attempts"] == [] and blocked["note"].startswith(net_runner.BLOCKED_NONE)
    assert "auditpol: access denied" in blocked["note"]
    assert "none seen" in blocked["note"] and "SYN-SENT" in blocked["note"] and "not established" in blocked["note"]
    assert "no hard-coded" not in blocked["note"].lower()
    assert blocked["polls"] == 0


def test_a_blocked_attempt_is_listed_with_the_source_and_the_gaps_are_named(tmp_path):
    r = _runner(tmp_path)
    _start(r)
    r.note_blocked("203.0.113.9", 443, pid=4242)
    session = r.stop()["report"]["session"]
    [attempt] = session["blocked"]["attempts"]
    assert (attempt["dest"], attempt["port"], attempt["pid"]) == ("203.0.113.9", 443, 4242)
    assert attempt["source"] == "syn-sent" and attempt["sources"] == ["syn-sent"]
    assert session["blocked"]["note"] == net_runner.BLOCKED_SOURCE_AUDIT
    assert session["blocked"]["note"].startswith(net_runner.BLOCKED_SOURCE[:-1])
    # the WFP audit was read: it sees IPv6, so the SYN-SENT rows' gap is not one of the session's (fix round 1)
    assert session["gaps"] == [net_runner.net_catchall.UDP_GAP]
    assert "IPv6" in net_runner.IPV6_GAP


def _blocking_session(tmp_path, mode="isolated", passthrough=()):
    """A session whose sample (SAMPLE_PID, x.exe, its tree) and svchost each tried an address of their own."""
    ops = net_system.FakeSystemOps(images={SAMPLE_PID: r"C:\Users\Public\x.exe",
                                           SVCHOST_PID: r"C:\Windows\System32\svchost.exe"})
    r = _runner(tmp_path, ops=ops, tree_provider=_tree_provider([], (SAMPLE_PID, "x.exe", "sample")))
    _start(r, mode=mode, passthrough=passthrough)
    guest = r.diverter.state()["address"]
    ops.syn_sent_rows = [(guest, 50020, "203.0.113.9", 4444, SAMPLE_PID),
                         (guest, 50021, "203.0.113.50", 443, SAMPLE_PID),
                         (guest, 50022, "198.51.100.7", 443, SVCHOST_PID)]
    assert r.poll_syn_sent()["blocked"] == 3
    return r


def test_the_samples_blocked_hard_coded_addresses_are_indicators_with_port_process_and_source(tmp_path):
    """G2 (Review Focus 1, S119-121): a hard-coded address the isolation blocked is an indicator of the report, with
    its port, its process and where it was seen; a process outside the sample's tree is listed, not an indicator."""
    report = _blocking_session(tmp_path, mode="isolated+passthrough", passthrough=["203.0.113.50"]).stop()["report"]
    blocked = [i for i in report["iocs"] if i.get("source") == "blocked"]
    assert [(i["type"], i["value"], i["port"], i["pid"], i["process"], i["passthrough"]) for i in blocked] == [
        ("ip", "203.0.113.9", 4444, SAMPLE_PID, "x.exe", False),
        ("ip", "203.0.113.50", 443, SAMPLE_PID, "x.exe", True)]
    assert all(i["sources"] == ["blocked"] and i["count"] == 1 and i["public"] is False and i["first_ts"]
               for i in blocked)
    assert "198.51.100.7" not in {i["value"] for i in report["iocs"]}
    attempts = {a["dest"]: a for a in report["session"]["blocked"]["attempts"]}
    assert attempts["198.51.100.7"]["process"] == "svchost.exe"
    assert attempts["198.51.100.7"]["origin"] == "unattributed" and "outside" in attempts["198.51.100.7"]["origin_reason"]
    assert attempts["203.0.113.9"]["origin"] == "sample"
    json.dumps(report)


def test_a_public_blocked_address_is_said_to_be_public(tmp_path):
    ops = _SampleOwns()
    r = _runner(tmp_path, ops=ops)
    _start(r)
    guest = r.diverter.state()["address"]
    ops.syn_sent_rows = [(guest, 50030, "8.8.4.4", 53, SAMPLE_PID)]
    r.poll_syn_sent()
    [ioc] = [i for i in r.stop()["report"]["iocs"] if i.get("source") == "blocked"]
    assert (ioc["value"], ioc["public"], ioc["process"]) == ("8.8.4.4", True, "x.exe")
    assert "by its name only" in ioc["origin_reason"]


def test_the_poll_names_the_process_of_a_blocked_attempt_and_an_image_that_cannot_be_read_names_none(tmp_path):
    class Ops(net_system.FakeSystemOps):
        def process_image(self, pid):
            if pid == 77:
                raise OSError("access denied")
            return super().process_image(pid)

    ops = Ops(images={SAMPLE_PID: r"C:\Users\Public\x.exe"})
    r = _runner(tmp_path, ops=ops)
    _start(r)
    guest = r.diverter.state()["address"]
    ops.syn_sent_rows = [(guest, 50040, "203.0.113.9", 443, SAMPLE_PID), (guest, 50041, "203.0.113.9", 443, 77),
                         (guest, 50042, "203.0.113.9", 443, None)]
    assert r.poll_syn_sent() == {"bound": [], "blocked": 3, "error": ""}
    attempts = r.stop()["report"]["session"]["blocked"]["attempts"]
    assert [(a["pid"], a["process"]) for a in attempts] == [(SAMPLE_PID, "x.exe"), (77, None), (None, None)]


def test_a_syn_sent_poll_that_raises_is_counted_and_not_raised(tmp_path):
    r = _runner(tmp_path)
    _start(r)
    r.ops.syn_sent_rows = [("10.0.0.5", 50000, "198.18.1.1", 0, 4242)]     # a port-0 row: ValueError today
    assert r.poll_syn_sent()["error"]
    r.ops.syn_sent_rows = [("10.0.0.5", 50001, "203.0.113.9", 443, 4242)]
    assert r.poll_syn_sent()["blocked"] == 1
    blocked = r.stop()["report"]["session"]["blocked"]
    assert (blocked["polls"], blocked["poll_errors"]) == (2, 1)


def test_passthrough_names_are_said_to_have_got_no_answer_and_nothing_was_forwarded(tmp_path):
    import net_resolve
    import dpkt
    r = _runner(tmp_path)
    _start(r, mode="isolated+passthrough", passthrough=["teamserver.example"])
    assert type(r.servers["dns"]) is net_resolve.DnsServer
    query = dpkt.dns.DNS(id=7, qd=[dpkt.dns.DNS.Q(name="teamserver.example", type=dpkt.dns.DNS_A)])
    assert r.servers["dns"].answer(bytes(query), ("127.0.0.1", 53), (GUEST, 50000)) is None
    out = r.stop()
    report = out["report"]
    assert report["mode"] == "isolated"                      # the analysis' mode: nothing went out
    session = report["session"]
    assert session["mode"] == "isolated+passthrough"
    assert session["passthrough"]["declined"] == ["teamserver.example"]
    assert session["passthrough"]["configured"] == ["teamserver.example"]
    note = session["passthrough"]["note"]
    assert note == net_runner.PASSTHROUGH_NOTE and "no answer" in note and "timed out" in note
    assert "not forwarded" in note


def test_the_guests_own_address_is_not_an_indicator(tmp_path):
    r = _runner(tmp_path, ops=_SampleOwns())
    _start(r)
    guest = r.diverter.state()["address"]
    ftp = r.servers["ftp"]
    ip = r.address_for("ftp.evil")
    conn = ftp.begin_exchange((ip, 21), (guest, 49504))
    for line in (b"USER u\r\n", b"PASS p\r\n", b"PORT %s,195,81\r\n" % guest.replace(".", ",").encode(),
                 b"STOR a.txt\r\n"):
        conn.feed(line)
    [endpoint] = ftp.data_endpoints()
    data = ftp.connect_data(endpoint, (ip, 20))
    data.feed(b"active upload")
    data.close()
    conn.close()
    out = r.stop()
    report = out["report"]
    assert any(e.get("dest") == guest for e in report["events"] if e["type"] == "conn")    # it is in the capture
    assert guest not in [i["value"] for i in report["iocs"]]
    assert [i["type"] for i in report["iocs"]] == ["account"]          # the login is one, the guest is none
    assert out["report"]["session"]["uploads"]["kept"] == 1
    assert os.listdir(os.path.join(out["dir"], "files"))


def test_the_dns_summary_and_the_names_without_their_own_address_are_in_the_report(tmp_path):
    ops = net_system.FakeSystemOps(fail={})
    r = _runner(tmp_path, ops=ops)
    _start(r)
    ops.fail["add_address"] = net_system.SystemOpsError("the pool is full")
    import dpkt
    query = dpkt.dns.DNS(id=8, qd=[dpkt.dns.DNS.Q(name="c2.evil", type=dpkt.dns.DNS_A)])
    assert r.servers["dns"].answer(bytes(query), ("127.0.0.1", 53), (GUEST, 50001)) is not None
    session = r.stop()["report"]["session"]
    assert session["dns"]["queries"] == {"A": 1}
    assert [u["name"] for u in session["dns"]["unaddressed"]] == ["c2.evil"]
    assert session["addressing"]["unaddressed"] == [{"name": "c2.evil",
                                                     "reason": net_runner.net_divert.UNADDRESSED_REASON}]
    assert session["addressing"]["shared_names"] == []


def test_the_capture_writers_losses_are_in_the_log_and_make_the_report_incomplete(tmp_path):
    r = _runner(tmp_path)
    _start(r)
    r.writer.truncated, r.writer.dropped, r.writer.error = 2, 3, "OSError: disk full"
    out = r.stop()
    capture = out["report"]["session"]["capture"]
    assert (capture["truncated"], capture["dropped"], capture["error"]) == (2, 3, "OSError: disk full")
    log = _log(out)
    assert "2 payload(s) truncated" in log and "3 call(s) dropped" in log and "OSError: disk full" in log
    incomplete = out["report"]["incomplete"]
    assert any("truncated" in x for x in incomplete) and any("dropped" in x for x in incomplete)
    assert any("disk full" in x for x in incomplete)


def test_a_connection_whose_tls_could_not_be_set_up_is_logged_and_counted(tmp_path, monkeypatch):
    r = _runner(tmp_path)
    _start(r)
    server = r.servers["http"]
    monkeypatch.setattr(server, "_context_for", lambda name: (_ for _ in ()).throw(OSError("no certificate")))
    conn = server.begin_exchange((r.address_for("c2.evil"), 443), (GUEST, 49310))
    conn.feed(_client_hello())
    conn.close()
    out = r.stop()
    connections = out["report"]["session"]["connections"]
    assert connections["errors"] == 1 and "no certificate" in connections["error_list"][0]["error"]
    assert "TLS could not be set up: no certificate" in _log(out)


def test_isolation_lost_during_or_at_the_end_makes_the_report_incomplete_with_its_reason(tmp_path):
    r = _runner(tmp_path)
    _start(r)
    r.note_isolation_lost(time.time(), "the rule was found missing")
    r.ops.rules.clear()                                  # the sample removed the rule
    out = r.stop()
    incomplete = out["report"]["session"]["incomplete"]
    assert any("the rule was found missing" in x for x in incomplete)
    assert any("TDC-NET-ISOLATE" in x and "gone" in x for x in incomplete)
    assert set(incomplete) <= set(out["report"]["incomplete"])
    assert out["report"]["session"]["isolation"]["lost"] is True
    assert "isolation lost" in _log(out)


def test_a_session_whose_isolation_held_is_not_incomplete_for_it(tmp_path):
    r = _runner(tmp_path)
    _start(r)
    out = r.stop()
    assert out["report"]["session"]["incomplete"] == [] and out["report"]["session"]["isolation"]["lost"] is False


def test_every_extension_of_the_session_is_in_the_report_and_the_log(tmp_path):
    r = _runner(tmp_path)
    _start(r)
    granted = r.extend(120, "operator")
    out = r.stop("operator")
    [entry] = [e for e in out["report"]["session"]["extensions"] if e["reason"] == "operator"]
    assert entry["seconds"] == granted == 120 and entry["operator"] is True
    assert out["report"]["session"]["lifetime"]["quiet_suspended_until"] is not None
    assert "extension: operator +120 s" in _log(out)
    assert out["report"]["session"]["end_reason"] == "operator"


# --- artifacts, storing, pruning, status -------------------------------------------------------------------------------

def test_the_report_is_stored_as_an_import_stores_one_and_written_beside_the_capture(tmp_path):
    r = _runner(tmp_path)
    _start(r, sha256=SHA)
    out = r.stop()
    [stored] = r.stored
    assert stored is out["report"] and stored["id"] == out["report_id"]
    assert stored["filename"] == "capture.pcap" and stored["sample_sha256"] == SHA
    assert os.path.basename(out["dir"]).endswith("_" + SHA[:12])
    assert os.path.isdir(os.path.join(out["dir"], "files"))
    with open(os.path.join(out["dir"], "report.json")) as f:
        assert json.load(f)["id"] == out["report_id"]
    unsampled = _runner(tmp_path / "b")
    _start(unsampled, sha256="")
    assert unsampled.stop()["report"]["sample_sha256"] is None


def test_old_session_folders_are_pruned_and_nothing_else_is(tmp_path, monkeypatch):
    root = tmp_path / "network"
    root.mkdir()
    for i in range(5):
        old = root / ("20260101T00000%dZ_%s" % (i, "cd" * 6))
        old.mkdir()
        (old / "report.json").write_text("{}")
        os.utime(str(old), (1000 + i, 1000 + i))
    (root / "not-a-session").mkdir()
    os.utime(str(root / "not-a-session"), (1, 1))
    r = _runner(tmp_path, keep=3)
    _start(r)
    out = r.stop()
    left = sorted(os.listdir(str(root)))
    assert os.path.basename(out["dir"]) in left and "not-a-session" in left
    assert len(left) == 4
    assert "20260101T000004Z_" + "cd" * 6 in left and "20260101T000000Z_" + "cd" * 6 not in left


def _a_real_session(r, **kw):
    _start(r, **kw)
    return r.stop()


def _failing_start(r, ops):
    ops.fail["install_ca"] = net_system.SystemOpsError("Access is denied")
    with pytest.raises(net_system.SystemOpsError):
        _start(r)
    del ops.fail["install_ca"]


def test_failed_starts_do_not_push_a_real_sessions_evidence_out(tmp_path, capsys):
    """Regressions covered (Ruling 159): a failed start left a folder that ``_prune`` counted, and eight of them
    with keep=5 deleted the capture, events and report of a real session."""
    ops = net_system.FakeSystemOps()
    r = _runner(tmp_path, ops=ops, keep=5)
    first = _a_real_session(r)
    for _ in range(8):
        _failing_start(r, ops)
    second = _a_real_session(r)
    for name in ("capture.pcap", "events.json", "report.json"):
        assert os.path.isfile(os.path.join(first["dir"], name)), name
    assert os.path.isdir(second["dir"])
    assert sorted(os.listdir(str(tmp_path / "network"))) == sorted(os.path.basename(d) for d in (first["dir"], second["dir"]))


def test_a_failed_start_leaves_no_folder_and_says_why_in_the_web_ui_log(tmp_path, capsys):
    ops = net_system.FakeSystemOps()
    r = _runner(tmp_path, ops=ops)
    _failing_start(r, ops)
    assert os.listdir(str(tmp_path / "network")) == []
    out = capsys.readouterr().out
    assert "[network] session start failed:" in out and "start failed: Access is denied" in out
    assert r.status()["last_start_error"] == "Access is denied" and r.status()["last_start_dir"] is None


def _strict_stdout(monkeypatch, encoding="cp1252"):
    import io
    import sys
    out = io.TextIOWrapper(io.BytesIO(), encoding=encoding, errors="strict")
    monkeypatch.setattr(sys, "stdout", out)
    return out


def test_a_failed_start_whose_log_cannot_be_encoded_still_raises_its_own_error_and_leaves_the_runner_idle(
        tmp_path, monkeypatch):
    """Regressions covered (re-review): the web UI log lines were printed before the phase was reset, and a stdout
    with the Windows codepage and strict errors raised UnicodeEncodeError from inside the except branch: the real
    error was masked, the phase stayed ``starting`` and every later start was a SessionBusy."""
    out = _strict_stdout(monkeypatch)
    ops = net_system.FakeSystemOps()
    ops.fail["install_ca"] = net_system.SystemOpsError("Access is denied")
    r = _runner(tmp_path, ops=ops)
    with pytest.raises(net_system.SystemOpsError) as e:
        _start(r, process="\u6076\u610f.exe")
    assert str(e.value) == "Access is denied"
    status = r.status()
    assert status["phase"] == "idle" and status["busy"] is False
    assert status["last_start_error"] == "Access is denied" and status["last_start_dir"] is None
    out.flush()
    assert b"start failed: Access is denied" in out.buffer.getvalue()
    assert os.listdir(str(tmp_path / "network")) == []
    del ops.fail["install_ca"]
    _start(r)
    assert r.status()["running"] is True


def test_a_failed_start_whose_cleanup_raises_still_raises_its_own_error_and_leaves_the_runner_idle(tmp_path,
                                                                                                    monkeypatch):
    ops = net_system.FakeSystemOps()
    ops.fail["install_ca"] = net_system.SystemOpsError("Access is denied")
    r = _runner(tmp_path, ops=ops)
    monkeypatch.setattr(r, "_discard_empty_folder", lambda: (_ for _ in ()).throw(ValueError("odd")))
    with pytest.raises(net_system.SystemOpsError):
        _start(r)
    assert r.status()["phase"] == "idle" and r.status()["last_start_error"] == "Access is denied"
    del ops.fail["install_ca"]
    monkeypatch.undo()
    _start(r)
    assert r.status()["running"] is True


def test_a_stdout_that_fails_is_no_reason_for_a_start_to_fail_differently(tmp_path, monkeypatch):
    import sys

    class Broken:
        encoding = "ascii"

        def write(self, text):
            raise OSError("closed")

        def flush(self):
            raise OSError("closed")
    monkeypatch.setattr(sys, "stdout", Broken())
    ops = net_system.FakeSystemOps()
    ops.fail["install_ca"] = net_system.SystemOpsError("Access is denied")
    r = _runner(tmp_path, ops=ops)
    with pytest.raises(net_system.SystemOpsError):
        _start(r)
    assert r.status()["phase"] == "idle"


def test_a_process_name_that_cannot_be_written_as_text_is_logged_and_the_start_goes_on(tmp_path):
    """A lone surrogate (JSON ``"\\ud800"``) cannot be encoded as UTF-8: the log writes what it can, and the take-back
    of a failed start is not skipped because the log raised."""
    ops = net_system.FakeSystemOps()
    r = _runner(tmp_path, ops=ops)
    _start(r, process="x\ud800.exe")
    assert r.status()["running"] is True
    out = r.stop()
    with open(os.path.join(out["dir"], "session.log"), encoding="utf-8") as f:
        assert "session " in f.read()
    ops.fail["add_firewall_rule"] = net_system.SystemOpsError("no rule")
    with pytest.raises(net_system.SystemOpsError):
        _start(r, process="x\ud800.exe")
    assert ops.cas == {} and ops.rules == {} and r.status()["phase"] == "idle"


def test_a_failed_start_after_the_capture_began_keeps_what_it_wrote(tmp_path):
    ops = net_system.FakeSystemOps()
    r = _runner(tmp_path, ops=ops)

    def broken(runner):
        raise RuntimeError("sockets refused")
    r.network = broken
    with pytest.raises(RuntimeError):
        _start(r)
    [folder] = os.listdir(str(tmp_path / "network"))
    directory = tmp_path / "network" / folder
    assert (directory / "capture.pcap").exists() and "sockets refused" in (directory / "session.log").read_text()
    assert r.status()["last_start_dir"] == str(directory)
    r.network = None
    for _ in range(3):                                      # a folder without a report is never counted or pruned
        _a_real_session(r)
    assert (directory / "capture.pcap").exists()


def test_a_folder_without_a_report_is_not_pruned_nor_counted(tmp_path):
    root = tmp_path / "network"
    for i in range(3):
        d = root / ("20260101T00000%dZ_%s" % (i, "cd" * 6))
        d.mkdir(parents=True)
        (d / "report.json").write_text("{}")
        os.utime(str(d), (1000 + i, 1000 + i))
    running = root / ("20260101T000009Z_" + "ef" * 6)
    running.mkdir()
    (running / "capture.pcap").write_bytes(b"x")
    os.utime(str(running), (1, 1))
    r = _runner(tmp_path, keep=2)
    _start(r)
    r.stop()
    left = sorted(os.listdir(str(root)))
    assert running.name in left
    assert "20260101T000000Z_" + "cd" * 6 not in left and "20260101T000001Z_" + "cd" * 6 not in left
    assert len(left) == 3


def test_the_status_says_what_runs_how_long_it_has_left_and_what_ran_last(tmp_path):
    r = _runner(tmp_path)
    assert r.status()["running"] is False and r.status()["phase"] == "idle"
    _start(r)
    status = r.status()
    assert status["running"] is True and status["mode"] == "isolated" and status["sha256"] == SHA
    assert 0 < status["remaining"] <= net_session.START_BUDGET_S
    assert status["events"] == 0 and status["log"] == [] and status["incomplete"] == []
    r.note_contact(time.time())
    assert r.status()["events"] == 1
    out = r.stop()
    status = r.status()
    assert status["running"] is False and status["last"]["report_id"] == out["report_id"]
    assert status["last"]["dir"] == out["dir"] and status["last"]["failed"] == []


# --- the recorder's events are budgeted per connection, as a capture's flows are (fix round 1) -----------------------

def _encoded_request(i, values=20):
    import base64
    query = "&".join("v%d=%s" % (j, base64.b64encode(('{"host":"c2-%d-%d.evil","cmd":"run beacon now"}'
                                                       % (i, j)).encode()).decode()) for j in range(values))
    return _get("c2.evil", "/t?" + query)


def _summary(report):
    return (report["event_summary"].get("http"), report["event_summary"].get("decoded"), report["decoded_capped"],
            report["flows_capped"], report["events_capped"], report["incomplete"])


def test_many_https_connections_are_decoded_counted_and_complete_as_the_same_requests_in_plaintext(tmp_path):
    plain = _runner(tmp_path / "plain", ops=_SampleOwns())
    _start(plain)
    for i in range(60):
        plain.servers["http"].handle(_encoded_request(i), (plain.address_for("c2.evil"), 80), (GUEST, 40000 + i))
    a = plain.stop()["report"]
    tls = _runner(tmp_path / "tls", ops=_SampleOwns())
    _start(tls)
    for i in range(60):
        _https(tls, "c2.evil", _encoded_request(i), 40000 + i)
    b = tls.stop()["report"]
    assert _summary(a) == _summary(b) == (60, 1200, False, 0, False, [])


def test_one_https_connection_is_held_to_the_events_of_one_flow_as_a_plaintext_one(tmp_path, monkeypatch):
    monkeypatch.setattr(net_analyze, "MAX_EVENTS_PER_FLOW", 5)
    requests = b"".join(_get("c2.evil", "/t%d" % i) for i in range(8))
    plain = _runner(tmp_path / "plain", ops=_SampleOwns())
    _start(plain)
    plain.servers["http"].handle(requests, (plain.address_for("c2.evil"), 80), (GUEST, 40100))
    a = plain.stop()["report"]
    tls = _runner(tmp_path / "tls", ops=_SampleOwns())
    _start(tls)
    _https(tls, "c2.evil", requests, 40100)
    b = tls.stop()["report"]
    assert a["event_summary"]["http"] == b["event_summary"]["http"] == 5
    assert a["flows_capped"] == b["flows_capped"] == 1
    assert a["incomplete"] == b["incomplete"] and a["incomplete"]


def test_an_attempt_to_a_passthrough_address_is_a_blocked_attempt_marked_as_on_the_allowlist(tmp_path):
    """Ruling 153: nothing is forwarded in Phase 2, so a connection to an allowlisted address was blocked like any
    other and is listed, with why it is there; the explanation of a passthrough name (DNS) is not its explanation."""
    r = _runner(tmp_path)
    _start(r, mode="isolated+passthrough", passthrough=["203.0.113.50", "teamserver.example"])
    guest = r.diverter.state()["address"]
    r.ops.syn_sent_rows = [(guest, 50010, "203.0.113.50", 443, 4242), (guest, 50011, "203.0.113.9", 443, 4242)]
    assert r.poll_syn_sent()["blocked"] == 2
    session = r.stop()["report"]["session"]
    listed, other = session["blocked"]["attempts"]
    assert (listed["dest"], listed["port"], listed["passthrough"]) == ("203.0.113.50", 443, True)
    assert listed["note"] == net_runner.PASSTHROUGH_ADDRESS_NOTE != net_runner.PASSTHROUGH_NOTE
    assert "allowlist" in listed["note"] and "not forwarded" in listed["note"]
    assert "DNS" not in listed["note"] and "lookup" not in listed["note"]
    assert other["passthrough"] is False and "note" not in other
    assert session["passthrough"]["addresses"] == ["203.0.113.50"]
    assert session["passthrough"]["address_note"] == net_runner.PASSTHROUGH_ADDRESS_NOTE


# --- who opened the connection (Task 15) -----------------------------------------------------------------------------

def _record(pid, image, sport, dest_ip, dest_port, ts):
    return {"ts": ts, "pid": pid, "image": image, "protocol": "tcp", "initiated": True, "src_ip": GUEST,
            "src_port": sport, "dest_ip": dest_ip, "dest_port": dest_port, "dest_hostname": ""}


def _attribution(report):
    return report["session"]["attribution"]


def test_the_captures_events_get_the_owner_of_their_connection_by_its_four_numbers(tmp_path):
    ops = net_system.FakeSystemOps(images={100: r"C:\x\a.exe", 200: r"C:\x\b.exe"})
    r = _runner(tmp_path, ops=ops)
    _start(r)
    one, two = r.address_for("c2.evil"), r.address_for("api.ipify.org")
    ops.tcp_owners[(GUEST, 49500, one, 80)] = 100
    ops.tcp_owners[(GUEST, 49501, two, 80)] = 200
    r.servers["http"].handle(_get("c2.evil", "/gate.php"), (one, 80), (GUEST, 49500))
    r.servers["http"].handle(_get("api.ipify.org", "/"), (two, 80), (GUEST, 49501))
    report = r.stop()["report"]
    http = {e["dest"]: e for e in report["events"] if e["type"] == "http"}
    conns = {e["sport"]: e for e in report["events"] if e["type"] == "conn"}
    assert (http["c2.evil"]["pid"], http["c2.evil"]["process"]) == (100, "a.exe")
    assert (http["api.ipify.org"]["pid"], http["api.ipify.org"]["process"]) == (200, "b.exe")
    assert (conns[49500]["pid"], conns[49501]["pid"]) == (100, 200)
    assert all(e["attribution"] == "observed" for e in list(http.values()) + list(conns.values()))
    assert _attribution(report)["table"]["observed"] == 2


def test_the_programs_own_pid_from_the_table_for_the_guests_end_is_tdcs_own_traffic(tmp_path):
    # the guest's end is asked first (Ruling 88), so this program's pid for it is TDC's own client (I2)
    ops = net_system.FakeSystemOps(images={os.getpid(): r"C:\Python\python.exe"})
    r = _runner(tmp_path, ops=ops)
    _start(r)
    address = r.address_for("c2.evil")
    ops.tcp_owners[(GUEST, 49510, address, 80)] = os.getpid()
    r.servers["http"].handle(_get("c2.evil", "/gate.php", "POST", b"id=42&st=ok"), (address, 80), (GUEST, 49510))
    out = r.stop()
    report = out["report"]
    [http] = [e for e in report["events"] if e["type"] == "http"]
    assert (http["pid"], http["process"], http["attribution"]) == (os.getpid(), "python.exe", "observed")
    assert http["origin"] == "own" and "own pid" in http["attribution_reason"]
    assert report["rule_hits"] == [] and not any("c2.evil" in i["value"] for i in report["iocs"])
    table = _attribution(report)["table"]
    assert table["own_pid"] == 1
    traffic = report["session"]["traffic"]
    assert traffic["set_aside"]["own"] == 2 and traffic["unattributed"]["without_process"] == 0
    assert not any("not scored" in reason for reason in report["incomplete"])
    assert "own pid" in _log(out)


def test_a_sysmon_match_that_names_two_processes_is_not_attributed(tmp_path):
    holder = {}
    r = _runner(tmp_path, sysmon_reader=lambda start, end: holder["records"])
    _start(r)
    address = r.address_for("c2.evil")
    now = time.time()
    holder["records"] = [_record(10, r"C:\x\one.exe", 49520, address, 80, now),
                         _record(11, r"C:\x\two.exe", 49520, address, 80, now)]
    r.servers["http"].handle(_get("c2.evil", "/gate.php"), (address, 80), (GUEST, 49520))
    report = r.stop()["report"]
    [http] = [e for e in report["events"] if e["type"] == "http"]
    assert http["pid"] is None and http["attribution"] == "none"
    assert "ambiguous" in http["attribution_reason"] and "10" in http["attribution_reason"]
    assert _attribution(report)["connections"]["ambiguous"] == 1


def test_a_stop_without_a_sysmon_reader_correlates_nothing_and_the_events_say_why(tmp_path):
    r = _runner(tmp_path)
    _start(r)
    address = r.address_for("c2.evil")
    r.servers["http"].handle(_get("c2.evil", "/gate.php"), (address, 80), (GUEST, 49530))
    report = r.stop()["report"]
    events = [e for e in report["events"] if e["type"] in ("http", "conn")]
    assert len(events) == 2
    for event in events:
        assert event["pid"] is None and event["attribution"] == "none"
        assert "no Sysmon reader" in event["attribution_reason"]
    assert _attribution(report)["sysmon"]["reader"] is False


def test_a_table_that_fails_falls_back_to_sysmon_and_the_connection_is_served(tmp_path):
    ops = net_system.FakeSystemOps(fail={"tcp_owner": net_system.SystemOpsError("GetExtendedTcpTable failed")})
    holder = {}
    r = _runner(tmp_path, ops=ops, sysmon_reader=lambda start, end: holder["records"])
    _start(r)
    address = r.address_for("c2.evil")
    holder["records"] = [_record(31, r"C:\x\late.exe", 49540, address, 80, time.time())]
    answer = r.servers["http"].handle(_get("c2.evil", "/gate.php"), (address, 80), (GUEST, 49540))
    assert answer == net_servers.NO_TASK
    report = r.stop()["report"]
    [http] = [e for e in report["events"] if e["type"] == "http"]
    assert (http["pid"], http["process"], http["attribution"]) == (31, "late.exe", "correlated")
    assert "GetExtendedTcpTable failed" in http["attribution_reason"]
    assert _attribution(report)["table"]["failed"] == 1


def test_a_sysmon_reader_that_fails_is_said_on_the_events_and_in_the_summary(tmp_path):
    def reader(start, end):
        raise RuntimeError("Sysmon is not running")

    r = _runner(tmp_path, sysmon_reader=reader)
    _start(r)
    address = r.address_for("c2.evil")
    r.servers["http"].handle(_get("c2.evil", "/gate.php"), (address, 80), (GUEST, 49550))
    report = r.stop()["report"]
    [http] = [e for e in report["events"] if e["type"] == "http"]
    assert http["attribution"] == "none" and "Sysmon is not running" in http["attribution_reason"]
    assert "Sysmon is not running" in _attribution(report)["sysmon"]["error"]


def test_the_programs_own_connections_in_sysmon_are_tdcs_own_traffic(tmp_path):
    holder = {}
    r = _runner(tmp_path, sysmon_reader=lambda start, end: holder["records"])
    _start(r)
    address = r.address_for("c2.evil")
    holder["records"] = [_record(os.getpid(), r"C:\Python\python.exe", 49560, address, 80, time.time())]
    r.servers["http"].handle(_get("c2.evil", "/gate.php"), (address, 80), (GUEST, 49560))
    [http] = [e for e in r.stop()["report"]["events"] if e["type"] == "http"]
    assert (http["pid"], http["attribution"], http["origin"]) == (os.getpid(), "correlated", "own")


def test_the_tool_update_checks_lookups_without_a_process_are_no_indicator_and_nothing_incomplete(tmp_path):
    r = _runner(tmp_path, own_hosts=("api.github.com",))
    _start(r)
    import dpkt
    query = dpkt.dns.DNS(id=9, qd=[dpkt.dns.DNS.Q(name="api.github.com", type=dpkt.dns.DNS_A)])
    assert r.servers["dns"].answer(bytes(query), ("127.0.0.1", 53), (GUEST, 50002)) is not None
    report = r.stop()["report"]
    [lookup] = [e for e in report["events"] if e["type"] == "dns"]
    assert lookup["pid"] is None and lookup["origin"] == "housekeeping"
    assert not any("github" in i["value"] for i in report["iocs"])
    assert report["session"]["traffic"]["unattributed"]["without_process"] == 0
    assert not any("not scored" in reason for reason in report["incomplete"])


# --- whose traffic it is (Task 16, Ruling 165) -----------------------------------------------------------------------

def _tree_provider(asked, *members, agents=None):
    def provide(process, sha256, start_ts, end_ts, agent_pids=()):
        asked.append((process, sha256, start_ts, end_ts))
        if agents is not None:
            agents.append(list(agent_pids))
        return {"members": [dict(zip(("pid", "process", "why"), m)) for m in members]}
    return provide


def _mixed_session(tmp_path, asked=None, recon=False):
    """A sample's beacon, Windows' connectivity check and the agent's own request in one session; with ``recon`` the
    sample looks up its own address too, at another service than the agent's."""
    ops = net_system.FakeSystemOps(listeners=[("0.0.0.0", 8080, AGENT_PID)],
                                   images={SAMPLE_PID: r"C:\Users\Public\x.exe",
                                           SVCHOST_PID: r"C:\Windows\System32\svchost.exe",
                                           AGENT_PID: r"C:\DetonatorAgent\DetonatorAgent.exe"})
    r = _runner(tmp_path, ops=ops, tree_provider=_tree_provider(asked if asked is not None else [],
                                                                (SAMPLE_PID, "x.exe", "sample")))
    _start(r)
    for sport, name, pid, request in (
            (49600, "c2.evil", SAMPLE_PID, _get("c2.evil", "/gate.php", "POST", b"id=42&st=ok")),
            (49601, "www.msftconnecttest.com", SVCHOST_PID, _get("www.msftconnecttest.com", "/connecttest.txt")),
            (49602, "api.ipify.org", AGENT_PID, _get("api.ipify.org", "/?format=json"))) + (
            ((49603, "ipinfo.io", SAMPLE_PID, _get("ipinfo.io", "/json")),) if recon else ()):
        address = r.address_for(name)
        ops.tcp_owners[(GUEST, sport, address, 80)] = pid
        r.servers["http"].handle(request, (address, 80), (GUEST, sport))
    return r


def test_the_report_scores_only_the_samples_events_and_events_json_keeps_them_all(tmp_path):
    r = _mixed_session(tmp_path)
    out = r.stop()
    report = out["report"]
    origins = {e["dest"]: e["origin"] for e in report["events"] if e["type"] == "http"}
    assert origins == {"c2.evil": "sample", "www.msftconnecttest.com": "housekeeping", "api.ipify.org": "own"}
    assert "net.gate_post" in _rule_ids(report) and "net.ip_lookup" not in _rule_ids(report)
    assert "recon_service" not in _kinds(report)
    values = {i["value"] for i in report["iocs"]}
    assert not any("ipify" in v or "msftconnecttest" in v for v in values)
    with open(os.path.join(out["dir"], "events.json")) as f:
        written = json.load(f)
    assert {e["dest"] for e in written if e["type"] == "http"} == set(origins)
    traffic = report["session"]["traffic"]
    assert traffic["set_aside"]["own"] == 2 and traffic["set_aside"]["housekeeping"] == 2    # conn + http each
    assert traffic["scored"] == sum(1 for e in report["events"] if e.get("origin") == "sample")
    assert "events" not in traffic
    assert {s["pid"] for s in traffic["own"]["services"] if s["port"] == 8080} == {AGENT_PID}
    assert "not scored" in report["note"]
    assert "traffic:" in _log(out)


def test_in_tree_says_which_events_are_the_samples_and_is_set_before_the_rules_run(tmp_path):
    """G9 (the Phase 1 plan's ``in_tree``, "Phase 2 fills it"): every event of a session says whether it is the
    sample's tree's, from its origin, and a rule on ``in_tree`` sees it, so the classification came first."""
    import net_rules
    rules = tmp_path / "tree.yaml"
    rules.write_text("rules:\n  - {id: t.in_tree, name: in tree, event: http, match: {in_tree: true}}\n")
    ruleset = net_rules.load_rules([str(rules)])
    assert ruleset.errors == []
    ops = net_system.FakeSystemOps(listeners=[("0.0.0.0", 8080, AGENT_PID)],
                                   images={SAMPLE_PID: r"C:\Users\Public\x.exe",
                                           SVCHOST_PID: r"C:\Windows\System32\svchost.exe",
                                           AGENT_PID: r"C:\DetonatorAgent\DetonatorAgent.exe"})
    r = _runner(tmp_path, ops=ops, rules=ruleset,
                tree_provider=_tree_provider([], (SAMPLE_PID, "x.exe", "sample")))
    _start(r)
    for sport, name, pid in ((49640, "c2.evil", SAMPLE_PID), (49641, "www.msftconnecttest.com", SVCHOST_PID)):
        address = r.address_for(name)
        ops.tcp_owners[(GUEST, sport, address, 80)] = pid
        r.servers["http"].handle(_get(name, "/x"), (address, 80), (GUEST, sport))
    report = r.stop()["report"]
    events = report["events"]
    assert events and all(e["in_tree"] is (e["origin"] == "sample") for e in events), \
        [(e["type"], e.get("origin"), e.get("in_tree")) for e in events]
    assert {e["dest"]: e["in_tree"] for e in events if e["type"] == "http"} == {
        "c2.evil": True, "www.msftconnecttest.com": False}
    [hit] = [h for h in report["rule_hits"] if h["rule_id"] == "t.in_tree"]
    assert hit["count"] == 1 and hit["process"] == "x.exe"


def test_a_classification_that_fails_leaves_in_tree_false(tmp_path, monkeypatch):
    def broken(self, events, ends):
        for event in events:
            event["origin"], event["in_tree"] = "sample", True
        raise RuntimeError("tree in pieces")

    monkeypatch.setattr(net_session.Traffic, "classify_events", broken)
    r = _runner(tmp_path)
    _start(r)
    address = r.address_for("c2.evil")
    r.servers["http"].handle(_get("c2.evil", "/gate.php", "POST", b"id=42&st=ok"), (address, 80), (GUEST, 49642))
    report = r.stop()["report"]
    assert report["events"] and all(e["in_tree"] is False for e in report["events"])


def test_the_verdict_path_never_sees_the_evidence_of_what_is_not_the_samples(tmp_path):
    report = _mixed_session(tmp_path, recon=True).stop()["report"]
    findings = memory_evidence.collect({"network": report}, process="x.exe")
    assert any("ipinfo" in str(f.get("dest")) for f in findings)
    assert not any("ipify" in str(f.get("dest")) or "msftconnecttest" in str(f.get("dest")) for f in findings)


def test_the_tree_is_asked_at_the_stop_for_the_sample_and_the_sessions_span(tmp_path):
    asked = []
    r = _mixed_session(tmp_path, asked)
    started = r.status()["started"]
    report = r.stop()["report"]
    [(process, sha256, start_ts, end_ts)] = asked
    assert (process, sha256) == ("x.exe", SHA) and start_ts <= started <= end_ts
    assert report["session"]["traffic"]["tree"]["members"] == [{"pid": SAMPLE_PID, "process": "x.exe",
                                                                "why": "sample"}]


def test_events_that_could_not_be_attributed_are_not_scored_and_the_report_says_so_plainly(tmp_path):
    r = _runner(tmp_path)
    _start(r)
    address = r.address_for("c2.evil")
    r.servers["http"].handle(_get("c2.evil", "/gate.php", "POST", b"id=42&st=ok"), (address, 80), (GUEST, 49610))
    out = r.stop()
    report = out["report"]
    assert report["rule_hits"] == [] and report["evidence_findings"] == []
    traffic = report["session"]["traffic"]
    assert traffic["scored"] == 0 and traffic["set_aside"]["unattributed"] == 2
    assert traffic["unattributed"]["without_process"] == 2
    assert "Sysmon" in traffic["unattributed"]["reasons"][0]["reason"]
    assert any("2 event(s)" in reason and "not scored" in reason for reason in report["incomplete"])
    assert "2 event(s)" in report["note"] and "without a process" in report["note"]
    assert "incomplete: 2 event(s)" in _log(out)


def test_a_tree_provider_that_fails_is_said_and_the_sample_is_known_by_its_name(tmp_path):
    def failing(*args, **kw):
        raise RuntimeError("Sysmon is not running")

    ops = net_system.FakeSystemOps(images={SAMPLE_PID: r"C:\Users\Public\x.exe"})
    r = _runner(tmp_path, ops=ops, tree_provider=failing)
    _start(r)
    address = r.address_for("c2.evil")
    ops.tcp_owners[(GUEST, 49620, address, 80)] = SAMPLE_PID
    r.servers["http"].handle(_get("c2.evil", "/gate.php", "POST", b"id=42&st=ok"), (address, 80), (GUEST, 49620))
    out = r.stop()
    report = out["report"]
    assert "net.gate_post" in _rule_ids(report)
    tree = report["session"]["traffic"]["tree"]
    assert "Sysmon is not running" in tree["error"] and "x.exe" in tree["note"]
    assert "Sysmon is not running" in _log(out)


def test_a_classification_that_fails_scores_every_event_and_the_report_says_none_was_classified(tmp_path, monkeypatch):
    def broken(self, events, ends):
        raise RuntimeError("tree in pieces")

    monkeypatch.setattr(net_session.Traffic, "classify_events", broken)
    r = _runner(tmp_path)
    _start(r)
    address = r.address_for("c2.evil")
    r.servers["http"].handle(_get("c2.evil", "/gate.php", "POST", b"id=42&st=ok"), (address, 80), (GUEST, 49630))
    report = r.stop()["report"]
    assert "net.gate_post" in _rule_ids(report)
    assert any("classification" in e and "tree in pieces" in e for e in report["errors"])
    traffic = report["session"]["traffic"]
    assert traffic["scored"] == len(report["events"]) and traffic["unclassified"] == len(report["events"])
    assert sum(traffic["set_aside"].values()) == 0
    assert "not classified" in report["note"]


def test_the_tree_is_asked_with_the_agents_pid_so_a_sample_without_a_hash_is_found_as_its_child(tmp_path):
    asked, agents = [], []
    ops = net_system.FakeSystemOps(listeners=[("0.0.0.0", 8080, AGENT_PID)])
    r = _runner(tmp_path, ops=ops, tree_provider=_tree_provider(asked, (SAMPLE_PID, "x.exe", "sample"),
                                                                agents=agents))
    _start(r)
    r.stop()
    assert agents == [[AGENT_PID]]


def test_an_unknown_tree_while_events_of_other_processes_were_set_aside_makes_the_report_incomplete(tmp_path):
    ops = net_system.FakeSystemOps(images={950: r"C:\Windows\System32\rundll32.exe"})
    r = _runner(tmp_path, ops=ops, tree_provider=lambda *a, **kw: {
        "members": [], "note": "no process of the sample (x.exe) started between a and b"})
    _start(r)
    address = r.address_for("c2.evil")
    ops.tcp_owners[(GUEST, 49630, address, 80)] = 950
    r.servers["http"].handle(_get("c2.evil", "/gate.php", "POST", b"id=42&st=ok"), (address, 80), (GUEST, 49630))
    out = r.stop()
    report = out["report"]
    assert report["session"]["traffic"]["unattributed"]["outside_tree"] == 2
    [reason] = [x for x in report["incomplete"] if "tree" in x]
    assert "2 event(s)" in reason and "no process of the sample (x.exe)" in reason
    assert "incomplete: " in _log(out)


# --- a note is trusted only from TDC's own folder (Task 19 fix 2, Ruling 176) -----------------------------------------

SYSTEM, ADMINS, USERS, SAMPLE_USER = "S-1-5-18", "S-1-5-32-544", "S-1-5-32-545", "S-1-5-21-1-2-3-1001"
FORGED = {"index": 7, "cleaned": False,
          "addressing": dict(DHCP, dhcp=False, dns=["203.0.113.53"], dns_static=["203.0.113.53"])}


def _notes(tmp_path):
    folder = tmp_path / "TDC" / "network"
    folder.mkdir(parents=True, exist_ok=True)
    return str(tmp_path / "TDC"), str(folder), str(folder / "session_adapter.json"), str(folder / "session_ca.json")


@pytest.mark.parametrize("where,security", [
    ("note", {"owner": SAMPLE_USER, "writers": [SAMPLE_USER]}),
    ("note", {"owner": SYSTEM, "writers": [SYSTEM, ADMINS, USERS]}),
    ("folder", {"owner": SAMPLE_USER, "writers": [SAMPLE_USER, SYSTEM]}),
    ("parent", {"owner": SAMPLE_USER, "writers": [SAMPLE_USER]}),
])
def test_a_planted_adapter_note_is_refused_like_an_unreadable_one_by_the_start_and_the_recovery(
        tmp_path, capsys, where, security):
    parent, folder, adapter, ca = _notes(tmp_path)
    with open(adapter, "w") as f:
        json.dump(FORGED, f)
    ops = net_system.FakeSystemOps(addressing=DHCP,
                                   security={{"note": adapter, "folder": folder, "parent": parent}[where]: security})
    r = _runner(tmp_path, ops=ops, state_path=adapter, ca_state_path=ca)
    with pytest.raises(net_system.SystemOpsError) as e:
        _start(r)
    text = str(e.value)
    assert adapter in text and "Nothing was changed" in text and ("owned by" in text or "may be written" in text)
    assert ops.calls == []
    recovery = r.recover()
    # a folder that must not be believed refuses the CA's note beside it too, whether or not one is there (fix 3)
    assert [f["step"] for f in recovery["failed"]] == (["adapter"] if where == "note" else ["adapter", "ca"])
    assert _calls(ops, "restore_addressing") == [] and "WARNING" in capsys.readouterr().out
    with open(adapter) as f:
        assert json.load(f) == FORGED                       # left as it is, for whoever looks into it


def test_a_folder_tdc_made_with_a_wrong_acl_is_repaired_and_its_own_note_is_trusted(tmp_path):
    parent, folder, adapter, ca = _notes(tmp_path)
    with open(adapter, "w") as f:
        json.dump({"index": 7, "addressing": DHCP, "cleaned": False}, f)
    ops = net_system.FakeSystemOps(addressing=LEFT_STATIC,
                                   security={folder: {"owner": SYSTEM, "writers": [SYSTEM, ADMINS, USERS]}})
    recovery = _runner(tmp_path, ops=ops, state_path=adapter, ca_state_path=ca).recover()
    assert recovery["failed"] == [] and [c[1:] for c in _calls(ops, "restore_addressing")] == [(7, DHCP)]
    assert [folder] in ops.secured
    assert ops.path_security([folder])[0]["writers"] == [SYSTEM, ADMINS]


def test_the_folders_of_the_notes_are_secured_before_a_note_is_first_written(tmp_path):
    parent, folder = str(tmp_path / "TDC"), str(tmp_path / "TDC" / "network")     # not there yet: made secure
    adapter, ca = os.path.join(folder, "session_adapter.json"), os.path.join(folder, "session_ca.json")
    seen = []

    class Ops(net_system.FakeSystemOps):
        def set_static(self, *args):
            seen.append(list(self.secured))
            super().set_static(*args)

    r = _runner(tmp_path, ops=Ops(addressing=DHCP), state_path=adapter, ca_state_path=ca)
    _start(r)
    assert seen and [parent, folder] in seen[0] and os.path.exists(adapter)


def test_a_folder_someone_else_made_first_is_not_taken_over_and_the_start_says_so(tmp_path):
    parent, folder, adapter, ca = _notes(tmp_path)
    ops = net_system.FakeSystemOps(addressing=DHCP, security={parent: {"owner": SAMPLE_USER, "writers": [SAMPLE_USER]}})
    r = _runner(tmp_path, ops=ops, state_path=adapter, ca_state_path=ca)
    with pytest.raises(net_system.SystemOpsError) as e:
        _start(r)
    assert "owned by" in str(e.value) and SAMPLE_USER in str(e.value)
    assert _calls(ops, "set_static") == [] and ops.cas == {}


# --- links planted for TDC's folders, and a note changed while it is checked (Task 19 fix 3) --------------------------

def test_a_link_planted_for_the_folder_of_the_notes_is_refused_and_never_followed(tmp_path, capsys):
    elsewhere = tmp_path / "service-data"
    elsewhere.mkdir()
    with open(str(elsewhere / "session_adapter.json"), "w") as f:
        json.dump(FORGED, f)
    (tmp_path / "TDC").mkdir()
    os.symlink(str(elsewhere), str(tmp_path / "TDC" / "network"))
    adapter = str(tmp_path / "TDC" / "network" / "session_adapter.json")
    ca = str(tmp_path / "TDC" / "network" / "session_ca.json")
    ops = net_system.FakeSystemOps(addressing=DHCP)
    r = _runner(tmp_path, ops=ops, state_path=adapter, ca_state_path=ca)
    with pytest.raises(net_system.SystemOpsError) as e:
        _start(r)
    assert "link" in str(e.value) and "Nothing was changed" in str(e.value)
    recovery = r.recover()
    assert sorted(f["step"] for f in recovery["failed"]) == ["adapter", "ca"]
    assert [c for c in ops.calls if c[0] not in _READING] == [] and ops.secured == []
    assert sorted(os.listdir(str(elsewhere))) == ["session_adapter.json"]      # nothing written into the target


def test_the_folders_are_checked_even_without_a_note_and_a_loose_one_of_tdcs_own_is_repaired_at_once(tmp_path):
    parent, folder, adapter, ca = _notes(tmp_path)
    ops = net_system.FakeSystemOps(addressing=DHCP,
                                   security={folder: {"owner": SYSTEM, "writers": [SYSTEM, ADMINS, USERS]}})
    recovery = _runner(tmp_path, ops=ops, state_path=adapter, ca_state_path=ca).recover()
    assert recovery["failed"] == [] and [folder] in ops.secured      # repaired at the read, before any write
    taken = net_system.FakeSystemOps(addressing=DHCP, security={folder: {"owner": SAMPLE_USER, "writers": [USERS]}})
    recovery = _runner(tmp_path, ops=taken, state_path=adapter, ca_state_path=ca).recover()
    assert sorted(f["step"] for f in recovery["failed"]) == ["adapter", "ca"]
    assert all(SAMPLE_USER in f["error"] for f in recovery["failed"])


class _InheritingOps(net_system.FakeSystemOps):
    """Like Windows: a folder's protected list, once set, is handed down to the inherited entries of what is in it."""

    def secure_dirs(self, paths):
        handed = {w for p in paths for w in (self.security.get(p) or {}).get("writers", [])}
        super().secure_dirs(paths)
        for path in list(self.security):
            if os.path.dirname(path) in paths and os.path.isfile(path):
                own = [w for w in self.security[path].get("writers", []) if w not in handed]   # its own entries stay
                self.security[path] = {"owner": self.security[path].get("owner", SYSTEM),
                                       "writers": [SYSTEM, ADMINS] + [w for w in own if w not in (SYSTEM, ADMINS)]}


def test_a_note_others_could_write_before_its_folder_was_repaired_is_refused_and_the_folder_left_as_found(tmp_path):
    parent, folder, adapter, ca = _notes(tmp_path)
    with open(adapter, "w") as f:
        json.dump(FORGED, f)
    loose = {"owner": SYSTEM, "writers": [SYSTEM, ADMINS, USERS]}
    ops = _InheritingOps(addressing=LEFT_STATIC, security={folder: dict(loose), adapter: dict(loose)})
    for _ in range(2):                                      # and again: nothing the first look did lets it pass
        recovery = _runner(tmp_path, ops=ops, state_path=adapter, ca_state_path=ca).recover()
        # the CA's read (fix 5: not refused for it) does not repair the folder, which would hand the protected list
        # down to the adapter's note
        assert [f["step"] for f in recovery["failed"]] == ["adapter"]
        assert USERS in recovery["failed"][0]["error"] and "may be written" in recovery["failed"][0]["error"]
    assert _calls(ops, "restore_addressing") == [] and ops.secured == []
    assert ops.security[adapter]["writers"] == loose["writers"]             # left as found, for whoever looks


def test_after_its_folder_is_repaired_the_note_is_asked_about_only_to_see_it_is_still_there(tmp_path):
    parent, folder, adapter, ca = _notes(tmp_path)
    with open(adapter, "w") as f:
        json.dump({"index": 7, "addressing": DHCP, "cleaned": False}, f)
    asked = []

    class Ops(_InheritingOps):
        def path_security(self, paths):
            asked.append(list(paths))
            answer = super().path_security(paths)
            if self.secured and paths == [adapter]:
                # after the repair: someone else may write it now, which only the look before the repair judges
                answer[0]["writers"] = [SYSTEM, ADMINS, USERS]
            return answer

    ops = Ops(addressing=LEFT_STATIC, security={folder: {"owner": SYSTEM, "writers": [SYSTEM, ADMINS, USERS]}})
    recovery = _runner(tmp_path, ops=ops, state_path=adapter, ca_state_path=ca).recover()
    assert recovery["failed"] == [] and [folder] in ops.secured and [adapter] in asked
    assert [c[1:] for c in _calls(ops, "restore_addressing")] == [(7, DHCP)]
    gone = Ops(addressing=LEFT_STATIC, security={folder: {"owner": SYSTEM, "writers": [SYSTEM, ADMINS, USERS]}})

    def vanish(paths, real=gone.secure_dirs):
        real(paths)
        os.remove(adapter)
    gone.secure_dirs = vanish
    with open(adapter, "w") as f:
        json.dump({"index": 7, "addressing": DHCP, "cleaned": False}, f)
    recovery = _runner(tmp_path, ops=gone, state_path=adapter, ca_state_path=ca).recover()
    assert [f["step"] for f in recovery["failed"]] == ["adapter"] and "changed while" in recovery["failed"][0]["error"]


def test_a_refused_adapter_note_does_not_stop_the_ca_step_and_its_folder_is_not_repaired_under_it(tmp_path, capsys):
    """Fix round 5: the CA step reads its own note from the loose folder without the repair (it removes only TDC
    session CAs), so a session CA a dead session left is not kept trusted because the adapter note beside it is
    refused; the repair, which would hand the protected list down to that adapter note, is not made."""
    parent, folder, adapter, ca = _notes(tmp_path)
    ops = _InheritingOps(addressing=DHCP)
    _start(_runner(tmp_path, ops=ops, state_path=adapter, ca_state_path=ca))         # killed: never stopped
    assert ops.cas and os.path.exists(ca)
    other = "AB" * 20                                   # a second leftover: the note is written again after the first
    ops.roots[other] = 'CN="TDC fake internet, session CA 1a2b3c4d", O=Detonation Chamber'
    with open(ca) as f:
        listed = json.load(f)["thumbprints"]
    with open(ca, "w") as f:
        json.dump({"thumbprints": listed + [other]}, f)
    net_system._trusted_dirs.pop(ops, None)                                         # the web UI starts again
    net_system._trusted_notes.pop(ops, None)
    secured = list(ops.secured)
    loose = {"owner": SYSTEM, "writers": [SYSTEM, ADMINS, USERS]}
    ops.security.update({folder: dict(loose), adapter: dict(loose)})
    recovery = _runner(tmp_path, ops=ops, state_path=adapter, ca_state_path=ca).recover()
    assert [f["step"] for f in recovery["failed"]] == ["adapter"] and USERS in recovery["failed"][0]["error"]
    assert ops.cas == {} and ops.roots == {} and "ca" in {t["step"] for t in recovery["taken_back"]}
    assert _calls(ops, "restore_addressing") == [] and ops.secured == secured       # not at the note's write either
    assert ops.security[adapter]["writers"] == loose["writers"]                     # left as found


def test_a_sibling_whose_foreign_writer_the_repair_would_not_remove_does_not_stop_the_repair(tmp_path):
    parent, folder, adapter, ca = _notes(tmp_path)
    with open(adapter, "w") as f:
        json.dump(FORGED, f)
    ops = _InheritingOps(addressing=LEFT_STATIC, security={
        folder: {"owner": SYSTEM, "writers": [SYSTEM, ADMINS, USERS]},
        adapter: {"owner": SYSTEM, "writers": [SYSTEM, ADMINS, SAMPLE_USER]}})      # its own entry: stays
    assert net_system.read_note(ops, ca) is None and [folder] in ops.secured


def test_a_note_replaced_while_it_is_checked_is_refused(tmp_path):
    parent, folder, adapter, ca = _notes(tmp_path)
    with open(adapter, "w") as f:
        json.dump({"index": 7, "addressing": DHCP, "cleaned": False}, f)
    forged = os.path.join(str(tmp_path), "forged.json")

    class Ops(net_system.FakeSystemOps):
        def path_security(self, paths):
            answer = super().path_security(paths)
            if adapter in paths and not os.path.exists(forged + ".used"):
                with open(forged, "w") as f:
                    json.dump(FORGED, f)
                os.replace(forged, adapter)          # after the check said "ours", before the read
                open(forged + ".used", "w").close()
            return answer

    ops = Ops(addressing=LEFT_STATIC)
    recovery = _runner(tmp_path, ops=ops, state_path=adapter, ca_state_path=ca).recover()
    [failure] = recovery["failed"]
    assert failure["step"] == "adapter" and "changed while" in failure["error"]
    assert _calls(ops, "restore_addressing") == []


# --- the WFP audit of blocked connections (Ruling 188, V2) ---------------------------------------------------------

AUDIT = net_system.WFP_CONNECTION_AUDIT


def _wfp(ts, dest="203.0.113.7", port=443, pid=SAMPLE_PID, app="\\device\\harddiskvolume3\\users\\public\\x.exe",
         direction="%%14593", protocol="6"):
    return {"time": net_system.system_time(ts),
            "data": {"ProcessID": str(pid), "Application": app, "Direction": direction,
                     "SourceAddress": GUEST, "SourcePort": "50123", "DestAddress": dest, "DestPort": str(port),
                     "Protocol": protocol, "FilterRTID": "70412"}}


def test_a_session_switches_on_the_failure_audit_of_wfp_connections_and_the_stop_puts_the_original_back(tmp_path):
    seen = []

    class Ops(net_system.FakeSystemOps):
        def set_audit_policy(self, guid, success, failure):
            seen.append(_note(tmp_path))            # the original is on disk before the setting is changed
            super().set_audit_policy(guid, success, failure)

    ops = Ops(addressing=DHCP, audit={AUDIT: net_system.AUDIT_SUCCESS})
    r = _runner(tmp_path, ops=ops)
    _start(r)
    assert ops.audit[AUDIT] == 3 and _calls(ops, "set_audit_policy") == [("set_audit_policy", AUDIT, True, True)]
    assert seen[0]["audit"] == {"guid": AUDIT, "value": 1} and seen[0]["audit_restored"] is False
    out = r.stop()
    assert ops.audit[AUDIT] == 1 and _calls(ops, "set_audit_policy")[-1] == ("set_audit_policy", AUDIT, True, False)
    assert out["cleanup"]["audit_restored"] is True and out["cleanup"]["failed"] == []
    note = _note(tmp_path)
    assert note["cleaned"] is True and note["audit_restored"] is True
    audit = out["report"]["session"]["blocked"]["audit"]
    assert audit["original"] == 1 and audit["changed"] is True and audit["read"] is True and audit["error"] is None


def test_a_failure_audit_that_was_on_already_is_left_as_it_was(tmp_path):
    ops = net_system.FakeSystemOps(addressing=DHCP, audit={AUDIT: 3})
    r = _runner(tmp_path, ops=ops)
    _start(r)
    out = r.stop()
    assert _calls(ops, "set_audit_policy") == [] and ops.audit[AUDIT] == 3
    assert out["report"]["session"]["blocked"]["audit"]["read"] is True


def test_a_start_that_fails_after_the_audit_was_switched_on_puts_it_back(tmp_path):
    ops = net_system.FakeSystemOps(addressing=DHCP)

    def broken(runner):
        raise RuntimeError("no sockets today")

    r = _runner(tmp_path, ops=ops, network=broken)
    with pytest.raises(RuntimeError):
        _start(r)
    assert ops.audit[AUDIT] == 0 and _calls(ops, "set_audit_policy")[-1] == ("set_audit_policy", AUDIT, False, False)
    assert _note(tmp_path)["audit_restored"] is True


def test_the_recovery_puts_back_the_audit_a_killed_session_left_on(tmp_path):
    ops = net_system.FakeSystemOps(addressing=DHCP)
    _killed_session(tmp_path, ops)
    assert ops.audit[AUDIT] == 2
    recovery = _runner(tmp_path, ops=ops).recover()
    assert ops.audit[AUDIT] == 0 and recovery["failed"] == []
    assert "audit" in {t["step"] for t in recovery["taken_back"]}
    assert _note(tmp_path)["audit_restored"] is True
    before = len(_calls(ops, "set_audit_policy"))
    again = _runner(tmp_path, ops=ops).recover()            # nothing is left to put back: nothing is set
    assert "audit" not in {t["step"] for t in again["taken_back"]}
    assert len(_calls(ops, "set_audit_policy")) == before


def test_an_audit_that_could_not_be_put_back_at_the_stop_is_put_back_by_the_recovery(tmp_path):
    ops = net_system.FakeSystemOps(addressing=DHCP)
    r = _runner(tmp_path, ops=ops)
    _start(r)
    ops.fail["set_audit_policy"] = net_system.SystemOpsError("auditpol: access denied")
    out = r.stop()
    assert [f["step"] for f in out["cleanup"]["failed"]] == ["audit"]
    assert out["cleanup"]["audit_restored"] is False and "audit" in r.status()["last"]["failed"][0]["step"]
    assert _note(tmp_path)["cleaned"] is True and _note(tmp_path)["audit_restored"] is False
    del ops.fail["set_audit_policy"]
    recovery = _runner(tmp_path, ops=ops).recover()
    assert ops.audit[AUDIT] == 0 and [t["step"] for t in recovery["taken_back"]] == ["audit"]


def test_after_a_crash_the_next_session_takes_the_audit_original_from_the_note(tmp_path):
    with open(str(tmp_path / "session_adapter.json"), "w") as f:
        json.dump({"index": 7, "addressing": DHCP, "cleaned": True, "audit": {"guid": AUDIT, "value": 0},
                   "audit_restored": False}, f)
    ops = net_system.FakeSystemOps(addressing=DHCP, audit={AUDIT: 2})     # what the dead session left on
    r = _runner(tmp_path, ops=ops)
    _start(r)
    assert _note(tmp_path)["audit"] == {"guid": AUDIT, "value": 0}
    r.stop()
    assert ops.audit[AUDIT] == 0


@pytest.mark.parametrize("audit", [{"guid": "{0CCE9215-69AE-11D9-BED3-505054503030}", "value": 0},
                                   {"guid": AUDIT, "value": 9}, {"guid": AUDIT, "value": "0"}, "on"])
def test_a_note_whose_audit_is_not_one_refuses_the_start(tmp_path, audit):
    with open(str(tmp_path / "session_adapter.json"), "w") as f:
        json.dump({"index": 7, "addressing": DHCP, "cleaned": False, "audit": audit}, f)
    ops = net_system.FakeSystemOps(addressing=DHCP)
    with pytest.raises(net_system.SystemOpsError):
        _start(_runner(tmp_path, ops=ops))
    assert ops.calls == []


def test_an_audit_setting_that_cannot_be_read_leaves_it_alone_and_the_note_says_visibility_is_unproven(tmp_path):
    ops = net_system.FakeSystemOps(addressing=DHCP,
                                   fail={"audit_policy": net_system.SystemOpsError("auditpol: not found")})
    r = _runner(tmp_path, ops=ops)
    _start(r)
    out = r.stop()
    blocked = out["report"]["session"]["blocked"]
    assert _calls(ops, "set_audit_policy") == [] and out["cleanup"]["failed"] == []
    assert blocked["audit"]["read"] is False and "auditpol: not found" in blocked["audit"]["error"]
    assert "not established" in blocked["note"] and "auditpol: not found" in blocked["note"]


def test_blocked_connections_of_the_wfp_audit_are_merged_with_the_syn_sent_ones_and_are_indicators(tmp_path):
    ops = _SampleOwns(addressing=DHCP)
    r = _runner(tmp_path, ops=ops)
    _start(r)
    guest = r.diverter.state()["address"]
    ops.syn_sent_rows = [(guest, 50020, "203.0.113.9", 4444, SAMPLE_PID)]
    r.poll_syn_sent()
    now = time.time() - 0.5                 # inside the session's span, which ends at the stop
    ops.wfp_events = [
        _wfp(now, "203.0.113.7", 443), _wfp(now + 0.2, "203.0.113.7", 443),        # one attempt, retried
        _wfp(now, "203.0.113.9", 4444),                                          # the SYN-SENT one again
        _wfp(now, "8.8.8.8", 53, protocol="17"),
        _wfp(now, "203.0.113.8", 80, direction="%%14592"),                       # inbound: not an attempt
        _wfp(now, "198.18.0.9", 80), _wfp(now, "127.0.0.1", 9000),               # the fake internet, the loopback
        _wfp(now, "203.0.113.10", 443, pid=os.getpid()),                         # this program's own
        _wfp(now - 3600, "203.0.113.11", 443)]                                   # before the session
    out = r.stop()
    blocked = out["report"]["session"]["blocked"]
    got = {(a["dest"], a["port"]): a for a in blocked["attempts"]}
    assert set(got) == {("203.0.113.9", 4444), ("203.0.113.7", 443), ("8.8.8.8", 53)}
    assert got[("203.0.113.9", 4444)]["sources"] == ["syn-sent", "wfp-audit"]
    seven = got[("203.0.113.7", 443)]
    assert seven["source"] == "wfp-audit" and seven["sources"] == ["wfp-audit"] and seven["count"] == 2
    assert (seven["pid"], seven["process"], seven["protocol"]) == (SAMPLE_PID, "x.exe", "tcp")
    assert got[("8.8.8.8", 53)]["protocol"] == "udp"
    assert seven["origin"] == "sample"
    iocs = {(i["value"], i["port"]) for i in out["report"]["iocs"] if i.get("source") == "blocked"}
    assert iocs == {("203.0.113.9", 4444), ("203.0.113.7", 443), ("8.8.8.8", 53)}
    audit = blocked["audit"]
    assert audit["events"] == 8 and audit["kept"] == 4 and audit["cut_at"] is None
    assert blocked["note"] == net_runner.BLOCKED_SOURCE_AUDIT and "not established" not in blocked["note"]


def test_with_the_audit_read_and_nothing_blocked_the_note_says_none_seen_without_the_doubt(tmp_path):
    r = _runner(tmp_path, ops=net_system.FakeSystemOps(addressing=DHCP))
    _start(r)
    blocked = r.stop()["report"]["session"]["blocked"]
    assert blocked["attempts"] == [] and blocked["note"].startswith(net_runner.BLOCKED_NONE_AUDIT.split("%s")[0])
    assert "none seen" in blocked["note"] and "5157" in blocked["note"] and "not established" not in blocked["note"]


def test_a_wfp_read_that_reaches_its_cap_names_the_cap_and_the_report_is_incomplete(tmp_path):
    ops = net_system.FakeSystemOps(addressing=DHCP)
    r = _runner(tmp_path, ops=ops, wfp_cap=2)
    _start(r)
    now = time.time() - 0.5
    ops.wfp_events = [_wfp(now + i * 0.1, "203.0.113.%d" % (20 + i), 443) for i in range(4)]
    out = r.stop()
    audit = out["report"]["session"]["blocked"]["audit"]
    assert audit["cut_at"] == 2 and "2" in audit["note"]
    assert len(out["report"]["session"]["blocked"]["attempts"]) == 2
    assert any("5157" in reason and "cap" in reason for reason in out["report"]["session"]["incomplete"])


def test_a_wfp_read_that_fails_is_said_and_the_session_still_ends_cleanly(tmp_path):
    ops = net_system.FakeSystemOps(addressing=DHCP, fail={"wfp_blocked": net_system.SystemOpsError("log full")})
    r = _runner(tmp_path, ops=ops)
    _start(r)
    out = r.stop()
    blocked = out["report"]["session"]["blocked"]
    assert out["cleanup"]["failed"] == [] and ops.audit[AUDIT] == 0
    assert blocked["audit"]["read"] is False and "log full" in blocked["audit"]["error"]
    assert "not established" in blocked["note"]


def test_the_log_says_why_sysmon_was_not_read(tmp_path):
    """V5: "Sysmon not read" said nothing of why; the reason is the attribution's."""
    r = _runner(tmp_path, sysmon_reader=lambda start, end: [])
    _start(r)
    out = r.stop()
    sysmon = out["report"]["session"]["attribution"]["sysmon"]
    assert sysmon["read"] is False and "not needed" in sysmon["not_read"]
    assert "Sysmon not needed: the TCP table named the owner of every connection" in _log(out)


# --- the start and the stop in two halves, for the routes' background (Ruling 187, V1) ------------------------------

def test_a_claimed_start_is_starting_and_busy_and_has_changed_nothing_until_it_runs(tmp_path):
    ops = net_system.FakeSystemOps(addressing=DHCP)
    r = _runner(tmp_path, ops=ops)
    status = r.claim_start(mode="isolated", process="x.exe", sha256=SHA, passthrough=[])
    assert status["phase"] == "starting" and status["busy"] is True and status["id"] and status["mode"] == "isolated"
    assert ops.calls == [] and not os.path.exists(r.artifact_root)
    with pytest.raises(net_session.SessionBusy):
        _start(r)
    with pytest.raises(net_session.SessionBusy):
        r.claim_stop()
    running = r.run_start()
    assert running["phase"] == "running" and running["id"] == status["id"] and ops.rules


@pytest.mark.parametrize("mode, sha256", [("online", SHA), ("isolated", "abc")])
def test_a_claim_with_bad_input_is_a_value_error_and_claims_nothing(tmp_path, mode, sha256):
    r = _runner(tmp_path)
    with pytest.raises(ValueError):
        r.claim_start(mode=mode, process="x.exe", sha256=sha256, passthrough=[])
    assert r.status()["phase"] == "idle"


def test_a_claimed_start_that_fails_ends_idle_with_its_error_in_the_status(tmp_path):
    ops = net_system.FakeSystemOps(addressing=DHCP, fail={"install_ca": net_system.SystemOpsError("store refused")})
    r = _runner(tmp_path, ops=ops)
    r.claim_start(mode="isolated", process="x.exe", sha256=SHA, passthrough=[])
    with pytest.raises(net_system.SystemOpsError):
        r.run_start()
    status = r.status()
    assert status["phase"] == "idle" and status["last_start_error"] == "store refused"


def test_a_claimed_stop_is_stopping_and_its_end_is_in_last_with_what_the_answer_of_a_stop_said(tmp_path):
    r = _runner(tmp_path)
    started = _start(r)
    with pytest.raises(net_session.NoSession):
        _runner(tmp_path / "other").claim_stop()
    status = r.claim_stop()
    assert status["phase"] == "stopping" and status["id"] == started["id"]
    with pytest.raises(net_session.SessionBusy):
        r.claim_stop()
    out = r.run_stop()
    last = r.status()["last"]
    assert r.status()["phase"] == "idle" and last["id"] == started["id"] and last["report_id"] == out["report_id"]
    assert last["reason"] == "operator" and last["stored"] is True and last["failed"] == []
    assert last["incomplete"] == (out["report"].get("incomplete") or []) and r.status()["last_stop_error"] is None


def test_a_stop_that_fails_outright_says_so_in_the_status_and_leaves_no_session(tmp_path):
    r = _runner(tmp_path)
    _start(r)
    r.claim_stop()
    real = r._end

    def broken(reason):
        real(reason)                    # everything is taken back, then something fails outright
        raise KeyError("boom")

    r._end = broken
    with pytest.raises(KeyError):
        r.run_stop()
    status = r.status()
    assert status["phase"] == "idle" and "KeyError" in status["last_stop_error"]


# --- fix round 1 (Wave V review) ------------------------------------------------------------------------------------

def test_a_failure_audit_that_was_on_already_is_never_set_by_the_recovery_after_the_stop(tmp_path):
    """Important 2: a session that did not change the setting must leave no note that a recovery acts on."""
    ops = net_system.FakeSystemOps(addressing=DHCP, audit={AUDIT: 2})
    r = _runner(tmp_path, ops=ops)
    _start(r)
    assert _note(tmp_path)["audit_restored"] is True
    r.stop()
    ops.audit[AUDIT] = 0                                     # an administrator switched it off since
    recovery = _runner(tmp_path, ops=ops).recover()
    assert _calls(ops, "set_audit_policy") == [] and "audit" not in {t["step"] for t in recovery["taken_back"]}
    _start(_runner(tmp_path, ops=ops))
    assert _calls(ops, "set_audit_policy") == [("set_audit_policy", AUDIT, False, True)]   # the original is read now


def test_a_start_that_fails_before_the_audit_was_switched_on_leaves_nothing_to_put_back(tmp_path):
    ops = net_system.FakeSystemOps(addressing=DHCP, fail={"set_dns": net_system.SystemOpsError("set_dns failed")})
    with pytest.raises(net_system.SystemOpsError):
        _start(_runner(tmp_path, ops=ops))
    assert _note(tmp_path)["audit_restored"] is True
    ops.audit[AUDIT] = 3
    _runner(tmp_path, ops=ops).recover()
    assert _calls(ops, "set_audit_policy") == [] and ops.audit[AUDIT] == 3


def test_the_note_says_not_put_back_from_just_before_the_setting_is_changed(tmp_path):
    seen = []

    class Ops(net_system.FakeSystemOps):
        def set_audit_policy(self, guid, success, failure):
            seen.append(_note(tmp_path)["audit_restored"])
            super().set_audit_policy(guid, success, failure)

    ops = Ops(addressing=DHCP)
    r = _runner(tmp_path, ops=ops)
    _start(r)
    assert seen == [False] and _note(tmp_path)["audit_restored"] is False
    r.stop()
    assert seen == [False, False] and _note(tmp_path)["audit_restored"] is True


@pytest.mark.parametrize("dest, port", [("224.0.0.252", 5355), ("224.0.0.251", 5353), ("239.255.255.250", 1900),
                                        ("255.255.255.255", 67), ("192.168.64.255", 137), ("ff02::1:3", 5355),
                                        ("ff02::fb", 5353), ("fe80::1", 443), ("169.254.10.1", 80)])
def test_local_multicast_broadcast_and_link_local_blocks_are_set_aside_and_counted(tmp_path, dest, port):
    """Important 3: LLMNR, mDNS, SSDP, NetBIOS and the like are 5157 events of every session, not the sample's
    hard-coded addresses: counted, not listed, never an indicator."""
    ops = net_system.FakeSystemOps(addressing=DHCP)
    r = _runner(tmp_path, ops=ops)
    _start(r)
    now = time.time() - 0.5
    ops.wfp_events = [_wfp(now, dest, port, protocol="17"), _wfp(now, "203.0.113.7", 443)]
    out = r.stop()
    blocked = out["report"]["session"]["blocked"]
    assert [a["dest"] for a in blocked["attempts"]] == ["203.0.113.7"]
    assert blocked["local_set_aside"] == 1 and "local multicast/broadcast set aside: 1" in blocked["audit"]["note"]
    assert dest not in {i["value"] for i in out["report"]["iocs"]}


def test_blocked_indicators_are_one_per_address_with_every_port_and_process():
    attempts = [{"dest": "203.0.113.7", "port": 443, "pid": 1, "process": "x.exe", "count": 2, "first": 20.0,
                 "origin": "sample"},
                {"dest": "203.0.113.7", "port": 8443, "pid": 2, "process": "y.exe", "count": 3, "first": 10.0,
                 "origin": "sample"},
                {"dest": "224.0.0.252", "port": 5355, "pid": 1, "process": "x.exe", "count": 1, "first": 5.0},
                {"dest": "198.18.0.9", "port": 80, "pid": 1, "process": "x.exe", "count": 1, "first": 5.0}]
    [ioc] = net_runner.blocked_iocs(attempts)
    assert (ioc["value"], ioc["count"], ioc["first_ts"]) == ("203.0.113.7", 5, 10.0)
    assert ioc["ports"] == [443, 8443] and ioc["pids"] == [1, 2] and ioc["processes"] == ["x.exe", "y.exe"]
    assert ioc["port"] == 443 and ioc["source"] == "blocked"


def test_a_blocked_address_that_is_an_indicator_already_is_marked_on_it_and_not_listed_twice():
    iocs = [{"type": "ip", "value": "203.0.113.7", "count": 4, "first_ts": 1.0, "sources": ["conn"], "public": False}]
    blocked = net_runner.blocked_iocs([{"dest": "203.0.113.7", "port": 443, "pid": 1, "process": "x.exe",
                                        "count": 2, "first": 5.0, "origin": "sample"},
                                       {"dest": "203.0.113.8", "port": 80, "pid": 1, "process": "x.exe",
                                        "count": 1, "first": 6.0, "origin": "sample"}])
    merged = net_runner.merge_blocked_iocs(iocs, blocked)
    assert [i["value"] for i in merged] == ["203.0.113.7", "203.0.113.8"]
    first = merged[0]
    assert first["sources"] == ["conn", "blocked"] and first["count"] == 4 and first["blocked"]["ports"] == [443]


def test_the_ipv6_gap_is_named_only_without_the_audit(tmp_path):
    r = _runner(tmp_path)
    _start(r)
    assert net_runner.IPV6_GAP not in r.stop()["report"]["session"]["gaps"]
    why = net_system.SystemOpsError("auditpol: access denied")
    r = _runner(tmp_path / "b", ops=net_system.FakeSystemOps(fail={"set_audit_policy": why}),
                state_path=str(tmp_path / "b.json"))
    _start(r)
    assert net_runner.IPV6_GAP in r.stop()["report"]["session"]["gaps"]


def test_the_none_seen_note_says_since_when_the_audit_was_on(tmp_path):
    r = _runner(tmp_path)
    _start(r)
    blocked = r.stop()["report"]["session"]["blocked"]
    assert "none was logged while the audit was on (from " in blocked["note"] and "UTC" in blocked["note"]


def test_an_unrun_claim_is_released_and_a_running_work_is_not(tmp_path):
    """Minor 1: a failure between the claim and the background thread must not leave the runner starting for good."""
    r = _runner(tmp_path)
    r.claim_start(mode="isolated", process="x.exe", sha256=SHA, passthrough=[])
    assert r.release_claim() is True and r.status()["phase"] == "idle"
    _start(r)
    r.claim_stop()
    assert r.release_claim() is True and r.status()["phase"] == "running"
    assert r.release_claim() is False and r.status()["phase"] == "running"


# --- the system proxy (Ruling 178, G1) -------------------------------------------------------------------------------

PROXY_ON = (net_system.REG_SZ, net_system.PROXY_SERVER)


def _proxy_server(ops, view="64"):
    return ops.registry.get(view, net_system.INTERNET_KEY, "ProxyServer")


def test_a_session_points_the_system_proxy_at_its_listener_after_noting_the_original_and_the_stop_gives_it_back(
        tmp_path):
    seen = []

    class Ops(net_system.FakeSystemOps):
        def set_proxy(self, server, bypass):
            seen.append(_note(tmp_path))            # the original is on disk, marked to be put back, before the set
            super().set_proxy(server, bypass)

    ops = Ops(addressing=DHCP)
    original = ops.read_proxy()
    r = _runner(tmp_path, ops=ops)
    _start(r)
    assert _calls(ops, "set_proxy") == [("set_proxy", net_system.PROXY_SERVER, list(net_system.PROXY_BYPASS))]
    assert seen[0]["proxy"] == original and seen[0]["proxy_restored"] is False
    assert _proxy_server(ops) == PROXY_ON and _proxy_server(ops, "32") == PROXY_ON
    out = r.stop()
    assert ops.read_proxy() == original and _calls(ops, "restore_proxy") == [("restore_proxy", original)]
    assert out["cleanup"]["proxy_restored"] is True and out["cleanup"]["failed"] == []
    assert _note(tmp_path)["proxy_restored"] is True and _note(tmp_path)["cleaned"] is True
    proxy = out["report"]["session"]["proxy"]
    assert proxy["server"] == net_system.PROXY_SERVER and proxy["bypass"] == list(net_system.PROXY_BYPASS)
    assert proxy["set"] is True and proxy["changed"] is True and proxy["error"] is None
    assert proxy["listener"]["listen"] == net_system.PROXY_SERVER
    assert "proxy" in r.servers or out["report"]["session"]["proxy"]["listener"] is not None
    assert not [i for i in out["report"]["session"]["incomplete"] if "proxy" in i]


def test_a_request_through_the_proxy_is_in_the_report_under_its_name_and_owned_by_the_proxys_client(tmp_path):
    ops = _SampleOwns(addressing=DHCP)
    r = _runner(tmp_path, ops=ops)
    _start(r)
    conn = r.servers["proxy"].begin_exchange(("127.0.0.1", net_system.PROXY_PORT), ("127.0.0.1", 50400))
    assert conn.feed(b"GET http://proxied.evil/gate HTTP/1.1\r\nHost: proxied.evil\r\n\r\n") == net_servers.NO_TASK
    conn.close()
    out = r.stop()
    report = out["report"]
    [event] = [e for e in report["events"] if e["type"] == "http"]
    assert event["dest"] == "proxied.evil" and event["pid"] == SAMPLE_PID and event["process"] == "x.exe"
    assert "proxied.evil" in [n for n in report["session"]["proxy"]["listener"]["names"]]
    assert out["report"]["session"]["connections"]["opened"] == 2      # the proxy's connection and the inner one


def test_a_start_interrupted_while_the_proxy_is_set_gives_the_original_back(tmp_path):
    class Ops(net_system.FakeSystemOps):
        def set_proxy(self, server, bypass):
            super().set_proxy(server, bypass)
            raise KeyboardInterrupt()

    ops = Ops(addressing=DHCP)
    original = ops.read_proxy()
    with pytest.raises(KeyboardInterrupt):
        _start(_runner(tmp_path, ops=ops))
    assert ops.read_proxy() == original and _note(tmp_path)["proxy_restored"] is True


def test_a_start_that_fails_before_the_proxy_was_set_leaves_nothing_of_it_to_put_back(tmp_path):
    ops = net_system.FakeSystemOps(addressing=DHCP)

    def broken(runner):
        raise RuntimeError("no sockets today")

    with pytest.raises(RuntimeError):
        _start(_runner(tmp_path, ops=ops, network=broken))
    assert _calls(ops, "set_proxy") == [] and _calls(ops, "restore_proxy") == []
    assert _note(tmp_path)["proxy_restored"] is True
    assert _runner(tmp_path, ops=ops).recover()["failed"] == [] and _calls(ops, "restore_proxy") == []


def test_a_proxy_that_could_not_be_set_is_put_back_all_the_same_and_the_report_says_the_coverage_is_dns_only(
        tmp_path):
    class Ops(net_system.FakeSystemOps):
        def set_proxy(self, server, bypass):
            self.registry.set("64", net_system.INTERNET_KEY, "ProxyServer", net_system.REG_SZ, server)   # half-way
            raise net_system.SystemOpsError("netsh winhttp set proxy failed (1): Zugriff verweigert")

    ops = Ops(addressing=DHCP)
    original = ops.read_proxy()
    r = _runner(tmp_path, ops=ops)
    _start(r)
    out = r.stop()
    assert ops.read_proxy() == original and out["cleanup"]["proxy_restored"] is True
    proxy = out["report"]["session"]["proxy"]
    assert proxy["set"] is False and proxy["changed"] is True and "Zugriff verweigert" in proxy["error"]
    [reason] = [i for i in out["report"]["session"]["incomplete"] if "system proxy" in i]
    assert "Zugriff verweigert" in reason and "DNS" in reason


def test_a_proxy_setting_that_cannot_be_read_is_not_changed_and_the_report_says_so(tmp_path):
    ops = net_system.FakeSystemOps(addressing=DHCP, fail={"read_proxy": net_system.SystemOpsError("no registry")})
    r = _runner(tmp_path, ops=ops)
    _start(r)
    out = r.stop()
    assert _calls(ops, "set_proxy") == [] and _calls(ops, "restore_proxy") == [] and out["cleanup"]["failed"] == []
    assert out["report"]["session"]["proxy"]["changed"] is False
    assert "no registry" in out["report"]["session"]["proxy"]["error"]
    assert [i for i in out["report"]["session"]["incomplete"] if "system proxy" in i]


def test_the_recovery_gives_back_the_proxy_a_killed_session_left_pointed_at_the_fake_internet(tmp_path):
    ops = net_system.FakeSystemOps(addressing=DHCP)
    original = ops.read_proxy()
    _killed_session(tmp_path, ops)
    assert _proxy_server(ops) == PROXY_ON
    recovery = _runner(tmp_path, ops=ops).recover()
    assert ops.read_proxy() == original and recovery["failed"] == []
    assert "proxy" in {t["step"] for t in recovery["taken_back"]}
    assert _note(tmp_path)["proxy_restored"] is True
    before = len(_calls(ops, "restore_proxy"))
    again = _runner(tmp_path, ops=ops).recover()
    assert "proxy" not in {t["step"] for t in again["taken_back"]} and len(_calls(ops, "restore_proxy")) == before


def test_a_proxy_that_could_not_be_given_back_at_the_stop_is_given_back_by_the_recovery(tmp_path):
    ops = net_system.FakeSystemOps(addressing=DHCP)
    original = ops.read_proxy()
    r = _runner(tmp_path, ops=ops)
    _start(r)
    ops.fail["restore_proxy"] = net_system.SystemOpsError("registry: access denied")
    out = r.stop()
    assert [f["step"] for f in out["cleanup"]["failed"]] == ["proxy"] and out["cleanup"]["proxy_restored"] is False
    assert _note(tmp_path)["cleaned"] is True and _note(tmp_path)["proxy_restored"] is False
    del ops.fail["restore_proxy"]
    recovery = _runner(tmp_path, ops=ops).recover()
    assert ops.read_proxy() == original and [t["step"] for t in recovery["taken_back"]] == ["proxy"]


def test_after_a_crash_the_next_session_takes_the_proxy_original_from_the_note_not_from_the_machine(tmp_path):
    ops = net_system.FakeSystemOps(addressing=DHCP)
    original = ops.read_proxy()
    ops.set_proxy(net_system.PROXY_SERVER, list(net_system.PROXY_BYPASS))      # what the dead session left
    with open(str(tmp_path / "session_adapter.json"), "w") as f:
        json.dump({"index": 7, "addressing": DHCP, "cleaned": True, "proxy": original, "proxy_restored": False}, f)
    r = _runner(tmp_path, ops=ops)
    _start(r)
    assert _note(tmp_path)["proxy"] == original
    r.stop()
    assert ops.read_proxy() == original


@pytest.mark.parametrize("proxy", [{"values": [], "keys": []}, "on", {"values": "x", "keys": []}])
def test_a_note_whose_proxy_is_not_one_refuses_the_start(tmp_path, proxy):
    with open(str(tmp_path / "session_adapter.json"), "w") as f:
        json.dump({"index": 7, "addressing": DHCP, "cleaned": False, "proxy": proxy}, f)
    ops = net_system.FakeSystemOps(addressing=DHCP)
    with pytest.raises(net_system.SystemOpsError):
        _start(_runner(tmp_path, ops=ops))
    assert ops.calls == []


def test_a_note_whose_proxy_mark_is_not_a_flag_refuses_the_start(tmp_path):
    ops = net_system.FakeSystemOps(addressing=DHCP)
    with open(str(tmp_path / "session_adapter.json"), "w") as f:
        json.dump({"index": 7, "addressing": DHCP, "cleaned": False, "proxy": ops.read_proxy(),
                   "proxy_restored": "no"}, f)
    with pytest.raises(net_system.SystemOpsError):
        _start(_runner(tmp_path, ops=ops))
    assert ops.calls == []


# --- the sample does not outlive the isolation (final review I3, Ruling 196) ---------------------------------------

def _ending_runner(tmp_path, processes, members, **kw):
    ops = net_system.FakeSystemOps(listeners=[("0.0.0.0", 8080, AGENT_PID)], processes=processes, **kw)
    r = _runner(tmp_path, ops=ops, tree_provider=_tree_provider([], *members))
    _start(r)
    return r, ops


def test_the_stop_ends_the_agents_pid_and_the_trees_before_the_isolation_is_taken_back(tmp_path):
    now = time.time()
    r, ops = _ending_runner(tmp_path, {SAMPLE_PID: {"image": r"C:\Users\Public\x.exe", "started": now},
                                       4300: {"image": r"C:\Windows\System32\cmd.exe", "started": now + 1}},
                            [(SAMPLE_PID, "x.exe", "sample"), (4300, "cmd.exe", "child"),
                             (4301, "drop.exe", "child")])
    r.note_sample_process(SAMPLE_PID, r"C:\Users\Public\x.exe")
    before = len(ops.calls)
    out = r.stop()
    names = [c[0] for c in ops.calls[before:]]
    ended = [c for c in ops.calls if c[0] == "terminate_process"]
    assert [c[1:3] for c in ended] == [(SAMPLE_PID, "x.exe"), (4300, "cmd.exe"), (4301, "drop.exe")]
    assert names[:3] == ["terminate_process"] * 3          # the first thing the stop does to the machine
    for step in ("remove_firewall_rules", "restore_addressing", "restore_proxy", "remove_ca"):
        assert step in names[3:]
    assert ended[0][3] == pytest.approx(r_started(out) - net_runner.SAMPLE_SLACK_S)
    section = out["report"]["session"]["sample_processes"]
    assert [p["pid"] for p in section["terminated"]] == [SAMPLE_PID, 4300]
    assert [p["pid"] for p in section["not_running"]] == [4301]
    assert section["terminated"][0]["why"] == "agent" and section["failed"] == []
    assert "2 process(es) of the sample ended" in section["note"]
    assert ops.processes == {} and out["cleanup"]["failed"] == []
    assert "the sample's pid %d (x.exe): terminated" % SAMPLE_PID in _log(out)


def r_started(out):
    return out["report"]["session"]["started"]


def test_tdcs_own_windows_own_and_injected_into_processes_are_never_ended(tmp_path):
    own = os.getpid()
    now = time.time()
    r, ops = _ending_runner(tmp_path, {900: {"image": r"C:\Windows\System32\svchost.exe", "started": now}},
                            [(own, "python.exe", "child"), (AGENT_PID, "DetonatorAgent.exe", "child"),
                             (900, "svchost.exe", "child"), (901, "Explorer.EXE", "injected"),
                             (902, "notepad.exe", "injected"), (4, "System", "child"),
                             (None, "named.exe", "child"), (903, "", "child")])
    out = r.stop()
    assert [c[1] for c in _calls(ops, "terminate_process")] == [900]     # Windows' own is decided by its path
    assert 900 in ops.processes
    spared = {p["pid"]: p["reason"] for p in out["report"]["session"]["sample_processes"]["spared"]}
    assert spared == {own: "one of TDC's own processes", AGENT_PID: "one of TDC's own processes",
                      901: "a process the sample injected into, not one it started",
                      902: "a process the sample injected into, not one it started", 4: "one of Windows' own processes",
                      903: "its program is not known"}
    [windows] = out["report"]["session"]["sample_processes"]["not_the_samples"]
    assert windows["pid"] == 900 and windows["reason"] == "windows_own"


def test_a_windows_name_outside_systemroot_is_the_samples_and_is_ended(tmp_path):
    """Ruling 198 (N1, T1036.005): a sample named svchost.exe in C:\\Users\\Public was spared as Windows' own."""
    now = time.time()
    r, ops = _ending_runner(tmp_path, {SAMPLE_PID: {"image": r"C:\Users\Public\svchost.exe", "started": now},
                                       4300: {"image": r"C:\Users\Public\Explorer.EXE", "started": now}},
                            [(SAMPLE_PID, "svchost.exe", "sample"), (4300, "Explorer.EXE", "child")])
    out = r.stop()
    section = out["report"]["session"]["sample_processes"]
    assert [p["pid"] for p in section["terminated"]] == [SAMPLE_PID, 4300] and ops.processes == {}
    assert section["may_still_run"] == [] and not any("may still run" in x for x in out["report"]["incomplete"])


@pytest.mark.parametrize("member,processes,detail", [
    ((900, "svchost.exe", "child"), {900: {"image": r"C:\Windows\System32\svchost.exe"}}, "Windows' own"),
    ((901, "explorer.exe", "injected"), {}, "injected into"),
    ((SAMPLE_PID, "x.exe", "sample"), {SAMPLE_PID: {"image": r"C:\Program Files\other.exe"}}, "other_image"),
])
def test_every_member_of_the_tree_that_is_left_running_makes_the_report_incomplete(tmp_path, member, processes,
                                                                                   detail):
    """Ruling 198 (N1): an injected-into host (the sample's code runs on in it), Windows' own by path and a pid left
    alone as not the sample's were silent."""
    for entry in processes.values():
        entry.setdefault("started", time.time())
    r, _ops = _ending_runner(tmp_path, processes, [member])
    out = r.stop()
    reason = "%d %s (%s) may still run, now with the real network" % member
    [found] = [x for x in out["report"]["incomplete"] if x.startswith(reason)]
    assert detail in found
    section = out["report"]["session"]["sample_processes"]
    assert section["may_still_run"] == [found]
    assert out["cleanup"]["firewall_removed"] and out["cleanup"]["adapter_restored"]


def test_a_tree_read_that_fails_outside_the_provider_still_gives_the_machine_back_and_a_report(tmp_path, monkeypatch):
    """Ruling 198 (Minor): a failure of _find_tree itself, not of its provider, failed the stop outright."""
    r, ops = _ending_runner(tmp_path, {}, [(SAMPLE_PID, "x.exe", "sample")])

    def broken(tree, error=None):
        raise RuntimeError("set_tree in pieces")

    monkeypatch.setattr(r.session.traffic, "set_tree", broken)
    out = r.stop()
    assert ops.rules == {} and out["cleanup"]["adapter_restored"]
    assert any(f["step"] == "tree" and "set_tree in pieces" in f["error"] for f in out["cleanup"]["failed"])
    assert out["report"]["id"] and os.path.isfile(os.path.join(out["dir"], "report.json"))


def test_a_pid_another_program_has_now_is_left_alone_and_named(tmp_path):
    r, ops = _ending_runner(tmp_path, {SAMPLE_PID: {"image": r"C:\Program Files\other.exe", "started": time.time()}},
                            [(SAMPLE_PID, "x.exe", "sample")])
    section = r.stop()["report"]["session"]["sample_processes"]
    assert SAMPLE_PID in ops.processes
    [left] = section["not_the_samples"]
    assert left["pid"] == SAMPLE_PID and left["reason"] == "other_image" and left["found"].endswith("other.exe")


def test_a_process_that_cannot_be_ended_is_loud_and_the_take_back_still_runs(tmp_path):
    r, ops = _ending_runner(tmp_path, {SAMPLE_PID: {"image": "x.exe", "started": time.time()}},
                            [(SAMPLE_PID, "x.exe", "sample")],
                            fail={"terminate_process": net_system.SystemOpsError("TerminateProcess failed (5)")})
    out = r.stop()
    cleanup = out["cleanup"]
    assert cleanup["firewall_removed"] and cleanup["adapter_restored"] and cleanup["ca_removed"]
    assert cleanup["proxy_restored"] and cleanup["audit_restored"] and ops.rules == {}
    [failure] = [f for f in cleanup["failed"] if f["step"] == "sample"]
    assert "could not be ended" in failure["error"] and "real network" in failure["error"]
    section = out["report"]["session"]["sample_processes"]
    assert section["failed"][0]["pid"] == SAMPLE_PID and "TerminateProcess failed" in section["failed"][0]["error"]
    assert any("could not be ended" in reason for reason in out["report"]["incomplete"])
    assert "could NOT be ended" in _log(out)
    assert r.status()["last"]["failed"][0]["step"] == "sample"


def test_without_any_known_process_the_report_says_none_was_ended(tmp_path):
    r = _runner(tmp_path)
    _start(r)
    section = r.stop()["report"]["session"]["sample_processes"]
    assert section["note"] == net_runner.SAMPLE_NONE_KNOWN and section["terminated"] == []


def test_a_session_without_a_sample_ends_nothing(tmp_path):
    r, ops = _ending_runner(tmp_path, {}, [])
    r.stop()
    r2 = _runner(tmp_path / "b", ops=net_system.FakeSystemOps(), tree_provider=_tree_provider([], (SAMPLE_PID, "x.exe",
                                                                                                     "sample")))
    _start(r2, sha256="", process="")
    out = r2.stop()
    assert _calls(r2.ops, "terminate_process") == [] and out["report"]["session"]["sample_processes"] is None


def test_the_agents_pid_is_noted_only_while_a_session_runs_and_only_as_a_pid(tmp_path):
    r = _runner(tmp_path)
    with pytest.raises(net_runner.NoSession):
        r.note_sample_process(SAMPLE_PID, "x.exe")
    _start(r)
    for bad in (0, -1, True, "4242", None):
        with pytest.raises(ValueError):
            r.note_sample_process(bad, "x.exe")
    r.note_sample_process(SAMPLE_PID, "")
    r.note_sample_process(SAMPLE_PID, "x.exe")
    out = r.stop()
    assert [c[1:3] for c in _calls(r.ops, "terminate_process")] == [(SAMPLE_PID, "x.exe")]
    assert out["report"]["session"]["sample_processes"]["not_running"][0]["why"] == "agent"


def test_an_interrupt_before_the_take_back_still_gives_the_machine_back(tmp_path, monkeypatch):
    """Final review M4: the steps before the take-back ran without a finally."""
    r = _runner(tmp_path)
    _start(r)

    def interrupted(reason):
        raise KeyboardInterrupt()

    monkeypatch.setattr(r.session, "stop", interrupted)
    with pytest.raises(KeyboardInterrupt):
        r.stop()
    assert r.ops.rules == {} and r.ops.cas == {}
    assert _calls(r.ops, "restore_addressing") and _calls(r.ops, "restore_proxy")
    assert _note(tmp_path)["cleaned"] is True
    assert r.status()["phase"] == "idle"


@pytest.mark.parametrize("source,guest", [("127.0.0.1", True), ("127.8.9.1", True), ("::1", True),
                                          ("::ffff:127.0.0.1", True), ("198.19.255.255", True), (GUEST, True),
                                          ("192.168.64.1", False), ("10.0.0.1", False), ("198.20.0.1", False),
                                          ("fe80::1%12", False), ("", False), ("nonsense", False), (None, False)])
def test_a_request_is_from_inside_the_guest_from_the_loopback_the_fake_internet_or_the_guests_address(
        tmp_path, source, guest):
    r = _runner(tmp_path, ops=net_system.FakeSystemOps(addressing=DHCP))
    _start(r)
    assert r.from_guest(source) is guest


def test_a_session_is_analysed_trusting_its_own_dns_server(tmp_path, monkeypatch):
    # fix round 1 of Ruling 199: TDC's DNS wrote the session's answers, whatever the baseline learned
    r = _runner(tmp_path, ops=net_system.FakeSystemOps(addressing=DHCP))
    _start(r)
    seen = {}
    real = net_analyze.analyze_pcap

    def spy(*a, **k):
        seen.update(k)
        return real(*a, **k)
    monkeypatch.setattr(net_analyze, "analyze_pcap", spy)
    r.stop()
    assert seen["resolvers"] == (net_divert.DEFAULT_DNS,)
