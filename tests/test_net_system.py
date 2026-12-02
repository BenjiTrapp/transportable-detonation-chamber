"""The seam between the fake internet and the operating system (webui/net_system.py).

``FakeSystemOps`` is what every later task's tests stand on; ``WindowsSystemOps`` is the real thing. Nothing here
changes an adapter, a firewall or a certificate store: the Windows class is driven through an injected runner that
records the command lines it was given and answers like netsh, certutil and the PowerShell script would.

**The honesty boundary.** That proves the Python side: the order of the commands, what is refused before anything
runs, what is read back and what a non-zero exit becomes. It does not prove that netsh does what the arguments say,
that PowerShell accepts the script, or that the table of ``GetExtendedTcpTable`` is read right on a machine - the
one test that calls the real API is skipped off Windows. What netsh does to a DHCP adapter was measured on the VM
(scripts/measure-secondary-addresses.ps1); a green run here is never evidence for it.
"""

import base64
import json
import os
import re
import socket
import sys

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import net_system

ON_WINDOWS = sys.platform == "win32"


@pytest.fixture
def win(monkeypatch):
    """WindowsSystemOps on any platform: the check for Windows is the one thing replaced."""
    monkeypatch.setattr(net_system, "_is_windows", lambda: True)


# --------------------------------------------------------------------------------------------------
# the two tests of the plan
# --------------------------------------------------------------------------------------------------


def test_the_fake_records_what_was_asked_of_it_and_answers_from_its_table():
    # the owner's end comes first: pid 4242 is the process at 10.0.0.5:51000 talking to 198.18.1.1:80
    ops = net_system.FakeSystemOps(tcp_owners={("10.0.0.5", 51000, "198.18.1.1", 80): 4242})
    ops.add_address(7, "198.18.1.1", "255.255.0.0")
    assert ops.calls == [("add_address", 7, "198.18.1.1", "255.255.0.0")]
    assert ops.tcp_owner("10.0.0.5", 51000, "198.18.1.1", 80) == 4242
    assert ops.tcp_owner("10.0.0.6", 51000, "198.18.1.1", 80) is None
    assert ops.tcp_owner("198.18.1.1", 80, "10.0.0.5", 51000) is None      # the server's end first is not the owner


def test_the_windows_ops_are_not_importable_off_windows_but_the_module_is():
    # every later task's tests run on the host, so importing the module must not
    # need Windows: only calling WindowsSystemOps may.
    assert hasattr(net_system, "WindowsSystemOps")


# --------------------------------------------------------------------------------------------------
# the protocol and the fake
# --------------------------------------------------------------------------------------------------

CALLS = [
    ("add_address", (7, "198.18.1.1", "255.255.0.0")),
    ("remove_address", (7, "198.18.1.1")),
    ("set_static", (7, "10.0.0.5", "255.255.255.0", "10.0.0.1", ["10.0.0.2"])),
    ("restore_addressing", (7, {})),
    ("set_dns", (7, ["127.0.0.1"])),
    ("network_profile", (7,)),
    ("read_addressing", (7,)),
    ("add_firewall_rule", ("TDC-NET-ISOLATE", {"action": "block"})),
    ("remove_firewall_rules", ("TDC-NET-",)),
    ("install_ca", ("pem",)),
    ("remove_ca", ("A" * 40,)),
    ("tcp_owner", ("10.0.0.5", 51000, "198.18.1.1", 80)),
    ("firewall_rule_state", ("TDC-NET-ISOLATE", 7)),
    ("tcp_listeners", ()),
    ("process_image", (4242,)),
    ("default_routes", ()),
    ("path_security", (["C:\\ProgramData\\TDC"],)),
    ("secure_dirs", (["C:\\ProgramData\\TDC"],)),
    ("ca_subject", ("A" * 40,)),
    ("audit_policy", (net_system.WFP_CONNECTION_AUDIT,)),
    ("set_audit_policy", (net_system.WFP_CONNECTION_AUDIT, False, True)),
    ("wfp_blocked", (0.0, 1.0, 100)),
    ("terminate_process", (4242, "x.exe", 0.0)),
    ("capture_start", ("C:\\dumps\\network\\rec-1\\adapter.etl", 512)),
    ("capture_stop", ()),
    ("capture_running", ()),
    ("capture_to_pcapng", ("C:\\x\\adapter.etl", "C:\\x\\adapter.pcapng")),
]
# what the fake and the Windows class both refuse: (method, arguments) that must raise ValueError
REFUSED = [
    ("add_address", ("7", "198.18.1.1", "255.255.0.0")),
    ("add_address", (7, "198.18.1", "255.255.0.0")),
    ("add_address", (7, "198.18.1.1", "255.0.255.0")),
    ("add_address", (7, "203.0.113.9", "255.255.255.0")),
    ("add_address", (7, "198.20.0.1", "255.255.0.0")),
    ("remove_address", (0, "198.18.1.1")),
    ("remove_address", (7, "::1")),
    ("set_static", (True, "10.0.0.5", "255.255.255.0", None, None)),
    ("set_static", (7, "10.0.0.5", "255.255.255.0", "gateway", None)),
    ("set_static", (7, "10.0.0.5", "255.255.255.0", None, "127.0.0.1")),
    ("set_dns", (7, None)),
    ("set_dns", (7, "127.0.0.1")),
    ("set_dns", (7, ["localhost"])),
    ("set_dns", (0, ["127.0.0.1"])),
    ("network_profile", (None,)),
    ("read_addressing", (None,)),
    ("restore_addressing", (7, None)),
    ("restore_addressing", (7, {"dhcp": True, "address": "192.168.64.4"})),
    ("restore_addressing", (7, {"index": 8, "dhcp": True, "addresses": [], "dns_static": []})),
    ("add_firewall_rule", ("TDC-FW-abc", {"action": "block"})),
    ("add_firewall_rule", ("isolate", {"action": "block"})),
    ("add_firewall_rule", ("TDC-NET-X", {})),
    ("add_firewall_rule", ("TDC-NET-X", {"action": "block", "colour": "red"})),
    ("add_firewall_rule", ("TDC-NET-X", {"action": "block", "remote_address": "LocalSubnet"})),
    ("add_firewall_rule", ("TDC-NET-X", {"action": "block", "remote_port": []})),
    ("remove_firewall_rules", ("TDC-FW-",)),
    ("remove_firewall_rules", ("TDC-F",)),
    ("remove_firewall_rules", ("*",)),
    ("install_ca", ("pem",)),
    ("install_ca", ("",)),
    ("remove_ca", ("AB",)),
    ("remove_ca", ("G" * 40,)),
    ("tcp_owner", ("not-an-ip", 51000, "198.18.1.1", 80)),
    ("tcp_owner", ("10.0.0.5", "51000", "198.18.1.1", 80)),
    ("tcp_owner", ("10.0.0.5", 70000, "198.18.1.1", 80)),
    ("firewall_rule_state", ("TDC-FW-abc", 7)),
    ("firewall_rule_state", ("isolate", 7)),
    ("firewall_rule_state", ("TDC-NET-*", 7)),
    ("firewall_rule_state", ("TDC-NET-ISOLATE", 0)),
    ("process_image", (0,)),
    ("process_image", ("4242",)),
    ("process_image", (True,)),
    ("process_image", (2 ** 32,)),
    ("path_security", ([],)),
    ("path_security", ("C:\\ProgramData\\TDC",)),
    ("path_security", (["relative\\TDC"],)),
    ("path_security", (["C:\\x\0y"],)),
    ("secure_dirs", ([],)),
    ("secure_dirs", (["C:\\"],)),
    ("secure_dirs", (["C:\\Windows"],)),
    ("secure_dirs", (["C:\\ProgramData"],)),
    ("secure_dirs", (["relative\\TDC\\network"],)),
    ("ca_subject", ("AB",)),
    ("ca_subject", ("G" * 40,)),
    ("audit_policy", ("Filtering Platform Connection",)),
    ("audit_policy", ("{0CCE9226-69AE-11D9-BED3}",)),
    ("audit_policy", (None,)),
    ("set_audit_policy", ("Filtering Platform Connection", False, True)),
    ("set_audit_policy", (net_system.WFP_CONNECTION_AUDIT, "enable", True)),
    ("set_audit_policy", (net_system.WFP_CONNECTION_AUDIT, False, 1)),
    ("wfp_blocked", (5.0, 1.0, 10)),
    ("wfp_blocked", (0.0, float("nan"), 10)),
    ("wfp_blocked", (0.0, float("inf"), 10)),
    ("wfp_blocked", ("0", 1.0, 10)),
    ("wfp_blocked", (0.0, 1.0, 0)),
    ("wfp_blocked", (0.0, 1.0, True)),
    ("wfp_blocked", (0.0, 1.0, net_system.WFP_MAX_CAP + 1)),
    ("terminate_process", (0, "x.exe", 0.0)),
    ("terminate_process", (4, "x.exe", 0.0)),
    ("terminate_process", ("4242", "x.exe", 0.0)),
    ("terminate_process", (True, "x.exe", 0.0)),
    ("terminate_process", (4242, "", 0.0)),
    ("terminate_process", (4242, None, 0.0)),
    ("terminate_process", (4242, "x\0.exe", 0.0)),
    ("terminate_process", (4242, "x.exe", float("nan"))),
    ("terminate_process", (4242, "x.exe", "0")),
    ("terminate_process", (4242, "x.exe", None)),
    ("capture_start", ("C:\\x\\adapter.etl", 0)),
    ("capture_start", ("C:\\x\\adapter.etl", "512")),
    ("capture_start", ("C:\\x\\adapter.etl", True)),
    ("capture_start", ("C:\\x\\adapter.etl", 1.5)),
    ("capture_start", ("", 512)),
    ("capture_start", (None, 512)),
    ("capture_start", ("--log-mode", 512)),
    ("capture_start", ("C:\\x\0y.etl", 512)),
    ("capture_to_pcapng", ("C:\\x\\adapter.etl", "")),
    ("capture_to_pcapng", ("--out", "C:\\x\\adapter.pcapng")),
]


@pytest.mark.parametrize("method,args", CALLS, ids=[c[0] for c in CALLS])
def test_the_base_class_is_a_protocol_with_nothing_behind_it(method, args):
    with pytest.raises(NotImplementedError):
        getattr(net_system.SystemOps(), method)(*args)


@pytest.mark.parametrize("method,args", REFUSED, ids=lambda v: v if isinstance(v, str) else "")
def test_the_fake_refuses_what_the_windows_ops_refuse(method, args):
    # a call that raises ValueError on Windows must not pass against the fake, or the tests of every caller
    # would be green for a mistake that fails in the guest
    ops = net_system.FakeSystemOps()
    with pytest.raises(ValueError):
        getattr(ops, method)(*args)
    assert ops.rules == {} and ops.cas == {}


@pytest.mark.parametrize("method,args", [r for r in REFUSED if r[0] not in ("tcp_owner", "firewall_rule_state", "process_image",
                                                                      "path_security", "secure_dirs", "ca_subject",
                                                                      "audit_policy", "wfp_blocked")],
                         ids=lambda v: v if isinstance(v, str) else "")
def test_a_call_the_fake_refuses_is_recorded_first_so_a_test_can_see_what_was_attempted(method, args):
    ops = net_system.FakeSystemOps()
    with pytest.raises(ValueError):
        getattr(ops, method)(*args)
    assert ops.calls == [(method,) + args]


@pytest.mark.parametrize("method,args", REFUSED, ids=lambda v: v if isinstance(v, str) else "")
def test_the_windows_ops_refuse_the_same_calls_and_run_nothing(win, method, args):
    ops, run = _ops()
    with pytest.raises(ValueError):
        getattr(ops, method)(*args)
    assert run.calls == []


def test_the_fake_accepts_what_read_addressing_returned_and_nothing_else_for_a_restore():
    ops = net_system.FakeSystemOps()
    ops.restore_addressing(7, ops.read_addressing(7))
    assert [c[0] for c in ops.calls] == ["read_addressing", "restore_addressing"]


def test_the_fake_compares_a_thumbprint_without_regard_to_case():
    ops = net_system.FakeSystemOps()
    thumb = ops.install_ca(_pem_only())
    assert ops.remove_ca(thumb.lower()) is True


def test_a_failure_asked_for_at_tcp_owner_is_raised_though_the_call_is_not_recorded():
    # the path on which a caller whose table cannot be read falls back to correlating by Sysmon
    ops = net_system.FakeSystemOps(fail={"tcp_owner": net_system.SystemOpsError("the table cannot be read")})
    with pytest.raises(net_system.SystemOpsError, match="cannot be read"):
        ops.tcp_owner("10.0.0.5", 51000, "198.18.1.1", 80)
    assert ops.calls == []


def test_the_fake_is_a_system_ops_and_has_every_method_of_the_protocol():
    ops = net_system.FakeSystemOps()
    assert isinstance(ops, net_system.SystemOps)
    for method, _ in CALLS:
        assert getattr(net_system.FakeSystemOps, method) is not getattr(net_system.SystemOps, method)


def test_the_fake_records_a_call_the_same_way_whether_it_was_made_by_position_or_by_name():
    ops = net_system.FakeSystemOps()
    ops.add_address(7, "198.18.1.1", "255.255.0.0")
    ops.add_address(index=7, address="198.18.1.2", mask="255.255.0.0")
    ops.set_static(7, address="10.0.0.5", mask="255.255.255.0", gateway="10.0.0.1", dns=["127.0.0.1"])
    assert ops.calls == [
        ("add_address", 7, "198.18.1.1", "255.255.0.0"),
        ("add_address", 7, "198.18.1.2", "255.255.0.0"),
        ("set_static", 7, "10.0.0.5", "255.255.255.0", "10.0.0.1", ["127.0.0.1"]),
    ]


def test_asking_who_owns_a_connection_is_not_recorded_because_it_is_asked_per_accept():
    ops = net_system.FakeSystemOps()
    ops.tcp_owner("198.18.1.1", 80, "10.0.0.5", 51000)
    assert ops.calls == []


def test_the_fake_answers_read_addressing_from_what_it_was_given_and_hands_out_copies():
    given = {"dhcp": True, "addresses": [{"address": "192.168.64.4"}]}
    ops = net_system.FakeSystemOps(addressing=given)
    first = ops.read_addressing(7)
    first["dhcp"] = False
    assert ops.read_addressing(7) == given
    assert ops.calls == [("read_addressing", 7), ("read_addressing", 7)]


def test_a_failure_is_recorded_first_and_then_raised_so_a_test_can_see_what_was_attempted():
    boom = net_system.SystemOpsError("netsh said no")
    ops = net_system.FakeSystemOps(fail={"remove_address": boom})
    with pytest.raises(net_system.SystemOpsError):
        ops.remove_address(7, "198.18.1.1")
    assert ops.calls == [("remove_address", 7, "198.18.1.1")]
    ops.add_address(7, "198.18.1.2", "255.255.0.0")        # only the named method fails


def test_the_fake_keeps_the_rules_and_the_certificates_it_was_given_so_a_stop_can_be_checked():
    ops = net_system.FakeSystemOps()
    ops.add_firewall_rule("TDC-NET-ISOLATE", {"action": "block"})
    ops.add_firewall_rule("TDC-NET-OTHER", {"action": "allow"})
    ops.add_firewall_rule("TDC-OTHER-abc", {"action": "block"})
    assert ops.remove_firewall_rules("TDC-NET-") == 2
    assert sorted(ops.rules) == ["TDC-OTHER-abc"]

    thumb = ops.install_ca(_pem_only())
    assert thumb in ops.cas
    assert ops.remove_ca(thumb) is True
    assert ops.remove_ca(thumb) is False
    assert ops.cas == {}


def test_the_fake_reports_the_profiles_it_was_told_are_off():
    assert net_system.FakeSystemOps().add_firewall_rule("TDC-NET-X", {"action": "block"}) == []
    off = net_system.FakeSystemOps(profiles_off=["Public"])
    assert off.add_firewall_rule("TDC-NET-X", {"action": "block"}) == ["Public"]


# --------------------------------------------------------------------------------------------------
# the TCP table
# --------------------------------------------------------------------------------------------------


def _row(state, laddr, lport, raddr, rport, pid):
    """One MIB_TCPROW_OWNER_PID as Windows lays it out: addresses and ports in network byte order."""
    def addr(text):
        return socket.inet_aton(text)

    def port(number):
        return bytes([number >> 8, number & 0xFF, 0, 0])

    import struct
    return (struct.pack("<I", state) + addr(laddr) + port(lport) + addr(raddr) + port(rport)
            + struct.pack("<I", pid))


def _table(*rows):
    import struct
    return struct.pack("<I", len(rows)) + b"".join(rows)


ESTABLISHED = 5
LISTEN = 2
TIME_WAIT = 11


def test_the_table_is_read_with_ports_and_addresses_the_right_way_round():
    raw = _table(_row(ESTABLISHED, "10.0.0.5", 51000, "198.18.1.1", 80, 4242),
                 _row(LISTEN, "0.0.0.0", 445, "0.0.0.0", 0, 4))
    assert net_system.parse_tcp_table(raw) == [
        (ESTABLISHED, "10.0.0.5", 51000, "198.18.1.1", 80, 4242),
        (LISTEN, "0.0.0.0", 445, "0.0.0.0", 0, 4),
    ]


def test_a_table_that_ends_inside_a_row_is_an_error_and_not_a_shorter_table():
    raw = _table(_row(ESTABLISHED, "10.0.0.5", 51000, "198.18.1.1", 80, 4242))
    with pytest.raises(net_system.SystemOpsError):
        net_system.parse_tcp_table(raw[:-3])
    with pytest.raises(net_system.SystemOpsError):
        net_system.parse_tcp_table(b"")


def _windows_ops(**kw):
    return net_system.WindowsSystemOps(**kw)


def test_the_owner_is_the_pid_of_the_row_with_exactly_that_local_and_remote_end(win):
    raw = _table(_row(ESTABLISHED, "10.0.0.5", 51000, "198.18.1.1", 80, 4242),
                 _row(ESTABLISHED, "198.18.1.1", 80, "10.0.0.5", 51000, 1100))
    ops = _windows_ops(read_tcp_table=lambda: raw)
    assert ops.tcp_owner("10.0.0.5", 51000, "198.18.1.1", 80) == 4242
    assert ops.tcp_owner("198.18.1.1", 80, "10.0.0.5", 51000) == 1100
    assert ops.tcp_owner("10.0.0.5", 51001, "198.18.1.1", 80) is None
    assert ops.tcp_owner("10.0.0.6", 51000, "198.18.1.1", 80) is None


def test_a_row_that_belongs_to_nobody_is_not_an_owner(win):
    # a TIME_WAIT row has pid 0; answering 0 would read as a process
    raw = _table(_row(TIME_WAIT, "10.0.0.5", 51000, "198.18.1.1", 80, 0))
    assert _windows_ops(read_tcp_table=lambda: raw).tcp_owner("10.0.0.5", 51000, "198.18.1.1", 80) is None


def test_a_live_row_wins_over_a_dead_one_for_the_same_four_numbers(win):
    raw = _table(_row(TIME_WAIT, "10.0.0.5", 51000, "198.18.1.1", 80, 0),
                 _row(ESTABLISHED, "10.0.0.5", 51000, "198.18.1.1", 80, 4242))
    assert _windows_ops(read_tcp_table=lambda: raw).tcp_owner("10.0.0.5", 51000, "198.18.1.1", 80) == 4242


def test_an_address_that_is_not_ipv4_is_no_owner_and_not_an_error(win):
    ops = _windows_ops(read_tcp_table=lambda: _table())
    assert ops.tcp_owner("fe80::1", 51000, "198.18.1.1", 80) is None


def test_a_table_that_cannot_be_read_is_an_error_so_the_caller_can_fall_back(win):
    def broken():
        raise net_system.SystemOpsError("GetExtendedTcpTable failed")
    with pytest.raises(net_system.SystemOpsError):
        _windows_ops(read_tcp_table=broken).tcp_owner("10.0.0.5", 51000, "198.18.1.1", 80)


@pytest.mark.skipif(not ON_WINDOWS, reason="GetExtendedTcpTable exists only on Windows")
def test_the_real_table_names_this_process_as_the_owner_of_its_own_listener():
    import os
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    client = socket.create_connection(listener.getsockname())
    try:
        local = client.getsockname()
        remote = client.getpeername()
        ops = net_system.WindowsSystemOps()
        assert ops.tcp_owner(local[0], local[1], remote[0], remote[1]) == os.getpid()
    finally:
        client.close()
        listener.close()


# --------------------------------------------------------------------------------------------------
# off Windows
# --------------------------------------------------------------------------------------------------


@pytest.mark.skipif(ON_WINDOWS, reason="this is the behaviour off Windows")
def test_constructing_the_windows_ops_off_windows_says_so():
    with pytest.raises(RuntimeError, match="Windows"):
        net_system.WindowsSystemOps()


# --------------------------------------------------------------------------------------------------
# what WindowsSystemOps runs
# --------------------------------------------------------------------------------------------------


class Runner:
    """Stands in for ``run_powershell``: records every command line and answers like the program would.

    ``answers`` maps a program's file name (netsh.exe, certutil.exe, powershell.exe, ipconfig.exe) to a list of
    ``(rc, stdout, stderr)`` that are used in order; the last one repeats. Without one the answer is success.
    """

    def __init__(self, answers=None):
        self.calls = []
        self.answers = {k: list(v) for k, v in (answers or {}).items()}

    def __call__(self, args):
        self.calls.append(list(args))
        program = re.split(r"[\\/]", args[0])[-1].lower()
        queue = self.answers.get(program)
        if not queue:
            return 0, "", ""
        return queue.pop(0) if len(queue) > 1 else queue[0]

    def netsh(self):
        return [c[1:] for c in self.calls if c[0].lower().endswith("netsh.exe")]

    def programs(self):
        return [re.split(r"[\\/]", c[0])[-1].lower() for c in self.calls]


def _ops(answers=None):
    runner = Runner(answers)
    return net_system.WindowsSystemOps(run=runner), runner


def test_an_address_is_added_with_skipassource_in_the_form_the_measurement_proved(win):
    ops, run = _ops()
    ops.add_address(7, "198.18.1.1", "255.255.0.0")
    assert run.netsh() == [["interface", "ipv4", "add", "address", "7", "198.18.1.1", "255.255.0.0",
                            "skipassource=true"]]


def test_an_address_is_removed_by_its_index_and_value(win):
    ops, run = _ops()
    ops.remove_address(7, "198.18.1.1")
    assert run.netsh() == [["interface", "ipv4", "delete", "address", "7", "198.18.1.1"]]


def test_a_non_zero_exit_of_netsh_is_an_error_with_its_first_line_even_though_netsh_writes_it_to_stdout(win):
    ops, run = _ops({"netsh.exe": [(1, "\r\nThe object already exists.\r\nmore\r\n", "")]})
    with pytest.raises(net_system.SystemOpsError, match="The object already exists"):
        ops.add_address(7, "198.18.1.1", "255.255.0.0")


@pytest.mark.parametrize("index", [0, -1, True, "7", None, 1.5])
def test_an_adapter_index_that_is_not_a_positive_integer_runs_nothing(win, index):
    ops, run = _ops()
    with pytest.raises(ValueError):
        ops.add_address(index, "198.18.1.1", "255.255.0.0")
    assert run.calls == []


@pytest.mark.parametrize("address,mask", [("198.18.1", "255.255.0.0"), ("198.18.1.1; calc", "255.255.0.0"),
                                          ("198.18.1.1", "255.0.255.0"), ("198.18.1.1", "garbage"),
                                          ("::1", "255.255.0.0"), ("-1.2.3.4", "255.255.0.0")])
def test_an_address_or_mask_that_is_not_ipv4_runs_nothing(win, address, mask):
    ops, run = _ops()
    with pytest.raises(ValueError):
        ops.add_address(7, address, mask)
    assert run.calls == []


def test_add_address_adds_only_the_fake_internets_own_addresses_but_a_restore_may_re_add_any(win):
    ops, run = _ops()
    for address in ("198.18.0.1", "198.19.255.254"):
        ops.add_address(7, address, "255.254.0.0")
    for address in ("198.17.255.255", "198.20.0.0", "10.0.0.6", "203.0.113.9"):
        with pytest.raises(ValueError):
            ops.add_address(7, address, "255.254.0.0")
    assert len(run.netsh()) == 2           # the restore test below re-adds 10.0.0.6 through the private path


def test_set_static_gives_the_real_address_and_the_gateway_then_the_dns_servers_in_order(win):
    ops, run = _ops()
    ops.set_static(7, "192.168.64.4", "255.255.255.0", "192.168.64.1", ["127.0.0.1", "9.9.9.9"])
    assert run.netsh() == [
        ["interface", "ipv4", "set", "address", "name=7", "source=static", "address=192.168.64.4",
         "mask=255.255.255.0", "gateway=192.168.64.1"],
        ["interface", "ipv4", "set", "dnsservers", "name=7", "source=static", "address=127.0.0.1",
         "validate=no"],
        ["interface", "ipv4", "add", "dnsservers", "name=7", "address=9.9.9.9", "index=2", "validate=no"],
    ]


def test_set_static_without_a_gateway_or_dns_touches_neither(win):
    ops, run = _ops()
    ops.set_static(7, "192.168.64.4", "255.255.255.0", None, None)
    assert run.netsh() == [["interface", "ipv4", "set", "address", "name=7", "source=static",
                            "address=192.168.64.4", "mask=255.255.255.0"]]


def test_set_static_with_an_empty_dns_list_clears_the_servers(win):
    ops, run = _ops()
    ops.set_static(7, "192.168.64.4", "255.255.255.0", None, [])
    assert run.netsh()[-1] == ["interface", "ipv4", "set", "dnsservers", "name=7", "source=static",
                               "address=none"]


def test_set_dns_sets_the_servers_and_touches_no_address(win):
    ops, run = _ops()
    ops.set_dns(7, ["127.0.0.1", "9.9.9.9"])
    assert run.netsh() == [
        ["interface", "ipv4", "set", "dnsservers", "name=7", "source=static", "address=127.0.0.1", "validate=no"],
        ["interface", "ipv4", "add", "dnsservers", "name=7", "address=9.9.9.9", "index=2", "validate=no"],
    ]


def test_set_dns_with_an_empty_list_clears_the_servers_and_a_failure_is_an_error(win):
    ops, run = _ops()
    ops.set_dns(7, [])
    assert run.netsh() == [["interface", "ipv4", "set", "dnsservers", "name=7", "source=static", "address=none"]]
    ops, _ = _ops({"netsh.exe": [(1, "Access is denied.", "")]})
    with pytest.raises(net_system.SystemOpsError, match="Access is denied"):
        ops.set_dns(7, ["127.0.0.1"])


def test_the_fake_records_set_dns_and_answers_the_profile_it_was_given():
    ops = net_system.FakeSystemOps(profile="Public")
    ops.set_dns(7, ["127.0.0.1"])
    assert ops.network_profile(7) == "Public"
    assert ops.calls == [("set_dns", 7, ["127.0.0.1"]), ("network_profile", 7)]


@pytest.mark.parametrize("category,profile", [("Public", "Public"), ("Private", "Private"),
                                              ("DomainAuthenticated", "Domain"), (None, None), ("Other", None)])
def test_the_network_profile_is_named_the_way_the_firewall_profiles_are(win, category, profile):
    ops, run = _ops({"powershell.exe": [(0, json.dumps({"category": category}), "")]})
    assert ops.network_profile(7) == profile
    assert _payload_of(run.calls[0]) == {"op": "profile", "index": 7}
    assert "Get-NetConnectionProfile" in _script_of(run.calls[0])


def test_set_static_stops_at_the_first_command_that_fails(win):
    ops, run = _ops({"netsh.exe": [(1, "Access is denied.", "")]})
    with pytest.raises(net_system.SystemOpsError, match="Access is denied"):
        ops.set_static(7, "192.168.64.4", "255.255.255.0", "192.168.64.1", ["127.0.0.1"])
    assert len(run.netsh()) == 1


# ---- reading and restoring the addressing ---------------------------------------------------------


def _script_of(call):
    """The PowerShell text of a run: the -EncodedCommand argument decoded."""
    encoded = call[call.index("-EncodedCommand") + 1]
    return base64.b64decode(encoded).decode("utf-16-le")


def _payload_of(call):
    script = _script_of(call)
    match = re.search(r"FromBase64String\('([A-Za-z0-9+/=]*)'\)", script)
    return json.loads(base64.b64decode(match.group(1)).decode("utf-8"))


DHCP_ADAPTER = {
    "dhcp": True,
    "addresses": [{"address": "192.168.64.4", "prefix": 24, "skip_as_source": False}],
    "gateway": "192.168.64.1",
    "dns": ["192.168.64.1"],
    "dns_static": [],
}
STATIC_ADAPTER = {
    "dhcp": False,
    "addresses": [{"address": "10.0.0.5", "prefix": 24, "skip_as_source": False},
                  {"address": "10.0.0.6", "prefix": 24, "skip_as_source": True}],
    "gateway": "10.0.0.1",
    "dns": ["10.0.0.2", "10.0.0.3"],
    "dns_static": ["10.0.0.2", "10.0.0.3"],
}


def _answer(adapter):
    return (0, json.dumps(adapter), "")


def test_the_addressing_is_read_as_a_dict_with_masks_not_prefix_lengths(win):
    ops, run = _ops({"powershell.exe": [_answer(STATIC_ADAPTER)]})
    state = ops.read_addressing(7)
    assert state == {
        "index": 7,
        "dhcp": False,
        "addresses": [{"address": "10.0.0.5", "mask": "255.255.255.0", "skip_as_source": False},
                      {"address": "10.0.0.6", "mask": "255.255.255.0", "skip_as_source": True}],
        "gateway": "10.0.0.1",
        "dns": ["10.0.0.2", "10.0.0.3"],
        "dns_static": ["10.0.0.2", "10.0.0.3"],
    }
    assert _payload_of(run.calls[0]) == {"op": "read", "index": 7}


def test_the_real_address_comes_first_so_that_it_is_the_one_a_restore_sets_first(win):
    adapter = dict(STATIC_ADAPTER, addresses=[{"address": "198.18.1.1", "prefix": 16, "skip_as_source": True},
                                              {"address": "10.0.0.5", "prefix": 24, "skip_as_source": False}])
    ops, _ = _ops({"powershell.exe": [_answer(adapter)]})
    assert [a["address"] for a in ops.read_addressing(7)["addresses"]] == ["10.0.0.5", "198.18.1.1"]


def test_a_single_value_where_a_list_was_meant_is_still_a_list(win):
    # PowerShell's ConvertTo-Json writes a one-element array as its element when it is piped
    adapter = dict(DHCP_ADAPTER, dns="192.168.64.1", dns_static="", addresses={"address": "192.168.64.4",
                                                                               "prefix": 24,
                                                                               "skip_as_source": False})
    ops, _ = _ops({"powershell.exe": [_answer(adapter)]})
    state = ops.read_addressing(7)
    assert state["dns"] == ["192.168.64.1"]
    assert state["dns_static"] == []
    assert len(state["addresses"]) == 1


def test_an_answer_that_is_not_the_addressing_is_an_error_and_not_an_empty_state(win):
    # restoring from an empty state would take the adapter's address away
    for bad in ["", "not json", "[]", json.dumps({"dhcp": True})]:
        ops, _ = _ops({"powershell.exe": [(0, bad, "")]})
        with pytest.raises(net_system.SystemOpsError):
            ops.read_addressing(7)


def test_a_failed_read_is_an_error_with_the_first_line_of_stderr(win):
    ops, _ = _ops({"powershell.exe": [(1, "", "No MSFT_NetIPInterface objects found\nat line 3")]})
    with pytest.raises(net_system.SystemOpsError, match="No MSFT_NetIPInterface"):
        ops.read_addressing(7)


def test_a_round_trip_on_an_adapter_that_was_not_changed_runs_nothing_that_changes_it(win):
    for adapter in (DHCP_ADAPTER, STATIC_ADAPTER):
        ops, run = _ops({"powershell.exe": [_answer(adapter)]})
        state = ops.read_addressing(7)
        run.calls.clear()
        ops.restore_addressing(7, state)
        assert run.netsh() == []
        assert "ipconfig.exe" not in run.programs()
        assert run.programs() == ["powershell.exe"]            # only the look at the adapter


def test_a_dhcp_adapter_that_was_taken_off_dhcp_goes_back_to_dhcp_before_anything_else(win):
    # the measured case: add address switched DHCP off and the leased address went with it
    changed = dict(STATIC_ADAPTER,
                   addresses=[{"address": "198.18.1.1", "prefix": 16, "skip_as_source": True}],
                   dns_static=[])
    ops, run = _ops({"powershell.exe": [_answer(DHCP_ADAPTER), _answer(changed)]})
    state = ops.read_addressing(7)
    run.calls.clear()
    ops.restore_addressing(7, state)
    assert run.netsh() == [
        ["interface", "ipv4", "set", "address", "name=7", "source=dhcp"],
        ["interface", "ipv4", "set", "dnsservers", "name=7", "source=dhcp"],
    ]
    assert "ipconfig.exe" in run.programs()


def test_an_adapter_that_is_already_on_dhcp_is_not_told_to_switch_it_on_again(win):
    # netsh refuses ("DHCP is already enabled"), and a restore that worked must not report that as a failure
    adapter = dict(DHCP_ADAPTER, dns=["1.1.1.1"], dns_static=["1.1.1.1"])
    ops, run = _ops({"powershell.exe": [_answer(adapter), _answer(DHCP_ADAPTER)],
                     "netsh.exe": [(0, "", "")]})
    state = ops.read_addressing(7)
    run.calls.clear()
    ops.restore_addressing(7, state)
    assert run.netsh() == [["interface", "ipv4", "set", "dnsservers", "name=7", "source=static",
                            "address=1.1.1.1", "validate=no"]]
    assert "ipconfig.exe" not in run.programs()


def test_a_dhcp_adapter_with_static_dns_gets_its_static_dns_back(win):
    adapter = dict(DHCP_ADAPTER, dns=["1.1.1.1"], dns_static=["1.1.1.1", "9.9.9.9"])
    changed = dict(STATIC_ADAPTER, dns_static=[])
    ops, run = _ops({"powershell.exe": [_answer(adapter), _answer(changed)]})
    state = ops.read_addressing(7)
    run.calls.clear()
    ops.restore_addressing(7, state)
    assert run.netsh() == [
        ["interface", "ipv4", "set", "address", "name=7", "source=dhcp"],
        ["interface", "ipv4", "set", "dnsservers", "name=7", "source=static", "address=1.1.1.1",
         "validate=no"],
        ["interface", "ipv4", "add", "dnsservers", "name=7", "address=9.9.9.9", "index=2", "validate=no"],
    ]


def test_a_static_adapter_gets_its_primary_back_then_loses_what_we_added_and_regains_what_it_had(win):
    ours = {"address": "198.18.1.1", "prefix": 16, "skip_as_source": True}
    during = dict(STATIC_ADAPTER, addresses=STATIC_ADAPTER["addresses"][:1] + [ours])
    after_set = dict(STATIC_ADAPTER, addresses=[STATIC_ADAPTER["addresses"][0], ours])
    ops, run = _ops({"powershell.exe": [_answer(STATIC_ADAPTER), _answer(during), _answer(after_set)]})
    state = ops.read_addressing(7)
    run.calls.clear()
    ops.restore_addressing(7, state)
    assert run.netsh() == [
        ["interface", "ipv4", "set", "address", "name=7", "source=static", "address=10.0.0.5",
         "mask=255.255.255.0", "gateway=10.0.0.1"],
        ["interface", "ipv4", "delete", "address", "7", "198.18.1.1"],
        ["interface", "ipv4", "add", "address", "7", "10.0.0.6", "255.255.255.0", "skipassource=true"],
        ["interface", "ipv4", "set", "dnsservers", "name=7", "source=static", "address=10.0.0.2",
         "validate=no"],
        ["interface", "ipv4", "add", "dnsservers", "name=7", "address=10.0.0.3", "index=2", "validate=no"],
    ]


def test_a_restore_that_cannot_look_at_the_adapter_still_restores(win):
    # the way out must not depend on the thing that may be broken
    ops, run = _ops({"powershell.exe": [_answer(DHCP_ADAPTER), (1, "", "WMI is not answering")]})
    state = ops.read_addressing(7)
    run.calls.clear()
    ops.restore_addressing(7, state)
    assert run.netsh()[0] == ["interface", "ipv4", "set", "address", "name=7", "source=dhcp"]


def test_a_restore_tries_every_step_and_then_says_which_failed(win):
    changed = dict(STATIC_ADAPTER, dns_static=[])
    ops, run = _ops({"powershell.exe": [_answer(DHCP_ADAPTER), _answer(changed)],
                     "netsh.exe": [(1, "The system cannot find the file specified.", ""), (0, "", "")]})
    state = ops.read_addressing(7)
    run.calls.clear()
    with pytest.raises(net_system.SystemOpsError, match="source=dhcp|set address"):
        ops.restore_addressing(7, state)
    assert len(run.netsh()) == 2          # the dns step was tried although the address step failed


def test_a_state_that_this_class_did_not_produce_is_refused_before_anything_runs(win):
    ops, run = _ops()
    for bad in [None, {}, {"dhcp": True}, {"dhcp": "yes", "addresses": [], "dns_static": []}, [], "dhcp"]:
        with pytest.raises((ValueError, TypeError)):
            ops.restore_addressing(7, bad)
    assert run.calls == []


# ---- the firewall -----------------------------------------------------------------------------------

RULE = {
    "direction": "out",
    "action": "block",
    "remote_address": ["0.0.0.0-198.17.255.255", "198.20.0.0-255.255.255.255"],
    "protocol": "tcp",
    "remote_port": [80, "8000-8100"],
    "program": r"C:\Program Files\x.exe",
}


def test_a_rule_is_written_through_new_netfirewallrule_with_every_value_as_data(win):
    ops, run = _ops({"powershell.exe": [(0, json.dumps({"profiles_off": []}), "")]})
    assert ops.add_firewall_rule("TDC-NET-ISOLATE", RULE) == []
    call = run.calls[0]
    assert call[:6] == [net_system.POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                        "-EncodedCommand"]
    assert "-Command" not in call
    script = _script_of(call)
    assert "New-NetFirewallRule" in script
    assert _payload_of(call) == {
        "op": "add_rule", "name": "TDC-NET-ISOLATE",
        "spec": {"direction": "Outbound", "action": "Block",
                 "remote_address": ["0.0.0.0-198.17.255.255", "198.20.0.0-255.255.255.255"],
                 "protocol": "TCP", "remote_port": ["80", "8000-8100"],
                 "program": r"C:\Program Files\x.exe"},
    }


def test_nothing_the_caller_gave_is_part_of_the_script_but_the_one_base64_payload(win):
    hostile = "x'; Remove-Item C:\\ -Recurse; '"
    ops, run = _ops({"powershell.exe": [(0, json.dumps({"profiles_off": []}), "")]})
    ops.add_firewall_rule("TDC-NET-ISOLATE", dict(RULE, program=hostile))
    script = _script_of(run.calls[0])
    assert "Remove-Item" not in script
    assert hostile not in script
    assert _payload_of(run.calls[0])["spec"]["program"] == hostile


def _strip_payload(script):
    return re.sub(r"FromBase64String\('[^']*'\)", "", script)


def test_the_script_of_an_operation_is_the_same_text_whatever_the_call_so_only_the_payload_differs(win):
    ops, run = _ops({"powershell.exe": [(0, json.dumps({"profiles_off": []}), ""), (0, json.dumps({"profiles_off": []}), ""),
                                        (0, json.dumps({"removed": 0}), "")]})
    ops.add_firewall_rule("TDC-NET-A", RULE)
    ops.add_firewall_rule("TDC-NET-B", dict(RULE, program=r"C:\other.exe"))
    ops.remove_firewall_rules("TDC-NET-")
    first, second, other = (_strip_payload(_script_of(c)) for c in run.calls)
    assert first == second
    assert first != other               # each operation sends its own block (Ruling 191)


# -- one operation per run (Ruling 191): the whole script on the command line passed CreateProcess's 32767 --

# The command line Windows refuses with WinError 206 is 32767 characters; this is the margin kept below it.
COMMAND_LINE_BUDGET = 30000
_BRANCH = re.compile(r"^        '([a-z_]+)' \{$")


def _switch_parts():
    """The full script cut by this test's own reading: the lines up to the switch, each operation's branch, the
    rest (the default branch and the catch)."""
    lines = net_system._SCRIPT.split("\n")
    start = lines.index("    switch ($p.op) {")
    end = next(i for i, line in enumerate(lines) if line.startswith("        default {"))
    branches, i = {}, start + 1
    while i < end:
        match = _BRANCH.match(lines[i])
        assert match, "a line between the branches of the switch: %r" % lines[i]
        close = lines.index("        }", i)
        branches[match.group(1)] = lines[i:close + 1]
        i = close + 1
    return lines[:start + 1], branches, lines[end:]


OPERATIONS = sorted(_switch_parts()[1])

# The largest payload each operation is given; an operation without one here gets a payload of 2000 characters.
_LARGE_PAYLOADS = {
    "add_rule": {"name": "TDC-NET-" + "X" * 100,
                 "spec": {"direction": "Outbound", "action": "Block", "protocol": "TCP",
                          "program": "C:\\" + "p" * 250 + ".exe",
                          "remote_address": ["0.0.0.0-198.17.255.255", "198.20.0.0-255.255.255.255"] * 8,
                          "local_address": ["10.0.0.%d" % n for n in range(16)],
                          "remote_port": ["80", "8000-8100"] * 8, "local_port": ["1-65535"] * 8}},
    "path_security": {"paths": ["C:\\ProgramData\\TDC\\" + "d" * 200 + str(n) for n in range(8)]},
    "secure_dirs": {"paths": ["C:\\ProgramData\\TDC\\" + "d" * 200 + str(n) for n in range(8)]},
    "wfp_blocked": {"start": "2026-11-27T10:00:00.000Z", "end": "2026-11-27T11:00:00.000Z", "cap": 100000},
    "rule_state": {"name": "TDC-NET-" + "X" * 100, "index": 2 ** 31 - 1},
}


def test_the_operations_of_the_switch_are_found_so_a_new_one_is_covered_by_the_tests_below():
    assert {"read", "add_rule", "profile", "rule_state", "remove_rules", "default_routes", "path_security",
            "secure_dirs", "ca_subject", "wfp_blocked"} <= set(OPERATIONS)
    prelude, branches, rest = _switch_parts()
    assert "\n".join(prelude + [line for op in branches for line in branches[op]] + rest) == net_system._SCRIPT


@pytest.mark.parametrize("op", OPERATIONS)
def test_the_command_line_of_every_operation_stays_well_below_the_limit_of_createprocess(win, op):
    import subprocess
    ops, run = _ops({"powershell.exe": [(0, "{}", "")]})
    payload = dict(_LARGE_PAYLOADS.get(op, {"pad": "x" * 2000}), op=op)
    ops._powershell(payload, "measuring " + op)
    [call] = run.calls
    assert call[0] == net_system.POWERSHELL
    length = len(subprocess.list2cmdline(call))
    assert length < COMMAND_LINE_BUDGET, "%s: %d characters" % (op, length)


@pytest.mark.parametrize("op", OPERATIONS)
def test_the_script_of_an_operation_is_the_prelude_and_exactly_its_branch_of_the_switch(win, op):
    ops, run = _ops({"powershell.exe": [(0, "{}", "")]})
    ops._powershell({"op": op}, "running " + op)
    script = _script_of(run.calls[0])
    assert _payload_of(run.calls[0]) == {"op": op}
    prelude, branches, rest = _switch_parts()
    expected = "\n".join(prelude + branches[op] + rest)
    assert _strip_payload(script) == _strip_payload(expected)
    for other in branches:
        assert ("        '%s' {" % other in script) == (other == op)
    assert "default { throw \"unknown operation: $($p.op)\" }" in script


def test_an_operation_the_switch_does_not_know_runs_nothing(win):
    ops, run = _ops()
    with pytest.raises(ValueError):
        ops._powershell({"op": "nope"}, "running nope")
    with pytest.raises(ValueError):
        ops._powershell({"index": 7}, "running nothing")
    assert run.calls == []


def test_the_profiles_that_are_off_are_handed_back_because_a_rule_there_would_bite_nothing(win):
    ops, run = _ops({"powershell.exe": [(0, json.dumps({"profiles_off": ["Public"]}), "")]})
    assert ops.add_firewall_rule("TDC-NET-ISOLATE", RULE) == ["Public"]


def test_a_single_profile_that_powershell_wrote_as_a_bare_string_is_still_a_list(win):
    ops, run = _ops({"powershell.exe": [(0, json.dumps({"profiles_off": "Public"}), "")]})
    assert ops.add_firewall_rule("TDC-NET-ISOLATE", RULE) == ["Public"]


@pytest.mark.parametrize("name", ["", "isolate", "TDC-", "TDC-NET-*", "TDC-NET-A B", "TDC-NET-A\n", "TDC-NET-" + "x" * 80,
                                  "tdc-net-x", "FW-TDC-NET", "TDC-NET-[a]", "TDC-NET-?"])
def test_a_rule_name_outside_the_tdc_namespace_or_with_a_wildcard_runs_nothing(win, name):
    ops, run = _ops()
    with pytest.raises(ValueError):
        ops.add_firewall_rule(name, RULE)
    assert run.calls == []


@pytest.mark.parametrize("spec", [
    {},
    {"action": "deny"},
    {"action": "block", "direction": "sideways"},
    {"action": "block", "colour": "red"},
    {"action": "block", "protocol": "gopher"},
    {"action": "block", "remote_port": [0]},
    {"action": "block", "remote_port": ["80;81"]},
    {"action": "block", "remote_port": [70000]},
    {"action": "block", "remote_address": ["not-an-address"]},
    {"action": "block", "remote_address": ["1.2.3.4/33"]},
    {"action": "block", "program": "-Program"},
    {"action": "block", "program": "a\x00b"},
    "block",
])
def test_a_rule_spec_that_is_not_understood_runs_nothing(win, spec):
    ops, run = _ops()
    with pytest.raises(ValueError):
        ops.add_firewall_rule("TDC-NET-ISOLATE", spec)
    assert run.calls == []


def test_a_spec_with_only_an_action_is_an_outbound_rule_for_everything(win):
    ops, run = _ops({"powershell.exe": [(0, json.dumps({"profiles_off": []}), "")]})
    ops.add_firewall_rule("TDC-NET-ISOLATE", {"action": "allow"})
    assert _payload_of(run.calls[0])["spec"] == {"direction": "Outbound", "action": "Allow"}


def test_a_single_address_or_port_is_accepted_without_a_list(win):
    ops, run = _ops({"powershell.exe": [(0, json.dumps({"profiles_off": []}), "")]})
    ops.add_firewall_rule("TDC-NET-A", {"action": "allow", "protocol": "udp", "remote_address": "198.18.0.0/15",
                                        "local_port": 53})
    spec = _payload_of(run.calls[0])["spec"]
    assert spec["remote_address"] == ["198.18.0.0/15"]
    assert spec["local_port"] == ["53"]
    assert spec["protocol"] == "UDP"


def test_a_failed_write_of_a_rule_is_an_error(win):
    ops, run = _ops({"powershell.exe": [(1, "", "Cannot create a file when that file already exists.")]})
    with pytest.raises(net_system.SystemOpsError, match="already exists"):
        ops.add_firewall_rule("TDC-NET-ISOLATE", RULE)


def test_rules_are_removed_by_prefix_and_the_number_removed_is_returned(win):
    ops, run = _ops({"powershell.exe": [(0, json.dumps({"removed": 2}), "")]})
    assert ops.remove_firewall_rules("TDC-NET-") == 2
    assert _payload_of(run.calls[0]) == {"op": "remove_rules", "prefix": "TDC-NET-"}


STATE = {"present": True, "enabled": True, "action": "Block", "profiles_off": [], "category": "Private"}


@pytest.mark.parametrize("answer,state", [
    (STATE, {"present": True, "enabled": True, "action": "Block", "profiles_off": [], "profile": "Private"}),
    (dict(STATE, enabled=False, action="Allow", profiles_off="Public", category="DomainAuthenticated"),
     {"present": True, "enabled": False, "action": "Allow", "profiles_off": ["Public"], "profile": "Domain"}),
    ({"present": False, "enabled": False, "action": None, "profiles_off": ["Domain", "Private", "Public"],
      "category": None},
     {"present": False, "enabled": False, "action": None, "profiles_off": ["Domain", "Private", "Public"],
      "profile": None}),
])
def test_the_state_of_a_rule_its_action_and_the_profiles_that_are_off_come_from_one_call(win, answer, state):
    ops, run = _ops({"powershell.exe": [(0, json.dumps(answer), "")]})
    assert ops.firewall_rule_state("TDC-NET-ISOLATE", 7) == state
    assert len(run.calls) == 1
    assert _payload_of(run.calls[0]) == {"op": "rule_state", "name": "TDC-NET-ISOLATE", "index": 7}
    script = _script_of(run.calls[0])
    assert "'rule_state'" in script and "Get-NetFirewallRule -Name" in script
    assert "Get-NetFirewallProfile -All" in script and "Get-NetConnectionProfile -InterfaceIndex" in script


@pytest.mark.parametrize("out", ["{}", json.dumps(dict(STATE, enabled="yes")), json.dumps(dict(STATE, action=None)),
                                 json.dumps(dict(STATE, profiles_off=3)), "[]", "not json"])
def test_an_answer_about_a_rule_that_cannot_be_read_is_an_error_and_not_a_missing_rule(win, out):
    ops, _run = _ops({"powershell.exe": [(0, out, "")]})
    with pytest.raises(net_system.SystemOpsError):
        ops.firewall_rule_state("TDC-NET-ISOLATE", 7)


def test_the_fake_says_what_windows_would_of_a_rule_and_does_not_record_the_poll():
    ops = net_system.FakeSystemOps()
    assert ops.firewall_rule_state("TDC-NET-ISOLATE", 7)["present"] is False
    ops.add_firewall_rule("TDC-NET-ISOLATE", RULE)
    assert ops.firewall_rule_state("TDC-NET-ISOLATE", 7) == {
        "present": True, "enabled": True, "action": "Block", "profiles_off": [], "profile": "Private"}
    assert ops.firewall_rule_state("TDC-NET-ISOLATE2", 7)["present"] is False   # the exact name, not a prefix
    ops.rules_disabled.add("TDC-NET-ISOLATE")
    ops.profiles_off = ["Private"]
    state = ops.firewall_rule_state("TDC-NET-ISOLATE", 7)
    assert state["enabled"] is False and state["profiles_off"] == ["Private"]
    ops.rules["TDC-NET-ISOLATE"] = dict(RULE, action="allow")
    assert ops.firewall_rule_state("TDC-NET-ISOLATE", 7)["action"] == "Allow"
    del ops.rules["TDC-NET-ISOLATE"]
    assert ops.firewall_rule_state("TDC-NET-ISOLATE", 7)["present"] is False
    assert [c[0] for c in ops.calls] == ["add_firewall_rule"]
    ops.fail["firewall_rule_state"] = net_system.SystemOpsError("powershell failed")
    with pytest.raises(net_system.SystemOpsError):
        ops.firewall_rule_state("TDC-NET-ISOLATE", 7)


def test_the_listeners_are_the_listen_rows_of_the_table_with_their_process(win):
    raw = _table(_row(LISTEN, "0.0.0.0", 8080, "0.0.0.0", 0, 4321),
                 _row(ESTABLISHED, "10.0.0.5", 51000, "198.18.1.1", 80, 4242),
                 _row(LISTEN, "127.0.0.1", 1337, "0.0.0.0", 0, 0))
    assert _windows_ops(read_tcp_table=lambda: raw).tcp_listeners() == [("0.0.0.0", 8080, 4321),
                                                                        ("127.0.0.1", 1337, None)]


@pytest.mark.parametrize("row", [("::", 80, 1), ("0.0.0.0", 70000, 1), ("0.0.0.0", "80", 1), ("0.0.0.0", 80, -1)])
def test_the_fake_refuses_a_listener_row_windows_could_not_have(row):
    ops = net_system.FakeSystemOps(listeners=[row])
    with pytest.raises(ValueError):
        ops.tcp_listeners()


@pytest.mark.parametrize("prefix", ["", "T", "TDC", "*", "TDC-*", "Core", "TDC-NET-\n", "TDC-NET-?", "[x]"])
def test_a_prefix_that_could_reach_a_rule_that_is_not_ours_runs_nothing(win, prefix):
    ops, run = _ops()
    with pytest.raises(ValueError):
        ops.remove_firewall_rules(prefix)
    assert run.calls == []


# ---- the certificate ----------------------------------------------------------------------------------


def _pem():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "TDC test CA")])
    import datetime
    now = datetime.datetime(2026, 11, 27)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii"), cert


def _pem_only():
    return _pem()[0]


def test_the_thumbprint_is_the_sha1_of_the_der_as_windows_shows_it():
    pem, cert = _pem()
    assert net_system.thumbprint_of(pem) == cert.fingerprint(hashes.SHA1()).hex().upper()
    assert net_system.thumbprint_of(pem.encode("ascii")) == net_system.thumbprint_of(pem)


@pytest.mark.parametrize("bad", ["", "nonsense", "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n"])
def test_something_that_is_not_a_certificate_has_no_thumbprint(bad):
    with pytest.raises(ValueError):
        net_system.thumbprint_of(bad)


def test_a_ca_is_added_to_the_machine_root_store_and_its_thumbprint_is_checked_after(win, tmp_path):
    pem, cert = _pem()
    thumb = cert.fingerprint(hashes.SHA1()).hex().upper()
    seen = {}

    def run(args):
        seen.setdefault("calls", []).append(list(args))
        if "-addstore" in args:
            with open(args[-1]) as f:
                seen["file_pem"] = f.read()
        return 0, "", ""

    ops = net_system.WindowsSystemOps(run=run)
    assert ops.install_ca(pem) == thumb
    add, verify = seen["calls"]
    assert add[1:4] == ["-f", "-addstore", "Root"]
    assert seen["file_pem"] == pem
    assert verify[1:] == ["-store", "Root", thumb]
    import os
    assert not os.path.exists(add[-1])             # the file is not left behind


def test_a_ca_that_is_not_in_the_store_afterwards_is_an_error(win):
    runs = []

    def run(args):
        runs.append(args)
        return (0, "", "") if "-addstore" in args else (1, "Not found", "")

    ops = net_system.WindowsSystemOps(run=run)
    with pytest.raises(net_system.SystemOpsError):
        ops.install_ca(_pem_only())


def test_a_failed_certutil_is_an_error_with_its_first_line_and_the_file_is_still_removed(win):
    files = []

    def run(args):
        files.append(args[-1])
        return 5, "\nAccess is denied.\n", ""

    ops = net_system.WindowsSystemOps(run=run)
    with pytest.raises(net_system.SystemOpsError, match="Access is denied"):
        ops.install_ca(_pem_only())
    import os
    assert not os.path.exists(files[0])


def test_a_ca_is_removed_by_thumbprint(win):
    ops, run = _ops()
    assert ops.remove_ca("ab" * 20) is True
    assert run.calls[0][1:] == ["-delstore", "Root", "AB" * 20]


def test_removing_a_ca_that_is_not_there_is_not_an_error_so_the_next_start_can_sweep(win):
    # the exit code and text of certutil are localised: absence is judged by looking, not by the message
    ops, run = _ops({"certutil.exe": [(1, "CertUtil: -delstore command FAILED: 0x80092004", ""),
                                      (1, "not found", "")]})
    assert ops.remove_ca("AB" * 20) is False


def test_a_ca_that_will_not_go_is_an_error(win):
    ops, run = _ops({"certutil.exe": [(5, "Access is denied.", ""), (0, "Serial Number: 01", "")]})
    with pytest.raises(net_system.SystemOpsError, match="Access is denied"):
        ops.remove_ca("AB" * 20)


@pytest.mark.parametrize("thumb", ["", "AB", "G" * 40, "AB" * 20 + "\n", "-all", "AB CD " * 6, "AB" * 21])
def test_a_thumbprint_that_is_not_forty_hex_digits_runs_nothing(win, thumb):
    ops, run = _ops()
    with pytest.raises(ValueError):
        ops.remove_ca(thumb)
    assert run.calls == []


# ---- the runner -------------------------------------------------------------------------------------


def test_a_runner_that_raises_is_an_error_of_this_module_not_a_stray_exception(win):
    def run(args):
        raise OSError("cannot start")

    with pytest.raises(net_system.SystemOpsError, match="cannot start"):
        net_system.WindowsSystemOps(run=run).remove_address(7, "198.18.1.1")


# --------------------------------------------------------------------------------------------------
# the image of a process (Task 15)
# --------------------------------------------------------------------------------------------------


def test_the_fake_answers_an_image_from_its_table_and_nothing_for_a_pid_it_does_not_know():
    ops = net_system.FakeSystemOps(images={4242: r"C:\x\evil.exe"})
    assert ops.process_image(4242) == r"C:\x\evil.exe"
    assert ops.process_image(4243) == ""
    assert ops.calls == []                  # asked once per connection, like tcp_owner: not recorded


def test_a_failure_asked_for_at_process_image_is_raised():
    ops = net_system.FakeSystemOps(fail={"process_image": net_system.SystemOpsError("access denied")})
    with pytest.raises(net_system.SystemOpsError, match="access denied"):
        ops.process_image(4242)


def test_the_windows_ops_read_the_image_through_the_function_they_were_given(win):
    asked = []

    def read(pid):
        asked.append(pid)
        return r"C:\x\evil.exe" if pid == 4242 else ""

    ops = _windows_ops(read_process_image=read)
    assert ops.process_image(4242) == r"C:\x\evil.exe" and ops.process_image(7) == ""
    assert asked == [4242, 7]


def test_reading_an_image_off_windows_is_an_error_not_an_empty_answer():
    if os.name == "nt":
        pytest.skip("off Windows only")
    with pytest.raises(net_system.SystemOpsError):
        net_system.read_process_image(4242)


# --------------------------------------------------------------------------------------------------
# the adapter of the default route (Task 19, Ruling 176)
# --------------------------------------------------------------------------------------------------

ROUTES = [{"index": 12, "alias": "Ethernet 2", "next_hop": "10.0.3.1", "route_metric": 0, "interface_metric": 35},
          {"index": 7, "alias": "Ethernet", "next_hop": "192.168.64.1", "route_metric": 0, "interface_metric": 25}]


def test_the_default_routes_and_their_interface_metric_come_from_one_call(win):
    ops, run = _ops({"powershell.exe": [(0, json.dumps({"routes": ROUTES}), "")]})
    assert ops.default_routes() == [dict(r, metric=r["route_metric"] + r["interface_metric"]) for r in ROUTES]
    assert len(run.calls) == 1 and _payload_of(run.calls[0]) == {"op": "default_routes"}
    script = _script_of(run.calls[0])
    assert "'default_routes'" in script and "-DestinationPrefix '0.0.0.0/0'" in script
    assert "Get-NetIPInterface" in script and "InterfaceMetric" in script and "RouteMetric" in script


@pytest.mark.parametrize("routes,expected", [
    (None, []), ([], []), (ROUTES[1], [dict(ROUTES[1], metric=25)]),
    ([dict(ROUTES[1], next_hop="0.0.0.0", alias=None)], [dict(ROUTES[1], next_hop="0.0.0.0", alias="", metric=25)]),
])
def test_no_default_route_is_an_empty_list_and_a_single_one_is_a_list_too(win, routes, expected):
    ops, _run = _ops({"powershell.exe": [(0, json.dumps({"routes": routes}), "")]})
    assert ops.default_routes() == expected


@pytest.mark.parametrize("out", [
    "{}", "[]", "not json", json.dumps({"routes": "Ethernet"}),
    json.dumps({"routes": [dict(ROUTES[0], index=0)]}), json.dumps({"routes": [dict(ROUTES[0], index="12")]}),
    json.dumps({"routes": [dict(ROUTES[0], route_metric=-1)]}),
    json.dumps({"routes": [dict(ROUTES[0], interface_metric=True)]}),
    json.dumps({"routes": [dict(ROUTES[0], next_hop="gateway")]}),
    json.dumps({"routes": [{"index": 12}]}),
])
def test_an_answer_about_the_routes_that_cannot_be_read_is_an_error_and_not_no_route(win, out):
    ops, _run = _ops({"powershell.exe": [(0, out, "")]})
    with pytest.raises(net_system.SystemOpsError):
        ops.default_routes()


def test_the_fake_answers_its_routes_records_the_read_refuses_what_windows_cannot_have_and_fails_on_demand():
    ops = net_system.FakeSystemOps()
    assert [r["index"] for r in ops.default_routes()] == [7]        # the adapter every test of a session uses
    assert ops.calls == [("default_routes",)]
    ops = net_system.FakeSystemOps(default_routes=ROUTES)
    assert ops.default_routes() == [dict(r, metric=r["route_metric"] + r["interface_metric"]) for r in ROUTES]
    assert net_system.FakeSystemOps(default_routes=[]).default_routes() == []
    for bad in (dict(ROUTES[0], index=0), dict(ROUTES[0], route_metric="0"), dict(ROUTES[0], next_hop="::1")):
        with pytest.raises(ValueError):
            net_system.FakeSystemOps(default_routes=[bad]).default_routes()
    ops.fail["default_routes"] = net_system.SystemOpsError("Get-NetRoute failed")
    with pytest.raises(net_system.SystemOpsError):
        ops.default_routes()


def test_the_notes_live_under_programdata_on_windows_and_beside_the_module_elsewhere(monkeypatch):
    monkeypatch.delenv("ProgramData", raising=False)
    assert net_system.note_path("session_adapter.json", "/x/webui/net_runner.py", windows=True) == \
        r"C:\ProgramData\TDC\network\session_adapter.json"
    monkeypatch.setenv("ProgramData", r"D:\Data")
    assert net_system.note_path("session_ca.json", "/x/webui/net_ca.py", windows=True) == \
        r"D:\Data\TDC\network\session_ca.json"
    assert net_system.note_path("session_ca.json", "/x/webui/net_ca.py", windows=False) == \
        os.path.join(os.path.dirname(os.path.abspath("/x/webui/net_ca.py")), "session_ca.json")



# --------------------------------------------------------------------------------------------------
# the notes' folder and who may write it, and the subject of a root (Task 19 fix 2, Ruling 176)
# --------------------------------------------------------------------------------------------------

SYSTEM, ADMINS, USERS, SAMPLE_USER = "S-1-5-18", "S-1-5-32-544", "S-1-5-32-545", "S-1-5-21-1-2-3-1001"
NOTES = "C:\\ProgramData\\TDC\\network"


def test_the_security_of_the_paths_is_read_in_one_call_with_its_owner_and_everyone_who_may_write(win):
    answer = {"paths": [
        {"path": "C:\\ProgramData\\TDC", "exists": True, "reparse": False, "owner": SYSTEM, "writers": [SYSTEM, ADMINS]},
        {"path": NOTES, "exists": True, "reparse": True, "owner": None, "writers": None},
        {"path": NOTES + "\\session_ca.json", "exists": False, "reparse": False, "owner": None, "writers": None}]}
    ops, run = _ops({"powershell.exe": [(0, json.dumps(answer), "")]})
    got = ops.path_security(["C:\\ProgramData\\TDC", NOTES, NOTES + "\\session_ca.json"])
    assert got == [
        {"path": "C:\\ProgramData\\TDC", "exists": True, "reparse": False, "owner": SYSTEM, "writers": [SYSTEM, ADMINS]},
        {"path": NOTES, "exists": True, "reparse": True, "owner": None, "writers": []},     # a link: not followed
        {"path": NOTES + "\\session_ca.json", "exists": False, "reparse": False, "owner": None, "writers": []}]
    assert len(run.calls) == 1
    assert _payload_of(run.calls[0]) == {"op": "path_security",
                                         "paths": ["C:\\ProgramData\\TDC", NOTES, NOTES + "\\session_ca.json"]}
    script = _script_of(run.calls[0])
    assert "'path_security'" in script and "Get-Acl -LiteralPath" in script and "GetOwner" in script
    assert "GetAccessRules($true, $true" in script and "0x500D0156" in script
    block = _op_block("path_security")
    assert "[IO.FileAttributes]::ReparsePoint" in block
    assert block.index("ReparsePoint") < block.index("Get-Acl -LiteralPath")    # never the ACL of a link's target


@pytest.mark.parametrize("out", [
    "{}", json.dumps({"paths": [{"path": NOTES, "exists": True, "reparse": False, "owner": None, "writers": []}]}),
    json.dumps({"paths": [{"path": NOTES, "exists": True, "owner": SYSTEM, "writers": []}]}),
    json.dumps({"paths": [{"path": NOTES, "exists": "yes", "reparse": False, "owner": SYSTEM, "writers": []}]}),
    json.dumps({"paths": [{"path": NOTES, "exists": True, "reparse": False, "owner": SYSTEM, "writers": [3]}]}),
    json.dumps({"paths": []}),
])
def test_an_answer_about_the_security_that_cannot_be_read_is_an_error_and_never_secure(win, out):
    ops, _run = _ops({"powershell.exe": [(0, out, "")]})
    with pytest.raises(net_system.SystemOpsError):
        ops.path_security([NOTES])


def test_the_folders_are_made_with_a_protected_acl_of_system_and_administrators_and_not_taken_from_others(win):
    ops, run = _ops({"powershell.exe": [(0, json.dumps({"secured": 2}), "")]})
    ops.secure_dirs(["C:\\ProgramData\\TDC", NOTES])
    assert _payload_of(run.calls[0]) == {"op": "secure_dirs", "paths": ["C:\\ProgramData\\TDC", NOTES]}
    script = _script_of(run.calls[0])
    assert "'secure_dirs'" in script and "SetAccessRuleProtection($true, $false)" in script
    assert "'S-1-5-18'" in script and "'S-1-5-32-544'" in script and "owned by" in script
    assert "SetAccessControl" in script and "New-Item -ItemType Directory" in script
    block = _op_block("secure_dirs")
    assert "[IO.FileAttributes]::ReparsePoint" in block and "throw" in block
    assert block.index("ReparsePoint") < block.index("Get-Acl") < block.index("SetAccessControl")


@pytest.mark.parametrize("answer,subject", [
    ({"present": True, "subject": 'CN="TDC fake internet, session CA 1a2b3c4d", O=Detonation Chamber'},
     'CN="TDC fake internet, session CA 1a2b3c4d", O=Detonation Chamber'),
    ({"present": False, "subject": None}, None),
])
def test_the_subject_of_a_root_is_read_from_the_machine_store(win, answer, subject):
    ops, run = _ops({"powershell.exe": [(0, json.dumps(answer), "")]})
    assert ops.ca_subject("ab" * 20) == subject
    assert _payload_of(run.calls[0]) == {"op": "ca_subject", "thumbprint": "AB" * 20}
    assert "Cert:\\LocalMachine\\Root\\" in _script_of(run.calls[0])


@pytest.mark.parametrize("out", ["{}", json.dumps({"present": True, "subject": None}),
                                 json.dumps({"present": "no", "subject": None})])
def test_an_answer_about_a_root_that_cannot_be_read_is_an_error(win, out):
    ops, _run = _ops({"powershell.exe": [(0, out, "")]})
    with pytest.raises(net_system.SystemOpsError):
        ops.ca_subject("AB" * 20)


def test_the_fake_models_owners_and_writers_secure_by_default_and_insecure_on_demand(tmp_path):
    folder = str(tmp_path / "TDC" / "network")
    ops = net_system.FakeSystemOps(security={folder: {"owner": SYSTEM, "writers": [SYSTEM, USERS]}})
    parent, note = str(tmp_path / "TDC"), os.path.join(folder, "n.json")
    assert ops.path_security([parent])[0] == {"path": parent, "exists": False, "reparse": False, "owner": None,
                                              "writers": []}
    os.makedirs(folder)
    got = ops.path_security([parent, folder, note])
    assert got[0] == {"path": parent, "exists": True, "reparse": False, "owner": SYSTEM, "writers": [SYSTEM, ADMINS]}
    assert got[1]["writers"] == [SYSTEM, USERS] and got[2]["exists"] is False
    ops.secure_dirs([parent, folder])
    assert os.path.isdir(folder) and ops.secured == [[parent, folder]]
    assert ops.path_security([folder])[0] == {"path": folder, "exists": True, "reparse": False, "owner": SYSTEM,
                                              "writers": [SYSTEM, ADMINS]}
    assert ops.calls == []                                  # TDC's own files: not what was done to the network
    taken = net_system.FakeSystemOps(security={parent: {"owner": SAMPLE_USER, "writers": [SAMPLE_USER]}})
    with pytest.raises(net_system.SystemOpsError, match="owned by"):
        taken.secure_dirs([parent, folder])
    taken.fail["path_security"] = net_system.SystemOpsError("Get-Acl failed")
    with pytest.raises(net_system.SystemOpsError):
        taken.path_security([parent])


def test_the_fake_says_the_subject_of_what_is_in_its_store_as_windows_writes_it():
    import net_ca
    ops = net_system.FakeSystemOps(roots={"CD" * 20: "CN=Microsoft Root Certificate Authority 2011, O=Microsoft"})
    ca = net_ca.SessionCA(ops, state_path=os.devnull + "-unused")
    thumbprint = ops.install_ca(ca.pem)
    subject = ops.ca_subject(thumbprint.lower())
    assert subject.startswith('CN="TDC fake internet, session CA ') and subject.endswith('", O=Detonation Chamber')
    assert net_ca.is_session_ca(subject) and not net_ca.is_session_ca(ops.ca_subject("CD" * 20))
    assert ops.ca_subject("EF" * 20) is None
    assert ops.remove_ca("CD" * 20) is True and ops.ca_subject("CD" * 20) is None


def test_no_default_route_is_the_one_error_the_route_read_lets_through_and_a_missing_metric_is_an_error():
    script = net_system._SCRIPT
    block = script[script.index("'default_routes' {"):]
    block = block[:block.index("default {")]
    assert "SilentlyContinue" not in block
    assert "No matching MSFT_NetRoute" in block and "ObjectNotFound" in block and "throw" in block
    assert "Get-NetIPInterface -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4 -ErrorAction Stop" in block



def _op_block(op):
    script = net_system._SCRIPT
    block = script[script.index("'%s' {" % op):]
    return block[:block.index("\n        }\n")]


def test_the_fake_says_a_link_is_a_link_and_never_secures_one(tmp_path):
    target = tmp_path / "service-data"
    target.mkdir()
    tdc = tmp_path / "TDC"
    os.symlink(str(target), str(tdc))
    ops = net_system.FakeSystemOps()
    [entry] = ops.path_security([str(tdc)])
    assert entry["reparse"] is True and entry["owner"] is None
    with pytest.raises(net_system.SystemOpsError, match="link"):
        ops.secure_dirs([str(tdc), str(tdc / "network")])
    assert not (target / "network").exists() and ops.secured == []
    planted = net_system.FakeSystemOps(security={str(target): {"reparse": True}})
    assert planted.path_security([str(target)])[0]["reparse"] is True


# --------------------------------------------------------------------------------------------------
# the WFP audit (Ruling 188): the setting of "Filtering Platform Connection" and its 5157 events
# --------------------------------------------------------------------------------------------------

GUID = net_system.WFP_CONNECTION_AUDIT
# what auditpol /backup writes on a German Windows: the names and the words are the machine's, the GUID and the number
# are not
BACKUP_DE = (
    "Computername,Richtlinienziel,Unterkategorie,Unterkategorie-GUID,Inklusionseinstellung,Exklusionseinstellung,"
    "Einstellungswert\r\n"
    "VM,System,Anmelden,{0CCE9215-69AE-11D9-BED3-505054503030},Erfolg und Fehler,,3\r\n"
    "VM,System,Filterplattformverbindung,{0cce9226-69ae-11d9-bed3-505054503030},Fehler,,2\r\n"
    "VM,System,Option:CrashOnAuditFail,,Deaktiviert,,0\r\n")


def _event(ts, **data):
    base = {"ProcessID": "4242", "Application": "\\device\\harddiskvolume3\\users\\public\\probe.exe",
            "Direction": "%%14593", "SourceAddress": "192.168.64.4", "SourcePort": "50123",
            "DestAddress": "203.0.113.7", "DestPort": "443", "Protocol": "6", "FilterRTID": "70412",
            "LayerName": "%%14611", "LayerRTID": "48"}
    base.update(data)
    return {"time": net_system.system_time(ts).replace("Z", "1234Z"), "data": base}


def test_the_audit_setting_is_read_by_guid_and_number_whatever_the_language():
    assert net_system.audit_backup_value(BACKUP_DE, GUID) == 2
    assert net_system.audit_backup_value(BACKUP_DE, "{0CCE9215-69AE-11D9-BED3-505054503030}") == 3
    # a subcategory without a row audits nothing
    assert net_system.audit_backup_value(BACKUP_DE, "{0CCE9227-69AE-11D9-BED3-505054503030}") == 0
    with pytest.raises(ValueError):
        net_system.audit_backup_value(BACKUP_DE.replace(",Fehler,,2", ",Fehler,,Fehler"), GUID)
    with pytest.raises(ValueError):
        net_system.audit_backup_value(BACKUP_DE.replace(",Fehler,,2", ",Fehler,,7"), GUID)


def test_the_windows_ops_read_the_setting_from_a_backup_in_a_folder_of_their_own_and_remove_it(win):
    seen = []

    def run(args):
        seen.append(list(args))
        path = args[2][len("/file:"):]
        with open(path, "wb") as f:
            f.write(b"\xff\xfe" + BACKUP_DE.encode("utf-16-le"))
        return 0, "", ""

    ops = net_system.WindowsSystemOps(run=run)
    assert ops.audit_policy(GUID.lower()) == 2
    [args] = seen
    assert args[0].lower().endswith("auditpol.exe") and args[1] == "/backup" and args[2].startswith("/file:")
    assert not os.path.exists(os.path.dirname(args[2][len("/file:"):]))       # the folder is gone again


@pytest.mark.parametrize("answer", [(1, "", "Zugriff verweigert"), (0, "", "")])
def test_an_audit_setting_that_cannot_be_read_is_an_error_and_never_no_auditing(win, answer):
    # a failing auditpol, and one that says it worked but wrote no file
    ops, run = _ops({"auditpol.exe": [answer]})
    with pytest.raises(net_system.SystemOpsError):
        ops.audit_policy(GUID)


def test_the_setting_is_set_by_guid_with_both_halves_said(win):
    ops, run = _ops()
    ops.set_audit_policy(GUID, False, True)
    ops.set_audit_policy(GUID.lower(), True, False)
    assert [c[1:] for c in run.calls] == [
        ["/set", "/subcategory:" + GUID, "/success:disable", "/failure:enable"],
        ["/set", "/subcategory:" + GUID, "/success:enable", "/failure:disable"]]
    ops, _ = _ops({"auditpol.exe": [(5, "", "")]})
    with pytest.raises(net_system.SystemOpsError):
        ops.set_audit_policy(GUID, False, True)


def test_the_fake_keeps_the_setting_records_the_set_and_not_the_read():
    ops = net_system.FakeSystemOps(audit={GUID: 1})
    assert ops.audit_policy(GUID) == 1
    ops.set_audit_policy(GUID, True, True)
    assert ops.audit_policy(GUID.lower()) == 3
    assert ops.calls == [("set_audit_policy", GUID, True, True)]
    assert net_system.FakeSystemOps().audit_policy(GUID) == 0
    ops.fail["audit_policy"] = net_system.SystemOpsError("auditpol: no")
    with pytest.raises(net_system.SystemOpsError):
        ops.audit_policy(GUID)


def test_an_event_is_read_by_the_names_of_its_fields_and_an_outbound_one_says_so():
    record = net_system.wfp_record("2026-11-28T00:57:35.1234567Z", _event(0)["data"])
    assert record == {"ts": pytest.approx(1795827455.1234567), "pid": 4242,
                      "application": "\\device\\harddiskvolume3\\users\\public\\probe.exe", "direction": "outbound",
                      "protocol": 6, "source_ip": "192.168.64.4", "source_port": 50123, "dest_ip": "203.0.113.7",
                      "dest_port": 443, "filter_rtid": 70412}
    assert net_system.wfp_record("2026-11-28T00:57:35Z", dict(_event(0)["data"], Direction="%%14592"))["direction"] \
        == "inbound"
    for bad in ({"ProcessID": "x"}, {"DestPort": "70000"}, {"DestAddress": "evil"}, {"Protocol": ""}):
        with pytest.raises(ValueError):
            net_system.wfp_record("2026-11-28T00:57:35Z", dict(_event(0)["data"], **bad))
    with pytest.raises(ValueError):
        net_system.wfp_record("28.11.2026 00:57:35", _event(0)["data"])


def test_the_windows_ops_read_5157_of_the_span_oldest_first_and_bounded_in_one_call(win):
    events = [_event(1000.0), {"time": "garbage", "data": {}}, _event(1001.0, DestAddress="2001:db8::7")]
    ops, run = _ops({"powershell.exe": [(0, json.dumps({"events": events, "read": 3}), "")]})
    got = ops.wfp_blocked(999.5, 1002.0, 50)
    assert got["read"] == 3 and [r["dest_ip"] for r in got["records"]] == ["203.0.113.7", "2001:db8::7"]
    payload = _payload_of(run.calls[0])
    assert payload == {"op": "wfp_blocked", "start": "1970-01-01T00:16:39.500Z", "end": "1970-01-01T00:16:42.000Z",
                       "cap": 50}
    block = _op_block("wfp_blocked")
    assert "-Oldest" in block and "-MaxEvents ([int]$p.cap)" in block and "EventID=5157" in block
    assert "NoMatchingEventsFound" in block and "-LogName Security" in block
    # a single event, and none at all, are what ConvertTo-Json makes of them
    ops, _ = _ops({"powershell.exe": [(0, json.dumps({"events": events[0], "read": 1}), "")]})
    assert len(ops.wfp_blocked(0.0, 2000.0, 5)["records"]) == 1
    ops, _ = _ops({"powershell.exe": [(0, json.dumps({"events": None, "read": 0}), "")]})
    assert ops.wfp_blocked(0.0, 2000.0, 5) == {"records": [], "read": 0}


@pytest.mark.parametrize("out", ["{}", '{"events": [], "read": "3"}', '{"events": 5, "read": 1}'])
def test_an_answer_about_the_blocked_connections_that_cannot_be_read_is_an_error(win, out):
    ops, _ = _ops({"powershell.exe": [(0, out, "")]})
    with pytest.raises(net_system.SystemOpsError):
        ops.wfp_blocked(0.0, 1.0, 5)


def test_the_fake_answers_the_events_of_the_span_through_the_same_reader_and_honours_the_cap():
    ops = net_system.FakeSystemOps(wfp_events=[_event(10.0), _event(20.0, DestPort="80"), _event(30.0),
                                               {"time": "2026", "data": {}}])
    got = ops.wfp_blocked(15.0, 35.0, 10)
    assert got["read"] == 2 and [r["dest_port"] for r in got["records"]] == [80, 443]
    assert ops.wfp_blocked(0.0, 100.0, 1)["read"] == 1
    assert ops.calls == []


# --------------------------------------------------------------------------------------------------
# the system proxy, WinINet and WinHTTP machine-wide (Ruling 178, G1)
# --------------------------------------------------------------------------------------------------

POLICY, INTERNET, CONNECTIONS = net_system.POLICY_KEY, net_system.INTERNET_KEY, net_system.CONNECTIONS_KEY
SERVER, BYPASS = net_system.PROXY_SERVER, list(net_system.PROXY_BYPASS)
DIRECT = bytes.fromhex("1800000000000000010000000000000000000000")      # what a WinHTTP left at its default holds


def _registry():
    """A machine as it is after setup: Internet Settings and its Connections in both views, WinHTTP direct, no proxy
    policy and no machine-wide WinINet proxy."""
    reg = net_system.MemoryRegistry(keys=[(v, k) for v in ("64", "32")
                                          for k in (r"SOFTWARE\Policies\Microsoft\Windows", INTERNET, CONNECTIONS)])
    for view in ("64", "32"):
        reg.set(view, CONNECTIONS, "WinHttpSettings", net_system.REG_BINARY, DIRECT)
    return reg


def _value(state, view, key, name):
    [entry] = [e for e in state["values"] if (e["view"], e["key"], e["name"]) == (view, key, name)]
    return entry


def _windows_with(reg):
    """WindowsSystemOps on the memory registry; its netsh writes the WinHTTP value as netsh would (64-bit view)."""
    seen = []

    def run(args):
        seen.append(list(args))
        if args[0].lower().endswith("netsh.exe") and args[1:3] == ["winhttp", "set"]:
            reg.set("64", CONNECTIONS, "WinHttpSettings", net_system.REG_BINARY,
                    b"\x28\0\0\0\0\0\0\0\x03\0\0\0" + bytes([len(SERVER), 0, 0, 0]) + SERVER.encode())
        return 0, "", ""

    return net_system.WindowsSystemOps(run=run, registry=reg), seen


def test_the_proxy_is_the_loopback_listener_and_bypasses_only_local_names_and_the_loopback():
    assert net_system.PROXY_SERVER == "127.0.0.1:8899" and net_system.PROXY_PORT == 8899
    assert net_system.PROXY_BYPASS == ("<local>", "localhost", "127.0.0.1", "[::1]")


def test_the_proxy_setting_is_read_from_the_registry_values_by_name_in_both_views():
    ops = net_system.FakeSystemOps(registry=_registry())
    state = ops.read_proxy()
    assert ops.calls == []                                  # a read
    names = {(e["view"], e["key"], e["name"]) for e in state["values"]}
    assert names == {(v, k, n) for v in ("64", "32") for k, n in net_system.PROXY_VALUES}
    assert _value(state, "64", CONNECTIONS, "WinHttpSettings") == {
        "view": "64", "key": CONNECTIONS, "name": "WinHttpSettings", "type": net_system.REG_BINARY,
        "data": DIRECT.hex()}
    assert _value(state, "32", POLICY, "ProxySettingsPerUser")["type"] is None          # absent is said
    assert {(k["view"], k["key"]): k["existed"] for k in state["keys"]}[("64", POLICY)] is False
    json.dumps(state)                                       # it goes into the adapter's note as it is


def test_setting_the_proxy_makes_wininet_machine_wide_and_points_wininet_and_winhttp_at_the_listener():
    reg = _registry()
    ops = net_system.FakeSystemOps(registry=reg)
    ops.set_proxy(SERVER, BYPASS)
    assert ops.calls == [("set_proxy", SERVER, BYPASS)]
    for view in ("64", "32"):
        assert reg.get(view, POLICY, "ProxySettingsPerUser") == (net_system.REG_DWORD, 0)
        assert reg.get(view, INTERNET, "ProxyEnable") == (net_system.REG_DWORD, 1)
        assert reg.get(view, INTERNET, "ProxyServer") == (net_system.REG_SZ, SERVER)
        assert reg.get(view, INTERNET, "ProxyOverride") == (net_system.REG_SZ, "<local>;localhost;127.0.0.1;[::1]")
        kind, blob = reg.get(view, CONNECTIONS, "DefaultConnectionSettings")
        assert kind == net_system.REG_BINARY and reg.get(view, CONNECTIONS, "SavedLegacySettings") == (kind, blob)
        assert blob[:4] == b"\x46\0\0\0" and blob[8:12] == b"\x03\0\0\0"           # "use a proxy server"
        assert SERVER.encode() in blob and b"<local>;localhost;127.0.0.1;[::1]" in blob
        assert SERVER.encode() in reg.get(view, CONNECTIONS, "WinHttpSettings")[1]


def test_the_wininet_settings_blob_is_the_layout_windows_reads_and_counts_on_from_the_original():
    blob = net_system.wininet_settings("127.0.0.1:8899", "<local>", 7)
    assert blob == (b"\x46\x00\x00\x00" + b"\x07\x00\x00\x00" + b"\x03\x00\x00\x00" + b"\x0e\x00\x00\x00"
                    + b"127.0.0.1:8899" + b"\x07\x00\x00\x00" + b"<local>" + b"\x00" * 4 + b"\x00" * 32)
    reg = _registry()
    reg.set("64", CONNECTIONS, "DefaultConnectionSettings", net_system.REG_BINARY,
            net_system.wininet_settings("", "", 41)[:8] + b"\x01\0\0\0" + b"\0" * 44)
    net_system.FakeSystemOps(registry=reg).set_proxy(SERVER, BYPASS)
    assert reg.get("64", CONNECTIONS, "DefaultConnectionSettings")[1][4:8] == b"\x2a\0\0\0"   # 41 + 1
    assert reg.get("32", CONNECTIONS, "DefaultConnectionSettings")[1][4:8] == b"\x01\0\0\0"


def test_restoring_gives_back_every_value_byte_exact_and_removes_what_was_not_there():
    reg = _registry()
    reg.set("64", INTERNET, "ProxyServer", net_system.REG_SZ, "corp-proxy:3128")
    reg.set("64", INTERNET, "ProxyEnable", net_system.REG_DWORD, 0)
    reg.set("32", CONNECTIONS, "DefaultConnectionSettings", net_system.REG_BINARY, b"\x46\0\0\0\x09" + b"\0" * 7)
    reg.set("64", INTERNET, "ProxyOverride", net_system.REG_MULTI_SZ, ["a", "b"])       # odd, but it is theirs
    before = {k: v for k, v in reg.values.items()}
    keys_before = set(reg.keys)
    ops = net_system.FakeSystemOps(registry=reg)
    original = ops.read_proxy()
    ops.set_proxy(SERVER, BYPASS)
    assert reg.values != before and reg.keys != keys_before
    ops.restore_proxy(json.loads(json.dumps(original)))     # as it comes back from the note
    assert reg.values == before and reg.keys == keys_before
    assert ops.read_proxy() == original
    assert ops.calls[-1] == ("restore_proxy", json.loads(json.dumps(original)))


def test_a_restore_that_does_not_read_back_as_the_original_is_an_error():
    class Stuck(net_system.MemoryRegistry):
        def delete(self, view, key, name):
            if name == "ProxyServer":
                return                                      # something keeps the value
            super().delete(view, key, name)

    reg = Stuck(keys=_registry().keys, values=_registry().values)
    ops = net_system.FakeSystemOps(registry=reg)
    original = ops.read_proxy()
    ops.set_proxy(SERVER, BYPASS)
    with pytest.raises(net_system.SystemOpsError) as e:
        ops.restore_proxy(original)
    assert "ProxyServer" in str(e.value)
    assert reg.get("64", INTERNET, "ProxyEnable") is None    # every other value went back all the same


@pytest.mark.parametrize("server", ["10.0.0.1:8899", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:99999", "proxy:80",
                                    " 127.0.0.1:8899", 8899, None])
def test_a_proxy_that_is_not_one_on_the_loopback_changes_nothing(server):
    reg = _registry()
    values = dict(reg.values)
    ops = net_system.FakeSystemOps(registry=reg)
    with pytest.raises(ValueError):
        ops.set_proxy(server, BYPASS)
    assert reg.values == values


@pytest.mark.parametrize("bypass", [[], "<local>", ["a;b"], ["x y"], ["ok", 3], ["z" * 200]])
def test_a_bypass_list_that_is_not_one_changes_nothing(bypass):
    reg = _registry()
    values = dict(reg.values)
    with pytest.raises(ValueError):
        net_system.FakeSystemOps(registry=reg).set_proxy(SERVER, bypass)
    assert reg.values == values


def _broken_states():
    state = net_system.FakeSystemOps(registry=_registry()).read_proxy()
    out = [None, [], {}, dict(state, values=state["values"][1:]), dict(state, keys=state["keys"][1:])]
    for change in ({"type": "1"}, {"type": net_system.REG_DWORD, "data": "1"}, {"type": net_system.REG_SZ, "data": 1},
                   {"type": net_system.REG_BINARY, "data": "zz"}, {"type": None, "data": "x"}, {"name": "Other"},
                   {"view": "16"}):
        broken = json.loads(json.dumps(state))
        broken["values"][0].update(change)
        out.append(broken)
    broken = json.loads(json.dumps(state))
    broken["keys"][0]["existed"] = "yes"
    out.append(broken)
    return out


@pytest.mark.parametrize("state", _broken_states())
def test_a_state_that_is_not_what_read_proxy_returned_restores_nothing(state):
    reg = _registry()
    values, keys = dict(reg.values), set(reg.keys)
    ops = net_system.FakeSystemOps(registry=reg)
    with pytest.raises(ValueError):
        ops.restore_proxy(state)
    assert reg.values == values and reg.keys == keys
    assert ops.calls == [("restore_proxy", state)]           # recorded first, like every refusal of the fake


def test_the_fake_fails_on_demand_after_recording_and_before_any_change():
    reg = _registry()
    values = dict(reg.values)
    ops = net_system.FakeSystemOps(registry=reg, fail={"set_proxy": net_system.SystemOpsError("denied"),
                                                       "read_proxy": net_system.SystemOpsError("unreadable")})
    with pytest.raises(net_system.SystemOpsError):
        ops.set_proxy(SERVER, BYPASS)
    with pytest.raises(net_system.SystemOpsError):
        ops.read_proxy()
    assert reg.values == values and ops.calls == [("set_proxy", SERVER, BYPASS)]


def test_the_windows_ops_set_winhttp_with_netsh_and_copy_it_to_the_32_bit_view_reading_no_text(win):
    reg = _registry()
    ops, seen = _windows_with(reg)
    original = ops.read_proxy()
    ops.set_proxy(SERVER, BYPASS)
    assert seen == [[net_system.NETSH, "winhttp", "set", "proxy", "proxy-server=" + SERVER,
                     "bypass-list=<local>;localhost;127.0.0.1;[::1]"]]
    assert reg.get("32", CONNECTIONS, "WinHttpSettings") == reg.get("64", CONNECTIONS, "WinHttpSettings")
    assert reg.get("64", POLICY, "ProxySettingsPerUser") == (net_system.REG_DWORD, 0)
    ops.restore_proxy(original)
    assert reg.get("64", CONNECTIONS, "WinHttpSettings") == (net_system.REG_BINARY, DIRECT)
    assert len(seen) == 1                                    # the way back is the registry, byte for byte


def test_a_netsh_that_succeeds_without_writing_the_winhttp_proxy_is_an_error_and_sets_no_wininet_value(win):
    reg = _registry()
    ops = net_system.WindowsSystemOps(run=lambda args: (0, "", ""), registry=reg)
    with pytest.raises(net_system.SystemOpsError):
        ops.set_proxy(SERVER, BYPASS)
    assert reg.get("64", INTERNET, "ProxyServer") is None and reg.get("64", POLICY, "ProxySettingsPerUser") is None
    ops = net_system.WindowsSystemOps(run=lambda args: (1, "Fehler", ""), registry=_registry())
    with pytest.raises(net_system.SystemOpsError):
        ops.set_proxy(SERVER, BYPASS)


def test_a_registry_that_cannot_be_read_is_an_error_of_this_module(win):
    class Denied(net_system.MemoryRegistry):
        def get(self, view, key, name):
            raise PermissionError(5, "Zugriff verweigert")

    ops = net_system.WindowsSystemOps(run=lambda args: (0, "", ""), registry=Denied())
    with pytest.raises(net_system.SystemOpsError):
        ops.read_proxy()


# --------------------------------------------------------------------------------------------------
# ending a sample's process (Ruling 196)
# --------------------------------------------------------------------------------------------------


def test_the_fake_ends_the_process_of_that_image_started_since_and_records_it():
    ops = net_system.FakeSystemOps(processes={4242: {"image": r"C:\Users\Public\X.EXE", "started": 1000.0}})
    out = ops.terminate_process(4242, "x.exe", 990.0)
    assert out == {"pid": 4242, "outcome": "terminated", "image": r"C:\Users\Public\X.EXE", "started": 1000.0}
    assert ops.processes == {} and ops.calls == [("terminate_process", 4242, "x.exe", 990.0)]
    assert ops.terminate_process(4242, "x.exe", 990.0)["outcome"] == "not_running"


@pytest.mark.parametrize("found,outcome", [({"image": r"C:\x\other.exe", "started": 1000.0}, "other_image"),
                                           ({"image": "", "started": 1000.0}, "other_image"),
                                           ({"image": r"C:\x\x.exe", "started": 980.0}, "older"),
                                           ({"image": r"C:\x\x.exe", "started": None}, "older")])
def test_a_pid_that_is_another_process_now_is_left_alone(found, outcome):
    ops = net_system.FakeSystemOps(processes={4242: found})
    assert ops.terminate_process(4242, "x.exe", 990.0)["outcome"] == outcome
    assert 4242 in ops.processes


def test_a_failure_asked_for_at_terminate_process_is_raised_after_the_call_is_recorded():
    ops = net_system.FakeSystemOps(processes={4242: {"image": "x.exe", "started": 1.0}},
                                   fail={"terminate_process": net_system.SystemOpsError("access denied")})
    with pytest.raises(net_system.SystemOpsError, match="access denied"):
        ops.terminate_process(4242, "x.exe", 0.0)
    assert ops.calls == [("terminate_process", 4242, "x.exe", 0.0)] and 4242 in ops.processes


class _Processes:
    """kernel32's process calls as ``end_process`` makes them, from a table: pid to [image, started, running]. The
    handle that reads is the pid; the one that ends is ("t", pid). ``refuse`` is raised by the first open,
    ``refuse_terminate`` by the open for ending (a protected service host refuses PROCESS_TERMINATE)."""

    def __init__(self, table, refuse=None, stays=False, refuse_terminate=None):
        self.table, self.refuse, self.stays, self.asked = table, refuse, stays, []
        self.refuse_terminate = refuse_terminate

    def open(self, pid):
        self.asked.append(("open", pid))
        if self.refuse is not None:
            raise self.refuse
        return pid if pid in self.table else None

    def open_terminate(self, pid):
        self.asked.append(("open_terminate", pid))
        if self.refuse_terminate is not None:
            raise self.refuse_terminate
        return ("t", pid)

    def exited(self, handle):
        return not self.table[handle][2]

    def image(self, handle):
        return self.table[handle][0]

    def started(self, handle):
        return self.table[handle][1]

    def terminate(self, handle):
        self.asked.append(("terminate", handle))
        if not self.stays:
            self.table[handle[1]][2] = False

    def wait(self, handle, ms):
        self.asked.append(("wait", handle, ms))
        return not self.table[handle[1]][2]

    def close(self, handle):
        self.asked.append(("close", handle))


def test_the_windows_ops_end_a_process_on_one_handle_after_checking_its_image_and_start_and_run_nothing(win):
    api = _Processes({4242: [r"C:\Users\Public\x.exe", 1000.0, True]})
    ops, run = _ops()
    ops._processes = api
    out = ops.terminate_process(4242, "X.exe", 990.0)
    assert out["outcome"] == "terminated" and out["started"] == 1000.0
    assert api.asked == [("open", 4242), ("open_terminate", 4242), ("terminate", ("t", 4242)),
                         ("wait", ("t", 4242), net_system.TERMINATE_WAIT_MS), ("close", ("t", 4242)), ("close", 4242)]
    assert run.calls == []              # no program, no command line (Ruling 191 has nothing to measure here)


@pytest.mark.parametrize("entry,outcome", [([r"C:\x\y.exe", 1000.0, True], "other_image"),
                                           ([r"C:\x\x.exe", 10.0, True], "older"),
                                           ([r"C:\x\x.exe", 1000.0, False], "not_running")])
def test_the_windows_ops_leave_a_process_that_is_not_the_one_asked_for(win, entry, outcome):
    api = _Processes({4242: entry})
    ops, run = _ops()
    ops._processes = api
    assert ops.terminate_process(4242, "x.exe", 990.0)["outcome"] == outcome
    assert ("open_terminate", 4242) not in api.asked and api.asked[-1] == ("close", 4242)
    assert ops.terminate_process(4243, "x.exe", 990.0)["outcome"] == "not_running"


def test_a_process_that_cannot_be_opened_or_still_runs_is_a_system_ops_error(win):
    ops, _run = _ops()
    ops._processes = _Processes({}, refuse=net_system.SystemOpsError("OpenProcess(4242) failed (5): denied"))
    with pytest.raises(net_system.SystemOpsError, match="denied"):
        ops.terminate_process(4242, "x.exe", 0.0)
    api = _Processes({4242: [r"C:\x\x.exe", 1000.0, True]}, stays=True)
    ops._processes = api
    with pytest.raises(net_system.SystemOpsError, match="still runs"):
        ops.terminate_process(4242, "x.exe", 0.0)
    assert api.asked[-1] == ("close", 4242)


@pytest.mark.skipif(ON_WINDOWS, reason="off Windows only")
def test_ending_a_process_off_windows_is_an_error_and_never_no_process(win):
    ops, _run = _ops()
    with pytest.raises(net_system.SystemOpsError):
        ops.terminate_process(4242, "x.exe", 0.0)


@pytest.mark.parametrize("path,outcome", [
    (r"C:\Windows\System32\svchost.exe", "windows_own"),
    (r"c:\windows\system32\SVCHOST.EXE", "windows_own"),
    (r"\\?\C:\Windows\System32\svchost.exe", "windows_own"),
    (r"C:\Windows\SysWOW64\svchost.exe", "windows_own"),
    (r"C:\Users\Public\svchost.exe", "terminated"),             # T1036.005: the name is no proof (Ruling 198)
    (r"C:\Windows.old\System32\svchost.exe", "terminated"),
    (r"C:\Windows\Temp\..\..\Users\svchost.exe", "terminated"),
    (r"C:\Windows\System32\cmd.exe", "terminated"),             # a cmd.exe the sample started is the sample's
    # only the folders each program lives in count: the writable ones under %SystemRoot% do not (re-check of N1)
    (r"C:\Windows\Temp\svchost.exe", "terminated"),
    (r"C:\Windows\Tasks\svchost.exe", "terminated"),
    (r"C:\Windows\System32\Tasks\svchost.exe", "terminated"),
    (r"C:\Windows\tracing\explorer.exe", "terminated"),
    (r"C:\Windows\System32\spool\drivers\color\svchost.exe", "terminated"),
    (r"C:\Windows\svchost.exe", "terminated"),
    (r"C:\Windows\explorer.exe", "windows_own"),
    (r"C:\Windows\SysWOW64\explorer.exe", "windows_own"),
    (r"C:\Windows\System32\wbem\WmiPrvSE.exe", "windows_own"),
    (r"C:\Windows\System32\Tasks\wbem\WmiPrvSE.exe", "terminated"),
    (r"C:\Windows\SystemApps\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy\StartMenuExperienceHost.exe",
     "windows_own"),
    (r"C:\Windows\SystemApps\a\b\StartMenuExperienceHost.exe", "terminated"),
    (r"C:\Windows\SystemApps\StartMenuExperienceHost.exe", "terminated"),
    (r"C:\Windows\WinSxS\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.26100.1_none_x\TiWorker.exe",
     "windows_own"),
    (r"C:\Windows\servicing\TrustedInstaller.exe", "windows_own"),
    (r"C:\Windows\Sysmon64.exe", "windows_own"),
    (r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MsMpEng.exe", "windows_own"),
    (r"C:\Program Files\Windows Defender\MsMpEng.exe", "windows_own"),
    (r"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe", "terminated"),
    (r"C:\Users\Public\Windows Defender\NisSrv.exe", "terminated"),
    (r"C:\Windows\System32\MsMpEng.exe", "terminated"),
])
def test_windows_own_is_decided_by_the_path_of_the_image_not_its_name(win, path, outcome):
    name = path.rsplit("\\", 1)[1]
    fake = net_system.FakeSystemOps(processes={4242: {"image": path, "started": 1000.0}})
    assert fake.terminate_process(4242, name, 990.0)["outcome"] == outcome
    assert (4242 in fake.processes) is (outcome != "terminated")
    api = _Processes({4242: [path, 1000.0, True]})
    ops, _run = _ops()
    ops._processes = api
    assert ops.terminate_process(4242, name, 990.0)["outcome"] == outcome
    assert (("terminate", ("t", 4242)) in api.asked) is (outcome == "terminated")
    assert (("open_terminate", 4242) in api.asked) is (outcome == "terminated")


def test_explorer_in_the_windows_folder_itself_is_windows_own():
    assert net_system.windows_own(r"C:\Windows\explorer.exe") is True
    assert net_system.windows_own(r"C:\Windows\notepad.exe") is False         # not one of Windows' own processes
    assert net_system.windows_own("") is False and net_system.windows_own(None) is False


def test_a_windows_own_host_that_refuses_to_be_ended_is_left_alone_not_failed(win):
    """Re-check of N1, Minor 1: the path is read on a handle that only reads, so a protected service host that
    refuses PROCESS_TERMINATE is Windows' own, not "could not be ended"."""
    api = _Processes({900: [r"C:\Windows\System32\svchost.exe", 1000.0, True]},
                     refuse_terminate=net_system.SystemOpsError("OpenProcess(900) failed (5): denied"))
    ops, _run = _ops()
    ops._processes = api
    assert ops.terminate_process(900, "svchost.exe", 990.0)["outcome"] == "windows_own"
    assert api.asked == [("open", 900), ("close", 900)]
    api = _Processes({4242: [r"C:\Users\Public\x.exe", 1000.0, True]},
                     refuse_terminate=net_system.SystemOpsError("OpenProcess(4242) failed (5): denied"))
    ops._processes = api
    with pytest.raises(net_system.SystemOpsError, match="denied"):
        ops.terminate_process(4242, "x.exe", 990.0)
    assert api.asked[-1] == ("close", 4242)


def test_every_one_of_windows_own_processes_has_its_folders_or_has_no_image_file():
    named = set(net_system.WINDOWS_FOLDERS) | net_system._PSEUDO_PROCESSES
    assert named == set(net_system.WINDOWS_PROCESSES)
    assert net_system.windows_own("Registry") is True and net_system.windows_own("svchost.exe") is False


# --------------------------------------------------------------------------------------------------
# the packet capture: pktmon's one session
# --------------------------------------------------------------------------------------------------

# What pktmon status prints, as the web UI's own runner hands it over - ``firewall_rules.run_powershell``: no shell,
# ``text=True``, ``encoding="utf-8"``, ``errors="replace"``. **Both measured** on the project's VM (German Windows,
# build 26200.9974, ARM64) on 2026-12-02 with scripts/measure-recording.py, which runs that very runner in the guest
# under the web UI's own interpreter and prints what it returned: ``STATUS_NOT_RUNNING`` in its preflight, with no
# capture under way, and ``STATUS_RUNNING`` while its own ``pktmon start --capture --comp nics`` ran. Both arrived on
# stdout, stderr empty, exit code 0.
#
# Two things the constants here claimed before the measurement were wrong, and the strings are kept exactly as they
# came rather than tidied: pktmon writes its output as UTF-8, so the umlaut arrives whole and not as the replacement
# character this file used to carry, and the runner reads with universal newlines, so every line ends in "\n" and
# none in "\r\n". Only the "not running" line is read by ``capture_running`` (``_CAPTURE_NOT_RUNNING``); everything
# in the running output - which names the log mode, the file, its limit and the lost events - counts as *running*
# because none of it matches that line.
STATUS_NOT_RUNNING = "\nPaketmonitor wird nicht ausgef\u00fchrt.\n"
STATUS_RUNNING = (
    "\nErfasste Daten:\n    Paketz\u00e4hler, Paketerfassung\n"
    "\nAufzeichnungstyp:\n    Alle Pakete\n"
    "\n\u00dcberwachte Komponenten:\n    Netzwerkadapter\n"
    "\nPaketfilter:\n    Keine\n"
    "\nLogger-Parameter:\n"
    "    Logger-Name:        PktMon\n"
    "    Protokollierungsmodus:       Circular\n"
    "    Protokolldatei:           C:\\ProgramData\\TDC-measure\\comp-nics.etl\n"
    "    Max. Dateigr\u00f6\u00dfe:      64 MB\n"
    "    Verwendeter Arbeitsspeicher:        192 MB\n"
    "    Verlorene Ereignisse:        0\n"
    "\nEreignisanbieter:\n"
    "    ID                       Stufe Schl\u00fcsselw\u00f6rter \n"
    "    --                       ----- --------------- \n"
    "    Microsoft-Windows-PktMon     4            0x32 \n")


def test_the_fake_records_the_capture_calls_and_answers_whether_one_runs():
    ops = net_system.FakeSystemOps()
    ops.capture_start(r"C:\dumps\network\rec-1\adapter.etl", 512)
    ops.capture_to_pcapng(r"C:\x\adapter.etl", r"C:\x\adapter.pcapng")
    ops.capture_stop()
    assert ops.calls == [
        ("capture_start", r"C:\dumps\network\rec-1\adapter.etl", 512),
        ("capture_to_pcapng", r"C:\x\adapter.etl", r"C:\x\adapter.pcapng"),
        ("capture_stop",),
    ]
    assert ops.capture_running() is False
    ops.capture_is_running = True
    assert ops.capture_running() is True


def test_a_capture_call_that_fails_raises_after_it_was_recorded():
    ops = net_system.FakeSystemOps(fail={"capture_start": net_system.SystemOpsError("pktmon: boom")})
    with pytest.raises(net_system.SystemOpsError):
        ops.capture_start("p", 1)
    assert ops.calls == [("capture_start", "p", 1)]


def test_asking_whether_a_capture_runs_is_not_recorded_because_it_is_polled():
    ops = net_system.FakeSystemOps(capture_is_running=True)
    assert ops.capture_running() is True
    assert ops.calls == []
    ops.fail["capture_running"] = net_system.SystemOpsError("pktmon status cannot be read")
    with pytest.raises(net_system.SystemOpsError, match="cannot be read"):
        ops.capture_running()


def test_the_capture_takes_whole_packets_of_the_network_cards_and_names_no_log_mode(win):
    ops, run = _ops()
    ops.capture_start(r"C:\dumps\network\rec-1\adapter.etl", 512)
    [args] = run.calls
    assert args[0] == net_system.PKTMON and args[0].lower().endswith("\\system32\\pktmon.exe")
    assert args[1:] == ["start", "--capture", "--comp", "nics", "--pkt-size", "0",
                        "--file-name", r"C:\dumps\network\rec-1\adapter.etl", "--file-size", "512"]
    # The argument list is the one pinned here, and ``--log-mode`` is no part of it. What that buys is *not* what
    # this test used to claim: measured on the VM, omitting the flag selects the circular mode rather than avoiding
    # it, and pktmon prints so on every start. Writing ``circular`` would be the same choice spelled out, and the
    # other modes are not this recorder's, so the argument stays absent - and the capture is not to be read as one
    # that keeps its oldest packets (``net_record.ETL_AT_LIMIT``, ``SystemOps.capture_start``).
    assert "--log-mode" not in args and "circular" not in args


def test_a_failed_pktmon_start_is_an_error_with_its_first_line(win):
    ops, _ = _ops({"pktmon.exe": [(1, "", "\r\nError: a capture is already running.\r\nmore\r\n")]})
    with pytest.raises(net_system.SystemOpsError, match="already running"):
        ops.capture_start(r"C:\x\adapter.etl", 512)


def test_the_capture_file_is_converted_to_pcapng_by_etl2pcap(win):
    ops, run = _ops()
    ops.capture_to_pcapng(r"C:\x\adapter.etl", r"C:\x\adapter.pcapng")
    assert [c[1:] for c in run.calls] == [["etl2pcap", r"C:\x\adapter.etl", "--out", r"C:\x\adapter.pcapng"]]
    ops, _ = _ops({"pktmon.exe": [(1, "The file is not an ETL file.", "")]})
    with pytest.raises(net_system.SystemOpsError, match="not an ETL file"):
        ops.capture_to_pcapng(r"C:\x\adapter.etl", r"C:\x\adapter.pcapng")


def test_a_capture_runs_unless_the_status_says_it_does_not(win):
    ops, run = _ops({"pktmon.exe": [(0, STATUS_NOT_RUNNING, "")]})
    assert ops.capture_running() is False
    assert [c[1:] for c in run.calls] == [["status"]]
    # the English words of the same message are read too, so a machine that is not the project's German VM is not
    # read as "a capture is running" for ever
    ops, _ = _ops({"pktmon.exe": [(0, "Packet Monitor is not running.", "")]})
    assert ops.capture_running() is False
    # on the measured machine that line came on stdout (see the constants above), but one machine does not say
    # where every build and locale writes it, so stderr is read too
    ops, _ = _ops({"pktmon.exe": [(0, "", STATUS_NOT_RUNNING)]})
    assert ops.capture_running() is False


def test_the_measured_status_of_a_running_capture_reads_as_running(win):
    """The output measured while a capture ran, word for word: nothing in it matches the "not running" line, so it
    counts as running - the reading the stop of a recording depends on."""
    ops, _ = _ops({"pktmon.exe": [(0, STATUS_RUNNING, "")]})
    assert ops.capture_running() is True


@pytest.mark.parametrize("out", ["", "Packet Monitor is running", "garbage that is no status at all"])
def test_a_status_that_cannot_be_read_counts_as_running_so_that_a_stop_is_attempted(win, out):
    """Every input here is one this module cannot read: nothing, a line none of its patterns knows, and noise.
    ``STATUS_RUNNING`` is not among them - it is the measured output of a capture that runs, so it *can* be read
    and the test above is the one that reads it; as a case of this test its name would be false of its own input.
    """
    ops, _ = _ops({"pktmon.exe": [(0, out, "")]})
    assert ops.capture_running() is True


def test_a_status_that_cannot_be_run_is_an_error_and_never_a_stopped_capture(win):
    ops, _ = _ops({"pktmon.exe": [(127, "", "FileNotFoundError: PktMon.exe")]})
    with pytest.raises(net_system.SystemOpsError, match="PktMon.exe"):
        ops.capture_running()


def test_a_capture_that_stops_is_stopped_with_one_command(win):
    ops, run = _ops()
    ops.capture_stop()
    assert [c[1:] for c in run.calls] == [["stop"]]


def test_stopping_a_capture_that_is_not_running_is_not_an_error(win):
    # pktmon's exit code and message are localised and a capture that is not running is one of its failures, so
    # absence is judged by looking, as remove_ca does
    ops, run = _ops({"pktmon.exe": [(1, "", "Error: no capture is running."), (0, STATUS_NOT_RUNNING, "")]})
    ops.capture_stop()
    assert [c[1:] for c in run.calls] == [["stop"], ["status"]]


def test_a_capture_that_will_not_stop_is_an_error_with_the_first_line_of_the_stop(win):
    ops, run = _ops({"pktmon.exe": [(5, "", "Error: access is denied."), (0, STATUS_RUNNING, "")]})
    with pytest.raises(net_system.SystemOpsError, match="access is denied"):
        ops.capture_stop()
    assert [c[1:] for c in run.calls] == [["stop"], ["status"]]
    # the status cannot be read either: the stop's own reason is the one reported, not the status's
    ops, run = _ops({"pktmon.exe": [(5, "", "Error: access is denied."), (127, "", "cannot start PktMon.exe")]})
    with pytest.raises(net_system.SystemOpsError, match="access is denied"):
        ops.capture_stop()
