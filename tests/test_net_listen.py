"""The sockets of a fake-internet session (webui/net_listen.py): the listeners, the connection threads, the UDP
loop, the FTP data connections, the polls, the reaper and the contacts the session's lifetime counts.

Everything here runs real sockets on 127.0.0.1: the accepted local range is 127.0.0.0/8 instead of 198.18.0.0/15, every
port the session would bind is mapped to one the system chooses (``port_map`` 0), the intervals are short, and the
clock is injected where time matters. The machine is ``net_system.FakeSystemOps``, strict like Windows. What runs
on Windows only (binding 0.0.0.0 next to the secondary addresses, SO_EXCLUSIVEADDRUSE, port 53 next to the DNS
Client) is not proven by a green run here.
"""

import ftplib
import hashlib
import io
import os
import socket
import threading
import time

import dpkt
import pytest

import net_listen
import net_runner
import net_servers
import net_system
from test_net_session import _RUNNERS, _runner, _stop_what_is_left  # noqa: F401 - the fixture stops what is left

TCP = (80, 25, 21)
UDP = (53, 123)
GET = b"GET /gate.php HTTP/1.1\r\nHost: c2.evil\r\n\r\n"


def _ephemeral(port):
    return 0


def _network(**kw):
    kw.setdefault("bind_address", "127.0.0.1")
    kw.setdefault("accept_range", "127.0.0.0/8")
    kw.setdefault("tcp_ports", TCP)
    kw.setdefault("udp_ports", UDP)
    kw.setdefault("port_map", _ephemeral)
    kw.setdefault("tick", 0.02)
    cls = kw.pop("cls", net_listen.Network)
    return lambda runner: cls(runner, **kw)


def _session(tmp_path, ops=None, clock=None, **kw):
    extra = {"clock": clock} if clock is not None else {}
    r = _runner(tmp_path, ops=ops, network=_network(**kw), **extra)
    r.start(mode="isolated", process="x.exe", sha256="", passthrough=[])
    return r


def _connect(r, port):
    return socket.create_connection(("127.0.0.1", r.net.port_of(port)), timeout=3)


def _recv_all(sock, until=None, limit=3.0):
    """What the server sends until it closes (or ``until`` is in it)."""
    data = b""
    end = time.monotonic() + limit
    while time.monotonic() < end:
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            break
        if not chunk:
            break
        data += chunk
        if until is not None and until in data:
            break
    return data


def _wait(condition, limit=3.0):
    end = time.monotonic() + limit
    while time.monotonic() < end:
        if condition():
            return True
        time.sleep(0.01)
    return condition()


def _net_threads():
    return [t for t in threading.enumerate() if t.name.startswith("tdc-net")]


def _query(name, ident=0x1234):
    return bytes(dpkt.dns.DNS(id=ident, rd=1, qd=[dpkt.dns.DNS.Q(name=name, type=dpkt.dns.DNS_A)]))


def _ask(r, name):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(3)
        s.sendto(_query(name), ("127.0.0.1", r.net.port_of(53, "udp")))
        reply, _ = s.recvfrom(4096)
    finally:
        s.close()
    return dpkt.dns.DNS(reply)


# --- the listeners ---------------------------------------------------------------------------------------------------

def test_an_http_request_through_the_listener_reaches_the_http_server_and_gets_no_task(tmp_path):
    r = _session(tmp_path)
    c = _connect(r, 80)
    try:
        c.sendall(GET)
        assert _recv_all(c, until=net_servers.NO_TASK) == net_servers.NO_TASK
    finally:
        c.close()
    out = r.stop()
    assert out["report"]["event_summary"].get("http") == 1
    assert out["report"]["session"]["connections"]["opened"] == 1


def test_a_server_that_speaks_first_sends_its_greeting_before_the_client_says_anything(tmp_path):
    r = _session(tmp_path)
    c = _connect(r, 25)
    try:
        assert _recv_all(c, until=b"\r\n").startswith(b"220 ")
        c.sendall(b"QUIT\r\n")
        assert _recv_all(c).startswith(b"221")
    finally:
        c.close()


def test_a_connection_to_a_local_address_outside_the_accepted_range_is_closed_without_an_answer(tmp_path):
    r = _session(tmp_path, accept_range="198.18.0.0/15")
    c = _connect(r, 25)
    try:
        assert _recv_all(c) == b""              # no banner: the fake servers do not answer on the real address
    finally:
        c.close()
    assert _wait(lambda: r.net.summary()["connections"]["outside_range"] == 1)
    assert r.stop()["report"]["session"]["connections"]["opened"] == 0


def test_a_port_that_is_taken_is_reported_and_the_session_still_runs(tmp_path):
    taken = socket.socket()
    try:
        taken.bind(("127.0.0.1", 0))
        taken.listen(1)
        held = taken.getsockname()[1]
        r = _session(tmp_path, port_map=lambda port: held if port == 80 else 0)
        assert r.status()["running"] is True
        failed = r.net.summary()["failed"]
        assert [(f["protocol"], f["port"]) for f in failed] == [("tcp", 80)] and failed[0]["error"]
        c = _connect(r, 25)
        try:
            assert _recv_all(c, until=b"\r\n").startswith(b"220 ")
        finally:
            c.close()
        out = r.stop()
    finally:
        taken.close()
    assert [f["port"] for f in out["report"]["session"]["network"]["failed"]] == [80]
    with open(os.path.join(out["dir"], "session.log"), encoding="utf-8") as f:
        assert "80/tcp" in f.read()


def test_a_port_reserved_for_the_machine_is_never_bound(tmp_path):
    r = _session(tmp_path)
    assert r.net.listen(5985) is False                      # WinRM
    assert r.net.listen(r.net.webui_port) is False          # the web UI itself
    assert {f["port"] for f in r.net.summary()["failed"]} >= {5985, r.net.webui_port}


def test_beyond_the_cap_a_connection_is_accepted_closed_and_counted(tmp_path):
    r = _session(tmp_path, max_connections=1)
    first = _connect(r, 25)
    try:
        assert _recv_all(first, until=b"\r\n").startswith(b"220 ")
        second = _connect(r, 25)
        try:
            assert _recv_all(second) == b""
        finally:
            second.close()
        assert _wait(lambda: r.net.summary()["connections"]["over_cap"] == 1)
    finally:
        first.close()


def test_an_idle_connection_is_closed(tmp_path):
    r = _session(tmp_path, idle_timeout=0.2)
    c = _connect(r, 80)
    try:
        assert _recv_all(c, limit=3) == b""
    finally:
        c.close()
    assert _wait(lambda: r.net.summary()["connections"]["idle_closed"] == 1)


# --- UDP and DNS ------------------------------------------------------------------------------------------------------

def test_a_dns_query_gets_the_diverters_address_and_port_53_is_bound_only_after_the_diverter_started(tmp_path):
    seen = []

    class Watched(net_listen.Network):
        def _open_udp(self, address, port):
            seen.append((address, self._diverter.state()["started"]))
            return super()._open_udp(address, port)

    r = _session(tmp_path, cls=Watched, udp_ports=(53,))
    assert seen == [("127.0.0.1", True)]                    # on diverter.dns_address, after GuestDiverter.start
    reply = _ask(r, "c2.evil")
    assert socket.inet_ntoa(reply.an[0].ip) == r.address_for("c2.evil")
    assert r.address_for("c2.evil").startswith("198.18.")


def test_an_ntp_request_is_answered_and_recorded(tmp_path):
    r = _session(tmp_path)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(3)
        s.sendto(b"\x23" + b"\x00" * 47, ("127.0.0.1", r.net.port_of(123, "udp")))
        reply, _ = s.recvfrom(512)
    finally:
        s.close()
    assert len(reply) == 48 and reply[0] & 7 == 4
    assert r.stop()["report"]["session"]["udp"]["answered"] == 1


# --- FTP ---------------------------------------------------------------------------------------------------------------

def test_an_ftp_upload_in_passive_mode_lands_in_the_files_folder(tmp_path):
    r = _session(tmp_path)
    ftp = ftplib.FTP()
    try:
        ftp.connect("127.0.0.1", r.net.port_of(21), timeout=5)
        ftp.login("victim", "hunter2")
        ftp.set_pasv(True)
        ftp.storbinary("STOR loot.bin", io.BytesIO(b"stolen passwords"))
        ftp.quit()
    finally:
        ftp.close()
    out = r.stop()
    kept = os.path.join(out["dir"], "files", hashlib.sha256(b"stolen passwords").hexdigest() + ".bin")
    with open(kept, "rb") as f:
        assert f.read() == b"stolen passwords"
    assert out["report"]["session"]["network"]["passive"]["opened"] == 1


def test_an_ftp_upload_in_active_mode_is_dialled_and_lands_in_the_files_folder(tmp_path):
    r = _session(tmp_path)
    ftp = ftplib.FTP()
    try:
        ftp.connect("127.0.0.1", r.net.port_of(21), timeout=5)
        ftp.login("victim", "hunter2")
        ftp.set_pasv(False)
        ftp.storbinary("STOR loot.bin", io.BytesIO(b"active loot"))
        ftp.quit()
    finally:
        ftp.close()
    out = r.stop()
    assert os.path.exists(os.path.join(out["dir"], "files", hashlib.sha256(b"active loot").hexdigest() + ".bin"))
    assert out["report"]["session"]["network"]["dials"]["made"] == 1


def test_a_listing_in_passive_mode_ends_with_226(tmp_path):
    r = _session(tmp_path)
    ftp = ftplib.FTP()
    try:
        ftp.connect("127.0.0.1", r.net.port_of(21), timeout=5)
        ftp.login()
        assert ftp.nlst() == []
        ftp.quit()
    finally:
        ftp.close()


# --- the stop ----------------------------------------------------------------------------------------------------------

def test_a_stop_with_clients_connected_closes_them_joins_every_thread_and_the_next_session_starts_clean(tmp_path):
    r = _session(tmp_path)
    held = [_connect(r, 25), _connect(r, 80)]
    try:
        assert _recv_all(held[0], until=b"\r\n").startswith(b"220 ")
        held[1].sendall(b"GET / HTTP/1.1\r\nHost: half")          # a request left half-said
        assert _wait(lambda: r.net.summary()["connections"]["active"] == 2)
        first = r.stop()
        for c in held:
            assert _recv_all(c) == b""                              # closed by the stop
    finally:
        for c in held:
            c.close()
    assert _net_threads() == []
    assert first["report"]["session"]["connections"]["opened"] == 2
    assert first["report"]["session"]["network"]["threads_left"] == 0
    r.start(mode="isolated", process="x.exe", sha256="", passthrough=[])
    second = r.stop()
    assert second["report"]["session"]["connections"]["opened"] == 0
    assert second["report"]["event_summary"].get("conn") is None
    assert _net_threads() == []


def test_a_client_that_never_reads_does_not_stall_the_stop(tmp_path):
    r = _session(tmp_path)
    c = socket.socket()
    c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    c.settimeout(3)
    c.connect(("127.0.0.1", r.net.port_of(80)))
    c.settimeout(0.3)
    burst = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n" * 4000
    end = time.monotonic() + 5
    try:
        while time.monotonic() < end:
            c.send(burst)                       # until the server's answers fill both buffers and it stops reading
    except socket.timeout:
        pass
    try:
        started = time.monotonic()
        r.stop()
        assert time.monotonic() - started < 3
    finally:
        c.close()
    assert _net_threads() == []


# --- the polls and the reaper ------------------------------------------------------------------------------------------

def test_without_background_no_reaper_and_no_poll_is_started(tmp_path):
    now = [1000000.0]
    assert os.environ.get("TDC_NO_BACKGROUND") == "1"          # tests/conftest.py
    r = _session(tmp_path, clock=lambda: now[0], reaper_s=0.01, syn_poll_s=0.01, rule_poll_s=0.01)
    names = {t.name for t in _net_threads()}
    assert not names & {"tdc-net-reaper", "tdc-net-syn-poll", "tdc-net-rule-poll"}
    assert r.net.summary()["background"] is False
    now[0] += 1000
    time.sleep(0.1)
    assert r.status()["running"] is True


def test_the_reaper_ends_a_quiet_session_with_the_reason_should_end_gave(tmp_path):
    now = [1000000.0]
    r = _session(tmp_path, clock=lambda: now[0], background=True, reaper_s=0.01, syn_poll_s=0.01,
                 rule_poll_s=0.01)
    assert {"tdc-net-reaper", "tdc-net-syn-poll", "tdc-net-rule-poll"} <= {t.name for t in _net_threads()}
    time.sleep(0.05)
    assert r.status()["running"] is True
    now[0] += 200                                               # no contact: quiet after 90 s
    assert _wait(lambda: r.status()["phase"] == "idle")
    assert r.status()["last"]["reason"] == "quiet"
    for t in _net_threads():
        t.join(3)
    assert _net_threads() == []


def test_an_extension_by_the_operator_keeps_the_reaper_from_a_quiet_end_until_its_deadline(tmp_path):   # R146
    now = [1000000.0]
    r = _session(tmp_path, clock=lambda: now[0], background=True, reaper_s=0.01, syn_poll_s=60, rule_poll_s=60)
    r.extend(600, "operator")                                   # deadline: start + 300 + 600
    now[0] += 200
    time.sleep(0.1)
    assert r.status()["running"] is True                        # quiet, but the operator asked for more
    now[0] += 750
    assert _wait(lambda: r.status()["phase"] == "idle")
    assert r.status()["last"]["reason"] == "budget"
    for t in _net_threads():
        t.join(3)


def test_the_reaper_passes_on_whatever_reason_should_end_gives(tmp_path):
    r = _session(tmp_path, background=True, reaper_s=0.01)
    r.should_end = lambda now=None: (True, "budget")
    assert _wait(lambda: r.status()["phase"] == "idle")
    assert r.status()["last"]["reason"] == "budget"
    for t in _net_threads():
        t.join(3)


def test_the_syn_sent_poll_binds_a_port_after_a_row_that_raised(tmp_path):
    ops = net_system.FakeSystemOps(syn_sent=[("10.0.0.5", 50001, "198.18.5.5", 0, 1234)])   # port 0: ValueError
    r = _session(tmp_path, ops=ops, background=True, syn_poll_s=0.01, reaper_s=60, rule_poll_s=60)
    assert _wait(lambda: r._poll_errors >= 1)
    ops.syn_sent_rows = [("10.0.0.5", 50002, "198.18.5.5", 7777, 1234)]
    assert _wait(lambda: r.ports.is_bound(7777) and r.net.port_of(7777))
    c = _connect(r, 7777)
    try:
        c.sendall(GET)
        assert _recv_all(c, until=net_servers.NO_TASK) == net_servers.NO_TASK
    finally:
        c.close()
    blocked = r.stop()["report"]["session"]["blocked"]
    assert blocked["poll_errors"] >= 1 and blocked["polls"] > blocked["poll_errors"]


def test_the_syn_sent_loop_survives_an_iteration_that_raises_anything_and_counts_it(tmp_path):
    r = _session(tmp_path, background=True, syn_poll_s=0.01, reaper_s=60, rule_poll_s=60)
    calls = []

    def poll():
        calls.append(1)
        if len(calls) <= 2:
            raise KeyError("odd row")
        return {"bound": [], "blocked": 0, "error": ""}

    r.poll_syn_sent = poll
    assert _wait(lambda: len(calls) >= 5)
    assert r.net.summary()["errors"]["syn_poll"] == 2
    out = r.stop()
    with open(os.path.join(out["dir"], "session.log"), encoding="utf-8") as f:
        assert "KeyError" in f.read()


def test_the_isolation_rule_found_missing_makes_the_session_incomplete(tmp_path):
    ops = net_system.FakeSystemOps()
    r = _session(tmp_path, ops=ops, background=True, rule_poll_s=0.01, syn_poll_s=60, reaper_s=60)
    time.sleep(0.05)
    assert r.session.incomplete() == []
    del ops.rules[net_runner.net_divert.ISOLATION_RULE]       # what a sample with admin rights can do
    assert _wait(lambda: r.session.incomplete() != [])
    assert net_runner.net_divert.ISOLATION_RULE in r.session.incomplete()[0]
    out = r.stop()
    assert any(net_listen.RULE_MISSING in reason for reason in out["report"]["session"]["incomplete"])


def test_a_rule_poll_that_fails_is_counted_and_the_loop_goes_on(tmp_path):
    ops = net_system.FakeSystemOps(fail={"firewall_rule_enabled": net_system.SystemOpsError("powershell died")})
    r = _session(tmp_path, ops=ops, background=True, rule_poll_s=0.01, syn_poll_s=60, reaper_s=60)
    assert _wait(lambda: r.net.summary()["errors"].get("rule_poll", 0) >= 3)
    assert r.session.incomplete() == []                 # a poll that could not tell is not a rule that is gone


# --- contacts (R148, R150) and intervals -------------------------------------------------------------------------------

class _Lifetime:
    def __init__(self):
        self.events = []
        self.intervals = []

    def note_event(self, ts):
        self.events.append(ts)

    def note_interval(self, seconds):
        self.intervals.append(seconds)


def test_the_events_of_one_contact_are_one_event_of_the_session():
    life = _Lifetime()
    contacts = net_listen.Contacts(life)
    contacts.note("c2.evil", 100.0)             # the lookup
    contacts.note("198.18.1.1", 100.2)          # the connection
    contacts.note("c2.evil", 101.5)             # the request
    contacts.note("c2.evil", 400.0)             # the next check-in
    assert life.events == [100.0, 400.0]
    assert contacts.summary()["coalesced"] == 2


def test_housekeeping_names_are_not_contacts():
    life = _Lifetime()
    contacts = net_listen.Contacts(life)
    contacts.note("www.msftconnecttest.com", 100.0)
    contacts.note("settings-win.data.microsoft.com", 200.0)
    contacts.note("udp/123", 300.0, housekeeping=True)
    assert life.events == [] and contacts.summary()["housekeeping"] == 3


def test_an_interval_found_by_periodicity_reaches_the_session():
    life = _Lifetime()
    contacts = net_listen.Contacts(life)
    for n in range(5):
        contacts.note("c2.evil", 1000.0 + 30 * n)
        contacts.note("c2.evil", 1000.0 + 30 * n + 0.4)
    assert life.intervals and life.intervals[-1] == 30.0
    assert contacts.summary()["intervals"] == {"c2.evil": 30.0}


def test_contacts_through_the_sockets_are_coalesced_and_housekeeping_does_not_count(tmp_path):
    r = _session(tmp_path)
    _ask(r, "www.msftconnecttest.com")
    assert r.status()["events"] == 0
    _ask(r, "c2.evil")
    c = _connect(r, 80)
    try:
        c.sendall(GET)
        _recv_all(c, until=net_servers.NO_TASK)
    finally:
        c.close()
    assert r.status()["events"] == 1
