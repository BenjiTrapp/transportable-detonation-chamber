"""The sockets of a fake-internet session (webui/net_listen.py): the listeners, the connection threads, the UDP
loop, the FTP data connections, the polls, the reaper and the contacts the session's lifetime counts.

Everything here runs real sockets on 127.0.0.1: the accepted local range is 127.0.0.0/8 instead of 198.18.0.0/15, every
port the session would bind is mapped to one the system chooses (``port_map`` 0), the intervals are short, and the
clock is injected where time matters. The machine is ``net_system.FakeSystemOps``, strict like Windows. What runs
on Windows only (binding 0.0.0.0 next to the secondary addresses, SO_EXCLUSIVEADDRUSE, port 53 next to the DNS
Client) is not proven by a green run here.
"""

import errno
import ftplib
import hashlib
import io
import os
import socket
import struct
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
        except ConnectionResetError:        # an abortive close (Ruling of I1): the end, like a FIN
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
    # A partial send leaves the rest of the buffer to send next: starting again at byte 0 would cut a request in the
    # stream, which the server rightly ends (and resets) - the flaky failure of the final review (Ruling 194).
    view = memoryview(burst)
    end = time.monotonic() + 5
    try:
        while time.monotonic() < end:
            view = view[c.send(view):] or memoryview(burst)    # until the answers fill both buffers, unread
    except socket.timeout:
        pass
    network_stop = r.net.stop
    took = []

    def timed_stop():
        started = time.monotonic()
        try:
            return network_stop()
        finally:
            took.append(time.monotonic() - started)

    r.net.stop = timed_stop
    try:
        out = r.stop()
    finally:
        c.close()
    # only the end of the connections is timed, not the analysis of what they sent (Ruling 194)
    assert len(took) == 1 and took[0] < 3, took
    assert out["report"]["session"]["network"]["threads_left"] == 0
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
    ops = net_system.FakeSystemOps(fail={"firewall_rule_state": net_system.SystemOpsError("powershell died")})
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


# --- fix round 1: I1 abortive close and the retry of a busy port --------------------------------------------------------

class _Aborts(net_listen.Network):
    aborted = []

    def _abort(self, sock):
        super()._abort(sock)
        _Aborts.aborted.append(struct.unpack("ii", sock.getsockopt(socket.SOL_SOCKET, socket.SO_LINGER, 8)))


def test_what_the_stop_closes_is_closed_abortively_so_the_port_is_free_for_the_next_session(tmp_path):
    _Aborts.aborted = []
    r = _session(tmp_path, cls=_Aborts)
    c = _connect(r, 25)
    try:
        assert _recv_all(c, until=b"\r\n").startswith(b"220 ")
        r.stop()
        assert _recv_all(c) == b""
    finally:
        c.close()
    assert _Aborts.aborted == [(1, 0)]           # SO_LINGER on, 0 s: RST, no TIME_WAIT, unsent data dropped


def test_what_the_idle_timeout_closes_is_closed_abortively(tmp_path):
    _Aborts.aborted = []
    r = _session(tmp_path, cls=_Aborts, idle_timeout=0.2)
    c = _connect(r, 80)
    try:
        assert _recv_all(c, limit=3) == b""
    finally:
        c.close()
    assert _wait(lambda: _Aborts.aborted == [(1, 0)])


def test_a_connection_the_guest_ends_is_closed_gracefully(tmp_path):
    _Aborts.aborted = []
    r = _session(tmp_path, cls=_Aborts)
    c = _connect(r, 80)
    try:
        c.sendall(GET)
        assert _recv_all(c, until=net_servers.NO_TASK) == net_servers.NO_TASK
    finally:
        c.close()
    assert _wait(lambda: r.net.summary()["connections"]["active"] == 0)
    assert _Aborts.aborted == []


def test_a_prebound_port_busy_at_start_is_bound_once_it_is_free(tmp_path):
    holder = socket.socket()
    holder.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    holder.bind(("127.0.0.1", 0))
    holder.listen(1)
    busy = holder.getsockname()[1]
    try:
        r = _session(tmp_path, port_map=lambda port: busy if port == 80 else 0, retry_s=0.05)
        assert [f["port"] for f in r.net.summary()["failed"]] == [80]
    finally:
        holder.close()                          # nobody listened on it (no LISTEN row): it is retried
    assert _wait(lambda: r.net.port_of(80) == busy)
    summary = r.net.summary()
    assert summary["failed"] == [] and [e["port"] for e in summary["rebound"]] == [80]
    c = _connect(r, 80)
    try:
        c.sendall(GET)
        assert _recv_all(c, until=net_servers.NO_TASK) == net_servers.NO_TASK
    finally:
        c.close()
    out = r.stop()
    with open(os.path.join(out["dir"], "session.log"), encoding="utf-8") as f:
        assert "80/tcp bound after" in f.read()


# --- fix round 1: I2 a port a local service holds (Ruling 154) ----------------------------------------------------------
# The host has no 198.18 addresses, so the specific binds of these tests are injected: a bind on a 198.18 address
# opens a real listener on 127.0.0.1 with a port the system picks, and the test connects to that one. The decision
# (which port, which addresses, when, how many, what the report says) is the code's own.

class _Specific(net_listen.Network):
    opened = []
    refuse = False

    def _open_tcp(self, address, port):
        if address.startswith("198.18."):
            _Specific.opened.append((address, port))
            if _Specific.refuse:
                raise OSError(errno.EADDRINUSE, "Address already in use")
            return super()._open_tcp("127.0.0.1", 0)
        return super()._open_tcp(address, port)


def _held_session(tmp_path, **kw):
    _Specific.opened = []
    holder = socket.socket()
    holder.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    holder.bind(("127.0.0.1", 0))
    holder.listen(1)
    held = holder.getsockname()[1]
    ops = net_system.FakeSystemOps(listeners=[("127.0.0.1", held, 4321)])       # the DetonatorAgent, say
    r = _session(tmp_path, ops=ops, cls=_Specific, port_map=lambda port: held if port == 80 else 0, **kw)
    return r, holder, held


def test_a_port_a_local_service_holds_gets_a_listener_on_each_address_a_name_is_given(tmp_path):
    r, holder, held = _held_session(tmp_path)
    try:
        [entry] = r.net.summary()["held"]
        assert entry["port"] == 80 and entry["owner_pid"] == 4321
        address = _ask(r, "c2.evil").an[0].ip
        address = socket.inet_ntoa(address)
        assert (address, held) in _Specific.opened           # bound inside address_for, before the answer went out
        c = socket.create_connection(("127.0.0.1", r.net.port_of(80, address=address)), timeout=3)
        try:
            c.sendall(GET)
            assert _recv_all(c, until=net_servers.NO_TASK) == net_servers.NO_TASK
        finally:
            c.close()
        out = r.stop()
    finally:
        holder.close()
    assert out["report"]["session"]["network"]["held"][0]["specific"] >= 1
    assert not any("reach" in reason for reason in out["report"]["session"]["incomplete"])


def test_a_held_port_that_cannot_be_bound_on_an_address_is_an_incomplete_reason_naming_its_owner(tmp_path):
    _Specific.refuse = True
    try:
        r, holder, _held = _held_session(tmp_path)
        try:
            _ask(r, "c2.evil")
            out = r.stop()
        finally:
            holder.close()
    finally:
        _Specific.refuse = False
    [reason] = [x for x in out["report"]["session"]["incomplete"] if "port 80" in x]
    assert "pid 4321" in reason and "not the fake servers" in reason


def test_specific_listeners_are_bounded_and_the_rest_counted(tmp_path):
    r, holder, _held = _held_session(tmp_path, max_specific=1)
    try:
        _ask(r, "a.evil")
        _ask(r, "b.evil")
        [entry] = r.net.summary()["held"]
        assert entry["specific"] == 1 and entry["over_cap"] >= 1
        out = r.stop()
    finally:
        holder.close()
    assert any("port 80" in reason for reason in out["report"]["session"]["incomplete"])


def test_every_held_port_is_one_incomplete_reason_naming_each_port_and_its_owner():
    """Ruling 189 (V3): LitterBox, the DetonatorAPI, the agent and theZoo hold 1337, 8000, 8080 and 8888 on 0.0.0.0 on
    the VM, and every session said so four times. One reason, every port with its owner and what it could not bind."""
    def entry(port, owner, failed):
        return {"port": port, "owner": owner, "specific_failed": ["198.18.0.%d" % i for i in range(failed)],
                "specific_failed_more": 0, "over_cap": 0}

    held = [entry(1337, "pid 6140", 7), entry(8000, "pid 5236", 7), entry(8080, "pid 2192", 0),
            entry(8888, "pid 2180", 3)]
    [reason] = net_listen.held_incomplete(held)
    assert "port 1337 by pid 6140 (7 address(es))" in reason and "port 8000 by pid 5236 (7 address(es))" in reason
    assert "port 8888 by pid 2180 (3 address(es))" in reason and "8080" not in reason
    assert "not the fake servers" in reason and "not recorded" in reason
    assert net_listen.held_incomplete([entry(8080, "pid 2192", 0)]) == []
    assert net_listen.held_incomplete([]) == []


# --- fix round 1: I3 the isolation is more than the rule being there (Ruling 155) ---------------------------------------

def _break_rule(ops):
    ops.rules_disabled.add(net_runner.net_divert.ISOLATION_RULE)


def _allow_rule(ops):
    rule = net_runner.net_divert.ISOLATION_RULE
    ops.rules[rule] = dict(ops.rules[rule], action="allow")


def _profile_off(ops):
    ops.profiles_off = ["Private"]                                  # the fake adapter is on Private


def _all_off(ops):
    ops.profile = None
    ops.profiles_off = ["Domain", "Private", "Public"]


@pytest.mark.parametrize("change,text", [(_break_rule, "switched off"), (_allow_rule, "Allow, not Block"),
                                         (_profile_off, "profile Private"), (_all_off, "every firewall profile")])
def test_a_rule_that_no_longer_bites_is_isolation_lost_with_the_reason_which(tmp_path, change, text):
    ops = net_system.FakeSystemOps()
    r = _session(tmp_path, ops=ops, background=True, rule_poll_s=0.01, syn_poll_s=60, reaper_s=60)
    time.sleep(0.05)
    assert r.session.incomplete() == []
    change(ops)
    assert _wait(lambda: r.session.incomplete() != [])
    assert text in r.session.incomplete()[0]


def test_the_isolation_problem_is_judged_from_one_state():
    good = {"present": True, "enabled": True, "action": "Block", "profiles_off": [], "profile": "Private"}
    assert net_listen.isolation_problem(good) is None
    assert net_listen.isolation_problem(dict(good, profiles_off=["Public"])) is None     # not the adapter's
    assert net_listen.isolation_problem(dict(good, present=False)) == net_listen.RULE_MISSING
    assert net_listen.isolation_problem(dict(good, profile=None, profiles_off=["Public"])) is not None


# --- fix round 1: Ruling 156 the UDP destination is a named gap -----------------------------------------------------------

def test_the_udp_destination_gap_is_named_in_the_report_and_the_log(tmp_path):
    out = _session(tmp_path).stop()
    assert net_listen.UDP_ADDRESS_NOTE in out["report"]["session"]["gaps"]
    assert "not the address the sample sent it to" in net_listen.UDP_ADDRESS_NOTE
    with open(os.path.join(out["dir"], "session.log"), encoding="utf-8") as f:
        assert net_listen.UDP_ADDRESS_NOTE in f.read()


# --- fix round 2: a connection the server ends (residual of I1) -----------------------------------------------------

_PIPELINE = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n" * 999 + b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"


def test_a_connection_the_server_ends_to_a_client_that_never_reads_is_reset_within_the_bound(tmp_path):
    _Aborts.aborted = []
    r = _session(tmp_path, cls=_Aborts, done_drain_s=0.3)
    c = socket.socket()
    c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    c.settimeout(3)
    try:
        c.connect(("127.0.0.1", r.net.port_of(80)))
        c.sendall(_PIPELINE)                    # 1000 answers, the last one ends the connection; nothing is read
        sent = time.monotonic()
        assert _wait(lambda: _Aborts.aborted == [(1, 0)], limit=3)
        assert time.monotonic() - sent < 0.3 + 1.0
        assert _wait(lambda: r.net.summary()["connections"]["active"] == 0)
    finally:
        c.close()
    assert r.net.summary()["connections"]["idle_closed"] == 0     # it was the server's end, not the idle timeout


def test_a_client_that_reads_gets_every_byte_and_a_clean_end_when_the_server_ends(tmp_path):
    _Aborts.aborted = []
    r = _session(tmp_path, cls=_Aborts)
    c = _connect(r, 80)
    data = b""
    try:
        c.sendall(_PIPELINE)
        while True:
            chunk = c.recv(65536)               # a reset here would raise: the end must be a FIN
            if not chunk:
                break
            data += chunk
    finally:
        c.close()
    assert data.count(b"HTTP/1.1 200 OK") == 1000
    assert _wait(lambda: _Aborts.aborted == [(1, 0)])           # reset only after the guest closed: no TIME_WAIT


def test_a_stop_during_the_wait_after_the_servers_end_resets_at_once(tmp_path):
    _Aborts.aborted = []
    r = _session(tmp_path, cls=_Aborts, done_drain_s=30)
    c = socket.socket()
    c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    c.settimeout(3)
    try:
        c.connect(("127.0.0.1", r.net.port_of(80)))
        c.sendall(_PIPELINE)
        time.sleep(0.2)                         # the server has ended and waits for the guest to read
        started = time.monotonic()
        out = r.stop()
        assert time.monotonic() - started < 2
    finally:
        c.close()
    assert _Aborts.aborted == [(1, 0)] and out["cleanup"]["threads_left"] == 0


def test_the_tcp_table_is_asked_in_the_connections_thread_from_the_clients_end(tmp_path):
    asked = []

    class Ops(net_system.FakeSystemOps):
        def tcp_owner(self, *args):
            asked.append((threading.current_thread().name, args))
            return 4242

    r = _session(tmp_path, ops=Ops(images={4242: r"C:\x\evil.exe"}))
    c = _connect(r, 80)
    try:
        client = c.getsockname()[:2]
        server = c.getpeername()[:2]
        c.sendall(GET)
        assert _recv_all(c, until=net_servers.NO_TASK) == net_servers.NO_TASK
    finally:
        c.close()
    out = r.stop()
    [(thread, args)] = asked
    assert thread.startswith("tdc-net-conn-")              # not the accept loop
    assert args == (client[0], client[1], server[0], 80)  # the sample's end first (Ruling 88)
    [http] = [e for e in out["report"]["events"] if e["type"] == "http"]
    assert (http["pid"], http["process"], http["attribution"]) == (4242, "evil.exe", "observed")


# --- the proxy of the system proxy (Ruling 178) ------------------------------------------------------------------------

PROXIED = b"GET http://proxied.evil/gate?id=1 HTTP/1.1\r\nHost: proxied.evil\r\n\r\n"


def _proxy(r):
    return socket.create_connection(("127.0.0.1", r.net.proxy_port()), timeout=3)


def test_the_proxy_listens_on_the_loopback_and_answers_an_absolute_request_for_the_name_of_its_uri(tmp_path):
    # the accepted range is the fake internet's, as in the guest: the proxy is the one listener the loopback reaches
    r = _session(tmp_path, accept_range="198.18.0.0/15")
    assert r.net.proxy_listening() and r.net.proxy_port()
    assert [c for c in r.ops.calls if c[0] == "set_proxy"]          # set once the listener listens
    c = _proxy(r)
    try:
        c.sendall(PROXIED)
        assert _recv_all(c, until=net_servers.NO_TASK) == net_servers.NO_TASK
    finally:
        c.close()
    assert _wait(lambda: r.servers["proxy"].summary()["requests"] == 1)
    out = r.stop()
    [event] = [e for e in out["report"]["events"] if e["type"] == "http"]
    assert event["dest"] == "proxied.evil" and event["path"] == "/gate"
    session = out["report"]["session"]
    assert session["proxy"]["set"] is True and session["proxy"]["listener"]["names"] == ["proxied.evil"]
    assert session["network"]["proxy"] == {"address": "127.0.0.1", "port": net_system.PROXY_PORT,
                                           "listening": True, "error": None}
    assert session["network"]["contacts"]["destinations"] >= 1
    assert out["cleanup"]["proxy_restored"] is True


def test_a_connect_through_the_proxy_socket_is_tls_with_the_session_ca_for_that_host(tmp_path):
    import ssl
    r = _session(tmp_path)
    c = _proxy(r)
    try:
        c.sendall(b"CONNECT tunnel.evil:443 HTTP/1.1\r\nHost: tunnel.evil:443\r\n\r\n")
        assert _recv_all(c, until=b"\r\n\r\n").startswith(b"HTTP/1.1 200 ")
        context = ssl.create_default_context(cadata=r.ca.pem)
        tls = context.wrap_socket(c, server_hostname="tunnel.evil")
        tls.sendall(b"GET /t HTTP/1.1\r\nHost: tunnel.evil\r\nConnection: close\r\n\r\n")
        assert _recv_all(tls, until=net_servers.NO_TASK) == net_servers.NO_TASK
        tls.close()
    finally:
        c.close()
    out = r.stop()
    assert [e["sni"] for e in out["report"]["events"] if e["type"] == "tls"] == ["tunnel.evil"]
    assert [e["url"] for e in out["report"]["events"] if e["type"] == "http"] == ["https://tunnel.evil/t"]


def test_a_proxy_port_that_cannot_be_bound_leaves_the_system_proxy_alone_and_the_report_says_so(tmp_path):
    busy = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    busy.bind(("127.0.0.1", 0))
    busy.listen(1)
    taken = busy.getsockname()[1]
    try:
        r = _session(tmp_path, port_map=lambda port: taken if port == net_system.PROXY_PORT else 0)
        assert not r.net.proxy_listening()
        assert [c for c in r.ops.calls if c[0] in ("set_proxy", "restore_proxy")] == []
        out = r.stop()
    finally:
        busy.close()
    session = out["report"]["session"]
    assert session["proxy"]["set"] is False and "could not be bound" in session["proxy"]["error"]
    assert [i for i in session["incomplete"] if "system proxy" in i]
    assert session["network"]["proxy"]["listening"] is False and session["network"]["proxy"]["error"]
