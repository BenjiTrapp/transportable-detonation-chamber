"""The catch-all of the fake internet (webui/net_catchall.py): the server on every port no other server takes, the
profile of a protocol nobody has a parser for, the ports bound when the TCP table shows a sample trying one, and the
UDP ports where only NTP is answered.

As in test_net_servers.py, a connection object is fed the guest's bytes, the capture is a real ``CaptureWriter`` file
read back with ``net_analyze.analyze_pcap``, and the TLS client is a real ``ssl.SSLObject``. The TCP table comes from
``FakeSystemOps``; the socket loop around all of it is Task 11's.
"""

import os
import random
import socket
import ssl
import struct
import time

import pytest

import net_analyze
import net_ca
import net_catchall
import net_divert
import net_pcap
import net_servers
import net_system

GUEST = "192.168.64.4"
TS = 1700000000.0


class _Session:
    def __init__(self, tmp_path, ca=None, ops=None):
        self.diverter = net_divert.GuestDiverter(net_system.FakeSystemOps(), 7, shared=GUEST)
        self.diverter.start()
        self.events = []
        self.path = str(tmp_path / "capture.pcap")
        self.writer = net_pcap.CaptureWriter(self.path, GUEST)
        self.ctx = net_pcap.SessionContext(diverter=self.diverter, ca=ca, writer=self.writer,
                                           ops=ops or net_system.FakeSystemOps(), recorder=self.events.append,
                                           guest_ip=GUEST)

    def address(self, name):
        return self.diverter.address_for(name)

    def report(self):
        self.writer.close()
        return net_analyze.analyze_pcap(self.path, mode="isolated")


@pytest.fixture(scope="module")
def ca(tmp_path_factory):
    return net_ca.SessionCA(net_system.FakeSystemOps(), state_path=str(tmp_path_factory.mktemp("ca") / "ca.json"))


@pytest.fixture
def session(tmp_path):
    s = _Session(tmp_path)
    yield s
    s.writer.close()


@pytest.fixture
def tls_session(tmp_path, ca):
    s = _Session(tmp_path, ca=ca)
    yield s
    s.writer.close()


def _of(report, kind):
    return [e for e in report["events"] if e["type"] == kind]


def _connect(server, session, port, sport, ts, name="c2.evil"):
    return server.begin_exchange((session.address(name), port), (GUEST, sport), ts=ts)


def _talk(server, session, port, messages, ts=TS, sport=49500, name="c2.evil"):
    """One connection that sends ``messages`` and closes; what the server answered."""
    conn = _connect(server, session, port, sport, ts, name)
    out = b"".join(conn.feed(m) for m in messages)
    conn.close()
    return out


def _framed(payload):
    return struct.pack(">I", len(payload)) + payload


# --- the profile -----------------------------------------------------------------------------------------------------

def test_a_length_prefixed_protocol_is_profiled_as_framed(session):
    server = net_catchall.CatchAll(session.ctx, port=4444)
    rng = random.Random(1)
    sent = 0
    for n in range(3):
        messages = [_framed(bytes(rng.randrange(32, 127) for _ in range(rng.randrange(20, 90)))) for _ in range(4)]
        sent += sum(len(m) for m in messages)
        assert _talk(server, session, 4444, messages, ts=TS + n, sport=49500 + n) == b""   # raw: nothing answered
    profile = server.profile()
    assert profile["framing"] == {"in": "length-prefixed", "out": None}
    assert profile["delimiters"] == {"in": [], "out": None}
    assert profile["bytes_in"] == sent
    assert profile["bytes_out"] == 0
    assert profile["connections"] == 3 and profile["protocols"] == {"raw": 3, "http": 0, "silent": 0}
    report = session.report()
    assert report["errors"] == []
    raw = _of(report, "raw")
    assert raw and all(e["port"] == 4444 for e in raw)          # the capture carries the plaintext


def test_the_profile_counts_every_byte_and_reports_nothing_it_did_not_measure(session):
    server = net_catchall.CatchAll(session.ctx, port=4444)
    empty = server.profile()
    for key in ("framing", "delimiters", "entropy", "heartbeat_s", "encrypted_looking"):
        assert empty[key] == {"in": None, "out": None}, key
    assert empty["bytes_in"] == 0 and empty["bytes_out"] == 0 and empty["connections"] == 0
    assert empty["heartbeat_samples"] == {"in": 0, "out": 0}
    _talk(server, session, 4444, [b"\x01\x02\x03hello"])
    one = server.profile()
    assert one["bytes_in"] == 8
    assert one["framing"]["in"] == "unknown"                    # measured: one message proves no framing
    assert one["heartbeat_s"]["in"] is None                     # one message has no interval
    assert one["encrypted_looking"]["in"] is None               # 8 bytes cannot say how random they are


def test_a_newline_protocol_is_profiled_by_its_delimiter(session):
    server = net_catchall.CatchAll(session.ctx, port=6667)
    lines = [b"NICK bot%d\n" % n for n in range(3)] + [b"USER bot 0 * :bot\n", b"JOIN #c2\n", b"PRIVMSG #c2 :up\n"]
    assert _talk(server, session, 6667, lines) == b""
    profile = server.profile()
    assert profile["framing"]["in"] == "delimited"
    assert profile["delimiters"]["in"] == ["\\010"]             # net_events.render_bytes, as net_raw writes it
    assert profile["encrypted_looking"]["in"] in (None, False)


def test_high_entropy_payloads_are_reported_as_encrypted_looking(session):
    server = net_catchall.CatchAll(session.ctx, port=31337)
    _talk(server, session, 31337, [os.urandom(1024) for _ in range(4)])
    profile = server.profile()
    assert profile["entropy"]["in"] > 7.8
    assert profile["encrypted_looking"]["in"] is True
    text = net_catchall.CatchAll(session.ctx, port=1337)
    _talk(text, session, 1337, [b"status=ok;uptime=%d;user=alice;host=WIN-LAB\r\n" % n for n in range(80)])
    assert text.profile()["encrypted_looking"]["in"] is False


def test_a_regular_heartbeat_is_measured(session):
    # A beacon that connects every 30 s and says one small thing each time.
    server = net_catchall.CatchAll(session.ctx, port=9001)
    for n in range(6):
        _talk(server, session, 9001, [b"\x00\x00\x00\x04ping"], ts=TS + 30 * n, sport=49600 + n)
    profile = server.profile()
    assert profile["heartbeat_s"]["in"] == 30.0
    assert profile["heartbeat_samples"]["in"] == 6
    assert profile["heartbeat_s"]["out"] is None
    # One connection that stays open and beats every 10 s.
    held = net_catchall.CatchAll(session.ctx, port=5552)
    conn = _connect(held, session, 5552, 49700, TS)
    for n in range(5):
        conn._clock = time.monotonic() - 10 * n                 # the connection has been open 10 * n seconds
        conn.feed(b"\x00\x00\x00\x04beat")
    conn.close()
    assert held.profile()["heartbeat_s"]["in"] == 10.0
    assert held.profile()["heartbeat_samples"]["in"] == 5
    # Irregular sends are no heartbeat, and the sample count is still there.
    noisy = net_catchall.CatchAll(session.ctx, port=7707)
    for n, at in enumerate((0, 3, 50, 52, 130, 400)):
        _talk(noisy, session, 7707, [b"\x00\x00\x00\x04ping"], ts=TS + at, sport=49800 + n)
    assert noisy.profile()["heartbeat_s"]["in"] is None
    assert noisy.profile()["heartbeat_samples"]["in"] >= 4     # measured, and found irregular


def test_what_is_kept_for_the_profile_is_bounded(session, monkeypatch):
    monkeypatch.setattr(net_catchall, "PROFILE_BYTES", 4096)
    server = net_catchall.CatchAll(session.ctx, port=4444)
    conn = _connect(server, session, 4444, 49900, TS)
    for _ in range(64):
        conn.feed(os.urandom(1024))
    conn.close()
    profile = server.profile()
    assert profile["bytes_in"] == 64 * 1024                     # counted in full
    assert profile["profiled_bytes"]["in"] <= 4096              # kept only up to the budget
    assert profile["profile_capped"]["in"] is True


# --- what the catch-all answers ------------------------------------------------------------------------------------

def test_an_http_request_on_an_odd_port_is_answered_like_the_http_server(session):
    server = net_catchall.CatchAll(session.ctx, port=4444)
    conn = _connect(server, session, 4444, 49510, TS)
    for byte in b"GET /gate.php HTTP/1.1\r\nHost: c2.evil\r\n":       # the sniff waits until it can decide
        assert conn.feed(bytes([byte])) == b""
    assert conn.feed(b"\r\n") == net_servers.NO_TASK
    assert conn.protocol == "http"
    conn.close()
    ip = _talk(server, session, 4444, [b"GET / HTTP/1.1\r\nHost: api.ipify.org\r\n\r\n"], sport=49511,
               name="api.ipify.org")
    assert ip.startswith(b"HTTP/1.1 200") and ip.split(b"\r\n\r\n", 1)[1]     # CREDIBLE, not just NO_TASK
    profile = server.profile()
    assert profile["protocols"]["http"] == 2 and profile["protocols"]["raw"] == 0
    assert profile["bytes_in"] == 0                             # the profile is of the unknown protocol only
    report = session.report()
    assert report["errors"] == [] and len(_of(report, "http")) == 2


def test_a_raw_protocol_that_starts_like_a_method_is_still_raw(session):
    server = net_catchall.CatchAll(session.ctx, port=4444)
    conn = _connect(server, session, 4444, 49520, TS)
    assert conn.feed(b"GE") == b""
    assert conn.protocol == ""
    assert conn.feed(b"\x00\x01binary") == b""
    assert conn.protocol == "raw" and not conn.done            # raw stays open: the sample may say more
    conn.close()
    assert server.profile()["bytes_in"] == 10


def test_bytes_still_undecided_at_close_are_profiled_as_raw(session):
    server = net_catchall.CatchAll(session.ctx, port=4444)
    conn = _connect(server, session, 4444, 49521, TS)
    conn.feed(b"PO")
    conn.close()
    assert server.profile()["bytes_in"] == 2 and server.profile()["protocols"]["raw"] == 1


class _Client:
    """A TLS client in memory that trusts only the session CA."""

    def __init__(self, ca_pem, server_name):
        context = ssl.create_default_context(cadata=ca_pem)
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = context.wrap_bio(self.incoming, self.outgoing, server_hostname=server_name)

    def handshake(self, conn):
        for _ in range(10):
            try:
                self.tls.do_handshake()
                return
            except ssl.SSLWantReadError:
                pass
            self.incoming.write(conn.feed(self.outgoing.read()))
        raise AssertionError("the handshake did not finish")

    def send(self, conn, data):
        self.tls.write(data)
        self.incoming.write(conn.feed(self.outgoing.read()))
        out = b""
        while True:
            try:
                out += self.tls.read(65536)
            except ssl.SSLWantReadError:
                return out


def test_https_on_an_odd_port_is_terminated_and_answered(tls_session, ca):
    s = tls_session
    server = net_catchall.CatchAll(s.ctx, port=8808)
    conn = _connect(server, s, 8808, 49530, TS)
    client = _Client(ca.pem, "c2.evil")
    client.handshake(conn)
    assert client.send(conn, b"GET /task HTTP/1.1\r\nHost: c2.evil\r\n\r\n") == net_servers.NO_TASK
    conn.close()
    assert [e["path"] for e in s.events if e["type"] == "http"] == ["/task"]
    assert all(e["tls"] for e in s.events)
    report = s.report()
    assert report["errors"] == []
    assert [e["sni"] for e in _of(report, "tls")] == ["c2.evil"]
    assert _of(report, "http") == []                            # the decrypted HTTP is the recorder's, not the pcap's


def test_a_raw_protocol_inside_tls_goes_to_the_recorder_as_a_raw_event_and_is_profiled(tls_session, ca):
    s = tls_session
    server = net_catchall.CatchAll(s.ctx, port=8808)
    conn = _connect(server, s, 8808, 49531, TS)
    client = _Client(ca.pem, "c2.evil")
    client.handshake(conn)
    lines = [b"HELLO implant-7\n", b"SYSINFO win11 x64\n", b"POLL\n", b"POLL\n"]
    for line in lines:
        assert client.send(conn, line) == b""
    assert conn.protocol == "raw"
    conn.close()
    raw = [e for e in s.events if e["type"] == "raw"]
    assert len(raw) == 1 and raw[0]["tls"] is True
    assert raw[0]["framing"] == "delimited" and raw[0]["port"] == 8808 and raw[0]["direction"] == "c"
    assert raw[0]["stream_bytes"] == sum(len(x) for x in lines)
    profile = server.profile()
    assert profile["framing"]["in"] == "delimited" and profile["tls"] == 1 and profile["protocols"]["raw"] == 1
    assert profile["bytes_in"] == sum(len(x) for x in lines)
    report = s.report()
    assert report["errors"] == [] and _of(report, "raw") == [] and len(_of(report, "tls")) == 1


def test_nothing_the_guest_sends_raises_and_a_capture_cut_mid_connection_reads_back(tls_session):
    s = tls_session
    server = net_catchall.CatchAll(s.ctx, port=4444)
    rng = random.Random(7)
    for n in range(40):
        conn = _connect(server, s, 4444, 50000 + n, TS + n)
        for _ in range(rng.randrange(1, 6)):
            blob = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 300)))
            if rng.random() < 0.2:
                blob = b"\x16\x03\x01" + blob
            elif rng.random() < 0.2:
                blob = b"GET " + blob
            conn.feed(blob)
        conn.close()
        conn.close()
    open_conn = _connect(server, s, 4444, 50100, TS + 100)
    open_conn.feed(_framed(b"x" * 100)[:50])                    # stopped mid-message
    open_conn.close()
    server.profile()
    report = s.report()
    assert report["errors"] == []


def test_the_catch_all_is_named_by_net_servers_too():
    assert net_servers.CatchAll is net_catchall.CatchAll


# --- ports bound on demand from the TCP table ----------------------------------------------------------------------

def test_a_port_seen_in_syn_sent_is_bound_and_the_bind_is_logged(session):
    c2 = session.address("c2.evil")
    rows = [(GUEST, 51000, c2, 7443, 4242),                     # ours, on a port nothing listens on
            (GUEST, 51001, c2, 443, 4242),                      # ours, on a port bound from the start
            (GUEST, 51002, "45.33.32.156", 8443, 4242),         # a hard-coded address: blocked, and seen
            (GUEST, 51003, "127.0.0.1", 9999, 4242),            # loopback: not the fake internet's business
            (GUEST, 51004, GUEST, 139, 4)]                      # the guest itself
    ops = net_system.FakeSystemOps(syn_sent=rows)
    bound = []
    ports = net_catchall.OnDemandPorts(prebound=net_servers.PREBOUND_TCP, bind=lambda p: bound.append(p) or True,
                                       clock=lambda: TS + 5)
    watch = net_catchall.SynSentWatch(ops, ports, diverter=session.diverter, guest_ips=[GUEST])
    result = watch.poll()
    assert bound == [7443] and result["bound"] == [7443]
    assert ports.is_bound(7443) and ports.is_bound(443)
    assert ports.log() == [{"port": 7443, "at": TS + 5, "reason": net_catchall.REASON_SYN_SENT, "dest": c2,
                            "pid": 4242, "bound": True, "error": ""}]
    assert [(b["dest"], b["port"], b["pid"]) for b in session.diverter.blocked_attempts()] == [
        ("45.33.32.156", 8443, 4242)]
    # The same rows on the next poll are the same attempts: nothing is bound or counted twice.
    watch.poll()
    assert bound == [7443] and session.diverter.blocked_attempts()[0]["count"] == 1
    # A new attempt to the same port is already served; a new blocked one counts again.
    ops.syn_sent_rows = rows + [(GUEST, 51010, c2, 7443, 4242), (GUEST, 51011, "45.33.32.156", 8443, 4242)]
    watch.poll()
    assert bound == [7443] and session.diverter.blocked_attempts()[0]["count"] == 2
    assert ports.bind_on_demand(7443) is True and len(ports.log()) == 1     # idempotent


def test_the_decision_is_a_pure_function_of_the_rows():
    rows = [("10.0.0.5", 51000, "198.18.1.1", 7443, 10), ("10.0.0.5", 51001, "198.19.200.3", 7443, 10),
            ("10.0.0.5", 51002, "198.18.1.1", 80, 10), ("10.0.0.5", 51003, "8.8.8.8", 53, 11),
            ("10.0.0.5", 51004, "198.20.0.1", 22, 12), ("10.0.0.5", 51005, "10.0.0.5", 445, 4),
            ("10.0.0.5", 51006, "127.0.0.1", 80, 9), ("10.0.0.5", 51007, "0.0.0.0", 80, 9),
            ("10.0.0.5", 51008, "93.184.216.34", 443, 99)]
    actions = net_catchall.decide_syn_sent(rows, bound={80}, guest_ips=["10.0.0.5"], own_pids=[99])
    assert actions == [("bind", rows[0]), ("blocked", rows[3]), ("blocked", rows[4])]
    assert net_catchall.decide_syn_sent(rows, bound={80, 7443}, guest_ips=["10.0.0.5"], seen={rows[3][:4]},
                                        exempt=["198.20.0.1"], own_pids=[99]) == []


def test_binds_on_demand_are_capped_and_the_rest_counted():
    ports = net_catchall.OnDemandPorts(cap=2, clock=lambda: TS)
    assert [ports.bind_on_demand(p) for p in (7000, 7001, 7002, 7003, 7002)] == [True, True, False, False, False]
    summary = ports.summary()
    assert summary["on_demand"] == [7000, 7001] and summary["over_cap"] == 2 and summary["cap"] == 2
    assert net_catchall.MAX_ON_DEMAND >= 64
    with pytest.raises(ValueError):
        ports.bind_on_demand(0)


def test_a_bind_that_fails_is_logged_with_its_reason_and_not_tried_again():
    tried = []

    def refuse(port):
        tried.append(port)
        raise OSError("address in use")

    ports = net_catchall.OnDemandPorts(bind=refuse, clock=lambda: TS)
    assert ports.bind_on_demand(9000, dest="198.18.1.1", pid=7) is False
    assert ports.bind_on_demand(9000) is False and tried == [9000]
    entry = ports.log()[0]
    assert entry["bound"] is False and "address in use" in entry["error"] and not ports.is_bound(9000)
    assert ports.summary()["failed"] == [9000]


def test_a_table_that_cannot_be_read_is_counted_not_raised(session):
    ops = net_system.FakeSystemOps(fail={"syn_sent": net_system.SystemOpsError("GetExtendedTcpTable failed (87)")})
    watch = net_catchall.SynSentWatch(ops, net_catchall.OnDemandPorts(), diverter=session.diverter)
    result = watch.poll()
    assert result["bound"] == [] and "87" in result["error"]
    assert watch.errors == 1


# --- UDP -----------------------------------------------------------------------------------------------------------

def _ntp_request(version=3, mode=3, transmit=b"\x11\x22\x33\x44\x55\x66\x77\x88"):
    return bytes([(version << 3) | mode]) + b"\x00\x06\xec" + b"\x00" * 36 + transmit


def test_ntp_is_answered_with_the_current_time(session):
    udp = net_catchall.UdpResponder(session.ctx)
    server = session.address("time.windows.com")
    before = time.time()
    request = _ntp_request()
    reply = udp.datagram(request, (server, 123), (GUEST, 123))
    after = time.time()
    assert len(reply) == 48
    assert reply[0] & 7 == 4 and (reply[0] >> 3) & 7 == 3 and reply[0] >> 6 == 0     # server, NTPv3, no leap
    assert 1 <= reply[1] <= 15                                  # synchronised
    assert reply[24:32] == request[40:48]                       # origin is the client's transmit timestamp

    def unix(raw):
        seconds, fraction = struct.unpack(">II", raw)
        return seconds - 2208988800 + fraction / 2 ** 32

    reference, receive, transmit = unix(reply[16:24]), unix(reply[32:40]), unix(reply[40:48])
    assert before - 1 <= receive <= transmit <= after + 1
    assert reference <= receive
    v4 = udp.datagram(_ntp_request(version=4), (server, 123), (GUEST, 123))
    assert (v4[0] >> 3) & 7 == 4
    assert udp.datagram(_ntp_request(mode=7), (server, 123), (GUEST, 123)) is None     # monlist: not answered
    assert udp.datagram(b"\x1b" * 10, (server, 123), (GUEST, 123)) is None             # not NTP
    report = session.report()
    assert report["errors"] == []
    flows = [e for e in _of(report, "udp") if e["port"] == 123]
    assert flows and flows[0]["answered"] is True


def test_an_unbound_udp_port_is_logged_as_an_event_and_not_answered(session):
    udp = net_catchall.UdpResponder(session.ctx)
    target = session.address("c2.evil")
    probe = b"\x30\x26\x02\x01\x01\x04\x06public\xa0\x19" + b"\x00" * 27      # an SNMP get
    assert udp.datagram(probe, (target, 161), (GUEST, 50123), ts=TS) is None
    assert udp.datagram(b"M-SEARCH * HTTP/1.1\r\n\r\n", (target, 1900), (GUEST, 50124), ts=TS + 1) is None
    summary = udp.summary()
    assert summary["datagrams"] == 2 and summary["answered"] == 0 and summary["unanswered"] == 2
    assert [(p["port"], p["datagrams"], p["answered"]) for p in summary["ports"]] == [(161, 1, 0), (1900, 1, 0)]
    assert summary["gap"] == net_catchall.UDP_GAP and "not" in net_catchall.UDP_GAP
    report = session.report()
    assert report["errors"] == []
    events = [e for e in _of(report, "udp") if e["port"] == 161]
    assert len(events) == 1
    assert events[0]["dest"] == target and events[0]["answered"] is False
    assert events[0]["client_bytes"] == len(probe) and events[0]["server_bytes"] == 0


def test_no_datagram_raises(session):
    udp = net_catchall.UdpResponder(session.ctx)
    target = session.address("c2.evil")
    rng = random.Random(3)
    for n in range(200):
        port = rng.choice((123, 137, 161, 500, 5353))
        blob = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 120)))
        udp.datagram(blob, (target, port), (GUEST, 40000 + n), ts=TS + n)
    udp.datagram(b"x" * 70000, (target, 161), (GUEST, 1), ts=TS)
    udp.datagram(b"x", ("not an address", 161), (GUEST, 1), ts=TS)
    assert udp.summary()["datagrams"] == 202
    assert session.report()["errors"] == []


# --- SystemOps.syn_sent ---------------------------------------------------------------------------------------------

def test_the_fake_answers_syn_sent_from_its_table_and_refuses_an_impossible_row():
    ops = net_system.FakeSystemOps(syn_sent=[("10.0.0.5", 51000, "198.18.1.1", 7443, 4242)])
    assert ops.syn_sent() == [("10.0.0.5", 51000, "198.18.1.1", 7443, 4242)]
    assert ops.calls == []                                      # a read, asked in a loop: not recorded
    ops.syn_sent_rows = [("10.0.0.5", 70000, "198.18.1.1", 7443, 4242)]
    with pytest.raises(ValueError):
        ops.syn_sent()
    ops.syn_sent_rows = [("10.0.0.5", 51000, "fe80::1", 7443, 4242)]
    with pytest.raises(ValueError):
        ops.syn_sent()


def _row(state, laddr, lport, raddr, rport, pid):
    """One MIB_TCPROW_OWNER_PID as Windows lays it out: addresses and ports in network byte order."""
    def port(number):
        return bytes([number >> 8, number & 0xFF, 0, 0])
    return (struct.pack("<I", state) + socket.inet_aton(laddr) + port(lport) + socket.inet_aton(raddr) + port(rport)
            + struct.pack("<I", pid))


def test_the_windows_ops_answer_syn_sent_from_the_rows_in_that_state(monkeypatch):
    monkeypatch.setattr(net_system, "_is_windows", lambda: True)
    LISTEN, SYN_SENT, ESTABLISHED = 2, 3, 5
    rows = [_row(LISTEN, "0.0.0.0", 445, "0.0.0.0", 0, 4),
            _row(SYN_SENT, "10.0.0.5", 51000, "198.18.1.1", 7443, 4242),
            _row(ESTABLISHED, "10.0.0.5", 51001, "198.18.1.1", 80, 4242),
            _row(SYN_SENT, "10.0.0.5", 51002, "45.33.32.156", 8443, 0)]
    raw = struct.pack("<I", len(rows)) + b"".join(rows)
    ops = net_system.WindowsSystemOps(read_tcp_table=lambda: raw)
    assert net_system.MIB_TCP_STATE_SYN_SENT == 3
    assert ops.syn_sent() == [("10.0.0.5", 51000, "198.18.1.1", 7443, 4242),
                              ("10.0.0.5", 51002, "45.33.32.156", 8443, None)]
