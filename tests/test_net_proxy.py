"""The proxy of the fake internet (webui/net_servers.py ``ProxyServer``, Ruling 178): what WinINet and WinHTTP programs
reach once the session has pointed the system proxy at 127.0.0.1:8899.

A request in absolute form is answered as the HTTP server answers it, for the name of its URI, which gets an address of
its own from the diverter (so the name is recorded as every looked-up name is); a ``CONNECT host:port`` is answered 200
and what follows is the HTTP server's connection to that name, TLS terminated with a certificate for it. In the
capture each is a connection from the guest to the name's address, as if the program had connected there itself; the
proxy's own loopback connection is not written (it would be every request twice).
"""

import pytest
from cryptography import x509

import net_divert
import net_servers
import net_system
from test_net_servers import GUEST, TS, _Client, _Session, _get, _http_events, _split

LOOP = ("127.0.0.1", 8899)
PEER = ("127.0.0.1", 50123)


class _ProxySession(_Session):
    def __init__(self, tmp_path, ca=None):
        super().__init__(tmp_path, ca=ca)
        self.proxy = net_servers.ProxyServer(self.ctx, http=self.server)
        self.inner = []
        self.proxy.on_inner.append(self.inner.append)

    def connect(self, peer=PEER):
        return self.proxy.begin_exchange(LOOP, peer, ts=TS)


@pytest.fixture
def proxied(tmp_path):
    s = _ProxySession(tmp_path)
    yield s
    s.writer.close()


@pytest.fixture
def tls_proxied(tmp_path, ca):
    s = _ProxySession(tmp_path, ca=ca)
    yield s
    s.writer.close()


@pytest.fixture(scope="module")
def ca(tmp_path_factory):
    import net_ca
    return net_ca.SessionCA(net_system.FakeSystemOps(), state_path=str(tmp_path_factory.mktemp("ca") / "ca.json"))


def _absolute(url, host, method="GET", body=b"", headers=()):
    lines = ["%s %s HTTP/1.1" % (method, url), "Host: %s" % host] + list(headers)
    if body or method == "POST":
        lines.append("Content-Length: %d" % len(body))
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body


def test_an_absolute_form_request_is_answered_for_the_name_of_its_uri_at_an_address_of_its_own(proxied):
    s = proxied
    conn = s.connect()
    assert conn.feed(_absolute("http://c2.evil/gate.php?id=1", "c2.evil")) == net_servers.NO_TASK
    conn.close()
    address = s.diverter.state()["names"]["c2.evil"]
    assert s.diverter.name_for(address) == "c2.evil"            # recorded as a name, as a lookup would be
    report = s.report()
    [event] = _http_events(report)
    assert event["dest"] == "c2.evil" and event["path"] == "/gate.php" and event["port"] == 80
    [conn_event] = [e for e in report["events"] if e["type"] == "conn"]
    assert conn_event["dest"] == address and conn_event["sport"] == PEER[1]


def test_the_answer_through_the_proxy_is_the_one_the_http_server_gives_that_name(proxied):
    s = proxied
    conn = s.connect()
    direct = _split(s.server.handle(_get("api.ipify.org"), (s.address("api.ipify.org"), 80), (GUEST, 49200)))[2]
    status, _h, body = _split(conn.feed(_absolute("http://api.ipify.org/", "api.ipify.org")))
    assert status == 200 and body == direct
    conn.close()


def test_the_port_of_the_uri_is_the_port_of_the_connection(proxied):
    s = proxied
    conn = s.connect()
    conn.feed(_absolute("http://c2.evil:8080/x", "c2.evil:8080"))
    conn.close()
    [inner] = s.inner
    assert inner.local_port == 8080 and inner.local_ip == s.diverter.state()["names"]["c2.evil"]


def test_keep_alive_to_two_hosts_is_two_connections_each_answered_for_its_own_name(proxied):
    s = proxied
    conn = s.connect()
    ip = _split(conn.feed(_absolute("http://api.ipify.org/", "api.ipify.org")))[2]
    assert ip.strip()
    assert conn.feed(_absolute("http://c2.evil/beat", "c2.evil")) == net_servers.NO_TASK
    assert conn.feed(_absolute("http://c2.evil/beat?n=2", "c2.evil")) == net_servers.NO_TASK
    conn.close()
    assert [i.name for i in s.inner] == ["api.ipify.org", "c2.evil"]
    assert all(i.closed for i in s.inner)
    events = _http_events(s.report())
    assert [(e["dest"], e["path"]) for e in events] == [("api.ipify.org", "/"), ("c2.evil", "/beat"),
                                                        ("c2.evil", "/beat")]


def test_a_body_in_pieces_reaches_the_server_whole(proxied):
    s = proxied
    conn = s.connect()
    request = _absolute("http://c2.evil/upload", "c2.evil", method="POST", body=b"a" * 50)
    out = b"".join(conn.feed(request[i:i + 9]) for i in range(0, len(request), 9))
    assert out == net_servers.NO_TASK
    conn.close()
    [event] = _http_events(s.report())
    assert event["body_bytes"] == 50 and event["method"] == "POST"


def test_a_chunked_body_is_passed_on_to_its_last_chunk(proxied):
    s = proxied
    conn = s.connect()
    head = (b"POST http://c2.evil/c HTTP/1.1\r\nHost: c2.evil\r\nTransfer-Encoding: chunked\r\n\r\n")
    assert conn.feed(head + b"5\r\nhello\r\n") == b""
    assert conn.feed(b"6\r\n world\r\n0\r\n\r\n") == net_servers.NO_TASK
    conn.close()
    [event] = _http_events(s.report())
    assert event["body_text"] == "hello world"


def test_an_origin_form_request_to_the_proxy_goes_to_its_host_header(proxied):
    s = proxied
    conn = s.connect()
    assert conn.feed(_get("c2.evil", "/plain")) == net_servers.NO_TASK
    conn.close()
    [event] = _http_events(s.report())
    assert event["dest"] == "c2.evil" and event["path"] == "/plain"


def test_an_ip_literal_is_the_address_of_the_connection_and_takes_no_address_of_the_fake_internet(proxied):
    s = proxied
    conn = s.connect()
    assert conn.feed(_absolute("http://203.0.113.9/x", "203.0.113.9")) == net_servers.NO_TASK
    conn.close()
    assert s.diverter.state()["names"] == {}
    [inner] = s.inner
    assert inner.local_ip == "203.0.113.9" and inner.local_port == 80


def test_connection_close_ends_the_proxy_connection_too(proxied):
    s = proxied
    conn = s.connect()
    conn.feed(_absolute("http://c2.evil/", "c2.evil", headers=["Connection: close"]))
    assert conn.done


@pytest.mark.parametrize("request_bytes", [b"\x00\x01garbage\xff\r\n\r\n",
                                           b"CONNECT nonsense HTTP/1.1\r\n\r\n",
                                           b"CONNECT c2.evil:99999 HTTP/1.1\r\n\r\n",
                                           b"GET ftp://c2.evil/x HTTP/1.1\r\n\r\n",
                                           b"GET http:///x HTTP/1.1\r\n\r\n",
                                           b"GET / HTTP/1.1\r\n\r\n"])
def test_what_the_proxy_cannot_take_is_refused_or_ended_and_never_raises(proxied, request_bytes):
    s = proxied
    conn = s.connect()
    out = conn.feed(request_bytes)
    assert conn.done and (out == b"" or out.startswith(b"HTTP/1.1 400 "))
    conn.close()
    assert s.inner == [] and s.proxy.summary()["refused"] == 1


def test_connect_is_answered_200_and_tls_is_terminated_with_a_certificate_for_that_host(tls_proxied):
    s = tls_proxied
    conn = s.connect()
    assert conn.feed(b"CONNECT c2.evil:443 HTTP/1.1\r\nHost: c2.evil:443\r\n\r\n").startswith(b"HTTP/1.1 200 ")
    client = _Client(s.ctx.ca.pem, "c2.evil")
    client.handshake(conn)
    assert client.tls.getpeercert()["subjectAltName"] == (("DNS", "c2.evil"),)
    assert client.request(conn, _get("c2.evil", "/tasks?id=7")) == net_servers.NO_TASK
    conn.close()
    [inner] = s.inner
    assert inner.local_port == 443 and inner.local_ip == s.diverter.state()["names"]["c2.evil"]
    report = s.report()
    [tls] = [e for e in report["events"] if e["type"] == "tls"]
    assert tls["sni"] == "c2.evil" and tls["ja3"]
    [event] = s.events
    assert event["type"] == "http" and event["url"] == "https://c2.evil/tasks?id=7"


def test_a_tunnel_without_sni_still_gets_the_certificate_of_the_connect_host(tls_proxied):
    s = tls_proxied
    # the adapter refuses every address: the name lives on the shared address, where only the CONNECT names it
    refusing = net_divert.GuestDiverter(
        net_system.FakeSystemOps(fail={"add_address": net_system.SystemOpsError("refused")}), 7, shared=GUEST)
    refusing.start()
    s.ctx.diverter = s.diverter = refusing
    conn = s.connect()
    conn.feed(b"CONNECT quiet.evil:8443 HTTP/1.1\r\n\r\n")
    client = _Client(s.ctx.ca.pem, None, verify=False)
    client.handshake(conn)
    cert = x509.load_der_x509_certificate(client.tls.getpeercert(True))
    names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(
        x509.DNSName)
    assert names == ["quiet.evil"]
    [inner] = s.inner
    assert inner.local_ip == GUEST and inner.name == "quiet.evil"
    conn.close()


def test_the_inner_connection_belongs_to_the_process_that_owns_the_proxy_connection(proxied):
    s = proxied
    ops = net_system.FakeSystemOps(tcp_owners={(PEER[0], PEER[1], LOOP[0], LOOP[1]): 4242},
                                   images={4242: r"C:\Users\Public\x.exe"})
    conn = s.connect()
    assert conn.ask_owner(ops) == net_servers.OWNER_OBSERVED
    conn.feed(_absolute("http://c2.evil/", "c2.evil"))
    [inner] = s.inner
    assert inner.owner == ""                        # asked when the runner asks, as every connection is
    assert inner.ask_owner(ops) == net_servers.OWNER_OBSERVED
    assert (inner.pid, inner.process) == (4242, "x.exe") and "system proxy" in inner.attribution_reason
    conn.close()


def test_the_summary_counts_requests_tunnels_names_and_refusals(tls_proxied):
    s = tls_proxied
    a = s.connect()
    a.feed(_absolute("http://c2.evil/", "c2.evil"))
    a.close()
    b = s.connect(("127.0.0.1", 50124))
    b.feed(b"CONNECT other.evil:443 HTTP/1.1\r\n\r\n")
    b.close()
    c = s.connect(("127.0.0.1", 50125))
    c.feed(b"\x00nope\r\n\r\n")
    c.close()
    summary = s.proxy.summary()
    assert summary["listen"] == net_system.PROXY_SERVER
    assert summary["connections"] == 3 and summary["requests"] == 1 and summary["tunnels"] == 1
    assert summary["refused"] == 1 and summary["names"] == ["c2.evil", "other.evil"]


def test_the_proxy_connection_itself_is_not_in_the_capture(proxied):
    s = proxied
    conn = s.connect()
    conn.feed(_absolute("http://c2.evil/", "c2.evil"))
    conn.close()
    report = s.report()
    assert [e["dest"] for e in report["events"] if e["type"] == "conn"] == [s.diverter.state()["names"]["c2.evil"]]


def test_a_stopped_diverter_ends_the_request_instead_of_raising(proxied):
    s = proxied
    s.diverter.stop()
    conn = s.connect()
    assert conn.feed(_absolute("http://late.evil/", "late.evil")).startswith(b"HTTP/1.1 502 ")
    assert conn.done


def test_the_proxy_port_is_not_one_the_fake_internet_listens_on_already():
    assert net_system.PROXY_PORT not in net_servers.PREBOUND_TCP
    assert net_servers.PROXY_PORT == net_system.PROXY_PORT


def test_the_names_of_the_diverter_and_the_proxy_agree_on_spelling(proxied):
    s = proxied
    conn = s.connect()
    conn.feed(_absolute("http://C2.Evil./", "C2.Evil."))
    conn.close()
    assert list(s.diverter.state()["names"]) == ["c2.evil"]
    assert isinstance(s.diverter, net_divert.GuestDiverter)


def test_a_keep_alive_connection_that_switches_names_keeps_only_its_open_inner_connection(proxied):
    """Final review I4: every name switch on one keep-alive connection closed the inner one before and kept it, with
    its turns, for as long as the connection lived."""
    s = proxied
    conn = s.connect()
    for n in range(30):
        name = "n%d.evil" % n
        assert conn.feed(_absolute("http://%s/" % name, name)) == net_servers.NO_TASK
    assert len(s.inner) == 30 and all(i.closed for i in s.inner[:-1])
    assert conn._inners == [s.inner[-1]]
    conn.close()
    assert s.inner[-1].closed


def test_the_names_the_proxy_remembers_are_bounded_and_the_rest_counted(proxied, monkeypatch):
    monkeypatch.setattr(net_servers, "MAX_PROXY_NAMES", 3)
    s = proxied
    for n in range(10):
        s.proxy._note("n%d.evil" % n)
        s.proxy._note("198.51.100.%d" % n)
    s.proxy._note("n0.evil")                       # a listed one is not counted again
    summary = s.proxy.summary()
    assert summary["names"] == ["n0.evil", "n1.evil", "n2.evil"]
    assert summary["addresses"] == ["198.51.100.0", "198.51.100.1", "198.51.100.2"]
    assert summary["more"] == 14
    assert len(s.proxy._names_seen) <= 2 * 3
