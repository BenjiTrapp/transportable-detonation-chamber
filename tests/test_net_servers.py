"""The HTTP and HTTPS servers of the fake internet (webui/net_servers.py).

Everything runs in memory: a connection object is fed the guest's bytes and gives back the server's, the capture is a
real ``CaptureWriter`` file read back with ``net_analyze.analyze_pcap``, and the TLS client is a real ``ssl.SSLObject``
that trusts only the session CA. What this does not show is the socket loop around it (Task 11).
"""

import json
import os
import ssl

import pytest

import net_analyze
import net_ca
import net_divert
import net_pcap
import net_servers
import net_system

GUEST = "192.168.64.4"
TS = 1700000000.0


class _Session:
    """A diverter, a CA, a capture and a recorder: what a session gives its servers."""

    def __init__(self, tmp_path, ca=None):
        self.diverter = net_divert.GuestDiverter(net_system.FakeSystemOps(), 7, shared=GUEST)
        self.diverter.start()
        self.events = []
        self.path = str(tmp_path / "capture.pcap")
        self.writer = net_pcap.CaptureWriter(self.path, GUEST)
        self.ctx = net_pcap.SessionContext(diverter=self.diverter, ca=ca, writer=self.writer,
                                           ops=net_system.FakeSystemOps(), recorder=self.events.append,
                                           guest_ip=GUEST)
        self.server = net_servers.HttpServer(self.ctx)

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


def _get(host, path="/", method="GET", body=b"", headers=()):
    lines = ["%s %s HTTP/1.1" % (method, path)]
    if host is not None:
        lines.append("Host: %s" % host)
    lines += list(headers)
    if body or method == "POST":
        lines.append("Content-Length: %d" % len(body))
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body


def _split(response):
    head, _sep, body = response.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split()[1])
    headers = {k.lower(): v.strip() for k, _s, v in (line.partition(":") for line in lines[1:])}
    return status, headers, body


def _ask(session, name, path="/", **kw):
    """A request to ``name`` at the address the diverter gave it, with its own Host header."""
    local = (session.address(name), 80)
    return session.server.handle(_get(name, path, **kw), local, (GUEST, 49200))


def _http_events(report):
    return [e for e in report["events"] if e["type"] == "http"]


def _conns(report):
    return [e for e in report["events"] if e["type"] == "conn"]


# --- the answers ---------------------------------------------------------------------------------------------------

def test_an_unknown_host_gets_an_empty_200_so_the_beacon_lives(session):
    assert _ask(session, "c2.evil", "/gate.php?id=1") == net_servers.NO_TASK
    assert net_servers.NO_TASK == b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"


def test_an_ip_lookup_service_gets_a_plausible_address(session):
    import ipaddress
    ip = _split(_ask(session, "api.ipify.org"))[2].decode("ascii")
    address = ipaddress.ip_address(ip)                  # no newline: a strict parser takes the body as it is
    assert address.is_global, address                   # not 198.18.x.x, not private: what a real lookup returns
    # Each service ends the address the way the real one does (measured against them in the review).
    for name, path, end in (("api.ipify.org", "/", ""), ("api64.ipify.org", "/", ""), ("ipinfo.io", "/ip", ""),
                            ("ifconfig.me", "/ip", ""), ("ident.me", "/", ""), ("ipecho.net", "/plain", ""),
                            ("icanhazip.com", "/", "\n"), ("ipv4.icanhazip.com", "/", "\n"),
                            ("checkip.amazonaws.com", "/", "\n")):
        status, headers, body = _split(_ask(session, name, path))
        assert status == 200 and headers["content-type"].startswith("text/plain")
        assert body == (ip + end).encode("ascii"), name
    status, _h, body = _split(_ask(session, "api.ipify.org", "/?format=json"))
    assert json.loads(body) == {"ip": str(address)}


def test_ifconfig_co_answers_a_country_where_a_country_is_asked_for(session):
    ip = _split(_ask(session, "api.ipify.org"))[2].decode("ascii")
    info = json.loads(_split(_ask(session, "ipinfo.io", "/json"))[2])
    api = json.loads(_split(_ask(session, "ip-api.com", "/json/"))[2])
    assert _split(_ask(session, "ifconfig.co"))[2] == (ip + "\n").encode()
    assert _split(_ask(session, "ifconfig.co", "/country-iso"))[2] == (info["country"] + "\n").encode()
    assert _split(_ask(session, "ifconfig.co", "/country"))[2] == (api["country"] + "\n").encode()
    assert _split(_ask(session, "ifconfig.co", "/city"))[2] == (api["city"] + "\n").encode()
    assert _split(_ask(session, "ifconfig.co", "/asn"))[2] == (api["as"].split()[0] + "\n").encode()
    co = json.loads(_split(_ask(session, "ifconfig.co", "/json"))[2])
    assert co["ip"] == ip and co["country_iso"] == info["country"] and co["country"] == api["country"]
    assert co["city"] == api["city"] and co["asn"] == api["as"].split()[0]


def test_a_geolocation_lookup_gets_a_consistent_country_for_that_address(session):
    ip = _split(_ask(session, "api.ipify.org"))[2].decode().strip()
    info = json.loads(_split(_ask(session, "ipinfo.io", "/json"))[2])
    api = json.loads(_split(_ask(session, "ip-api.com", "/json/"))[2])
    co = json.loads(_split(_ask(session, "ipapi.co", "/json/"))[2])
    assert info["ip"] == api["query"] == co["ip"] == ip
    assert api["status"] == "success"
    assert info["country"] == api["countryCode"] == co["country_code"]
    assert api["country"] == co["country_name"]
    assert info["loc"] == "%s,%s" % (api["lat"], api["lon"])
    assert _split(_ask(session, "ipinfo.io", "/country"))[2] == (info["country"] + "\n").encode()
    # another server of the same session answers with the same address
    other = net_servers.HttpServer(session.ctx)
    answer = other.handle(_get("api.ipify.org"), (session.address("api.ipify.org"), 80), (GUEST, 1))
    assert _split(answer)[2].decode().strip() == ip


def test_a_telegram_bot_api_call_gets_a_well_formed_ok_envelope(session):
    token = "123456789:AAH-abcdefghijklmnopqrstuvwxyz012345"
    me = json.loads(_split(_ask(session, "api.telegram.org", "/bot%s/getMe" % token))[2])
    assert me["ok"] is True and me["result"]["is_bot"] is True and me["result"]["id"] == 123456789
    body = b"chat_id=-1001234&text=hello"
    status, headers, raw = _split(_ask(session, "api.telegram.org", "/bot%s/sendMessage" % token, method="POST",
                                       body=body,
                                       headers=["Content-Type: application/x-www-form-urlencoded"]))
    sent = json.loads(raw)
    assert status == 200 and headers["content-type"] == "application/json"
    assert sent["ok"] is True
    assert sent["result"]["chat"]["id"] == -1001234 and sent["result"]["text"] == "hello"
    assert isinstance(sent["result"]["message_id"], int) and isinstance(sent["result"]["date"], int)
    updates = json.loads(_split(_ask(session, "api.telegram.org", "/bot%s/getUpdates" % token))[2])
    assert updates == {"ok": True, "result": []}


def test_a_discord_webhook_post_gets_204(session):
    response = _ask(session, "discord.com", "/api/webhooks/1111/tok-en", method="POST", body=b'{"content":"x"}',
                    headers=["Content-Type: application/json"])
    status, headers, body = _split(response)
    assert status == 204 and body == b""
    assert _split(_ask(session, "discordapp.com", "/api/webhooks/1111/tok-en", method="POST", body=b"{}"))[0] == 204


def test_hosts_match_on_label_boundaries_only(session):
    assert _ask(session, "evilipify.org") == net_servers.NO_TASK
    assert _ask(session, "notdiscord.com", "/api/webhooks/1/x", method="POST", body=b"{}") == net_servers.NO_TASK
    assert _split(_ask(session, "API.IPIFY.ORG."))[0] == 200


def test_a_head_request_gets_the_headers_without_the_body(session):
    status, headers, body = _split(_ask(session, "api.ipify.org", method="HEAD"))
    assert status == 200 and int(headers["content-length"]) > 0 and body == b""


# --- the name of a connection --------------------------------------------------------------------------------------

def test_the_name_comes_from_the_destination_address_not_from_the_host_header(session):
    c2 = session.address("c2.evil")
    session.address("api.ipify.org")
    # a request to c2.evil's address that claims to be for the IP-lookup service
    assert session.server.handle(_get("api.ipify.org"), (c2, 80), (GUEST, 49201)) == net_servers.NO_TASK


def test_on_the_shared_address_the_host_header_names_the_host(session):
    shared = session.diverter.shared
    status, _h, _b = _split(session.server.handle(_get("api.ipify.org:80"), (shared, 80), (GUEST, 49202)))
    assert status == 200


def test_a_request_with_no_host_header_still_resolves_a_name_by_address(session):
    address = session.address("api.ipify.org")
    request = b"GET / HTTP/1.0\r\n\r\n"
    status, _h, body = _split(session.server.handle(request, (address, 80), (GUEST, 49203)))
    assert status == 200 and body.strip()
    # neither a name for the address nor a Host header: the beacon still gets its empty 200
    assert session.server.handle(request, (session.diverter.shared, 80), (GUEST, 49204)) == net_servers.NO_TASK


# --- connections, input in pieces, the capture ---------------------------------------------------------------------

def test_a_request_split_across_feeds_is_answered_once_it_is_whole(session):
    conn = session.server.begin_exchange((session.address("c2.evil"), 80), (GUEST, 49205), ts=TS)
    request = _get("c2.evil", "/upload", method="POST", body=b"a" * 40)
    out = [conn.feed(request[i:i + 7]) for i in range(0, len(request), 7)]
    assert b"".join(out) == net_servers.NO_TASK and out[-1] == net_servers.NO_TASK
    conn.close()
    events = _http_events(session.report())
    assert len(events) == 1 and events[0]["body_bytes"] == 40 and events[0]["path"] == "/upload"


def test_a_chunked_request_body_is_read_to_its_last_chunk(session):
    conn = session.server.begin_exchange((session.address("c2.evil"), 80), (GUEST, 49206), ts=TS)
    head = b"POST /c HTTP/1.1\r\nHost: c2.evil\r\nTransfer-Encoding: chunked\r\n\r\n"
    assert conn.feed(head + b"5\r\nhello\r\n") == b""
    assert conn.feed(b"6\r\n world\r\n0\r\n\r\n") == net_servers.NO_TASK
    conn.close()
    [event] = _http_events(session.report())
    assert event["body_text"] == "hello world"


def test_two_pipelined_requests_in_one_feed_get_two_answers(session):
    conn = session.server.begin_exchange((session.address("c2.evil"), 80), (GUEST, 49207), ts=TS)
    assert conn.feed(_get("c2.evil", "/a") + _get("c2.evil", "/b")) == net_servers.NO_TASK * 2
    conn.close()


def test_keep_alive_is_one_connection_in_the_capture(session):
    conn = session.server.begin_exchange((session.address("c2.evil"), 80), (GUEST, 49208), ts=TS)
    assert conn.feed(_get("c2.evil", "/beacon?n=1")) == net_servers.NO_TASK
    assert conn.feed(_get("c2.evil", "/beacon?n=2")) == net_servers.NO_TASK
    conn.close()
    conn.close()                                        # a second close writes nothing more
    report = session.report()
    assert len(_conns(report)) == 1
    assert [e["query"] for e in _http_events(report)] == ["n=1", "n=2"]
    assert session.events == []                         # plaintext goes to the capture only


def test_a_connection_closed_mid_request_is_still_in_the_capture(session):
    conn = session.server.begin_exchange((session.address("c2.evil"), 80), (GUEST, 49209), ts=TS)
    assert conn.feed(b"POST /x HTTP/1.1\r\nHost: c2.evil\r\nContent-Length: 100\r\n\r\npartial") == b""
    conn.close()
    report = session.report()
    assert len(_conns(report)) == 1 and not report["errors"]
    [event] = _http_events(report)
    assert event["request_truncated"] is True and event["dest"] == "c2.evil"


def test_bytes_that_are_not_http_are_recorded_and_not_answered(session):
    conn = session.server.begin_exchange((session.address("c2.evil"), 80), (GUEST, 49210), ts=TS)
    assert conn.feed(b"\x00\x01binary beacon\xff" * 4) == b""
    assert conn.done
    conn.close()
    assert len(_conns(session.report())) == 1


def test_connection_close_is_honoured(session):
    conn = session.server.begin_exchange((session.address("c2.evil"), 80), (GUEST, 49211), ts=TS)
    assert conn.feed(_get("c2.evil", headers=["Connection: close"])) == net_servers.NO_TASK
    assert conn.done
    conn.close()


# --- TLS -----------------------------------------------------------------------------------------------------------

class _Client:
    """A TLS client in memory that trusts only ``ca.pem`` and checks the name."""

    def __init__(self, ca_pem, server_name, verify=True):
        context = ssl.create_default_context(cadata=ca_pem)
        if not verify:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        assert not verify or (context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname)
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

    def request(self, conn, data):
        self.tls.write(data)
        self.incoming.write(conn.feed(self.outgoing.read()))
        out = b""
        while True:
            try:
                out += self.tls.read(65536)
            except ssl.SSLWantReadError:
                return out


@pytest.fixture
def tls_session(tmp_path, ca):
    s = _Session(tmp_path, ca=ca)
    yield s
    s.writer.close()


def test_https_with_a_verifying_client_gets_no_task_and_shows_up_as_tls_and_recorded_http(tls_session):
    s = tls_session
    conn = s.server.begin_exchange((s.address("c2.evil"), 443), (GUEST, 49300), ts=TS)
    client = _Client(s.ctx.ca.pem, "c2.evil")
    client.handshake(conn)
    assert client.tls.getpeercert()["subjectAltName"] == (("DNS", "c2.evil"),)
    assert client.request(conn, _get("c2.evil", "/tasks?id=7")) == net_servers.NO_TASK
    conn.close()
    report = s.report()
    assert len(_conns(report)) == 1
    [tls] = [e for e in report["events"] if e["type"] == "tls"]
    assert tls["sni"] == "c2.evil" and tls["ja3"] and tls["ja4"]
    assert _http_events(report) == []                   # the decrypted HTTP is not in the capture
    [event] = s.events
    assert event["type"] == "http" and event["dest"] == "c2.evil" and event["path"] == "/tasks"
    assert event["tls"] is True and event["url"] == "https://c2.evil/tasks?id=7"
    assert event["status"] == 200 and event["port"] == 443


def test_https_keep_alive_records_each_request(tls_session):
    s = tls_session
    conn = s.server.begin_exchange((s.address("c2.evil"), 443), (GUEST, 49301), ts=TS)
    client = _Client(s.ctx.ca.pem, "c2.evil")
    client.handshake(conn)
    for n in (1, 2):
        assert client.request(conn, _get("c2.evil", "/b?n=%d" % n)) == net_servers.NO_TASK
    conn.close()
    assert len(_conns(s.report())) == 1
    assert [e["query"] for e in s.events if e["type"] == "http"] == ["n=1", "n=2"]


def test_https_to_an_ip_lookup_service_gets_the_canned_answer(tls_session):
    s = tls_session
    conn = s.server.begin_exchange((s.address("api.ipify.org"), 443), (GUEST, 49302), ts=TS)
    client = _Client(s.ctx.ca.pem, "api.ipify.org")
    client.handshake(conn)
    status, _h, body = _split(client.request(conn, _get("api.ipify.org", "/?format=json")))
    assert status == 200 and "ip" in json.loads(body)
    conn.close()


def test_on_the_shared_address_the_sni_picks_the_certificate(tls_session):
    s = tls_session
    conn = s.server.begin_exchange((s.diverter.shared, 443), (GUEST, 49303), ts=TS)
    client = _Client(s.ctx.ca.pem, "shared.example.org")
    client.handshake(conn)
    assert client.tls.getpeercert()["subjectAltName"] == (("DNS", "shared.example.org"),)
    conn.close()


def test_without_sni_or_a_name_the_certificate_is_for_the_address(tls_session):
    s = tls_session
    shared = s.diverter.shared
    conn = s.server.begin_exchange((shared, 443), (GUEST, 49304), ts=TS)
    client = _Client(s.ctx.ca.pem, shared)              # an IP literal: Python sends no SNI for it
    client.handshake(conn)
    assert client.tls.getpeercert()["subjectAltName"] == (("IP Address", shared),)
    conn.close()


def test_a_client_that_rejects_the_certificate_fails_cleanly_and_is_still_captured(tls_session, tmp_path):
    s = tls_session
    other = net_ca.SessionCA(net_system.FakeSystemOps(), state_path=str(tmp_path / "other.json"))
    conn = s.server.begin_exchange((s.address("pinned.example"), 443), (GUEST, 49305), ts=TS)
    client = _Client(other.pem, "pinned.example")
    with pytest.raises(ssl.SSLError):
        client.handshake(conn)
    conn.feed(client.outgoing.read())                   # the client's alert: nothing raises
    conn.close()
    report = s.report()
    assert len(_conns(report)) == 1
    [tls] = [e for e in report["events"] if e["type"] == "tls"]
    assert tls["sni"] == "pinned.example"
    assert s.events == []


def test_garbage_after_a_handshake_byte_closes_cleanly(tls_session):
    s = tls_session
    conn = s.server.begin_exchange((s.address("c2.evil"), 443), (GUEST, 49306), ts=TS)
    conn.feed(b"\x16\x03\x01\x00\x05garbagegarbage")
    assert conn.done
    assert conn.feed(b"more") == b""
    conn.close()
    assert len(_conns(s.report())) == 1


def test_no_key_material_is_left_on_disk(tls_session, monkeypatch, tmp_path):
    import tempfile
    made = []
    real = tempfile.mkdtemp

    def mkdtemp(*a, **kw):
        made.append(real(*a, **kw))
        return made[-1]

    monkeypatch.setattr(tempfile, "mkdtemp", mkdtemp)
    s = tls_session
    conn = s.server.begin_exchange((s.address("fresh-name.example"), 443), (GUEST, 49307), ts=TS)
    _Client(s.ctx.ca.pem, "fresh-name.example").handshake(conn)
    conn.close()
    assert made and not any(os.path.exists(d) for d in made)
    capture_dir = os.path.dirname(s.path)
    assert sorted(os.listdir(capture_dir)) == ["capture.pcap"]


def test_the_key_written_for_loading_is_encrypted(tls_session, monkeypatch):
    seen = []
    real = ssl.SSLContext.load_cert_chain

    def spy(self, certfile, keyfile=None, password=None):
        with open(keyfile) as f:
            seen.append((f.read(), password))
        return real(self, certfile, keyfile, password)

    monkeypatch.setattr(ssl.SSLContext, "load_cert_chain", spy)
    s = tls_session
    conn = s.server.begin_exchange((s.address("enc.example"), 443), (GUEST, 49308), ts=TS)
    _Client(s.ctx.ca.pem, "enc.example").handshake(conn)
    conn.close()
    [(key, password)] = seen
    assert "ENCRYPTED" in key and password


def test_a_plain_request_to_port_443_is_still_answered_as_http(tls_session):
    s = tls_session
    assert s.server.handle(_get("c2.evil"), (s.address("c2.evil"), 443), (GUEST, 49309)) == net_servers.NO_TASK


def _client_hello(name="c2.evil"):
    client = _Client(None, name, verify=False)
    try:
        client.tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return client.outgoing.read()


def test_a_client_hello_to_a_server_without_a_ca_is_recorded_and_closed_not_raised(session):
    assert session.ctx.ca is None
    conn = session.server.begin_exchange((session.address("c2.evil"), 443), (GUEST, 49310), ts=TS)
    assert conn.feed(_client_hello()) == b""
    assert conn.done and conn.error
    assert conn.feed(_get("c2.evil")) == b""            # what follows is not read as plaintext HTTP
    conn.close()
    report = session.report()
    assert len(_conns(report)) == 1
    assert [e["sni"] for e in report["events"] if e["type"] == "tls"] == ["c2.evil"]


def test_a_certificate_that_cannot_be_loaded_closes_the_connection_not_raises(tls_session, monkeypatch):
    def boom(self, *a, **kw):
        raise ssl.SSLError("boom")

    monkeypatch.setattr(ssl.SSLContext, "load_cert_chain", boom)
    s = tls_session
    conn = s.server.begin_exchange((s.address("c2.evil"), 443), (GUEST, 49311), ts=TS)
    assert conn.feed(_client_hello()) == b""
    assert conn.done and "boom" in conn.error
    assert conn.feed(_get("c2.evil")) == b""
    conn.close()
    assert len(_conns(s.report())) == 1


def test_the_answers_live_in_net_answers_and_are_named_by_net_servers_too():
    import net_answers
    assert net_servers.CREDIBLE is net_answers.CREDIBLE
    assert net_servers.credible_for("api.ipify.org") is net_answers.credible_for("API.ipify.org.")
