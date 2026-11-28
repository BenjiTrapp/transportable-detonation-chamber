"""The servers of the fake internet: HTTP and HTTPS, DNS over HTTPS and WebSocket (webui/net_servers.py), and SMTP,
IMAP, POP3 and FTP (webui/net_mail.py, named by net_servers too).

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
import net_session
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


# === Task 8: mail, FTP, DNS over HTTPS, WebSocket ==================================================================

import base64
import hashlib

import dpkt

import net_mail_ftp


class _Mail(_Session):
    """A session with a files directory, as the runner gives it for uploads."""

    def __init__(self, tmp_path, ca=None):
        super().__init__(tmp_path, ca=ca)
        self.files = tmp_path / "files"
        self.files.mkdir()
        self.ctx.files_dir = str(self.files)

    def kept(self):
        return sorted(p.name for p in self.files.iterdir())


@pytest.fixture
def mail(tmp_path, ca):
    s = _Mail(tmp_path, ca=ca)
    yield s
    s.writer.close()


@pytest.fixture
def plain_mail(tmp_path):
    s = _Mail(tmp_path)
    yield s
    s.writer.close()


def _b64(text):
    return base64.b64encode(text.encode()) + b"\r\n"


def _of(report, kind):
    return [e for e in report["events"] if e["type"] == kind]


def _talk(conn, *lines):
    """Each line fed on its own; the answers joined."""
    return b"".join(conn.feed(line) for line in lines)


class _TlsPeer(_Client):
    """A TLS client that also reads what the server sends without being asked (a banner after the handshake)."""

    def pump(self, conn):
        data = self.outgoing.read()
        if data:
            self.incoming.write(conn.feed(data))
        out = b""
        while True:
            try:
                chunk = self.tls.read(65536)
            except ssl.SSLWantReadError:
                return out
            except ssl.SSLZeroReturnError:
                chunk = b""
            if not chunk:
                self.ended = True               # the server's close_notify
                return out
            out += chunk

    ended = False

    def say(self, conn, data):
        self.tls.write(data)
        return self.pump(conn)


MESSAGE = (b"From: bot@evil\r\nTo: drop@evil\r\nSubject: passwords\r\nMIME-Version: 1.0\r\n"
           b"Content-Type: multipart/mixed; boundary=XX\r\n\r\n--XX\r\nContent-Type: text/plain\r\n\r\nhello\r\n"
           b".a line that starts with a dot\r\n--XX\r\nContent-Type: application/zip\r\n"
           b"Content-Disposition: attachment; filename=\"loot.zip\"\r\n\r\nUEsDBA==\r\n--XX--\r\n")


def _stuffed(message):
    return b"".join(b"." + line if line.startswith(b".") else line for line in message.splitlines(True))


# --- SMTP ----------------------------------------------------------------------------------------------------------

def test_a_login_to_the_smtp_server_is_accepted_and_the_credentials_are_recorded(mail):
    server = net_servers.SmtpServer(mail.ctx)
    conn = server.begin_exchange((mail.address("smtp.evil"), 587), (GUEST, 49400), ts=TS)
    assert conn.greeting.startswith(b"220 ") and conn.greeting.endswith(b"\r\n")
    ehlo = conn.feed(b"EHLO DESKTOP-1\r\n")
    lines = ehlo.split(b"\r\n")[:-1]
    assert all(line.startswith(b"250-") for line in lines[:-1]) and lines[-1].startswith(b"250 ")
    caps = {line[4:].split()[0] for line in lines[1:]}
    assert {b"AUTH", b"STARTTLS", b"8BITMIME", b"SIZE"} <= caps
    assert b"PLAIN" in ehlo and b"LOGIN" in ehlo
    assert conn.feed(b"AUTH LOGIN\r\n") == b"334 VXNlcm5hbWU6\r\n"
    assert conn.feed(_b64("bot@evil")) == b"334 UGFzc3dvcmQ6\r\n"
    assert conn.feed(_b64("hunter2")).startswith(b"235 ")
    assert conn.feed(b"MAIL FROM:<bot@evil>\r\n").startswith(b"250 ")
    assert conn.feed(b"RCPT TO:<drop@evil>\r\n").startswith(b"250 ")
    assert conn.feed(b"DATA\r\n").startswith(b"354 ")
    assert conn.feed(_stuffed(MESSAGE)) == b""
    assert conn.feed(b".\r\n").startswith(b"250 ")
    assert conn.feed(b"QUIT\r\n").startswith(b"221 ") and conn.done
    conn.close()
    # the message is kept whole, as the client meant it (dots unstuffed), under its hash, and never opened
    digest = hashlib.sha256(MESSAGE).hexdigest()
    assert mail.kept() == [digest + ".bin"]
    assert (mail.files / (digest + ".bin")).read_bytes() == MESSAGE
    report = mail.report()
    assert not report["errors"]
    [event] = _of(report, "smtp")
    # analyze_pcap gives the report masked; the password was read (the recorder's events carry it as a Secret)
    assert event["user"] == "bot@evil" and event["password_captured"] is True and event["auth_ok"] is True
    assert event["mail_from"] == "bot@evil" and event["rcpt_to"] == ["drop@evil"]
    assert event["subject"] == "passwords" and event["attachments"] == ["loot.zip"] and event["data_complete"]
    assert event["password"] == "***" and net_mail_ftp.masked(event)["password"] == "***"
    assert mail.events == []                            # plaintext: the capture has it
    summary = net_servers.uploads(mail.ctx)
    assert summary["kept"] == 1 and summary["files"][0]["sha256"] == digest
    assert summary["files"][0]["size"] == len(MESSAGE) and summary["files"][0]["protocol"] == "smtp"


def test_smtp_commands_split_across_feeds_and_pipelined_are_answered_in_order(plain_mail):
    server = net_servers.SmtpServer(plain_mail.ctx)
    conn = server.begin_exchange((plain_mail.address("smtp.evil"), 25), (GUEST, 49401), ts=TS)
    plain = base64.b64encode(b"\x00bot\x00pw").decode()
    script = ("EHLO x\r\nAUTH PLAIN %s\r\nMAIL FROM:<a@b>\r\nRCPT TO:<c@d>\r\nDATA\r\n" % plain).encode()
    out = b"".join(conn.feed(script[i:i + 3]) for i in range(0, len(script), 3))
    codes = [line[:3] for line in out.split(b"\r\n") if line[:3].isdigit() and line[3:4] == b" "]
    assert codes == [b"250", b"235", b"250", b"250", b"354"]
    assert b"STARTTLS" not in out                       # no CA, no TLS to offer
    assert conn.feed(b"Subject: x\r\n\r\nbody\r\n.\r\nQUIT\r\n").split(b"\r\n")[:2][0].startswith(b"250 ")
    assert conn.done
    conn.close()
    [event] = _of(plain_mail.report(), "smtp")
    assert event["user"] == "bot" and event["password_captured"] and event["subject"] == "x"


def test_smtp_refuses_what_it_does_not_know_and_a_line_too_long_without_growing(plain_mail):
    server = net_servers.SmtpServer(plain_mail.ctx)
    conn = server.begin_exchange((plain_mail.address("smtp.evil"), 25), (GUEST, 49402), ts=TS)
    assert conn.feed(b"XYZZY\r\n").startswith(b"500 ")
    assert conn.feed(b"RCPT TO:<a@b>\r\n").startswith(b"503 ")
    assert conn.feed(b"AUTH CRAM-MD5\r\n").startswith(b"504 ")
    assert conn.feed(b"STARTTLS\r\n").startswith(b"454 ")
    for _ in range(64):
        assert conn.feed(b"A" * 65536) == b""
    assert len(conn._buffer) <= net_servers.MAX_LINE
    assert conn.feed(b"\r\nNOOP\r\n") == b"500 5.5.0 Line too long\r\n250 2.0.0 Ok\r\n"
    assert conn.feed(b"\x00\xff\r\n").startswith(b"500 ")
    conn.close()
    assert not plain_mail.report()["errors"]


def test_smtp_closed_in_the_middle_of_data_keeps_no_file_and_reads_back(plain_mail):
    server = net_servers.SmtpServer(plain_mail.ctx)
    conn = server.begin_exchange((plain_mail.address("smtp.evil"), 25), (GUEST, 49403), ts=TS)
    _talk(conn, b"HELO x\r\n", b"MAIL FROM:<a@b>\r\n", b"RCPT TO:<c@d>\r\n", b"DATA\r\n", b"Subject: half\r\n\r\nhal")
    conn.close()
    assert plain_mail.kept() == []                      # a message without its end is not a message
    report = plain_mail.report()
    assert not report["errors"]
    [event] = _of(report, "smtp")
    assert event["data_complete"] is False and event["subject"] == "half"
    assert net_servers.uploads(plain_mail.ctx)["incomplete"] == 1


def test_smtp_after_starttls_is_decrypted_and_recorded_not_written(mail):
    server = net_servers.SmtpServer(mail.ctx)
    conn = server.begin_exchange((mail.address("smtp.evil"), 587), (GUEST, 49404), ts=TS)
    assert b"STARTTLS" in conn.feed(b"EHLO x\r\n")
    assert conn.feed(b"STARTTLS\r\n").startswith(b"220 ")
    client = _TlsPeer(mail.ctx.ca.pem, "smtp.evil")
    client.handshake(conn)
    ehlo = client.say(conn, b"EHLO x\r\n")
    assert b"AUTH" in ehlo and b"STARTTLS" not in ehlo
    plain = base64.b64encode(b"\x00tls-user\x00tls-pass").decode()
    assert client.say(conn, ("AUTH PLAIN %s\r\n" % plain).encode()).startswith(b"235 ")
    assert client.say(conn, b"QUIT\r\n").startswith(b"221 ")
    conn.close()
    report = mail.report()
    [wire] = _of(report, "smtp")
    assert wire["starttls"] is True and wire["encrypted"] is True and not wire["password_captured"]
    [event] = mail.events
    assert event["type"] == "smtp" and event["tls"] is True
    assert event["user"] == "tls-user" and event["password"] == "tls-pass" and event["port"] == 587


def test_smtps_on_465_greets_after_the_handshake_inside_tls(mail):
    server = net_servers.SmtpServer(mail.ctx)
    conn = server.begin_exchange((mail.address("smtp.evil"), 465), (GUEST, 49405), ts=TS)
    assert conn.greeting == b""
    client = _TlsPeer(mail.ctx.ca.pem, "smtp.evil")
    client.handshake(conn)
    assert client.pump(conn).startswith(b"220 ")
    assert client.say(conn, b"EHLO x\r\n").startswith(b"250")
    conn.close()
    [event] = mail.events
    assert event["type"] == "smtp" and event["tls"] is True and event["port"] == 465


def test_a_failed_starttls_ends_the_connection_without_raising(mail, monkeypatch):
    def boom(self, *a, **kw):
        raise ssl.SSLError("boom")

    monkeypatch.setattr(ssl.SSLContext, "load_cert_chain", boom)
    server = net_servers.SmtpServer(mail.ctx)
    conn = server.begin_exchange((mail.address("smtp.evil"), 25), (GUEST, 49406), ts=TS)
    conn.feed(b"EHLO x\r\n")
    assert conn.feed(b"STARTTLS\r\n").startswith(b"454 ")
    assert conn.done and "boom" in conn.error
    assert conn.feed(b"MAIL FROM:<a@b>\r\n") == b""
    conn.close()
    assert not mail.report()["errors"]


# --- FTP -----------------------------------------------------------------------------------------------------------

def _pasv_port(reply):
    numbers = reply.split(b"(")[1].split(b")")[0].split(b",")
    return int(numbers[4]) * 256 + int(numbers[5])


def test_an_ftp_stor_is_accepted_and_the_file_is_kept(plain_mail):
    s = plain_mail
    server = net_servers.FtpServer(s.ctx)
    ip = s.address("ftp.evil")
    conn = server.begin_exchange((ip, 21), (GUEST, 49500), ts=TS)
    assert conn.greeting.startswith(b"220 ")
    assert conn.feed(b"USER stealer\r\n").startswith(b"331 ")
    assert conn.feed(b"PASS s3cret\r\n").startswith(b"230 ")
    assert conn.feed(b"SYST\r\n").startswith(b"215 ")
    assert conn.feed(b"PWD\r\n") == b'257 "/" is the current directory\r\n'
    assert conn.feed(b"TYPE I\r\n").startswith(b"200 ")
    reply = conn.feed(b"PASV\r\n")
    assert reply.startswith(b"227 ") and b"(%s," % ip.replace(".", ",").encode() in reply
    port = _pasv_port(reply)
    [endpoint] = server.data_endpoints()
    assert (endpoint.mode, endpoint.local_ip, endpoint.local_port) == ("passive", ip, port)
    data = server.accept_data((ip, port), (GUEST, 49501), ts=TS + 1)
    assert data is not None and server.data_endpoints() == []
    assert conn.feed(b"STOR loot.zip\r\n").startswith(b"150 ")
    payload = b"PK\x03\x04" + bytes(range(256)) * 40
    assert data.feed(payload[:1000]) == b"" and data.feed(payload[1000:]) == b""
    assert conn.drain() == b""                          # the transfer has not ended
    data.close()
    assert conn.drain().startswith(b"226 ")
    assert conn.feed(b"QUIT\r\n").startswith(b"221 ") and conn.done
    conn.close()
    digest = hashlib.sha256(payload).hexdigest()
    assert s.kept() == [digest + ".bin"] and (s.files / (digest + ".bin")).read_bytes() == payload
    report = s.report()
    assert not report["errors"]
    [event] = _of(report, "ftp")
    assert event["user"] == "stealer" and event["password_captured"] is True and event["auth_ok"] is True
    assert event["uploaded"] == ["loot.zip"] and "PASS ***" in event["commands"]
    conns = _conns(report)
    assert sorted(c["port"] for c in conns) == sorted([21, port])
    [carried] = [c for c in conns if c["port"] == port]
    assert carried["client_bytes"] == len(payload)
    [kept] = net_servers.uploads(s.ctx)["files"]
    assert kept["name"] == "loot.zip" and kept["protocol"] == "ftp" and kept["kept"] is True


def test_ftp_lists_an_empty_directory_and_has_no_file_to_give(plain_mail):
    s = plain_mail
    server = net_servers.FtpServer(s.ctx)
    ip = s.address("ftp.evil")
    conn = server.begin_exchange((ip, 21), (GUEST, 49502), ts=TS)
    _talk(conn, b"USER anonymous\r\n", b"PASS a@b\r\n")
    reply = conn.feed(b"EPSV\r\n")
    assert reply.startswith(b"229 ") and b"(|||" in reply
    port = int(reply.split(b"|||")[1].split(b"|")[0])
    data = server.accept_data((ip, port), (GUEST, 49503), ts=TS)
    assert conn.feed(b"LIST\r\n").startswith(b"150 ")
    assert data.done and data.drain() == b""            # nothing to list: the runner closes it
    data.close()
    assert conn.drain().startswith(b"226 ")
    assert conn.feed(b"RETR stage2.exe\r\n").startswith(b"550 ")
    assert conn.feed(b"STOR x\r\n").startswith(b"425 ")    # no data connection was asked for
    assert conn.feed(b"BOGUS\r\n").startswith(b"500 ")
    conn.close()
    assert server.accept_data((ip, 1), (GUEST, 1)) is None
    assert not s.report()["errors"]
    assert s.kept() == []


def test_ftp_in_active_mode_names_the_guest_port_to_dial_and_refuses_another_host(plain_mail):
    s = plain_mail
    server = net_servers.FtpServer(s.ctx)
    ip = s.address("ftp.evil")
    conn = server.begin_exchange((ip, 21), (GUEST, 49504), ts=TS)
    _talk(conn, b"USER u\r\n", b"PASS p\r\n")
    assert conn.feed(b"PORT 10,9,9,9,4,1\r\n").startswith(b"500 ")      # an FTP bounce is not dialled
    assert server.data_endpoints() == []
    assert conn.feed(b"PORT %s,195,81\r\n" % GUEST.replace(".", ",").encode()).startswith(b"200 ")
    [endpoint] = server.data_endpoints()
    assert (endpoint.mode, endpoint.peer_ip, endpoint.peer_port, endpoint.local_ip) == ("active", GUEST, 50001, ip)
    assert conn.feed(b"STOR a.txt\r\n").startswith(b"150 ")
    data = server.connect_data(endpoint, (ip, 20), ts=TS)
    data.feed(b"active upload")
    data.close()
    assert conn.drain().startswith(b"226 ")
    assert conn.feed(b"EPRT |1|%s|50002|\r\n" % GUEST.encode()).startswith(b"200 ")
    conn.close()
    assert server.data_endpoints() == []                # a closed control connection takes its endpoints along
    assert s.kept() == [hashlib.sha256(b"active upload").hexdigest() + ".bin"]
    report = s.report()
    assert not report["errors"]
    # the data connection is written as it was opened: our address dialling the guest's port, not the guest
    # dialling port 20
    [data_conn] = [c for c in _conns(report) if c["port"] != 21]
    assert (data_conn["src"], data_conn["sport"], data_conn["dest"], data_conn["port"]) == (ip, 20, GUEST, 50001)
    assert data_conn["server_bytes"] == len(b"active upload") and not data_conn["client_guessed"]


def test_without_a_files_dir_nothing_is_written_but_the_upload_is_hashed(tmp_path):
    s = _Session(tmp_path)
    server = net_servers.FtpServer(s.ctx)
    ip = s.address("ftp.evil")
    conn = server.begin_exchange((ip, 21), (GUEST, 49505), ts=TS)
    port = _pasv_port(_talk(conn, b"USER u\r\n", b"PASS p\r\n", b"PASV\r\n").split(b"\r\n")[2])
    data = server.accept_data((ip, port), (GUEST, 49506))
    conn.feed(b"STOR x.bin\r\n")
    data.feed(b"secret data")
    data.close()
    conn.close()
    s.writer.close()
    assert sorted(os.listdir(tmp_path)) == ["capture.pcap"]
    summary = net_servers.uploads(s.ctx)
    assert summary["kept"] == 0 and summary["files"][0]["sha256"] == hashlib.sha256(b"secret data").hexdigest()
    assert summary["files"][0]["kept"] is False


def test_an_upload_over_the_file_cap_is_not_kept_and_counted(plain_mail, monkeypatch):
    import net_mail
    monkeypatch.setattr(net_mail, "MAX_FILE_BYTES", 100)
    s = plain_mail
    server = net_servers.FtpServer(s.ctx)
    ip = s.address("ftp.evil")
    conn = server.begin_exchange((ip, 21), (GUEST, 49507), ts=TS)
    port = _pasv_port(_talk(conn, b"USER u\r\n", b"PASS p\r\n", b"PASV\r\n").split(b"\r\n")[2])
    data = server.accept_data((ip, port), (GUEST, 49508))
    conn.feed(b"STOR big\r\n")
    for _ in range(10):
        data.feed(b"x" * 50)
    data.close()
    conn.close()
    assert s.kept() == []
    summary = net_servers.uploads(s.ctx)
    assert summary["too_large"] == 1 and summary["files"][0]["size"] == 500
    assert summary["files"][0]["sha256"] == hashlib.sha256(b"x" * 500).hexdigest()


def test_the_uploads_of_a_session_stop_at_the_session_cap(plain_mail, monkeypatch):
    import net_mail
    monkeypatch.setattr(net_mail, "MAX_FILES_BYTES", 160)     # two messages of 76 bytes
    s = plain_mail
    server = net_servers.SmtpServer(s.ctx)
    for n in range(3):
        conn = server.begin_exchange((s.address("smtp.evil"), 25), (GUEST, 49510 + n), ts=TS)
        _talk(conn, b"HELO x\r\n", b"MAIL FROM:<a@b>\r\n", b"RCPT TO:<c@d>\r\n", b"DATA\r\n",
              b"Subject: %d\r\n\r\n" % n + b"y" * 60 + b"\r\n.\r\n")
        conn.close()
    summary = net_servers.uploads(s.ctx)
    assert summary["kept"] == 2 and summary["over_budget"] == 1 and len(s.kept()) == 2
    assert not [p for p in s.files.iterdir() if not p.name.endswith(".bin")]     # no half-written file is left


# --- IMAP and POP3 ---------------------------------------------------------------------------------------------------

def test_an_imap_login_gets_ok_and_an_empty_inbox(mail):
    server = net_servers.ImapServer(mail.ctx)
    conn = server.begin_exchange((mail.address("imap.evil"), 143), (GUEST, 49600), ts=TS)
    assert conn.greeting.startswith(b"* OK ")
    caps = conn.feed(b"a1 CAPABILITY\r\n")
    assert caps.startswith(b"* CAPABILITY IMAP4rev1") and b"STARTTLS" in caps and b"AUTH=PLAIN" in caps
    assert caps.endswith(b"a1 OK CAPABILITY completed\r\n")
    assert conn.feed(b'a2 LOGIN "bot@evil" "pa ss"\r\n').startswith(b"a2 OK")
    select = conn.feed(b"a3 SELECT INBOX\r\n")
    assert b"* 0 EXISTS\r\n" in select and b"* 0 RECENT\r\n" in select
    assert select.split(b"\r\n")[-2].startswith(b"a3 OK [READ-WRITE]")
    assert conn.feed(b"a4 UID SEARCH ALL\r\n") == b"* SEARCH\r\na4 OK SEARCH completed\r\n"
    assert conn.feed(b"a5 FROB\r\n").startswith(b"a5 BAD")
    assert conn.feed(b"a6 LOGIN {3}\r\n") == b"+ Ready for literal data\r\n"
    assert conn.feed(b"bot {2}\r\n") == b"+ Ready for literal data\r\n"
    assert conn.feed(b"pw\r\n").startswith(b"a6 OK")
    logout = conn.feed(b"a7 LOGOUT\r\n")
    assert logout.startswith(b"* BYE") and logout.endswith(b"a7 OK LOGOUT completed\r\n") and conn.done
    conn.close()
    report = mail.report()
    assert not report["errors"]
    [c] = _conns(report)
    assert c["port"] == 143 and c["client_bytes"] > 0 and c["server_bytes"] > 0


def test_an_imap_append_is_kept_as_an_upload(plain_mail):
    server = net_servers.ImapServer(plain_mail.ctx)
    conn = server.begin_exchange((plain_mail.address("imap.evil"), 143), (GUEST, 49601), ts=TS)
    conn.feed(b"a1 LOGIN u p\r\n")
    message = b"Subject: exfil\r\n\r\ndata\r\n"
    assert conn.feed(b"a2 APPEND Drafts (\\Seen) {%d}\r\n" % len(message)) == b"+ Ready for literal data\r\n"
    assert conn.feed(message + b"\r\n").startswith(b"a2 OK")
    conn.close()
    assert plain_mail.kept() == [hashlib.sha256(message).hexdigest() + ".bin"]


def test_imaps_on_993_greets_inside_tls(mail):
    server = net_servers.ImapServer(mail.ctx)
    conn = server.begin_exchange((mail.address("imap.evil"), 993), (GUEST, 49602), ts=TS)
    assert conn.greeting == b""
    client = _TlsPeer(mail.ctx.ca.pem, "imap.evil")
    client.handshake(conn)
    assert client.pump(conn).startswith(b"* OK")
    assert client.say(conn, b"a LOGIN u p\r\n").startswith(b"a OK")
    conn.close()
    assert len(_conns(mail.report())) == 1


def test_a_pop3_session_ends_without_mail(mail):
    server = net_servers.Pop3Server(mail.ctx)
    conn = server.begin_exchange((mail.address("pop.evil"), 110), (GUEST, 49700), ts=TS)
    assert conn.greeting.startswith(b"+OK")
    assert b"STLS\r\n" in conn.feed(b"CAPA\r\n")
    assert conn.feed(b"USER bot\r\n").startswith(b"+OK")
    assert conn.feed(b"PASS pw\r\n").startswith(b"+OK")
    assert conn.feed(b"STAT\r\n") == b"+OK 0 0\r\n"
    assert conn.feed(b"LIST\r\n") == b"+OK 0 messages\r\n.\r\n"
    assert conn.feed(b"UIDL\r\n") == b"+OK\r\n.\r\n"
    assert conn.feed(b"RETR 1\r\n").startswith(b"-ERR")
    assert conn.feed(b"XTND\r\n").startswith(b"-ERR")
    assert conn.feed(b"QUIT\r\n").startswith(b"+OK") and conn.done
    conn.close()
    report = mail.report()
    assert not report["errors"] and len(_conns(report)) == 1


def test_pop3_auth_plain_and_stls(mail):
    server = net_servers.Pop3Server(mail.ctx)
    conn = server.begin_exchange((mail.address("pop.evil"), 110), (GUEST, 49701), ts=TS)
    assert conn.feed(b"AUTH PLAIN\r\n") == b"+ \r\n"
    assert conn.feed(base64.b64encode(b"\x00u\x00p") + b"\r\n").startswith(b"+OK")
    assert conn.feed(b"STLS\r\n").startswith(b"+OK")
    client = _TlsPeer(mail.ctx.ca.pem, "pop.evil")
    client.handshake(conn)
    assert client.say(conn, b"STAT\r\n") == b"+OK 0 0\r\n"
    conn.close()
    assert not mail.report()["errors"]


@pytest.mark.parametrize("kind,port", [("SmtpServer", 25), ("FtpServer", 21), ("ImapServer", 143),
                                       ("Pop3Server", 110)])
def test_nothing_a_guest_sends_raises_and_a_close_mid_command_reads_back(plain_mail, kind, port):
    server = getattr(net_servers, kind)(plain_mail.ctx)
    conn = server.begin_exchange((plain_mail.address("x.evil"), port), (GUEST, 49800), ts=TS)
    for junk in (b"\r\n", b"\x00" * 9000, b"\xff\xfe\r\n", b"AUTH PLAIN\r\n", b"!!!\r\n", b"PORT 1,2\r\n",
                 b"a {5}\r\nab", b"EPRT ||||\r\n", b"DATA\r\n", b"a {99999999}\r\n", b"\x16\x03\x01\x00\x05hello",
                 b"USER"):
        conn.feed(junk)
    conn.close()
    conn.close()
    assert not plain_mail.report()["errors"]


def test_handle_is_one_connection_for_each_server(plain_mail):
    for kind, port, request in (("SmtpServer", 25, b"QUIT\r\n"), ("FtpServer", 21, b"QUIT\r\n"),
                                ("ImapServer", 143, b"a LOGOUT\r\n"), ("Pop3Server", 110, b"QUIT\r\n")):
        server = getattr(net_servers, kind)(plain_mail.ctx)
        assert server.handle(request, (plain_mail.address("h.evil"), port), (GUEST, 49900))
    assert len(_conns(plain_mail.report())) == 4


# --- DNS over HTTPS ------------------------------------------------------------------------------------------------

def _dns_query(name, qid=0x4242):
    msg = dpkt.dns.DNS(id=qid, qr=dpkt.dns.DNS_Q, opcode=dpkt.dns.DNS_QUERY, rd=1)
    msg.qd = [dpkt.dns.DNS.Q(name=name, type=dpkt.dns.DNS_A, cls=dpkt.dns.DNS_IN)]
    return bytes(msg)


def _a_records(reply):
    import socket
    return [socket.inet_ntoa(rr.rdata) for rr in dpkt.dns.DNS(reply).an if rr.type == dpkt.dns.DNS_A]


def test_a_doh_query_is_answered_with_the_address_the_diverter_gave_the_name(session):
    import net_resolve
    dns = net_resolve.DnsServer(session.ctx)
    server = net_servers.HttpServer(session.ctx, dns=dns)
    local = (session.address("dns.google"), 443)
    wanted = session.address("c2.evil")
    # RFC 8484 GET: base64url without padding
    encoded = base64.urlsafe_b64encode(_dns_query("c2.evil")).rstrip(b"=").decode()
    status, headers, body = _split(server.handle(_get("dns.google", "/dns-query?dns=" + encoded), local,
                                                 (GUEST, 50100)))
    assert status == 200 and headers["content-type"] == "application/dns-message"
    assert _a_records(body) == [wanted] and dpkt.dns.DNS(body).id == 0x4242
    # RFC 8484 POST
    status, headers, body = _split(server.handle(
        _get("dns.google", "/dns-query", method="POST", body=_dns_query("C2.evil", 7),
             headers=["Content-Type: application/dns-message", "Accept: application/dns-message"]),
        local, (GUEST, 50101)))
    assert status == 200 and _a_records(body) == [wanted]
    # the JSON API
    status, headers, body = _split(server.handle(_get("dns.google", "/resolve?name=c2.evil&type=A"), local,
                                                 (GUEST, 50102)))
    answer = json.loads(body)
    assert status == 200 and answer["Status"] == 0
    assert [a["data"] for a in answer["Answer"]] == [wanted] and answer["Answer"][0]["type"] == 1
    cf = (session.address("cloudflare-dns.com"), 443)
    status, headers, body = _split(server.handle(
        _get("cloudflare-dns.com", "/dns-query?name=c2.evil", headers=["Accept: application/dns-json"]),
        cf, (GUEST, 50103)))
    assert status == 200 and headers["content-type"] == "application/dns-json"
    assert json.loads(body)["Answer"][0]["data"] == wanted
    # what is not a DNS query is refused as the real services do
    assert _split(server.handle(_get("dns.google", "/dns-query?dns=!!"), local, (GUEST, 50104)))[0] == 400
    # the same logic as the DNS server, and its summary counts them; no datagram is invented
    assert dns.summary()["queries"] == {"A": 4}
    assert [e["query"] for e in session.events] == ["c2.evil"] * 4
    assert all(e["type"] == "dns" and e["doh"] is True and e["answers"] == [wanted] for e in session.events)
    report = session.report()
    assert _of(report, "dns") == [] and _of(report, "udp") == []
    assert len(_http_events(report)) == 5


def test_a_doh_query_for_a_passthrough_name_gets_servfail(tmp_path):
    s = _Session(tmp_path)
    s.ctx.passthrough.append("mine.example")
    server = net_servers.DohServer(s.ctx)
    encoded = base64.urlsafe_b64encode(_dns_query("mine.example")).rstrip(b"=").decode()
    status, _h, body = _split(server.handle(_get("doh.example", "/dns-query?dns=" + encoded),
                                            (s.address("doh.example"), 443), (GUEST, 50105)))
    assert status == 200 and dpkt.dns.DNS(body).rcode == dpkt.dns.DNS_RCODE_SERVFAIL
    s.writer.close()


def test_a_known_doh_host_only_answers_doh_on_its_doh_paths(session):
    assert _ask(session, "dns.google", "/") == net_servers.NO_TASK
    assert _ask(session, "c2.evil", "/resolve?name=x") == net_servers.NO_TASK


def test_doh_over_tls_is_recorded_as_a_dns_event_and_the_https_as_http(tls_session):
    s = tls_session
    conn = s.server.begin_exchange((s.address("cloudflare-dns.com"), 443), (GUEST, 50106), ts=TS)
    client = _Client(s.ctx.ca.pem, "cloudflare-dns.com")
    client.handshake(conn)
    encoded = base64.urlsafe_b64encode(_dns_query("c2.evil")).rstrip(b"=").decode()
    _status, _h, body = _split(client.request(conn, _get("cloudflare-dns.com", "/dns-query?dns=" + encoded)))
    assert _a_records(body) == [s.address("c2.evil")]
    conn.close()
    assert [e["type"] for e in s.events] == ["dns", "http"]
    assert s.events[0]["tls"] is True and s.events[0]["port"] == 443


# --- WebSocket -----------------------------------------------------------------------------------------------------

def _frame(opcode, payload, mask=b"\x01\x02\x03\x04"):
    head = bytes([0x80 | opcode])
    size = len(payload)
    if size < 126:
        head += bytes([0x80 | size])
    elif size < 65536:
        head += bytes([0x80 | 126]) + size.to_bytes(2, "big")
    else:
        head += bytes([0x80 | 127]) + size.to_bytes(8, "big")
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return head + mask + masked


UPGRADE = ["Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
           "Sec-WebSocket-Version: 13"]


def test_a_websocket_upgrade_is_accepted_and_frames_are_recorded(session):
    conn = session.server.begin_exchange((session.address("ws.evil"), 80), (GUEST, 50200), ts=TS)
    status, headers, rest = _split(conn.feed(_get("ws.evil", "/socket", headers=UPGRADE)))
    assert status == 101 and rest == b""
    assert headers["sec-websocket-accept"] == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="       # RFC 6455's own example
    assert headers["upgrade"].lower() == "websocket" and headers["connection"].lower() == "upgrade"
    hello = _frame(1, b'{"hello":"bot"}')
    assert conn.feed(hello[:3]) == b"" and conn.feed(hello[3:]) == b""
    assert conn.feed(_frame(2, b"\x00" * 70000)) == b""
    assert conn.feed(_frame(9, b"beat")) == b"\x8a\x04beat"                        # ping -> pong, unmasked
    assert conn.feed(_frame(8, b"\x03\xe8bye")) == b"\x88\x02\x03\xe8" and conn.done
    conn.close()
    report = session.report()
    assert not report["errors"]
    [ws] = _of(report, "websocket")
    texts = [m["text"] for m in ws["messages"] if m["direction"] == "c"]
    assert texts[0] == '{"hello":"bot"}' and len(ws["messages"]) == 2
    assert session.events == []


def test_a_websocket_upgrade_without_a_key_is_not_an_upgrade(session):
    status, _h, _b = _split(_ask(session, "ws.evil", "/socket", headers=UPGRADE[:2]))
    assert status == 200


def test_a_websocket_over_tls_is_recorded(tls_session):
    s = tls_session
    conn = s.server.begin_exchange((s.address("ws.evil"), 443), (GUEST, 50201), ts=TS)
    client = _TlsPeer(s.ctx.ca.pem, "ws.evil")
    client.handshake(conn)
    assert _split(client.say(conn, _get("ws.evil", "/s", headers=UPGRADE + ["Sec-WebSocket-Protocol: chat, x"])))[
        1]["sec-websocket-protocol"] == "chat"
    client.say(conn, _frame(1, b"tasks?"))
    conn.close()
    [http, ws] = s.events
    assert http["status"] == 101 and ws["type"] == "websocket" and ws["tls"] is True
    assert ws["messages"][0]["text"] == "tasks?"


def test_a_websocket_only_server_asks_for_the_upgrade(session):
    server = net_servers.WebSocketServer(session.ctx)
    local = (session.address("ws.evil"), 8080)
    assert _split(server.handle(_get("ws.evil", "/"), local, (GUEST, 50202)))[0] == 426
    assert _split(server.handle(_get("ws.evil", "/", headers=UPGRADE), local, (GUEST, 50203)))[0] == 101


# --- what is bound in advance --------------------------------------------------------------------------------------

def test_the_ports_bound_in_advance_cover_every_server_and_the_spec():
    assert {53, 123, 137, 161, 500, 1900, 5353} <= set(net_servers.PREBOUND_UDP)
    assert {21, 25, 80, 110, 143, 443, 465, 587, 993, 995, 8080, 8443} <= set(net_servers.PREBOUND_TCP)
    for ports in net_servers.SERVICE_PORTS.values():
        assert set(ports) <= set(net_servers.PREBOUND_TCP)
    for ports in (net_servers.PREBOUND_TCP, net_servers.PREBOUND_UDP):
        assert len(set(ports)) == len(ports) and all(0 < p < 65536 for p in ports)


def test_ftp_after_auth_tls_is_recorded_and_a_private_data_connection_is_kept(mail):
    s = mail
    server = net_servers.FtpServer(s.ctx)
    ip = s.address("ftp.evil")
    conn = server.begin_exchange((ip, 21), (GUEST, 49520), ts=TS)
    assert b"AUTH TLS" in conn.feed(b"FEAT\r\n")
    assert conn.feed(b"AUTH TLS\r\n").startswith(b"234 ")
    control = _TlsPeer(s.ctx.ca.pem, "ftp.evil")
    control.handshake(conn)
    assert control.say(conn, b"USER tls-user\r\n").startswith(b"331 ")
    assert control.say(conn, b"PASS tls-pass\r\n").startswith(b"230 ")
    assert control.say(conn, b"PBSZ 0\r\nPROT P\r\n") == b"200 PBSZ set to 0.\r\n200 PROT now Private.\r\n"
    port = _pasv_port(control.say(conn, b"PASV\r\n"))
    data = server.accept_data((ip, port), (GUEST, 49521), ts=TS)
    assert control.say(conn, b"STOR keys.txt\r\n").startswith(b"150 ")
    channel = _TlsPeer(s.ctx.ca.pem, "ftp.evil")
    channel.handshake(data)
    channel.say(data, b"private bytes")
    with pytest.raises(ssl.SSLWantReadError):           # the client ends TLS and waits for the server's end of it
        channel.tls.unwrap()
    channel.incoming.write(data.feed(channel.outgoing.read()))
    assert data.done
    channel.tls.unwrap()                                # it came: a clean end, not an EOF in violation of protocol
    data.close()
    control.incoming.write(conn.drain())
    assert control.pump(conn).startswith(b"226 ")
    conn.close()
    assert s.kept() == [hashlib.sha256(b"private bytes").hexdigest() + ".bin"]
    report = s.report()
    assert not report["errors"]
    [wire] = _of(report, "ftp")
    assert wire["starttls"] is True and wire["encrypted"] is True and wire["user"] == ""
    [event] = s.events
    assert event["type"] == "ftp" and event["tls"] is True
    assert event["user"] == "tls-user" and event["password"] == "tls-pass" and event["uploaded"] == ["keys.txt"]


def test_a_private_listing_ends_with_close_notify_after_the_handshake(mail):
    s = mail
    server = net_servers.FtpServer(s.ctx)
    ip = s.address("ftp.evil")
    conn = server.begin_exchange((ip, 21), (GUEST, 49530), ts=TS)
    conn.feed(b"AUTH TLS\r\n")
    control = _TlsPeer(s.ctx.ca.pem, "ftp.evil")
    control.handshake(conn)
    control.say(conn, b"USER u\r\nPASS p\r\nPROT P\r\n")
    port = _pasv_port(control.say(conn, b"PASV\r\n"))
    data = server.accept_data((ip, port), (GUEST, 49531), ts=TS)
    assert control.say(conn, b"NLST\r\n").startswith(b"150 ")
    assert not data.done                                # under PROT P the client's TLS comes first
    channel = _TlsPeer(s.ctx.ca.pem, "ftp.evil")
    channel.handshake(data)
    assert channel.pump(data) == b"" and channel.ended    # the end of the (empty) listing, said in TLS
    assert data.done
    data.close()
    control.incoming.write(conn.drain())
    assert control.pump(conn).startswith(b"226 ")
    conn.close()
    assert not s.report()["errors"]


# --- the shipped rules over what the servers record ----------------------------------------------------------------

def _credential_hits(events):
    import net_rules
    rules = net_rules.load_rules([os.path.join(os.path.dirname(__file__), "..", "rules", "network", "default.yaml")])
    assert rules.errors == []
    return sorted(h["rule_id"] for h in rules.evaluate(events) if h.get("kind") == "credential_in_transit")


def test_a_login_read_inside_tls_is_not_a_clear_text_credential_but_one_on_the_wire_is(mail):
    s = mail
    plain = base64.b64encode(b"\x00bot\x00pw") + b"\r\n"
    smtp = net_servers.SmtpServer(s.ctx)
    conn = smtp.begin_exchange((s.address("smtp.evil"), 465), (GUEST, 49540), ts=TS)
    client = _TlsPeer(s.ctx.ca.pem, "smtp.evil")
    client.handshake(conn)
    client.pump(conn)
    assert client.say(conn, b"EHLO x\r\nAUTH PLAIN " + plain).split(b"\r\n")[-2].startswith(b"235 ")
    conn.close()
    ftp = net_servers.FtpServer(s.ctx)
    conn = ftp.begin_exchange((s.address("ftp.evil"), 990), (GUEST, 49541), ts=TS)
    client = _TlsPeer(s.ctx.ca.pem, "ftp.evil")
    client.handshake(conn)
    client.pump(conn)
    assert client.say(conn, b"USER stealer\r\nPASS s3cret\r\n").endswith(b"230 Login successful.\r\n")
    conn.close()
    recorded = list(s.events)
    assert sorted(e["type"] for e in recorded) == ["ftp", "smtp"]
    assert all(e["tls"] is True and e["password_captured"] for e in recorded)
    assert _credential_hits(recorded) == []
    # on the wire: a plaintext login, and an AUTH sent before STARTTLS, which is clear text too
    conn = smtp.begin_exchange((s.address("smtp.evil"), 25), (GUEST, 49542), ts=TS)
    _talk(conn, b"EHLO x\r\n", b"AUTH PLAIN " + plain, b"STARTTLS\r\n")
    conn.close()
    conn = ftp.begin_exchange((s.address("ftp.evil"), 21), (GUEST, 49543), ts=TS)
    _talk(conn, b"USER stealer\r\n", b"PASS s3cret\r\n", b"QUIT\r\n")
    conn.close()
    wire = [e for e in s.report()["events"] if e["type"] in ("smtp", "ftp")]
    assert len(wire) == 2 and "tls" not in wire[0] and "tls" not in wire[1]
    assert _credential_hits(wire) == ["net.ftp_cleartext_credentials", "net.smtp_cleartext_credentials"]


def test_an_imap_or_pop3_login_read_inside_tls_is_recorded_with_tls_and_is_no_clear_text_credential(mail):
    s = mail
    imaps = net_servers.ImapServer(s.ctx).begin_exchange((s.address("imap.evil"), 993), (GUEST, 49560), ts=TS)
    client = _TlsPeer(s.ctx.ca.pem, "imap.evil")
    client.handshake(imaps)
    client.pump(imaps)
    assert client.say(imaps, b'a1 LOGIN "tls-bot" "tls-pass"\r\n').startswith(b"a1 OK")
    imaps.close()
    pop = net_servers.Pop3Server(s.ctx).begin_exchange((s.address("pop.evil"), 110), (GUEST, 49561), ts=TS)
    assert pop.feed(b"STLS\r\n").startswith(b"+OK")
    client = _TlsPeer(s.ctx.ca.pem, "pop.evil")
    client.handshake(pop)
    assert client.say(pop, b"USER tls-bot\r\nPASS tls-pass\r\n").endswith(b"+OK Logged in.\r\n")
    pop.close()
    recorded = list(s.events)
    assert sorted(e["type"] for e in recorded) == ["imap", "pop3"]
    assert all(e["tls"] is True and e["password_captured"] and e["user"] == "tls-bot" for e in recorded)
    assert all(e["password"] == "tls-pass" and e["auth_ok"] is True for e in recorded)
    assert _credential_hits(recorded) == []
    # on the wire: a plaintext login, and a LOGIN sent before STARTTLS, which is clear text too
    conn = net_servers.ImapServer(s.ctx).begin_exchange((s.address("imap.evil"), 143), (GUEST, 49562), ts=TS)
    _talk(conn, b"a1 LOGIN bot pw\r\n", b"a2 LOGOUT\r\n")
    conn.close()
    conn = net_servers.Pop3Server(s.ctx).begin_exchange((s.address("pop.evil"), 110), (GUEST, 49563), ts=TS)
    _talk(conn, b"USER bot\r\n", b"PASS pw\r\n", b"STLS\r\n")
    conn.close()
    wire = [e for e in s.report()["events"] if e["type"] in ("imap", "pop3")]
    assert [e["password_captured"] for e in wire if e["starttls"]] == [False, True]    # the STLS before it
    clear = [e for e in wire if e["password_captured"]]
    assert len(clear) == 2 and all("tls" not in e for e in clear)
    assert _credential_hits(clear) == ["net.imap_cleartext_credentials", "net.pop3_cleartext_credentials"]


def test_pop3s_on_995_is_read_inside_tls_with_its_greeting_and_answers(mail):
    s = mail
    conn = net_servers.Pop3Server(s.ctx).begin_exchange((s.address("pop.evil"), 995), (GUEST, 49564), ts=TS)
    assert conn.greeting == b""
    client = _TlsPeer(s.ctx.ca.pem, "pop.evil")
    client.handshake(conn)
    assert client.pump(conn).startswith(b"+OK")
    assert client.say(conn, b"USER tls-bot\r\nPASS tls-pass\r\n").endswith(b"+OK Logged in.\r\n")
    conn.close()
    [event] = s.events
    assert event["type"] == "pop3" and event["tls"] is True and event["port"] == 995
    assert event["user"] == "tls-bot" and event["password"] == "tls-pass" and event["auth_ok"] is True
    assert _credential_hits(s.events) == []


def test_a_passive_port_is_bound_before_the_reply_names_it(plain_mail):
    s = plain_mail
    ip = s.address("ftp.evil")
    asked = []

    def bind(port):
        asked.append(port)
        return True

    server = net_servers.FtpServer(s.ctx, bind=bind)
    conn = server.begin_exchange((ip, 21), (GUEST, 49550), ts=TS)
    _talk(conn, b"USER u\r\n", b"PASS p\r\n")
    port = _pasv_port(conn.feed(b"PASV\r\n"))
    assert asked == [port] and [e.local_port for e in server.data_endpoints()] == [port]
    reply = conn.feed(b"EPSV\r\n")
    assert reply.startswith(b"229 ") and asked[-1] == int(reply.split(b"|||")[1].split(b"|")[0])
    assert asked[-1] != port                            # a port is not handed out while it may still be bound
    conn.close()


@pytest.mark.parametrize("refuse", [lambda port: False, lambda port: 1 / 0])
def test_a_passive_port_that_cannot_be_bound_is_a_425_and_no_endpoint(plain_mail, refuse):
    s = plain_mail
    ip = s.address("ftp.evil")
    server = net_servers.FtpServer(s.ctx, bind=refuse)
    conn = server.begin_exchange((ip, 21), (GUEST, 49551), ts=TS)
    _talk(conn, b"USER u\r\n", b"PASS p\r\n")
    assert conn.feed(b"PASV\r\n").startswith(b"425 ")
    assert conn.feed(b"EPSV\r\n").startswith(b"425 ")
    assert server.data_endpoints() == []
    assert conn.feed(b"STOR x\r\n").startswith(b"425 ")    # no data connection to send it on
    conn.close()
    assert not s.report()["errors"]


# --- who opened the connection (Task 15) -----------------------------------------------------------------------------

EVIL = r"C:\Users\analyst\AppData\Local\Temp\evil.exe"


def _sysmon(pid, image, sport, dest_ip, dest_port, ts=TS, protocol="tcp", hostname=""):
    """One Sysmon NetworkConnect record as the reader app.py gives the runner hands it over."""
    return {"ts": ts, "pid": pid, "image": image, "protocol": protocol, "initiated": True, "src_ip": GUEST,
            "src_port": sport, "dest_ip": dest_ip, "dest_port": dest_port, "dest_hostname": hostname}


def _attributed(s, attribution):
    s.writer.close()
    return net_analyze.analyze_pcap(s.path, mode="isolated", extra_events=list(s.events),
                                    attribute=attribution.apply)


def _plain_get(s, name, sport, attribution):
    conn = s.server.begin_exchange((s.address(name), 80), (GUEST, sport), ts=TS)
    attribution.ask(conn)
    assert conn.feed(_get(name, "/gate.php")) == net_servers.NO_TASK
    conn.close()
    return conn


def test_the_owner_from_the_tcp_table_is_on_the_event(tls_session):
    s = tls_session
    address = s.address("c2.evil")
    # keyed in the client's view (Ruling 88): the sample's end first, ours second
    ops = net_system.FakeSystemOps(tcp_owners={(GUEST, 49300, address, 443): 4242}, images={4242: EVIL})
    attribution = net_session.Attribution(ops, own_pids=[os.getpid()], guest_ip=GUEST)
    conn = s.server.begin_exchange((address, 443), (GUEST, 49300), ts=TS)
    attribution.ask(conn)
    assert (conn.pid, conn.process, conn.attribution) == (4242, "evil.exe", "observed")
    client = _Client(s.ctx.ca.pem, "c2.evil")
    client.handshake(conn)
    client.request(conn, _get("c2.evil", "/tasks?id=7"))
    conn.close()
    [recorded] = s.events
    assert (recorded["pid"], recorded["process"], recorded["attribution"]) == (4242, "evil.exe", "observed")
    report = _attributed(s, attribution)
    kinds = {e["type"]: e for e in report["events"]}
    assert {"conn", "tls", "http"} <= set(kinds)
    for kind in ("conn", "tls", "http"):            # the capture's own events too, by the connection's four numbers
        assert (kinds[kind]["pid"], kinds[kind]["process"], kinds[kind]["attribution"]) == \
            (4242, "evil.exe", "observed"), kind
    assert attribution.summary()["table"]["observed"] == 1


def test_sysmon_is_not_read_when_the_table_named_every_owner_and_the_summary_says_why(tls_session):
    """V5 (VM run 1): "Sysmon not read" in both sessions. By design: Sysmon is read only for the connections whose
    owner the TCP table did not name, and a UDP lookup to port 53 is never correlated (Ruling 164). The summary says
    which of the two it was, so that a report does not read as if the read had been forgotten."""
    s = tls_session
    address = s.address("c2.evil")
    asked = []
    ops = net_system.FakeSystemOps(tcp_owners={(GUEST, 49301, address, 80): 4242}, images={4242: EVIL})
    attribution = net_session.Attribution(ops, own_pids=[os.getpid()], guest_ip=GUEST,
                                          reader=lambda start, end: asked.append((start, end)) or [])
    _plain_get(s, "c2.evil", 49301, attribution)
    dns = {"type": "dns", "ts": TS, "dest": "c2.evil"}
    attribution.apply([dns], lambda e: ("udp", (GUEST, 51000), ("127.0.0.1", 53)) if e is dns else None)
    _attributed(s, attribution)
    sysmon = attribution.summary()["sysmon"]
    assert asked == [] and sysmon["read"] is False and sysmon["reader"] is True
    assert "not needed" in sysmon["not_read"] and "TCP table" in sysmon["not_read"]
    assert "port 53" in sysmon["not_read"] and "1 lookup" in sysmon["not_read"]
    unread = net_session.Attribution(ops, guest_ip=GUEST).summary()["sysmon"]
    assert unread["read"] is False and "no reader" in unread["not_read"]


def test_a_sysmon_read_that_ran_says_nothing_about_not_reading(session):
    s = session
    attribution = net_session.Attribution(net_system.FakeSystemOps(), own_pids=[os.getpid()], guest_ip=GUEST,
                                          reader=lambda start, end: [])
    _plain_get(s, "c2.evil", 49331, attribution)
    _attributed(s, attribution)
    assert attribution.summary()["sysmon"]["read"] is True and attribution.summary()["sysmon"]["not_read"] is None


def test_a_table_that_does_not_answer_falls_back_to_sysmon_correlation(session):
    s = session
    address = s.address("c2.evil")
    records = [_sysmon(777, r"C:\ProgramData\dropper.exe", 49310, address, 80, ts=TS + 0.4)]
    asked = []

    def reader(start, end):
        asked.append((start, end))
        return records

    attribution = net_session.Attribution(net_system.FakeSystemOps(), own_pids=[os.getpid()], guest_ip=GUEST,
                                          reader=reader)
    conn = _plain_get(s, "c2.evil", 49310, attribution)
    assert conn.pid is None and conn.attribution == ""
    report = _attributed(s, attribution)
    [http] = _http_events(report)
    [connection] = _conns(report)
    for event in (http, connection):
        assert (event["pid"], event["process"], event["attribution"]) == (777, "dropper.exe", "correlated")
    [(start, end)] = asked                              # read once, around the connections that needed it
    assert start <= TS <= end
    assert attribution.summary()["connections"]["correlated"] == 1


def test_a_correlated_owner_is_marked_as_correlated_not_observed(session):
    s = session
    seen, guessed = s.address("seen.evil"), s.address("guessed.evil")
    ops = net_system.FakeSystemOps(tcp_owners={(GUEST, 49320, seen, 80): 100}, images={100: r"C:\a\seen.exe"})
    reader = lambda start, end: [_sysmon(200, r"C:\a\guessed.exe", 49321, guessed, 80),     # noqa: E731
                                 _sysmon(100, r"C:\a\seen.exe", 49320, seen, 80)]
    attribution = net_session.Attribution(ops, own_pids=[os.getpid()], guest_ip=GUEST, reader=reader)
    _plain_get(s, "seen.evil", 49320, attribution)
    _plain_get(s, "guessed.evil", 49321, attribution)
    report = _attributed(s, attribution)
    by_dest = {e["dest"]: e for e in _http_events(report)}
    assert (by_dest["seen.evil"]["pid"], by_dest["seen.evil"]["attribution"]) == (100, "observed")
    guessed_event = by_dest["guessed.evil"]
    assert (guessed_event["pid"], guessed_event["process"]) == (200, "guessed.exe")
    assert guessed_event["attribution"] == "correlated"
    assert "no row" in guessed_event["attribution_reason"]       # why it was not observed


def test_no_owner_at_all_leaves_the_process_empty_and_says_why(session):
    s = session
    attribution = net_session.Attribution(net_system.FakeSystemOps(), own_pids=[os.getpid()], guest_ip=GUEST,
                                          reader=lambda start, end: [])
    _plain_get(s, "c2.evil", 49330, attribution)
    report = _attributed(s, attribution)
    for event in _http_events(report) + _conns(report):
        assert event["pid"] is None and event["process"] == ""
        assert event["attribution"] == "none"
        reason = event["attribution_reason"]
        assert "no row" in reason and "Sysmon logged no connection" in reason and "49330" in reason
    assert attribution.summary()["connections"]["none"] == 1


def test_a_failing_table_is_counted_and_never_raised_into_the_connection(session):
    s = session
    ops = net_system.FakeSystemOps(fail={"tcp_owner": net_system.SystemOpsError("the table cannot be read")})
    attribution = net_session.Attribution(ops, own_pids=[os.getpid()], guest_ip=GUEST)
    conn = _plain_get(s, "c2.evil", 49340, attribution)
    assert conn.pid is None and "the table cannot be read" in conn.attribution_reason
    table = attribution.summary()["table"]
    assert table["failed"] == 1 and "the table cannot be read" in table["errors"][0]


def test_an_image_that_cannot_be_read_keeps_the_pid_and_says_so(session):
    s = session
    address = s.address("c2.evil")
    ops = net_system.FakeSystemOps(tcp_owners={(GUEST, 49350, address, 80): 4242},
                                   fail={"process_image": net_system.SystemOpsError("access denied")})
    attribution = net_session.Attribution(ops, own_pids=[os.getpid()], guest_ip=GUEST)
    conn = _plain_get(s, "c2.evil", 49350, attribution)
    assert (conn.pid, conn.process, conn.attribution) == (4242, "", "observed")
    assert "access denied" in conn.attribution_reason


def test_the_table_is_asked_once_per_connection(session):
    s = session
    asked = []

    class Ops(net_system.FakeSystemOps):
        def tcp_owner(self, *args):
            asked.append(args)
            return super().tcp_owner(*args)

    attribution = net_session.Attribution(Ops(), own_pids=[os.getpid()], guest_ip=GUEST)
    conn = s.server.begin_exchange((s.address("c2.evil"), 80), (GUEST, 49360), ts=TS)
    attribution.ask(conn)
    attribution.ask(conn)
    conn.close()
    assert asked == [(GUEST, 49360, s.address("c2.evil"), 80)]


def test_a_sysmon_record_outside_the_window_or_of_another_port_is_not_the_connections(session):
    s = session
    address = s.address("c2.evil")
    late = TS + net_session.CORRELATION_WINDOW_S + 30
    reader = lambda start, end: [_sysmon(500, r"C:\x\late.exe", 49370, address, 80, ts=late),   # noqa: E731
                                 _sysmon(501, r"C:\x\other.exe", 49371, address, 80)]
    attribution = net_session.Attribution(net_system.FakeSystemOps(), own_pids=[os.getpid()], guest_ip=GUEST,
                                          reader=reader)
    _plain_get(s, "c2.evil", 49370, attribution)
    [http] = _http_events(_attributed(s, attribution))
    assert http["pid"] is None and http["attribution"] == "none"


def _get_at(s, name, sport, ts, attribution):
    conn = s.server.begin_exchange((s.address(name), 80), (GUEST, sport), ts=ts)
    attribution.ask(conn)
    assert conn.feed(_get(name, "/gate.php")) == net_servers.NO_TASK
    conn.close()


@pytest.mark.parametrize("second", ["correlated", "none"])
def test_two_connections_on_one_four_tuple_each_get_their_own_owner(session, second):
    # port reuse: the guest's port comes round again to the same address and port, minutes later
    s = session
    address = s.address("c2.evil")
    ops = net_system.FakeSystemOps(tcp_owners={(GUEST, 49600, address, 80): 100}, images={100: r"C:\x\a.exe"})
    records = [_sysmon(200, r"C:\x\b.exe", 49600, address, 80, ts=TS + 1000)] if second == "correlated" else []
    attribution = net_session.Attribution(ops, own_pids=[os.getpid()], guest_ip=GUEST,
                                          reader=lambda start, end: records)
    _get_at(s, "c2.evil", 49600, TS, attribution)
    del ops.tcp_owners[(GUEST, 49600, address, 80)]       # the first connection is gone from the table
    _get_at(s, "c2.evil", 49600, TS + 1000, attribution)
    report = _attributed(s, attribution)
    events = [e for e in report["events"] if e["type"] in ("http", "conn")]
    first = [e for e in events if e["ts"] < TS + 500]
    later = [e for e in events if e["ts"] >= TS + 500]
    assert len(first) == len(later) == 2
    assert all((e["pid"], e["process"], e["attribution"]) == (100, "a.exe", "observed") for e in first)
    if second == "correlated":
        assert all((e["pid"], e["process"], e["attribution"]) == (200, "b.exe", "correlated") for e in later)
    else:
        assert all(e["pid"] is None and e["attribution"] == "none" for e in later)
        assert all("no row" in e["attribution_reason"] for e in later)


def test_a_sysmon_read_cut_at_its_cap_says_so_for_the_connections_it_does_not_cover(session):
    s = session
    early, late = s.address("early.evil"), s.address("late.evil")
    read = {"records": [_sysmon(300, r"C:\x\early.exe", 49610, early, 80, ts=TS)], "complete_until": TS + 100,
            "cut_at": 5000}
    attribution = net_session.Attribution(net_system.FakeSystemOps(), own_pids=[os.getpid()], guest_ip=GUEST,
                                          reader=lambda start, end: read)
    _get_at(s, "early.evil", 49610, TS, attribution)
    _get_at(s, "late.evil", 49611, TS + 600, attribution)
    by_dest = {e["dest"]: e for e in _http_events(_attributed(s, attribution))}
    assert (by_dest["early.evil"]["pid"], by_dest["early.evil"]["attribution"]) == (300, "correlated")
    late_event = by_dest["late.evil"]
    assert late_event["pid"] is None and late_event["attribution"] == "none"
    assert "cut at 5000 records" in late_event["attribution_reason"]
    assert "Sysmon logged no connection" not in late_event["attribution_reason"]
    assert attribution.summary()["sysmon"]["cut_at"] == 5000
