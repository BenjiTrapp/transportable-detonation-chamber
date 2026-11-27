"""The fake internet's servers: what answers a sample when every name it looks up leads to us.

A sample in isolated mode resolves its C2, gets an address of ours (``net_divert``) and connects. What it does next
depends on what it is told, so the answer is the point: a beacon that gets a connection reset retries and then sleeps,
one that gets an empty ``200`` carries on, sends its next check-in, uploads what it collected. ``NO_TASK`` is that
empty 200, "nothing to do", and it is what everything gets that is not one of the few services a sample checks first:
what its public address is, which country it is in (a stealer that sees no country, or the wrong one, stops), and
whether its Telegram bot or Discord webhook works. Those get answers in the format the real service uses
(``CREDIBLE``, kept in ``net_answers`` with the rest of what a session's answers agree on, and named here too).

The servers here do no I/O of their own. The runner (Task 11) owns the sockets and the threads; a server gives it one
connection object per accepted connection (``begin_exchange``), the runner feeds it what the guest sent and sends
back what ``feed`` returns, and closes it. That shape is the one every server of this module has, because:

  * A connection is one conversation, not one request. A beacon on a keep-alive connection sends many requests on
    it, and the capture has to show it as what it was: ``close`` writes the whole connection as one
    ``CaptureWriter.conversation``, every byte in and out in its order. Written per request, a keep-alive beacon would
    be as many connections in the capture, and the beacon statistics would count a different sample.
  * A connection can end at any moment. The session is stopped with connections open, a client goes away mid-request;
    ``close`` is safe to call at any point and twice, and what was said until then is in the capture.
  * Input arrives in pieces, and more than one request can arrive in one piece. ``feed`` keeps what is incomplete and
    returns ``b""`` until a request is whole, and answers every whole request it holds, in order.
  * Nothing a guest sends raises out of ``feed``. What is not HTTP is recorded and not answered (``done`` tells the
    runner to close); a TLS handshake that fails is recorded and closed.

TLS is terminated here, with ``ssl.SSLObject`` over memory buffers. It is recognised by the first byte of the
connection (``0x16``, a handshake record), not by the port, so it is found on any port a sample uses. The bytes on the
wire (ClientHello, our flight, the encrypted records) are the capture, so its ``tls`` event carries the server name
and the client's JA3/JA4 as for any capture. The decrypted HTTP is not written to the capture: it is given to the
session's ``recorder`` as the events ``net_http`` makes of a plaintext flow, built by ``net_http.events_from_flow``
itself, so a rule or a report reads them as it reads the http events of the capture. Plaintext HTTP is not given
to the recorder: the capture has it, and it would be counted twice.

The certificate of a connection is for its name: the name the diverter gave the address, else (on the shared
address, where several names live) the server name the client asked for, else the address itself. The session CA has
one key for every name, so whoever reads it can impersonate any faked name to the guest. ``ssl`` loads a key only
from a file; the file holds it encrypted with a password that exists only in this process's memory, lives in a
private directory for the duration of the load, and is removed in ``finally``. Nothing of it reaches a capture,
report or session directory.

Who opened a connection (pid, process) is not looked up here; that is added later, where the connection is accepted.
"""

import collections
import os
import re
import secrets
import ssl
import tempfile
import threading
import time
import warnings

from cryptography.hazmat.primitives import serialization

import net_ca
import net_flows
import net_http
from net_answers import CREDIBLE, answer_for, credible_for   # noqa: F401 - CREDIBLE is named here by the plan

NO_TASK = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"

MAX_CONTEXTS = 256              # TLS contexts kept per server, one per name; an evicted one is loaded again
MAX_HEAD = 64 * 1024            # a request head longer than this is not HTTP to us
MAX_BODY = net_flows.MAX_STREAM_BYTES   # body bytes kept per request; the rest is counted and dropped
MAX_CHUNKED = 16 * 1024 * 1024  # a chunked body is held whole until its end; past this it is not waited for

# The password the leaf key is encrypted with while it is a file. One per process, never written anywhere.
_KEY_PASSWORD = secrets.token_hex(32).encode("ascii")

_STREAM_ROOM = net_flows.MAX_STREAM_BYTES + 1   # what the writer keeps of a direction (see CaptureWriter._cut)
_TLS_HANDSHAKE = 0x16
_START = re.compile(rb"\A[A-Z][A-Z-]{0,19}(?: |\Z)")
_REQUEST_LINE = re.compile(r"([A-Z][A-Z-]*) +(\S+)(?: +HTTP/(\d)\.(\d))?[ \t]*\Z")
_HEAD_END = re.compile(rb"\r?\n\r?\n")
_HEX = re.compile(rb"[0-9a-fA-F]{1,8}\Z")


# --- the connection layer, shared by every server of this module ----------------------------------------------------

class _Tls:
    """The server side of one TLS connection, in memory. ``receive`` and ``send`` never raise: a failure sets
    ``failed`` and gives back whatever the library wanted to send (an alert)."""

    def __init__(self, context):
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.obj = context.wrap_bio(self.incoming, self.outgoing, server_side=True)
        self.established = False
        self.failed = False
        self.closed = False

    def receive(self, data):
        """``(plaintext, raw bytes to send)`` for the raw bytes the client sent."""
        self.incoming.write(data)
        plain = []
        try:
            if not self.established:
                self.obj.do_handshake()
                self.established = True
            while True:
                chunk = self.obj.read(65536)
                if not chunk:
                    self.closed = True
                    break
                plain.append(chunk)
        except ssl.SSLWantReadError:
            pass
        except ssl.SSLZeroReturnError:
            self.closed = True
        except (ssl.SSLError, OSError, ValueError):
            self.failed = True
        return b"".join(plain), self.outgoing.read()

    def send(self, data):
        try:
            self.obj.write(data)
        except (ssl.SSLError, OSError, ValueError):
            self.failed = True
        return self.outgoing.read()


class _PlainFlow(net_flows.Flow):
    """The decrypted streams of a TLS connection, as the flow ``net_http`` reads; built here, never from a pcap."""

    def __init__(self, conn, packets, capped):
        super().__init__("tcp", (conn.peer_ip, conn.peer_port), (conn.local_ip, conn.local_port), conn.ts, False)
        self.packets = packets
        self.capped = capped
        streams = {"c": [], "s": []}
        for ts, direction, data in packets:
            streams[direction].append(data)
            self._count(direction, len(data))
            self._touch(ts)
        self._plain = {d: b"".join(parts) for d, parts in streams.items()}

    def client_stream(self):
        return self._plain["c"]

    def server_stream(self):
        return self._plain["s"]


class Connection:
    """One connection the guest opened to a server, fed what it sent and answering with what to send back.

    ``feed(data)`` takes the bytes the guest sent and returns the bytes to send it (``b""`` when there is nothing to
    say yet). ``done`` becomes True when the server has nothing more to say: the runner sends what the last ``feed``
    returned and closes. ``close()`` writes the connection to the capture as one conversation and gives the decrypted
    content of a TLS connection to the recorder; it may be called at any time, and again.

    A server's own protocol is ``_on_data(plaintext) -> bytes``; this class does the recording and, when the server
    has ``tls`` and the first byte is a handshake record, the TLS around it (``_start_tls`` for a protocol that
    upgrades later). ``name`` is the diverter's name for the local address, None on the shared address; ``sni`` is the
    server name a TLS client asked for, or "". ``error`` says why a connection was given up that the guest did not
    end (TLS that could not be set up), or is "".
    """

    def __init__(self, server, local_addr, peer_addr, ts=None):
        self.server = server
        self.local_ip, self.local_port = local_addr
        self.peer_ip, self.peer_port = peer_addr
        self.ts = time.time() if ts is None else ts
        self._clock = time.monotonic()
        self.name = server.name_for(self.local_ip)
        self.sni = ""
        self.error = ""
        self.done = False
        self.closed = False
        self._first = True
        self._tls = None
        self._turns = []
        self._room = {"c": _STREAM_ROOM, "s": _STREAM_ROOM}
        self._plain = []
        self._plain_room = {"c": net_flows.MAX_STREAM_BYTES, "s": net_flows.MAX_STREAM_BYTES}
        self._plain_capped = False
        self._lock = threading.Lock()

    @property
    def tls(self):
        return self._tls is not None

    def feed(self, data):
        data = bytes(data)
        with self._lock:
            if self.closed or not data:
                return b""
            self._keep_raw("c", data)
            if self._first:
                self._first = False
                if self.server.tls and data[0] == _TLS_HANDSHAKE:
                    self._begin_tls()
            if self._tls is None:
                out = b"" if self.done else self._on_data(data)
            else:
                out = self._tls_feed(data)
            self._keep_raw("s", out)
            return out

    def close(self):
        with self._lock:
            if self.closed:
                return
            self.closed = True
            self.done = True
            if self._tls is not None:
                self.server._forget(self._tls.obj)
        writer = self.server.ctx.writer
        if writer is not None:
            writer.conversation(self.ts, self.local_ip, self.local_port, self.peer_port, self._turns)
        recorder = self.server.ctx.recorder
        if recorder is not None and self._plain:
            for event in self._plain_events():
                recorder(event)

    # --- for the protocols ---

    def _on_data(self, data):
        raise NotImplementedError

    def _plain_events(self):
        """The recorder's events of the decrypted content; none unless a protocol says what it was."""
        return []

    def _start_tls(self):
        """Terminate TLS from the next byte on. Raises when no context can be made (no CA, a certificate that
        does not load); ``feed`` turns that into a closed connection, a protocol that upgrades later does the same."""
        tls = _Tls(self.server._context_for(self.name or self.local_ip))
        self.server._remember(tls.obj, self)
        self._tls = tls

    def _begin_tls(self):
        """``_start_tls``, and when it fails the connection is done: its bytes are still recorded, none of them is
        read as plaintext, and the reason is in ``error``."""
        try:
            self._start_tls()
        except Exception as exc:        # noqa: BLE001 - nothing a guest sends may raise out of feed
            self.error = "TLS could not be set up: %s" % (str(exc) or exc.__class__.__name__)
            self.done = True

    def _now(self):
        return self.ts + (time.monotonic() - self._clock)

    # --- internals ---

    def _tls_feed(self, data):
        tls = self._tls
        if tls.failed:
            return b""
        was_established = tls.established
        plain, out = tls.receive(data)
        if tls.established and not was_established:
            self.server._forget(tls.obj)
        if plain and not self.done:
            self._keep_plain("c", plain)
            answer = self._on_data(plain)
            if answer:
                self._keep_plain("s", answer)
                out += tls.send(answer)
        if tls.failed or tls.closed:
            self.done = True
            self.server._forget(tls.obj)
        return out

    def _keep_raw(self, direction, data):
        room = self._room[direction]
        if data and room > 0:
            data = data[:room]
            self._room[direction] = room - len(data)
            self._turns.append((direction, data))

    def _keep_plain(self, direction, data):
        room = self._plain_room[direction]
        if len(data) > room:
            data = data[:room]
            self._plain_capped = True
        if data:
            self._plain_room[direction] = room - len(data)
            self._plain.append((self._now(), direction, data))


class _Server:
    """What every server shares: the session context, the name of an address and the TLS contexts, one per name.

    ``tls`` says whether a connection that begins with a TLS handshake is terminated. ``connection_class`` is what
    ``begin_exchange`` makes.
    """

    tls = False
    connection_class = Connection

    def __init__(self, ctx):
        self.ctx = ctx
        self._contexts = collections.OrderedDict()
        self._encrypted = {}                # leaf key PEM -> the same key encrypted with _KEY_PASSWORD
        self._handshaking = {}              # id(SSLObject) -> its connection, while the server name may come
        self._lock = threading.Lock()

    def begin_exchange(self, local_addr, peer_addr, ts=None):
        """A new connection from ``peer_addr`` (the guest's address and port) to ``local_addr`` (ours)."""
        return self.connection_class(self, tuple(local_addr), tuple(peer_addr), ts)

    def handle(self, request_bytes, local_addr, peer_addr):
        """A connection that carries ``request_bytes`` and closes: the answer to them."""
        conn = self.begin_exchange(local_addr, peer_addr)
        try:
            return conn.feed(request_bytes)
        finally:
            conn.close()

    def name_for(self, address):
        diverter = self.ctx.diverter
        return diverter.name_for(address) if diverter is not None else None

    # --- TLS ---

    def _context_for(self, name):
        key, _is_ip = net_ca.normalize_name(name)
        with self._lock:
            context = self._contexts.get(key)
            if context is not None:
                self._contexts.move_to_end(key)
                return context
        context = self._load(*self.ctx.ca.cert_for(key))
        with self._lock:
            self._contexts[key] = context
            while len(self._contexts) > MAX_CONTEXTS:
                self._contexts.popitem(last=False)
        return context

    def _load(self, cert_pem, key_pem):
        with self._lock:
            encrypted = self._encrypted.get(key_pem)
        if encrypted is None:
            key = serialization.load_pem_private_key(key_pem.encode("ascii"), password=None)
            encrypted = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.BestAvailableEncryption(_KEY_PASSWORD))
            with self._lock:
                self._encrypted = {key_pem: encrypted}      # one session key; a new CA replaces the old one
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        _accept_old_clients(context)
        context.sni_callback = self._on_sni
        folder = tempfile.mkdtemp(prefix="tdc-tls-")
        certfile = os.path.join(folder, "cert.pem")
        keyfile = os.path.join(folder, "key.pem")
        try:
            for path, data in ((certfile, cert_pem.encode("ascii")), (keyfile, encrypted)):
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
            context.load_cert_chain(certfile, keyfile, password=_KEY_PASSWORD)
        finally:
            for path in (certfile, keyfile):
                try:
                    os.remove(path)
                except OSError:
                    pass
            try:
                os.rmdir(folder)
            except OSError:
                pass
        return context

    def _remember(self, obj, conn):
        with self._lock:
            self._handshaking[id(obj)] = conn

    def _forget(self, obj):
        with self._lock:
            self._handshaking.pop(id(obj), None)

    def _on_sni(self, obj, server_name, _context):
        """On the shared address the certificate is for the name the client asks for. Never raises: a name that
        cannot be on a certificate keeps the address's."""
        try:
            with self._lock:
                conn = self._handshaking.get(id(obj))
            if conn is None:
                return None
            conn.sni = server_name or ""
            if conn.name is None and server_name:
                obj.context = self._context_for(server_name)
        except Exception:               # noqa: BLE001 - a raise here would only become a failed handshake
            pass
        return None


def _accept_old_clients(context):
    """Let a client of TLS 1.0 in: malware built on an old .NET or WinINet speaks nothing newer, and a refused
    handshake is a sample that stops. Where the library cannot (LibreSSL has no security levels) it stays as it is."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        try:
            context.minimum_version = ssl.TLSVersion.TLSv1
        except (ValueError, ssl.SSLError, AttributeError):
            pass
    try:
        context.set_ciphers("DEFAULT:@SECLEVEL=0")
    except ssl.SSLError:
        pass


# --- HTTP -----------------------------------------------------------------------------------------------------------

class HttpRequest:
    """One request as far as an answer needs it. ``headers`` is keyed by lower-cased name, repeats joined with ", ";
    ``host`` is the first Host header's name (lower case, no port, no trailing dot) or ""."""

    def __init__(self, method, target, version, pairs, body=b""):
        self.method = method
        self.target = target
        self.version = version
        self.path, _sep, self.query = target.partition("?")
        self.headers = {}
        for name, value in pairs:
            key = name.lower()
            self.headers[key] = value if key not in self.headers else self.headers[key] + ", " + value
        host = next((value for name, value in pairs if name.lower() == "host"), "").strip()
        self.host = _host_name(host)
        self.body = body
        tokens = {t.strip().lower() for t in self.headers.get("connection", "").split(",")}
        self.close = "close" in tokens or (version < (1, 1) and "keep-alive" not in tokens)


def _host_name(authority):
    if authority.startswith("["):
        authority = authority[1:].split("]", 1)[0]
    elif authority.count(":") == 1:
        authority = authority.split(":", 1)[0]
    return authority.strip().rstrip(".").lower()


class _NotHttp(Exception):
    pass


def _read_head(buffer):
    """``(method, target, version, pairs, end)`` of the request at the start of ``buffer``, None while incomplete.
    ``_NotHttp`` when it cannot become one."""
    while buffer[:1] in (b"\r", b"\n"):         # the empty lines a client may send between requests (RFC 9112 2.2)
        del buffer[:1]
    if not buffer:
        return None
    if not _START.match(bytes(buffer[:21])):
        raise _NotHttp()
    end = _HEAD_END.search(buffer, 0, MAX_HEAD + 4)
    if end is None:
        if len(buffer) > MAX_HEAD:
            raise _NotHttp()
        return None
    lines = bytes(buffer[:end.start()]).decode("latin-1").splitlines()
    match = _REQUEST_LINE.match(lines[0])
    if not match:
        raise _NotHttp()
    method, target, major, minor = match.groups()
    version = (int(major), int(minor)) if major else (0, 9)
    pairs = []
    for line in lines[1:]:
        if line[:1] in (" ", "\t") and pairs:
            pairs[-1] = (pairs[-1][0], pairs[-1][1] + " " + line.strip())
        elif ":" in line:
            name, _sep, value = line.partition(":")
            pairs.append((name.strip(), value.strip()))
    return method, target, version, pairs, end.end()


def _read_chunked(buffer, pos):
    """``(body, end)`` of a chunked body starting at ``pos``, or None while its last chunk has not come."""
    body = []
    while True:
        eol = buffer.find(b"\n", pos)
        if eol < 0:
            return None
        size = bytes(buffer[pos:eol]).split(b";", 1)[0].strip()
        if not _HEX.match(size):
            raise _NotHttp()
        size = int(size, 16)
        pos = eol + 1
        if size == 0:
            while True:                 # trailers, up to the empty line
                eol = buffer.find(b"\n", pos)
                if eol < 0:
                    return None
                line, pos = buffer[pos:eol].strip(), eol + 1
                if not line:
                    return b"".join(body), pos
        if len(buffer) < pos + size:
            return None
        body.append(bytes(buffer[pos:pos + size]))
        pos += size
        eol = buffer.find(b"\n", pos)
        if eol < 0:
            return None
        pos = eol + 1


class HttpConnection(Connection):
    """An HTTP/1.x connection: requests in order, each answered as soon as it is whole."""

    def __init__(self, *args):
        super().__init__(*args)
        self._buffer = bytearray()
        self._pending = None            # (method, target, version, pairs) of a request whose body is still coming
        self._body = bytearray()
        self._remaining = 0

    def _on_data(self, data):
        self._buffer += data
        out = []
        try:
            while not self.done:
                request = self._next_request()
                if request is None:
                    break
                out.append(self.server.answer(request, self))
                if request.close:
                    self.done = True
        except _NotHttp:
            self.done = True
        if self.done:
            self._buffer = bytearray()
        return b"".join(out)

    def _next_request(self):
        if self._pending is None:
            head = _read_head(self._buffer)
            if head is None:
                return None
            method, target, version, pairs, end = head
            del self._buffer[:end]
            lower = {name.lower(): value for name, value in pairs}
            if "chunked" in lower.get("transfer-encoding", "").lower():
                self._pending = (method, target, version, pairs, True)
            else:
                length = lower.get("content-length", "0").strip()
                self._remaining = int(length) if length.isdigit() else 0
                self._pending = (method, target, version, pairs, False)
        method, target, version, pairs, chunked = self._pending
        if chunked:
            found = _read_chunked(self._buffer, 0)
            if found is None:
                if len(self._buffer) > MAX_CHUNKED:
                    raise _NotHttp()
                return None
            body, end = found
            del self._buffer[:end]
        else:
            take = min(self._remaining, len(self._buffer))
            room = MAX_BODY - len(self._body)
            self._body += self._buffer[:min(take, max(room, 0))]
            del self._buffer[:take]
            self._remaining -= take
            if self._remaining:
                return None
            body, self._body = bytes(self._body), bytearray()
        self._pending = None
        return HttpRequest(method, target, version, pairs, body)

    def _plain_events(self):
        flow = _PlainFlow(self, self._plain, self._plain_capped)
        events = net_http.events_from_flow(flow)
        for event in events:
            event["tls"] = True
            url = event.get("url")
            if isinstance(url, str) and url.startswith("http://"):
                event["url"] = "https://" + url[len("http://"):]
        return events


class HttpServer(_Server):
    """HTTP and HTTPS on any port: ``CREDIBLE`` answers for the services a sample checks first, ``NO_TASK`` for the
    rest. The name a request is answered for is the diverter's name for the address it reached; only on the shared
    address the server name of TLS or else the Host header, and with neither the address itself."""

    tls = True
    connection_class = HttpConnection

    def answer(self, request, conn):
        name = conn.name or conn.sni or request.host or conn.local_ip
        response = answer_for(name, request, self.ctx)
        if response is None:
            return NO_TASK
        if request.method == "HEAD":
            response = response.split(b"\r\n\r\n", 1)[0] + b"\r\n\r\n"
        return response
