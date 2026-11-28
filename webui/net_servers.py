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

Who opened a connection is asked by ``Connection.ask_owner``, once, right after the accept and in the connection's
own thread (``net_session.Attribution`` calls it for the runner): the TCP table's row of the *guest's* end (Ruling
88: asked for our end, the table names this program). The pid and the process name are kept on the connection and
put on every event it gives the recorder; the capture's events of the connection get them at the stop.

Two things arrive on an HTTP connection that are not page requests. A WebSocket upgrade is accepted (RFC 6455) and the
connection carries frames from then on; the capture has them, as it has any plaintext, and over TLS the recorder gets
the ``websocket`` event ``net_http`` makes. A DNS query over HTTPS (RFC 8484, and the JSON API of Google and
Cloudflare) is answered by the session's DNS logic, so a sample that hides its lookups in HTTPS gets the address it
would have got over DNS; the lookup goes to the recorder as a ``dns`` event, and no DNS datagram is written for it.

The mail and file servers (SMTP, IMAP, POP3, FTP) are in ``net_mail``, built on the connection layer here, and named
here too, and so is the catch-all of every other port (``CatchAll``, in ``net_catchall``). ``PREBOUND_TCP`` and
``PREBOUND_UDP`` are the ports the runner listens on before the sample starts.

``ProxyServer`` is what the system proxy points at (127.0.0.1:8899, Ruling 178): a program that follows WinINet or
WinHTTP asks it for ``http://name/...`` or ``CONNECT name:443`` instead of resolving the name, and gets the HTTP
server's connection to the address the diverter hands that name out with, as if it had connected there itself.
"""

import base64
import binascii
import collections
import hashlib
import ipaddress
import json
import ntpath
import os
import re
import secrets
import socket
import ssl
import tempfile
import threading
import time
import urllib.parse
import warnings

import dpkt
from cryptography.hazmat.primitives import serialization

import net_ca
import net_dns
import net_flows
import net_http
import net_pcap
import net_resolve
import net_system
from net_answers import CREDIBLE, answer_for, credible_for   # noqa: F401 - CREDIBLE is named here by the plan

NO_TASK = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"

MAX_CONTEXTS = 256              # TLS contexts kept per server, one per name; an evicted one is loaded again
MAX_HEAD = 64 * 1024            # a request head longer than this is not HTTP to us
MAX_BODY = net_flows.MAX_STREAM_BYTES   # body bytes kept per request; the rest is counted and dropped
MAX_CHUNKED = 16 * 1024 * 1024  # a chunked body is held whole until its end; past this it is not waited for

# What the TCP table said of a connection's owner when it was asked (``Connection.ask_owner``).
OWNER_OBSERVED = "observed"     # a pid that is not this program's
OWNER_NO_ROW = "no_row"         # no row for the guest's end: the connection had ended, or was not listed yet
OWNER_OWN_PID = "own_pid"       # this program's own pid for the guest's end: TDC's own connection, its owner
OWNER_FAILED = "failed"         # the table could not be read

# The password the leaf key is encrypted with while it is a file. One per process, never written anywhere.
_KEY_PASSWORD = secrets.token_hex(32).encode("ascii")

_STREAM_ROOM = net_flows.MAX_STREAM_BYTES + 1   # what the writer keeps of a direction (see CaptureWriter._cut)
_TLS_HANDSHAKE = 0x16
_DNS_PORT = 53
_START = re.compile(rb"\A[A-Z][A-Z-]{0,19}(?: |\Z)")
_REQUEST_LINE = re.compile(r"([A-Z][A-Z-]*) +(\S+)(?: +HTTP/(\d)\.(\d))?[ \t]*\Z")
_HEAD_END = re.compile(rb"\r?\n\r?\n")
_HEX = re.compile(rb"[0-9a-fA-F]{1,8}\Z")


# --- the connection layer, shared by every server of this module ----------------------------------------------------

def _text_of(exc):
    return str(exc) or exc.__class__.__name__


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
                    self._close_notify()
                    break
                plain.append(chunk)
        except ssl.SSLWantReadError:
            pass
        except ssl.SSLZeroReturnError:
            self._close_notify()
        except (ssl.SSLError, OSError, ValueError):
            self.failed = True
        return b"".join(plain), self.outgoing.read()

    def _close_notify(self):
        """The client closed TLS: answer with our close_notify, as a server does. A client that waits for it (an
        FTPS data connection, ``SSLSocket.unwrap``) would otherwise see the connection end in a protocol error."""
        self.closed = True
        try:
            self.obj.unwrap()
        except (ssl.SSLError, OSError, ValueError):
            pass

    def shutdown(self):
        """Our close_notify, for a server that ends TLS first."""
        try:
            self.obj.unwrap()
        except (ssl.SSLError, OSError, ValueError):
            pass
        self.closed = True
        return self.outgoing.read()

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

    ``greeting`` is what a protocol in which the server speaks first (SMTP, FTP, IMAP, POP3) says before the guest
    has said anything: the runner sends it right after the accept, and it is the first turn of the conversation. It is
    ``b""`` where the guest speaks first (HTTP), and on a port that is TLS from the first byte, where the banner comes
    after the handshake, encrypted. ``drain()`` gives what the server has to say later without being fed.

    ``pid`` and ``process`` are the owner of the guest's end as the TCP table named it at ``ask_owner`` (None and ""
    until then, and when it named none); ``attribution`` is ``"observed"`` then, else ""; ``attribution_reason``
    says why there is no owner, or no name for it; ``owner`` is what the table said (``OWNER_*``), or "" if unasked.
    """

    def __init__(self, server, local_addr, peer_addr, ts=None):
        self.server = server
        self.local_ip, self.local_port = local_addr
        self.peer_ip, self.peer_port = peer_addr
        self.ts = time.time() if ts is None else ts
        self._clock = time.monotonic()
        self._pace = net_pcap.TurnClock()   # where the capture will put the turns kept so far
        self._on_wire = self._pace.at
        self.name = server.name_for(self.local_ip)
        self.sni = ""
        self.error = ""
        self.greeting = b""
        self.pid = None
        self.process = ""
        self.attribution = ""
        self.attribution_reason = ""
        self.owner = ""
        self._owner_from = None         # a proxy connection whose owner this one has (ProxyConnection)
        self.done = False
        self.closed = False
        self._first = True
        self._tls = None
        self._turns = []
        self._room = {"c": _STREAM_ROOM, "s": _STREAM_ROOM}
        self._plain = []
        self._plain_room = {"c": net_flows.MAX_STREAM_BYTES, "s": net_flows.MAX_STREAM_BYTES}
        self._plain_capped = False
        self._outbox = []
        self._opened_by = "c"           # who sent the SYN; "s" for a connection a server dialled to the guest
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
            self._outbox = []
            if self._tls is not None:
                self.server._forget(self._tls.obj)
        writer = self.server.ctx.writer
        if writer is not None:
            writer.conversation(self.ts, self.local_ip, self.local_port, self.peer_port, self._turns,
                                opened_by=self._opened_by)
        recorder = self.server.ctx.recorder
        if recorder is not None and self._plain:
            for event in self._plain_events():
                event.setdefault("sport", self.peer_port)   # which connection: the analysis budgets per flow
                self._owned(event)
                recorder(event)

    def ask_owner(self, ops, own_pids=()):
        """Ask ``ops.tcp_owner`` once who owns the guest's end of this connection, and its image once if it names
        someone; returns ``owner`` (``OWNER_*``). The guest's end goes first (Ruling 88): asked with ours, Windows
        finds this program's row and answers its own pid, with no error. Asked from the guest's end, a pid of
        ``own_pids`` is TDC's own client (the tool-update check reaching the fake internet): it is the owner,
        counted as ``OWNER_OWN_PID``, so that its events are TDC's own. Nothing raises out of here: a table that
        cannot be read is ``OWNER_FAILED`` with the reason, and the connection is served as if it had not been
        asked."""
        if self.owner:
            return self.owner
        via = self._owner_from
        if via is not None:
            # Through the proxy: the TCP table lists the guest's connection to the proxy on the loopback, not this one.
            self.owner = via.ask_owner(ops, own_pids)
            self.pid, self.process, self.attribution = via.pid, via.process, via.attribution
            self.attribution_reason = "; ".join(x for x in (
                "through the system proxy: the owner of the connection %s:%s to the proxy at %s:%s"
                % (via.peer_ip, via.peer_port, via.local_ip, via.local_port), via.attribution_reason) if x)
            return self.owner
        try:
            pid = ops.tcp_owner(self.peer_ip, self.peer_port, self.local_ip, self.local_port)
        except Exception as exc:        # noqa: BLE001 - asked in the connection's thread, which must serve it
            self.owner = OWNER_FAILED
            self.attribution_reason = "the TCP table could not be read at the accept: %s" % _text_of(exc)
            return self.owner
        if pid is None:
            self.owner = OWNER_NO_ROW
            self.attribution_reason = ("the TCP table had no row for the guest's end %s:%s at the accept (the "
                                       "connection had ended, or was not listed yet)" % (self.peer_ip, self.peer_port))
        else:
            own = pid in own_pids
            self.owner = OWNER_OWN_PID if own else OWNER_OBSERVED
            self.pid, self.attribution = pid, "observed"
            said = ("the TCP table named this program's own pid %s for the guest's end: TDC's own connection"
                    % pid) if own else ""
            self.attribution_reason = said
            try:
                self.process = ntpath.basename(ops.process_image(pid) or "")
            except Exception as exc:    # noqa: BLE001 - the pid is the answer; the name is a convenience
                self.attribution_reason = "; ".join(x for x in (said, "the image of pid %s could not be read: %s"
                                                                % (pid, _text_of(exc))) if x)
            else:
                if not self.process:
                    self.attribution_reason = "; ".join(x for x in (said, "pid %s had no image to read (it had "
                                                                          "ended)" % pid) if x)
        return self.owner

    def _owned(self, event):
        """Put the owner the table named on an event of this connection; one without stays for the stop."""
        if self.pid is not None:
            event["pid"], event["process"], event["attribution"] = self.pid, self.process, self.attribution
            event["attribution_reason"] = self.attribution_reason

    def drain(self):
        """What the server has to send that no ``feed`` answered, or ``b""``: FTP's ``226`` once a data connection
        has ended is said on the control connection, which the guest did not write to. The runner calls it after a
        ``feed`` and whenever it waits on the connection; ``done`` may have become True without a ``feed`` too."""
        with self._lock:
            if self.closed or not self._outbox:
                return b""
            plain, self._outbox = b"".join(self._outbox), []
            if self._tls is None:
                out = plain
            elif self._tls.established and not self._tls.failed:
                self._keep_plain("s", plain)
                out = self._tls.send(plain)
            else:
                out = b""
            self._keep_raw("s", out)
            return out

    # --- for the protocols ---

    def _on_data(self, data):
        raise NotImplementedError

    def _on_established(self):
        """Plaintext to send as soon as a TLS handshake is complete: the banner of a port that is TLS from the
        first byte (465, 993, 995), which comes encrypted. Nothing by default."""
        return b""

    def _push(self, data):
        """Queue ``data`` for ``drain``; for another connection's thread (an FTP data connection that ended)."""
        with self._lock:
            if not self.closed and data:
                self._outbox.append(data)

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
        """When it is, on the one timeline the capture and the recorder share: the real time since the connection
        opened, but never before the capture puts the last turn kept (the capture spaces a conversation out from
        its SYN, so a fast request would otherwise come before the handshake that carried it)."""
        elapsed = time.monotonic() - self._clock
        if elapsed * 1000000.0 >= self._on_wire:
            return self.ts + elapsed
        return (round(self.ts * 1000000.0) + self._on_wire) / 1000000.0   # the microsecond the capture writes

    # --- internals ---

    def _tls_feed(self, data):
        tls = self._tls
        if tls.failed:
            return b""
        was_established = tls.established
        plain, out = tls.receive(data)
        if tls.established and not was_established:
            self.server._forget(tls.obj)
            hello = b"" if self.done else self._on_established()
            if hello:
                self._keep_plain("s", hello)
                out += tls.send(hello)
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
            self._on_wire = self._pace.advance(direction, len(data))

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
    """An HTTP/1.x connection: requests in order, each answered as soon as it is whole. A request the server answered
    with ``101`` turns the rest of the connection into WebSocket frames (``_WebSocketFrames``)."""

    def __init__(self, *args):
        super().__init__(*args)
        self._buffer = bytearray()
        self._pending = None            # (method, target, version, pairs) of a request whose body is still coming
        self._body = bytearray()
        self._remaining = 0
        self._ws = None

    def _on_data(self, data):
        if self._ws is not None:
            return self._ws.feed(data)
        self._buffer += data
        out = []
        try:
            while not self.done and self._ws is None:
                request = self._next_request()
                if request is None:
                    break
                answer = self.server.answer(request, self)
                out.append(answer)
                if request.close:
                    self.done = True
                elif answer.startswith(_SWITCHING):
                    self._ws = _WebSocketFrames(self)
        except _NotHttp:
            self.done = True
        if self._ws is not None and self._buffer and not self.done:
            rest, self._buffer = bytes(self._buffer), bytearray()
            out.append(self._ws.feed(rest))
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
    address the server name of TLS or else the Host header, and with neither the address itself.

    Two requests are not answered as pages. A WebSocket upgrade is accepted (``101``) and the connection carries
    frames from then on. A DNS query to a known DNS-over-HTTPS service (``DOH_HOSTS``, on ``/dns-query`` or
    ``/resolve``), or to ``/dns-query`` anywhere in the form RFC 8484 gives it, is answered by ``DohServer``'s logic:
    a sample that resolves its C2 over HTTPS, to stay out of the DNS logs, gets the same address as over DNS.
    ``dns`` is the session's ``net_resolve.DnsServer``, so its summary counts those queries too; without one the
    server makes its own.
    """

    tls = True
    connection_class = HttpConnection

    def __init__(self, ctx, dns=None):
        super().__init__(ctx)
        self.doh = _Doh(ctx, dns)

    def answer(self, request, conn):
        name = conn.name or conn.sni or request.host or conn.local_ip
        response = self._special(name, request, conn)
        if response is None:
            response = answer_for(name, request, self.ctx)
        if response is None:
            return NO_TASK
        if request.method == "HEAD":
            response = response.split(b"\r\n\r\n", 1)[0] + b"\r\n\r\n"
        return response

    def _special(self, name, request, conn):
        if _websocket_key(request) is not None:
            return _upgrade(request)
        if self._is_doh(name, request):
            return self.doh.answer(name, request, conn)
        return None

    def _is_doh(self, name, request):
        return _is_doh(name, request)


# --- DNS over HTTPS ------------------------------------------------------------------------------------------------

# The public DNS-over-HTTPS services a sample, or the browser it rides in, asks by name. Matched on label boundaries,
# as the answers are. The addresses are there for a client that asks one by address (``https://1.1.1.1/dns-query``).
DOH_HOSTS = (
    "dns.google", "dns.google.com", "8888.google",
    "cloudflare-dns.com", "one.one.one.one", "1dot1dot1dot1.cloudflare-dns.com",
    "dns.quad9.net", "dns9.quad9.net", "dns10.quad9.net", "dns11.quad9.net",
    "doh.opendns.com", "doh.familyshield.opendns.com", "doh.umbrella.com",
    "dns.adguard.com", "dns.adguard-dns.com", "doh.cleanbrowsing.org", "dns.nextdns.io",
    "doh.dns.sb", "dns.alidns.com", "doh.pub", "doh.360.cn", "dns.twnic.tw", "doh.mullvad.net",
    "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220",
)
DOH_PATHS = ("/dns-query", "/resolve")
DNS_MESSAGE = "application/dns-message"
DNS_JSON = "application/dns-json"

_BASE64URL = re.compile(r"[A-Za-z0-9_-]*\Z")
_QTYPE_CODES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33,
                "HTTPS": 65, "ANY": 255}


def _is_doh(name, request):
    """A known service on one of its DoH paths, or ``/dns-query`` anywhere with a query in RFC 8484's form."""
    path = request.path.rstrip("/") or "/"
    if path not in DOH_PATHS:
        return False
    key = str(name).rstrip(".").lower()
    if any(key == host or key.endswith("." + host) for host in DOH_HOSTS):
        return True
    if path != "/dns-query":
        return False
    params = urllib.parse.parse_qs(request.query, keep_blank_values=True)
    wanted = request.headers.get("content-type", "") + " " + request.headers.get("accept", "")
    return "dns" in params or DNS_MESSAGE in wanted.lower() or DNS_JSON in wanted.lower()


def _response(status, reason, content_type, body, extra=()):
    head = ["HTTP/1.1 %d %s" % (status, reason), "Content-Type: %s" % content_type,
            "Content-Length: %d" % len(body)] + list(extra)
    return ("\r\n".join(head) + "\r\n\r\n").encode("latin-1") + body


def _bad_request(text="Bad Request"):
    return _response(400, "Bad Request", "text/plain; charset=utf-8", text.encode("ascii"))


class _DnsFlow(net_flows.Flow):
    """A DoH query and its reply as the UDP flow ``net_dns`` reads; built here, never written to the capture."""

    def __init__(self, conn, query, reply, ts):
        super().__init__("udp", (conn.peer_ip, conn.peer_port), (conn.local_ip, _DNS_PORT), ts, False)
        self.packets = [(ts, "c", query)] + ([(ts + 0.001, "s", reply)] if reply else [])


class _Doh:
    """The answer to a DNS-over-HTTPS request, by the DNS server's own logic.

    The query is answered by ``net_resolve.DnsServer.answer`` with ``capture=False``: on the wire it was HTTPS, and
    the capture has that connection; a pair of DNS datagrams written for it would be traffic that never was. What the
    lookup was goes to the recorder instead, as the ``dns`` event ``net_dns`` makes of a query and its reply, with
    ``doh`` True, ``doh_server`` the service's name, ``tls`` and the real ``port``.
    """

    def __init__(self, ctx, dns=None):
        self.ctx = ctx
        self._dns = dns
        self._lock = threading.Lock()

    @property
    def dns(self):
        with self._lock:
            if self._dns is None:
                self._dns = net_resolve.DnsServer(self.ctx)
            return self._dns

    def answer(self, name, request, conn):
        if request.method not in ("GET", "POST", "HEAD"):
            return _response(405, "Method Not Allowed", "text/plain; charset=utf-8", b"Method Not Allowed",
                             ["Allow: GET, POST"])
        params = urllib.parse.parse_qs(request.query, keep_blank_values=True)
        content_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
        as_json = False
        if request.method == "POST":
            if content_type != DNS_MESSAGE:
                return _response(415, "Unsupported Media Type", "text/plain; charset=utf-8", b"Unsupported Media Type")
            wire = request.body
        elif "dns" in params:
            wire = _from_base64url(params["dns"][0])
        elif "name" in params:
            wire = _json_query(params["name"][0], (params.get("type") or ["A"])[0])
            as_json = True
        else:
            wire = None
        question = _question(wire)
        if question is None:
            return _bad_request()
        ts = conn._now()
        reply = self.dns.answer(wire, (conn.local_ip, conn.local_port), (conn.peer_ip, conn.peer_port), ts,
                                capture=False)
        if reply is None:
            reply = _servfail(question)
        self._record(conn, name, wire, reply, ts)
        if as_json:
            accept = request.headers.get("accept", "").lower()
            ctype = DNS_JSON if DNS_JSON in accept else "application/json"
            return _response(200, "OK", ctype, _as_json(reply), ["Cache-Control: max-age=%d" % _ttl(reply)])
        return _response(200, "OK", DNS_MESSAGE, reply, ["Cache-Control: max-age=%d" % _ttl(reply)])

    def _record(self, conn, name, query, reply, ts):
        recorder = self.ctx.recorder
        if recorder is None:
            return
        for event in net_dns.events_from_flow(_DnsFlow(conn, query, reply, ts)):
            event["port"] = conn.local_port
            event["doh"] = True
            event["doh_server"] = name
            event["tls"] = conn.tls
            event.setdefault("sport", conn.peer_port)
            conn._owned(event)
            recorder(event)


def _from_base64url(text):
    text = text.strip()
    if not _BASE64URL.match(text):
        return None
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (ValueError, binascii.Error):
        return None


def _json_query(name, qtype):
    """The wire query the JSON API's ``name`` and ``type`` stand for, or None."""
    qtype = qtype.strip().upper()
    code = int(qtype) if qtype.isdigit() and 0 < int(qtype) < 65536 else _QTYPE_CODES.get(qtype)
    name = name.strip().rstrip(".")
    if code is None or not name or len(name) > 253:
        return None
    try:
        msg = dpkt.dns.DNS(id=0, qr=dpkt.dns.DNS_Q, opcode=dpkt.dns.DNS_QUERY, rd=1)
        msg.qd = [dpkt.dns.DNS.Q(name=name, type=code, cls=dpkt.dns.DNS_IN)]
        return bytes(msg)
    except Exception:           # a name dpkt cannot write is not a name to ask for
        return None


def _question(wire):
    """The first question of a DNS query, or None for what is not one (a reply, a message without a question)."""
    if not wire:
        return None
    try:
        msg = dpkt.dns.DNS(bytes(wire))
    except Exception:           # whatever bytes that are not DNS make the parser raise
        return None
    if msg.qr != dpkt.dns.DNS_Q or not msg.qd:
        return None
    return msg


def _servfail(query):
    """SERVFAIL for a query the DNS server leaves unanswered (a name let through, which is not resolved before Phase
    3): over UDP the guest would wait for the timeout, over HTTP it would wait for a response that never comes."""
    reply = dpkt.dns.DNS(id=query.id, qr=dpkt.dns.DNS_R, opcode=query.opcode, rd=query.rd, ra=1,
                         rcode=dpkt.dns.DNS_RCODE_SERVFAIL)
    reply.qd = query.qd[:1]
    return bytes(reply)


def _ttl(reply):
    try:
        return min([rr.ttl for rr in dpkt.dns.DNS(reply).an] or [net_resolve.TTL])
    except Exception:           # a reply the server built is readable; this is for the one that is not
        return net_resolve.TTL


def _as_json(reply):
    """A DNS reply in the JSON form Google's and Cloudflare's resolvers answer with."""
    msg = dpkt.dns.DNS(reply)
    out = {"Status": msg.rcode, "TC": bool(msg.tc), "RD": bool(msg.rd), "RA": bool(msg.ra), "AD": False,
           "CD": False, "Question": [{"name": q.name.rstrip(".") + ".", "type": q.type} for q in msg.qd]}
    answers = []
    for rr in msg.an:
        data = socket.inet_ntoa(rr.rdata) if rr.type == dpkt.dns.DNS_A and len(rr.rdata) == 4 else rr.rdata.hex()
        answers.append({"name": rr.name.rstrip(".") + ".", "type": rr.type, "TTL": rr.ttl, "data": data})
    if answers:
        out["Answer"] = answers
    return json.dumps(out, separators=(",", ":")).encode("ascii")


class DohServer(HttpServer):
    """An HTTP server where every request on a DoH path is a DNS query, whatever the host: for a port or an address
    the runner knows a DoH client asks (the resolver a sample was configured with). ``HttpServer`` answers the known
    services the same way; this one does not need the name to be one of them."""

    def _is_doh(self, name, request):
        return (request.path.rstrip("/") or "/") in DOH_PATHS


# --- WebSocket -----------------------------------------------------------------------------------------------------

_WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_SWITCHING = b"HTTP/1.1 101 "


def _websocket_key(request):
    """The client's ``Sec-WebSocket-Key`` when ``request`` is a WebSocket opening handshake (RFC 6455 4.1), else
    None. A key that is not 16 bytes in base64 is not a handshake."""
    headers = request.headers
    tokens = {t.strip().lower() for t in headers.get("connection", "").split(",")}
    if (request.method != "GET" or request.version < (1, 1) or "upgrade" not in tokens
            or "websocket" not in headers.get("upgrade", "").lower()):
        return None
    key = headers.get("sec-websocket-key", "").strip()
    try:
        if len(base64.b64decode(key, validate=True)) != 16:
            return None
    except (ValueError, binascii.Error):
        return None
    return key


def _upgrade(request):
    """``101`` with the accept value RFC 6455 derives from the key; the first subprotocol offered is taken, because
    a client that asked for one may refuse a server that names none. A version other than 13 gets ``426`` with the
    version this server speaks, as the RFC says."""
    version = request.headers.get("sec-websocket-version", "13").strip()
    if version != "13":
        return _response(426, "Upgrade Required", "text/plain; charset=utf-8", b"Upgrade Required",
                         ["Sec-WebSocket-Version: 13"])
    key = _websocket_key(request).encode("ascii")
    accept = base64.b64encode(hashlib.sha1(key + _WS_GUID).digest()).decode("ascii")
    lines = ["HTTP/1.1 101 Switching Protocols", "Upgrade: websocket", "Connection: Upgrade",
             "Sec-WebSocket-Accept: " + accept]
    offered = [p.strip() for p in request.headers.get("sec-websocket-protocol", "").split(",") if p.strip()]
    if offered:
        lines.append("Sec-WebSocket-Protocol: " + offered[0])
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")


class _WebSocketFrames:
    """The frames of an upgraded connection, read as they come: a Ping is answered with a Pong of its payload, a
    Close with a Close of its status code (and the connection is done), and nothing else is answered. Data frames are
    passed over without being held, so a frame of any size costs nothing; what they said is in the capture (or, over
    TLS, in the recorder's ``websocket`` event) because the connection keeps its bytes. What is not a frame ends it."""

    def __init__(self, conn):
        self.conn = conn
        self.buffer = bytearray()
        self.skip = 0

    def feed(self, data):
        self.buffer += data
        out = []
        while not self.conn.done:
            if self.skip:
                take = min(self.skip, len(self.buffer))
                del self.buffer[:take]
                self.skip -= take
                if self.skip:
                    break
                continue
            frame = self._header()
            if frame is None:
                break
            opcode, size, head = frame
            if opcode >= 8:
                if len(self.buffer) < head + size:
                    break
                payload = self._unmask(bytes(self.buffer[head:head + size]))
                del self.buffer[:head + size]
                out.append(self._control(opcode, payload))
            else:
                del self.buffer[:head]
                self.skip = size
        if self.conn.done:
            self.buffer = bytearray()
        return b"".join(out)

    def _header(self):
        """``(opcode, payload size, header size)`` of the frame at the start, or None while it is incomplete. What
        cannot be a frame (a reserved opcode, a control frame over 125 bytes or fragmented) ends the connection."""
        buf = self.buffer
        if len(buf) < 2:
            return None
        b0, b1 = buf[0], buf[1]
        opcode = b0 & 0x0F
        size = b1 & 0x7F
        head = 2 + {126: 2, 127: 8}.get(size, 0) + (4 if b1 & 0x80 else 0)
        if opcode in (3, 4, 5, 6, 7) or opcode > 10 or (opcode >= 8 and (size > 125 or not b0 & 0x80)):
            self.conn.done = True
            return None
        if len(buf) < head:
            return None
        if size == 126:
            size = int.from_bytes(buf[2:4], "big")
        elif size == 127:
            size = int.from_bytes(buf[2:10], "big") & ((1 << 63) - 1)
        self._mask = bytes(buf[head - 4:head]) if b1 & 0x80 else b""
        return opcode, size, head

    def _unmask(self, payload):
        if not self._mask:
            return payload
        return bytes(b ^ self._mask[i % 4] for i, b in enumerate(payload))

    def _control(self, opcode, payload):
        if opcode == 9:                         # Ping
            return bytes([0x8A, len(payload)]) + payload
        if opcode == 8:                         # Close: echo the status code, then nothing more
            self.conn.done = True
            code = payload[:2] if len(payload) >= 2 else b""
            return bytes([0x88, len(code)]) + code
        return b""                              # Pong: nothing to say


class WebSocketServer(HttpServer):
    """An HTTP server for a port that only speaks WebSocket: the upgrade is accepted as by every ``HttpServer``, and
    a request that is not one gets ``426 Upgrade Required``, as a WebSocket-only endpoint answers it."""

    def _special(self, name, request, conn):
        response = super()._special(name, request, conn)
        if response is None:
            response = _response(426, "Upgrade Required", "text/plain; charset=utf-8", b"Upgrade Required",
                                 ["Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Version: 13"])
        return response


# --- the proxy of the system proxy (Ruling 178) --------------------------------------------------------------------

PROXY_HOST = net_system.PROXY_HOST
PROXY_PORT = net_system.PROXY_PORT
MAX_PROXY_NAMES = 200               # names listed in the proxy's summary; the rest are counted
_ESTABLISHED = b"HTTP/1.1 200 Connection established\r\n\r\n"
_HOSTNAME = re.compile(r"[a-z0-9_](?:[a-z0-9_.-]{0,251}[a-z0-9_])?\Z")


def _bad_gateway():
    return _response(502, "Bad Gateway", "text/plain; charset=utf-8", b"Bad Gateway")


def _authority(text, default_port):
    """``(host, port)`` of ``host[:port]`` or ``[v6][:port]``, the host lower case without its root dot, or None."""
    text = (text or "").strip()
    if text.startswith("["):
        host, sep, rest = text[1:].partition("]")
        if not sep or (rest and not rest.startswith(":")):
            return None
        port = rest[1:] if rest else ""
    elif text.count(":") == 1:
        host, _sep, port = text.partition(":")
    else:
        host, port = text, ""
    if port == "":
        number = default_port
    elif port.isdigit() and 0 < int(port) < 65536:
        number = int(port)
    else:
        return None
    host = host.strip().rstrip(".").lower()
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not _HOSTNAME.match(host):
            return None
    return (host, number) if number is not None else None


class ProxyConnection(Connection):
    """One connection to the proxy on the loopback. Each request names where it goes: an absolute URI
    (``GET http://name[:port]/path``), a ``CONNECT name:port``, or (a client that talks to the proxy as to a server)
    the Host header. That is a connection of the HTTP server to the name's own address and that port (``inner``),
    made here, fed the request (its request line in origin form) and its body as they come, whose answer is this
    connection's. After a ``CONNECT`` every byte both ways is the inner connection's: TLS is terminated there with a
    certificate for the name, as on any connection to that address. Keep-alive to another name closes the inner
    connection and opens the next one.

    The inner connections are what the capture and the recorder get, as connections from the guest's port to the
    name's address; this one writes nothing (it would be each request twice). Their owner is this connection's, whose
    guest end is the one the TCP table lists (``ask_owner``)."""

    def __init__(self, *args):
        super().__init__(*args)
        self._buffer = bytearray()
        self._inners = []
        self._current = None            # the inner connection of the request (or tunnel) under way
        self._key = None
        self._passing = 0               # body bytes of the current request still to pass on
        self._tunnel = False

    def _keep_raw(self, direction, data):
        pass                            # not in the capture: the inner connections are

    def _on_data(self, data):
        if self._tunnel:
            return self._through(data)
        self._buffer += data
        out = []
        while not self.done:
            if self._passing:
                take = min(self._passing, len(self._buffer))
                if not take:
                    break
                chunk = bytes(self._buffer[:take])
                del self._buffer[:take]
                self._passing -= take
                out.append(self._through(chunk))
                continue
            try:
                head = _read_head(self._buffer)
            except _NotHttp:
                self._refuse()
                break
            if head is None:
                break
            answer = self._request(*head)
            if answer is None:
                break                   # a chunked body still coming
            out.append(answer)
        if self.done:
            self._buffer = bytearray()
        return b"".join(out)

    def _request(self, method, target, version, pairs, end):
        """The answer to the request whose head ends at ``end``: what the inner connection said, 200 for a tunnel,
        400 for what cannot be routed, 502 for a name that gets no address; None while a chunked body is incomplete."""
        if method == "CONNECT":
            route = _authority(target, None)
            if route is None:
                return self._refuse(_bad_request())
            if not self._open(route[0], route[1]):
                return self._refuse(_bad_gateway(), refused=False)
            del self._buffer[:end]
            self._tunnel = True
            self.server._count("tunnels")
            rest, self._buffer = bytes(self._buffer), bytearray()
            return _ESTABLISHED + (self._through(rest) if rest else b"")
        route = self._route(target, pairs)
        if route is None:
            return self._refuse(_bad_request())
        host, port, path = route
        lower = {name.lower(): value for name, value in pairs}
        if "chunked" in lower.get("transfer-encoding", "").lower():
            try:
                found = _read_chunked(self._buffer, end)
            except _NotHttp:
                return self._refuse()
            if found is None:
                if len(self._buffer) > MAX_CHUNKED:
                    return self._refuse()
                return None
            body_end, length = found[1], 0
        else:
            text = lower.get("content-length", "0").strip()
            body_end, length = end, int(text) if text.isdigit() else 0
        if not self._open(host, port):
            return self._refuse(_bad_gateway(), refused=False)
        head = bytes(self._buffer[:end])
        line, sep, rest = head.partition(b"\n")
        first = "%s %s" % (method, path) + (" HTTP/%d.%d" % version if version != (0, 9) else "")
        request = first.encode("latin-1") + (b"\r\n" if line.endswith(b"\r") else b"\n") + rest
        request += bytes(self._buffer[end:body_end])
        del self._buffer[:body_end]
        self._passing = length
        self.server._count("requests")
        return self._through(request)

    def _route(self, target, pairs):
        """``(host, port, path)`` of an absolute URI, or of an origin-form target with its Host header; else None."""
        lower = target.lower()
        if lower.startswith(("http://", "https://")):
            scheme, _sep, rest = target.partition("://")
            authority, slash, tail = rest.partition("/")
            authority = authority.rpartition("@")[2]
            route = _authority(authority, 443 if scheme.lower() == "https" else 80)
            return None if route is None else (route[0], route[1], "/" + tail if slash else "/")
        if "://" in target or not target.startswith("/"):
            return None
        host = next((value for name, value in pairs if name.lower() == "host"), "")
        route = _authority(host, 80)
        return None if route is None else (route[0], route[1], target)

    def _open(self, host, port):
        """The inner connection for ``host``:``port``: the one under way when it is that, else a new one (the one
        before is closed and so written). False when the host gets no address."""
        try:
            address, name = self.server._address_of(host)
        except Exception:               # noqa: BLE001 - a stopped diverter, a refused name: nothing to connect to
            return False
        key = (address, port, name)
        current = self._current
        if current is not None and key == self._key and not current.done and not current.closed:
            return True
        if current is not None:
            current.close()
        http = self.server.http
        inner = http.connection_class(http, (address, port), (self.peer_ip, self.peer_port), None)
        inner._owner_from = self
        if inner.name is None and name:
            inner.name = name           # the shared address names nobody: the request did
        self._current, self._key = inner, key
        # only the open ones (``feed`` holds the lock): a closed inner connection is written and needs nothing more
        # (final review I4)
        self._inners = [i for i in self._inners if not i.closed]
        self._inners.append(inner)
        self.server._note(name or address)
        for hook in list(self.server.on_inner):
            try:
                hook(inner)
            except Exception:           # noqa: BLE001 - the runner's bookkeeping must not cost the request
                pass
        return True

    def _through(self, data):
        inner = self._current
        out = inner.feed(data)
        out += inner.drain()
        if inner.done:
            self.done = True            # the client said close, the server ended, or TLS failed
        return out

    def _refuse(self, answer=b"", refused=True):
        if refused:
            self.server._count("refused")
        self.done = True
        return answer

    def close(self):
        with self._lock:
            if self.closed:
                return
            self.closed = True
            self.done = True
            inners = list(self._inners)
        for inner in inners:
            inner.close()


class ProxyServer(_Server):
    """The proxy the system proxy points at (``PROXY_HOST``:``PROXY_PORT``), for the programs that follow it
    (WinINet, WinHTTP, .NET): ``ProxyConnection`` routes each request to ``http`` (the session's ``HttpServer``),
    at the address the diverter hands the name out with (``address_for``, so the name is the diverter's as if it had
    been looked up), an IPv4 literal at itself, an IPv6 one at the shared address. ``on_inner`` are called with each
    inner connection as it is made (the runner tracks it, the network counts the contact); ``summary()`` is the
    report's."""

    tls = False
    connection_class = ProxyConnection

    def __init__(self, ctx, http=None):
        super().__init__(ctx)
        self.http = http if http is not None else HttpServer(ctx)
        self.on_inner = []
        self._counts = collections.Counter()
        self._names = []
        self._names_seen = set()
        self._names_more = 0
        self._addresses = []

    def begin_exchange(self, local_addr, peer_addr, ts=None):
        self._count("connections")
        return super().begin_exchange(local_addr, peer_addr, ts)

    def _address_of(self, host):
        try:
            literal = ipaddress.ip_address(host)
        except ValueError:
            literal = None
        diverter = self.ctx.diverter
        if literal is not None and literal.version == 4:
            return str(literal), None
        if diverter is None:
            raise RuntimeError("no diverter")
        if literal is not None:
            return diverter.shared, None
        return diverter.address_for(host), host

    def _count(self, what):
        with self._lock:
            self._counts[what] += 1

    def _note(self, target):
        """List ``target`` once, up to ``MAX_PROXY_NAMES`` names and as many addresses; past that it is only counted
        (each time it is asked for: what is not listed is not remembered either, so that a sample cannot make the
        proxy's memory grow, final review I4)."""
        with self._lock:
            if target in self._names_seen:
                return
            try:
                ipaddress.ip_address(target)
                listed = self._addresses
            except ValueError:
                listed = self._names
            if len(listed) < MAX_PROXY_NAMES:
                self._names_seen.add(target)
                listed.append(target)
            else:
                self._names_more += 1

    def summary(self):
        with self._lock:
            return {"listen": "%s:%d" % (PROXY_HOST, PROXY_PORT), "connections": self._counts["connections"],
                    "requests": self._counts["requests"], "tunnels": self._counts["tunnels"],
                    "refused": self._counts["refused"], "names": sorted(self._names),
                    "addresses": sorted(self._addresses), "more": self._names_more}


# --- what the runner binds before the sample starts ----------------------------------------------------------------

# Which server serves which port. HTTP covers HTTPS too: TLS is recognised by its first byte on any port.
SERVICE_PORTS = collections.OrderedDict([
    ("http", (80, 443, 8000, 8008, 8080, 8081, 8443, 8888)),
    ("smtp", (25, 465, 587, 2525)),
    ("ftp", (21, 990, 2121)),
    ("imap", (143, 993)),
    ("pop3", (110, 995)),
])

# The TCP ports listened on from the start: every port a server above serves, and the ports commodity C2 uses by
# default, so that a sample's first connection finds a listener and is not refused before a catch-all could take it:
# 4444 (Metasploit's reverse shell), 4782 (Quasar), 5552 (njRAT), 6606/7707/8808 (AsyncRAT), 1604 (DarkComet),
# 6667 (IRC bots), 9001 (Tor's ORPort, which some samples dial directly), 1337 and 31337 (hand-picked by many kits).
PREBOUND_TCP = tuple(sorted(set(port for ports in SERVICE_PORTS.values() for port in ports)
                            | {1337, 1604, 4444, 4782, 5552, 6606, 6667, 7707, 8808, 9001, 31337}))

# The UDP ports listened on from the start: DNS and what a Windows machine and its samples send on their own (NTP 123,
# NetBIOS 137, SNMP 161, IKE 500, SSDP 1900, mDNS 5353), and the UDP C2 and tunnels use: TFTP 69 (droppers fetch
# stages with tftp.exe), QUIC on 443, OpenVPN 1194, IKE NAT traversal 4500 and WireGuard 51820 (Sliver's wg
# transport). Who answers the ports other than 53: net_catchall.UdpResponder, which answers NTP and only NTP.
PREBOUND_UDP = (53, 69, 123, 137, 161, 443, 500, 1194, 1900, 4500, 5353, 51820)


# The mail and FTP servers live in net_mail, which builds on the connection layer above; they are named here, where
# the plan names every server. Imported on first use, because net_mail imports this module.
_MAIL_NAMES = frozenset(("SmtpServer", "FtpServer", "ImapServer", "Pop3Server", "FtpDataConnection", "DataEndpoint",
                         "uploads", "MAX_LINE", "MAX_FILE_BYTES", "MAX_FILES_BYTES", "PASSIVE_PORTS"))


# The catch-all, the server of every port no server above takes, lives in net_catchall for the same reason.
_CATCHALL_NAMES = frozenset(("CatchAll",))


def __getattr__(name):
    if name in _MAIL_NAMES:
        import net_mail
        return getattr(net_mail, name)
    if name in _CATCHALL_NAMES:
        import net_catchall
        return getattr(net_catchall, name)
    raise AttributeError("module %r has no attribute %r" % (__name__, name))
