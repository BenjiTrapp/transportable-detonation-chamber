"""The fake internet on every other port: the catch-all, the profile of a protocol nobody has a parser for, the ports
bound when a sample tries one, and the UDP ports where only NTP answers.

**The catch-all.** A sample's C2 does not have to speak on a port a server was written for. ``CatchAll`` is the
server of a port no other server takes, one instance per bound port, and decides what it hears by the first bytes of
a connection, not by the port:

  * ``0x16`` (a TLS handshake record) is TLS, terminated as ``net_servers`` does it, and what comes out of it is
    sniffed again: a beacon on 8443 or 4444 is HTTPS as often as not.
  * An HTTP method and a space is HTTP, answered by the HTTP server's own logic (``NO_TASK``, ``CREDIBLE``, DNS over
    HTTPS, WebSocket): ``CatchAll`` is an ``HttpServer``, so there is no second copy of any of it. The cost is in the
    other direction: a raw protocol that happens to begin with ``GET `` gets an HTTP answer.
  * Anything else is raw: recorded and profiled, and **not answered**. An answer would be a guess at a protocol
    nobody knows, and a wrong answer can make a sample stop where silence makes it wait and say more. The connection
    stays open for the guest to end.

The sniff waits while the bytes could still become a method (``G``, ``PO``), so a client that writes a byte at a time
is read the same as one that writes the line at once; bytes still undecided when the connection ends are raw.

What goes where is as for every server: the bytes on the wire are the capture, so a plaintext raw protocol is in the
pcap and ``analyze_pcap`` gives it the ``raw`` event ``net_raw`` makes. The plaintext of a TLS connection is not in the
pcap; it goes to the session's ``recorder``, as ``net_http``'s events when it was HTTP and as ``net_raw``'s ``raw``
events (``net_raw.events_from_flow`` on the decrypted streams, with ``tls`` True) when it was not: the same events a
capture of the same bytes in the clear would have given.

**The profile** (``CatchAll.profile``) is the shape of the unknown protocol over every raw connection the instance
served: how it is framed, by which delimiter, how random it looks, whether it beats on a rhythm, and how much went
each way. It is measured by ``net_raw`` itself, on the streams of all those connections one after the other, so the
catch-all's ``framing`` and ``entropy`` mean exactly what a ``raw`` event's do and its heartbeat is
``net_behavior.periodicity``, the project's one judgement of a rhythm. Joining the connections is what lets a beacon
that sends one length-prefixed message per connection be seen as length-prefixed: one message proves no framing, four
of them in a row do. What cannot be measured is None, never a guess: a direction without bytes has no framing, a
handful of bytes has no meaningful randomness, a single message has no interval.

**Ports bound on demand.** A sample that connects to one of our addresses on a port nothing listens on is refused
before any server could hear it. The TCP table shows the attempt: a row in SYN-SENT (``SystemOps.syn_sent``), for as
long as the SYN goes unanswered, and Windows retries a refused SYN for about a second before it gives up. The
runner reads the table in a loop (``SynSentWatch.poll``); ``decide_syn_sent`` turns the rows into what to do, and
``OnDemandPorts.bind_on_demand`` records the port for binding (the runner's ``bind`` callable opens the listener and
gives it a catch-all), at most ``MAX_ON_DEMAND`` of them, with the time and reason of every bind in a log the report
shows. A row to an address outside the fake internet is a sample that chose its own address, with no DNS: the
isolation blocks it, and ``diverter.note_blocked`` makes sure it is seen and not only blocked.

**UDP.** On the UDP ports bound in advance other than DNS, only NTP (123) is answered (``UdpResponder``): Windows sets
its clock over it, and a sample that checks the time before it acts gets the time. Everything else is written to the
capture as the guest sent it, not answered, and counted. A datagram to a port where nothing is bound never reaches
any server here, and nothing records it; ``UDP_GAP`` says so in the summary, so that the report states the gap rather
than hiding it.

Nothing here does I/O of its own, as in ``net_servers``. Nothing a guest sends raises out of ``feed``, ``close`` or
``datagram``, and what is kept for the profile has a budget (``PROFILE_BYTES``, ``PROFILE_MESSAGES``,
``PROFILE_CONNECTIONS``); the byte counts are counted in full.
"""

import collections
import ipaddress
import math
import ntpath
import struct
import threading
import time

import net_behavior
import net_flows
import net_raw
import net_servers
from net_pcap import MAX_DATAGRAM
from net_system import FAKE_INTERNET, SystemOpsError

# What the sniff takes for the start of an HTTP request: a method of RFC 9110 or WebDAV, then a space.
HTTP_METHODS = (b"GET", b"HEAD", b"POST", b"PUT", b"DELETE", b"OPTIONS", b"PATCH", b"CONNECT", b"TRACE",
                b"PROPFIND", b"PROPPATCH", b"MKCOL", b"COPY", b"MOVE", b"LOCK", b"UNLOCK")
_METHOD_STARTS = tuple(method + b" " for method in HTTP_METHODS)

PROFILE_BYTES = 1024 * 1024         # bytes per direction an instance keeps for its profile; four net_raw windows
PROFILE_MESSAGES = 10000            # sends an instance keeps for its profile, both directions together
PROFILE_CONNECTIONS = 4096          # raw connections an instance keeps a record of; the rest are only counted
MIN_ENTROPY_BYTES = 512             # fewer bytes say too little about randomness to call them encrypted-looking
ENTROPY_MARGIN = 0.25               # bits per byte below what random data of that size measures

_DIRECTIONS = (("in", "c"), ("out", "s"))


# --- the catch-all -------------------------------------------------------------------------------------------------

def _sniff(data):
    """``"http"`` when ``data`` begins with a method and a space, None while it still could, else ``"raw"``."""
    if data.startswith(_METHOD_STARTS):
        return "http"
    if any(start.startswith(data) for start in _METHOD_STARTS):
        return None
    return "raw"


class _Record:
    """What a raw connection contributes to its instance's profile: its sends as ``(ts, direction, data)``, up to
    the instance's budget, and per direction whether something was left out (then only the prefix is there)."""

    __slots__ = ("packets", "capped")

    def __init__(self):
        self.packets = []
        self.capped = {"c": False, "s": False}


class CatchAllConnection(net_servers.HttpConnection):
    """A connection to the catch-all. ``protocol`` is ``"http"`` or ``"raw"`` once the first bytes have said which,
    and ``""`` until then; ``tls`` says whether it is inside TLS."""

    def __init__(self, *args):
        super().__init__(*args)
        self.protocol = ""
        self._sniffed = bytearray()
        self._sniffed_at = None
        self._record = None
        self.server._opened()

    def _on_data(self, data):
        if self.protocol == "http":
            return super()._on_data(data)
        if self.protocol == "raw":
            self.server._note(self._record, "c", self._now(), data)
            return b""
        if self._sniffed_at is None:
            self._sniffed_at = self._now()
        self._sniffed += data
        verdict = _sniff(bytes(self._sniffed))
        if verdict is None:
            return b""
        held, self._sniffed = bytes(self._sniffed), bytearray()
        self._decide(verdict)
        if verdict == "http":
            return super()._on_data(held)
        self.server._note(self._record, "c", self._sniffed_at, held)
        return b""

    def _decide(self, protocol):
        self.protocol = protocol
        self._record = self.server._decided(protocol, self.tls)

    def close(self):
        with self._lock:
            if not self.closed and not self.protocol and self._sniffed:
                held, self._sniffed = bytes(self._sniffed), bytearray()
                self._decide("raw")
                self.server._note(self._record, "c", self._sniffed_at, held)
        super().close()

    def _plain_events(self):
        if self.protocol == "http":
            return super()._plain_events()
        events = net_raw.events_from_flow(net_servers._PlainFlow(self, self._plain, self._plain_capped))
        for event in events:
            event["tls"] = True
        return events


class CatchAll(net_servers.HttpServer):
    """The server of one port no other server takes (see the module): TLS is terminated, HTTP is answered as the HTTP
    server answers it, anything else is recorded, profiled and not answered. ``port`` is the port it serves, for the
    profile; ``dns`` is the session's DNS server, as for ``HttpServer``."""

    connection_class = CatchAllConnection

    def __init__(self, ctx, port=None, dns=None):
        super().__init__(ctx, dns=dns)
        self.port = port
        self._profile_lock = threading.Lock()
        self._connections = 0
        self._protocols = collections.Counter()
        self._tls = 0
        self._bytes = {"c": 0, "s": 0}
        self._records = []
        self._unrecorded = 0
        self._room = {"c": PROFILE_BYTES, "s": PROFILE_BYTES}
        self._messages = PROFILE_MESSAGES

    # --- what the connections tell it ---

    def _opened(self):
        with self._profile_lock:
            self._connections += 1

    def _decided(self, protocol, tls):
        """Count a connection whose protocol is known; the record a raw one keeps its sends in (None past the cap)."""
        with self._profile_lock:
            self._protocols[protocol] += 1
            if tls:
                self._tls += 1
            if protocol != "raw":
                return None
            if len(self._records) >= PROFILE_CONNECTIONS:
                self._unrecorded += 1
                return None
            record = _Record()
            self._records.append(record)
            return record

    def _note(self, record, direction, ts, data):
        if not data:
            return
        with self._profile_lock:
            self._bytes[direction] += len(data)
            if record is None or record.capped[direction]:
                return
            if len(data) > self._room[direction] or self._messages < 1:
                record.capped[direction] = True
                return
            self._room[direction] -= len(data)
            self._messages -= 1
            record.packets.append((ts, direction, bytes(data)))

    # --- the profile ---

    def profile(self):
        """The shape of the raw protocol on this port, over every connection so far (see the module).

        ``in`` is what the guest sent, ``out`` what was sent back (nothing, so far, for a raw protocol); both are
        counted over the raw connections only, HTTP being parsed as HTTP.

        * ``port``, ``connections`` (all of them), ``protocols`` (``raw``, ``http``, and ``silent``: no byte that said
          which, a TLS handshake that failed among them), ``tls`` (connections that were TLS, of any protocol).
        * ``bytes_in``, ``bytes_out``: every byte of the protocol (decrypted under TLS), counted past the budget too.
        * Per direction, None where the direction carried nothing:
            ``framing`` and ``delimiters``: ``net_raw``'s framing of the connections' streams one after the other
            (``"length-prefixed"``, ``"delimited"``, ``"fixed"``, or ``"unknown"`` when the bytes prove none), and
            the delimiter as ``net_raw`` writes it (``["\\\\010"]`` for a newline, ``[]`` when not delimited);
            ``entropy`` (bits per byte, ``net_raw``'s, over its window) and ``encrypted_looking``: True when that
            is within ``ENTROPY_MARGIN`` of what random bytes of that size measure, None under
            ``MIN_ENTROPY_BYTES``;
            ``heartbeat_s``: the interval of small sends that recur on one rhythm, within one connection or across
            reconnects, None unless ``net_raw`` finds one; ``heartbeat_samples``: the check-ins it was measured on
            (0 for no bytes);
            ``profiled_bytes`` and ``profile_capped``: what the profile was measured on, and whether that is less
            than everything that came (the budget; a connection whose bytes were cut is then left out, unless it
            is all there is).
        """
        with self._profile_lock:
            records = [(list(r.packets), dict(r.capped)) for r in self._records]
            out = {"port": self.port, "connections": self._connections,
                   "protocols": {"raw": self._protocols["raw"], "http": self._protocols["http"],
                                 "silent": self._connections - self._protocols["raw"] - self._protocols["http"]},
                   "tls": self._tls, "bytes_in": self._bytes["c"], "bytes_out": self._bytes["s"]}
            counted = dict(self._bytes)
        for key in ("framing", "delimiters", "entropy", "encrypted_looking", "heartbeat_s", "heartbeat_samples",
                    "profiled_bytes", "profile_capped"):
            out[key] = {}
        for name, direction in _DIRECTIONS:
            measured = _measure(records, direction, self.port)
            for key, value in measured.items():
                out[key][name] = value
            out["profile_capped"][name] = measured["profiled_bytes"] < counted[direction]
        return out


class _ProfileFlow(net_flows.Flow):
    """The sends of one direction of many connections, one stream after the other: what ``net_raw`` reads."""

    def __init__(self, port, packets, direction):
        super().__init__("tcp", ("0.0.0.0", 0), ("0.0.0.0", port or 0), packets[0][0], False)
        self.packets = packets
        stream = b"".join(data for _ts, _d, data in packets)
        self._streams = {"c": b"", "s": b""}
        self._streams[direction] = stream
        for ts, _d, data in packets:
            self._count(direction, len(data))
            self._touch(ts)


def _measure(records, direction, port):
    whole = [packets for packets, capped in records if not capped[direction]
             and any(d == direction for _ts, d, _data in packets)]
    if not whole:
        whole = [packets for packets, _capped in records if any(d == direction for _ts, d, _data in packets)][:1]
    packets = [p for chosen in whole for p in chosen if p[1] == direction]
    if not packets:
        return {"framing": None, "delimiters": None, "entropy": None, "encrypted_looking": None,
                "heartbeat_s": None, "heartbeat_samples": 0, "profiled_bytes": 0}
    event = net_raw.events_from_flow(_ProfileFlow(port, packets, direction))[0]
    window = min(event["stream_bytes"], net_raw.MAX_PROFILE_BYTES)
    looking = None
    if window >= MIN_ENTROPY_BYTES:
        looking = event["entropy"] >= _random_entropy(window) - ENTROPY_MARGIN
    rhythm = net_behavior.periodicity([ts for ts, _d, _data in packets])
    return {"framing": event["framing"],
            "delimiters": [event["delimiter"]] if event["delimiter"] is not None else [],
            "entropy": event["entropy"], "encrypted_looking": looking,
            "heartbeat_s": event["interval"] if event["heartbeat"] else None,
            "heartbeat_samples": rhythm["connections"], "profiled_bytes": event["stream_bytes"]}


def _random_entropy(n):
    """What the Shannon entropy of ``n`` uniformly random bytes measures, on average: 8 bits less the bias of
    estimating it from ``n`` bytes (Miller-Madow, 255 / (2 n ln 2)). 7.64 for 512 bytes, 7.96 for 4096."""
    return 8.0 - 255.0 / (2.0 * n * math.log(2))


# --- ports bound on demand -----------------------------------------------------------------------------------------

MAX_ON_DEMAND = 128                 # ports bound on demand in one session; a port scan must not open thousands
REASON_SYN_SENT = "a connection in SYN-SENT to a port of the fake internet that nothing listened on"


class OnDemandPorts:
    """The TCP ports of a session: those bound from the start (``prebound``) and those bound on demand.

    ``bind_on_demand(port)`` asks ``bind(port) -> bool`` (the runner's: it opens the listener and gives it a
    ``CatchAll``; without one the port is only recorded) and logs the attempt with its time and reason. It is
    idempotent: a port that is bound or being bound is True at once and not logged again, one whose bind failed is
    False and not tried again (it is held by someone else). At most ``cap`` ports are tried; the ports refused beyond
    that are counted in ``summary()["over_cap"]``.
    """

    def __init__(self, prebound=(), bind=None, cap=MAX_ON_DEMAND, clock=time.time):
        self.prebound = frozenset(prebound)
        self.cap = cap
        self._bind = bind
        self.clock = clock
        self._lock = threading.Lock()
        self._bound = set(self.prebound)
        self._pending = set()
        self._failed = set()
        self._refused = set()
        self._on_demand = []
        self._log = []

    def is_bound(self, port):
        with self._lock:
            return port in self._bound or port in self._pending

    __contains__ = is_bound

    def bind_on_demand(self, port, reason=REASON_SYN_SENT, dest=None, pid=None, at=None):
        """True when ``port`` is now served (or already was), False when it is not and will not be."""
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("not a port: %r" % (str(port)[:20],))
        with self._lock:
            if port in self._bound or port in self._pending:
                return True
            if port in self._failed or port in self._refused:
                return False
            if len(self._log) >= self.cap:
                self._refused.add(port)
                return False
            self._pending.add(port)
        at = self.clock() if at is None else at
        ok, error = True, ""
        if self._bind is not None:
            try:
                ok = bool(self._bind(port))
                if not ok:
                    error = "the listener could not be opened"
            except Exception as exc:        # noqa: BLE001 - a failed bind is a log line, not a stopped session
                ok, error = False, "%s: %s" % (exc.__class__.__name__, exc)
        with self._lock:
            self._pending.discard(port)
            (self._bound if ok else self._failed).add(port)
            if ok:
                self._on_demand.append(port)
            self._log.append({"port": port, "at": at, "reason": reason, "dest": dest, "pid": pid, "bound": ok,
                              "error": error})
        return ok

    def log(self):
        """Every bind on demand that was tried, in order, as copies."""
        with self._lock:
            return [dict(entry) for entry in self._log]

    def summary(self):
        """``prebound`` and ``on_demand`` (ports, in order), ``failed`` (ports whose bind failed), ``over_cap``
        (ports not tried because ``cap`` were), ``cap`` and the ``log``."""
        with self._lock:
            return {"prebound": sorted(self.prebound), "on_demand": list(self._on_demand),
                    "failed": sorted(self._failed), "over_cap": len(self._refused), "cap": self.cap,
                    "log": [dict(entry) for entry in self._log]}


def _networks(values):
    return [ipaddress.ip_network(str(v).strip(), strict=False) for v in values]


def decide_syn_sent(rows, bound, guest_ips=(), seen=(), exempt=(), own_pids=()):
    """What to do about the SYN-SENT rows of the TCP table: ``[("bind", row) | ("blocked", row)]`` in their order.

    ``rows`` are ``(local_ip, local_port, remote_ip, remote_port, pid)`` as ``SystemOps.syn_sent`` gives them.
    A row to ``198.18.0.0/15`` on a port not in ``bound`` is ``bind``, once per port. A row to anywhere else is
    ``blocked``: the sample went to an address of its own choosing. Not acted on: rows in ``seen`` (their first four
    fields: the same attempt, still unanswered, read again), rows to loopback, to an unspecified address, to one of
    ``guest_ips`` (the machine itself) or into ``exempt`` (addresses or networks the session lets through, such as
    passthrough), and rows of ``own_pids`` (this program's own connections).
    """
    guests = {str(ipaddress.ip_address(ip)) for ip in guest_ips}
    exempt = _networks(exempt)
    own = set(own_pids)
    seen = set(seen)
    actions, asked = [], set()
    for row in rows:
        _lip, _lport, rip, rport, pid = row
        if tuple(row[:4]) in seen or (pid is not None and pid in own):
            continue
        address = ipaddress.ip_address(rip)
        if (address.is_loopback or address.is_unspecified or str(address) in guests
                or any(address in net for net in exempt)):
            continue
        if address in FAKE_INTERNET:
            if rport not in bound and rport not in asked:
                asked.add(rport)
                actions.append(("bind", row))
        else:
            actions.append(("blocked", row))
    return actions


class SynSentWatch:
    """Reads the TCP table's SYN-SENT rows through ``ops`` and acts on them: a port of the fake internet is bound on
    demand by ``ports``, an attempt to an outside address is given to ``diverter.note_blocked`` with its pid and the
    name of its image (None when it cannot be read).

    ``poll()`` is the runner's to call in its loop, often (a refused SYN to a local address is retried for about a
    second, and a port bound within that second takes the retry). An attempt is acted on once: rows still there on
    the next poll are the same attempt. A table that cannot be read is counted in ``errors`` (the last reason in
    ``last_error``), not raised: the next poll may read it. ``clock`` is the ports' clock unless given.
    """

    def __init__(self, ops, ports, diverter=None, guest_ips=(), exempt=(), own_pids=(), clock=None):
        self.ops = ops
        self.ports = ports
        self.diverter = diverter
        self.guest_ips = list(guest_ips)
        self.exempt = list(exempt)
        self.own_pids = list(own_pids)
        self.errors = 0
        self.last_error = ""
        self._clock = clock or getattr(ports, "clock", time.time)
        self._seen = set()
        self._lock = threading.Lock()

    def poll(self):
        """``{"bound": [ports bound by this poll], "blocked": n, "error": ""}``."""
        with self._lock:
            try:
                rows = self.ops.syn_sent()
            except SystemOpsError as exc:
                self.errors += 1
                self.last_error = str(exc)
                return {"bound": [], "blocked": 0, "error": self.last_error}
            actions = decide_syn_sent(rows, self.ports, self.guest_ips, self._seen, self.exempt, self.own_pids)
            self._seen = {tuple(row[:4]) for row in rows}
            at = self._clock()
            bound, blocked = [], 0
            for action, (_lip, _lport, rip, rport, pid) in actions:
                if action == "bind":
                    if self.ports.bind_on_demand(rport, dest=rip, pid=pid, at=at):
                        bound.append(rport)
                elif self.diverter is not None:
                    self.diverter.note_blocked(rip, rport, pid=pid, process=self._image(pid), at=at)
                    blocked += 1
            return {"bound": bound, "blocked": blocked, "error": ""}

    def _image(self, pid):
        """The file name of ``pid``'s image, asked while its SYN is still unanswered, or None: the pid is the
        answer, the name a convenience (a process that ended, or one this program may not open, names none)."""
        if pid is None:
            return None
        try:
            return ntpath.basename(self.ops.process_image(pid) or "") or None
        except Exception:       # noqa: BLE001 - one odd row must not cost the rest of the poll
            return None


# --- UDP -----------------------------------------------------------------------------------------------------------

NTP_PORT = 123
UDP_GAP = ("UDP is seen only where something listens: a datagram to a port of the fake internet that is not bound, "
           "or to an outside address the isolation blocks, is dropped by Windows before any server here receives "
           "it, so it is not in the capture and not counted here.")

_NTP_EPOCH = 2208988800             # seconds from 1900-01-01 (NTP's era 0) to 1970-01-01
_NTP_STRATUM = 1                    # a primary server, synchronised to a reference clock
_NTP_REFID = b"GPS\x00"             # what a stratum-1 server names its clock with (RFC 5905 7.3)
_NTP_PRECISION = -20                # log2 seconds, about a microsecond
_NTP_DISPERSION = 0x00000010        # 16.16 seconds: 0.24 ms
_NTP_REFERENCE_AGE = 16.0           # how long ago the reference clock last set ours


def _ntp_time(t):
    """A Unix time as an NTP timestamp: 32 bits of seconds since 1900 (modulo the era) and 32 of fraction."""
    seconds = math.floor(t)
    fraction = min(int((t - seconds) * 2 ** 32), 2 ** 32 - 1)
    return struct.pack(">II", (int(seconds) + _NTP_EPOCH) % 2 ** 32, fraction)


def ntp_reply(request, received, transmit):
    """The server's answer to an NTP ``request`` (RFC 5905), or None for what is not a request it answers.

    A client (mode 3) gets a server reply (mode 4), a symmetric-active peer (mode 1) a symmetric-passive one (mode
    2), in the version it spoke (1 to 4). Control and private messages (modes 6 and 7, ``monlist`` among them) are
    not answered, as current servers do not. ``origin`` is the request's transmit timestamp, which is how the client
    matches the reply to its request; ``receive`` and ``transmit`` are when it came and when it is sent.
    """
    if len(request) < 48:
        return None
    version, mode = (request[0] >> 3) & 7, request[0] & 7
    if not 1 <= version <= 4 or mode not in (1, 3):
        return None
    head = struct.pack(">BBBbII", (version << 3) | (4 if mode == 3 else 2), _NTP_STRATUM, request[2],
                       _NTP_PRECISION, 0, _NTP_DISPERSION)
    return (head + _NTP_REFID + _ntp_time(received - _NTP_REFERENCE_AGE) + bytes(request[40:48])
            + _ntp_time(received) + _ntp_time(max(transmit, received)))


class UdpResponder:
    """The UDP ports bound in advance, other than DNS 53 (which is ``net_resolve.DnsServer``'s): NTP is answered, the
    rest is recorded and not answered (see the module).

    ``datagram(payload, local_addr, peer_addr, ts=None)`` takes what the guest sent from ``peer_addr`` to our
    ``local_addr`` and returns the reply to send, or None. Both are written to the capture. It never raises: a
    datagram that cannot be written is counted in ``not_written``, one longer than a datagram can be is cut and
    counted in ``truncated``. ``summary()`` is what the report shows, with ``UDP_GAP``.
    """

    def __init__(self, ctx, clock=time.time):
        self.ctx = ctx
        self._clock = clock
        self._lock = threading.Lock()
        self._ports = {}                # port -> [datagrams, answered, bytes]
        self._not_written = 0
        self._truncated = 0

    def datagram(self, payload, local_addr, peer_addr, ts=None):
        payload = bytes(payload)
        received = self._clock() if ts is None else ts
        if len(payload) > MAX_DATAGRAM:
            payload = payload[:MAX_DATAGRAM]
            with self._lock:
                self._truncated += 1
        try:
            local_ip, local_port = local_addr
            _peer_ip, peer_port = peer_addr
        except (TypeError, ValueError):
            local_ip, local_port, peer_port = "", 0, 0
        reply = ntp_reply(payload, received, self._clock()) if local_port == NTP_PORT else None
        written = self._write(received, local_ip, local_port, peer_port, payload, False)
        if reply is not None:
            written = self._write(received + 0.0005, local_ip, local_port, peer_port, reply, True) and written
        with self._lock:
            counts = self._ports.setdefault(local_port, [0, 0, 0])
            counts[0] += 1
            counts[1] += reply is not None
            counts[2] += len(payload)
            self._not_written += not written
        return reply

    def _write(self, ts, ip, port, peer_port, payload, inbound):
        writer = self.ctx.writer
        if writer is None:
            return True
        try:
            return writer.datagram(ts, ip, port, peer_port, payload, inbound=inbound)
        except (TypeError, ValueError):
            return False

    def summary(self):
        """``datagrams``, ``answered``, ``unanswered``, ``bytes`` (what the guest sent), ``ports`` (per port, in
        order: ``port``, ``datagrams``, ``answered``, ``bytes``), ``not_written``, ``truncated`` and ``gap``
        (``UDP_GAP``: what this cannot see)."""
        with self._lock:
            ports = [{"port": port, "datagrams": c[0], "answered": c[1], "bytes": c[2]}
                     for port, c in sorted(self._ports.items())]
            not_written, truncated = self._not_written, self._truncated
        datagrams = sum(p["datagrams"] for p in ports)
        answered = sum(p["answered"] for p in ports)
        return {"datagrams": datagrams, "answered": answered, "unanswered": datagrams - answered,
                "bytes": sum(p["bytes"] for p in ports), "ports": ports, "not_written": not_written,
                "truncated": truncated, "gap": UDP_GAP}
