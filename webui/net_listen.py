"""The sockets of a fake-internet session: what takes the guest's connections and datagrams to the servers of
``net_runner``, and the threads that watch the session while it runs.

The servers (``net_servers``, ``net_mail``, ``net_catchall``, ``net_resolve``) have no sockets: they are fed bytes and
say what to send. This module is the part that reads and sends, and what it must get right is order and ending:

  * **TCP** listeners on ``bind_address`` (0.0.0.0: Windows takes the secondary 198.18 addresses as its own, and a
    listener on every address receives what is sent to them) for the ports bound in advance, the ports
    ``OnDemandPorts`` binds from the SYN-SENT rows, and the FTP passive ports. A connection whose local address is
    not in ``accept_range`` (198.18.0.0/15) is closed at once without a byte: on the machine's real address the fake
    servers must not answer, or a host on the LAN would be talking to them. A server that speaks first gets its
    ``greeting`` sent before anything is read (Ruling 125). Ports the machine itself serves (WinRM, SMB, RDP, the web
    UI) are never bound, whatever the SYN-SENT rows ask for.
  * **One thread per connection, bounded.** At most ``max_connections`` at once; past that a connection is accepted,
    closed and counted, so that a sample opening thousands cannot take the machine's threads. Every socket waits in
    steps of ``tick``, so a connection that is idle for ``idle_timeout`` is closed, ``drain()`` is asked while the
    guest is silent (FTP's 226 is said on a connection the guest does not write to), and the stop is seen at once.
    ``drain()`` is never asked between a ``feed()`` returning and its bytes being sent (Ruling 134): a 226 must not
    overtake the 150 it follows.
  * **FTP data connections** (Ruling 127): a passive port is bound by the ``bind`` callable FtpServer calls before its
    227/229 is written (Ruling 134), served once, and its listener closed; an active endpoint is dialled from its
    local address as soon as the PORT/EPRT is read.
  * **UDP**: DNS on ``diverter.dns_address`` port 53, bound only after ``GuestDiverter.start()`` (Ruling 114: before
    it, a name would be answered with the shared address and listed nowhere); the other ports bound in advance go to
    ``UdpResponder``. A socket bound to every address is not told which of them a datagram was sent to (Python on
    Windows has no ``recvmsg``), so those datagrams are recorded as sent to the shared address, and the report says so
    (``UDP_ADDRESS_NOTE``). Datagrams from a peer that is not this machine are dropped and counted.
  * **The polls and the reaper** (not under ``TDC_NO_BACKGROUND``): the SYN-SENT rows about every 200 ms (Ruling 141),
    whether the isolation rule is still in force every few seconds (Review Focus 5: a sample with admin rights can
    remove it, and the report must then not claim that nothing went out), and the reaper, which asks ``should_end``
    and stops the session with the reason it gave (Ruling 147).
  * **Contacts** (Rulings 148, 150): the session's quiet end and deadline count contacts, not packets. A lookup, its
    connection and its request within ``contact_window`` seconds are one contact; names Windows looks up on its own
    (``net_resolve.HOUSEKEEPING``) are none, or its noise would reset every quiet window. Per destination the contacts
    go through Phase 1's ``net_behavior.periodicity``, and an interval it finds is the session's ``note_interval``.
  * **Errors never end a loop silently**: whatever one iteration of a loop or one connection raises is caught,
    counted by kind in ``summary()["errors"]`` and written to ``session.log`` (the first ``MAX_LOGGED_ERRORS`` of each
    kind).
  * **The stop is bounded** and takes the session's threads with it: the listeners stop accepting, every client
    socket is shut down (which wakes a thread blocked in ``recv``; a ``send`` to a client that never reads gives up
    at the next ``tick``), and every thread is joined within ``join_s``. The runner stops this before it closes the
    capture and resets, so no thread of one session writes into the next; a thread that does not end in time is
    counted in ``threads_left`` and in the log.

Everything that touches sockets or time is a parameter, so the tests run on 127.0.0.1 with ports the system picks;
the defaults are the guest's.
"""

import collections
import ipaddress
import os
import selectors
import socket
import threading
import time

import dpkt

import net_behavior
import net_divert
import net_resolve
import net_runner
import net_servers

ACCEPT_RANGE = "198.18.0.0/15"          # the fake internet's addresses; nothing else is answered
BIND_ADDRESS = "0.0.0.0"
MAX_CONNECTIONS = 256                   # connection threads at once (and FTP dials)
MAX_PASSIVE = 64                        # FTP passive listeners open at once
PASSIVE_WAIT_S = 60.0                   # a passive listener nobody connected to is closed after this
IDLE_TIMEOUT_S = 600.0                  # a connection with nothing either way for this long is closed
RECV_SIZE = 65536
MAX_DATAGRAM = 65535
TICK_S = 0.1                            # how often a waiting socket looks at drain(), done and the stop
DIAL_TIMEOUT_S = 3.0                    # an FTP active connection to the guest
SYN_POLL_S = 0.2                        # Ruling 141: a refused SYN is retried for about a second
RULE_POLL_S = 5.0                       # each poll runs PowerShell on Windows
REAPER_S = 1.0
JOIN_S = 5.0                            # the whole stop's wait for its threads
CONTACT_WINDOW_S = 5.0                  # lookup + connection + request of one contact
MAX_DESTINATIONS = 1024                 # destinations whose contacts are measured for an interval
MAX_CONTACTS = 64                       # contacts kept per destination (periodicity measures the first 50 intervals)
MAX_LOGGED_ERRORS = 20                  # per kind; the rest are counted
BACKLOG = 64
# Ports the machine serves itself: SMB and RPC, RDP, WinRM. A listener on every address would take them from the
# machine (and the accept range would then close every connection to them). The web UI's port is added at runtime.
RESERVED_PORTS = (135, 139, 445, 3389, 5985, 5986)
# UDP the machine sends on its own (the clock, NetBIOS, SSDP, mDNS): not a contact of the sample's.
HOUSEKEEPING_UDP_PORTS = (123, 137, 1900, 5353)

RULE_MISSING = ("the isolation rule %s was found missing or switched off while the session ran"
                % net_divert.ISOLATION_RULE)
UDP_ADDRESS_NOTE = ("UDP on the ports other than DNS is received on a socket bound to every address, which is not "
                    "told which address a datagram was sent to: the capture shows those datagrams as sent to the "
                    "shared address.")

_TCP, _UDP = "tcp", "udp"


def _webui_port():
    try:
        return int(os.environ.get("WEBUI_PORT", "9000"))
    except ValueError:
        return 9000


def _error_text(exc):
    return "%s: %s" % (exc.__class__.__name__, exc)


def _quiet_close(sock):
    try:
        sock.close()
    except OSError:
        pass


def _shutdown(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


class _Stopping(Exception):
    """The session stops: a connection's send gives up."""


class _Listener:
    def __init__(self, sock, protocol, port, kind, address):
        self.sock = sock
        self.protocol = protocol
        self.port = port                    # the port as the guest dials it
        self.real_port = sock.getsockname()[1]
        self.kind = kind                    # prebound | on_demand | passive | dns | udp
        self.address = address
        self.opened = time.monotonic()


class Contacts:
    """The contacts of the sample, told to the session's lifetime (``net_session.Session``).

    ``note(destination, ts)`` is one event of a contact: a lookup of a name, a connection to an address, a datagram.
    Events within ``window`` seconds of the first of a contact are that contact (Ruling 150): a check-in is a lookup,
    a connection and a request, and three events with gaps of nearly 0 would make the session's quiet window as
    short as it can be. A housekeeping destination (``net_resolve.is_housekeeping``, or ``housekeeping=True``) is no
    contact (Ruling 148). Per destination the contacts are measured by ``net_behavior.periodicity``; a periodic
    rhythm is the session's ``note_interval``.
    """

    def __init__(self, session, window=CONTACT_WINDOW_S, max_destinations=MAX_DESTINATIONS,
                 max_contacts=MAX_CONTACTS):
        self._session = session
        self._window = window
        self._max_destinations = max_destinations
        self._max_contacts = max_contacts
        self._lock = threading.Lock()
        self._first = None
        self._times = {}                    # destination -> deque of the starts of its contacts
        self._intervals = {}
        self._noted = 0
        self._coalesced = 0
        self._housekeeping = 0
        self._untracked = 0

    def note(self, destination, ts, housekeeping=False):
        """True when this began a contact the session was told of."""
        destination = str(destination or "")
        if housekeeping or (destination and net_resolve.is_housekeeping(destination)):
            with self._lock:
                self._housekeeping += 1
            return False
        with self._lock:
            interval = self._per_destination(destination, ts)
            new = self._first is None or ts - self._first >= self._window
            if new:
                self._first = ts
                self._noted += 1
                self._session.note_event(ts)
            else:
                self._coalesced += 1
            if interval is not None:
                self._session.note_interval(interval)
        return new

    def _per_destination(self, destination, ts):
        times = self._times.get(destination)
        if times is None:
            if len(self._times) >= self._max_destinations:
                self._untracked += 1
                return None
            times = self._times[destination] = collections.deque(maxlen=self._max_contacts)
        if times and ts - times[-1] < self._window:
            return None
        times.append(ts)
        if len(times) < net_behavior.BEACON_MIN_CONNECTIONS:
            return None
        rhythm = net_behavior.periodicity(list(times))
        if not rhythm["periodic"] or not rhythm["interval"]:
            return None
        self._intervals[destination] = rhythm["interval"]
        return rhythm["interval"]

    def summary(self):
        with self._lock:
            return {"noted": self._noted, "coalesced": self._coalesced, "housekeeping": self._housekeeping,
                    "destinations": len(self._times), "untracked": self._untracked,
                    "intervals": dict(self._intervals), "window": self._window}


class Network:
    """The sockets and threads of one session of ``runner`` (a ``net_runner.SessionRunner`` that has built its
    servers and started its diverter). ``start()`` binds and starts the threads, ``stop()`` ends them all;
    ``listen(port)`` and ``listen_passive(port)`` are the runner's binders for ports bound on demand and FTP's passive
    ports; ``port_of(port)`` is the port really bound for one the guest dials (tests map them); ``summary()`` is what
    the report and the status show.

    ``accept_range`` is the local network whose connections are served, ``bind_address`` where the listeners are.
    ``port_map(port) -> port`` maps a port the guest dials to the one to bind (0: one the system picks); passive FTP
    ports are never mapped, because the 227 names them. ``tcp_ports``/``udp_ports`` are what is bound in advance
    (``net_servers.PREBOUND_TCP``/``PREBOUND_UDP``). ``background`` (None: not under ``TDC_NO_BACKGROUND=1``) starts
    the polls and the reaper. The rest are the limits and intervals named at the top of the module.
    """

    def __init__(self, runner, accept_range=ACCEPT_RANGE, bind_address=BIND_ADDRESS, port_map=None, tcp_ports=None,
                 udp_ports=None, max_connections=MAX_CONNECTIONS, max_passive=MAX_PASSIVE,
                 passive_wait_s=PASSIVE_WAIT_S, idle_timeout=IDLE_TIMEOUT_S, recv_size=RECV_SIZE, tick=TICK_S,
                 dial_timeout=DIAL_TIMEOUT_S, syn_poll_s=SYN_POLL_S, rule_poll_s=RULE_POLL_S, reaper_s=REAPER_S,
                 join_s=JOIN_S, contact_window=CONTACT_WINDOW_S, background=None, reserved=RESERVED_PORTS):
        self._runner = runner
        # What belongs to this session is taken now: the runner's attributes are the next session's after a stop.
        self._session = runner.session
        self._diverter = runner.diverter
        self._ops = runner.ops
        self._servers = runner.servers
        self._tcp_ports = runner.tcp_ports
        self._ftp = runner.servers.get("ftp")
        self._dns = runner.servers.get("dns")
        self._udp = runner.servers.get("udp")
        self._guest_ip = runner.ctx.guest_ip
        self._clock = runner.clock
        self._log_line = runner._logger()
        self.accept_range = ipaddress.ip_network(accept_range)
        self.bind_address = bind_address
        self._port_map = port_map or (lambda port: port)
        self._tcp_prebound = tuple(net_servers.PREBOUND_TCP if tcp_ports is None else tcp_ports)
        self._udp_prebound = tuple(net_servers.PREBOUND_UDP if udp_ports is None else udp_ports)
        self.max_connections = max_connections
        self.max_passive = max_passive
        self.passive_wait_s = passive_wait_s
        self.idle_timeout = idle_timeout
        self.recv_size = recv_size
        self.tick = tick
        self.dial_timeout = dial_timeout
        self.syn_poll_s = syn_poll_s
        self.rule_poll_s = rule_poll_s
        self.reaper_s = reaper_s
        self.join_s = join_s
        self.webui_port = _webui_port()
        self.reserved = frozenset(reserved) | {self.webui_port}
        if background is None:
            background = os.environ.get("TDC_NO_BACKGROUND") != "1"
        self.background = bool(background)
        self.contacts = Contacts(self._session, window=contact_window)

        self._stopping = threading.Event()
        self._lock = threading.Lock()
        self._listeners = {}                # (protocol, port) -> _Listener
        self._pending = []                  # TCP listeners the accept thread has not taken up yet
        self._failed = []
        self._clients = set()
        self._threads = set()
        self._active = 0
        self._passive_open = 0
        self._dialled = {}                  # active endpoint -> True, while FtpServer lists it
        self._counts = collections.Counter()
        self._errors = collections.Counter()
        self._rule_missing = False
        self._threads_left = 0
        self._started = False

    # --- start and stop ---------------------------------------------------------------------------------------------

    def start(self):
        """Bind what is bound in advance (a port that cannot be is logged and named in ``summary()["failed"]``, and the
        session runs without it), then start the accept and UDP loops and, unless under ``TDC_NO_BACKGROUND``, the
        polls and the reaper. The diverter has started: DNS on its address is bound now (Ruling 114)."""
        self._started = True
        for port in self._tcp_prebound:
            self._bind_tcp(port, "prebound")
        for port in self._udp_prebound:
            if port == net_resolve.DNS_PORT:
                self._bind_udp(self._diverter.dns_address, port, "dns")
            else:
                self._bind_udp(self.bind_address, port, "udp")
        self._spawn("tdc-net-accept", self._accept_loop)
        self._spawn("tdc-net-udp", self._udp_loop)
        if self.background:
            self._spawn("tdc-net-syn-poll", self._syn_loop)
            self._spawn("tdc-net-rule-poll", self._rule_loop)
            self._spawn("tdc-net-reaper", self._reaper_loop)
        with self._lock:
            listening = sorted("%d/%s" % key[::-1] for key in self._listeners)
        self._log("listening on %s (%s), serving local addresses in %s; background %s"
                  % (self.bind_address, ", ".join(listening) or "nothing", self.accept_range,
                     "on" if self.background else "off"))

    def stop(self):
        """End every thread of this session within ``join_s`` and close every socket. Returns ``summary()``."""
        self._stopping.set()
        with self._lock:
            clients = list(self._clients)
        for sock in clients:
            _shutdown(sock)
        me = threading.current_thread()
        end = time.monotonic() + self.join_s
        while True:
            with self._lock:
                waiting = [t for t in self._threads if t is not me and t.is_alive()]
            if not waiting or time.monotonic() >= end:
                break
            waiting[0].join(max(0.0, min(self.tick, end - time.monotonic())))
        with self._lock:
            listeners = list(self._listeners.values())
            self._listeners.clear()
            self._pending = []
            left = [t for t in self._threads if t is not me and t.is_alive()]
            self._threads_left = len(left)
        for listener in listeners:
            _quiet_close(listener.sock)
        if left:
            self._log("the stop did not see %d thread(s) end within %g s: %s"
                      % (len(left), self.join_s, ", ".join(sorted(t.name for t in left))))
        summary = self.summary()
        self._log("network: %d connection(s) served, %d outside %s, %d over the cap of %d, %d idle, %d datagram(s); "
                  "errors %s" % (summary["connections"]["served"], summary["connections"]["outside_range"],
                                 self.accept_range, summary["connections"]["over_cap"], self.max_connections,
                                 summary["connections"]["idle_closed"], summary["udp"]["received"],
                                 dict(summary["errors"]) or "none"))
        return summary

    def _spawn(self, name, target, *args):
        thread = threading.Thread(target=self._run, args=(name, target) + args, name=name, daemon=True)
        with self._lock:
            self._threads.add(thread)
        thread.start()
        return thread

    def _run(self, name, target, *args):
        try:
            target(*args)
        except Exception as exc:            # noqa: BLE001 - a loop that dies is said, never silent
            self._error(name, exc)

    # --- binding ----------------------------------------------------------------------------------------------------

    def port_of(self, port, protocol=_TCP):
        """The port really bound for ``port`` (as the guest dials it), or None."""
        with self._lock:
            listener = self._listeners.get((protocol, port))
            return listener.real_port if listener else None

    def listen(self, port):
        """``OnDemandPorts``' binder: a TCP listener on ``port``, True when it listens."""
        return self._bind_tcp(port, "on_demand")

    def listen_passive(self, port):
        """``FtpServer``'s binder (Ruling 134): a listener on the passive ``port`` itself, before the 227 names it."""
        with self._lock:
            if self._passive_open >= self.max_passive:
                self._counts["passive_over_cap"] += 1
                return False
        ok = self._bind_tcp(port, "passive")
        with self._lock:
            self._counts["passive_opened" if ok else "passive_failed"] += 1
            if ok:
                self._passive_open += 1
        return ok

    def _bind_tcp(self, port, kind):
        if self._stopping.is_set():
            return False
        if port in self.reserved:
            self._bind_failed(_TCP, port, "reserved for the machine's own service", kind)
            return False
        with self._lock:
            if (_TCP, port) in self._listeners:
                return True
        real = port if kind == "passive" else self._port_map(port)
        try:
            sock = self._open_tcp(self.bind_address, real)
        except OSError as exc:
            self._bind_failed(_TCP, port, _error_text(exc), kind)
            return False
        listener = _Listener(sock, _TCP, port, kind, self.bind_address)
        with self._lock:
            if self._stopping.is_set() or (_TCP, port) in self._listeners:
                _quiet_close(sock)
                return (_TCP, port) in self._listeners
            self._listeners[(_TCP, port)] = listener
            self._pending.append(listener)
        if kind == "on_demand":
            self._log("listening on %d/tcp on demand" % port)
        return True

    def _bind_udp(self, address, port, kind):
        try:
            sock = self._open_udp(address, self._port_map(port))
        except OSError as exc:
            self._bind_failed(_UDP, port, _error_text(exc), kind)
            return False
        with self._lock:
            self._listeners[(_UDP, port)] = _Listener(sock, _UDP, port, kind, address)
        return True

    def _bind_failed(self, protocol, port, error, kind):
        with self._lock:
            self._failed.append({"protocol": protocol, "port": port, "kind": kind, "error": error})
        self._log("%d/%s could not be bound (%s): %s" % (port, protocol, kind, error))

    @staticmethod
    def _options(sock):
        # Windows: SO_REUSEADDR there lets another socket take a bound port, and a socket that does not ask for it
        # alone can be taken from (a sample listening on 80 would get our connections); SO_EXCLUSIVEADDRUSE makes a
        # port that is held anywhere a failed bind instead. Elsewhere SO_REUSEADDR only lets a port in TIME_WAIT be
        # bound again, which a second session right after the first needs.
        if os.name == "nt":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        elif sock.type == socket.SOCK_STREAM:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    def _open_tcp(self, address, port):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self._options(sock)
            sock.bind((address, port))
            sock.listen(BACKLOG)
            sock.setblocking(False)
        except BaseException:
            sock.close()
            raise
        return sock

    def _open_udp(self, address, port):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self._options(sock)
            sock.bind((address, port))
            sock.setblocking(False)
        except BaseException:
            sock.close()
            raise
        return sock

    # --- accepting --------------------------------------------------------------------------------------------------

    def _accept_loop(self):
        selector = selectors.DefaultSelector()
        try:
            while not self._stopping.is_set():
                try:
                    self._take_up(selector)
                    for key, _mask in selector.select(self.tick):
                        self._accept(selector, key.data)
                except Exception as exc:        # noqa: BLE001 - one bad iteration, the next accepts again
                    self._error("accept", exc)
                    self._stopping.wait(self.tick)
        finally:
            selector.close()

    def _take_up(self, selector):
        with self._lock:
            pending, self._pending = self._pending, []
        for listener in pending:
            selector.register(listener.sock, selectors.EVENT_READ, listener)
        now = time.monotonic()
        for key in list(selector.get_map().values()):
            listener = key.data
            if listener.kind == "passive" and now - listener.opened > self.passive_wait_s:
                self._close_listener(selector, listener)

    def _close_listener(self, selector, listener):
        try:
            selector.unregister(listener.sock)
        except (KeyError, ValueError):
            pass
        with self._lock:
            if self._listeners.get((listener.protocol, listener.port)) is listener:
                del self._listeners[(listener.protocol, listener.port)]
            if listener.kind == "passive":
                self._passive_open -= 1
        _quiet_close(listener.sock)

    def _accept(self, selector, listener):
        try:
            sock, peer = listener.sock.accept()
        except (BlockingIOError, InterruptedError):
            return
        if listener.kind == "passive":
            self._close_listener(selector, listener)        # one data connection per passive port, as vsftpd
        if self._stopping.is_set():
            _quiet_close(sock)
            return
        try:
            local = sock.getsockname()[:2]
            inside = ipaddress.ip_address(local[0]) in self.accept_range
        except (OSError, ValueError):
            inside = False
        if not inside:
            self._count("outside_range")
            _quiet_close(sock)
            return
        if not self._reserve():
            self._count("over_cap")
            _quiet_close(sock)
            return
        self._count("accepted")
        try:
            self._spawn("tdc-net-conn-%d" % listener.port, self._connection, listener, sock, local, peer[:2])
        except BaseException:
            self._release()
            _quiet_close(sock)
            raise

    def _reserve(self):
        with self._lock:
            if self._stopping.is_set() or self._active >= self.max_connections:
                return False
            self._active += 1
            return True

    def _release(self):
        with self._lock:
            self._active -= 1

    # --- one connection -----------------------------------------------------------------------------------------------

    def _connection(self, listener, sock, local, peer):
        with self._lock:
            self._clients.add(sock)
        conn = None
        try:
            local_addr = (local[0], listener.port)
            if listener.kind == "passive":
                conn = self._ftp.accept_data(local_addr, peer) if self._ftp is not None else None
            else:
                server = self._tcp_ports.get(listener.port)
                conn = server.begin_exchange(local_addr, peer) if server is not None else None
            if conn is None:
                self._count("unrouted")
                return
            self._count("served")
            self.contacts.note(conn.name or local[0], self._clock())
            self._serve(sock, conn, conn.greeting)
        except _Stopping:
            pass
        except Exception as exc:            # noqa: BLE001 - one connection, not the session
            self._error("connection", exc)
        finally:
            self._finish(sock, conn)

    def _finish(self, sock, conn):
        try:
            if conn is not None:
                conn.close()
        except Exception as exc:            # noqa: BLE001
            self._error("connection", exc)
        finally:
            with self._lock:
                self._clients.discard(sock)
            _shutdown(sock)
            _quiet_close(sock)
            self._release()
            with self._lock:
                self._threads.discard(threading.current_thread())

    def _serve(self, sock, conn, greeting):
        """Feed what the guest sends, send what the server says, until either side is done. Ruling 125: the
        greeting first. Ruling 134: ``drain()`` only after a ``feed``'s bytes are sent."""
        sock.settimeout(self.tick)
        idle_since = time.monotonic()
        if greeting:
            self._send(sock, greeting)
        while not conn.done:
            if self._stopping.is_set():
                return
            try:
                data = sock.recv(self.recv_size)
            except socket.timeout:
                more = conn.drain()
                if more:
                    self._send(sock, more)
                    idle_since = time.monotonic()
                elif time.monotonic() - idle_since > self.idle_timeout:
                    self._count("idle_closed")
                    return
                continue
            except OSError:
                return
            if not data:
                return                          # the guest closed
            idle_since = time.monotonic()
            out = conn.feed(data)
            self._dial_active(conn)             # PORT/EPRT: the guest listens already
            self._send(sock, out)
            self._send(sock, conn.drain())

    def _send(self, sock, data):
        view = memoryview(data)
        since = time.monotonic()
        while view:
            if self._stopping.is_set():
                raise _Stopping()
            try:
                sent = sock.send(view[:self.recv_size])
            except socket.timeout:
                if time.monotonic() - since > self.idle_timeout:
                    self._count("idle_closed")
                    raise _Stopping()
                continue
            view = view[sent:]
            since = time.monotonic()

    # --- FTP active data connections ------------------------------------------------------------------------------------

    def _dial_active(self, conn):
        ftp = self._ftp
        if ftp is None or conn.server is not ftp:
            return
        endpoints = ftp.data_endpoints()
        with self._lock:
            listed = set(endpoints)
            for gone in [e for e in self._dialled if e not in listed]:
                del self._dialled[gone]
            new = [e for e in endpoints if e.mode == "active" and e.control is conn and e not in self._dialled]
            for endpoint in new:
                self._dialled[endpoint] = True
        for endpoint in new:
            if not self._reserve():
                self._count("over_cap")
                continue
            try:
                self._spawn("tdc-net-conn-dial", self._dial, endpoint)
            except BaseException:
                self._release()
                raise

    def _dial(self, endpoint):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        with self._lock:
            self._clients.add(sock)
        conn = None
        try:
            sock.settimeout(self.dial_timeout)
            sock.bind((endpoint.local_ip, 0))
            sock.connect((endpoint.peer_ip, endpoint.peer_port))
            conn = self._ftp.connect_data(endpoint, sock.getsockname()[:2])
            if conn is None:
                return
            self._count("dials_made")
            self._serve(sock, conn, b"")
        except _Stopping:
            pass
        except OSError as exc:
            self._count("dials_failed")
            self._log("the FTP data connection to %s:%s could not be made: %s"
                      % (endpoint.peer_ip, endpoint.peer_port, _error_text(exc)))
        except Exception as exc:            # noqa: BLE001
            self._error("connection", exc)
        finally:
            self._finish(sock, conn)

    # --- UDP ------------------------------------------------------------------------------------------------------------

    def _udp_loop(self):
        selector = selectors.DefaultSelector()
        try:
            with self._lock:
                sockets = [l for l in self._listeners.values() if l.protocol == _UDP]
            for listener in sockets:
                selector.register(listener.sock, selectors.EVENT_READ, listener)
            while not self._stopping.is_set():
                try:
                    if not sockets:
                        self._stopping.wait(self.tick)
                        continue
                    for key, _mask in selector.select(self.tick):
                        self._datagram(key.data)
                except Exception as exc:        # noqa: BLE001
                    self._error("udp", exc)
                    self._stopping.wait(self.tick)
        finally:
            selector.close()

    def _datagram(self, listener):
        try:
            payload, peer = listener.sock.recvfrom(MAX_DATAGRAM)
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            return              # Windows reports an ICMP port unreachable of an earlier reply as a failed recvfrom
        peer = peer[:2]
        self._count("datagrams")
        if listener.kind == "dns":
            reply = self._dns.answer(payload, (listener.address, listener.port), peer)
            self.contacts.note(_query_name(payload), self._clock())
        else:
            if not self._from_this_machine(peer[0]):
                self._count("datagrams_from_outside")
                return
            reply = self._udp.datagram(payload, (self._diverter.shared, listener.port), peer)
            self.contacts.note("udp/%d" % listener.port, self._clock(),
                               housekeeping=listener.port in HOUSEKEEPING_UDP_PORTS)
        if reply:
            try:
                listener.sock.sendto(reply, peer)
                self._count("datagrams_answered")
            except OSError as exc:
                self._error("udp", exc)

    def _from_this_machine(self, ip):
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return address.is_loopback or address in self.accept_range or ip == self._guest_ip

    # --- the polls and the reaper ---------------------------------------------------------------------------------------

    def _syn_loop(self):
        while not self._stopping.wait(self.syn_poll_s):
            try:
                result = self._runner.poll_syn_sent()
                if result.get("error"):
                    self._count("syn_poll_unread")
                    if self._counts["syn_poll_unread"] <= MAX_LOGGED_ERRORS:
                        self._log("SYN-SENT poll: %s" % result["error"])
            except Exception as exc:            # noqa: BLE001 - the next poll may be fine (Task 9: a port-0 row)
                self._error("syn_poll", exc)

    def _rule_loop(self):
        while not self._stopping.wait(self.rule_poll_s):
            try:
                enabled = self._ops.firewall_rule_enabled(net_divert.ISOLATION_RULE)
            except Exception as exc:            # noqa: BLE001 - a poll that cannot tell is not a missing rule
                self._error("rule_poll", exc)
                continue
            self._count("rule_polls")
            if not enabled and not self._stopping.is_set():
                self._session.note_isolation_lost(self._clock(), RULE_MISSING)
                if not self._rule_missing:
                    self._log("isolation lost: %s" % RULE_MISSING)
            self._rule_missing = not enabled

    def _reaper_loop(self):
        while not self._stopping.wait(self.reaper_s):
            try:
                end, reason = self._runner.should_end()
            except Exception as exc:            # noqa: BLE001
                self._error("reaper", exc)
                continue
            if not end:
                continue
            self._log("the session ends by itself: %s" % reason)
            try:
                self._runner.stop(reason)
            except (net_runner.NoSession, net_runner.SessionBusy):
                pass                            # the operator was first
            return

    # --- bookkeeping ------------------------------------------------------------------------------------------------

    def _count(self, what):
        with self._lock:
            self._counts[what] += 1

    def _error(self, kind, exc):
        with self._lock:
            self._errors[kind] += 1
            n = self._errors[kind]
        if n <= MAX_LOGGED_ERRORS:
            self._log("%s error: %s" % (kind, _error_text(exc)))
        elif n == MAX_LOGGED_ERRORS + 1:
            self._log("%s error: more than %d, the rest are only counted" % (kind, MAX_LOGGED_ERRORS))

    def _log(self, text):
        self._log_line(text)

    def summary(self):
        """``bind_address``, ``accept_range``, ``listening`` (``[{"protocol", "port", "kind"}]``), ``failed`` (what
        could not be bound and why), ``connections`` (``accepted``, ``served``, ``outside_range``, ``over_cap``,
        ``idle_closed``, ``unrouted``, ``active``, ``cap``), ``passive``, ``dials``, ``udp`` (``received``, ``answered``,
        ``from_outside``, ``address_note``), ``contacts``, ``polls``, ``errors`` (by kind), ``background`` and
        ``threads_left``."""
        with self._lock:
            c = dict(self._counts)
            listening = sorted(({"protocol": l.protocol, "port": l.port, "kind": l.kind}
                                for l in self._listeners.values()), key=lambda e: (e["protocol"], e["port"]))
            failed = [dict(f) for f in self._failed]
            active, errors = self._active, dict(self._errors)
        return {"bind_address": self.bind_address, "accept_range": str(self.accept_range), "listening": listening,
                "failed": failed,
                "connections": {"accepted": c.get("accepted", 0), "served": c.get("served", 0),
                                "outside_range": c.get("outside_range", 0), "over_cap": c.get("over_cap", 0),
                                "idle_closed": c.get("idle_closed", 0), "unrouted": c.get("unrouted", 0),
                                "active": active, "cap": self.max_connections},
                "passive": {"opened": c.get("passive_opened", 0), "failed": c.get("passive_failed", 0),
                            "over_cap": c.get("passive_over_cap", 0), "cap": self.max_passive},
                "dials": {"made": c.get("dials_made", 0), "failed": c.get("dials_failed", 0)},
                "udp": {"received": c.get("datagrams", 0), "answered": c.get("datagrams_answered", 0),
                        "from_outside": c.get("datagrams_from_outside", 0), "address_note": UDP_ADDRESS_NOTE},
                "contacts": self.contacts.summary(),
                "polls": {"rule": c.get("rule_polls", 0), "rule_missing": self._rule_missing,
                          "syn_unread": c.get("syn_poll_unread", 0)},
                "errors": errors, "background": self.background, "threads_left": self._threads_left}


def _query_name(payload):
    """The name a DNS query asks for, or "" (a contact all the same: something asked)."""
    try:
        questions = dpkt.dns.DNS(payload).qd
        return questions[0].name if questions else ""
    except Exception:                       # noqa: BLE001 - dpkt raises many kinds on garbage
        return ""
