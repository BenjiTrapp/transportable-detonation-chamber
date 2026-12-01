"""How long a fake-internet session lasts: as long as what it observes needs, and never longer than the operator
can bear.

A sample that beacons every five minutes shows nothing in a session that ends after one, and a sample that has
nothing more to say keeps the machine off the network for no reason. So the lifetime is a few rules over the events
the session sees, not a timer:

  * **Start budget** (``START_BUDGET_S``): a session has five minutes to begin with.
  * **Quiet end**, which depends on how much the session has seen. With no network event yet it ends after
    ``QUIET_S`` of silence, never before ``QUIET_EARLIEST_S`` after its start: a sample that takes a minute to wake up
    is not written off as silent, one that looks at the environment and gives up is not waited for. With exactly one
    event there is no quiet end: one contact cannot be told from a beacon that sleeps for minutes, and the interval
    is what the session is for, so the deadline becomes at least that first contact plus ``START_BUDGET_S`` plus
    ``INTERVAL_BUFFER_S``: the buffer is a fifth of five minutes, the usual jitter of a beacon that sleeps for 300 s,
    and without it the second check-in of such a beacon would come after the deadline. A beacon whose second
    check-in comes more than 360 s after the first is out of the automatic reach; the operator extends. With two
    or more events the quiet window is two of the largest gaps between them seen so far (``QUIET_S`` at the least),
    and once an interval is noted two intervals. Without that, the quiet end would fire at 90 s on a 300 s
    beacon, before a second check-in could show its rhythm.
  * **Between two contacts and a detector.** A rhythm needs three events before ``note_interval`` can be called, and
    a deadline of 300 s would already have passed by the second check-in of a 300 s beacon. So while no interval is
    noted and a gap larger than ``QUIET_S`` has been seen, each event pushes the deadline to the event plus that gap
    plus ``INTERVAL_BUFFER_S``: room for one more check-in, so that the detector gets its third.
  * **A detected interval** (``note_interval``) extends the deadline to at least ``MIN_INTERVALS`` intervals,
    counted from the first network event, plus ``INTERVAL_BUFFER_S``: four check-ins seen from the first contact, not
    four more from the moment the rhythm was recognised. It also widens the quiet window to two intervals: left at
    sixty seconds, the quiet end would kill a beacon that sleeps for 300 between two check-ins and the extension
    would be worth nothing. The cost of that is a dead beacon holding the machine off the network for two intervals
    longer.
  * **Hard cap** (``HARD_CAP_S``) after the start: no extension, interval or operator's, goes past it. A request
    that asks for more is granted what is left and the log says it was capped.
  * **The operator** can ``stop`` the session and ``extend`` it at any time, and sees what is ``remaining``. Every
    extension, whoever asked, is in ``log`` with its reason and the deadline it led to, and the report carries it.
    An extension the operator asks for (``extend(..., operator=True)``) also suspends the quiet end until the
    deadline it led to: whoever extends wants the run longer, and a quiet end at 90 s would make the button do
    nothing. ``stop`` ends it at once all the same.

**An incomplete report.** A sample that removes the firewall rule that isolates the machine has left the fake
internet: what was captured after that is not the whole story. ``note_isolation_lost`` marks the session, and
``incomplete()`` gives the reasons the report has to carry, so that a report which looks complete is never one that
is not.

Time is read from an injected clock (``time.time`` by default) and the events' own timestamps are on the same scale;
the same ``now`` can be passed to ``should_end``. Nothing here sleeps, opens a socket or starts a thread: the runner's
reaper polls ``should_end``. The reaper and the request threads call one instance, so every method takes the lock.
``ctx`` is the ``net_pcap.SessionContext`` the runner built; it is kept for the runner and not used here.
"""

import collections
import math
import ntpath
import os
import sys
import threading
import time
import urllib.parse

import net_resolve

START_BUDGET_S = 300
QUIET_S = 60
QUIET_EARLIEST_S = 90
HARD_CAP_S = 1800
MIN_INTERVALS = 4
INTERVAL_BUFFER_S = 60

END_QUIET = "quiet"
END_BUDGET = "budget"
END_HARD_CAP = "hard_cap"
END_OPERATOR = "operator"
END_GUEST = "guest"             # a stop asked for from inside the guest: possibly by the sample (Ruling 195)


def _number(value, what):
    """A positive, finite number, or ``ValueError``: a bool is not one, and ``nan`` and ``inf`` are no length of time."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
        raise ValueError("%s must be a positive, finite number of seconds, not %r" % (what, value))
    return float(value)


def _timestamp(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ValueError("an event's timestamp must be a finite number, not %r" % (value,))
    return float(value)


class Session:
    """The lifetime of one session: its deadline, when it is quiet, what extended it, and why its report is incomplete.

    ``deadline`` is a point on the clock's scale, ``remaining`` is what is left of it and never negative.

    Whose each event is (``classify``, ``classify_events``, ``summarise``, ``set_tree``) is its ``traffic``, a
    ``Traffic`` of the sample's process name ``sample``, TDC's own processes ``own`` (``own_processes``, found at the
    start), the diverter's ``name_for(address)`` and the names TDC itself contacts, ``own_hosts`` (``hosts_of``).
    """

    def __init__(self, ctx, clock=time.time, sample="", own=None, name_for=None, own_hosts=()):
        self.ctx = ctx
        self._clock = clock
        self.traffic = Traffic(sample=sample, own=own, guest_ip=getattr(ctx, "guest_ip", None), name_for=name_for,
                               own_hosts=own_hosts)
        self._lock = threading.RLock()
        self._started = float(clock())
        self._deadline = self._started + START_BUDGET_S
        self._first_event = None
        self._last_event = None
        self._events = 0
        self._max_gap = 0.0
        self._quiet_suspended_until = None
        self._interval = None
        self._log = []
        self._lost = []
        self._stop_reason = None
        self._stopped_at = None

    def set_tree(self, tree, error=None):
        """The sample's process tree, found at the stop (see ``Traffic.set_tree``)."""
        self.traffic.set_tree(tree, error)

    def classify(self, event, names=()):
        """``"sample"``, ``"own"``, ``"housekeeping"`` or ``"unattributed"`` (see ``Traffic``)."""
        return self.traffic.classify(event, names)

    def classify_events(self, events, ends):
        """Put ``origin`` and ``origin_reason`` on every event (``net_analyze.analyze_pcap``'s ``classify``)."""
        self.traffic.classify_events(events, ends)

    def summarise(self, events, classify_missing=True):
        """How many of ``events`` are scored and how many were set aside, by class, and why (see ``Traffic``)."""
        return self.traffic.summarise(events, classify_missing)

    @property
    def started(self):
        return self._started

    @property
    def deadline(self):
        with self._lock:
            return self._deadline

    @property
    def remaining(self):
        with self._lock:
            if self._stop_reason is not None:
                return 0.0
            return max(0.0, self._deadline - self._clock())

    @property
    def quiet_window(self):
        """Seconds without a network event that count as quiet: ``QUIET_S``, or two of the largest gap seen or of the
        interval noted when that is longer."""
        with self._lock:
            return self._quiet_window()

    @property
    def log(self):
        """Every extension in the order made, as a copy: ``ts``, ``reason``, ``seconds`` granted, the ``deadline``
        it led to, whether it was ``capped`` by the hard cap and whether the ``operator`` asked."""
        with self._lock:
            return [dict(e) for e in self._log]

    def _quiet_window(self):
        window = max(float(QUIET_S), 2.0 * self._max_gap)
        if self._interval is not None:
            window = max(window, 2.0 * self._interval)
        return window

    def _cap(self):
        return self._started + HARD_CAP_S

    def _note(self, reason, seconds, capped, operator=False):
        self._log.append({"ts": float(self._clock()), "reason": reason, "seconds": seconds,
                          "deadline": self._deadline, "capped": capped, "operator": operator})

    def _raise_deadline(self, wanted, reason):
        """Moves the deadline to ``wanted`` when that is later, never past the hard cap, and logs it when it moved."""
        capped = wanted > self._cap()
        target = min(wanted, self._cap())
        if target > self._deadline:
            grown = target - self._deadline
            self._deadline = target
            self._note(reason, grown, capped)

    def note_event(self, ts):
        """A network event at ``ts`` resets the quiet window and feeds the gaps it is made of. The first event raises
        the deadline to ``ts`` plus ``START_BUDGET_S`` plus ``INTERVAL_BUFFER_S``; a later one, while no interval is noted and a gap larger than
        ``QUIET_S`` has been seen, to ``ts`` plus that gap plus ``INTERVAL_BUFFER_S``. Events after a stop are
        ignored. A gap is measured between neighbours in time order only when the event is the newest or the oldest;
        one that falls between two earlier ones can only have split a gap, and is not measured."""
        ts = _timestamp(ts)
        with self._lock:
            if self._stop_reason is not None:
                return
            self._events += 1
            if self._first_event is None:
                self._first_event = self._last_event = ts
            elif ts >= self._last_event:
                self._max_gap = max(self._max_gap, ts - self._last_event)
                self._last_event = ts
            elif ts < self._first_event:
                self._max_gap = max(self._max_gap, self._first_event - ts)
                self._first_event = ts
            if self._events == 1:
                self._raise_deadline(ts + START_BUDGET_S + INTERVAL_BUFFER_S, "first contact")
            elif self._interval is None and self._max_gap > QUIET_S:
                self._raise_deadline(self._last_event + self._max_gap + INTERVAL_BUFFER_S,
                                     "gap %g s" % self._max_gap)

    def note_interval(self, seconds):
        """A rhythm of ``seconds`` was seen. Extends the deadline to ``MIN_INTERVALS`` of it from the first event plus
        ``INTERVAL_BUFFER_S`` (capped by the hard cap) and widens the quiet window. A smaller interval than one
        already noted, or one the deadline already covers, changes nothing: no rule here shortens a session."""
        seconds = _number(seconds, "an interval")
        with self._lock:
            if self._stop_reason is not None:
                return
            if self._interval is None or seconds > self._interval:
                self._interval = seconds
            first = self._first_event if self._first_event is not None else float(self._clock())
            self._raise_deadline(first + MIN_INTERVALS * self._interval + INTERVAL_BUFFER_S,
                                 "interval %g s" % seconds)

    def extend(self, seconds, reason, operator=False):
        """Gives the session ``seconds`` more, counted from its deadline (from now when that has passed and the reaper
        has not yet ended it), never past the hard cap. Returns the seconds granted, which is less than asked when
        the cap was reached; the log says so. ``operator=True`` is the operator's own extension: it also suspends the quiet end until the
        deadline it led to (and is marked so in the log); any other extension leaves the quiet end alone.
        ``ValueError`` when ``seconds`` is not a positive, finite number."""
        seconds = _number(seconds, "an extension")
        with self._lock:
            if self._stop_reason is not None:
                return 0.0
            base = max(self._deadline, float(self._clock()))
            granted = max(0.0, min(seconds, self._cap() - base))
            self._deadline = max(self._deadline, base + granted)
            if operator:
                self._quiet_suspended_until = self._deadline
            self._note(str(reason), granted, granted < seconds, operator=bool(operator))
            return granted

    def stop(self, reason="operator"):
        """Ends the session now, for good. The first reason given is the one kept."""
        with self._lock:
            if self._stop_reason is None:
                self._stop_reason = str(reason)
                self._stopped_at = float(self._clock())

    def should_end(self, now=None):
        """``(ended, reason)`` at ``now`` (the clock's when None): the operator's stop, the hard cap, the deadline, or
        the quiet end, in that order of precedence. ``reason`` is one of the ``END_*`` constants, None when running."""
        with self._lock:
            return self._should_end(float(self._clock()) if now is None else float(now))

    def _should_end(self, now):
        if self._stop_reason is not None:
            return True, END_OPERATOR
        if now >= self._cap():
            return True, END_HARD_CAP
        if now >= self._deadline:
            return True, END_BUDGET
        if self._events == 1:
            return False, None
        if self._quiet_suspended_until is not None and now < self._quiet_suspended_until:
            return False, None
        last = self._started if self._last_event is None else max(self._started, self._last_event)
        if now >= self._started + QUIET_EARLIEST_S and now - last >= self._quiet_window():
            return True, END_QUIET
        return False, None

    def note_isolation_lost(self, ts, reason):
        """The machine was no longer isolated at ``ts``: the report is incomplete, once per distinct reason."""
        ts = _timestamp(ts)
        with self._lock:
            if any(r == reason for _, r in self._lost):
                return
            self._lost.append((ts, reason))

    def incomplete(self):
        """The reasons the report must say it is incomplete, as a copy; empty when nothing is missing."""
        with self._lock:
            return ["isolation found lost %.0f s into the session: %s" % (ts - self._started, reason)
                    for ts, reason in self._lost]

    def state(self):
        """What the status route shows, whatever the mode: ``started``, ``deadline``, ``remaining``, ``hard_cap_at``,
        ``quiet_s`` (the quiet window), ``interval_s`` (the longest interval noted, or None), ``first_event`` and
        ``last_event`` (None before any), ``log``, ``incomplete``, ``ended`` and ``end_reason`` (None while running),
        and ``stop_reason`` (the operator's text, None unless stopped), ``events`` (how many were noted), ``max_gap_s`` (the
        largest gap between them) and ``quiet_suspended_until`` (None unless the operator extended)."""
        with self._lock:
            ended, why = self._should_end(float(self._clock()))
            return {
                "started": self._started,
                "deadline": self._deadline,
                "remaining": self.remaining,
                "hard_cap_at": self._cap(),
                "quiet_s": self._quiet_window(),
                "interval_s": self._interval,
                "first_event": self._first_event,
                "last_event": self._last_event,
                "log": self.log,
                "incomplete": self.incomplete(),
                "ended": ended,
                "end_reason": why,
                "stop_reason": self._stop_reason,
                "events": self._events,
                "max_gap_s": self._max_gap,
                "quiet_suspended_until": self._quiet_suspended_until,
            }


# --- who opened what ---------------------------------------------------------------------------------------------------

OBSERVED = "observed"           # the TCP table named the owner while the connection was open
CORRELATED = "correlated"       # a Sysmon NetworkConnect record of the same connection names it, after the fact
UNATTRIBUTED = "none"
CORRELATION_WINDOW_S = 5.0      # a Sysmon record this far from a connection's first event may be that connection's
SAME_START_S = 0.001            # an accept and the capture's first packet of it: the capture keeps microseconds
DNS_PORT = 53
_CONNECTION_EVENTS = frozenset(("conn", "conn_failed", "udp"))
MAX_ATTRIBUTION_ERRORS = 20     # reasons of failed table reads kept for the report; the rest are counted

NO_READER = "no Sysmon reader was given to the session, so nothing was correlated"
NO_CONNECTION = "the event belongs to no connection the session could name"
NOT_ASKED_UDP = "the TCP table knows no UDP"
NOT_ASKED = "no connection of the fake internet was accepted for it, so the TCP table was not asked"
DNS_CLIENT = ("a lookup goes through the DNS Client service, so the process that asked is not in the packet and "
              "Sysmon would name the service; not correlated (Ruling 164)")
OWN_PID_NOTE = ("the TCP table named this program's own pid for a guest's end, which is asked first (Ruling 88): "
                "those connections are TDC's own, and their events are classified as its own")


def _utc(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


class Attribution:
    """Who opened each connection of a session, and so which process every event of it belongs to.

    **At the accept** (``ask``, in the connection's thread, once): the TCP table is asked for the owner of the guest's
    end (``net_servers.Connection.ask_owner``, Ruling 88). A pid that is this program's (``own_pids``) is TDC's own
    connection: it is the owner, and counted as ``own_pid`` too; a table that cannot be read is counted as
    ``failed`` with its reason. Nothing raises into the connection. The pid and the process name go on the connection and on its recorder events.

    **At the stop** (``apply``, ``net_analyze.analyze_pcap``'s ``attribute``): every event of the capture and of the
    recorder is matched to its connection by its four numbers, the guest's port and our address and port (the
    guest's address is the capture's, not the socket's, so it is not part of the key), and among the connections of
one four-tuple (the guest's port comes round again) by its time: a connection's events run from its accept to the
next one's. An event of a connection the
    table answered gets that owner (``attribution: "observed"``). The others are correlated against Sysmon
    NetworkConnect records (EID 3), read once through ``reader(start_ts, end_ts) -> [record]`` around the connections
    that need it: a record of the same protocol, source port, destination port and destination (its address, or its
    host name against the event's names), from any process, this program's too (its events are then TDC's own),
    initiated by it, within
    ``window`` seconds of the connection's first event. One process among those records is the owner
    (``attribution: "correlated"``); two or more are ambiguous and attribute nothing; none, or no ``reader``, leaves
    the event without a process (``attribution: "none"``). Every event that is not observed says why in
    ``attribution_reason``: what the table said, and what Sysmon did.

    A record is a dict: ``ts`` (Unix seconds), ``pid`` (int), ``image`` (path), ``protocol`` ("tcp"/"udp"),
    ``initiated`` (bool, or absent), ``src_ip``, ``src_port`` (int), ``dest_ip``, ``dest_port`` (int) and
    ``dest_hostname`` ("" when unknown). A reader whose read reached its cap returns ``{"records": [...],
    "cut_at": cap, "complete_until": ts}`` instead (records oldest first, whole up to ``ts``): a connection whose
    window reaches past ``ts`` is not correlated, and says the read was cut. A reader that raises, or returns
    something else, correlates nothing, and its error is on the events and in ``summary``.

    A UDP lookup to port 53 is never correlated (Ruling 164): Windows resolves through the DNS Client service,
    whose process Sysmon would name, so the event stays without a process (the evidence then falls back to the
    sample's, as before) and says why (``DNS_CLIENT``).
    """

    def __init__(self, ops, own_pids=(), guest_ip=None, reader=None, window=CORRELATION_WINDOW_S, log=None):
        self.ops = ops
        self.own_pids = frozenset(own_pids)
        self.guest_ip = guest_ip
        self.reader = reader
        self.window = float(window)
        self._log = log
        self._lock = threading.Lock()
        self._conns = {}            # (proto, guest port, our address, our port) -> [(ts, conn)]
        self._table = {"asked": 0, "observed": 0, "no_row": 0, "own_pid": 0, "failed": 0}
        self._errors = []
        self._errors_more = 0
        self._own_logged = False
        self._records = None
        self._read_error = None
        self._read_span = None
        self._cut_at = None             # the reader's cap, when it was reached
        self._complete_until = None     # the time up to which the read is whole, when it was cut
        self._skipped = 0
        self._outcome = {OBSERVED: 0, CORRELATED: 0, "ambiguous": 0, UNATTRIBUTED: 0}
        self._unconnected = 0
        self._dns_lookups = 0           # UDP lookups to port 53, never correlated (Ruling 164)

    # --- at the accept ---

    def ask(self, conn):
        """Ask the table once for ``conn``'s owner (see the class); returns what it said. Never raises."""
        try:
            with self._lock:
                if conn.owner:
                    return conn.owner
            owner = conn.ask_owner(self.ops, self.own_pids)
            key = ("tcp", conn.peer_port, conn.local_ip, conn.local_port)
            note = None
            with self._lock:
                self._table["asked"] += 1
                self._table[owner] = self._table.get(owner, 0) + 1
                self._conns.setdefault(key, []).append((conn.ts, conn))
                if owner == "failed":
                    if len(self._errors) < MAX_ATTRIBUTION_ERRORS:
                        self._errors.append(conn.attribution_reason)
                    else:
                        self._errors_more += 1
                elif owner == "own_pid" and not self._own_logged:
                    self._own_logged = True
                    note = "%s: %s" % (OWN_PID_NOTE, conn.attribution_reason)
            if note is not None and self._log is not None:
                self._log(note)
            return owner
        except Exception:               # noqa: BLE001 - nothing of this may end the connection's thread
            return ""

    # --- at the stop ---

    def apply(self, events, ends):
        """Put ``pid``, ``process``, ``attribution`` and ``attribution_reason`` on every event (see the class)."""
        groups = collections.OrderedDict()
        for event in events:
            key = self._key(ends(event))
            if key is None:
                if event.get("pid") is not None:
                    event.setdefault("attribution", OBSERVED)
                    event.setdefault("attribution_reason", "")
                else:
                    self._none([event], NO_CONNECTION, count=False)
                    with self._lock:
                        self._unconnected += 1
                continue
            groups.setdefault(key, []).append(event)
        pending = []
        for key, keyed in groups.items():
            if key[0] == "udp" and key[3] == DNS_PORT:
                self._none(keyed, DNS_CLIENT)       # Ruling 164: never correlated
                with self._lock:
                    self._dns_lookups += 1
                continue
            for start, conn, members in self._connections(key, keyed):
                if conn is not None and conn.pid is not None:
                    self._stamp(members, conn.pid, conn.process, OBSERVED, conn.attribution_reason)
                    continue
                carried = next((e for e in members if e.get("pid") is not None), None)
                if carried is not None:     # a recorder event that came with its owner
                    self._stamp(members, carried["pid"], carried.get("process") or "", OBSERVED,
                                carried.get("attribution_reason") or "")
                    continue
                pending.append((key, members, start, conn))
        if pending:
            self._read(min(p[2] for p in pending), max(p[2] for p in pending))
        for key, members, start, conn in pending:
            self._correlate(key, members, start, conn)

    def _connections(self, key, keyed):
        """``[(start, conn or None, events)]``: the events of one four-tuple split into its connections. The guest's
        port comes round again, so one tuple can be several connections, each with an owner of its own. One of the
        same tuple cannot be open twice, so a connection begins where the next one's events begin: at an accepted
        connection's time, or at a connection event of the capture (a flow's first packet is its accept)."""
        with self._lock:
            known = sorted(self._conns.get(key, ()), key=lambda item: item[0])
        starts = [(ts, conn) for ts, conn in known]
        for event in keyed:
            if event.get("type") in _CONNECTION_EVENTS:
                ts = float(event.get("ts") or 0.0)
                if not any(abs(ts - t) <= SAME_START_S for t, _ in starts):
                    starts.append((ts, None))
        starts.sort(key=lambda item: item[0])
        if not starts:
            starts = [(min(float(e.get("ts") or 0.0) for e in keyed), None)]
        split = [[] for _ in starts]
        for event in keyed:
            ts = float(event.get("ts") or 0.0)
            at = 0
            for i, (start, _) in enumerate(starts):
                if start <= ts + SAME_START_S:
                    at = i
            split[at].append(event)
        return [(start, conn, members) for (start, conn), members in zip(starts, split) if members]

    def summary(self):
        with self._lock:
            table = dict(self._table, errors=list(self._errors), errors_more=self._errors_more,
                         note=OWN_PID_NOTE if self._table["own_pid"] else None)
            return {
                "table": table,
                "sysmon": {"reader": self.reader is not None, "read": self._read_span is not None,
                           "not_read": self._not_read(),
                           "span": list(self._read_span) if self._read_span else None,
                           "records": len(self._records or ()), "skipped": self._skipped,
                           "error": self._read_error, "window_s": self.window, "cut_at": self._cut_at,
                           "complete_until": self._complete_until},
                "connections": dict(self._outcome),
                "events_without_connection": self._unconnected,
            }

    # --- internals ---

    def _not_read(self):
        """Why Sysmon was not read (V5), or None when it was: it is read only for the connections whose owner the TCP
        table did not name, and never for a lookup to port 53."""
        if self._read_span is not None:
            return None
        if self.reader is None:
            return "no reader: Sysmon is not asked in this session, and no connection is correlated"
        why = "not needed: the TCP table named the owner of every connection (%d observed)" % self._outcome[OBSERVED]
        if self._dns_lookups:
            why += (", and the %d lookup(s) to port 53 over UDP are never correlated (Ruling 164): Windows resolves "
                    "through the DNS Client service, whose process Sysmon would name" % self._dns_lookups)
        return why

    def _key(self, ends):
        """``(proto, guest port, our address, our port)`` of an event's connection, whichever end opened it."""
        return _connection_key(ends, self.guest_ip)

    def _read(self, first, last):
        if self.reader is None or self._read_span is not None:
            return
        span = (first - self.window, last + self.window)
        self._read_span = span
        try:
            records = self.reader(span[0], span[1])
        except Exception as exc:        # noqa: BLE001 - a reader of the event log, which may fail in many ways
            self._read_error = "Sysmon could not be read: %s" % (str(exc) or exc.__class__.__name__)
            return
        if isinstance(records, dict):
            try:
                self._cut_at = int(records["cut_at"])
                self._complete_until = float(records["complete_until"])
                records = records["records"]
            except (KeyError, TypeError, ValueError):
                self._read_error = "Sysmon could not be read: the reader said it was cut, but not where"
                return
        if not isinstance(records, list):
            self._read_error = "Sysmon could not be read: the reader gave %s, not a list" % type(records).__name__
            return
        self._records = []
        for record in records:
            try:
                self._records.append(self._checked(record))
            except (TypeError, ValueError, KeyError, AttributeError):
                self._skipped += 1

    @staticmethod
    def _checked(record):
        out = {"ts": float(record["ts"]), "pid": int(record["pid"]), "image": str(record.get("image") or ""),
               "protocol": str(record.get("protocol") or "").lower(), "initiated": record.get("initiated"),
               "src_port": int(record["src_port"]), "dest_ip": str(record.get("dest_ip") or ""),
               "dest_port": int(record["dest_port"]),
               "dest_hostname": str(record.get("dest_hostname") or "").lower().rstrip(".")}
        if isinstance(out["pid"], bool) or not math.isfinite(out["ts"]):
            raise ValueError("not a record")
        return out

    def _table_reason(self, key, conn):
        if conn is not None:
            return conn.attribution_reason or "the TCP table named no owner at the accept"
        return NOT_ASKED_UDP if key[0] == "udp" else NOT_ASKED

    def _correlate(self, key, members, start, conn):
        table = self._table_reason(key, conn)
        if self.reader is None:
            self._none(members, "%s; %s" % (table, NO_READER))
            return
        if self._records is None:
            self._none(members, "%s; %s" % (table, self._read_error or "Sysmon was not read"))
            return
        if self._cut_at is not None and start + self.window > self._complete_until:
            # past the end of what was read: a missing record could be its owner, or a second candidate
            self._none(members, "%s; the Sysmon read was cut at %d records and covers only up to %s, before this "
                       "connection's window ends, so it was not correlated"
                       % (table, self._cut_at, _utc(self._complete_until)))
            return
        proto, sport, address, port = key
        names = {str(e.get("dest")).lower().rstrip(".") for e in members
                 if isinstance(e.get("dest"), str) and e.get("dest") and not e.get("dest_is_ip")}
        found = [r for r in self._records
                 if r["src_port"] == sport and r["dest_port"] == port
                 and (not r["protocol"] or r["protocol"] == proto)
                 and (r["dest_ip"] == address or (r["dest_hostname"] and r["dest_hostname"] in names))
                 and r["initiated"] is not False
                 and abs(r["ts"] - start) <= self.window]
        pids = sorted({r["pid"] for r in found})
        if len(pids) == 1:
            image = next(r["image"] for r in found)
            self._stamp(members, pids[0], ntpath.basename(image), CORRELATED, table)
            return
        if pids:
            with self._lock:
                self._outcome["ambiguous"] += 1
            self._none(members, "%s; ambiguous: Sysmon names %d processes for it (pids %s), so none is taken"
                       % (table, len(pids), ", ".join(str(p) for p in pids)), count=False)
            return
        self._none(members, "%s; Sysmon logged no connection from port %d to %s:%d (%s) within %g s of its start"
                   % (table, sport, address, port, proto, self.window))

    def _stamp(self, members, pid, process, how, reason):
        for event in members:
            event["pid"], event["process"], event["attribution"] = pid, process, how
            event["attribution_reason"] = reason
        with self._lock:
            self._outcome[how] += 1

    def _none(self, members, reason, count=True):
        for event in members:
            event["pid"], event["process"], event["attribution"] = None, "", UNATTRIBUTED
            event["attribution_reason"] = reason
        if count:
            with self._lock:
                self._outcome[UNATTRIBUTED] += 1

# --- whose traffic it is -----------------------------------------------------------------------------------------------

SAMPLE = "sample"               # the sample's process tree: scored
OWN = "own"                     # one of TDC's own processes, by its pid
HOUSEKEEPING = "housekeeping"   # Windows' own errands (net_resolve.HOUSEKEEPING) from a process outside the tree
UNATTRIBUTED_TRAFFIC = "unattributed"   # no process could be named, or one outside the tree to anywhere else
SET_ASIDE = (OWN, HOUSEKEEPING, UNATTRIBUTED_TRAFFIC)
MAX_LISTED_REASONS = 10         # reasons and processes of the unattributed events listed in the summary

AGENT_PORT = 8080               # the agent's: the process that starts the sample, and so the parent of its root

# TDC's own services on this machine, each found at the start by the owner of its listening port. The name is what
# the process is usually called, for the reader; it decides nothing (Ruling 165): python.exe is also the interpreter
# of a sample. The tool-update check is a thread of the web UI, so it is this program's pid; what it starts (git,
# installers) lives only for the moment and has no pid to find at the start.
OWN_SERVICES = (
    {"port": 9000, "name": "python.exe", "role": "the web UI, with the fake internet's servers and the tool-update "
                                                 "check in its process"},
    {"port": 8000, "name": "python.exe", "role": "the Detonator API"},
    {"port": AGENT_PORT, "name": "DetonatorAgent.exe", "role": "the agent that starts the sample"},
    {"port": 1337, "name": "python.exe", "role": "LitterBox"},
    {"port": 8888, "name": "php.exe", "role": "theZoo WebUI"},
)

NO_TREE = "no tree of the sample's processes was given to the session"
DNS_FALLBACK = ("a lookup through the DNS Client service: the process that asked is not known, so it counts for the "
                "sample (Ruling 164)")


def hosts_of(*urls):
    """The host names of ``urls`` (``tool_updates``' URLs: the names TDC itself contacts), lower case, in order,
    each once."""
    hosts = []
    for url in urls:
        host = (urllib.parse.urlsplit(str(url)).hostname or "").rstrip(".").lower()
        if host and host not in hosts:
            hosts.append(host)
    return tuple(hosts)


def agent_pids(own):
    """The pids of the agent (the owners of ``AGENT_PORT`` in ``own_processes``' services)."""
    return sorted({s["pid"] for s in (own or {}).get("services") or ()
                   if s.get("port") == AGENT_PORT and s.get("pid") is not None})


def own_processes(ops, self_pid=None):
    """TDC's own processes at a session's start: ``{"pids", "services", "error"}``.

    This program (``self_pid``, by default ``os.getpid()``) is always one. Each of ``OWN_SERVICES`` is the owner of
    the LISTEN rows of its port in the TCP table (``ops.tcp_listeners``); a port that nothing listens on, or whose row
    names no owner, is listed with ``pid`` None and says so in ``found``. A table that cannot be read leaves this
    program alone, and ``error`` says why. Never raises."""
    self_pid = os.getpid() if self_pid is None else int(self_pid)
    services = [{"pid": self_pid, "port": None, "name": ntpath.basename(sys.executable or "") or "python.exe",
                 "role": "this program", "found": "this program's own pid"}]
    pids, error, rows = [self_pid], None, None
    try:
        rows = list(ops.tcp_listeners())
    except Exception as exc:            # noqa: BLE001 - the session runs without the others, and says so
        error = "the TCP table could not be read at the start: %s" % (str(exc) or exc.__class__.__name__)
    for service in OWN_SERVICES:
        entry = dict(service)
        if rows is None:
            entries = [dict(entry, pid=None, found="not looked up: %s" % error)]
        else:
            held = [row for row in rows if row[1] == service["port"]]
            owners = sorted({row[2] for row in held if row[2] is not None})
            if owners:
                entries = [dict(entry, pid=pid, found="the owner of the LISTEN row of port %d" % service["port"])
                           for pid in owners]
            elif held:
                entries = [dict(entry, pid=None, found="the LISTEN row of port %d names no owner" % service["port"])]
            else:
                entries = [dict(entry, pid=None, found="not listening at the start")]
        for item in entries:
            services.append(item)
            if item["pid"] is not None and item["pid"] not in pids:
                pids.append(item["pid"])
    return {"pids": pids, "services": services, "error": error}


def _connection_key(ends, guest_ip):
    """``(proto, guest port, our address, our port)`` of an event's connection, whichever end opened it."""
    if not ends:
        return None
    try:
        proto, (src, sport), (dst, dport) = ends
    except (TypeError, ValueError):
        return None
    if dst is not None and dst == guest_ip and src is not None and src != guest_ip:
        src, sport, dst, dport = dst, dport, src, sport     # a connection our server dialled (FTP active)
    if not isinstance(sport, int) or not isinstance(dport, int) or dst is None:
        return None
    return (proto, sport, dst, dport)


def _lower(name):
    return name.strip().lower() if isinstance(name, str) else ""


class Traffic:
    """Which events of a session are the sample's, and so scored, and which are set aside (Ruling 165).

    In the isolated modes everything that talks lands at the fake servers: the connectivity check, Windows Update,
    Defender, the clock, a browser, and TDC's own services, which even accept the session's CA. All of it is recorded
    and kept in ``events.json`` and the report; only the sample's events reach the rules, the evidence and the
    indicators. An event is, in this order:

      * ``"sample"`` when its pid is one of the sample's tree (``set_tree``: the sample and its copies, found by their
        hash, its children, the processes it injected into and theirs, as TDC's Sysmon and alert map knows them);
      * ``"own"`` when its pid is one of TDC's own (``own_processes``) - by the pid only, never by a name;
      * ``"sample"`` when its process carries the name of a member of the tree whose pid is not known, or, when the
        tree knows no pid at all, the sample's name: a last resort, which the tree's note says (Ruling 168). A
        process of the sample's name is no member of a tree that is known: a copy is the provider's to find by its
        hash;
      * ``"housekeeping"`` when one of its names, or a name of its connection, is a housekeeping one
        (``net_resolve.is_housekeeping``, on label boundaries) or one TDC itself contacts (``own_hosts``, the
        tool-update check's), with a process outside the tree or with none (Ruling 167: NCSI has no owner either);
      * for a lookup through the DNS Client service (``DNS_CLIENT``, Ruling 164) to any other name, ``"sample"``: the
        process that asked cannot be known, and a sample's DGA lookups must not vanish (Ruling 166);
      * ``"unattributed"`` otherwise: no process could be named for it, or a process outside the tree reached a name
        that is not housekeeping. Unattributed events are not scored; the summary counts them and says why.

    The tree is found after the fact, so code injected into a process the tree does not know (an injection Sysmon did
    not log) is unattributed rather than the sample's; the report says how many such events there were, and a tree
    that is not ``complete`` (none found, found by the name, or read from a Sysmon read that was cut) makes those
    events a reason the report is incomplete (``traffic_incomplete``).
    """

    def __init__(self, sample="", own=None, guest_ip=None, name_for=None, own_hosts=()):
        self.sample = _lower(sample)
        own = own if own is not None else own_processes(_NoTable())
        self.own = own
        self.own_pids = frozenset(own.get("pids") or ())
        self.guest_ip = guest_ip
        self.name_for = name_for
        self.own_hosts = tuple(h.rstrip(".").lower() for h in own_hosts or () if isinstance(h, str) and h)
        self._lock = threading.Lock()
        self._tree = {"members": [], "error": None, "note": NO_TREE, "complete": False}
        self._tree_pids = {}
        self._tree_names = {self.sample} if self.sample else set()

    def set_tree(self, tree, error=None):
        """The sample's tree as a provider gives it: ``{"members": [{"pid", "process", "why"}], "note", "error",
        "complete"}``, a member without a pid known by its name only. ``complete`` (default: True when a member has a
        pid) is False when the provider could not see all of it. None, or ``error``, leaves the sample known by its
        name alone, a tree that is not complete."""
        members, note, complete = [], None, None
        if isinstance(tree, dict):
            note = tree.get("note")
            error = error or tree.get("error")
            if tree.get("complete") is not None:
                complete = bool(tree.get("complete"))
            for member in tree.get("members") or ():
                if not isinstance(member, dict):
                    continue
                pid = member.get("pid")
                pid = pid if isinstance(pid, int) and not isinstance(pid, bool) else None
                members.append({"pid": pid, "process": str(member.get("process") or ""),
                                "why": str(member.get("why") or "")})
        pids = {m["pid"]: m for m in members if m["pid"] is not None}
        if not pids:
            known = ("only processes named %s are the sample's, as a last resort" % self.sample) if self.sample \
                else "no process is the sample's"
            note = "%s; %s" % (note or error or NO_TREE, known)
        complete = bool((True if complete is None else complete) and pids and not error)
        names = {_lower(m["process"]) for m in members if m["pid"] is None and m["process"]}
        if not pids and self.sample:
            names.add(self.sample)
        with self._lock:
            self._tree = {"members": members, "error": error, "note": note, "complete": complete}
            self._tree_pids = pids
            self._tree_names = names

    def tree_members(self):
        """The members of the tree ``set_tree`` was given, as copies: ``[{"pid" (None when known by name only),
        "process", "why"}]``."""
        with self._lock:
            return [dict(m) for m in self._tree["members"]]

    def _names(self, event):
        names = []
        for field in ("dest", "sni"):
            value = event.get(field)
            if isinstance(value, str) and value:
                names.append(value)
        names.extend(h for h in event.get("hosts") or () if isinstance(h, str))
        headers = event.get("headers")
        if isinstance(headers, dict) and isinstance(headers.get("host"), str):
            names.append(headers["host"])
        if self.name_for is not None:
            for value in [event.get("dest")] + list(event.get("addresses") or ()):
                try:
                    name = self.name_for(value) if isinstance(value, str) else None
                except Exception:       # noqa: BLE001 - a lookup of our own table; a failure names nothing
                    name = None
                if name:
                    names.append(name)
        return names

    def _own_host(self, name):
        name = _lower(name).rstrip(".")
        return any(name == host or name.endswith("." + host) for host in self.own_hosts)

    def _set_aside_name(self, name):
        """True for a name of Windows' housekeeping, or one TDC itself contacts, on label boundaries."""
        return net_resolve.is_housekeeping(name) or self._own_host(name)

    def _housekeeping(self, event, names):
        """None, or why the event's names make it housekeeping: one of Windows' errands, or a name TDC contacts."""
        every = list(self._names(event)) + list(names or ())
        if any(net_resolve.is_housekeeping(n) for n in every):
            return "a housekeeping destination"
        if any(self._own_host(n) for n in every):
            return "a name TDC itself contacts (the tool-update check)"
        return None

    def _decide(self, event, names=()):
        pid = event.get("pid")
        pid = pid if isinstance(pid, int) and not isinstance(pid, bool) else None
        process = _lower(event.get("process"))
        with self._lock:
            member = self._tree_pids.get(pid) if pid is not None else None
            tree_names = set(self._tree_names)
        if member is not None:
            return SAMPLE, "pid %d is the sample's (%s)" % (pid, member["why"] or "in its tree")
        if pid is not None and pid in self.own_pids:
            return OWN, "pid %d is one of TDC's own processes" % pid
        if process and process in tree_names:
            return SAMPLE, "the process is named %s, a member of the sample's tree known by its name only" % process
        housekeeping = self._housekeeping(event, names)
        if pid is not None or process:
            if housekeeping:
                return HOUSEKEEPING, "%s from %s, outside the sample's tree" % (housekeeping, _who(pid, process))
            return UNATTRIBUTED_TRAFFIC, "%s is outside the sample's process tree" % _who(pid, process)
        if housekeeping:
            return HOUSEKEEPING, "%s, without a process (%s)" % (
                housekeeping, event.get("attribution_reason") or "the event names no process")
        if event.get("attribution_reason") == DNS_CLIENT:
            return SAMPLE, DNS_FALLBACK
        return UNATTRIBUTED_TRAFFIC, "no process: %s" % (event.get("attribution_reason") or
                                                         "the event names no process")

    def classify(self, event, names=()):
        """The class of one event (see the class); ``names`` are further names of its connection."""
        return self._decide(event, names)[0]

    def classify_events(self, events, ends):
        """``origin`` and ``origin_reason`` on every event. The events of one connection (by ``ends(event)``, see
        ``net_analyze.analyze_pcap``) and one process share their names, so the connection event of a request to a
        housekeeping name, whose destination is only our address, is housekeeping too."""
        groups = collections.defaultdict(list)
        for event in events:
            key = _connection_key(ends(event), self.guest_ip)
            if key is not None:
                groups[(key, event.get("pid"))].append(event)
        shared = {}
        for group, members in groups.items():
            names = [n for e in members for n in self._names(e)]
            shared[group] = [n for n in names if self._set_aside_name(n)]
        for event in events:
            key = _connection_key(ends(event), self.guest_ip)
            names = shared.get((key, event.get("pid")), ()) if key is not None else ()
            event["origin"], event["origin_reason"] = self._decide(event, names)
            event["in_tree"] = event["origin"] == SAMPLE

    def summarise(self, events, classify_missing=True):
        """``{"scored", "set_aside": {class: n}, "events", "unattributed", "unclassified", "tree", "own", "note"}``.
        Every event stays in ``events``, with its ``origin``. An event without one is classified here, or, with
        ``classify_missing`` False (a report whose classification failed, and which scored it), counted as scored
        and as ``unclassified``. ``unattributed`` says how many had no process (``without_process``) and how many
        a process outside the tree (``outside_tree``), with the most frequent reasons and processes; ``note`` is
        the sentence the report carries."""
        set_aside = {cls: 0 for cls in SET_ASIDE}
        scored = without = outside = unclassified = 0
        reasons, processes = collections.Counter(), collections.Counter()
        for event in events:
            if not event.get("origin"):
                if not classify_missing:
                    scored += 1
                    unclassified += 1
                    continue
                event["origin"], event["origin_reason"] = self._decide(event)
                event["in_tree"] = event["origin"] == SAMPLE
            origin = event["origin"]
            if origin == SAMPLE:
                scored += 1
                continue
            set_aside[origin] = set_aside.get(origin, 0) + 1
            if origin != UNATTRIBUTED_TRAFFIC:
                continue
            pid = event.get("pid")
            if pid is None and not event.get("process"):
                without += 1
                reasons[str(event.get("attribution_reason") or "the event names no process")] += 1
            else:
                outside += 1
                processes[(pid, str(event.get("process") or ""))] += 1
        with self._lock:
            tree = {"members": [dict(m) for m in self._tree["members"]], "error": self._tree["error"],
                    "note": self._tree["note"], "complete": self._tree["complete"]}
        return {
            "scored": scored, "set_aside": set_aside, "events": events,
            "unattributed": {
                "without_process": without, "outside_tree": outside,
                "reasons": [{"reason": r, "events": n} for r, n in reasons.most_common(MAX_LISTED_REASONS)],
                "processes": [{"pid": pid, "process": name, "events": n}
                              for (pid, name), n in processes.most_common(MAX_LISTED_REASONS)]},
            "unclassified": unclassified,
            "tree": tree, "own": {"services": [dict(s) for s in self.own.get("services") or ()],
                                  "error": self.own.get("error")},
            "note": _traffic_note(scored, set_aside, without, outside, unclassified),
        }


def unattributed_incomplete(summary, section="session"):
    """The reason a report is incomplete when events had no process (``Traffic.summarise``), else None: they may be
    the sample's, and they were not scored.

    The path it points at is written from the report's root, because this reason is also copied to the report's own
    top-level ``incomplete`` (``net_runner``, ``net_record``), where a path relative to the section would resolve
    to a key no report has. ``section`` is the key the summary sits under: ``"session"`` for a session of the fake
    internet (``report["session"]["traffic"]``, ``net_runner``) and ``"recording"`` for a recording of the adapter
    (``report["recording"]["traffic"]``, ``net_record``).
    """
    without = summary["unattributed"]["without_process"]
    if not without:
        return None
    return ("%d event(s) could not be attributed to any process and were not scored: they may be the sample's "
            "(see %s.traffic.unattributed.reasons)" % (without, section))


def traffic_incomplete(summary, section="session"):
    """Every reason a report is incomplete for whose its events are (``Traffic.summarise``), in order: the events
    without a process (``unattributed_incomplete``, whose ``section`` this is), and, when the sample's tree is not
    ``complete``, the events of processes outside it, which were set aside and could be the sample's children or
    the processes it injected."""
    reasons = []
    unattributed = unattributed_incomplete(summary, section)
    if unattributed:
        reasons.append(unattributed)
    tree = summary.get("tree") or {}
    outside = summary["unattributed"]["outside_tree"]
    if outside and not tree.get("complete"):
        reasons.append("%d event(s) of processes outside the sample's tree were set aside and not scored, but the "
                       "tree is not known in full (%s): they may be the sample's"
                       % (outside, tree.get("note") or tree.get("error") or NO_TREE))
    return reasons


def _who(pid, process):
    if pid is None:
        return process
    return "pid %d (%s)" % (pid, process) if process else "pid %d" % pid


def _traffic_note(scored, set_aside, without, outside, unclassified=0):
    total = sum(set_aside.values())
    if unclassified:
        return ("%d event(s) were not classified (see errors) and were all scored, whoever's they are"
                % unclassified) + ("; %d were set aside" % total if total else "")
    if not total:
        return "all %d event(s) are the sample's and were scored" % scored
    return ("%d event(s) are the sample's and were scored; %d event(s) are not the sample's and were not scored: "
            "%d of TDC's own, %d housekeeping of Windows, %d unattributed (%d without a process, %d of a process "
            "outside the sample's tree)" % (scored, total, set_aside[OWN], set_aside[HOUSEKEEPING],
                                            set_aside[UNATTRIBUTED_TRAFFIC], without, outside))


class _NoTable:
    """A machine whose table is not asked: a ``Traffic`` made without ``own`` knows this program only."""

    def tcp_listeners(self):
        raise RuntimeError("no machine was given")


_RUNNER_NAMES = frozenset(("SessionRunner", "SessionBusy", "NoSession", "ARTIFACT_ROOT"))


def __getattr__(name):
    """The runner that wires a session end to end lives in ``net_runner`` (it imports this module); its names are
    reachable here too, where the plan names them."""
    if name in _RUNNER_NAMES:
        import net_runner
        return getattr(net_runner, name)
    raise AttributeError("module %r has no attribute %r" % (__name__, name))
