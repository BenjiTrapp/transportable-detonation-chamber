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
import threading
import time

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
    """

    def __init__(self, ctx, clock=time.time):
        self.ctx = ctx
        self._clock = clock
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
            return ["isolation lost %.0f s into the session: %s" % (ts - self._started, reason)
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
OWN_PID_NOTE = ("the TCP table named this program's own pid for a guest's end: it was asked from the wrong end "
                "(Ruling 88), and those connections were not attributed by the table")


def _utc(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


class Attribution:
    """Who opened each connection of a session, and so which process every event of it belongs to.

    **At the accept** (``ask``, in the connection's thread, once): the TCP table is asked for the owner of the guest's
    end (``net_servers.Connection.ask_owner``, Ruling 88). A pid that is this program's (``own_pids``) is not an owner
    but a defect, counted as ``own_pid``; a table that cannot be read is counted as ``failed`` with its reason. Nothing
    raises into the connection. The pid and the process name go on the connection and on its recorder events.

    **At the stop** (``apply``, ``net_analyze.analyze_pcap``'s ``attribute``): every event of the capture and of the
    recorder is matched to its connection by its four numbers, the guest's port and our address and port (the
    guest's address is the capture's, not the socket's, so it is not part of the key), and among the connections of
one four-tuple (the guest's port comes round again) by its time: a connection's events run from its accept to the
next one's. An event of a connection the
    table answered gets that owner (``attribution: "observed"``). The others are correlated against Sysmon
    NetworkConnect records (EID 3), read once through ``reader(start_ts, end_ts) -> [record]`` around the connections
    that need it: a record of the same protocol, source port, destination port and destination (its address, or its
    host name against the event's names), from a process that is not this program, initiated by it, within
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
                           "span": list(self._read_span) if self._read_span else None,
                           "records": len(self._records or ()), "skipped": self._skipped,
                           "error": self._read_error, "window_s": self.window, "cut_at": self._cut_at,
                           "complete_until": self._complete_until},
                "connections": dict(self._outcome),
                "events_without_connection": self._unconnected,
            }

    # --- internals ---

    def _key(self, ends):
        """``(proto, guest port, our address, our port)`` of an event's connection, whichever end opened it."""
        if not ends:
            return None
        try:
            proto, (src, sport), (dst, dport) = ends
        except (TypeError, ValueError):
            return None
        if dst is not None and dst == self.guest_ip and src is not None and src != self.guest_ip:
            src, sport, dst, dport = dst, dport, src, sport     # a connection our server dialled (FTP active)
        if not isinstance(sport, int) or not isinstance(dport, int) or dst is None:
            return None
        return (proto, sport, dst, dport)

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
                 and r["initiated"] is not False and r["pid"] not in self.own_pids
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


_RUNNER_NAMES = frozenset(("SessionRunner", "SessionBusy", "NoSession", "ARTIFACT_ROOT"))


def __getattr__(name):
    """The runner that wires a session end to end lives in ``net_runner`` (it imports this module); its names are
    reachable here too, where the plan names them."""
    if name in _RUNNER_NAMES:
        import net_runner
        return getattr(net_runner, name)
    raise AttributeError("module %r has no attribute %r" % (__name__, name))
