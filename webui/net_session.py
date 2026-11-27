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

import math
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


_RUNNER_NAMES = frozenset(("SessionRunner", "SessionBusy", "NoSession", "ARTIFACT_ROOT"))


def __getattr__(name):
    """The runner that wires a session end to end lives in ``net_runner`` (it imports this module); its names are
    reachable here too, where the plan names them."""
    if name in _RUNNER_NAMES:
        import net_runner
        return getattr(net_runner, name)
    raise AttributeError("module %r has no attribute %r" % (__name__, name))
