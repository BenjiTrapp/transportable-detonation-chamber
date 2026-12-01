"""One fake-internet session from its start to its report: the machine taken over and given back, the servers built
around one context, and what they saw turned into the report an import would have made.

The pieces exist (the diverter, the CA, the capture, the DNS and the other servers, the session's lifetime). What
goes wrong is the order between them and what is left behind when one of them fails, and that is this module:

  * **The adapter's original addressing is written down before it is changed** (``state_path``, by default
    ``session_adapter.json`` in ``%ProgramData%\\TDC\\network`` on Windows, outside the web UI's folder that a
    redeploy deletes, and beside this module elsewhere, git-ignored; ``net_system.note_path``), by the same pattern as
    ``session_ca.json``: written before acting, atomically and on disk, read at the next start, and an unreadable note
    (or one someone other than SYSTEM or Administrators owns or may write, ``net_system.read_note``) refuses the
    start loudly instead of being read as "nothing". A session that dies on a static adapter leaves it static with
    our DNS; the
    next start would read that as the adapter's configuration and give it back at its end, and the machine would
    never have its lease again (this cost the test VM its network once). So a note that is not marked cleaned is
    the record of a session that died, and what it holds is the original the next session restores, not what the
    adapter reads now. It is marked cleaned once a stop has given the addressing back.
  * **The system proxy is the same kind of change** (Ruling 178): WinINet (machine-wide) and WinHTTP are pointed at
    the proxy on 127.0.0.1:8899 as the last step of a start, once it listens. Its registry values are read before
    the note is written and kept in it (``proxy``), the note says ``proxy_restored`` false before they are changed,
    and the stop, a failed start and the recovery give them back and mark it true, as for the audit setting. After a
    session that died the note's values are the original, not what the registry reads now.
  * **Exactly one session.** Start and stop take a phase under a lock: a start while a session is starting, running
    or stopping is ``SessionBusy`` naming it, and so is a stop while one is starting. Two starts that raced would
    both save the adapter, and the second would save the first's static configuration as the original.
  * **What fails is said as it is.** A ``SystemOpsError`` of the CA (an unreadable note, a store that refuses)
    names the commands that repair it; it is raised unchanged and written unchanged into ``session.log``.
  * **A start that fails takes back what it did**: the diverter its own part, this module the CA, the capture and
    the note, through the same steps a stop runs.
  * **What a killed web UI left is taken back when the web UI starts** (``recover``): a stop has a ``finally``, a
    killed process has none. It runs the leftover steps of a start (``net_divert.remove_leftovers``, the rule,
    ``_load_note``, ``net_ca.clear_leftovers``), each whatever another does, and only reads when nothing is left.
  * **The sample does not outlive the isolation** (Ruling 196): before anything is taken back, the stop reads the
    sample's tree and ends its processes (``_end_sample``): the pid the agent said it started (``note_sample_process``)
    and the tree's members with a pid, never TDC's own (``net_session.own_processes``), Windows' own (by the full
    path of its image, ``net_system.windows_own``: a svchost.exe outside its own folder is the sample's, Ruling 198) or
    a process the sample only injected into, each through ``SystemOps.terminate_process``, which leaves a pid alone
    that is another program's now. The report names each (``session["sample_processes"]``); every member of the tree
    left running (spared, Windows' own, not the sample's any more, or one that could not be ended) makes the report
    incomplete (``may_still_run``), one that could not be ended is a failed step as well, and the take-back runs all
    the same: the machine must never be left without its network.
  * **The stop runs every step whatever one does** (the pattern of ``_exit_capture_watch`` in ``webui/app.py``):
    the connections still open, the capture, the diverter (addresses, rule, addressing and DNS), the CA, the note,
    then the analysis, the artifacts, the store and the pruning. Each failure is named in ``cleanup["failed"]`` and in
    the log, and the steps after it still run. An interrupt is raised after all of them.
  * **The recorder's events take the capture's path.** What a server decrypted cannot be in the capture as what it
    was (the capture carries the TLS, so that JA3 and JA4 stay readable), so the servers hand it to the recorder, and
    ``net_analyze.analyze_pcap`` takes those events as ``extra_events``: rendered, decoded, measured, ruled, scored
    and masked by the same code as the capture's own. The recorder keeps at most ``MAX_RECORDED_EVENTS`` and counts
    the rest.
  * **The report claims nothing that did not happen.** What the capture cannot carry is in ``report["session"]``:
    the DNS server's summary, the names without an address of their own, a passthrough name that got no answer (in
    this phase nothing is forwarded), the attempts the isolation refused and how they were seen (and that an empty
    list is "none seen", not "none made"; the sample's are indicators too, ``blocked_iocs``), the gaps of what can be
    seen at all, the connections whose TLS could not be
    set up, what the capture writer and the recorder dropped, every extension of the session, and every reason the
    report is incomplete, which ``memory_evidence.network_incomplete`` carries into the verdict. The machine's own
    address is not an indicator: an active FTP data connection makes it a destination in the capture.

No socket, thread or poll is here: they are ``net_listen.Network``'s, made by ``network(runner)`` once the servers are
built and the diverter has started, and stopped as the first step of taking back, before the capture closes and
before anything is reset, so that no thread of one session writes into the next. It drives this runner through the
methods it offers (``poll_syn_sent``, ``should_end``, ``stop``) and binds the ports ``OnDemandPorts`` and
``FtpServer`` ask for. Only the isolated modes run here; ``online`` never starts a session.
"""

import ipaddress
import json
import ntpath
import os
import re
import shutil
import sys
import threading
import time
import uuid

import memory_evidence
import net_analyze
import net_ca
import net_catchall
import net_divert
import net_mail
import net_pcap
import net_resolve
import net_servers
import net_session
import net_system
from net_ca import SessionCA
from net_system import SystemOpsError

ARTIFACT_ROOT = r"C:\dumps\network"
NETWORK_KEEP = 20                       # session folders kept, newest first; a capture can be large
MAX_RECORDED_EVENTS = 10000             # recorder events kept per session; a TLS stream of pipelined requests is many
MAX_LISTED = 1000                       # connection errors listed in the report; the rest are counted
DEFAULT_STATE_PATH = net_system.note_path("session_adapter.json", __file__)

MODES = ("isolated", "isolated+passthrough")
ANALYSIS_MODE = "isolated"              # what the analysis is told: our servers answered, nothing went out
_SHA256 = re.compile(r"[0-9a-f]{64}")
_FOLDER = re.compile(r"\d{8}T\d{6}Z_(?:[0-9a-f]{12}|nosample)(?:-\d+)?")
_DEFAULT_PEER_PORT = 49152


def _sockets(runner):
    """The guest's sockets (``net_listen.Network`` with its defaults). Imported here: net_listen imports this module."""
    import net_listen
    return net_listen.Network(runner)

PASSTHROUGH_NOTE = ("A passthrough name is not forwarded in this phase: the DNS server gave it no answer, the lookup "
                    "on the guest timed out, and the isolation rule blocked every other way out. Nothing of it "
                    "reached the real internet.")
PASSTHROUGH_ADDRESS_NOTE = ("This address was on the passthrough allowlist, but it is not forwarded in this phase: "
                            "the isolation rule blocked the connection like any other, and nothing answered it.")
SYN_SENT_SOURCE = ("the SYN-SENT rows of the machine's TCP table, read during the session: a connection the "
                   "isolation refused is listed when its SYN was still waiting at a read")
BLOCKED_SOURCE = "Seen through " + SYN_SENT_SOURCE + "."
BLOCKED_NONE = ("none seen. The source is " + SYN_SENT_SOURCE + ". Whether a connection the firewall blocks shows "
                "as SYN-SENT on Windows is not established, so an empty list does not say that the sample used no "
                "address of its own.")
WFP_AUDIT_SOURCE = ("the Windows Filtering Platform's audit of the connections it blocked (Security event 5157, the "
                    "failure audit of the subcategory Filtering Platform Connection, switched on for the session), "
                    "read at the stop: every outbound connection the isolation refused, TCP and UDP, IPv4 and IPv6")
BLOCKED_SOURCE_AUDIT = ("Seen through " + SYN_SENT_SOURCE + ", and through " + WFP_AUDIT_SOURCE + ". Connections to "
                        "the fake internet (198.18.0.0/15), the loopback, the machine's own address and this program's "
                        "own are not listed.")
BLOCKED_NONE_AUDIT = ("none seen. The sources are " + SYN_SENT_SOURCE + ", and " + WFP_AUDIT_SOURCE + ": no "
                      "blocked connection of a process of this machine to an address outside the fake internet and "
                      "the loopback was logged; none was logged while the audit was on (from %s UTC to the stop).")
WFP_AUDIT_UNUSED = " The WFP audit (Security 5157) could not be used: %s."
WFP_AUDIT_CUT = ("the WFP audit read (Security 5157) reached its cap of %d event(s): blocked connections after %s are "
                 "not listed")
WFP_AUDIT_MAX = 5000                    # 5157 events read at the stop, oldest first
_PROTOCOLS = {6: "tcp", 17: "udp"}
_FAKE_INTERNET = ipaddress.ip_network("198.18.0.0/15")
IPV6_GAP = ("IPv6 connection attempts are not seen: the SYN-SENT rows are read from the IPv4 TCP table only, so an "
            "attempt over IPv6 is in no list here (the isolation rule blocks it all the same).")
ISOLATION_GONE = ("the isolation rule %s was gone when the session ended: something removed it during the detonation"
                  % net_divert.ISOLATION_RULE)
SAMPLE_SLACK_S = 60      # a process of the sample started at most this long before the session (the tree's slack)
SAMPLE_NOT_ENDED = ("%d process(es) of the sample could not be ended before the isolation was taken back (%s): if one "
                    "still runs, it now has the real network")
SAMPLE_MAY_RUN = "%d %s (%s) may still run, now with the real network: %s"
SAMPLE_WINDOWS_OWN = "one of Windows' own processes by its path (%s), never ended"
SAMPLE_OTHER = "left alone, the pid is another program's now (%s: %s)"
SAMPLE_NONE_KNOWN = ("no process of the sample was known at the stop (no pid from the agent, no tree with a pid), so "
                     "none was ended: if the sample still runs, it now has the real network")
PROXY_NOT_SET = ("the system proxy (WinINet and WinHTTP) was not pointed at the fake internet's proxy %s: %s. Programs "
                 "that follow it reached the fake servers only where they resolved the name through DNS"
                 % (net_system.PROXY_SERVER, "%s"))

IDLE, STARTING, RUNNING, STOPPING, RECOVERING = "idle", "starting", "running", "stopping", "recovering"


class SessionBusy(RuntimeError):
    """A start (or a stop) while a session is starting, running or stopping. ``session`` is what runs."""

    def __init__(self, message, session=None):
        super().__init__(message)
        self.session = dict(session or {})


class NoSession(RuntimeError):
    """A stop with no session to stop."""


def _write_json(path, data):
    """Replace ``path`` whole and on disk before returning, as ``SessionCA`` writes its note: the note exists for a
    crash that may follow at once, and after a hard kill NTFS can keep a rename without the data behind it."""
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    temporary = path + ".tmp"
    with open(temporary, "w", encoding="utf-8") as f:
        json.dump(data, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(temporary, path)
    if os.name != "nt":                     # a directory cannot be opened on Windows; there the rename is the journal's
        fd = os.open(directory or ".", os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _passthrough_addresses(entries):
    """The IP literals among the passthrough entries (``host:port`` and ``[v6]`` counted by their address), canonical."""
    found = set()
    for entry in entries:
        text = entry.strip()
        if text.startswith("["):
            text = text[1:].split("]", 1)[0]
        elif text.count(":") == 1:
            text = text.split(":", 1)[0]
        try:
            found.add(str(ipaddress.ip_address(text)))
        except ValueError:
            pass                        # a name: its address is not known in this phase, nothing is resolved
    return found


def blocked_iocs(attempts):
    """The report's indicators of the attempts the isolation blocked (Review Focus 1): an address the sample chose
    with no DNS and no proxy is an ``ip`` indicator, one per address, with ``source`` "blocked", ``count`` (all its
    attempts), ``first_ts`` (the first), ``ports``, ``pids`` and ``processes`` (every one, in the order seen; ``port``,
    ``pid`` and ``process`` are the first's) and whether it was on the passthrough allowlist. Only the sample's
    attempts (and unclassified ones, which are scored as in the analysis), and only addresses the analysis names as
    indicators (``net_analyze._address``: no loopback, link-local, multicast, broadcast or fake-internet address);
    the others stay listed in ``session.blocked``."""
    out, by_value = [], {}
    for attempt in attempts:
        if attempt.get("origin") not in (None, net_analyze.SCORED_ORIGIN):
            continue
        ip = net_analyze._address(attempt.get("dest"))
        if ip is None:
            continue
        value = str(ip)
        ioc = by_value.get(value)
        if ioc is None:
            ioc = by_value[value] = {
                "type": "ip", "value": value, "count": 0, "first_ts": attempt.get("first"), "sources": ["blocked"],
                "public": ip.is_global, "source": "blocked", "port": attempt.get("port"), "pid": attempt.get("pid"),
                "process": attempt.get("process"), "ports": [], "pids": [], "processes": [], "passthrough": False,
                "origin_reason": attempt.get("origin_reason")}
            out.append(ioc)
        ioc["count"] += attempt.get("count", 1) or 0
        first = attempt.get("first")
        if first is not None and (ioc["first_ts"] is None or first < ioc["first_ts"]):
            ioc["first_ts"] = first
        for key, field in (("ports", "port"), ("pids", "pid"), ("processes", "process")):
            if attempt.get(field) is not None and attempt[field] not in ioc[key]:
                ioc[key].append(attempt[field])
        ioc["passthrough"] = ioc["passthrough"] or bool(attempt.get("passthrough"))
    return out


def merge_blocked_iocs(iocs, blocked):
    """``iocs`` with the blocked ones added: an address that is an indicator already (a name resolved to it, a
    connection the capture holds) is not listed twice, it gets ``blocked`` in its ``sources`` and what the isolation
    saw as ``blocked`` (``count``, ``first_ts``, ``ports``, ``pids``, ``processes``, ``passthrough``)."""
    known = {i.get("value"): i for i in iocs if isinstance(i, dict) and i.get("type") == "ip"}
    out = list(iocs)
    for ioc in blocked:
        same = known.get(ioc["value"])
        if same is None:
            out.append(ioc)
            continue
        if "blocked" not in same.setdefault("sources", []):
            same["sources"].append("blocked")
        same["blocked"] = {k: ioc[k] for k in ("count", "first_ts", "ports", "pids", "processes", "passthrough")}
    return out


def _note_audit(value):
    """Whether ``value`` is the audit setting a note keeps: ``{"guid": Filtering Platform Connection's, "value": 0-3}``."""
    return (isinstance(value, dict) and value.get("guid") == net_system.WFP_CONNECTION_AUDIT
            and isinstance(value.get("value"), int) and not isinstance(value.get("value"), bool)
            and 0 <= value["value"] <= 3)


def _audit_left(data):
    """The audit setting a note holds that was not put back yet (whether or not its adapter was), else None."""
    if not data or data.get("audit") is None or data.get("audit_restored"):
        return None
    return int(data["audit"]["value"])


def _proxy_left(data):
    """The system proxy's original a note holds that was not put back yet (whether or not its adapter was), else
    None."""
    if not data or data.get("proxy") is None or data.get("proxy_restored", True):
        return None
    return data["proxy"]


def _error_text(exc):
    try:
        return str(exc) or exc.__class__.__name__
    except Exception:                   # an exception whose own text cannot be made
        return exc.__class__.__name__


OUTBOUND_BLOCKED = ("outbound was blocked during the session; the sample may not have reached the fake servers (%s, "
                    "found %s): measured on the VM, under a blocked outbound the fake internet's servers on this "
                    "machine's own 198.18 addresses are not reached (only loopback)")
_UNREAD = object()
DHCP_BLOCKED = ("adapter %s was given back to DHCP while outbound is blocked (%s): DHCP may fail while outbound is "
                "blocked, and the VM may end on 169.254 without network. Switch the block off (the FIREWALL tab's LEAVE "
                "ISOLATED, or scripts/tdc-unisolate.ps1) and run 'ipconfig /renew'")
GUEST_STOP = "the session was stopped from inside the guest (a request from %s): possibly by the sample"
GUEST_EXTEND = ("the session was extended from inside the guest (%d request(s) from %s, %g s granted): possibly by "
                "the sample")


def guest_controls(controls):
    """The reasons a report is incomplete for the stops and extensions asked for from inside the guest (Ruling
    195): one per kind and source address."""
    reasons, extends = [], {}
    for c in controls:
        if not c.get("guest"):
            continue
        if c["action"] == "stop":
            reasons.append(GUEST_STOP % c["source"])
        else:
            count, seconds = extends.get(c["source"], (0, 0.0))
            extends[c["source"]] = (count + 1, seconds + float(c.get("seconds") or 0.0))
    for source, (count, seconds) in sorted(extends.items()):
        reasons.insert(0, GUEST_EXTEND % (count, source, seconds))
    return reasons


def _say(line):
    """One line to the web UI's log (stdout), written so that its encoding cannot fail (a redirected stdout on Windows
    has the locale's codepage and strict errors) and so that nothing it raises is the caller's."""
    try:
        encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
        print(line.encode(encoding, "replace").decode(encoding, "replace"))
    except Exception:
        pass


class SessionRunner:
    """Runs one session at a time (see the module).

    ``ops`` is the machine's ``net_system.SystemOps`` (``WindowsSystemOps`` when None, made at the first start),
    ``index`` the adapter's interface index (None: the adapter of the IPv4 default route with the lowest metric,
    found when the runner is made and asked again at a start that has none, ``_find_adapter``). ``artifact_root`` holds a folder per session; ``state_path`` is the note of
    the adapter's addressing and ``ca_state_path`` the CA's (``SessionCA``'s default when None). ``clock`` is the
    session's clock. ``store(report)`` keeps the report (``webui/app.py``'s ``_net_store_report``, as an import keeps
    one); None keeps it only on disk. ``rules`` and ``baseline`` are handed to ``net_analyze.analyze_pcap``.
    ``network(runner)`` makes the session's sockets and threads (``net_listen.Network``; None: nothing listens, and a
    port counts as served once a server stands for it, as in the tests that feed the servers directly). ``listen(port)
    -> bool``, used only without a ``network``, opens a TCP listener. ``keep`` is how many session folders are kept.
    ``sysmon_reader(start_ts, end_ts) -> [record]`` gives the Sysmon NetworkConnect records the stop correlates the
    connections with whose owner the TCP table did not name (``net_session.Attribution``; ``webui/app.py``'s
    ``_net_sysmon_connections``); None correlates nothing, and the events say so. ``tree_provider(process, sha256,
    start_ts, end_ts, agent_pids=()) -> {"members": [{"pid", "process", "why"}], "note", "error", "complete"}`` gives
    the sample's process tree at the stop, ``agent_pids`` the agent's (the owners of its port at the start), whose
    child is the sample's root when no hash finds it (``webui/app.py``'s ``_net_sample_tree``; ``net_session.Traffic.set_tree``); None, or one that raises,
    leaves the sample known by its process name alone, and the report says so. Only the events of that tree are
    scored; TDC's own (``net_session.own_processes``, found at the start), Windows' housekeeping and the unattributed
    are kept in the report and in ``events.json`` and counted in ``report["session"]["traffic"]``. ``own_hosts`` are
    the names TDC itself contacts (``net_session.hosts_of`` of ``tool_updates``' URLs): an event to one of them
    without a process is set aside as housekeeping, not counted for the sample.

    While a session runs, ``ctx``, ``servers`` (name to server: ``dns``, ``http``, ``smtp``, ``imap``, ``pop3``,
    ``ftp``, ``doh``, ``websocket``, ``udp``, ``proxy`` and ``catchall_<port>``), ``session``, ``diverter``, ``ca``, ``writer``,
    ``ports`` and ``recorded`` (the recorder's events) are its.
    """

    def __init__(self, ops=None, index=None, artifact_root=ARTIFACT_ROOT, state_path=None, ca_state_path=None,
                 clock=time.time, store=None, rules=None, baseline=None, listen=None, keep=NETWORK_KEEP,
                 network=_sockets, sysmon_reader=None, tree_provider=None, own_hosts=(), wfp_cap=WFP_AUDIT_MAX,
                 outbound_blocked=None):
        self.ops = ops
        # what blocks outbound now (a text) or None: asked before the adapter is given back to DHCP (Ruling 205 (3));
        # the caller's, read only, and it never changes what it reads
        self.outbound_blocked = outbound_blocked
        self.wfp_cap = int(wfp_cap)
        self.index = index
        self.artifact_root = artifact_root
        self.state_path = state_path or net_system.note_path("session_adapter.json", __file__)
        self.ca_state_path = ca_state_path
        self.clock = clock
        self.store = store
        self.rules = rules
        self.baseline = baseline
        self.listen = listen
        self.keep = keep
        self.network = network
        self.sysmon_reader = sysmon_reader
        self.tree_provider = tree_provider
        self.own_hosts = tuple(own_hosts or ())
        self._lock = threading.Lock()
        self._phase = IDLE
        self._info = None
        self._last = None
        self._last_start_error = None
        self._last_start_dir = None
        self._last_stop_error = None
        self._claim_running = False     # the second half of a claim is under way
        self._recovery = {"ran": False, "at": None, "taken_back": [], "failed": []}
        self._adapter_error = None
        self._reset()
        if self.index is None:
            self._find_adapter()

    def _reset(self):
        self.ctx = self.session = self.diverter = self.ca = self.writer = self.ports = self.syn_watch = None
        self.net = None
        self.attribution = None
        self.servers = {}
        self.tcp_ports = {}
        self.recorded = []
        self._recorded_dropped = 0
        self._recorder_lock = threading.Lock()
        self._open = set()
        self._open_lock = threading.Lock()
        self._opened = 0
        self._conn_errors = []
        self._conn_errors_more = 0
        self._polls = 0
        self._poll_errors = 0
        self._dir = None
        self._log_lock = threading.Lock()
        self._note_written = False
        self._saved_addressing = None   # what the stop gives the adapter back (the note's addressing)
        # the audit of Filtering Platform Connection: its setting before the session (``original``, None when it could
        # not be read), whether this session tried to change it, whether failure auditing is on, since when, and why not
        self._audit = {"original": None, "changed": False, "enabled": False, "since": None, "error": None}
        self._audit_left = None         # the original a note not yet put back holds (a session that died)
        # the system proxy (Ruling 178): its registry values before the session (None when they could not be read),
        # whether this session tried to change them, whether they point at the proxy, and why not
        self._proxy = {"original": None, "changed": False, "set": False, "error": None}
        self._proxy_left = None
        self._wfp = None
        self._controls = []             # the stops and extensions the routes asked for, with their source
        self._sample_procs = []         # what the agent said it started: [{"pid", "process", "why"}]
        self._sample_ended = None       # what ``_end_sample`` did, for the report
        self._outbound_seen = None      # outbound found blocked during or at the stop of the session (Ruling 206)
        self._outbound_at_stop = _UNREAD    # the one read of outbound_blocked() at the stop, shared by the take-back

    # --- the phases ---------------------------------------------------------------------------------------------------

    def _busy(self, what):
        if self._phase == RECOVERING:
            return SessionBusy("the recovery of what a network session that died left behind is running (the web UI "
                               "has just started); a session cannot be %s until it has finished" % what)
        info = dict(self._info or {})
        return SessionBusy("a network session is %s: %s (mode %s, sample %s, started %s)"
                           % (self._phase, info.get("id"), info.get("mode"), info.get("sha256") or "none",
                              time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(info.get("started", 0)))) +
                           ("; it cannot be %s now" % what), info)

    def start(self, mode, process, sha256, passthrough):
        """Start a session in ``mode`` (``isolated`` or ``isolated+passthrough``) for the sample ``sha256`` (64 hex
        digits, or "" for none) whose process is ``process``; ``passthrough`` lists the names not to fake (only with
        ``isolated+passthrough``). Returns ``status()``. ``ValueError`` for what is not one of those,
        ``SessionBusy`` while another session is under way; anything that fails on the machine is raised as it was,
        after what was done has been taken back, and its text is in ``session.log`` and ``status()``. The two halves,
        ``claim_start`` and ``run_start``, are for a caller that answers between them (Ruling 187)."""
        self.claim_start(mode, process, sha256, passthrough)
        return self.run_start()

    def claim_start(self, mode, process, sha256, passthrough):
        """The first half of ``start``: the input checked and the ``starting`` phase taken, nothing changed on the
        machine. Returns ``status()``. ``ValueError`` and ``SessionBusy`` as ``start``."""
        if mode not in MODES:
            raise ValueError("mode must be one of %s for a session, not %r" % (", ".join(MODES), mode))
        names = [str(n).strip() for n in (passthrough or []) if str(n).strip()]
        if names and mode != "isolated+passthrough":
            raise ValueError("passthrough names are for the mode isolated+passthrough only")
        sha256 = (sha256 or "").strip().lower()
        if sha256 and not _SHA256.fullmatch(sha256):
            raise ValueError("sha256 must be the 64 hex digits of the sample's SHA256")
        with self._lock:
            if self._phase != IDLE:
                raise self._busy("started")
            self._phase = STARTING
            self._info = {"id": uuid.uuid4().hex, "mode": mode, "process": str(process or ""), "sha256": sha256,
                          "passthrough": names, "started": float(self.clock())}
            self._last_start_error = None
        return self.status()

    def release_claim(self):
        """Give back a claim whose second half never ran (the caller failed between the claim and the work): a
        ``starting`` claim goes back to idle, a ``stopping`` one to running. True when a claim was released; a claim
        whose work runs, or none, is left as it is."""
        with self._lock:
            if self._claim_running:
                return False
            if self._phase == STARTING:
                self._phase, self._info = IDLE, None
                return True
            if self._phase == STOPPING:
                self._phase = RUNNING
                return True
            return False

    def run_start(self):
        """The second half of ``start``, after ``claim_start``: the machine taken over. Returns ``status()``; raises
        what ``start`` raises, the phase back to idle and the error in ``last_start_error``."""
        with self._lock:
            self._claim_running = True
        try:
            self._begin()
        except BaseException as exc:
            kept = True
            try:
                kept = self._discard_empty_folder()
            except Exception:           # the clean-up of a failed start must not replace its error or keep the phase
                pass
            finally:
                with self._lock:
                    self._last_start_error = _error_text(exc)
                    self._last_start_dir = self._dir if kept else None
                    self._phase = IDLE
                    self._info = None
                    self._claim_running = False
                    self._reset()
            raise
        with self._lock:
            self._phase = RUNNING
            self._claim_running = False
        return self.status()

    def from_guest(self, source):
        """Whether a request from the address ``source`` came from inside the guest (Ruling 195): the loopback, the
        fake internet's range or the guest's own address. A sample without admin rights can send one; the isolation
        exempts the loopback."""
        try:
            address = ipaddress.ip_address(str(source or "").split("%", 1)[0])
        except ValueError:
            return False
        if address.version == 6 and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        if address.is_loopback or (address.version == 4 and address in net_system.FAKE_INTERNET):
            return True
        ctx = self.ctx
        return ctx is not None and str(address) == str(getattr(ctx, "guest_ip", None))

    def _control(self, action, source, seconds=None):
        """Note a stop or an extension asked for from ``source`` (None: from within TDC); True when from the guest."""
        if source is None:
            return False
        guest = self.from_guest(source)
        entry = {"action": action, "source": str(source)[:64], "guest": guest, "ts": float(self.clock())}
        if seconds is not None:
            entry["seconds"] = seconds
        with self._lock:
            self._controls.append(entry)
        return guest

    def stop(self, reason=net_session.END_OPERATOR):
        """End the session for ``reason`` and take everything back (see the module). Returns ``id``, ``report_id``,
        ``dir``, ``report``, ``reason`` and ``cleanup`` (``connections_closed``, ``capture_closed``,
        ``addresses_left`` (None when it could not be told), ``firewall_removed``, ``adapter_restored``,
        ``audit_restored``, ``ca_removed`` (no CA of the session is in the store), ``note_cleaned`` and ``failed``, the
        steps that failed as ``{"step", "error"}``). ``NoSession`` when none runs, ``SessionBusy`` while one starts or
        stops. The two halves are ``claim_stop`` and ``run_stop``."""
        self.claim_stop()
        return self.run_stop(reason)

    def claim_stop(self):
        """The first half of ``stop``: the ``stopping`` phase taken, nothing ended yet. Returns ``status()``;
        ``NoSession`` and ``SessionBusy`` as ``stop``."""
        with self._lock:
            if self._phase == IDLE:
                raise NoSession("no network session is running")
            if self._phase == RECOVERING:
                raise NoSession("no network session is running: the web UI is still taking back what a killed "
                                "session left (the recovery at its start)")
            if self._phase != RUNNING:
                raise self._busy("stopped")
            self._phase = STOPPING
            self._last_stop_error = None
        return self.status()

    def run_stop(self, reason=net_session.END_OPERATOR, source=None):
        """The second half of ``stop``, after ``claim_stop``: returns what ``stop`` returns. Its end is in
        ``status()["last"]`` (with ``stored``, ``incomplete`` and ``source``); a stop that fails outright says why in
        ``last_stop_error``. ``source`` is the address the stop was asked from (a route's): one from inside the guest
        (``from_guest``) ends the session for ``END_GUEST`` and makes its report incomplete (Ruling 195)."""
        with self._lock:
            self._claim_running = True
        try:
            if self._control("stop", source):
                reason = net_session.END_GUEST
            out = self._end(str(reason))
            failed = list(out["cleanup"]["failed"])
            with self._lock:
                self._last = {"id": out["id"], "report_id": out["report_id"], "dir": out["dir"],
                              "reason": out["reason"], "failed": failed, "source": source,
                              "stored": not any(f.get("step") == "store" for f in failed),
                              "warnings": list(out["cleanup"].get("warnings") or []),
                              "incomplete": list(out["report"].get("incomplete") or [])}
            return out
        except BaseException as exc:
            with self._lock:
                self._last_stop_error = "%s: %s" % (exc.__class__.__name__, _error_text(exc))
            raise
        finally:
            with self._lock:
                self._phase = IDLE
                self._info = None
                self._claim_running = False
                self._reset()

    def status(self):
        """``phase`` (idle, starting, running, stopping), ``running``, ``busy``; while a session is under way its
        ``id``, ``mode``, ``process``, ``sha256``, ``passthrough``, ``dir`` and ``started``, and once it runs what
        ``Session.state()`` says (``remaining``, ``deadline``, ``events``, ``log``, ``incomplete`` ...).
        ``last`` is the last session that ended (``id``, ``report_id``, ``dir``, ``reason``, ``failed``, ``stored``,
        ``incomplete``), ``last_start_error`` / ``last_start_dir`` say why the last start failed and where its log is,
        and ``last_stop_error`` why the last stop failed outright. ``recovery`` is
        what ``recover()`` did when the web UI started (``ran``, ``at``, ``taken_back``, ``failed``); while it runs
        the phase is ``recovering``."""
        with self._lock:
            phase, info, session = self._phase, dict(self._info or {}), self.session
            out = {"phase": phase, "running": phase == RUNNING, "busy": phase != IDLE,
                   "last": dict(self._last) if self._last else None,
                   "last_start_error": self._last_start_error, "last_start_dir": self._last_start_dir,
                   "last_stop_error": self._last_stop_error,
                   "recovery": dict(self._recovery, taken_back=[dict(t) for t in self._recovery["taken_back"]],
                                    failed=[dict(f) for f in self._recovery["failed"]])}
            directory = self._dir
        if info:
            out.update(info)
            out["dir"] = directory
        if session is not None and phase == RUNNING:
            out.update(session.state())
            net = self.net
            if net is not None:
                out["network"] = net.summary()
        return out

    def under_way(self):
        """Whether a session is being started, runs or is being stopped: its addresses may be on the adapter. Only the
        phase, read under the lock (the FIREWALL tab asks this on every sweep, ``status()`` is more)."""
        with self._lock:
            return self._phase in (STARTING, RUNNING, STOPPING)

    # --- for the loops of Task 11b ----------------------------------------------------------------------------------

    def address_for(self, name):
        return self.diverter.address_for(name)

    def note_contact(self, ts):
        """A contact of the sample at ``ts``: the session's quiet end and deadline count it."""
        if self.session is not None:
            self.session.note_event(ts)

    def note_isolation_lost(self, ts, reason):
        """The isolation was seen not to hold at ``ts`` (the rule found missing): the report is incomplete."""
        if self.session is not None:
            self.session.note_isolation_lost(ts, reason)
            self._log("isolation lost: %s" % reason)

    def note_blocked(self, dest, port, pid=None, process=None, at=None):
        """A connection the isolation refused and nothing answered (see ``GuestDiverter.note_blocked``); nothing once
        the session has ended."""
        diverter = self.diverter
        if diverter is not None:
            diverter.note_blocked(dest, port, pid=pid, process=process, at=at)

    def poll_syn_sent(self):
        """Read the SYN-SENT rows once (``net_catchall.SynSentWatch.poll``): ports of the fake internet are bound on
        demand, attempts elsewhere are noted as blocked. Whatever a poll raises is counted and returned in
        ``error``, never raised: the loop that calls this must not die of one odd row."""
        self._polls += 1
        try:
            result = self.syn_watch.poll()
        except Exception as exc:        # noqa: BLE001 - a port-0 row raises ValueError, and the next poll may be fine
            result = {"bound": [], "blocked": 0, "error": "%s: %s" % (exc.__class__.__name__, exc)}
        if result.get("error"):
            self._poll_errors += 1
        return result

    def server_for_port(self, port):
        """The server of TCP ``port``, or None when nothing serves it."""
        return self.tcp_ports.get(port)

    def bind_on_demand(self, port, reason=net_catchall.REASON_SYN_SENT, dest=None, pid=None, at=None):
        return self.ports.bind_on_demand(port, reason=reason, dest=dest, pid=pid, at=at)

    def extend(self, seconds, reason="operator", source=None):
        """The operator's extension (``Session.extend(..., operator=True)``): the seconds granted. ``NoSession`` when
        none runs (a stop may come between the caller's look at ``status()`` and this call). ``source`` is the address
        it was asked from: one from inside the guest is granted all the same, logged as ``guest`` and makes the report
        incomplete (Ruling 195)."""
        session = self.session
        if session is None:
            raise NoSession("no network session is running")
        if source is not None and self.from_guest(source):
            reason = "guest (a request from %s)" % str(source)[:64]
        granted = session.extend(seconds, reason, operator=True)
        self._control("extend", source, granted)
        self._log("extension: %s +%g s (asked %g s%s)" % (reason, granted, seconds,
                                                         ", from %s" % source if source is not None else ""))
        return granted

    def note_sample_process(self, pid, image):
        """The agent started the sample as ``pid`` (its program ``image``, a path or a file name): the stop ends it
        before it takes the isolation back (Ruling 196), with the members of its tree. ``NoSession`` when none runs;
        ``ValueError`` for a pid that is not a positive integer."""
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            raise ValueError("the sample's pid must be a positive integer, not %r" % (pid,))
        name = ntpath.basename(str(image or "")) or (self._info or {}).get("process") or ""
        with self._lock:
            if self.session is None or self._phase != RUNNING:
                raise NoSession("no network session is running")
            if all(p["pid"] != pid for p in self._sample_procs):
                self._sample_procs.append({"pid": pid, "process": name, "why": "agent"})
        self._log("the agent started the sample as pid %d (%s)" % (pid, name))

    def should_end(self, now=None):
        session = self.session
        if session is None or self._phase != RUNNING:
            return False, None
        return session.should_end(now)

    # --- the adapter --------------------------------------------------------------------------------------------------

    def _find_adapter(self):
        """Take the adapter of the IPv4 default route with the lowest metric (route metric plus interface metric) as
        the session's, and say in the web UI's log which it is and every default route there was. Made when the
        runner is, so that the recovery at the start of the web UI sees the same adapter as a session; when there is
        no route, or it cannot be read, ``index`` stays None and a start asks again."""
        if self.ops is None:
            try:
                self.ops = net_system.WindowsSystemOps()
            except Exception as exc:    # off Windows: nothing to find, and a start says so as it always did
                self._adapter_error = _error_text(exc)
                return
        try:
            routes = self.ops.default_routes()
        except Exception as exc:        # noqa: BLE001 - tried again at the start of a session
            self._adapter_error = "the default routes could not be read: %s" % _error_text(exc)
            _say("[network] %s; asked again at the start of a session" % self._adapter_error)
            return
        if not routes:
            self._adapter_error = "no adapter carries an IPv4 default route (0.0.0.0/0)"
            _say("[network] %s; asked again at the start of a session" % self._adapter_error)
            return
        ranked = sorted(routes, key=lambda r: (r["metric"], r["index"]))
        self.index = ranked[0]["index"]
        self._adapter_error = None
        _say("[network] the session's adapter is adapter %s, the one of the default route with the lowest metric; "
             "default routes: %s" % (self.index, "; ".join(
                 "adapter %s (%s) via %s, metric %s = route %s + interface %s"
                 % (r["index"], r["alias"] or "no alias", r["next_hop"], r["metric"], r["route_metric"],
                    r["interface_metric"]) for r in ranked)))

    def _no_adapter(self):
        return ("the session has no adapter to take over: %s. The adapter of the IPv4 default route (0.0.0.0/0) with "
                "the lowest metric is the one a session makes static; look at 'Get-NetRoute -DestinationPrefix "
                "0.0.0.0/0' and connect the VM's network before starting again. Nothing was changed."
                % (self._adapter_error or "no adapter carries an IPv4 default route (0.0.0.0/0)"))

    # --- what a session that died left, taken back when the web UI starts --------------------------------------------

    def recover(self, background=False):
        """Take back what a session that died left on the machine, by the steps a start takes for it: every
        ``skip_as_source`` address of the fake internet on the adapter (``net_divert.remove_leftovers``), the
        isolation rule, the adapter's original addressing from a note not marked cleaned (``_load_note``; never from
        what the adapter reads now), the session CAs the CA's note names (``net_ca.clear_leftovers``). A session that
        stops runs them in its ``finally``, but a killed web UI has none, and until the next isolated session started
        the guest stayed static with our DNS, outbound blocked and the CA trusted.

        Each step is attempted whatever another does; what fails is said in the web UI's log and in ``status()``'s
        ``recovery`` (``ran``, ``at``, ``taken_back`` as ``{"step", "what"}``, ``failed`` as ``{"step", "error"}``).
        With nothing left it only reads: the notes, the adapter's address list and the rule's state. A note that
        cannot be read leaves the adapter as it is (nothing is guessed), and the start refuses as it always has.
        Without an adapter index (the runner's or the note's) no session can have changed an adapter, so none is
        read. The phase is ``recovering`` from before this returns to its end, and a start meanwhile is
        ``SessionBusy``. ``background``: run in a daemon thread, which is returned; else the recovery is."""
        self.claim_recovery()
        if not background:
            return self._recover_then_idle()
        thread = threading.Thread(target=self._recover_then_idle, name="net-recovery", daemon=True)
        thread.start()
        return thread

    def claim_recovery(self):
        """Take the ``recovering`` phase now and run nothing: ``recover_claimed()`` runs the recovery later, so that a
        caller can claim it under its own lock (the web UI's, while it makes the runner) and run it outside."""
        with self._lock:
            if self._phase != IDLE:
                raise self._busy("recovered")
            self._phase = RECOVERING

    def recover_claimed(self):
        """The recovery after ``claim_recovery()``, in this thread; returns what ``recover()`` returns."""
        return self._recover_then_idle()

    def _recover_then_idle(self):
        interrupt = None
        warnings = []
        try:
            taken, failed, interrupt = self._recover(warnings)
        except BaseException as exc:    # noqa: BLE001 - _recover catches its steps; this is what is left
            taken, failed = [], [{"step": "recovery", "error": _error_text(exc)[:500]}]
            _say("[network] recovery failed: %s" % failed[0]["error"])
            if not isinstance(exc, Exception):
                interrupt = exc
        recovery = {"ran": True, "at": float(self.clock()), "taken_back": taken, "failed": failed,
                    "warnings": list(warnings)}
        with self._lock:
            self._recovery = recovery
            self._phase = IDLE
        if interrupt is not None:
            raise interrupt
        return self.status()["recovery"]

    def _recover(self, warnings=None):
        """The steps of ``recover``: (taken, failed, interrupt). A warning (the adapter given back to DHCP while
        outbound is blocked, Ruling 205 (3)) goes to ``warnings``."""
        taken, failed, interrupt = [], [], []
        warnings = [] if warnings is None else warnings

        def attempt(step, action):
            try:
                action()
            except BaseException as exc:
                error = _error_text(exc)[:500]
                failed.append({"step": step, "error": error})
                _say("[network] recovery: %s failed: %s" % (step, error))
                if not isinstance(exc, Exception):
                    interrupt.append(exc)

        def took(step, what):
            taken.append({"step": step, "what": what})
            _say("[network] recovery: %s" % what)

        if self.ops is None:
            self.ops = net_system.WindowsSystemOps()
        ops = self.ops
        if self.index is None:
            self._find_adapter()        # it may not have been readable when the runner was made
        try:
            note, unreadable = self._load_note(), None
        except SystemOpsError as exc:
            note, unreadable = None, exc
            _say("[network] WARNING: recovery: %s The adapter is left as it is." % _error_text(exc))
        index = self.index if self.index is not None else (note or {}).get("index")

        def addresses():
            entries = list(ops.read_addressing(index).get("addresses") or [])
            try:
                net_divert.own_address_inside(index, entries)
            except SystemOpsError as exc:
                # the machine uses the range itself: a start refuses, so nothing there is ours
                _say("[network] recovery: %s; its addresses of that range are left as they are" % _error_text(exc))
                return
            removed, refused = net_divert.remove_leftovers(ops, index, entries)
            for address in removed:
                took("addresses", "address %s of the fake internet removed from adapter %s" % (address, index))
            if refused:
                first = sorted(refused.items())[:5]
                raise SystemOpsError("could not remove %d of the fake internet's addresses from adapter %s: %s"
                                     % (len(refused), index, "; ".join("%s (%s)" % kv for kv in first)))

        def rule():
            if index is None:
                # no adapter to read the rule's state on; removing a rule that is not there is harmless
                if ops.remove_firewall_rules(net_divert.ISOLATION_RULE):
                    took("rule", "isolation rule %s removed" % net_divert.ISOLATION_RULE)
                return
            try:
                present = ops.firewall_rule_state(net_divert.ISOLATION_RULE, index).get("present")
            except Exception:       # noqa: BLE001 - unread is not absent: removing a rule that is not there is harmless
                present = True
            if present:
                if ops.remove_firewall_rules(net_divert.ISOLATION_RULE):
                    took("rule", "isolation rule %s removed" % net_divert.ISOLATION_RULE)

        def adapter():
            if unreadable is not None:
                raise unreadable
            if note is None or note["cleaned"]:
                return              # no note: a static adapter is not known to be ours, and is not touched
            if note["index"] != index:
                raise self._other_adapter(note, recovering=True)
            warning = self._dhcp_warning(note["addressing"], index)
            if warning:
                warnings.append(warning)
            ops.restore_addressing(index, note["addressing"])
            self._clean_note()
            took("adapter", "adapter %s given back the addressing its note recorded before the session changed it%s"
                 % (index, "; " + warning if warning else ""))

        def ca():
            for thumbprint in net_ca.clear_leftovers(ops, self.ca_state_path):
                took("ca", "session CA %s taken out of the machine's trusted roots" % thumbprint)

        def audit():
            # a note that cannot be read leaves the setting as it is: its original is not known
            value = _audit_left(note) if unreadable is None else None
            if value is None:
                return
            self._put_back_audit(value)
            took("audit", "the audit of Filtering Platform Connection set back to %d, what the note recorded before "
                          "the session changed it" % value)

        def proxy():
            # a note that cannot be read leaves the proxy as it is: its original is not known
            original = _proxy_left(note) if unreadable is None else None
            if original is None:
                return
            self._put_back_proxy(original)
            took("proxy", "the system proxy (WinINet and WinHTTP) given back the registry values the note recorded "
                          "before the session changed them")

        if index is not None:
            attempt("addresses", addresses)
        attempt("rule", rule)
        attempt("adapter", adapter)
        attempt("proxy", proxy)
        attempt("audit", audit)
        attempt("ca", ca)
        if failed:
            _say("[network] recovery at the start of the web UI: %d step(s) failed (%s); see above"
                 % (len(failed), ", ".join(f["step"] for f in failed)))
        elif taken:
            _say("[network] recovery at the start of the web UI: what a session that died left was taken back")
        return taken, failed, (interrupt[0] if interrupt else None)

    # --- the start ------------------------------------------------------------------------------------------------

    def _begin(self):
        info = self._info
        self._dir = self._make_dir(info)
        os.makedirs(os.path.join(self._dir, "files"), exist_ok=True)
        self._log("session %s: mode %s, sample %s, process %s, passthrough %s"
                  % (info["id"], info["mode"], info["sha256"] or "none", info["process"] or "-",
                     ", ".join(info["passthrough"]) or "none"))
        try:
            if self.ops is None:
                self.ops = net_system.WindowsSystemOps()
            if self.index is None:
                self._find_adapter()
            if self.index is None:
                raise SystemOpsError(self._no_adapter())
            original = self._read_note()
            self._audit_original()
            self._proxy_original()
            self.ca = SessionCA(self.ops, state_path=self.ca_state_path)
            self.ca.install()
            self._log("session CA installed: %s" % self.ca.thumbprint)
            self.diverter = net_divert.GuestDiverter(self.ops, self.index, original=original,
                                                     on_saved=self._write_note)
            self.diverter.start()
            self._enable_audit()
            guest_ip = self.diverter.state()["address"]
            self._log("adapter %s static with %s, isolation rule %s written, DNS on %s"
                      % (self.index, guest_ip, net_divert.ISOLATION_RULE, self.diverter.dns_address))
            self.writer = net_pcap.CaptureWriter(os.path.join(self._dir, "capture.pcap"), guest_ip)
            self._build(info, guest_ip)
            if self.network is not None:
                # After GuestDiverter.start(): DNS is bound on its address only now (Ruling 114).
                self.net = self.network(self)
                self.net.start()
            # Last: the system proxy points at a listener that is there, and every way out of here puts it back.
            self._set_proxy()
        except BaseException as exc:
            try:
                self._log("start failed: %s" % _error_text(exc))
            except Exception:           # the take-back below must run whatever the log does
                pass
            cleanup = self._take_back()
            for failure in cleanup["failed"]:
                self._log("taking back after the failed start, %s failed: %s" % (failure["step"], failure["error"]))
            raise

    def _make_dir(self, info):
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(info["started"]))
        base = os.path.join(self.artifact_root, "%s_%s" % (stamp, info["sha256"][:12] or "nosample"))
        path, n = base, 1
        while os.path.exists(path):
            n += 1
            path = "%s-%d" % (base, n)
        os.makedirs(path)
        return path

    def _build(self, info, guest_ip):
        ctx = net_pcap.SessionContext(diverter=self.diverter, ca=self.ca, writer=self.writer, ops=self.ops,
                                      recorder=self._record, passthrough=info["passthrough"], mode=info["mode"],
                                      guest_ip=guest_ip, files_dir=os.path.join(self._dir, "files"))
        self.ctx = ctx
        dns = net_resolve.DnsServer(ctx)
        servers = {"dns": dns, "http": net_servers.HttpServer(ctx, dns=dns), "smtp": net_servers.SmtpServer(ctx),
                   "imap": net_servers.ImapServer(ctx), "pop3": net_servers.Pop3Server(ctx),
                   "ftp": net_servers.FtpServer(ctx, bind=self._bind_passive
                                                if self.listen or self.network is not None else None),
                   "doh": net_servers.DohServer(ctx, dns=dns), "websocket": net_servers.WebSocketServer(ctx, dns=dns),
                   "udp": net_catchall.UdpResponder(ctx)}
        servers["proxy"] = net_servers.ProxyServer(ctx, http=servers["http"])
        servers["proxy"].on_inner.append(self._opened_conn)
        self.servers = servers
        for name, ports in net_servers.SERVICE_PORTS.items():
            for port in ports:
                self.tcp_ports[port] = servers[name]
        for port in net_servers.PREBOUND_TCP:
            if port not in self.tcp_ports:
                self._catchall(port)
        for name, server in list(servers.items()):
            if hasattr(server, "begin_exchange"):
                ports = [p for p, s in self.tcp_ports.items() if s is server]
                self._track(server, ports[0] if ports else net_servers.PROXY_PORT if name == "proxy" else 80)
        self.ports = net_catchall.OnDemandPorts(prebound=net_servers.PREBOUND_TCP, bind=self._bind_on_demand,
                                                clock=self.clock)
        # No passthrough address is exempt (Ruling 153): nothing is forwarded in this phase, so a connection to one
        # was blocked like any other, and it is the attempt the operator allowlisted it to see.
        self.syn_watch = net_catchall.SynSentWatch(self.ops, self.ports, diverter=self.diverter, guest_ips=[guest_ip],
                                                   own_pids=[os.getpid()])
        own = net_session.own_processes(self.ops)
        if own["error"]:
            self._log("own services: %s" % own["error"])
        self.session = net_session.Session(ctx, clock=self.clock, sample=info["process"], own=own,
                                           name_for=self.diverter.name_for, own_hosts=self.own_hosts)
        self.attribution = net_session.Attribution(self.ops, own_pids=[os.getpid()], guest_ip=guest_ip,
                                                   reader=self.sysmon_reader, log=self._log)

    def _catchall(self, port):
        server = net_catchall.CatchAll(self.ctx, port=port, dns=self.servers["dns"])
        self.servers["catchall_%d" % port] = server
        self.tcp_ports[port] = server
        return server

    def _bind_on_demand(self, port):
        if port not in self.tcp_ports:
            self._track(self._catchall(port), port)
        if self.net is not None:
            return self.net.listen(port)
        return self.listen(port) if self.listen else True

    def _bind_passive(self, port):
        if self.net is not None:
            return self.net.listen_passive(port)
        return bool(self.listen and self.listen(port))

    def _track(self, server, port):
        """Every connection a server makes is known to the runner, so that the stop can close what is still open and
        the report can say why a connection was given up. ``begin_exchange`` with no addresses (a test that holds a
        connection open, Ruling 84) is a connection from the guest to the shared address on the server's port."""
        begin = server.begin_exchange

        def begin_exchange(local_addr=None, peer_addr=None, ts=None):
            if local_addr is None:
                local_addr = (self.diverter.shared, port)
            if peer_addr is None:
                peer_addr = (self.ctx.guest_ip, _DEFAULT_PEER_PORT)
            return self._opened_conn(begin(local_addr, peer_addr, ts))

        server.begin_exchange = begin_exchange
        for method in ("accept_data", "connect_data"):          # the FTP data connections
            original = getattr(server, method, None)
            if original is not None:
                setattr(server, method, self._tracking(original))

    def _tracking(self, make):
        def made(*args, **kw):
            return self._opened_conn(make(*args, **kw))
        return made

    def _opened_conn(self, conn):
        if conn is None:
            return None
        close = conn.close

        def closing():
            try:
                close()
            finally:
                with self._open_lock:
                    self._open.discard(conn)
                if conn.error and not getattr(conn, "_error_noted", False):
                    conn._error_noted = True
                    self._connection_error(conn)

        conn.close = closing
        with self._open_lock:
            self._open.add(conn)
            self._opened += 1
        # Called where the connection is made: in its own thread, right after the accept, never in the accept loop.
        if self.attribution is not None:
            self.attribution.ask(conn)
        return conn

    def _connection_error(self, conn):
        entry = {"local": "%s:%s" % (conn.local_ip, conn.local_port), "peer": "%s:%s" % (conn.peer_ip, conn.peer_port),
                 "name": conn.name or conn.sni or "", "ts": conn.ts, "error": conn.error}
        with self._open_lock:
            if len(self._conn_errors) < MAX_LISTED:
                self._conn_errors.append(entry)
            else:
                self._conn_errors_more += 1
        self._log("connection %s from %s given up: %s" % (entry["local"], entry["peer"], conn.error))

    def _record(self, event):
        with self._recorder_lock:
            if len(self.recorded) >= MAX_RECORDED_EVENTS:
                self._recorded_dropped += 1
                return
            self.recorded.append(event)

    # --- the note of the adapter's addressing -------------------------------------------------------------------------

    def _unreadable(self, why):
        return SystemOpsError(
            "the note of the adapter's addressing (%s) cannot be read: %s. A session that died may have left adapter "
            "%s static with DNS on 127.0.0.1: compare 'Get-NetIPInterface -InterfaceIndex %s' and "
            "'Get-DnsClientServerAddress -InterfaceIndex %s' with how the adapter should be (on DHCP: 'netsh "
            "interface ipv4 set address %s dhcp' and 'netsh interface ipv4 set dnsservers %s dhcp'), then delete the "
            "note. Nothing was changed." % (self.state_path, why, self.index, self.index, self.index, self.index,
                                            self.index))

    def _load_note(self):
        """The note as it is on disk, checked, or None when there is none. A file that cannot be read as a note is an
        error: read as "nothing", the next write would replace the only record of the lease the adapter had. So is a
        note that is a link, or in a folder that is one, or that someone other than SYSTEM or Administrators owns or
        may write, or that changed while it was checked (``net_system.read_note``): a planted one would have its
        addressing, its DNS, restored."""
        text = self._note_text()
        if text is None:
            return None
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise self._unreadable("%s: %s" % (exc.__class__.__name__, exc)) from exc
        if not isinstance(data, dict) or not isinstance(data.get("cleaned"), bool) \
                or not isinstance(data.get("index"), int):
            raise self._unreadable("it is not a note of an adapter's addressing")
        if data.get("audit") is not None and not _note_audit(data["audit"]) \
                or not isinstance(data.get("audit_restored", False), bool):
            raise self._unreadable("its audit setting is not one of Filtering Platform Connection (0 to 3)")
        if not isinstance(data.get("proxy_restored", True), bool):
            raise self._unreadable("its mark of the system proxy is not true or false")
        if data.get("proxy") is not None:
            try:
                net_system.checked_proxy_state(data["proxy"])
            except ValueError as exc:
                raise self._unreadable("its system proxy is not one the registry can be given back (%s)" % exc) \
                    from exc
        if data["cleaned"]:
            return data
        try:
            net_system._checked_state(data["index"], data.get("addressing"))
        except ValueError as exc:
            raise self._unreadable("its addressing is not one the adapter can be given back (%s)" % exc) from exc
        return data

    def _note_text(self):
        try:
            return net_system.read_note(self.ops, self.state_path)
        except net_system.UntrustedNote as exc:
            raise self._unreadable(_error_text(exc)) from exc
        except SystemOpsError as exc:
            raise self._unreadable("who owns and may write it cannot be read (%s)" % _error_text(exc)) from exc
        except (OSError, ValueError) as exc:
            raise self._unreadable("%s: %s" % (exc.__class__.__name__, exc)) from exc

    def _other_adapter(self, data, recovering=False):
        here = ("the default route is on adapter %s" if recovering else "this session is for adapter %s") % self.index
        return SystemOpsError(
            "the note %s says a session that died left adapter %s changed, and %s: give adapter %s back its "
            "addressing by hand (it is in the note), then delete the note. Nothing was changed."
            % (self.state_path, data["index"], here, data["index"]))

    def _read_note(self):
        """The original addressing a session that died recorded, or None. No file, or a file marked cleaned, is
        None; one that cannot be read is an error (``_load_note``)."""
        data = self._load_note()
        self._audit_left = _audit_left(data)
        self._proxy_left = _proxy_left(data)
        if data is None or data["cleaned"]:
            return None
        if data["index"] != self.index:
            raise self._other_adapter(data)
        self._log("the last session did not finish cleaning up: the adapter is given back what that session "
                  "recorded before it changed anything, not what it reads now")
        return data["addressing"]

    def _write_note(self, addressing):
        try:
            net_system.secure_note_dir(self.ops, self.state_path)
            _write_json(self.state_path, {"index": self.index, "addressing": addressing, "cleaned": False,
                                          "written": float(self.clock()), "session": self._info["id"],
                                          "audit": self._audit_note(),
                                          # nothing to put back until this session is about to change the setting
                                          # (or it holds the original of a session that died and did change it)
                                          "audit_restored": not self._audit["changed"],
                                          # the same for the system proxy (marked before it is set, _set_proxy)
                                          "proxy": self._proxy["original"],
                                          "proxy_restored": not self._proxy["changed"]})
        except (OSError, SystemOpsError) as exc:
            raise SystemOpsError("cannot write the note of the adapter's addressing (%s): %s: %s; nothing of the "
                                 "adapter was changed" % (self.state_path, exc.__class__.__name__, exc)) from exc
        net_system.note_written(self.ops, self.state_path)
        self._note_written = True
        self._saved_addressing = addressing

    def _clean_note(self):
        text = self._note_text()
        if text is None:
            return
        data = json.loads(text)
        data["cleaned"] = True
        _write_json(self.state_path, data)
        net_system.note_written(self.ops, self.state_path)

    # --- the audit of the Windows Filtering Platform (Ruling 188) ----------------------------------------------------

    def _audit_original(self):
        """The setting of Filtering Platform Connection before the session: the one a note of a session that died
        holds (what the machine reads now may be what that session switched on), else what it reads now. One that
        cannot be read is left as it is, and the report says so."""
        audit = self._audit
        if self._audit_left is not None:
            audit["original"] = self._audit_left
            audit["changed"] = True     # the session that died changed it: it is put back whatever this one does
            self._log("the audit setting of Filtering Platform Connection is the one the note of the last session "
                      "recorded (%d), not what it reads now" % self._audit_left)
            return
        try:
            audit["original"] = int(self.ops.audit_policy(net_system.WFP_CONNECTION_AUDIT))
        except Exception as exc:        # noqa: BLE001 - the session runs without the audit, and says so
            audit["error"] = "the audit setting could not be read: %s" % _error_text(exc)[:300]
            self._log(audit["error"])

    def _audit_note(self):
        original = self._audit["original"]
        return None if original is None else {"guid": net_system.WFP_CONNECTION_AUDIT, "value": original}

    def _enable_audit(self):
        """Failure auditing of Filtering Platform Connection on, success left as it was: only once the note holds the
        original, so that a stop, a failed start and the recovery can put it back."""
        audit = self._audit
        original = audit["original"]
        if original is None:
            return
        if not self._note_written:
            audit["error"] = "the note of the adapter was not written, so the audit setting was not changed"
            return
        audit["since"] = float(self.clock())
        if original & net_system.AUDIT_FAILURE:
            audit["enabled"] = True
            return
        try:
            self._mark_note_audit(False)    # from here on a recovery puts it back
        except Exception as exc:        # noqa: BLE001 - without the mark nothing could put it back: it is not changed
            audit["error"] = "the note could not be marked before the audit setting was changed: %s" % _error_text(exc)
            self._log(audit["error"])
            return
        audit["changed"] = True         # attempted: a set that failed half-way is put back all the same
        try:
            self.ops.set_audit_policy(net_system.WFP_CONNECTION_AUDIT, bool(original & net_system.AUDIT_SUCCESS),
                                      True)
        except Exception as exc:        # noqa: BLE001 - the isolation holds without it; the report says so
            audit["error"] = "failure auditing could not be switched on: %s" % _error_text(exc)[:300]
            self._log(audit["error"])
            return
        audit["enabled"] = True
        self._log("failure auditing of Filtering Platform Connection switched on (was %d)" % original)

    def _put_back_audit(self, value):
        self.ops.set_audit_policy(net_system.WFP_CONNECTION_AUDIT, bool(value & net_system.AUDIT_SUCCESS),
                                  bool(value & net_system.AUDIT_FAILURE))
        try:
            self._mark_note_audit(True)
        except Exception as exc:        # noqa: BLE001 - the setting is back; a recovery would only set it again
            self._log("the note could not be marked: the audit setting is back (%s)" % _error_text(exc))

    def _mark_note_audit(self, restored):
        self._mark_note("audit_restored", restored)

    def _mark_note(self, field, restored):
        text = self._note_text()
        if text is None:
            return
        data = json.loads(text)
        data[field] = bool(restored)
        _write_json(self.state_path, data)
        net_system.note_written(self.ops, self.state_path)

    # --- the system proxy (Ruling 178) ---------------------------------------------------------------------------

    def _proxy_original(self):
        """The system proxy's registry values before the session: those a note of a session that died holds (what
        the machine reads now may be that session's proxy), else what it reads now. Values that cannot be read are
        left as they are, and the report says so."""
        proxy = self._proxy
        if self._proxy_left is not None:
            proxy["original"] = self._proxy_left
            proxy["changed"] = True     # the session that died changed it: it is put back whatever this one does
            self._log("the system proxy is the one the note of the last session recorded, not what it reads now")
            return
        try:
            proxy["original"] = self.ops.read_proxy()
        except Exception as exc:        # noqa: BLE001 - the session runs without the proxy, and says so
            proxy["error"] = "the system proxy could not be read: %s" % _error_text(exc)[:300]
            self._log(proxy["error"])

    def _set_proxy(self):
        """WinINet (machine-wide) and WinHTTP pointed at the proxy listener, only once the note holds the original and
        says it is to be put back, so that a stop, a failed start and the recovery give it back; and only while the
        listener listens (a proxy nobody answers on would be every request of those programs refused)."""
        proxy = self._proxy
        if proxy["original"] is None:
            return
        if not self._note_written:
            proxy["error"] = "the note of the adapter was not written, so the system proxy was not changed"
            return
        if self.net is not None and not self.net.proxy_listening():
            proxy["error"] = "the proxy listener %s could not be bound" % net_system.PROXY_SERVER
            self._log(proxy["error"])
            return
        if not proxy["changed"]:
            try:
                self._mark_note("proxy_restored", False)        # from here on a recovery puts it back
            except Exception as exc:    # noqa: BLE001 - without the mark nothing could put it back: it is not changed
                proxy["error"] = "the note could not be marked before the system proxy was changed: %s" \
                    % _error_text(exc)
                self._log(proxy["error"])
                return
        proxy["changed"] = True         # attempted: a set that failed half-way is put back all the same
        try:
            self.ops.set_proxy(net_system.PROXY_SERVER, list(net_system.PROXY_BYPASS))
        except Exception as exc:        # noqa: BLE001 - DNS still leads every lookup here; the report says what not
            proxy["error"] = "it could not be set: %s" % _error_text(exc)[:300]
            self._log("the system proxy %s" % proxy["error"])
            return
        proxy["set"] = True
        self._log("system proxy (WinINet machine-wide and WinHTTP) set to %s, bypassing %s"
                  % (net_system.PROXY_SERVER, ";".join(net_system.PROXY_BYPASS)))

    def _put_back_proxy(self, original):
        self.ops.restore_proxy(original)
        try:
            self._mark_note("proxy_restored", True)
        except Exception as exc:        # noqa: BLE001 - the proxy is back; a recovery would only restore it again
            self._log("the note could not be marked: the system proxy is back (%s)" % _error_text(exc))

    def _proxy_section(self):
        proxy = self._proxy
        server = self.servers.get("proxy")
        return {"server": net_system.PROXY_SERVER, "bypass": list(net_system.PROXY_BYPASS),
                "read": proxy["original"] is not None, "changed": proxy["changed"], "set": proxy["set"],
                "error": proxy["error"], "listener": server.summary() if server is not None else None}

    def _read_wfp(self):
        """The 5157 events of the session's span, once at the stop (after the rule is gone: nothing more is blocked)."""
        audit = self._audit
        if not audit["enabled"] or audit["since"] is None:
            return None
        start = max(0.0, audit["since"] - 1.0)
        try:
            return self.ops.wfp_blocked(start, max(start, float(self.clock())), self.wfp_cap)
        except Exception as exc:        # noqa: BLE001 - the SYN-SENT rows are still there; the report says why
            audit["error"] = "the blocked connections could not be read: %s" % _error_text(exc)[:300]
            self._log(audit["error"])
            return None

    def _guest_broadcast(self):
        """The broadcast address of the adapter's own network (NetBIOS goes there), or None when it is not known."""
        try:
            primary = self.diverter._saved["addresses"][0]
            return str(ipaddress.ip_network("%s/%s" % (primary["address"], primary["mask"]), strict=False)
                       .broadcast_address)
        except (AttributeError, KeyError, IndexError, TypeError, ValueError):
            return None

    def _blocked(self, info, guest_ip):
        """The blocked attempts of both sources, merged (dest, port and pid), and what the report says of them."""
        addresses = _passthrough_addresses(info["passthrough"])
        state = self.diverter.state()
        attempts = self.diverter.blocked_attempts()
        overflow = state["blocked_overflow"]
        for attempt in attempts:
            attempt.update(source="syn-sent", sources=["syn-sent"], protocol="tcp")
        index = {(a["dest"], a["port"], a["pid"]): a for a in attempts}
        audit, wfp = self._audit, self._wfp
        records = (wfp or {}).get("records") or []
        read = (wfp or {}).get("read") or 0
        kept = local = 0
        own = os.getpid()
        broadcast = self._guest_broadcast()
        for record in records:
            try:
                dest = ipaddress.ip_address(record["dest_ip"])
            except (KeyError, ValueError):
                continue
            if record.get("direction") != "outbound" or dest.is_loopback or dest.is_unspecified \
                    or (dest.version == 4 and dest in _FAKE_INTERNET) or str(dest) == guest_ip \
                    or record.get("pid") == own:
                continue
            if dest.is_multicast or dest.is_link_local or str(dest) in ("255.255.255.255", broadcast):
                local += 1              # LLMNR, mDNS, SSDP, NetBIOS, DHCP: Windows' own, every session
                continue
            kept += 1
            pid = record.get("pid") or None
            key = (str(dest), record["dest_port"], pid)
            entry = index.get(key)
            if entry is None:
                if len(attempts) >= net_divert.MAX_BLOCKED:
                    overflow += 1
                    continue
                application = record.get("application") or ""
                entry = {"dest": str(dest), "port": record["dest_port"], "pid": pid,
                         "process": ntpath.basename(application) or None, "answered": False, "count": 0,
                         "first": record["ts"], "last": record["ts"], "source": "wfp-audit", "sources": [],
                         "protocol": _PROTOCOLS.get(record.get("protocol"), str(record.get("protocol")))}
                attempts.append(entry)
                index[key] = entry
            if "wfp-audit" not in entry["sources"]:
                entry["sources"].append("wfp-audit")
                if entry["source"] == "syn-sent":
                    entry["audit_count"] = 0
            if entry["source"] == "wfp-audit":
                entry["count"] += 1
            else:
                entry["audit_count"] = entry.get("audit_count", 0) + 1
            entry["first"] = min(entry["first"], record["ts"])
            entry["last"] = max(entry["last"], record["ts"])
        for attempt in attempts:
            attempt["passthrough"] = attempt["dest"] in addresses
            if attempt["passthrough"]:
                attempt["note"] = PASSTHROUGH_ADDRESS_NOTE
            attempt["origin"], attempt["origin_reason"] = self._origin_of_attempt(attempt)
        used = wfp is not None
        cut_at = self.wfp_cap if used and read >= self.wfp_cap else None
        incomplete = []
        if cut_at is not None:
            last = max([r.get("ts") or 0.0 for r in records] or [audit["since"] or 0.0])
            incomplete.append(WFP_AUDIT_CUT % (cut_at, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(last))))
        if used:
            note = BLOCKED_SOURCE_AUDIT if attempts else BLOCKED_NONE_AUDIT % time.strftime(
                "%Y-%m-%dT%H:%M:%S", time.gmtime(audit["since"] or 0.0))
            if cut_at is not None:
                note += " " + incomplete[0][0].upper() + incomplete[0][1:] + "."
            audit_note = "%d event(s) read, %d kept as attempts, local multicast/broadcast set aside: %d%s" % (
                read, kept, local, ", cut at the cap of %d" % cut_at if cut_at is not None else "")
        else:
            why = audit["error"] or "the audit was not switched on"
            note = (BLOCKED_SOURCE if attempts else BLOCKED_NONE) + WFP_AUDIT_UNUSED % why
            audit_note = why
        section = {"attempts": attempts, "overflow": overflow, "note": note, "polls": self._polls,
                   "local_set_aside": local,
                   "poll_errors": self._poll_errors,
                   "audit": {"subcategory": net_system.WFP_CONNECTION_AUDIT, "original": audit["original"],
                             "changed": audit["changed"], "enabled": audit["enabled"], "read": used,
                             "events": read, "kept": kept, "cut_at": cut_at, "cap": self.wfp_cap,
                             "error": audit["error"], "note": audit_note}}
        return section, incomplete

    # --- taking back, for the stop and for a start that failed ------------------------------------------------------

    def note_outbound_blocked(self, what, at=None):
        """Outbound was found blocked (``what`` says by what) while the session is under way: its report is incomplete
        (Ruling 206). The first one found is kept; True when this one was. Nothing without a session."""
        with self._lock:
            if self._phase not in (STARTING, RUNNING, STOPPING) or self._outbound_seen is not None or not what:
                return False
            when = float(self.clock()) if at is None else float(at)
            self._outbound_seen = {"what": str(what)[:300], "at": when,
                                   "found": "%d s into the session" % max(0, int(when - float((self._info or {})
                                                                                         .get("started", when))))}
        self._log("WARNING: outbound blocked during the session: %s" % str(what)[:300])
        return True

    def _check_outbound_at_stop(self):
        """At the stop, before anything is taken back: is outbound blocked now (Ruling 206)? A check that fails is no
        finding."""
        if self.outbound_blocked is None:
            return
        self._outbound_at_stop = None
        try:
            what = self.outbound_blocked()
        except Exception as exc:        # noqa: BLE001 - a read of the firewall must never stop the stop
            self._log("whether outbound is blocked could not be read at the stop: %s" % _error_text(exc)[:300])
            return
        self._outbound_at_stop = what
        if what and self.note_outbound_blocked(what):
            with self._lock:
                self._outbound_seen["found"] = "at the stop"

    def _dhcp_warning(self, addressing, index, known=_UNREAD):
        """The warning when the adapter is about to be given back to DHCP while outbound is blocked (Ruling 205 (3),
        measured 29.11.: the lease is not renewed and the VM ends on 169.254 without network), else None. The
        addressing is given back all the same; this only names it, loudly. A check that fails is no warning.
        ``known``: what the stop's one read said (``_check_outbound_at_stop``), so that it is not read twice."""
        if not isinstance(addressing, dict) or addressing.get("dhcp") is not True or self.outbound_blocked is None:
            return None
        if known is not _UNREAD:
            what = known
        else:
            try:
                what = self.outbound_blocked()
            except Exception as exc:    # noqa: BLE001 - a read of the firewall must never stop the take-back
                _say("[network] whether outbound is blocked could not be read before the adapter went back to DHCP: "
                     "%s" % _error_text(exc)[:300])
                return None
        if not what:
            return None
        warning = DHCP_BLOCKED % (index, str(what)[:300])
        _say("[network] WARNING: %s" % warning)
        return warning

    def _take_back(self):
        """Every step that gives the machine back, each whatever the others did (see the module)."""
        failed = []
        interrupt = []
        cleanup = {"connections_closed": 0, "capture_closed": self.writer is None, "addresses_left": 0,
                   "firewall_removed": True, "adapter_restored": True, "ca_removed": True, "note_cleaned": False,
                   "audit_restored": True, "proxy_restored": True, "threads_left": 0, "failed": failed,
                   "warnings": []}

        def attempt(step, action):
            try:
                action()
            except BaseException as exc:
                failed.append({"step": step, "error": _error_text(exc)[:500]})
                if not isinstance(exc, Exception):
                    interrupt.append(exc)

        def sockets():
            if self.net is not None:
                cleanup["threads_left"] = self.net.stop()["threads_left"]

        def close_connections():
            with self._open_lock:
                still = list(self._open)
            errors = []
            for conn in still:
                try:
                    conn.close()
                    cleanup["connections_closed"] += 1
                except BaseException as exc:      # the next connection is closed all the same
                    errors.append(exc)
            if errors:
                raise errors[0]

        def close_capture():
            if self.writer is not None:
                self.writer.close()
                cleanup["capture_closed"] = True

        def diverter():
            if self.diverter is not None:
                warning = self._dhcp_warning(self._saved_addressing, self.index, self._outbound_at_stop)
                if warning:
                    cleanup["warnings"].append(warning)
                    self._log("WARNING: %s" % warning)
                try:
                    self.diverter.stop()
                finally:
                    state = self.diverter.state()
                    left = len(state["remove_failed"])
                    cleanup["addresses_left"] = left if state["addresses_removed"] or left else None
                    cleanup["firewall_removed"] = state["rule_removed"]
                    cleanup["adapter_restored"] = state["restored"] or not state["adapter_changed"]

        def ca():
            if self.ca is not None:
                cleanup["ca_removed"] = False
                self.ca.remove()
                cleanup["ca_removed"] = True

        def audit():
            if self._audit["changed"]:
                cleanup["audit_restored"] = False
                self._put_back_audit(self._audit["original"])
                cleanup["audit_restored"] = True

        def proxy():
            if self._proxy["changed"]:
                cleanup["proxy_restored"] = False
                self._put_back_proxy(self._proxy["original"])
                cleanup["proxy_restored"] = True

        def note():
            if self._note_written and cleanup["adapter_restored"]:
                self._clean_note()
                cleanup["note_cleaned"] = True

        attempt("sockets", sockets)
        attempt("connections", close_connections)
        attempt("capture", close_capture)
        attempt("proxy", proxy)
        attempt("diverter", diverter)
        attempt("audit", audit)
        attempt("ca", ca)
        attempt("note", note)
        if interrupt:
            cleanup["interrupt"] = interrupt[0]
        return cleanup

    # --- the stop ---------------------------------------------------------------------------------------------------

    def _end_sample(self):
        """End the sample's processes before the isolation is taken back (Ruling 196, see the module); never raises.
        What it did is kept for ``_section``."""
        info = self._info
        since = float(info["started"]) - SAMPLE_SLACK_S
        own = set(self.session.traffic.own_pids)
        with self._lock:
            candidates = [dict(p) for p in self._sample_procs]
        candidates += [m for m in self.session.traffic.tree_members() if m["pid"] is not None]
        done = {"terminated": [], "not_running": [], "not_the_samples": [], "spared": [], "failed": []}
        seen = set()
        for member in candidates:
            pid, name = member["pid"], ntpath.basename(member["process"] or "")
            entry = {"pid": pid, "process": name, "why": member["why"]}
            if pid in seen:
                continue
            seen.add(pid)
            spared = None
            if pid in own:
                spared = "one of TDC's own processes"
            elif member["why"] == "injected":
                spared = "a process the sample injected into, not one it started"
            elif pid <= net_system.LAST_SYSTEM_PID:
                spared = "one of Windows' own processes"     # by its path otherwise: terminate_process decides
            elif not name:
                spared = "its program is not known"
            if spared is not None:
                done["spared"].append(dict(entry, reason=spared))
                continue
            try:
                out = self.ops.terminate_process(pid, name, since)
            except BaseException as exc:        # noqa: BLE001 - said loudly; the take-back runs all the same
                done["failed"].append(dict(entry, error=_error_text(exc)[:300]))
                self._log("the sample's pid %d (%s) could NOT be ended: %s" % (pid, name, _error_text(exc)[:300]))
                if not isinstance(exc, Exception):
                    raise
                continue
            outcome = out.get("outcome")
            if outcome == net_system.TERMINATED:
                done["terminated"].append(entry)
            elif outcome == net_system.NOT_RUNNING:
                done["not_running"].append(entry)
            else:
                done["not_the_samples"].append(dict(entry, found=out.get("image"), reason=outcome))
            self._log("the sample's pid %d (%s): %s" % (pid, name, outcome))
        left = []           # every member left running, each a reason the report is incomplete (Ruling 198)
        for item in done["spared"]:
            if item["pid"] not in own and item["pid"] > net_system.LAST_SYSTEM_PID:
                left.append((item, item["reason"]))
        for item in done["not_the_samples"]:
            what = (SAMPLE_WINDOWS_OWN % item.get("found") if item["reason"] == net_system.WINDOWS_OWN else
                    SAMPLE_OTHER % (item["reason"], item.get("found")))
            left.append((item, what))
        for item in done["failed"]:
            left.append((item, "it could not be ended: %s" % item["error"]))
        done["may_still_run"] = [SAMPLE_MAY_RUN % (item["pid"], item["process"] or "?", item["why"], what)
                                 for item, what in left]
        if done["failed"]:
            note = SAMPLE_NOT_ENDED % (len(done["failed"]), ", ".join("%d %s" % (f["pid"], f["process"])
                                                                        for f in done["failed"]))
        elif not seen:
            note = SAMPLE_NONE_KNOWN
        else:
            note = ("%d process(es) of the sample ended before the isolation was taken back, %d no longer running"
                    % (len(done["terminated"]), len(done["not_running"])))
        done["note"] = note
        self._sample_ended = done

    def _end(self, reason):
        info = self._info
        early = []
        try:
            self.session.stop(reason)
            with self._lock:
                asked = [c for c in self._controls if c["action"] == "stop"]
            self._log("stop: %s%s" % (reason, ", asked from %s%s" % (asked[-1]["source"], " (inside the guest)"
                                                                      if asked[-1]["guest"] else "") if asked else ""))
            try:
                self._find_tree()
            except Exception as exc:    # noqa: BLE001 - not the provider's (that is caught inside): the stop goes on
                early.append({"step": "tree", "error": _error_text(exc)[:500]})
                self._log("the sample's tree could not be taken: %s" % _error_text(exc)[:500])
            if info.get("process") or info.get("sha256") or self._sample_procs:
                try:
                    self._end_sample()  # a session without a sample (a baseline's) has nothing to end
                except Exception as exc:    # noqa: BLE001 - the take-back and a report still come
                    early.append({"step": "sample", "error": _error_text(exc)[:500]})
                    self._log("ending the sample's processes failed: %s" % _error_text(exc)[:500])
        finally:
            try:
                self._check_outbound_at_stop()      # before the take-back, which gives outbound back (Ruling 206)
            finally:
                # whatever the steps before did, the machine is given back (final review M4)
                cleanup = self._take_back()
        interrupt = cleanup.pop("interrupt", None)
        failed = cleanup["failed"]
        if self._sample_ended is not None and self._sample_ended["failed"]:
            failed.insert(0, {"step": "sample", "error": self._sample_ended["note"][:500]})
        failed[:0] = early
        self._wfp = self._read_wfp()

        def attempt(step, action):
            try:
                return action()
            except BaseException as exc:
                failed.append({"step": step, "error": _error_text(exc)[:500]})
                if not isinstance(exc, Exception):
                    nonlocal interrupt
                    interrupt = interrupt or exc
                return None

        isolation = self.diverter.state()["isolation"]
        if isolation.get("lost"):
            self.session.note_isolation_lost(float(self.clock()), ISOLATION_GONE)
        guest_ip = self.ctx.guest_ip
        report = attempt("analysis", self._analyze)
        if report is None:
            report = self._failed_report(failed[-1]["error"])
        report["id"] = uuid.uuid4().hex
        report["filename"] = "capture.pcap"
        report["sample_sha256"] = info["sha256"] or None
        report["iocs"] = [i for i in report.get("iocs") or []
                          if not (i.get("type") == "ip" and i.get("value") == guest_ip)]
        report["session"] = self._section(info, reason, cleanup, isolation)
        report["iocs"] = merge_blocked_iocs(report["iocs"], blocked_iocs(report["session"]["blocked"]["attempts"]))
        traffic = self.session.summarise(report.get("events") or [], classify_missing=False)
        traffic.pop("events")
        report["session"]["traffic"] = traffic
        report["session"]["incomplete"].extend(net_session.traffic_incomplete(traffic))
        report["note"] = "%s; %s" % (report["note"], traffic["note"]) if report.get("note") else traffic["note"]
        if cleanup["warnings"]:
            report["note"] = "; ".join([report["note"]] + cleanup["warnings"]) if report.get("note") \
                else "; ".join(cleanup["warnings"])
        report["incomplete"] = memory_evidence.network_incomplete(report)
        self._log_summary(report["session"])
        attempt("artifacts", lambda: self._write_artifacts(report))
        if self.store is not None:
            attempt("store", lambda: self.store(report))
        attempt("prune", self._prune)
        for failure in failed:
            self._log("%s failed: %s" % (failure["step"], failure["error"]))
        self._log("report %s; %s" % (report["id"], "every step went through" if not failed else
                                     "failed: " + ", ".join(f["step"] for f in failed)))
        out = {"id": info["id"], "report_id": report["id"], "dir": self._dir, "report": report, "reason": reason,
               "cleanup": cleanup}
        if interrupt is not None:
            raise interrupt
        return out

    def _analyze(self):
        with self._recorder_lock:
            recorded = list(self.recorded)
        return net_analyze.analyze_pcap(os.path.join(self._dir, "capture.pcap"), rules=self.rules,
                                        baseline=self.baseline, process=self._info["process"], mode=ANALYSIS_MODE,
                                        extra_events=recorded, attribute=self.attribution.apply,
                                        classify=self.session.classify_events,
                                        resolvers=(self.diverter.dns_address,) if self.diverter is not None else None)

    def _find_tree(self):
        """The sample's process tree, asked for once at the stop, before the isolation is taken back (its processes
        are ended then, ``_end_sample``): the processes it started and injected into have run by now. A provider that fails leaves the sample known by its name, and the log and the report say why."""
        info = self._info
        if self.tree_provider is None:
            self.session.set_tree(None)
            return
        try:
            tree = self.tree_provider(info["process"], info["sha256"], info["started"], float(self.clock()),
                                      agent_pids=net_session.agent_pids(self.session.traffic.own))
        except Exception as exc:        # noqa: BLE001 - Sysmon, the alert store: a reader that may fail in many ways
            error = "the sample's process tree could not be read: %s" % _error_text(exc)
            self._log(error)
            self.session.set_tree(None, error=error)
            return
        self.session.set_tree(tree)

    def _failed_report(self, error):
        return {"events": [], "event_summary": {}, "behavior": [], "rule_hits": [], "evidence_findings": [],
                "iocs": [], "files": [], "observed": False, "note": "the capture could not be analyzed",
                "truncated": False, "format": None, "mode": ANALYSIS_MODE, "process": self._info["process"],
                "errors": ["analysis: %s" % error]}

    def _section(self, info, reason, cleanup, isolation):
        """What the report says of the session that the capture cannot (see the module)."""
        writer = self.writer
        state = self.diverter.state()
        dns = self.servers["dns"].summary()
        incomplete = list(self.session.incomplete())
        capture = {k: getattr(writer, k) for k in ("packets", "flows", "exchanges", "datagrams", "payload_bytes",
                                                    "truncated", "dropped", "error")}
        if capture["truncated"]:
            incomplete.append("%d payload(s) were truncated in the capture" % capture["truncated"])
        if capture["dropped"]:
            incomplete.append("the capture dropped %d write(s)" % capture["dropped"])
        if capture["error"]:
            incomplete.append("the capture file failed: %s" % capture["error"])
        with self._recorder_lock:
            recorder = {"events": len(self.recorded), "dropped": self._recorded_dropped, "cap": MAX_RECORDED_EVENTS}
        if recorder["dropped"]:
            incomplete.append("the recorder dropped %d decrypted event(s) past its cap of %d"
                              % (recorder["dropped"], recorder["cap"]))
        addresses = _passthrough_addresses(info["passthrough"])
        blocked, blocked_incomplete = self._blocked(info, state["address"])
        incomplete.extend(blocked_incomplete)
        with self._open_lock:
            errors = [dict(e) for e in self._conn_errors]
            errors_count = len(errors) + self._conn_errors_more
            opened = self._opened
        passthrough = {"configured": list(info["passthrough"]), "declined": list(dns["passthrough"]),
                       "note": PASSTHROUGH_NOTE if info["mode"] == "isolated+passthrough" else None,
                       "addresses": sorted(addresses), "address_note": PASSTHROUGH_ADDRESS_NOTE if addresses else None}
        network = self.net.summary() if self.net is not None else None
        if network is not None:
            incomplete.extend(network["incomplete"])
        proxy = self._proxy_section()
        if not proxy["set"]:
            incomplete.append(PROXY_NOT_SET % (proxy["error"] or "it was not set"))
        sample = self._sample_ended
        if sample is not None:
            incomplete.extend(sample["may_still_run"])
        with self._lock:
            controls = [dict(c) for c in self._controls]
        incomplete.extend(guest_controls(controls))
        with self._lock:
            outbound = dict(self._outbound_seen) if self._outbound_seen else None
        if outbound is not None:
            incomplete.append(OUTBOUND_BLOCKED % (outbound["what"], outbound["found"]))
        lifetime = self.session.state()
        return {
            "id": info["id"], "mode": info["mode"], "process": info["process"], "sha256": info["sha256"],
            "dir": self._dir, "started": info["started"], "stopped": float(self.clock()), "end_reason": reason,
            "lifetime": lifetime, "extensions": lifetime["log"], "incomplete": incomplete,
            "capture": capture, "recorder": recorder, "dns": dns, "passthrough": passthrough,
            "addressing": {"address": state["address"], "names": len(state["names"]), "shared": state["shared"],
                           "shared_names": state["shared_names"], "shared_reason": state["shared_reason"],
                           "unaddressed": [{"name": n, "reason": state["unaddressed_reason"]}
                                           for n in state["unaddressed_names"]]},
            "connections": {"opened": opened, "errors": errors_count, "error_list": errors},
            "blocked": blocked,
            # the WFP audit sees IPv6 too: the gap is the SYN-SENT rows' alone
            "gaps": ([] if blocked["audit"]["read"] else [IPV6_GAP]) + [net_catchall.UDP_GAP]
                    + (network["gaps"] if network is not None else []),
            "isolation": isolation,
            "proxy": proxy,
            "ports": self.ports.summary(), "udp": self.servers["udp"].summary(),
            "catchall": [s.profile() for name, s in sorted(self.servers.items())
                         if name.startswith("catchall_") and s.profile()["connections"]],
            "uploads": net_mail.uploads(self.ctx),
            "attribution": self.attribution.summary(),
            "network": network,
            "sample_processes": sample,
            "controls": controls,
            "outbound_blocked": outbound,
            "cleanup": cleanup,
        }

    def _origin_of_attempt(self, attempt):
        """Whose a blocked attempt is, as an event of its process would be (``net_session.Traffic``): the origin and
        why. A classification that fails leaves it unclassified (None), which is scored, as in the analysis."""
        probe = {"type": "conn_failed", "dest": attempt["dest"], "port": attempt["port"], "pid": attempt["pid"],
                 "process": attempt["process"] or ""}
        try:
            self.session.classify_events([probe], lambda event: None)
        except Exception as exc:        # noqa: BLE001 - the tree is the provider's; a failure must not lose the attempt
            return None, "not classified: %s" % _error_text(exc)[:200]
        return probe["origin"], probe["origin_reason"]

    def _log_summary(self, section):
        capture = section["capture"]
        self._log("capture: %d packet(s), %d flow(s), %d payload(s) truncated, %d call(s) dropped%s"
                  % (capture["packets"], capture["flows"], capture["truncated"], capture["dropped"],
                     ", the file failed: %s" % capture["error"] if capture["error"] else ""))
        recorder = section["recorder"]
        self._log("recorder: %d event(s) kept, %d recorder event(s) dropped (cap %d)"
                  % (recorder["events"], recorder["dropped"], recorder["cap"]))
        self._log("connections: %d opened, %d given up with an error"
                  % (section["connections"]["opened"], section["connections"]["errors"]))
        attribution = section["attribution"]
        table, sysmon, outcome = attribution["table"], attribution["sysmon"], attribution["connections"]
        self._log("owners: table asked %d time(s): %d observed, %d without a row, %d this program's own pid, %d "
                  "failed; Sysmon %s; connections %d observed, %d correlated, %d ambiguous, %d without an owner"
                  % (table["asked"], table["observed"], table["no_row"], table["own_pid"], table["failed"],
                     sysmon["error"] or ("%d record(s) read" % sysmon["records"] if sysmon["read"] else
                                         sysmon.get("not_read") or "not read"),
                     outcome["observed"], outcome["correlated"], outcome["ambiguous"], outcome["none"]))
        traffic = section.get("traffic")
        if traffic is not None:
            self._log("traffic: %s; tree of %d process(es)%s"
                      % (traffic["note"], len(traffic["tree"]["members"]),
                         ", %s" % traffic["tree"]["note"] if traffic["tree"]["note"] else ""))
        for entry in section["extensions"]:
            self._log("extension: %s +%g s, deadline %s%s%s"
                      % (entry["reason"], entry["seconds"], entry["deadline"], ", capped" if entry["capped"] else "",
                         ", by the operator" if entry["operator"] else ""))
        for reason in section["incomplete"]:
            self._log("incomplete: %s" % reason)
        cleanup = section["cleanup"]
        self._log("taken back: CA %s, firewall rule %s, adapter %s, addresses left %s, system proxy %s"
                  % ("removed" if cleanup["ca_removed"] else "NOT removed",
                     "removed" if cleanup["firewall_removed"] else "NOT removed",
                     "restored" if cleanup["adapter_restored"] else "NOT restored", cleanup["addresses_left"],
                     "restored" if cleanup["proxy_restored"] else "NOT restored"))

    def _write_artifacts(self, report):
        with open(os.path.join(self._dir, "events.json"), "w", encoding="utf-8") as f:
            json.dump(report.get("events") or [], f, default=str)
        with open(os.path.join(self._dir, "report.json"), "w", encoding="utf-8") as f:
            json.dump(report, f, default=str)

    def _discard_empty_folder(self):
        """After a failed start: remove the folder of the start when it holds nothing but ``session.log`` and an empty
        ``files`` folder, and say its log lines in the web UI's log (stdout) first, so that the reason is not lost
        with it; ``last_start_error`` carries it as well. A folder that holds anything else (a capture that was begun)
        stays, and ``_prune`` never counts it. Returns True when the folder was kept (or never existed to remove)."""
        directory = self._dir
        if directory is None or not os.path.isdir(directory):
            return directory is not None
        try:
            names = os.listdir(directory)
            files = os.path.join(directory, "files")
            if not set(names) <= {"session.log", "files"} or (os.path.isdir(files) and os.listdir(files)):
                return True
            lines = []
            log = os.path.join(directory, "session.log")
            if os.path.isfile(log):
                with open(log, encoding="utf-8", errors="replace") as f:
                    lines = f.read().splitlines()
            for line in lines:
                _say("[network] session start failed: " + line)
            shutil.rmtree(directory)
        except (OSError, ValueError):
            return True
        return False

    def _prune(self):
        """Keep the newest ``keep`` session folders (the pattern of ``_exit_capture_prune``). Only a folder that holds
        a ``report.json`` is a finished session's and is counted or deleted: one without it may be a session under
        way, or a failed start that kept what it had begun. The current one and anything that is not a session folder
        are never touched."""
        if not os.path.isdir(self.artifact_root):
            return
        folders = [os.path.join(self.artifact_root, f) for f in os.listdir(self.artifact_root) if _FOLDER.fullmatch(f)]
        folders = sorted((f for f in folders if os.path.isdir(f) and f != self._dir
                          and os.path.isfile(os.path.join(f, "report.json"))),
                         key=os.path.getmtime, reverse=True)
        for old in folders[max(0, self.keep - 1):]:
            shutil.rmtree(old, ignore_errors=True)

    # --- session.log -------------------------------------------------------------------------------------------------

    def _logger(self):
        """``log(text)`` into this session's ``session.log``, for a thread that might outlive it: it never writes into
        the next session's."""
        directory = self._dir
        return lambda text: self._log(text, directory)

    def _log(self, text, directory=None):
        """One line of ``session.log``, appended at once: what a session that dies leaves is what it logged so far."""
        directory = directory or self._dir
        if directory is None:
            return
        line = "%s %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.clock())),
                            str(text).replace("\r", " ").replace("\n", " "))
        with self._log_lock:
            try:
                with open(os.path.join(directory, "session.log"), "a", encoding="utf-8", errors="replace") as f:
                    f.write(line)
            except (OSError, ValueError):
                pass                    # a log that cannot be written must not stop a cleanup
