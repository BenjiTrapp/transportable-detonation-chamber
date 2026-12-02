#!/usr/bin/env python3
"""The measurement of one recording on the VM: the four numbers the design left open.

Run on the host after `make deploy` (this script deploys nothing). Python 3.9, pywinrm and the guest as
scripts/smoke-phase2.py reaches it - this script imports that one and uses its ``Guest``, ``WebUI``, ``build_probe``
and ``state`` rather than inventing a second way into the VM.

  python3 scripts/measure-recording.py                      # every phase, against 192.168.64.4
  python3 scripts/measure-recording.py --only comp          # one phase (comp, limit, record)
  python3 scripts/measure-recording.py --seconds 60         # how long the recording runs (default 60)

The phases, each a line per reading, the whole run as JSON in the run folder (default
.superpowers/measure/recording/<UTC time>/, git-ignored):

  a. **preflight**: PktMon.exe, `pktmon list --all`, `pktmon help start`, no capture under way, the recorder and the
     session idle, and the guest's state before anything ran;
  b. **comp**: whether `--comp nics` sees a packet whose two ends are both this machine's own address, and whether
     `--comp all` does - raw pktmon, one capture per selector, with a local conversation and an off-machine one in
     each, and `pktmon start` / `stop` timed on the guest. This is Measurement 3 of the design: the fake internet
     puts its servers on this machine's own addresses, so a selector that does not see that traffic leaves Goal 6
     without a capture to cross-check against. Both real `pktmon status` outputs are taken here, as the web UI's
     own runner hands them over (`firewall_rules.run_powershell`), one while a capture runs and one while none does;
  c. **limit**: what `--file-size` really does at the limit. pktmon's own help says the default log mode is
     *circular*, and circular overwrites the oldest events - so a capture is filled past a 1 MB limit with a marked
     datagram at its very beginning, and the marker is looked for afterwards. The answer decides what SIZE_MB buys;
  d. **record**: the recording through the red button, with load on the wire - the Phase 2 probe submitted in
     `isolated` while it runs, and two UDP datagrams the session's own report says it cannot see (`net_catchall.
     UDP_GAP`, `net_listen.UDP_ADDRESS_NOTE`). Measured: the bytes of the `.etl` and of `adapter.pcapng` per
     minute, the conversion's ratio, what the start and the stop cost (the stop's phases told apart by polling
     GET while it runs: the capture's stop, the `.etl`'s measurement, the conversion, the cuts and the reports),
     whether the adapter capture holds the conversations of the session's own generated `capture.pcap`, and
     whether the two marked datagrams are in it;
  e. **clean**: the guest after the run - no 198.18 address, no isolation rule, no session CA, the adapter back on
     DHCP, no capture running.

Nothing here claims a number it did not read. A phase that fails leaves its reason in the JSON and the summary
says NOT MEASURED, because a provisional number honestly labelled is a correct state of the code and a guessed one
is not.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import sys
import threading
import time
import traceback
import urllib.request
import uuid

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_OUT = os.path.join(REPO, ".superpowers", "measure", "recording")

WEBUI_PORT = 9000
GUEST_DIR = r"C:\ProgramData\TDC-measure"      # this script's own files on the guest; removed at the end
LOCAL_PORT = 49999                             # a UDP port nothing on the guest binds
NON_DNS_UDP_PORT = 69                          # a UDP port the fake internet does bind (net_servers.PREBOUND_UDP)
POLL_S = 0.25                                  # the stop's phases are told apart by polling GET this often
RECORD_SECONDS = 60                            # a measured minute
SESSION_BOUND_S = 240                          # as scripts/smoke-phase2.py: then the operator route stops it
LIMIT_MB = 4                                   # the --file-size of the limit phase: full in seconds on a busy wire
LIMIT_MARKS = 20                               # one marked datagram a second, each with its own token
PULL_CAP_MB = 24                               # the largest capture fetched to the run folder (one call a megabyte)
LOAD_THREADS = 4                               # threads of this host loading the wire during the limit phase
MARKER = "TDCMEASURE"


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, os.path.join(REPO, "scripts", filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


smoke = load("smoke_phase2", "smoke-phase2.py")
ps_quote = smoke.ps_quote


# --- what runs in the guest -----------------------------------------------------------------------------------------

# `pktmon status` as the web UI itself reads it: the same runner (firewall_rules.run_powershell, which decodes the
# console as UTF-8 with errors="replace"), so that the strings the tests pin are the strings net_system parses and
# not what WinRM happened to hand back. Run with the web UI's own interpreter: the bare C:\Python312 has no yaml.
STATUS_PY = r'''
import json, sys
sys.path.insert(0, r"C:\DetonationChamberUI")
import firewall_rules, net_system
rc, out, err = firewall_rules.run_powershell([net_system.PKTMON, "status"])
print(json.dumps({"rc": rc, "out": out, "err": err,
                  "reads_as_running": bool(net_system._CAPTURE_NOT_RUNNING.search(out + "\n" + err)) is False}))
'''

WEBUI_PYTHON = r"C:\DetonationChamberUI\venv\Scripts\python.exe"
WEBUI_DIR = r"C:\DetonationChamberUI"
STATUS_SCRIPT = GUEST_DIR + r"\pktmon_status.py"
CHILD_SCRIPT = GUEST_DIR + r"\read_capture.py"


def pktmon(*args):
    """One pktmon command on the guest, timed on the guest: the elapsed milliseconds and the exit code with it."""
    quoted = " ".join(ps_quote(a) for a in args)
    return ("$sw=[Diagnostics.Stopwatch]::StartNew();"
            "$o=& \"$env:SystemRoot\\system32\\PktMon.exe\" %s 2>&1 | Out-String;"
            "$rc=$LASTEXITCODE;$sw.Stop();"
            "Write-Output ('MS=' + $sw.Elapsed.TotalMilliseconds);Write-Output ('RC=' + $rc);"
            "Write-Output '--- output ---';Write-Output $o" % quoted)


def parse_timed(out):
    """``(milliseconds, exit code, output)`` of what ``pktmon()`` printed."""
    ms, rc, lines, seen = None, None, [], False
    for line in (out or "").splitlines():
        if seen:
            lines.append(line)
        elif line.startswith("MS="):
            ms = float(line[3:])
        elif line.startswith("RC="):
            rc = int(line[3:] or 0)
        elif line.startswith("--- output ---"):
            seen = True
    return ms, rc, "\n".join(lines).strip()


_PKTMON_LIMIT = re.compile(r":\s*([0-9]{1,9})\s*MB")


def pktmon_limit(start_output):
    """The file limit **pktmon says it took**, in MB, from what its ``start`` printed ("Max. Dateigroesse: 512 MB"),
    or None when the line is not there. Asked rather than assumed: measured on the VM, ``--file-size 0`` is not
    refused but silently taken as the default 512, so the number a phase was given is not always the number in
    force. (``net_system._capture_size`` refuses 0 before it can reach pktmon, so the web UI never sends one.)"""
    for line in (start_output or "").splitlines():
        if "MB" not in line:
            continue
        found = _PKTMON_LIMIT.search(line)
        if found:
            return int(found.group(1))
    return None


def udp_ps(targets, text):
    """PowerShell that sends one UDP datagram per ``(address, port)`` of ``targets``, each carrying ``text`` and the
    address it was sent to, so that a capture says for itself which datagram it holds. The endpoint is built from a
    parsed IPAddress rather than a host name: one datagram per target and no lookup of its own in the capture."""
    lines = ["$c = New-Object System.Net.Sockets.UdpClient", "$sent = @()"]
    for address, port in targets:
        payload = "%s %s-%d " % (text, address.replace(".", "_"), port) + "x" * 64
        lines.append("try { $b = [Text.Encoding]::ASCII.GetBytes(%s); "
                     "$e = New-Object System.Net.IPEndPoint ([System.Net.IPAddress]::Parse(%s)), %d; "
                     "[void]$c.Send($b, $b.Length, $e); $sent += %s } catch { $sent += ('FAILED ' + %s + ': ' "
                     "+ $_.Exception.Message) }"
                     % (ps_quote(payload), ps_quote(address), port, ps_quote("%s:%d" % (address, port)),
                        ps_quote("%s:%d" % (address, port))))
    lines += ["$c.Close()", "$sent -join ' | '"]
    return ";".join(lines)


def marks(what):
    """The four marked things one capture is asked about, each a token that is on the wire in plain text.

    ``local_http`` is in the request line of a request to the machine's **own** address (the case the fake internet
    puts its servers in: both ends of the conversation are this machine); ``local_udp`` is the payload of a
    datagram to the same address on a port nothing binds. ``off_dns`` is the name of a lookup, which leaves the
    machine, and ``off_udp`` the payload of a datagram to an address off the machine - the control: a selector that
    does not hold *those* captures nothing at all, so the two local readings would say nothing.

    ``off_udp`` is also how often a capture holds the same packet: one datagram was sent, so the number of frames
    it is in is the number of components that logged it.
    """
    tag = uuid.uuid4().hex[:8]
    return {"local_http": "%s-%s-LOCALHTTP-%s" % (MARKER, what, tag),
            "local_udp": "%s-%s-LOCALUDP-%s" % (MARKER, what, tag),
            "off_dns": "%s-%s-offdns-%s" % (MARKER.lower(), what.lower(), tag),
            "off_udp": "%s-%s-OFFUDP-%s" % (MARKER, what, tag)}


def marked_traffic_ps(token, vm_ip, port, gateway):
    """PowerShell that puts each of ``marks()``' four tokens on the wire once."""
    return ";".join([
        "$out = @()",
        "try { $r = Invoke-WebRequest -Uri %s -UseBasicParsing -TimeoutSec 20; "
        "$out += ('local_http ' + [int]$r.StatusCode) } catch { $out += ('local_http FAILED ' + "
        "$_.Exception.Message) }"
        % ps_quote("http://%s:%d/api/network/recording?m=%s" % (vm_ip, port, token["local_http"])),
        "try { $null = Resolve-DnsName -Name %s -Type A -DnsOnly -ErrorAction Stop; $out += 'off_dns answered' } "
        "catch { $out += ('off_dns ' + $_.Exception.Message) }"
        % ps_quote("%s.example" % token["off_dns"]),
        "$out += ('local_udp ' + (%s))" % _udp_expression(token["local_udp"], vm_ip, LOCAL_PORT),
        "$out += ('off_udp ' + (%s))" % _udp_expression(token["off_udp"], gateway, LOCAL_PORT),
        "$out -join ' | '",
    ])


def _udp_expression(text, address, port):
    payload = "%s " % text + "x" * 64
    return ("$(try { $c = New-Object System.Net.Sockets.UdpClient; "
            "$b = [Text.Encoding]::ASCII.GetBytes(%s); "
            "$e = New-Object System.Net.IPEndPoint ([System.Net.IPAddress]::Parse(%s)), %d; "
            "$n = $c.Send($b, $b.Length, $e); $c.Close(); ('sent ' + $n) } "
            "catch { 'FAILED ' + $_.Exception.Message })" % (ps_quote(payload), ps_quote(address), port))



# --- what the host reads of a capture -------------------------------------------------------------------------------

# The conversations and the raw bytes of one capture, read in an interpreter that has dpkt - this one when it can
# import it, else webui/.venv, the way scripts/smoke-phase2.py analyses capture.pcap.
#
# It reads the file twice, and the two readings are not the same question. ``net_flows.read_pcap`` is **what the web
# UI itself makes of the file**: its flows are the conversations a report of this capture would name. The second
# pass is **what is really in the file**, and it exists because `pktmon etl2pcap` writes one interface description
# of LINKTYPE_ETHERNET (1) and then puts frames without an Ethernet header into it - the packets a component above
# the network card logged, where the header has not been added yet. ``net_flows`` reads every frame of a LINKTYPE 1
# file as Ethernet, so those frames are parsed 14 bytes out of place and the conversation in them is in no flow.
# Telling a bare IPv4 packet from an Ethernet frame: an IPv4 header begins 4 in the high nibble with a header
# length of at least 5, where an Ethernet frame begins with the first octet of a destination MAC (0x45 there would
# be a multicast address). The count of each is a reading of its own, because it says how much of a capture the web
# UI's reader can use.
CAPTURE_CHILD = r'''
import collections, json, re, socket, sys
sys.path.insert(0, sys.argv[1])
import dpkt, net_flows
path, mode, markers = sys.argv[2], sys.argv[3], [m.encode() for m in sys.argv[4:]]
flows = []
fmt, note = "", ""
if mode == "flows":
    result = net_flows.read_pcap(path)
    fmt, note = result.format, result.note
    flows = [{"proto": f.proto, "src": f.src, "sport": f.sport, "dst": f.dst, "dport": f.dport,
              "client_packets": f.client_packets, "server_packets": f.server_packets,
              "client_bytes": f.client_bytes, "server_bytes": f.server_bytes,
              "first_ts": f.first_ts, "last_ts": f.last_ts, "answered": f.answered} for f in result.flows]
kinds, pairs, found = collections.Counter(), collections.Counter(), collections.Counter()
pair_bytes, requests, agents = collections.Counter(), collections.Counter(), collections.Counter()
request_line = re.compile(rb"(GET|POST|PUT|HEAD|DELETE) ([!-~]{1,100}) HTTP/1\.[01]")
user_agent = re.compile(rb"User-Agent: ([ -~]{1,70})")
first_ts, last_ts, bytes_seen = None, None, 0
raw, records = net_flows.read_packets(path)
for ts, frame, linktype in records:
    if frame is None:
        kinds["unusable"] += 1
        continue
    bytes_seen += len(frame)
    if first_ts is None or ts < first_ts:
        first_ts = ts
    if last_ts is None or ts > last_ts:
        last_ts = ts
    for m in markers:
        if m in frame:
            found[m.decode()] += 1
    for m in request_line.finditer(frame):
        requests[(m.group(1) + b" " + m.group(2)).decode("ascii", "replace")] += 1
    for m in user_agent.finditer(frame):
        agents[m.group(1).decode("ascii", "replace")] += 1
    bare = len(frame) >= 20 and (frame[0] >> 4) == 4 and (frame[0] & 0x0F) >= 5
    kinds["bare_ip" if bare else "framed"] += 1
    try:
        inner = dpkt.ip.IP(frame) if bare else dpkt.ethernet.Ethernet(frame).data
    except Exception:
        kinds["undecodable"] += 1
        continue
    if not isinstance(inner, dpkt.ip.IP):
        kinds["not_ipv4"] += 1
        continue
    ends = (socket.inet_ntoa(inner.src), socket.inet_ntoa(inner.dst))
    pairs[ends] += 1
    pair_bytes[ends] += len(frame)
print(json.dumps({"ran": True, "mode": mode, "format": fmt or raw.format, "flow_count": len(flows), "flows": flows,
                  "packet_count": raw.packet_count, "frame_bytes": bytes_seen, "kinds": dict(kinds),
                  "truncated": raw.truncated, "note": raw.note or note, "markers": dict(found),
                  "first_ts": first_ts, "last_ts": last_ts,
                  "local_pair_packets": sum(n for (s, d), n in pairs.items() if s == d),
                  "local_pairs": dict(("%s->%s" % k, v) for k, v in pairs.items() if k[0] == k[1]),
                  "pairs": dict(("%s->%s" % k, v) for k, v in pairs.most_common(20)),
                  "pair_bytes": dict(("%s->%s" % k, v) for k, v in pair_bytes.most_common(20)),
                  "requests": dict(requests.most_common(20)), "agents": dict(agents.most_common(8))},
                 default=str))
'''


class Load:
    """Load on the wire from this host while a capture runs: ``GET /`` of the web UI again and again, in a few
    threads, which is traffic over the very adapter being recorded and the one load this script can make for
    certain (a datagram the guest sends to a port nothing listens on reached the capture only now and then, and a
    lookup is answered from the guest's own cache as often as not). Stopped by ``close()``; what it did is
    ``requests`` and ``bytes``."""

    def __init__(self, base, threads=4):
        self.base = base
        self.threads = int(threads)
        self.requests, self.bytes, self.errors = 0, 0, 0
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._workers = []

    def _work(self):
        while not self._stop.is_set():
            try:
                with urllib.request.urlopen(self.base + "/", timeout=20) as answer:
                    got = len(answer.read())
                with self._lock:
                    self.requests, self.bytes = self.requests + 1, self.bytes + got
            except Exception:                   # noqa: BLE001 - the load is load; a failed request is counted
                with self._lock:
                    self.errors += 1

    def open(self):
        for _ in range(self.threads):
            worker = threading.Thread(target=self._work, name="measure-load", daemon=True)
            worker.start()
            self._workers.append(worker)
        return self

    def close(self):
        self._stop.set()
        for worker in self._workers:
            worker.join(timeout=30)
        return {"requests": self.requests, "bytes": self.bytes, "errors": self.errors, "threads": self.threads}


def conversation(flow):
    """One conversation as a key that does not depend on which end a reader took for the client: the protocol and
    the two ends sorted. A generated capture and a capture of the wire name the same conversation differently only
    in that."""
    ends = sorted([(flow["src"], flow["sport"]), (flow["dst"], flow["dport"])])
    return "%s %s:%s<->%s:%s" % (flow["proto"], ends[0][0], ends[0][1], ends[1][0], ends[1][1])


def local_pair(flow):
    """Whether both ends of the conversation are the same address: the case the fake internet puts its servers in."""
    return flow["src"] == flow["dst"]


# --- the run --------------------------------------------------------------------------------------------------------

class Run:
    def __init__(self, args):
        self.args = args
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        self.out = os.path.abspath(args.out or os.path.join(DEFAULT_OUT, stamp))
        os.makedirs(self.out, exist_ok=True)
        self.guest = smoke.Guest(args)
        self.web = smoke.WebUI(args.vm_ip, args.port)
        self.data = {"vm": args.vm_ip, "started": time.time(), "phases": {}, "errors": []}
        self.raw_capture = None             # the .etl of a raw pktmon capture this script started
        self._clean = None                  # the clean check's reading, finished by ``confirm_removed``

    # -- saying what was read --

    def phase(self, name):
        print("\n=== %s ===" % name)

    def say(self, what, value):
        print("  %-52s %s" % (what, value))

    def save(self, name, data):
        with open(os.path.join(self.out, name), "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, default=str)

    def phase_result(self, name, work):
        """Run one phase and keep what it read **here**, so that no return inside it can leave the run without a
        record of it. A phase returns a dict with ``read`` True only when it measured what it set out to; anything
        else - every early return, every step that failed on the machine - lands in ``<name>.json``, in
        ``run.json``, in the summary as NOT MEASURED and in the exit code. The one thing this instrument may never
        do is let a failure look like a success."""
        out = work()
        if not isinstance(out, dict):
            out = {"read": False, "error": "the %s phase returned %r" % (name, type(out).__name__)}
        self.data["phases"][name] = out
        self.save("%s.json" % name, out)
        if not out.get("read"):
            reason = out.get("error") or "the phase did not finish and gave no reason"
            self.data["errors"].append("the %s phase did not read: %s" % (name, reason))
            self.say("NOT MEASURED", reason[:160])
        return out

    # -- the guest --

    def ps(self, script, what):
        return self.guest.ps_ok(script, what)

    def remove(self, *paths):
        """Files of this script's own on the guest, gone. ``exit 0``: a path that was not there is not a failure,
        and PowerShell's own exit code after a suppressed error is not one either."""
        return self.guest.ps("%s; Remove-Item -LiteralPath %s -Recurse -Force -ErrorAction SilentlyContinue; exit 0"
                             % ("$ErrorActionPreference = 'SilentlyContinue'",
                                ",".join(ps_quote(p) for p in paths)))[1]

    def guest_bytes(self, path):
        """``(bytes, sha256)`` of a file on the guest, or ``(None, reason)`` when it is not there."""
        try:
            return self.guest.file_info(path)
        except Exception as exc:                    # noqa: BLE001 - an absent file is a reading, not a failure
            return None, "%s: %s" % (type(exc).__name__, str(exc)[:200])

    def status_output(self):
        """`pktmon status` as the web UI's runner hands it over: ``{"rc", "out", "err", "reads_as_running"}``."""
        out = self.ps("& %s %s" % (ps_quote(WEBUI_PYTHON), ps_quote(STATUS_SCRIPT)), "pktmon status (webui venv)")
        return smoke.parse_ps_json(out)

    def guest_now(self):
        """The guest's own clock as Unix seconds: the recording's brackets are read where the capture is made."""
        out = self.ps("[string]([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds())", "the guest's clock")
        return int(out.strip()) / 1000.0

    def read_capture(self, path, markers=(), mode="flows"):
        """``CAPTURE_CHILD`` on a capture **in the guest**, run by the web UI's own interpreter (the bare
        C:\\Python312 has no yaml, and one of this project's false readings came from using it). A recording of a
        loaded wire is tens of megabytes a minute, so it is read where it lies rather than fetched first.
        ``mode`` ``packets`` leaves out the conversations, which a capture of hundreds of thousands of packets
        cannot be asked for in any sensible time."""
        argv = " ".join([ps_quote(WEBUI_PYTHON), ps_quote(CHILD_SCRIPT), ps_quote(WEBUI_DIR), ps_quote(path),
                         ps_quote(mode)] + [ps_quote(m) for m in markers])
        try:
            return smoke.parse_ps_json(self.ps("& %s" % argv, "reading %s" % path))
        except (ValueError, RuntimeError) as exc:
            return {"ran": False, "error": "reading %s in the guest failed: %s" % (path, str(exc)[:500])}

    def recording(self):
        code, body = smoke.with_retry(lambda: self.web.call("GET", "/api/network/recording", timeout=15))
        if code != 200 or not isinstance(body, dict):
            raise RuntimeError("GET /api/network/recording answered %s: %s" % (code, str(body)[:200]))
        return body

    def session(self):
        code, body = smoke.with_retry(lambda: self.web.call("GET", "/api/network/session", timeout=15))
        if code != 200 or not isinstance(body, dict):
            raise RuntimeError("GET /api/network/session answered %s: %s" % (code, str(body)[:200]))
        return body

    # -- a. preflight --

    def preflight(self):
        self.phase("a. preflight")
        self.ps("New-Item -ItemType Directory -Force -Path %s,%s | Out-Null"
                % (ps_quote(GUEST_DIR), ps_quote(smoke.GUEST_DIR)), "the measure dir")
        self.guest.push(STATUS_SCRIPT, STATUS_PY)
        self.guest.push(CHILD_SCRIPT, CAPTURE_CHILD)
        self.guest.push(smoke.STATE_SCRIPT, smoke.STATE_PS)     # the state reader of the smoke test, as it pushes it
        found = self.ps("$p = \"$env:SystemRoot\\system32\\PktMon.exe\"; "
                        "if (Test-Path $p) { (Get-Item $p).Length } else { 'ABSENT' }", "PktMon.exe")
        self.say("PktMon.exe", found)
        listing = self.ps(pktmon("list", "--all"), "pktmon list --all")
        _ms, _rc, components = parse_timed(listing)
        help_start = parse_timed(self.ps(pktmon("help", "start"), "pktmon help start"))[2]
        status = self.status_output()
        # A web UI that has just started is taking back what a dead one left (``recover()``), which is seconds and
        # not a busy machine - so it is waited out rather than refused. Anything else it is doing is refused below.
        for read, what in ((self.recording, "recording"), (self.session, "session")):
            if read().get("phase") == "recovering":
                print("  [*] the %s is recovering (the web UI has just started): waiting for it" % what)
                smoke.wait_status(read, lambda s: s.get("phase") != "recovering", 180, every=3.0)
        recorder, session = self.recording(), self.session()
        state = self.guest.state()
        before = {"pktmon_exe": found, "components": components, "help_start": help_start,
                  "status_idle": status, "recorder_phase": recorder.get("phase"),
                  "session_phase": session.get("phase"), "state": state}
        self.data["phases"]["preflight"] = before
        self.save("preflight.json", before)
        self.say("pktmon components", components.splitlines()[0] if components else "none")
        self.say("pktmon status (no capture)", repr(status["out"])[:120])
        self.say("the recorder / the session", "%s / %s" % (recorder.get("phase"), session.get("phase")))
        self.say("198.18 addresses / isolation rules / session CAs",
                 "%s / %s / %s" % (len(state.get("fake") or []), len(state.get("rules") or []),
                                   len(state.get("cas") or [])))
        if recorder.get("phase") != "idle" or session.get("phase") != "idle":
            raise RuntimeError("the recorder is %s and the session %s: nothing is measured on a busy machine"
                               % (recorder.get("phase"), session.get("phase")))
        if status["reads_as_running"]:
            raise RuntimeError("pktmon reports a capture under way before anything was started: %r" % status["out"])
        return before

    # -- b. the --comp question (Measurement 3) --

    def comp_check(self):
        self.phase("b. comp: does the selector see a packet whose two ends are this machine's own address?")
        out = {}
        for selector in ("nics", "all"):
            out[selector] = self.one_comp(selector)
        verdict = {}
        for selector in ("nics", "all"):
            reading = out[selector]
            frames = reading.get("marker_frames") or {}
            if not reading.get("read"):
                verdict[selector] = "NOT MEASURED"
            elif not (frames.get(reading["marks"]["off_udp"]) or frames.get(reading["marks"]["off_dns"])):
                # neither of the two off-machine markers is in the capture: it holds nothing of what was sent
                # while it ran, so the two local readings would say nothing at all
                verdict[selector] = "NOT MEASURED: neither off-machine control is in the capture"
            elif frames.get(reading["marks"]["local_http"]) or frames.get(reading["marks"]["local_udp"]) \
                    or reading["local_pair_packets"]:
                verdict[selector] = "sees traffic between two of this machine's own addresses"
            else:
                verdict[selector] = "sees no traffic between two of this machine's own addresses"
        out["verdict"] = verdict
        # the phase read only when both selectors did: one of the two missing leaves the comparison undecided
        out["read"] = all(out[s].get("read") for s in ("nics", "all"))
        if not out["read"]:
            out["error"] = "; ".join("%s: %s" % (s, out[s].get("error") or "no reason given")
                                     for s in ("nics", "all") if not out[s].get("read"))
        for selector in ("nics", "all"):
            reading = out[selector]
            self.say("--comp %s" % selector, verdict[selector])
            self.say("  markers (frames each token is in)", json.dumps(reading.get("marker_frames")))
            self.say("  packets / of them without an Ethernet header",
                     "%s / %s" % (reading.get("packet_count"), (reading.get("kinds") or {}).get("bare_ip", 0)))
            self.say("  the same packet logged this often", reading.get("copies_per_packet"))
            self.say("  pktmon start / stop / etl2pcap",
                     "%s / %s / %s ms" % (_round(reading.get("start_ms")), _round(reading.get("stop_ms")),
                                          _round(reading.get("convert_ms"))))
            self.say("  .etl / pcapng bytes", "%s / %s" % (reading.get("etl_bytes"), reading.get("pcapng_bytes")))
        return out

    def one_comp(self, selector):
        """One raw pktmon capture with ``--comp <selector>``, with each of ``marks()``' four tokens on the wire
        once while it runs."""
        etl = "%s\\comp-%s.etl" % (GUEST_DIR, selector)
        pcapng = "%s\\comp-%s.pcapng" % (GUEST_DIR, selector)
        token = marks("COMP%s" % selector.upper())
        self.remove(etl, pcapng)
        reading = {"selector": selector, "etl": etl, "marks": token, "read": False}
        started = self.ps(pktmon("start", "--capture", "--comp", selector, "--pkt-size", "0",
                                 "--file-name", etl, "--file-size", "64"), "pktmon start --comp %s" % selector)
        reading["start_ms"], reading["start_rc"], reading["start_out"] = parse_timed(started)
        if reading["start_rc"] != 0:
            reading["error"] = "pktmon start failed: %s" % reading["start_out"][:300]
            return reading
        self.raw_capture = etl
        try:
            reading["status_running"] = self.status_output()
            reading["traffic"] = self.ps(marked_traffic_ps(token, self.args.vm_ip, self.args.port,
                                                           self.args.gateway), "the marked traffic")
            time.sleep(2.0)
        finally:
            stopped = self.ps(pktmon("stop"), "pktmon stop")
            self.raw_capture = None
        reading["stop_ms"], reading["stop_rc"], reading["stop_out"] = parse_timed(stopped)
        reading["status_after"] = self.status_output()
        converted = self.ps(pktmon("etl2pcap", etl, "--out", pcapng), "pktmon etl2pcap")
        reading["convert_ms"], reading["convert_rc"], reading["convert_out"] = parse_timed(converted)
        reading["etl_bytes"] = self.guest_bytes(etl)[0]
        reading["pcapng_bytes"] = self.guest_bytes(pcapng)[0]
        if reading["convert_rc"] != 0 or not reading["pcapng_bytes"]:
            reading["error"] = "the conversion left no capture: %s" % reading["convert_out"][:300]
            return reading
        local = os.path.join(self.out, "comp-%s.pcapng" % selector)
        capture = self.read_capture(pcapng, markers=sorted(token.values()))
        reading["capture"] = _slim(capture)
        reading["pulled"] = _pull(self.guest, pcapng, local, self.args.pull_mb)
        if not capture.get("ran"):
            reading["error"] = capture.get("error")
            return reading
        flows = capture["flows"]
        reading["marker_frames"] = capture["markers"]
        reading["kinds"] = capture["kinds"]
        reading["packet_count"] = capture["packet_count"]
        reading["local_pair_packets"] = capture["local_pair_packets"]
        reading["local_pairs"] = capture["local_pairs"]
        reading["pairs"] = capture["pairs"]
        # one datagram was sent off the machine, so the frames it is in are the copies pktmon logged of one packet
        reading["copies_per_packet"] = capture["markers"].get(token["off_udp"]) or None
        reading["flow_count"] = len(flows)
        reading["flows_with_a_local_pair"] = sum(1 for f in flows if local_pair(f))
        reading["read"] = True
        return reading


    # -- c. what the size limit really does --

    def limit_check(self):
        self.phase("c. limit: is the oldest packet still there when the .etl is full?")
        etl = GUEST_DIR + r"\limit.etl"
        pcapng = GUEST_DIR + r"\limit.pcapng"
        tag = uuid.uuid4().hex[:8]
        tokens = ["%s-limit%02d-%s" % (MARKER.lower(), n, tag) for n in range(self.args.limit_marks)]
        out = {"etl": etl, "size_mb": self.args.limit_mb, "marks": tokens, "read": False}
        self.remove(etl, pcapng)
        load = Load(self.web.base, self.args.load_threads).open() if self.args.load_threads else None
        out["guest_before_start"] = self.guest_now()
        started = self.ps(pktmon("start", "--capture", "--comp", "nics", "--pkt-size", "0",
                                 "--file-name", etl, "--file-size", str(self.args.limit_mb)),
                          "pktmon start (limit)")
        out["start_ms"], out["start_rc"], out["start_out"] = parse_timed(started)
        out["start_said"] = out["start_out"]
        out["size_mb_pktmon"] = pktmon_limit(out["start_out"])      # what pktmon took, not what it was given
        if out["start_rc"] != 0:
            out["error"] = "pktmon start failed: %s" % out["start_out"][:300]
            if load:
                out["load"] = load.close()
            return out
        self.raw_capture = etl
        try:
            # one marked lookup a second, each one its own name, so that what is missing afterwards says how much
            # of the beginning the log lost and the last one says the capture was running to the end. A lookup and
            # not a datagram: a name is on the wire in plain text and is answered, where a datagram to a port
            # nothing listens on reached the capture only now and then (the comp phase measured both). The loop is
            # PowerShell's own: a command line with twenty of them unrolled is longer than Windows allows
            out["sent"] = self.ps(
                "$out = @();"
                "for ($i = 0; $i -lt %d; $i++) {"
                " $t = %s + $i.ToString('00') + %s;"
                " Clear-DnsClientCache;"
                " try { $null = Resolve-DnsName -Name ($t + '.example') -Type A -DnsOnly -ErrorAction Stop;"
                " $out += ([string]$i + ':answered') } catch { $out += ([string]$i + ':asked') };"
                " Start-Sleep -Seconds 1 };"
                "$out -join ' '"
                % (self.args.limit_marks, ps_quote("%s-limit" % MARKER.lower()), ps_quote("-%s" % tag)),
                "the marked lookups")
        finally:
            stopped = self.ps(pktmon("stop"), "pktmon stop (limit)")
            self.raw_capture = None
            if load:
                out["load"] = load.close()
        out["stop_ms"], out["stop_rc"], out["stop_out"] = parse_timed(stopped)
        out["guest_after_stop"] = self.guest_now()
        converted = self.ps(pktmon("etl2pcap", etl, "--out", pcapng), "pktmon etl2pcap (limit)")
        out["convert_ms"], out["convert_rc"], out["convert_out"] = parse_timed(converted)
        out["etl_bytes"] = self.guest_bytes(etl)[0]
        out["pcapng_bytes"] = self.guest_bytes(pcapng)[0]
        if out["convert_rc"] != 0 or not out["pcapng_bytes"]:
            out["error"] = "the conversion left no capture: %s" % out["convert_out"][:300]
            return out
        local = os.path.join(self.out, "limit.pcapng")
        capture = self.read_capture(pcapng, markers=tokens, mode="packets")
        out["capture"] = _slim(capture)
        out["pulled"] = _pull(self.guest, pcapng, local, self.args.pull_mb)
        if not capture.get("ran"):
            out["error"] = capture.get("error")
            return out
        found = capture["markers"]
        out["marker_frames"] = found
        out["kept"] = [t for t in tokens if found.get(t)]
        out["lost"] = [t for t in tokens if not found.get(t)]
        out["packet_count"] = capture["packet_count"]
        out["read"] = True
        # the brackets of the capture against its own first packet: the seconds between the start and the oldest
        # packet left in the file are the seconds the file no longer holds, measured without any marker at all
        if capture.get("first_ts"):
            out["seconds_before_the_first_packet"] = capture["first_ts"] - out["guest_before_start"]
            out["seconds_recorded"] = out["guest_after_stop"] - out["guest_before_start"]
            out["seconds_in_the_file"] = capture["last_ts"] - capture["first_ts"]
        if out["lost"] and out["kept"] and tokens[-1] in out["kept"]:
            out["verdict"] = ("the beginning was overwritten: %d of %d marked seconds are gone and the newest are "
                              "there" % (len(out["lost"]), len(tokens)))
        elif not out["lost"]:
            out["verdict"] = "every marked second is in the file (the limit was not reached)"
        else:
            out["verdict"] = "NOT MEASURED: %d of %d marked seconds are gone, the newest among them" \
                             % (len(out["lost"]), len(tokens))
        self.say("pktmon start said", " / ".join(l.strip() for l in out["start_said"].splitlines()
                                                 if l.strip())[:200])
        self.say("the .etl at its limit of %s MB (asked for %d)"
                 % (out.get("size_mb_pktmon"), self.args.limit_mb),
                 "%s bytes, %s packets" % (out["etl_bytes"], out["packet_count"]))
        self.say("marked seconds kept / lost", "%d / %d" % (len(out["kept"]), len(out["lost"])))
        self.say("the ones kept", ", ".join(t.split("-")[1] for t in out["kept"]) or "none")
        self.say("the capture ran / the file holds",
                 "%s s / %s s, the first packet %s s after the start"
                 % (_round(out.get("seconds_recorded"), 1), _round(out.get("seconds_in_the_file"), 1),
                    _round(out.get("seconds_before_the_first_packet"), 1)))
        self.say("verdict", out["verdict"])
        return out


    # -- d. the recording through the button, with the wire loaded --

    def record_run(self):
        self.phase("d. record: a measured minute through the button, the probe in isolated during it")
        out = {"seconds_asked": self.args.seconds, "read": False}
        exe = smoke.build_probe(self.out, self.args.goarch or self.guest_goarch())
        with open(exe, "rb") as fh:
            content = fh.read()
        out["probe"] = {"sha256": hashlib.sha256(content).hexdigest(), "bytes": len(content)}
        self.say("the probe", "%d bytes, sha256 %s" % (len(content), out["probe"]["sha256"][:16]))

        t0 = time.time()
        code, body = self.web.call("POST", "/api/network/recording", timeout=30)
        out["start_answer"] = {"status": code, "answered_s": round(time.time() - t0, 3), "body": body}
        if code != 202:
            out["error"] = "POST /api/network/recording answered %s: %s" % (code, str(body)[:300])
            return out
        running = self.wait_recording(lambda s: s["phase"] in ("running", "idle"), bound=120)
        out["start_seconds"] = round(time.time() - t0, 3)
        if not running or running["phase"] != "running":
            out["error"] = "the recording never reached running: %s" % str(running)[:300]
            return out
        out["recording_id"], out["dir"] = running["id"], running["dir"]
        self.say("the recording started", "%s after %.2f s (202 after %.2f s)"
                 % (running["id"], out["start_seconds"], out["start_answer"]["answered_s"]))
        try:
            self.load_the_wire(out, content)
        finally:
            out["stop"] = self.stop_recording()
        status = self.recording()
        out["status"] = status
        out["session_end"] = self.wait_session_end()
        out.update(self.collect(out, status))
        # the phase measured what it set out to: the recording ran, it stopped, and both captures were read
        out["read"] = bool(out.get("cross_check", {}).get("read")) and not out.get("error")
        if not out["read"] and not out.get("error"):
            out["error"] = "the captures of the recording could not be read: %s" \
                           % (out.get("cross_check", {}).get("error") or "no reason given")
        return out

    def guest_goarch(self):
        value = self.ps("$env:PROCESSOR_ARCHITECTURE", "the guest's architecture").strip().lower()
        return "arm64" if "arm" in value else "amd64"

    def wait_recording(self, done, bound=120):
        return smoke.wait_status(self.recording, done, bound, every=1.0)

    def load_the_wire(self, out, probe):
        """The probe submitted in `isolated` while the recording runs, and then the marked traffic: the four tokens
        of ``marks()`` (so that the recording of the button answers the local-and-off question too, with its own
        control), and the two UDP datagrams the session's own report says it cannot see - one to a port of the fake
        internet that nothing binds (`net_catchall.UDP_GAP`) and one to a bound non-DNS port of a *specific* 198.18
        address, whose real destination the generated capture cannot hold (`net_listen.UDP_ADDRESS_NOTE`)."""
        out["submitted_at"] = time.time()
        code, body = self.web.submit(smoke.PROBE_NAME, probe, smoke.submit_fields("isolated"), timeout=60)
        accepted = (body or {}).get("submission") if isinstance(body, dict) else None
        out["submit"] = {"status": code, "body": body}
        self.say("POST /api/submit (isolated)", "%s, submission %s"
                 % (code, (accepted or {}).get("id") if isinstance(accepted, dict) else None))
        if code != 202 or not isinstance(accepted, dict) or not accepted.get("id"):
            out["error"] = "the submission was not accepted: %s" % str(body)[:300]
            return
        out["submission_id"] = accepted["id"]
        addresses = self.wait_fake_addresses()
        out["fake_addresses"] = addresses
        self.say("the fake internet's addresses", "%d: %s" % (len(addresses), ", ".join(addresses[:4])))
        token = marks("RECORD")
        out["marks"] = token
        out["marked_traffic"] = self.ps(marked_traffic_ps(token, self.args.vm_ip, self.args.port,
                                                          self.args.gateway), "the marked traffic")
        self.say("the four marked things sent", out["marked_traffic"][:120])
        if addresses:
            dropped = "%s-UDPDROPPED-%s" % (MARKER, uuid.uuid4().hex[:8])
            non_dns = "%s-UDPNONDNS-%s" % (MARKER, uuid.uuid4().hex[:8])
            token["udp_dropped"], token["udp_non_dns"] = dropped, non_dns
            out["udp_ports"] = {"dropped": LOCAL_PORT, "non_dns": NON_DNS_UDP_PORT}
            out["udp_dropped_sent"] = self.ps(udp_ps([(a, LOCAL_PORT) for a in addresses[:4]], dropped),
                                              "the dropped UDP datagrams")
            out["udp_non_dns_sent"] = self.ps(udp_ps([(a, NON_DNS_UDP_PORT) for a in addresses[:4]], non_dns),
                                              "the non-DNS UDP datagrams")
            self.say("the two UDP gaps sent", "%s | %s" % (out["udp_dropped_sent"][:60],
                                                           out["udp_non_dns_sent"][:60]))
        # the recording runs its measured minute from its own start, whatever the probe is still doing
        while True:
            status = self.recording()
            elapsed = status.get("elapsed") or 0.0
            if elapsed >= out["seconds_asked"] or status["phase"] != "running":
                out["elapsed_at_stop"] = elapsed
                break
            time.sleep(min(2.0, max(0.5, out["seconds_asked"] - elapsed)))
        self.say("the recording ran", "%.1f s (asked for %s), %d submission(s)"
                 % (out.get("elapsed_at_stop") or 0.0, out["seconds_asked"],
                    len(status.get("submissions") or [])))

    def wait_fake_addresses(self, bound=180):
        """The 198.18 addresses the session put on the adapter, read from the guest itself."""
        deadline = time.time() + bound
        while time.time() < deadline:
            out = self.ps("@(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -like '198.18.*' -or "
                          "$_.IPAddress -like '198.19.*' } | ForEach-Object { [string]$_.IPAddress }) -join ' '",
                          "the fake internet's addresses")
            addresses = [a for a in out.split() if a]
            if addresses:
                return sorted(addresses)
            time.sleep(3.0)
        return []

    def stop_recording(self):
        """DELETE, then GET every ``POLL_S`` until idle: the first poll in which each step of the stop has happened
        is when that step was done, so the capture's stop, the measuring of the .etl, the conversion, the cuts and
        everything after them are told apart without the recorder being changed to time itself."""
        t0 = time.time()
        code, body = self.web.call("DELETE", "/api/network/recording", timeout=60)
        stop = {"status": code, "answered_s": round(time.time() - t0, 3), "body": body, "marks": {}}
        if code != 202:
            stop["error"] = "DELETE /api/network/recording answered %s: %s" % (code, str(body)[:300])
            return stop
        marks, reads = stop["marks"], 0
        deadline = t0 + 900
        while time.time() < deadline:
            reads += 1
            try:
                status = self.recording()
            except Exception as exc:            # noqa: BLE001 - the next read may work
                stop.setdefault("read_errors", []).append(str(exc)[:200])
                time.sleep(POLL_S)
                continue
            cleanup = status.get("cleanup") or {}
            now = round(time.time() - t0, 3)
            for key, ready in (("capture_stopped", bool(cleanup.get("capture_stopped"))),
                               ("etl_measured", bool(cleanup.get("etl_measured"))),
                               ("converted", bool(cleanup.get("converted"))),
                               ("cuts", bool(cleanup.get("cuts"))),
                               ("idle", status.get("phase") == "idle")):
                if ready and key not in marks:
                    marks[key] = now
            if cleanup.get("etl_bytes") and "etl_bytes" not in stop:
                stop["etl_bytes"] = cleanup["etl_bytes"]
            if status.get("phase") == "idle":
                break
            time.sleep(POLL_S)
        stop["seconds"] = round(time.time() - t0, 3)
        stop["reads"] = reads
        stop["poll_s"] = POLL_S
        self.say("the stop", "%.2f s in all (202 after %.2f s), marks %s"
                 % (stop["seconds"], stop["answered_s"], json.dumps(marks)))
        return stop

    def wait_session_end(self, bound=None):
        """The session the recording ran beside, followed to its end; stopped by the operator route past the bound,
        as scripts/smoke-phase2.py stops it."""
        bound = self.args.session_bound if bound is None else bound
        t0, stopped = time.time(), None
        while time.time() - t0 < bound + 420:
            status = self.session()
            if status.get("phase") == "idle":
                last = status.get("last") or {}
                self.say("the session ended", "%s, reason %s, failed %s"
                         % (last.get("id"), last.get("reason") or last.get("end_reason"), last.get("failed")))
                return {"last": last, "seconds": round(time.time() - t0, 1), "operator_stop": stopped}
            if time.time() - t0 > bound and stopped is None and status.get("phase") == "running":
                print("  [*] the session still runs after %d s: operator stop" % bound)
                code, body = self.web.call("DELETE", "/api/network/session", timeout=60)
                stopped = {"status": code, "body": str(body)[:300]}
            time.sleep(3.0)
        return {"last": None, "seconds": round(time.time() - t0, 1), "operator_stop": stopped,
                "error": "the session did not end"}

    def collect(self, out, status):
        """What the recording left, read: the sizes on the guest, the two captures on the host, and the comparison
        the design's Goal 6 asks for."""
        directory = status.get("dir") or out.get("dir")
        found = {"files": {}}
        etl = "%s\\adapter.etl" % directory
        pcapng = "%s\\adapter.pcapng" % directory
        for name, path in (("adapter.etl", etl), ("adapter.pcapng", pcapng),
                           ("recording.json", "%s\\recording.json" % directory)):
            size, digest = self.guest_bytes(path)
            found["files"][name] = {"path": path, "bytes": size, "sha256": digest if size else None,
                                    "reason": None if size else digest}
        found["folder_bytes"] = self.folder_bytes(directory)
        elapsed = out.get("elapsed_at_stop") or (status.get("stopped") or 0) - (status.get("started") or 0)
        found["elapsed_s"] = elapsed
        etl_bytes = found["files"]["adapter.etl"]["bytes"]
        pcapng_bytes = found["files"]["adapter.pcapng"]["bytes"]
        if etl_bytes and elapsed:
            found["etl_bytes_per_minute"] = etl_bytes / elapsed * 60.0
        if pcapng_bytes and elapsed:
            found["pcapng_bytes_per_minute"] = pcapng_bytes / elapsed * 60.0
        if etl_bytes and pcapng_bytes:
            found["conversion_ratio"] = pcapng_bytes / float(etl_bytes)
        if found["folder_bytes"] and elapsed:
            found["folder_bytes_per_minute"] = found["folder_bytes"] / elapsed * 60.0
        self.say("the .etl", "%s bytes in %.1f s -> %s / min"
                 % (etl_bytes, elapsed, _round(found.get("etl_bytes_per_minute"))))
        self.say("adapter.pcapng", "%s bytes -> %s / min, %s x the .etl"
                 % (pcapng_bytes, _round(found.get("pcapng_bytes_per_minute")),
                    _round(found.get("conversion_ratio"), 2)))
        self.say("the whole folder", "%s bytes -> %s / min"
                 % (found["folder_bytes"], _round(found.get("folder_bytes_per_minute"))))
        markers = sorted(v for v in (out.get("marks") or {}).values() if isinstance(v, str))
        found["cross_check"] = self.cross_check(out, status, pcapng, markers)
        return found

    def folder_bytes(self, directory):
        out = self.ps("$d = %s; if (Test-Path -LiteralPath $d) { [string]((Get-ChildItem -LiteralPath $d -File | "
                      "Measure-Object -Property Length -Sum).Sum) } else { 'ABSENT' }" % ps_quote(directory),
                      "the folder's bytes")
        try:
            return int(out.strip())
        except ValueError:
            return None

    def cross_check(self, out, status, pcapng, markers):
        """Goal 6: the conversations of the session's own generated `capture.pcap` against the capture of the
        wire, and the marked things the session says it cannot see."""
        check = {"read": False, "markers": markers}
        adapter = self.read_capture(pcapng, markers=markers)
        check["adapter"] = _slim(adapter)
        check["adapter_pulled"] = _pull(self.guest, pcapng, os.path.join(self.out, "adapter.pcapng"),
                                        self.args.pull_mb)
        if not adapter.get("ran"):
            check["error"] = adapter.get("error")
            return check
        session_dir = ((out.get("session_end") or {}).get("last") or {}).get("dir")
        check["session_dir"] = session_dir
        generated = None
        if session_dir:
            path = "%s\\capture.pcap" % session_dir
            generated = self.read_capture(path, markers=markers)
            check["generated_pulled"] = _pull(self.guest, path, os.path.join(self.out, "capture.pcap"),
                                              self.args.pull_mb)
        check["generated"] = _slim(generated) if generated else None
        if generated and generated.get("ran"):
            theirs = set(conversation(f) for f in generated["flows"])
            ours = set(conversation(f) for f in adapter["flows"])
            check["generated_conversations"] = sorted(theirs)
            check["in_both"] = sorted(theirs & ours)
            check["only_generated"] = sorted(theirs - ours)
            check["adapter_only_count"] = len(ours - theirs)
            check["adapter_flows_with_a_local_pair"] = sum(1 for f in adapter["flows"] if local_pair(f))
            check["adapter_local_pair_packets"] = adapter["local_pair_packets"]
            check["adapter_fake_flows"] = sorted(set(conversation(f) for f in adapter["flows"]
                                                     if _is_fake(f["src"]) or _is_fake(f["dst"])))[:40]
            self.say("the generated capture's conversations", "%d, of them %d in the adapter capture"
                     % (len(theirs), len(check["in_both"])))
            self.say("the adapter capture", "%d conversation(s), %d with a 198.18 end, %d packet(s) whose two ends "
                                            "are one address"
                     % (len(ours), len(check["adapter_fake_flows"]), adapter["local_pair_packets"]))
        check["marker_frames"] = adapter.get("markers")
        check["marker_frames_generated"] = generated.get("markers") if generated and generated.get("ran") else None
        self.say("the marked packets in the adapter capture", json.dumps(adapter.get("markers")))
        self.say("the adapter capture's own make-up", json.dumps(adapter.get("kinds")))
        report = self.fetch_report(status)
        check["report"] = report
        check["read"] = True
        return check

    def fetch_report(self, status):
        """The report of the whole adapter, as the web UI kept it: its own `incomplete` and what it set aside."""
        rows = status.get("reports") or []
        adapter = next((r for r in rows if r.get("kind") == "adapter"), None)
        if not adapter or not adapter.get("id"):
            return {"error": "the recording's status names no report of the adapter: %s" % str(rows)[:300]}
        code, body = self.web.call("GET", "/api/network/report?id=%s" % adapter["id"], timeout=120)
        if code != 200 or not isinstance(body, dict):
            return {"error": "GET /api/network/report answered %s" % code}
        recording = body.get("recording") or {}
        self.save("adapter-report.json", body)
        return {"id": adapter["id"], "mode": body.get("mode"), "events": len(body.get("events") or []),
                "note": (body.get("note") or "")[:400], "incomplete": recording.get("incomplete"),
                "observed": body.get("observed"), "windows": len(recording.get("submissions") or [])}

    # -- e. the guest afterwards --

    def clean_check(self):
        self.phase("e. clean: what is left on the guest")
        state = self.guest.state()
        status = self.status_output()
        recorder, session = self.recording(), self.session()
        clean = {"state": state, "pktmon_status": status, "recorder_phase": recorder.get("phase"),
                 "session_phase": session.get("phase")}
        clean["fake_addresses"] = state.get("fake") or []
        clean["isolation_rules"] = state.get("rules") or []
        clean["session_cas"] = state.get("cas") or []
        clean["dhcp"] = state.get("dhcp")
        # every folder this script writes to, not only its own: the state reader it borrows from the smoke test is
        # pushed into that test's folder (``smoke.GUEST_DIR``), so a check that named only ``GUEST_DIR`` would
        # report a clean guest while leaving a file behind. ``left_behind`` is what is still there of both, and
        # both are removed after this check (``run``).
        clean["own_dirs"] = self.left_behind(GUEST_DIR, smoke.GUEST_DIR)
        clean["clean"] = (not clean["fake_addresses"] and not clean["isolation_rules"]
                          and not clean["session_cas"] and bool(clean["dhcp"])
                          and not status["reads_as_running"] and recorder.get("phase") == "idle"
                          and session.get("phase") == "idle")
        self.say("198.18 addresses", clean["fake_addresses"] or "none")
        self.say("TDC-NET-ISOLATE rules", clean["isolation_rules"] or "none")
        self.say("TDC session CAs", clean["session_cas"] or "none")
        self.say("the adapter on DHCP", clean["dhcp"])
        self.say("a capture running", status["reads_as_running"])
        self.say("the recorder / the session", "%s / %s" % (recorder.get("phase"), session.get("phase")))
        self.say("this script's own files, before removing them", json.dumps(clean["own_dirs"]))
        self.data["phases"]["clean"] = clean
        self.save("clean.json", clean)
        self._clean = clean
        return clean

    def confirm_removed(self):
        """What is left of this script's own files after they were removed, into the same reading: ``THE VM IS
        CLEAN`` is said here, with that answered, and not before it."""
        clean = self._clean
        if clean is None:
            return None
        left = self.left_behind(GUEST_DIR, smoke.STATE_SCRIPT)
        clean["own_files_after"] = left
        clean["own_files_gone"] = all(v == "absent" or not v for v in left.values())
        clean["clean"] = bool(clean["clean"]) and clean["own_files_gone"]
        self.say("this script's own files, after removing them", json.dumps(left))
        self.say("THE VM IS CLEAN", clean["clean"])
        self.data["phases"]["clean"] = clean
        self.save("clean.json", clean)
        return clean

    def left_behind(self, *paths):
        """What is still at each of ``paths`` on the guest: a folder answers its file names, a file its own name,
        and either answers ``"absent"`` when it is not there."""
        out = {}
        for path in paths:
            answer = self.guest.ps("$p = %s; if (Test-Path -LiteralPath $p) { if ((Get-Item -LiteralPath $p) -is "
                                   "[IO.DirectoryInfo]) { (Get-ChildItem -LiteralPath $p -Recurse -File | "
                                   "ForEach-Object { $_.Name }) -join ',' } else { (Get-Item -LiteralPath $p).Name } "
                                   "} else { 'ABSENT' }; exit 0" % ps_quote(path))[1].strip()
            out[path] = "absent" if answer == "ABSENT" else [n for n in answer.split(",") if n]
        return out

    # -- the whole run --

    def run(self):
        ok = True
        try:
            self.preflight()
            if self.args.only in (None, "comp"):
                self.phase_result("comp", self.comp_check)
            if self.args.only in (None, "limit"):
                self.phase_result("limit", self.limit_check)
            if self.args.only in (None, "record"):
                self.phase_result("record", self.record_run)
        except Exception:                       # noqa: BLE001 - the VM is put back whatever failed
            ok = False
            self.data["errors"].append(traceback.format_exc())
            print("\n[!] the measurement failed:\n%s" % traceback.format_exc())
        finally:
            self.put_back()
            try:
                self.clean_check()
            except Exception:                   # noqa: BLE001 - the reading of the guest is itself a reading
                self.data["errors"].append(traceback.format_exc())
                print("[!] the state of the guest could not be read:\n%s" % traceback.format_exc())
            # this script's own files go after the check above, which still needed the readers it pushed - and then
            # the check is finished with what is left of them, so that "THE VM IS CLEAN" covers them too. Only
            # what this script wrote: its own folder whole, and the one file it pushed into the smoke test's
            # folder, whose other contents (a dead man's log of some earlier run) are not this script's to remove
            self.remove(GUEST_DIR)
            self.remove(smoke.STATE_SCRIPT)
            try:
                self.confirm_removed()
            except Exception:                   # noqa: BLE001 - the last reading is still only a reading
                self.data["errors"].append(traceback.format_exc())
                print("[!] what this script left could not be read:\n%s" % traceback.format_exc())
            self.data["ended"] = time.time()
            self.save("run.json", self.data)
            print("\nthe run is in %s" % self.out)
        return ok and not self.data["errors"]

    def put_back(self):
        """Whatever this script started, ended: a raw capture of its own, a recording and a session. Its files on
        the guest go last of all (``run``), so that the check of what is left can still use them."""
        if self.raw_capture:
            try:
                self.ps(pktmon("stop"), "pktmon stop (putting back)")
            except Exception as exc:            # noqa: BLE001
                print("[!] the raw capture could not be stopped: %s" % exc)
            self.raw_capture = None
        # Only the phases this script can have caused. ``recovering`` is the web UI's own work at its start - it
        # ends by itself and a DELETE of it would be this script stopping something it never began - so it is
        # waited out instead, and the preflight refuses to measure until it is over.
        for what, path in (("recording", "/api/network/recording"), ("session", "/api/network/session")):
            read = self.recording if what == "recording" else self.session
            try:
                phase = read().get("phase")
                if phase == "recovering":
                    print("[*] the %s is recovering (the web UI's own, not this script's): waiting" % what)
                    smoke.wait_status(read, lambda s: s.get("phase") != "recovering", 600, every=3.0)
                    phase = read().get("phase")
                if phase in ("starting", "running", "stopping"):
                    print("[*] the %s is %s: stopping it" % (what, phase))
                    self.web.call("DELETE", path, timeout=90)
                    smoke.wait_status(read, lambda s: s.get("phase") == "idle", 600, every=3.0)
            except Exception as exc:            # noqa: BLE001
                print("[!] the %s could not be stopped: %s" % (what, exc))


def _is_fake(address):
    return isinstance(address, str) and (address.startswith("198.18.") or address.startswith("198.19."))


def _pull(guest, remote, local, cap_mb):
    """``remote`` fetched to ``local`` when it is small enough to be worth the WinRM calls (one per megabyte): a
    recording of a loaded wire is tens of megabytes a minute, and it was already read where it lies. Returns what
    happened, as a reading of its own - a capture that is in the run folder is one a reader of the report can open
    for themselves."""
    try:
        size = guest.file_info(remote)[0]
    except Exception as exc:                    # noqa: BLE001 - an absent file is a reading, not a failure
        return {"path": remote, "fetched": False, "reason": "%s: %s" % (type(exc).__name__, str(exc)[:200])}
    if size > cap_mb * 1024 * 1024:
        return {"path": remote, "bytes": size, "fetched": False,
                "reason": "larger than the %d MB this fetches; it was read in the guest" % cap_mb}
    try:
        how = smoke.pull_retried(guest.pull, remote, local)
    except Exception as exc:                    # noqa: BLE001 - the fetch is for the record, not the measurement
        return {"path": remote, "bytes": size, "fetched": False,
                "reason": "%s: %s" % (type(exc).__name__, str(exc)[:200])}
    return {"path": remote, "bytes": size, "fetched": True, "how": how, "local": local}


def _round(value, digits=0):
    if value is None:
        return "NOT MEASURED"
    return int(round(value)) if digits == 0 else round(value, digits)


def _slim(capture):
    """A capture's reading without its flow list: the JSON of a run stays readable."""
    if not isinstance(capture, dict):
        return capture
    return dict((k, v) for k, v in capture.items() if k != "flows")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--vm-ip", default="192.168.64.4")
    ap.add_argument("--vm-user", default="vagrant")
    ap.add_argument("--vm-pass", default="vagrant")
    ap.add_argument("--port", type=int, default=WEBUI_PORT, help="the web UI's port (default %(default)s)")
    ap.add_argument("--gateway", default="192.168.64.1", help="an address off this machine, for the control")
    ap.add_argument("--seconds", type=float, default=RECORD_SECONDS, help="how long the recording runs")
    ap.add_argument("--limit-mb", type=int, default=LIMIT_MB, help="the --file-size of the limit phase")
    ap.add_argument("--limit-marks", type=int, default=LIMIT_MARKS, help="marked seconds in the limit phase")
    ap.add_argument("--pull-mb", type=int, default=PULL_CAP_MB,
                    help="the largest capture this fetches to the run folder (default %(default)s MB)")
    ap.add_argument("--load-threads", type=int, default=LOAD_THREADS,
                    help="threads of this host pulling the web UI's page while the limit phase records (0: none)")
    ap.add_argument("--session-bound", type=int, default=SESSION_BOUND_S)
    ap.add_argument("--goarch", choices=["arm64", "amd64"], help="default: the guest's")
    ap.add_argument("--only", choices=["comp", "limit", "record"], help="one phase only")
    ap.add_argument("--out", help="the run folder (default .superpowers/measure/recording/<UTC time>)")
    args = ap.parse_args(argv)
    return 0 if Run(args).run() else 1


if __name__ == "__main__":
    sys.exit(main())
