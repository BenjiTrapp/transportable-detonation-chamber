"""
Detonation Chamber - Unified Web UI
Aggregates data from Rustinel, Fibratus, Detonator, DetonatorAgent, and LitterBox
into a single dark-themed interface inspired by the Rustinel tracing UI.

Run: python app.py
Access: http://localhost:9000
"""

import datetime
import atexit
import base64
import bisect
import copy
# the structures of the DRIVERS tab's system reader are declared at module level; only
# WinDLL needs Windows, not ctypes itself
import ctypes
import json
import logging
import logging.handlers
import os
import glob
# Windows paths are compared and joined as Windows does them, not as this host's os.path
# would: the DRIVERS tab reads paths off a Windows box and the tests run on a Mac.
import ntpath
import platform
import ppl_grant
import re
import shutil
import stat
import tempfile
import time
import hashlib
import itertools
import math
import struct
import threading
import subprocess
import sys
import uuid
import weakref
from pathlib import Path
from flask import Flask, render_template, jsonify, request, send_from_directory, g, has_request_context, Response
from werkzeug.utils import secure_filename
from werkzeug.exceptions import RequestEntityTooLarge
import requests

# Tool-agnostic scoring layer for live-memory findings. Scanners are plugged in
# as normalizers there, so the verdict logic does not depend on any one tool.
import memory_evidence
# Syscall baseline (NTSleuth) and the measurement of a process against it, for the SYSCALLS tab.
import syscall_baseline
import syscall_rules
import syscall_scan
# The curated Win32 to Nt table: what turns a stub the sample carries into a proven bypass.
import win32_to_nt
# The import graph of the System32 binaries and the questions the SYSCALLS tab asks of it.
import binary_graph
import binary_graph_query
import pipe_analysis
import pipe_proxy
# Offline analysis of exit-time minidumps (no scanner binary involved).
import minidump_analysis
# rizin sessions for the RIZIN tab.
import rizin_sessions
# The own dashboards of the Dashboard tab (saved log searches as tiles).
import dashboards
# The saved process tree of each submitted sample's run (Graph tab, days later).
import run_trees
# Service and process checks through the Windows API, without starting sc.exe or tasklist.exe.
import win_procs
# Tool update checks and installs (Tool Updates section of the dashboard).
import tool_updates
# LOGS tab: event store, source parsers and the search language.
import log_search
import log_store
# NETWORK analysis: a pcap to a report, and the baseline of the clean VM.
# net_analyze needs dpkt, PyYAML and cryptography, and a deploy to an existing
# VM does not run pip: without them the rest of the UI must still start, and
# the routes that analyze a capture say what is missing (503).
import net_baseline
try:
    import net_analyze
    NET_ANALYZE_ERROR = None
except ImportError as _net_import_error:
    net_analyze = None
    NET_ANALYZE_ERROR = ("network analysis is not available (%s); install its packages with "
                         "pip install -r webui/requirements.txt and restart the web UI"
                         % _net_import_error)
    print("[network] " + NET_ANALYZE_ERROR)
# The fake-internet session needs the same packages (and net_analyze itself); the routes of a session answer 503
# naming the fix when any is missing, as the capture routes do. The recording of the adapter (net_record, the red
# record button) is built on all three of them, so it stands and falls with the same packages and its routes answer
# the same 503.
try:
    import net_runner
    import net_system
    import net_record
    NET_SESSION_ERROR = None
except ImportError as _net_session_import_error:
    net_runner = net_system = net_record = None
    NET_SESSION_ERROR = ("the network session is not available (%s); install its packages with "
                         "pip install -r webui/requirements.txt and restart the web UI"
                         % _net_session_import_error)
    print("[network] " + NET_SESSION_ERROR)
# FIREWALL tab: offline geo, assessment, event store, enforcement.
import firewall
import firewall_fetch
import firewall_rules
import firewall_store
import geoip
import kd_probe
import kd_session
# DRIVERS tab: the deny rules of a CI policy, the LOLDrivers catalog, the drivers of this
# machine and the record that joins the three. None of them knows Windows or Flask; what
# this file adds around them is in the "Drivers (DRIVERS tab)" section.
import driver_catalog
import driver_code
import driver_inventory
import driver_policy
import driver_posture
import driver_record
import driver_static
# EDR HUNTING tab: an agent as a set of parts, and what the box has to find them in. Neither
# knows Flask; the store, the signature cache and the routes are in "EDR HUNTING".
import edr_agents
import edr_system

app = Flask(__name__)

# --- Browser-side request forgery --------------------------------------
# The UI has no login (lab tool on an isolated network), but a browser on
# the VM or host can still be made to talk to it by any web page it opens:
#
#   * CSRF: a page posts a form or fetch() to http://<vm>:9000/api/submit.
#     Browsers mark such requests with the page's Origin (or Referer), so a
#     state-changing request naming a foreign origin is refused. Clients
#     without these headers (curl, MCP, scripts) are not affected.
#   * DNS rebinding: a page on evil.example re-points its own name to the VM
#     and then counts as same-origin - it could read every response. The Host
#     header still says evil.example, so only IP literals, localhost and the
#     names in TDC_ALLOWED_HOSTS are served.
from urllib.parse import urlparse as _urlparse
from urllib.parse import quote as _url_quote
import ipaddress as _ipaddress

_ALLOWED_HOSTNAMES = {"localhost"} | {
    h.strip().lower() for h in os.environ.get("TDC_ALLOWED_HOSTS", "").split(",") if h.strip()}
_UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def _host_allowed(host):
    host = (host or "").strip().lower()
    if host.startswith("["):                       # [::1]:9000
        name = host[1:host.find("]")] if "]" in host else host[1:]
    else:
        name = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
    if not name:
        return False
    if name in _ALLOWED_HOSTNAMES:
        return True
    try:
        _ipaddress.ip_address(name)
        return True
    except ValueError:
        return False


# --- LOGS tab: capture of every request ---------------------------------
# One "access" event per response (and an "mcp" event when the MCP server made
# the request). Registered before the checks below so a request they refuse is
# timed and logged too; it returns nothing, so their order does not change.
LOG_DIR = os.environ.get("TDC_LOG_DIR") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs")
_log_logger = logging.getLogger("tdc.logs")
_default_log_store = log_store.LogStore(persist_dir=LOG_DIR)
_logs = _default_log_store
try:
    _logs.load_persisted()
except Exception as _exc:   # a damaged log file must not stop the web UI
    _log_logger.warning("could not read the persisted logs: %s", _exc)

_NOT_LOGGED_PREFIXES = ("/static/", "/favicon")
# The regular polls of the UI itself: these exact paths, and everything under /api/logs/.
# (/api/alerts/<id> is a user action, not a poll.)
_POLL_PATHS = frozenset(("/api/status", "/api/updates", "/api/alerts", "/api/health", "/api/rustinel",
                         "/api/firewall/pending", "/api/firewall/connections", "/api/firewall/isolate"))
_POLL_PREFIX = "/api/logs/"
_LOG_TEXT_LIMIT = 2000


def _is_poll_path(path):
    return path in _POLL_PATHS or path.startswith(_POLL_PREFIX)


def set_log_store(store):
    """Use ``store`` for the LOGS tab (tests); ``None`` goes back to the default one."""
    global _logs
    _logs = store if store is not None else _default_log_store


def _log_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


@app.before_request
def _log_request_start():
    g._log_started = time.perf_counter()
    return None


def _log_request_client(headers):
    if headers.get("X-TDC-Client") == "mcp":
        return "mcp"
    return "browser" if "Mozilla" in (headers.get("User-Agent") or "") else "other"


def _log_request(status):
    path = request.path
    if path.startswith(_NOT_LOGGED_PREFIXES) or g.get("_log_done"):
        return
    g._log_done = True
    started = g.get("_log_started")
    duration = round((time.perf_counter() - started) * 1000, 1) if started is not None else 0.0
    client_kind = _log_request_client(request.headers)
    query = request.query_string.decode("utf-8", "replace")[:_LOG_TEXT_LIMIT]
    fields = {
        "method": request.method, "path": path[:_LOG_TEXT_LIMIT], "query": query, "status": status,
        "duration_ms": duration, "remote_addr": request.remote_addr or "",
        "user_agent": (request.headers.get("User-Agent") or "")[:500], "client": client_kind,
        "poll": request.method == "GET" and _is_poll_path(path),
    }
    now = _log_now()
    store = _logs
    store.add("access", now, f"{request.method} {fields['path']} ({status}, {duration:g} ms)", fields)
    if client_kind == "mcp":
        tool = (request.headers.get("X-TDC-MCP-Tool") or "unknown")[:100]
        store.add("mcp", now, f"{tool} \u2192 {request.method} {fields['path']} ({status})",
                  {"tool": tool, "method": request.method, "path": fields["path"], "status": status,
                   "duration_ms": duration})


@app.after_request
def _log_response(resp):
    try:
        _log_request(resp.status_code)
    except Exception:   # logging must never change a response
        _log_logger.debug("request logging failed", exc_info=True)
    return resp


@app.teardown_request
def _log_failed_request(exc):
    """An unhandled exception (no after_request when it propagates, as in TESTING and debug) is a 500."""
    if exc is None:
        return
    try:
        _log_request(500)
    except Exception:
        _log_logger.debug("request logging failed", exc_info=True)


@app.before_request
def _block_cross_site_requests():
    if not _host_allowed(request.host):
        return jsonify({"error": "Host not allowed",
                        "hint": "use the IP address, or add the name to TDC_ALLOWED_HOSTS"}), 403
    if request.method in _UNSAFE_METHODS:
        source = request.headers.get("Origin") or request.headers.get("Referer")
        # "null" is what sandboxed iframes and file:// pages send.
        if source and (source == "null" or _urlparse(source).netloc.lower() != request.host.lower()):
            return jsonify({"error": "Cross-site request rejected"}), 403
    return None


# Created on first use (see _get_update_manager); None until then, and the
# maintenance gate below never creates it.
_update_manager = None
MAINTENANCE_MESSAGE = "Maintenance: tool updates are running. Detonations, scans and uploads are paused."


@app.before_request
def _reject_during_maintenance():
    """While tool updates run, detonations, scans and uploads are paused.

    Registered after the cross-site check, so a cross-site request still gets
    its 403. GET stays open for the dashboard and its banner; /api/updates/
    stays open so a run can be watched and a check or apply gets its own 409."""
    manager = _update_manager
    if manager is None or request.method not in _UNSAFE_METHODS:
        return None
    if request.path.startswith("/api/updates/") or not manager.maintenance:
        return None
    return jsonify({"error": MAINTENANCE_MESSAGE, "maintenance": True}), 503


# Scans that run catalog tools (the /api/scan/* POST handlers, and the memory
# scans a detonation starts in the background). A tool update must not replace
# their exe in the middle of a run, so the update preconditions look here.
_scans_in_flight = 0
_scans_in_flight_lock = threading.Lock()


def _scan_started():
    global _scans_in_flight
    with _scans_in_flight_lock:
        _scans_in_flight += 1


def _scan_finished():
    global _scans_in_flight
    with _scans_in_flight_lock:
        _scans_in_flight = max(0, _scans_in_flight - 1)


def _scans_running():
    with _scans_in_flight_lock:
        return _scans_in_flight


@app.before_request
def _count_scan_request():
    """Counts a /api/scan/* POST while it runs; the matching teardown ends it.

    Registered after the maintenance gate: a request the gate rejects never
    starts a scan and is not counted."""
    if request.method == "POST" and request.path.startswith("/api/scan/"):
        _scan_started()
        g._scan_counted = True
    return None


@app.teardown_request
def _uncount_scan_request(exc=None):
    if g.pop("_scan_counted", False):
        _scan_finished()


# Submissions under way: an online one runs inside its request, so the request is counted while it runs. The
# switch of the posture is refused while one is (`_posture_mode_busy`).
_submits_in_flight = 0
_submits_in_flight_lock = threading.Lock()


def _submits_running():
    with _submits_in_flight_lock:
        return _submits_in_flight


@app.before_request
def _count_submit_request():
    global _submits_in_flight
    if request.method == "POST" and request.path == "/api/submit":
        with _submits_in_flight_lock:
            _submits_in_flight += 1
        g._submit_counted = True
    return None


@app.teardown_request
def _uncount_submit_request(exc=None):
    global _submits_in_flight
    if g.pop("_submit_counted", False):
        with _submits_in_flight_lock:
            _submits_in_flight = max(0, _submits_in_flight - 1)


@app.after_request
def _security_headers(resp):
    # No framing (clickjacking), no MIME sniffing of served samples/JSON, and
    # no URLs with sample paths leaking to other sites via Referer.
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Content-Security-Policy", "frame-ancestors 'none'")
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    return resp


@app.route("/api/health")
def api_health():
    """Liveness probe."""
    return jsonify({"ok": True})

# --- Configuration ---
RUSTINEL_ALERTS_DIR = os.environ.get("RUSTINEL_ALERTS_DIR", r"C:\tools\rustinel\logs")
RUSTINEL_INSTALL_DIR = os.environ.get("RUSTINEL_INSTALL_DIR", r"C:\tools\rustinel")
DETONATOR_API = os.environ.get("DETONATOR_API", "http://127.0.0.1:8000")
DETONATOR_AGENT_API = os.environ.get("DETONATOR_AGENT_API", "http://127.0.0.1:8080")
LITTERBOX_API = os.environ.get("LITTERBOX_API", "http://127.0.0.1:1337")
WEBUI_PORT = int(os.environ.get("WEBUI_PORT", "9000"))
VM_IP = os.environ.get("TDC_VM_IP", "")
VM_WEBUI_URL = os.environ.get("TDC_VM_WEBUI", "")
SUBMISSIONS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "submissions.json")
APP_DIR = os.path.dirname(os.path.abspath(__file__))
SCAN_HISTORY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scan_history.json")
SCAN_HISTORY_MAX = 200

# Keys of memory findings this host produces on its own. Captured while the box
# is considered clean, then subtracted from later scans - the memory-side
# counterpart to Process Dump's clean-hash database.
MEMORY_BASELINE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "memory_baseline.json")
# The same for the network: what a clean VM does on the wire (net_baseline).
NET_BASELINE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "net_baseline.json")

# NTSleuth and the syscall baselines it extracted (ntsleuth-<build>-<view>.json), written when it is provisioned.
NTSLEUTH_DIR = r"C:\tools\ntsleuth"
NTSLEUTH_BASELINE_DIR = os.path.join(NTSLEUTH_DIR, "baseline")
# Hooks seen on this host while it was considered clean; see syscall_scan.HookAllowlist.
SYSCALL_HOOK_ALLOWLIST_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "syscall_hook_allowlist.json")
# Rustinel reads its YARA rules from yara-combined (install-detection-rules.ps1) and reloads them when a file changes.
# `tdc` is ours: the only directory a rule drafted in the SYSCALLS tab is written to. Not Aether's rules directory,
# which the upstream clone replaces.
YARA_RULES_DIR = r"C:\tools\detection-rules\yara-combined\tdc"


def _decode_console(raw):
    """Decode output of a Windows console program.

    PowerShell and most built-in tools write the OEM code page (cp850 on a
    German system) to pipes, while newer tools write UTF-8. Python's
    text=True decodes as cp1252, where bytes such as 0x81 ("ü" in cp850) are
    undefined: the reader thread raises and stdout silently becomes None.
    """
    if not raw:
        return ""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    try:
        return raw.decode("oem", errors="replace")   # Windows only
    except LookupError:
        return raw.decode("latin-1")


def _run_cmd(args, timeout=None, **kwargs):
    """subprocess.run with captured output decoded by _decode_console.

    Returns a CompletedProcess whose stdout/stderr are str, like text=True,
    but without the cp1252 decoding failure described above.
    """
    kwargs.pop("text", None)
    kwargs.pop("capture_output", None)
    proc = subprocess.run(args, capture_output=True, timeout=timeout, **kwargs)
    proc.stdout = _decode_console(proc.stdout)
    proc.stderr = _decode_console(proc.stderr)
    return proc


def _path_within(path, roots):
    r"""True if `path` lies inside one of `roots`.

    A plain startswith() also accepts siblings (C:\TempX for C:\Temp) and
    is fooled by junctions; this resolves the real path and compares whole
    path components, case-insensitively as Windows does.
    """
    return _resolve_within(path, roots) is not None


def _resolve_within(path, roots):
    """The real path of `path` (links and junctions resolved) if it lies inside one of `roots`, else None:
    as _path_within, for a caller that goes on with the path it checked."""
    try:
        real = os.path.realpath(path)
        key = os.path.normcase(real)
    except (OSError, ValueError):
        return None
    for root in roots:
        try:
            base = os.path.normcase(os.path.realpath(root))
            if os.path.commonpath([key, base]) == base:
                return real
        except (OSError, ValueError):
            continue  # different drive, or unresolvable root
    return None


def _wevtutil_query(log, query=None, count=None, newest_first=True, timeout=30):
    """Run `wevtutil qe ... /f:xml` and return the XML text.

    wevtutil writes the ANSI code page by default (cp1252: "AUTORIT\xc4T"),
    which is neither UTF-8 nor what _decode_console expects; /uni:true makes
    it emit UTF-16 so event text from any locale survives intact.
    Raises subprocess.TimeoutExpired / OSError like subprocess.run.
    """
    args = ["wevtutil", "qe", log, "/f:xml", "/uni:true"]
    if query:
        args.append(f"/q:{query}")
    if count:
        args.append(f"/c:{int(count)}")
    if newest_first:
        args.append("/rd:true")
    proc = subprocess.run(args, capture_output=True, timeout=timeout,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    raw = proc.stdout or b""
    if raw[:2] == b"\xff\xfe":
        raw = raw[2:]
    return raw.decode("utf-16-le", errors="replace"), proc


def _detect_vm_ip():
    """Auto-detect Hyper-V VM IP if not configured via environment variable."""
    global VM_IP, VM_WEBUI_URL
    if VM_IP:
        return  # Already set via env var
    try:
        result = _run_cmd(
            ["powershell", "-NoProfile", "-Command",
             "(Get-VM -Name 'DetonationChamber' -ErrorAction SilentlyContinue | "
             "Get-VMNetworkAdapter).IPAddresses | Where-Object { $_ -match '^\\d+\\.\\d+\\.\\d+\\.\\d+$' } | Select-Object -First 1"],
            timeout=5
        )
        if result.returncode == 0 and result.stdout.strip():
            VM_IP = result.stdout.strip()
            VM_WEBUI_URL = f"http://{VM_IP}:9000"
            print(f"[config] Auto-detected VM IP: {VM_IP}")
    except Exception:
        pass
    if not VM_IP:
        VM_IP = "172.17.251.7"  # Fallback
        VM_WEBUI_URL = f"http://{VM_IP}:9000"


_detect_vm_ip()

# In-memory event store (populated from Rustinel NDJSON + Fibratus)
events_store = {
    "processes": {},
    "alerts": [],
    "dns": [],
    "files": [],
    "registry": [],
    "network": [],
    "modules": [],
    "injections": [],
    "sessions": [],
}
store_lock = threading.Lock()

# --- Scan History (shared timeline across all static scanners) ---
# Persists every scan (EMBER, capa, ThreatCheck, DefenderCheck) regardless of
# how it was triggered (web UI, curl/API, or MCP - the MCP server proxies to
# these same /api/scan/* endpoints). Read back by GET /api/scan/history.
scan_history_lock = threading.Lock()


def _load_scan_history():
    if os.path.isfile(SCAN_HISTORY_FILE):
        try:
            with open(SCAN_HISTORY_FILE, "r") as f:
                return json.load(f)
        except (json.JSONDecodeError, IOError):
            return []
    return []


def _save_scan_history(history):
    try:
        with open(SCAN_HISTORY_FILE, "w") as f:
            json.dump(history, f, indent=2)
    except IOError:
        pass


def _normalize_scan(tool, result):
    """Derive a normalized (verdict, detected, clean, score) from a raw scan
    result so the shared timeline can render a consistent status column."""
    verdict, detected, clean, score = "unknown", None, None, None
    if not isinstance(result, dict):
        return verdict, detected, clean, score
    if result.get("score") is not None:
        try:
            score = float(result["score"])
        except (TypeError, ValueError):
            score = None
    if str(result.get("verdict", "")).lower() in ("malicious", "benign"):  # EMBER
        verdict = str(result["verdict"]).lower()
        detected = bool(result.get("malicious"))
        clean = not detected
    elif "detected" in result or "clean" in result:  # ThreatCheck / DefenderCheck
        detected = bool(result.get("detected"))
        clean = bool(result.get("clean"))
        verdict = "detected" if detected else ("clean" if clean else "unknown")
    elif tool and tool.lower() == "capa":  # capa reports capabilities, not a verdict
        cc = result.get("capability_count")
        verdict = "analyzed" if cc is not None else "unknown"
    elif tool and tool.lower() == "drivers":  # a driver inspection is not a file verdict
        # The BYOVD state belongs to the record and to the DRIVERS tab: mapping
        # "blocklist: allowed" to `detected` would write every look at a driver into the
        # score history and the shared timeline as a hit. So `analyzed`, as capa's branch
        # answers, and a run that analyzed nothing (a timeout, an error) says `unknown`.
        verdict = "analyzed" if result.get("flag_count") is not None else "unknown"
    elif tool and tool.lower() in ("aether", "syscalls"):  # live-memory findings, not a file verdict
        # The evidence layer is authoritative: it already accounts for the host
        # baseline, persistence and corroboration.
        ev = result.get("evidence") or {}
        label = (ev.get("label") or "").upper()
        if label == "MALICIOUS":
            verdict, detected, clean = "detected", True, False
        elif label == "SUSPICIOUS":
            verdict, detected, clean = "suspicious", True, False
        elif label == "CLEAN":
            verdict, detected, clean = "clean", False, True
        if ev.get("score") is not None:
            score = ev["score"]
    elif tool and tool.lower() == "exit capture":  # post-mortem dump analysis
        ev = result.get("evidence") or {}
        label = (ev.get("label") or "").upper()
        if label == "MALICIOUS":
            verdict, detected, clean = "detected", True, False
        elif label == "SUSPICIOUS":
            verdict, detected, clean = "suspicious", True, False
        elif label == "CLEAN":
            verdict, detected, clean = "clean", False, True
        if ev.get("score") is not None:
            score = ev["score"]
    elif tool and tool.lower() == "process dump":  # extraction, not a verdict
        # Hidden modules and header-less code chunks are the interesting cases;
        # a plain module dump just means something new was on the box.
        if result.get("hidden_modules") or result.get("code_chunks"):
            verdict, detected, clean = "detected", True, False
        elif result.get("dump_count"):
            verdict = "dumped"
        elif result.get("dump_count") == 0:
            verdict, clean = "clean", True
    return verdict, detected, clean, score


def _record_scan(tool, filename, result, status="ok"):
    """Append a scan to the shared history timeline (best-effort); the id of the entry, or "".

    ``result`` is the full JSON dict returned to the client (stored verbatim
    for the "> more" expander); ``status`` is "ok", "timeout", or "error".
    The id is what names this measurement afterwards: the syscall stage keeps it
    so a detonation's memory block can hand its measurement to the map.
    """
    import datetime
    try:
        result = result if isinstance(result, dict) else {}
        verdict, detected, clean, score = _normalize_scan(tool, result)
        sha256 = result.get("sha256", "") or ""
        entry = {
            "id": hashlib.md5(f"{sha256}{tool}{time.time()}".encode()).hexdigest()[:12],
            "timestamp": datetime.datetime.now().isoformat(),
            "tool": tool or result.get("tool") or "?",
            "filename": filename or "--",
            "sha256": sha256,
            "size": result.get("size"),
            "status": status,
            "verdict": verdict,
            "detected": detected,
            "clean": clean,
            "score": score,
            "result": result,   # full result for the detail expander
        }
        with scan_history_lock:
            history = _load_scan_history()
            history.insert(0, entry)
            if len(history) > SCAN_HISTORY_MAX:
                del history[SCAN_HISTORY_MAX:]
            _save_scan_history(history)
        return entry["id"]
    except Exception:
        return ""  # history must never break a scan


# --- Scan <-> process/sample correlation (graph enrichment) ---

def _extract_sha256(hashes):
    """Pull the SHA256 out of a Sysmon EID-1 Hashes string such as
    'SHA1=..,MD5=..,SHA256=ABC..,IMPHASH=..'. Returns lowercase hex or ''."""
    if not hashes:
        return ""
    for part in str(hashes).replace(";", ",").split(","):
        part = part.strip()
        if part[:7].upper() == "SHA256=":
            return part.split("=", 1)[1].strip().lower()
    return ""


_PROCESS_SCAN_TOOLS = {"aether", "syscalls", "process dump", "exit capture", "hunt-sleeping-beacons", "beaconeye"}


def _summarize_scan_entry(e):
    """Compact per-tool scan summary for the graph. Carries the full ``result``
    so the detail-panel expander can reuse renderHistoryDetail()."""
    return {
        "tool": e.get("tool"),
        "verdict": e.get("verdict"),
        "detected": e.get("detected"),
        "clean": e.get("clean"),
        "score": e.get("score"),
        "status": e.get("status"),
        "timestamp": e.get("timestamp"),
        "id": e.get("id"),
        "sha256": e.get("sha256"),
        "size": e.get("size"),
        "filename": e.get("filename"),
        "result": e.get("result"),
    }


def _scan_index():
    """Index the scan-history timeline by sha256 and by filename. Each key maps
    to {tool: latest-summary}. History is newest-first, so the first entry seen
    per (key, tool) is the most recent one."""
    by_sha, by_name = {}, {}
    for e in _load_scan_history():
        if not isinstance(e, dict):
            continue
        tool = (e.get("tool") or "?").lower()
        summ = _summarize_scan_entry(e)
        sha = (e.get("sha256") or "").lower()
        if sha:
            by_sha.setdefault(sha, {}).setdefault(tool, summ)
        nm = (e.get("filename") or "").lower()
        if nm and nm != "--":
            by_name.setdefault(nm, {}).setdefault(tool, summ)
    return by_sha, by_name


def _overall_verdict(summaries):
    """Roll up per-tool verdicts into one label for a badge."""
    if not summaries:
        return "unknown"
    if any(s.get("verdict") == "malicious" or s.get("detected") for s in summaries):
        return "malicious"
    if any(s.get("verdict") == "detected" for s in summaries):
        return "detected"
    if any((s.get("verdict") in ("clean", "benign")) or s.get("clean") for s in summaries):
        return "clean"
    if any(s.get("verdict") == "analyzed" for s in summaries):
        return "analyzed"
    return "unknown"


def _scans_for_node(node, by_sha):
    """Scans authoritatively matched to a process node by image SHA256 only —
    matching a running process to a scanned file by name would produce false
    positives (e.g. an OS notepad.exe vs. a scanned notepad.exe)."""
    sha = _extract_sha256(node.get("hashes"))
    if sha and sha in by_sha:
        return list(by_sha[sha].values())
    return []


def _build_samples(proc_map, by_sha, by_name):
    """Union of submitted + scanned files, grouped by sha256 (falling back to
    filename), each carrying its per-tool scans and — if it actually ran — its
    live PID. Files that were only statically scanned (never executed, e.g. a
    ransomware sample that must not be detonated) still appear here."""
    with submissions_lock:
        subs = _load_submissions()
    hist = _load_scan_history()

    # filename(lower) -> sha, so name-only scans merge into the sha'd group.
    name2sha = {}
    for it in subs + hist:
        if not isinstance(it, dict):
            continue
        sha = (it.get("sha256") or "").lower()
        nm = (it.get("filename") or "").lower()
        if sha and nm and nm != "--":
            name2sha.setdefault(nm, sha)

    samples = {}

    def bucket(sha, nm, disp):
        sha = (sha or "").lower()
        nml = (nm or "").lower()
        if not sha and nml in name2sha:
            sha = name2sha[nml]
        key = ("sha:" + sha) if sha else ("name:" + nml)
        s = samples.get(key)
        if s is None:
            s = {"sha256": sha, "filename": disp or nm or "--", "size": None,
                 "target": None, "submitted_at": None, "agent_pid": None, "submission_ids": [],
                 "scan_map": {}, "sources": set()}
            samples[key] = s
        return s

    for sub in subs:  # newest-first: first submission per bucket wins
        if not isinstance(sub, dict):
            continue
        s = bucket(sub.get("sha256"), sub.get("filename"), sub.get("filename"))
        s["sources"].add("submission")
        if s["submitted_at"] is None:
            s["submitted_at"] = sub.get("timestamp")
            s["target"] = sub.get("target")
            s["agent_pid"] = sub.get("agent_pid")
        if sub.get("id"):
            s["submission_ids"].append(sub["id"])      # newest first: the first one with a saved tree is opened
        if s["size"] is None and sub.get("size") is not None:
            s["size"] = sub.get("size")

    for e in hist:  # newest-first: keep latest per tool
        if not isinstance(e, dict):
            continue
        # Live-memory scans target processes ("PID 1234", "all processes"),
        # not files; they belong to the process tree, not the Samples rail.
        if (e.get("tool") or "").lower() in _PROCESS_SCAN_TOOLS:
            continue
        s = bucket(e.get("sha256"), e.get("filename"), e.get("filename"))
        s["sources"].add("scan")
        tool = (e.get("tool") or "?").lower()
        if tool not in s["scan_map"]:
            s["scan_map"][tool] = _summarize_scan_entry(e)
        if s["size"] is None and e.get("size") is not None:
            s["size"] = e.get("size")

    # Resolve each sample to a live PID via SHA256 match on process hashes.
    sha2pid = {}
    newest_first = sorted(proc_map.items(),
                          key=lambda kv: _to_epoch(kv[1].get("started") or kv[1].get("first_seen")) or 0,
                          reverse=True)
    for pid, node in newest_first:      # the latest run of a sample wins
        nsha = _extract_sha256(node.get("hashes"))
        if nsha:
            sha2pid.setdefault(nsha, pid)

    out = []
    for s in samples.values():
        scans = list(s["scan_map"].values())
        pid = sha2pid.get(s["sha256"]) if s["sha256"] else None
        node, run = (proc_map.get(pid) or {}), None
        if pid is None and s["sha256"]:
            for submission_id in s["submission_ids"]:
                run, pid, node = _saved_sample_run(submission_id, s["sha256"])
                if run:
                    break
        out.append({
            "sha256": s["sha256"],
            "filename": s["filename"],
            "size": s["size"],
            "target": s["target"],
            "submitted_at": s["submitted_at"],
            "agent_pid": s["agent_pid"],
            "pid": pid,                      # instance key, used to focus
            "os_pid": node.get("pid") if pid else None,
            "run": run,                      # the saved run the tree is read from, None when live
            "executed": pid is not None,
            "detonated": bool(node.get("detonated")) if pid else False,
            "verdict": _overall_verdict(scans),
            "scans": scans,
            "sources": sorted(s["sources"]),
        })

    def _sort_ts(x):
        ts = [x.get("submitted_at") or ""]
        for sc in x.get("scans", []):
            ts.append(sc.get("timestamp") or "")
        return max(ts)

    out.sort(key=_sort_ts, reverse=True)
    return out


_saved_sample_runs = {}          # (submission id, record st_mtime_ns) -> _saved_sample_run's reading of the record
_SAVED_SAMPLE_RUNS_MAX = 200
_saved_sample_runs_lock = threading.Lock()


def _saved_sample_run(submission_id, sha256):
    """(run id, the sample's instance key, its process: pid and detonated) in the saved run of `submission_id` when
    that run holds the sample's tree, else (None, None, {}). A record is read and its map built once per write: the
    landing asks for every sample on each keystroke of its filter."""
    mtime = _run_trees.mtime_ns(submission_id)
    if mtime is None:
        return None, None, {}
    with _saved_sample_runs_lock:
        found = _saved_sample_runs.get((submission_id, mtime))
    if found is None:
        found = (None, None, {})
        record = _run_trees.load(submission_id)
        if record and record.get("events"):
            proc_map = _run_process_map(record)
            key = _run_root_key(proc_map, record)
            if key is not None:
                node = proc_map[key]
                found = (str(record.get("sha256") or "").lower(), key,
                         {"pid": node.get("pid"), "detonated": node.get("detonated")})
        with _saved_sample_runs_lock:
            _saved_sample_runs[(submission_id, mtime)] = found
            for old in list(_saved_sample_runs)[:-_SAVED_SAMPLE_RUNS_MAX]:
                del _saved_sample_runs[old]
    sha, key, node = found
    if key is None or sha != sha256:
        return None, None, {}
    return submission_id, key, dict(node)


# --- Submissions History ---
# Held by every write of submissions.json, from reading the list to putting the
# new file in its place, and by every read; not re-entrant
submissions_lock = threading.Lock()
# Where the agent drops the samples it runs.
SAMPLE_DROP_DIR = r"C:\Users\Public\Downloads"
# On Windows another program holding submissions.json for a moment (the virus
# scanner, an indexer) fails putting a new file in its place with
# PermissionError: tried this often, this many seconds apart
_REPLACE_ATTEMPTS = 10
_REPLACE_PAUSE = 0.05


def _load_submissions():
    """Load submission history from JSON file."""
    if os.path.isfile(SUBMISSIONS_FILE):
        try:
            with open(SUBMISSIONS_FILE, "r") as f:
                return json.load(f)
        except (json.JSONDecodeError, IOError):
            return []
    return []


def _submission_file(sub):
    """Where a submission's sample is now: its recorded path, else the same name in
    the agent's drop folder (entries recorded before the path fix point at a folder
    that never existed); None when neither exists."""
    path = sub.get("file_path")
    if isinstance(path, str) and path and os.path.isfile(path):
        return path
    name = sub.get("filename")
    if isinstance(name, str) and name:
        alt = os.path.join(SAMPLE_DROP_DIR, os.path.basename(name))
        if os.path.isfile(alt):
            return alt
    return None


def _save_submissions(submissions):
    """Persist submission history to JSON file. It is written beside it,
    flushed to the disk and only then put in its place, so a write that
    fails halfway (a full disk, a crash) leaves the history as it was. What
    failed is raised: the callers log it."""
    tmp = SUBMISSIONS_FILE + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(submissions, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        for attempt in range(1, _REPLACE_ATTEMPTS + 1):
            try:
                os.replace(tmp, SUBMISSIONS_FILE)
                break
            except PermissionError:
                if attempt == _REPLACE_ATTEMPTS:
                    raise
                time.sleep(_REPLACE_PAUSE)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def _sample_path_for(agent_path, pid, filename):
    """Where the sample the agent just ran can be read, for every tool that searches the file itself.

    The agent does not report where it wrote the sample: its /execute/exec answer carries status, pid and message
    and nothing else, measured on the chamber. So: the path it gave when it gave one, else the running process's
    image (it may still be alive right after the submit), else the agent's drop folder. None when none of them is
    a file - a path that cannot be read is worth no more than none.

    One rule for two callers. The submission record needs it for the hex, PE and FileMap links; the syscall stage
    needs it because the file is the only source that can prove a bypass, and without a path it searched nothing.
    """
    candidates = [agent_path]
    if pid:
        candidates.append(_image_path_for_pid(pid))
    candidates.append(os.path.join(SAMPLE_DROP_DIR, os.path.basename(str(filename or "").replace("\\", "/"))))
    return next((c for c in candidates if c and os.path.isfile(c)), None)


def _record_submission(filename, sha256, size, target, results, posture=None, posture_acknowledged=False,
                       agent_started_at=None):
    """Record a new submission in the history. `posture` is the box's posture as the submission read it, in
    `driver_posture.compact`'s form (None only for callers that read none); `posture_acknowledged` says whether the
    submission acknowledged a workbench posture. `agent_started_at` is when the agent answered with the sample's
    PID: its run starts then, while `timestamp` is written after LitterBox's calls, minutes later."""
    import datetime
    entry = {
        "id": hashlib.md5(f"{sha256}{time.time()}".encode()).hexdigest()[:12],
        "timestamp": datetime.datetime.now().isoformat(),
        "agent_started_at": agent_started_at,
        "filename": filename,
        "sha256": sha256,
        "size": size,
        "target": target,
        "agent_status": None,
        "agent_pid": None,
        "agent_result": None,
        "litterbox_status": None,
        "litterbox_hash": None,
        "ioc_feed": None,
        "verdict": None,
        "file_path": None,
        "posture": posture,
        "posture_acknowledged": bool(posture_acknowledged),
    }
    # Extract results
    if "agent" in results:
        entry["agent_status"] = "success" if 200 <= results["agent"].get("status", 0) < 400 else "failed"
        agent_data = results["agent"].get("data")
        if isinstance(agent_data, dict):
            if agent_data.get("pid"):
                entry["agent_pid"] = agent_data["pid"]
            entry["file_path"] = agent_data.get("file_path") or agent_data.get("path")
            # The agent's /execute/exec response only carries status/pid/message;
            # stdout/stderr are fetched live from /api/logs/execution at poll time.
            entry["agent_result"] = {
                "http_status": results["agent"].get("status"),
                "pid": agent_data.get("pid"),
                "message": agent_data.get("message") or agent_data.get("Message"),
                "file_path": entry["file_path"],
            }
        else:
            # Non-dict payload (error string etc.) — still capture what we can
            entry["agent_result"] = {
                "http_status": results["agent"].get("status"),
                "error": results["agent"].get("error"),
                "raw": agent_data,
            }
    if "litterbox" in results:
        entry["litterbox_status"] = "success" if 200 <= results["litterbox"].get("status", 0) < 400 else "failed"
    if "ioc_feed" in results:
        entry["ioc_feed"] = results["ioc_feed"]
    # Carry over the litterbox hash if the submit handler computed one
    fi = results.get("file_info") if isinstance(results, dict) else None
    if isinstance(fi, dict):
        entry["litterbox_hash"] = fi.get("litterbox_hash")

    # The agent does not report where it wrote the sample, so _sample_path_for looks: the running process's image
    # (it may still be alive right after the submit), else the agent's drop folder. The former guess (a "vagrant"
    # desktop folder) did not exist on any VM, so hex/PE/FileMap links to samples were dead.
    entry["file_path"] = _sample_path_for(entry["file_path"], entry.get("agent_pid"), filename)

    with submissions_lock:
        subs = _load_submissions()
        subs.insert(0, entry)  # newest first
        # Keep max 200 entries
        subs = subs[:200]
        try:
            _save_submissions(subs)
        except Exception as e:
            # The sample went out: the submit answers, the history misses it
            print(f"[submissions] could not record the submission of {str(sha256 or '')[:12] or filename or '?'}: {e}")

    # After the entry: a recording of the adapter gives this submission a window of its own, cut from its one
    # capture when it stops (net_record). Nothing of it can fail the submission.
    _net_note_recording_submission(entry)

    return entry


_run_trees = run_trees.RunTreeStore(os.path.join(APP_DIR, "run_results"))
_RUN_TREE_INTERVAL = 30              # seconds between two reads of a run's watch
_RUN_TREE_OVERLAP = 60               # each read reaches this far behind the last one
_RUN_TREE_QUIET = 60                 # a tree with no live process ends its watch after this long without news
_RUN_TREE_DEADLINE = 30 * 60         # every watch ends this long after its run started
_RUN_TREE_ROOT_WINDOW = (-60, 600)   # when the sample may start, relative to the start of its run (_run_start)
_RUN_TREE_READ_MAX = 5000            # events per read (_read_sysmon_events' own cap)
_RUN_ALERT_FIELDS = ("pid", "name", "image", "command_line", "user", "parent_pid", "parent_name", "integrity",
                     "first_seen", "last_seen", "exit_time", "detonated")


def _process_alive(pid, started_epoch):
    """Whether the process `pid` that started at `started_epoch` still runs: True, False, or None when it cannot
    be told (`win_procs.process_alive`)."""
    return win_procs.process_alive(pid, started_epoch)


def _run_local_iso(epoch):
    return datetime.datetime.fromtimestamp(epoch).astimezone().isoformat()


def _run_unique(*lists):
    """The events of all lists in their order, each once (`run_trees.merge_events`' identity)."""
    scratch = {"events": []}
    for events in lists:
        run_trees.merge_events(scratch, events)
    return scratch["events"]


def _run_read_error(events):
    if not isinstance(events, list):
        return "the Sysmon read returned no event list"
    for ev in events:
        if isinstance(ev, dict) and "error" in ev:
            return str(ev["error"] or "the Sysmon read failed")
    return None


def _run_root_key(proc_map, record):
    """The key of the sample's instance in `proc_map`: the process with the run's agent PID that started with its
    submission and, where Sysmon gave its hashes, runs the submitted file. None while no read has shown it."""
    submitted = _to_epoch(record.get("started_at"))
    want = str(record.get("sha256") or "").lower()
    if submitted is None or not record.get("agent_pid"):
        return None
    for key, node in proc_map.items():
        if str(node.get("pid")) != str(record["agent_pid"]) or not node.get("started"):
            continue
        t = _to_epoch(node["started"])
        if t is None or not (submitted + _RUN_TREE_ROOT_WINDOW[0] <= t <= submitted + _RUN_TREE_ROOT_WINDOW[1]):
            continue
        sha = _extract_sha256(node.get("hashes"))
        if want and sha and sha != want:
            continue
        return key
    return None


def _run_tree_keys(proc_map, root_key):
    tree, queue = {root_key}, [root_key]
    while queue:
        for child in proc_map[queue.pop()].get("children", []):
            if child not in tree:
                tree.add(child)
                queue.append(child)
    return tree


_RUN_ANCESTOR_DEPTH = 16          # parents read up from the sample at most (a loop of PIDs ends it as well)


def _run_ancestor_chain(read, events, record):
    """(the ProcessCreate events of the sample's ancestors, its parent first; an error text or None). Each parent is
    asked for by its PID, among the starts before its child's: the agent started at boot, weeks before the run, is
    long out of any window of the newest events. A holder of the PID that runs another program than the child's
    ParentImage names is not the parent; one that started after the child cannot be."""
    proc_map = _process_map_from(_run_unique(events), alert_procs={})
    root = _run_root_key(proc_map, record)
    if root is None:
        return [], None
    node = proc_map[root]
    child = next((e for e in events if e.get("event_id") == 1 and str(e.get("pid")) == str(node.get("pid"))
                  and e.get("timestamp") == node.get("started")), None)
    chain, seen = [], set()
    while child is not None and len(chain) < _RUN_ANCESTOR_DEPTH:
        ppid, born = str(child.get("parent_pid") or ""), _to_epoch(child.get("timestamp"))
        if not ppid.isdigit() or int(ppid) <= 4 or born is None:
            break
        found = read(max_events=20, event_ids=[1], pid=int(ppid), until=born + 1)
        error = _run_read_error(found)
        if error:
            return chain, error
        want = _basename(child.get("parent_image") or "").lower()
        parents = [e for e in found if isinstance(e, dict) and e.get("event_id") == 1 and str(e.get("pid")) == ppid
                   and (_to_epoch(e.get("timestamp")) or float("inf")) <= born + 1
                   and (not want or want == "-" or _basename(e.get("image") or "").lower() == want)]
        if not parents:
            break
        parent = max(parents, key=lambda e: _to_epoch(e.get("timestamp")))
        key = (ppid, parent.get("timestamp"))
        if key in seen:
            break
        seen.add(key)
        chain.append(parent)
        child = parent
    return chain, None


def _run_pid_holders(proc_map, tree, events):
    """The ProcessCreate events among `events` of processes outside the tree that took a tree process's PID after
    it started. A later read no longer holds them, and without them the PID of their events would name the tree
    process."""
    starts, members = {}, set()
    for key in tree:
        node = proc_map[key]
        starts.setdefault(str(node.get("pid")), []).append(_to_epoch(node.get("started")))
        members.add((str(node.get("pid")), node.get("started")))
    holders = []
    for ev in events:
        pid = str(ev.get("pid"))
        if ev.get("event_id") != 1 or pid not in starts or (pid, ev.get("timestamp")) in members:
            continue
        t = _to_epoch(ev.get("timestamp"))
        if t is not None and any(s is not None and s < t for s in starts[pid]):
            holders.append(ev)
    return holders


def _run_tree_alerts(proc_map, tree):
    """{tree instance key: its process from events_store["processes"]}, trimmed, in the format
    `_process_map_from` takes as `alert_procs`. An alert process belongs to the instance its PID named when it was
    first seen, if that runs the same image (as in `_process_map_from`)."""
    instances = _PidInstances(proc_map)
    out = {}
    with store_lock:
        for akey, aproc in events_store.get("processes", {}).items():
            skey = instances.resolve(str(aproc.get("pid", akey)), aproc.get("first_seen"))
            if skey not in tree:
                continue
            a_img = (aproc.get("image") or "").lower()
            s_img = (proc_map[skey].get("image") or "").lower()
            if a_img and s_img and a_img != s_img:
                continue
            entry = {f: aproc[f] for f in _RUN_ALERT_FIELDS if aproc.get(f) is not None}
            entry["activity"] = dict(aproc.get("activity") or {})
            entry["detonation_sources"] = list(aproc.get("detonation_sources") or [])
            entry["alerts"] = [{"severity": a.get("severity"), "rule_name": a.get("rule_name"),
                                "engine": a.get("engine"), "timestamp": a.get("timestamp")}
                               for a in aproc.get("alerts", []) if isinstance(a, dict)]
            out[skey] = entry
    return out


def _run_tree_alive(proc_map, tree, alive):
    """Whether a process of the tree may still run: one without a ProcessTerminate that `alive` does not call
    dead (None, cannot tell, counts as alive)."""
    for key in tree:
        node = proc_map[key]
        if node.get("exit_time"):
            continue
        pid = node.get("pid")
        if alive(int(pid) if str(pid).isdigit() else pid, _to_epoch(node.get("started"))) is not False:
            return True
    return False


def _run_tree_step(record, now, read=None, alive=None):
    """One pass of a run's watch at `now` (epoch): reads the Sysmon events since the last pass, adds those of the
    sample's tree to `record` and refreshes its alert processes. A read that hits the event cap is continued from
    its newest event on the next pass. Ends the watch (`state` done) when no process of the tree lives and nothing
    new came for 60 s, or 30 min after the submission; a failed read or any error ends it as failed, in the record
    and in the log. `read` is `_read_sysmon_events`, `alive` `_process_alive`; returns `record`."""
    read = read or _read_sysmon_events
    alive = alive or _process_alive
    try:
        submitted = _to_epoch(record.get("started_at"))
        if submitted is None:
            raise ValueError(f"the submission time {record.get('started_at')!r} is not a time")
        last = _to_epoch(record.get("last_read"))
        since = (last if last is not None else submitted) - _RUN_TREE_OVERLAP
        fresh = read(max_events=_RUN_TREE_READ_MAX, event_ids=list(run_trees.RUN_EIDS), since=_run_local_iso(since),
                     newest_first=False)
        error = _run_read_error(fresh)
        if error:
            return _run_tree_end(record, "failed", error)
        # A full read ends before `now`: the next one goes on from its newest event, not from now
        newest = max((t for t in (_to_epoch(e.get("timestamp")) for e in fresh) if t is not None), default=None)
        full = len(fresh) >= _RUN_TREE_READ_MAX
        capped = full and newest is not None and newest > since + _RUN_TREE_OVERLAP
        if full and not capped:
            print(f"[runs] the watch of submission {record.get('submission_id')} read {len(fresh)} events that do not "
                  f"reach past its last read: it goes on from now, the events in between are not read")
        holders = record.setdefault("pid_holders", [])
        events = _run_unique(record["ancestors"], holders, record["events"], fresh)
        proc_map = _process_map_from(events, alert_procs={})
        root = _run_root_key(proc_map, record)
        added, tree = 0, set()
        if root is not None:
            if not record["events"]:
                ancestors, error = _run_ancestor_chain(read, events, record)
                if error:
                    return _run_tree_end(record, "failed", error)
                record["ancestors"] = ancestors
            tree = _run_tree_keys(proc_map, root)
            added = run_trees.merge_events(
                record, run_trees.tree_events(events, root, _process_map_from, instances_from=_PidInstances))
            run_trees.merge_events({"events": holders}, _run_pid_holders(proc_map, tree, fresh))
            # the alert processes age out of events_store, and after a restart it is empty for a while:
            # what a pass does not see again stays as the last pass saw it
            record["alerts"] = {**record.get("alerts", {}), **_run_tree_alerts(proc_map, tree)}
        if added or record.get("quiet_since") is None:
            record["quiet_since"] = _run_local_iso(now)
        record["last_read"] = _run_local_iso(newest if capped else now)
        if (root is not None and not capped and now - _to_epoch(record["quiet_since"]) >= _RUN_TREE_QUIET
                and not _run_tree_alive(proc_map, tree, alive)):
            return _run_tree_end(record, "done", "exited")
        if now >= submitted + _RUN_TREE_DEADLINE:
            return _run_tree_end(record, "done", "timeout")
    except Exception as e:
        return _run_tree_end(record, "failed", str(e) or type(e).__name__)
    return record


def _run_tree_end(record, state, reason):
    record["state"], record["ended_reason"] = state, reason
    if state == "failed":
        print(f"[runs] the watch of submission {record.get('submission_id')} failed: {reason}")
    return record


def _run_tree_watch(submission_id):
    """The watch of one run, in a thread of its own: a pass every 30 s, the record saved after each, until the
    pass ends it."""
    try:
        record = _run_trees.load(submission_id)
    except Exception as e:
        print(f"[runs] could not load the run of {submission_id}: {e}")
        return
    while record is not None and record.get("state") == "watching":
        record = _run_tree_step(record, time.time())
        try:
            _run_trees.save(record)
        except Exception as e:
            print(f"[runs] could not save the run of {submission_id}: {e}")
        if record.get("state") == "watching":
            time.sleep(_RUN_TREE_INTERVAL)


def _run_tree_start(submission):
    """Save a new run record for `submission` and start its watch. Nothing of it can fail the submission."""
    try:
        _run_trees.save(run_trees.new_record(submission, time.time()))
        threading.Thread(target=_run_tree_watch, args=(submission["id"],), daemon=True).start()
    except Exception as e:
        print(f"[runs] could not start the watch of submission {submission.get('id')}: {e}")


def _run_trees_resume(now=None):
    """At start: a watch the last web UI left running goes on while its 30 minutes last, else it ends as restart."""
    now = time.time() if now is None else now
    for record in _run_trees.watching():
        try:
            submitted = _to_epoch(record.get("started_at"))
            if submitted is not None and now < submitted + _RUN_TREE_DEADLINE:
                threading.Thread(target=_run_tree_watch, args=(record["submission_id"],), daemon=True).start()
            else:
                _run_trees.save(_run_tree_end(record, "done", "restart"))
        except Exception as e:
            print(f"[runs] could not resume the run of {record.get('submission_id')}: {e}")


def _submission_index(subs, sha256, pid, submission_id=None):
    """The index in `subs` (newest first) of the submission of the run of `sha256` as `pid`: the newest one of the
    sample that ran as this PID, or, without a PID, one of the sample that ran without; None when there is none.
    With `submission_id`, that submission when it is a run of this file as this PID (an earlier run of the same file
    as the same PID is told apart from the newest only by its id)."""
    sha = str(sha256 or "").strip().lower()
    if not sha:
        return None
    run = str(pid or "").strip()
    runs = [i for i, sub in enumerate(subs)
            if isinstance(sub, dict) and str(sub.get("sha256") or "").lower() == sha
            and str(sub.get("agent_pid") or "") == run]
    if submission_id:
        named = [i for i in runs if str(subs[i].get("id") or "") == str(submission_id)]
        if named:
            return named[0]
    return runs[0] if runs else None


def _submission_for(sha256, pid, submission_id=None):
    """The submission of the run of `sha256` as `pid` (see `_submission_index`), or None."""
    with submissions_lock:
        subs = _load_submissions()
    i = _submission_index(subs, sha256, pid, submission_id)
    return subs[i] if i is not None else None


def _run_start(sub):
    """When the run of the submission `sub` started (epoch): when its agent answered with the PID, else, for a
    submission recorded before that was kept, its timestamp; None when neither is a time."""
    return _to_epoch(sub.get("agent_started_at") or sub.get("timestamp"))


def _run_window(subs, submission):
    """(since, until) in epoch seconds of the run of `submission`: its start (`_run_start`), and the start of the
    next run of the same file as the same PID among `subs` (None when there is none). since is None when its time
    cannot be read."""
    since = _run_start(submission)
    if since is None:
        return None, None
    sha = str(submission.get("sha256") or "").lower()
    pid = str(submission.get("agent_pid") or "")
    later = [t for t in (_run_start(sub) for sub in subs
                         if isinstance(sub, dict) and str(sub.get("sha256") or "").lower() == sha
                         and str(sub.get("agent_pid") or "") == pid)
             if t is not None and t > since]
    return since, (min(later) if later else None)


_MEMORY_RESULT_TOOLS = (("hsb", "hunt_sleeping_beacons"), ("beaconeye", "beaconeye"), ("aether", "aether"),
                        ("syscalls", "syscalls"), ("processdump", "process_dump"), ("exitcapture", "exit_capture_result"))


def _memory_results_for(pid, sha256, since=None, until=None):
    """The live-memory scan results of the run of `sha256` as `pid`, under the names of /api/detonation/results,
    only those that exist. With `since`/`until` (`_run_window`) those stored during that run, else the 6 h rule of
    `_ResultStore.lookup`."""
    out = {}
    for tool, name in _MEMORY_RESULT_TOOLS:
        hit = _beacon_results_cache.lookup(tool, pid, sha256, since=since, until=until)
        if hit:
            out[name] = hit
    return out


def _run_info(sub):
    return {"submission_id": sub.get("id"), "submitted_at": sub.get("timestamp"), "filename": sub.get("filename"),
            "sha256": sub.get("sha256"), "agent_pid": sub.get("agent_pid")}


def _run_of(node, subs):
    """The run of a submission among `subs` that the process `node` is, as `_run_info`, or None. A run is the
    process with the submission's agent PID that started (an alert-only process: was first seen) inside
    `_RUN_TREE_ROOT_WINDOW` of its start (`_run_start`), running the submitted file: its image SHA256, or, without
    hashes, its file name."""
    started = _to_epoch(node.get("started") or node.get("first_seen"))
    if started is None:
        return None
    pid = str(node.get("pid") or "")
    sha = _extract_sha256(node.get("hashes"))
    name = (_basename(node.get("image") or "") or node.get("name") or "").lower()
    for sub in subs:
        if not isinstance(sub, dict) or not sub.get("agent_pid") or str(sub["agent_pid"]) != pid:
            continue
        submitted = _run_start(sub)
        if submitted is None or not (submitted + _RUN_TREE_ROOT_WINDOW[0] <= started
                                     <= submitted + _RUN_TREE_ROOT_WINDOW[1]):
            continue
        if sha:
            if sha != str(sub.get("sha256") or "").lower():
                continue
        elif not name or name != _basename(str(sub.get("filename") or "")).lower():
            continue
        return _run_info(sub)
    return None


def _store_submission_verdict(sha256, pid, verdict, submission_id=None):
    """Keep a detonation's verdict (label and score) on its submission, for
    the verdict history of the Submit tab: on the submission of the run it
    was computed for, the sample run as this PID or, without a PID, one of
    the sample that ran without (LitterBox only); the newest of them, or the
    one named by `submission_id`. A PID
    none of the sample's submissions ran as, or no PID for a sample that
    always ran with one, is no run of the history: the verdict is kept
    nowhere. A PID alone names no submission (PIDs are reused). Written only
    when it changed, so polling the results does not rewrite the file."""
    sha = str(sha256 or "").strip().lower()
    if not sha or not isinstance(verdict, dict):
        return False
    kept = {"label": verdict.get("label"), "score": verdict.get("score")}
    with submissions_lock:
        subs = _load_submissions()
        i = _submission_index(subs, sha, pid, submission_id)
        if i is None:
            return False
        if subs[i].get("verdict") == kept:
            return False
        subs[i] = dict(subs[i], verdict=kept)
        _save_submissions(subs)
    return True


# --- Rustinel NDJSON Parser ---
def _get_nested(data, dotted_key, default=None):
    """Get value from dict using dotted key notation, checking flat keys first."""
    # First try flat dotted key (e.g., "process.pid")
    if dotted_key in data:
        return data[dotted_key]
    # Then try nested traversal
    parts = dotted_key.split(".")
    current = data
    for part in parts:
        if isinstance(current, dict):
            current = current.get(part)
        else:
            return default
        if current is None:
            return default
    return current if current is not None else default


def parse_rustinel_alert(line):
    """Parse a single NDJSON line from Rustinel alerts output."""
    try:
        data = json.loads(line.strip())
    except json.JSONDecodeError:
        return None

    # Generate a stable unique ID from the line content (avoids Windows timer resolution issues)
    stable_id = _get_nested(data, "event.id") or hashlib.sha256(line.strip().encode()).hexdigest()[:16]

    alert = {
        "id": stable_id,
        "timestamp": data.get("@timestamp") or _get_nested(data, "event.timestamp", ""),
        "severity": _get_nested(data, "edr.rule.severity")
                    or _get_nested(data, "rule.severity", "unknown"),
        "rule_name": _get_nested(data, "rule.name", "Unknown Rule"),
        "rule_description": _get_nested(data, "rule.description", ""),
        "engine": _get_nested(data, "edr.rule.engine", "unknown"),
        "tags": _get_nested(data, "rule.tags", []),
        "category": _get_nested(data, "event.category", ""),
        "pid": _get_nested(data, "process.pid"),
        "process_name": _get_nested(data, "process.name", ""),
        "process_image": _get_nested(data, "process.executable", ""),
        "command_line": _get_nested(data, "process.command_line", ""),
        "parent_pid": _get_nested(data, "process.parent.pid"),
        "parent_name": _get_nested(data, "process.parent.name", ""),
        "parent_command_line": _get_nested(data, "process.parent.command_line", ""),
        "user": _get_nested(data, "user.name", ""),
        "raw": data,
    }
    return alert


_rustinel_file_cache = {}       # path -> (mtime_ns, size, [alerts])


def _parse_rustinel_file(filepath):
    """Parse one Rustinel alert file, reusing the last result if unchanged.

    The loader runs every 5 s; re-parsing every file each time cost ~2 s of
    CPU per cycle on the VM even when nothing had been written.
    """
    try:
        st = os.stat(filepath)
    except OSError:
        return []
    cached = _rustinel_file_cache.get(filepath)
    if cached and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
        return cached[2]
    parsed = []
    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if line.strip():
                    alert = parse_rustinel_alert(line)
                    if alert:
                        parsed.append(alert)
    except (IOError, OSError):
        return cached[2] if cached else []
    _rustinel_file_cache[filepath] = (st.st_mtime_ns, st.st_size, parsed)
    return parsed


def load_rustinel_alerts():
    """Load all NDJSON alert files from Rustinel alerts directory."""
    alerts = []
    if not os.path.isdir(RUSTINEL_ALERTS_DIR):
        return alerts

    files = set(glob.glob(os.path.join(RUSTINEL_ALERTS_DIR, "*.ndjson")))
    # Also .json files (including date-suffixed like alerts.json.2026-06-08);
    # each may be a single JSON object or NDJSON, which the line parser covers.
    for pattern in ("*.json", "alerts.json.*"):
        files.update(glob.glob(os.path.join(RUSTINEL_ALERTS_DIR, pattern)))
    for filepath in sorted(files):
        alerts.extend(_parse_rustinel_file(filepath))
    # Forget files that were rotated away.
    for gone in set(_rustinel_file_cache) - files:
        _rustinel_file_cache.pop(gone, None)

    # Deduplicate by id
    seen = set()
    unique_alerts = []
    for alert in alerts:
        aid = alert.get("id")
        if aid and aid not in seen:
            seen.add(aid)
            unique_alerts.append(alert)
        elif not aid:
            unique_alerts.append(alert)

    return unique_alerts


# --- Fibratus Event Log Ingestion ---
# Fibratus writes alerts to Windows Event Log: Application log, Provider "Fibratus", JSON format.

_fibratus_last_read_time = None  # Track last read timestamp to avoid re-reading


def parse_fibratus_alert(data):
    """Parse a Fibratus JSON alert into the normalized alert format."""
    if not isinstance(data, dict):
        return None

    alert_id = data.get("id") or hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()[:16]

    # Get first event (Fibratus alerts contain an array of triggering events)
    events = data.get("events", [])
    first_event = events[0] if events else {}
    proc = first_event.get("proc", {})

    # Map Fibratus category to ECS-like category
    fibratus_cat = first_event.get("category", "").lower()
    category_map = {
        "process": "process",
        "file": "file",
        "registry": "registry",
        "net": "network",
        "network": "network",
        "image": "process",
        "thread": "process",
        "dns": "dns",
    }
    category = category_map.get(fibratus_cat, fibratus_cat)

    # Extract MITRE tags from labels if present
    tags = []
    labels = data.get("labels", {})
    for key, val in labels.items():
        if "mitre" in key.lower() or "attack" in key.lower():
            if isinstance(val, list):
                tags.extend(val)
            elif isinstance(val, str):
                tags.append(val)
    # Also check for tags in the title/text for common MITRE patterns
    title = data.get("title", "")

    alert = {
        "id": f"fib_{alert_id}",
        "timestamp": first_event.get("timestamp", ""),
        "severity": data.get("severity", "unknown").lower(),
        "rule_name": title or "Fibratus Detection",
        "rule_description": data.get("description", "") or data.get("text", ""),
        "engine": "fibratus",
        "tags": tags,
        "category": category,
        "pid": proc.get("pid"),
        "process_name": proc.get("name", ""),
        "process_image": proc.get("exe", ""),
        "command_line": proc.get("cmdline", ""),
        "parent_pid": proc.get("ppid"),
        "parent_name": proc.get("parent_name", ""),
        "parent_command_line": proc.get("parent_cmdline", ""),
        "user": proc.get("username", ""),
        # Fibratus watches the whole system: an alert alone does not make a
        # process part of a detonation (it marked the web UI's own helpers,
        # Defender and OneDrive as "detonated"). Attribution to a sample
        # comes from the submission (PID + time window + image) instead.
        "detonated": False,
        "raw": data,
    }
    return alert


_fibratus_cache = {"record_id": None, "alerts": []}


def _fibratus_newest_record_id():
    """EventRecordID of the newest Fibratus event (cheap: one wevtutil call)."""
    try:
        raw, _ = _wevtutil_query("Application", "*[System[Provider[@Name='Fibratus']]]",
                                 count=1, timeout=10)
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return None
    start = raw.find("<EventRecordID>")
    if start < 0:
        return ""  # provider has no events
    end = raw.find("</EventRecordID>", start)
    return raw[start + len("<EventRecordID>"):end].strip()


def load_fibratus_alerts():
    """Load Fibratus alerts from Windows Event Log (Application log, Provider: Fibratus).

    Rendering 500 event messages through PowerShell takes ~3 s, so it only
    runs when the newest Fibratus record differs from the last load.
    """
    newest = _fibratus_newest_record_id()
    if newest is not None and newest == _fibratus_cache["record_id"]:
        return _fibratus_cache["alerts"]
    try:
        alerts = _load_fibratus_alerts_full()
    except Exception as e:
        # A failure here used to propagate into the loader loop and skip
        # storing *all* alerts, including Rustinel's, for that cycle.
        print(f"[fibratus_loader] {e}")
        return _fibratus_cache["alerts"]
    if alerts is None:
        # Query failed: keep serving the previous result rather than caching
        # an empty list until the next new Fibratus event.
        return _fibratus_cache["alerts"]
    if newest is not None:
        _fibratus_cache.update(record_id=newest, alerts=alerts)
    return alerts


def _load_fibratus_alerts_full():
    """Query and parse the most recent 500 Fibratus events."""
    global _fibratus_last_read_time
    alerts = []

    # Build PowerShell command to query Fibratus events
    # Use Get-WinEvent with FilterHashtable for efficiency
    ps_cmd = (
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
        "Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='Fibratus'} "
        "-MaxEvents 500 -ErrorAction SilentlyContinue | "
        "ForEach-Object { $_.Message } "
    )

    try:
        result = _run_cmd(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            timeout=10,
            creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, 'CREATE_NO_WINDOW') else 0,
        )
        if result.returncode != 0:
            return None
        if not result.stdout.strip():
            return alerts

        # Each event message is a JSON blob; they may be separated by newlines
        # PowerShell outputs each Message on its own line(s)
        raw_output = result.stdout.strip()

        # Try to split by JSON object boundaries
        # Fibratus JSON alerts start with { and end with }
        depth = 0
        current_json = []
        for line in raw_output.split("\n"):
            line = line.rstrip()
            if not line:
                continue
            current_json.append(line)
            depth += line.count("{") - line.count("}")
            if depth <= 0 and current_json:
                json_str = "\n".join(current_json)
                current_json = []
                depth = 0
                try:
                    data = json.loads(json_str)
                    alert = parse_fibratus_alert(data)
                    if alert:
                        alerts.append(alert)
                except json.JSONDecodeError:
                    continue

        # Handle any remaining buffer
        if current_json:
            json_str = "\n".join(current_json)
            try:
                data = json.loads(json_str)
                alert = parse_fibratus_alert(data)
                if alert:
                    alerts.append(alert)
            except json.JSONDecodeError:
                pass

    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as e:
        print(f"[fibratus_loader] Error reading event log: {e}")
        return None

    return alerts


_litterbox_backoff = {"until": 0.0, "results": []}
_LITTERBOX_RETRY_S = 60


def load_litterbox_results():
    """Poll LitterBox /files and /api/results/risk endpoints for analysis results.

    When LitterBox is not running each attempt costs a ~2 s connect timeout,
    so after a failure it is only retried once a minute.
    """
    if time.time() < _litterbox_backoff["until"]:
        return _litterbox_backoff["results"]
    alerts = []
    try:
        r = requests.get(f"{LITTERBOX_API}/files", timeout=5)
        if r.status_code != 200:
            return alerts
        data = r.json()
    except (requests.RequestException, ValueError):
        _litterbox_backoff["until"] = time.time() + _LITTERBOX_RETRY_S
        return _litterbox_backoff["results"]
    _litterbox_backoff["until"] = 0.0

    # Process payload-based results
    payloads = {}
    if isinstance(data, dict):
        payloads = data.get("payload_based", {}).get("payloads", {})

    for key, analysis in payloads.items():
        if not isinstance(analysis, dict):
            continue
        try:
            md5 = analysis.get("md5", "")
            filename = analysis.get("filename", "unknown")
            detection_risk = (analysis.get("detection_risk", "") or "").lower()
            entropy = analysis.get("entropy_value", 0)
            has_static = analysis.get("has_static_analysis", False)
            has_dynamic = analysis.get("has_dynamic_analysis", False)

            # Map detection_risk to severity and score
            risk_map = {"critical": ("critical", 9), "high": ("high", 7), "medium": ("medium", 5), "low": ("low", 2)}
            severity, score = risk_map.get(detection_risk, ("low", 1))

            # Skip if no meaningful risk
            if score <= 1 and not has_static and not has_dynamic:
                continue

            # Try to get detailed risk info
            description = f"Detection risk: {detection_risk}, Entropy: {entropy:.2f}"
            tags = []
            try:
                rr = requests.get(f"{LITTERBOX_API}/api/results/risk/{md5}", timeout=3)
                if rr.status_code == 200:
                    risk_data = rr.json()
                    risk_factors = risk_data.get("risk_factors", [])
                    if risk_factors:
                        description = "; ".join(risk_factors[:3])
                    risk_score = risk_data.get("risk_score", score)
                    if risk_score >= 7:
                        severity = "critical" if risk_score >= 9 else "high"
                    score = risk_score
            except Exception:
                pass

            alert = {
                "id": f"lb_{md5}",
                "timestamp": "",
                "severity": severity,
                "rule_name": f"LitterBox: {filename}",
                "rule_description": description,
                "engine": "litterbox",
                "tags": tags,
                "category": "process",
                "pid": None,
                "process_name": filename,
                "process_image": "",
                "command_line": "",
                "parent_pid": None,
                "parent_name": "",
                "parent_command_line": "",
                "user": "",
                "detonated": True,
                "detonation_source": "litterbox",
                "litterbox_score": score,
                "litterbox_id": md5,
                "sha256": "",
                "md5": md5,
                "raw": analysis,
            }
            alerts.append(alert)
        except (KeyError, TypeError, ValueError):
            continue

    # Served while LitterBox is unreachable, so results do not flicker away.
    _litterbox_backoff["results"] = alerts
    return alerts


_AGENT_PID_WINDOW = 6 * 3600   # seconds after submission a sample PID stays attributable


def _to_epoch(ts):
    """Epoch seconds for an ISO timestamp (naive = local time), or None."""
    if isinstance(ts, (int, float)) and not isinstance(ts, bool):
        return float(ts)
    if not ts:
        return None
    import re
    # Windows/Rustinel write 7 fractional digits; fromisoformat takes at most 6.
    text = re.sub(r"(\.\d{6})\d+", r"\1", str(ts).strip().replace("Z", "+00:00"))
    try:
        dt = datetime.datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.astimezone()
    return dt.timestamp()


def _agent_detonation_index():
    """pid -> [(window start, window end, sample basename or None)] from submissions."""
    index = {}
    try:
        with submissions_lock:
            subs = _load_submissions()
    except Exception:
        return index
    starts = []
    for sub in subs:
        apid = sub.get("agent_pid")
        start = _to_epoch(sub.get("timestamp"))
        if apid and start is not None:
            starts.append((start, str(apid), sub))
    starts.sort(key=lambda x: x[0])
    for i, (start, apid, sub) in enumerate(starts):
        end = start + _AGENT_PID_WINDOW
        # A later submission that reuses the PID ends this one's window.
        for later_start, later_pid, _ in starts[i + 1:]:
            if later_pid == apid:
                end = min(end, later_start)
                break
        name = os.path.basename(str(sub.get("file_path") or sub.get("filename") or "").replace("\\", "/"))
        # Only directly executed files must match the image; DLLs/scripts run
        # under a host process (rundll32, powershell, ...).
        must_match = name if name.lower().endswith((".exe", ".com", ".scr")) else None
        index.setdefault(apid, []).append((start - 60, end, must_match))
    return index


def _is_agent_detonation(index, pid, timestamp, image):
    windows = index.get(str(pid))
    if not windows:
        return False
    t = _to_epoch(timestamp)
    img = os.path.basename(str(image or "").replace("\\", "/")).lower()
    for start, end, name in windows:
        # An alert that cannot be placed in time cannot be attributed: the
        # PID may belong to any process that ever had it.
        if t is None or not (start <= t <= end):
            continue
        if name and img and img != name.lower():
            continue
        return True
    return False


class _PidInstances:
    """Maps (PID, time) to a process-instance key.

    Windows reuses PIDs, so a PID names different processes over time. The
    process maps key each instance separately: the newest instance of a PID
    keeps the plain "<pid>" key (so existing links and API calls by PID keep
    meaning "the current process"), older ones are "<pid>@<start epoch>".
    """

    SLACK = 60   # seconds: alert/event clocks and process start may differ a little

    def __init__(self, procs):
        self.by_pid = {}
        self.image = {}
        for key, node in procs.items():
            t = _to_epoch(node.get("started") or node.get("first_seen"))
            self.by_pid.setdefault(str(node.get("pid")), []).append(
                (t if t is not None else float("-inf"), key))
            self.image[key] = _basename(node.get("image") or "").lower() or (node.get("name") or "").lower()
            # Sysmon ProcessCreate gives the real start; alert-derived nodes
            # only know when they were first seen, which can be later.
            self.exact = getattr(self, "exact", {})
            self.exact[key] = bool(node.get("started"))
        for lst in self.by_pid.values():
            lst.sort(key=lambda x: x[0])

    def resolve_key(self, key, at=None):
        """Map an instance key from another process map onto this one.

        "<pid>@<epoch>" resolves by its start time. A plain "<pid>" means the
        newest process with that PID - unless `at` says when it was seen.
        Keys differ between maps (the alert tree may not know a newer process
        that Sysmon saw), so a key is matched by PID and time, not by name.
        """
        key = str(key)
        pid, _, epoch = key.partition("@")
        if epoch:
            try:
                return self.resolve(pid, float(epoch.rstrip("+")))
            except ValueError:
                return None
        return self.resolve(pid, at) if at else (self.by_pid.get(pid) or [(0, None)])[-1][1]

    def resolve(self, pid, ts, image=None):
        """Key of the instance of `pid` that was alive at `ts`, or None.

        `image` (e.g. Sysmon's ParentImage for a parent lookup) rules out
        instances running a different program: with only one known holder
        of a PID, time alone cannot tell whether it is the right one.
        """
        cands = self.by_pid.get(str(pid)) if pid not in (None, "") else None
        if cands and image:
            want = _basename(str(image)).lower()
            if want and want != "unknown":
                cands = [c for c in cands if self.image.get(c[1]) in ("", "unknown", want)]
        if not cands:
            return None
        t = ts if isinstance(ts, (int, float)) else _to_epoch(ts)
        if t is None:
            return cands[-1][1]
        started = [key for start, key in cands if start <= t + self.SLACK]
        if started:
            return started[-1]
        # Every holder started after `ts`. A process with a known start cannot
        # have been alive then; one only seen through later alerts may have.
        fuzzy = [key for _, key in cands if not self.exact.get(key)]
        return fuzzy[0] if fuzzy else None


def _instance_keys(groups):
    """{pid: [node, ...] oldest first} -> {key: node}, setting node["key"]."""
    out = {}
    for pid, nodes in groups.items():
        for i, node in enumerate(nodes):
            # When the next process took over this PID: events after that
            # belong to it, not to this one.
            if i + 1 < len(nodes):
                node["superseded_at"] = nodes[i + 1].get("started") or nodes[i + 1].get("first_seen")
            if i == len(nodes) - 1:
                key = str(pid)
            else:
                t = _to_epoch(node.get("started") or node.get("first_seen"))
                key = f"{pid}@{int(t) if t is not None else i}"
                while key in out:
                    key += "+"
            node["key"] = key
            out[key] = node
    return out


def build_process_tree(alerts):
    """Build process tree from alerts data.
    
    Handles PID reuse: if a PID's executable changes between alerts,
    use the most recent process info (latest alert wins).
    """
    # Known sample PIDs from the submission history. Windows reuses PIDs, so
    # a PID alone used to mark every later process with that number as
    # detonated; an alert now only counts when it falls in that submission's
    # time window and, for directly executed samples, names the same image.
    _detonated_pids = _agent_detonation_index()

    # One entry per process instance: alerts are walked in time order and a
    # PID starts a new instance when its image changes or after it exited.
    groups = {}          # pid -> [entry, ...] oldest first
    ordered = sorted((a for a in alerts if a.get("pid")),
                     key=lambda a: _to_epoch(a.get("timestamp")) or 0)
    for alert in ordered:
        pid = str(alert.get("pid"))
        insts = groups.setdefault(pid, [])
        cur = insts[-1] if insts else None
        alert_image = (alert.get("process_image") or "").lower()
        new_instance = cur is None
        if cur is not None:
            cur_image = (cur.get("image") or "").lower()
            if alert_image and cur_image and alert_image != cur_image:
                new_instance = True
            elif cur.get("exit_time"):
                ended, now = _to_epoch(cur["exit_time"]), _to_epoch(alert.get("timestamp"))
                if ended is not None and now is not None and now > ended + 1:
                    new_instance = True
        if new_instance:
            cur = {
                "pid": pid,
                "name": alert.get("process_name", "unknown"),
                "image": alert.get("process_image", ""),
                "command_line": alert.get("command_line", ""),
                "user": alert.get("user", ""),
                "parent_pid": alert.get("parent_pid"),
                "parent_name": alert.get("parent_name", ""),
                "integrity": "",
                "working_dir": "",
                "first_seen": alert.get("timestamp", ""),
                "last_seen": alert.get("timestamp", ""),
                "exit_time": None,
                "exit_code": None,
                "children": [],
                "activity": {
                    "file": 0, "network": 0, "dns": 0, "http": 0,
                    "registry": 0, "modules": 0, "scripts": 0, "injection": 0,
                    "wmi": 0, "services": 0, "tasks": 0, "logons": 0,
                    "artifacts": 0, "threats": 0, "detonated": 0,
                },
                "alerts": [],
                "detonated": False,
                "detonation_sources": [],
            }
            insts.append(cur)
        proc_entry = cur
        if not proc_entry.get("image") and alert.get("process_image"):
            proc_entry["image"] = alert["process_image"]
            proc_entry["name"] = alert.get("process_name") or proc_entry["name"]
        if not proc_entry.get("command_line") and alert.get("command_line"):
            proc_entry["command_line"] = alert["command_line"]
        if proc_entry.get("parent_pid") in (None, "") and alert.get("parent_pid"):
            proc_entry["parent_pid"] = alert["parent_pid"]
            proc_entry["parent_name"] = alert.get("parent_name", "")

        proc_entry["alerts"].append(alert)

        # Count activity by category
        cat = alert.get("category", "")
        if isinstance(cat, list):
            cat = cat[0] if cat else ""
        cat_lower = cat.lower()

        proc_entry["activity"]["threats"] += 1
        if "file" in cat_lower:
            proc_entry["activity"]["file"] += 1
        elif "network" in cat_lower:
            proc_entry["activity"]["network"] += 1
            # Check if HTTP specifically (ports 80/443/8080/8443)
            raw = alert.get("raw", {})
            dest_port = _get_nested(raw, "destination.port") or _get_nested(raw, "network.destination.port")
            if dest_port in (80, 443, 8080, 8443, "80", "443", "8080", "8443"):
                proc_entry["activity"]["http"] += 1
        elif "dns" in cat_lower:
            proc_entry["activity"]["dns"] += 1
        elif "registry" in cat_lower:
            proc_entry["activity"]["registry"] += 1
        elif "process" in cat_lower:
            proc_entry["activity"]["modules"] += 1

        # Count artifacts (YARA/IOC matches)
        engine = alert.get("engine", "").lower()
        if engine in ("yara", "ioc"):
            proc_entry["activity"]["artifacts"] += 1

        # Track detonation enrichment (Fibratus / LitterBox / submission PIDs)
        agent_match = _is_agent_detonation(_detonated_pids, pid, alert.get("timestamp"),
                                           alert.get("process_image"))
        if alert.get("detonated") or agent_match:
            proc_entry["activity"]["detonated"] += 1
            proc_entry["detonated"] = True
            det_src = alert.get("detonation_source", "")
            if det_src and det_src not in proc_entry["detonation_sources"]:
                proc_entry["detonation_sources"].append(det_src)
            if agent_match and "agent" not in proc_entry["detonation_sources"]:
                proc_entry["detonation_sources"].append("agent")

        # Track last seen timestamp
        ts = alert.get("timestamp", "")
        if ts and ts > (proc_entry.get("last_seen") or ""):
            proc_entry["last_seen"] = ts

        # Detect process exit events (ETW process terminate)
        raw = alert.get("raw", {})
        event_action = _get_nested(raw, "event.action", "")
        if event_action in ("process_terminated", "exit", "ProcessExit"):
            proc_entry["exit_time"] = ts
            proc_entry["exit_code"] = _get_nested(raw, "process.exit_code")

    # Parents that never raised an alert themselves get a stub node, one per
    # PID and program, so the graph can still show the relationship. Stubs
    # join the instance groups before keys are assigned, so "<pid>" stays the
    # newest process with that PID.
    probe = _PidInstances(_instance_keys(groups))
    stubs = {}
    for entry in [e for lst in groups.values() for e in lst]:
        ppid = entry.get("parent_pid")
        if ppid in (None, "") or str(ppid) == str(entry.get("pid")):
            continue
        if probe.resolve(str(ppid), entry.get("first_seen"), image=entry.get("parent_name")):
            continue
        sid = (str(ppid), (entry.get("parent_name") or "").lower())
        t = _to_epoch(entry.get("first_seen"))
        stub = stubs.get(sid)
        if stub is None:
            stub = stubs[sid] = {
                "pid": str(ppid),
                "name": entry.get("parent_name") or "unknown",
                "image": "",
                "command_line": entry.get("parent_command_line", ""),
                "user": "",
                "parent_pid": None,
                "parent_name": "",
                "integrity": "",
                "working_dir": "",
                "first_seen": entry.get("first_seen", ""),
                "last_seen": entry.get("last_seen", ""),
                "exit_time": None,
                "exit_code": None,
                "children": [],
                "activity": {
                    "file": 0, "network": 0, "dns": 0, "http": 0,
                    "registry": 0, "modules": 0, "scripts": 0, "injection": 0,
                    "wmi": 0, "services": 0, "tasks": 0, "logons": 0,
                    "artifacts": 0, "threats": 0, "detonated": 0,
                },
                "alerts": [],
                "detonated": False,
                "detonation_sources": [],
                "is_stub": True,
                "_t": t,
            }
            groups.setdefault(str(ppid), []).append(stub)
        elif t is not None and (stub["_t"] is None or t < stub["_t"]):
            stub["_t"], stub["first_seen"] = t, entry.get("first_seen", "")
    for lst in groups.values():
        lst.sort(key=lambda e: _to_epoch(e.get("first_seen")) or 0)
    for stub in stubs.values():
        stub.pop("_t", None)
    processes = _instance_keys(groups)

    # Link children to the parent instance alive when the child appeared.
    resolver = _PidInstances(processes)
    for key, proc in processes.items():
        proc["parent_key"] = None
        ppid = proc.get("parent_pid")
        if ppid in (None, "") or str(ppid) == str(proc.get("pid")):
            continue
        parent_key = resolver.resolve(str(ppid), proc.get("first_seen"), image=proc.get("parent_name"))
        if parent_key and parent_key != key:
            proc["parent_key"] = parent_key
            if key not in processes[parent_key]["children"]:
                processes[parent_key]["children"].append(key)

    # Cross-reference with submission history: mark processes whose PID matches
    # a known detonated sample (agent_pid) as detonated, including child processes
    # (matched per alert above, so a reused PID does not qualify)
    for key, proc in list(processes.items()):
        if "agent" not in proc["detonation_sources"]:
            continue
        # Mark direct children as detonated too (spawned by detonated sample)
        for child_pid in proc.get("children", []):
            if child_pid in processes:
                processes[child_pid]["detonated"] = True
                if "child_of_detonated" not in processes[child_pid]["detonation_sources"]:
                    processes[child_pid]["detonation_sources"].append("child_of_detonated")

    # Flag the alerts of attributed processes, so /api/alerts?detonated=true
    # returns the sample's alerts (and only those).
    for proc in processes.values():
        if proc.get("detonated"):
            for a in proc.get("alerts", []):
                a["detonated"] = True

    # Infer exit for processes whose last_seen is significantly before session end
    # (heuristic: if no new events for this process after others continue, mark as exited)
    if processes:
        all_timestamps = [p.get("last_seen", "") for p in processes.values() if p.get("last_seen")]
        if all_timestamps:
            session_end = max(all_timestamps)
            for proc in processes.values():
                if not proc["exit_time"] and proc.get("last_seen"):
                    # If last seen is more than 5s before session end, infer exit
                    try:
                        from datetime import datetime
                        last = datetime.fromisoformat(proc["last_seen"].replace("Z", "+00:00"))
                        end = datetime.fromisoformat(session_end.replace("Z", "+00:00"))
                        if (end - last).total_seconds() > 5:
                            proc["exit_time"] = proc["last_seen"]
                    except (ValueError, TypeError):
                        pass

    return processes


# --- VM alert fallback ---
_vm_fetch_failures = 0  # Track consecutive failures to avoid spamming logs


_PROXY_HOP_HEADER = "X-TDC-Proxied"


def _vm_get(path, **kwargs):
    """GET from the VM's web UI (used when this instance has no local data).

    Sends a hop marker: if VM_WEBUI_URL points back at this instance - the
    fallback address is a guess - the receiving side refuses to proxy again
    instead of recursing until every worker thread is stuck waiting on itself.
    """
    # The alert loader calls this from a background thread, outside any request.
    from flask import has_request_context
    if has_request_context() and request.headers.get(_PROXY_HOP_HEADER):
        raise RuntimeError("refusing to proxy a proxied request")
    headers = dict(kwargs.pop("headers", None) or {})
    headers[_PROXY_HOP_HEADER] = "1"
    return requests.get(f"{VM_WEBUI_URL}{path}", headers=headers, **kwargs)


def _fetch_vm_alerts():
    """Fetch alerts from the VM's webui API as fallback when local sources are empty."""
    global _vm_fetch_failures
    try:
        r = _vm_get("/api/alerts", timeout=5)
        if r.status_code == 200:
            alerts = r.json()
            if isinstance(alerts, list) and alerts:
                if _vm_fetch_failures > 0:
                    print(f"[alert_loader] VM connection restored, got {len(alerts)} alerts from {VM_WEBUI_URL}")
                _vm_fetch_failures = 0
                return alerts
    except Exception:
        _vm_fetch_failures += 1
        if _vm_fetch_failures <= 3:
            print(f"[alert_loader] VM unreachable at {VM_WEBUI_URL} (attempt {_vm_fetch_failures})")
    return []


def _alerts_version(alerts):
    """Content token for an alert list: changes whenever any alert is added,
    removed or replaced. Hashing the ids costs a few ms for ~10k alerts."""
    h = hashlib.md5()
    for a in alerts:
        h.update(str(a.get("id") or a.get("timestamp") or "").encode("utf-8", "replace"))
        h.update(b"\n")
    return f"{len(alerts)}-{h.hexdigest()[:16]}"


_submissions_tree_cache = {"stat": None, "key": "0"}


def _submissions_tree_key():
    """What the process tree takes from submissions.json - when, as which PID
    and from which file each sample ran - as a token. The file is read again
    only when it changed, and a verdict kept on a submission leaves the token
    as it was: a rebuilt tree would also give the alert list a new ETag, and
    every open page would load the whole list again."""
    try:
        st = os.stat(SUBMISSIONS_FILE)
    except OSError:
        return "0"
    stat = (SUBMISSIONS_FILE, st.st_mtime_ns, st.st_size)
    cache = _submissions_tree_cache
    if cache["stat"] != stat:
        with submissions_lock:
            subs = _load_submissions()
        runs = [[sub.get(k) for k in ("agent_pid", "timestamp", "file_path", "filename")]
                for sub in (subs if isinstance(subs, list) else []) if isinstance(sub, dict)]
        cache["key"] = hashlib.md5(json.dumps(runs, default=str).encode("utf-8")).hexdigest()[:12]
        cache["stat"] = stat
    return cache["key"]


def _store_alerts(alerts, processes=None):
    """Publish an alert list; skips the rebuild when nothing changed.

    The process tree also depends on submissions.json (detonation windows),
    so what it takes from there is part of the version. Without this check
    every 5 s cycle rebuilt the tree from ~10k alerts even while idle.
    """
    version = f"{_alerts_version(alerts)}-{_submissions_tree_key()}"
    with store_lock:
        if events_store.get("alerts_version") == version:
            return
    if processes is None:
        processes = build_process_tree(alerts)
    with store_lock:
        events_store["alerts"] = alerts
        events_store["processes"] = processes
        events_store["alerts_version"] = version


# --- Background alert loader ---
def alert_loader_thread():
    """Periodically reload alerts from Rustinel, Fibratus, and LitterBox."""
    while True:
        try:
            # Quick check: are local data sources actually available with data?
            # Just having the directory isn't enough - check for actual alert files
            has_local_data = (
                os.path.isdir(RUSTINEL_ALERTS_DIR) and
                any(True for f in os.listdir(RUSTINEL_ALERTS_DIR)
                    if f.endswith(('.ndjson', '.json')))
            )

            # If no local alert data, try VM first (much faster than waiting for
            # PowerShell timeouts from Fibratus/Sysmon queries that won't return data anyway)
            if not has_local_data and VM_WEBUI_URL:
                vm_alerts = _fetch_vm_alerts()
                if vm_alerts:
                    _store_alerts(vm_alerts)
                    time.sleep(5)
                    continue

            # Load from local sources
            rustinel_alerts = load_rustinel_alerts()
            fibratus_alerts = load_fibratus_alerts()
            litterbox_alerts = load_litterbox_results()

            # Merge and deduplicate
            all_alerts = rustinel_alerts + fibratus_alerts + litterbox_alerts

            # Fallback: if no local data, try fetching from VM's webui
            if not all_alerts and VM_WEBUI_URL:
                vm_alerts = _fetch_vm_alerts()
                if vm_alerts:
                    all_alerts = vm_alerts

            seen = set()
            unique_alerts = []
            for alert in all_alerts:
                aid = alert.get("id")
                if aid and aid not in seen:
                    seen.add(aid)
                    unique_alerts.append(alert)
                elif not aid:
                    unique_alerts.append(alert)

            # Sort by timestamp
            unique_alerts.sort(key=lambda a: a.get("timestamp", ""))

            _store_alerts(unique_alerts)
        except Exception as e:
            print(f"[alert_loader] Error: {e}")
        time.sleep(5)


# --- Routes: Pages ---
@app.route("/")
def index():
    return render_template("index.html")


# --- Routes: API ---
_status_cache = {"at": 0.0, "data": None}
_STATUS_TTL = 5  # seconds; the dashboard polls every 10 s


def _probe_http(url, timeout=2):
    try:
        return requests.get(url, timeout=timeout)
    except Exception:
        return None


@app.route("/api/status")
def api_status():
    """Get status of all integrated services.

    The HTTP probes run concurrently: done one after another, each offline
    service added its full connect timeout to every dashboard refresh.
    """
    if _status_cache["data"] is not None and time.time() - _status_cache["at"] < _STATUS_TTL:
        return jsonify(_status_cache["data"])

    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=6) as pool:
        f_agent = pool.submit(_probe_http, f"{DETONATOR_AGENT_API}/api/lock/status")
        f_det = pool.submit(_probe_http, f"{DETONATOR_API}/api/submissions")
        f_lb = pool.submit(_probe_http, LITTERBOX_API)
        f_fib = pool.submit(_is_fibratus_running)
        f_rust = pool.submit(lambda: os.path.isdir(RUSTINEL_ALERTS_DIR) and _is_rustinel_running())
        f_sysmon = pool.submit(_is_sysmon_running)

        status = {}
        r = f_agent.result()
        if r is not None and r.status_code == 200:
            try:
                status["detonator_agent"] = {"online": True, "data": r.json()}
            except ValueError:
                status["detonator_agent"] = {"online": False, "status_code": r.status_code}
        elif r is not None:
            status["detonator_agent"] = {"online": False, "status_code": r.status_code}
        else:
            status["detonator_agent"] = {"online": False}

        r = f_det.result()
        status["detonator"] = {"online": r is not None and r.status_code == 200}
        r = f_lb.result()
        status["litterbox"] = {"online": r is not None and r.status_code == 200}
        status["fibratus"] = {"online": f_fib.result()}
        status["rustinel"] = {
            "online": bool(f_rust.result()),
            "alerts_count": len(events_store.get("alerts", [])),
        }
        status["sysmon"] = {"online": f_sysmon.result()}

    _status_cache.update(at=time.time(), data=status)
    return jsonify(status)


# --- Service launch configuration ---
# Paths are auto-detected: VM paths first, then dev/local paths
def _find_service_launch_config():
    """Detect available service launch commands based on installed paths."""
    configs = {}

    # Rustinel
    for exe in [r"C:\tools\rustinel\rustinel.exe", os.path.join(RUSTINEL_INSTALL_DIR, "rustinel.exe")]:
        if os.path.isfile(exe):
            configs["rustinel"] = {"exe": exe, "args": "run", "cwd": os.path.dirname(exe)}
            break

    # DetonatorAgent
    for exe in [r"C:\DetonatorAgent\publish\DetonatorAgent.exe"]:
        if os.path.isfile(exe):
            configs["detonator_agent"] = {"exe": exe, "args": "--port 8080 --edr fibratus", "cwd": os.path.dirname(exe)}
            break

    # Detonator API
    for venv_py in [r"C:\detonator\.venv\Scripts\python.exe"]:
        if os.path.isfile(venv_py):
            configs["detonator"] = {
                "exe": venv_py,
                "args": '-c "from detonatorapi.fastapi_app import app; import uvicorn; uvicorn.run(app, host=\'0.0.0.0\', port=8000)"',
                "cwd": r"C:\detonator",
            }
            break

    # LitterBox - check multiple possible locations
    litterbox_dirs = [
        r"C:\LitterBox",
        os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "LitterBox"),
    ]
    for lb_dir in litterbox_dirs:
        lb_script = os.path.join(lb_dir, "litterbox.py")
        if os.path.isfile(lb_script):
            # Prefer venv python, fallback to system
            venv_py = os.path.join(lb_dir, "venv", "Scripts", "python.exe")
            py_exe = venv_py if os.path.isfile(venv_py) else "python"
            configs["litterbox"] = {"exe": py_exe, "args": "litterbox.py", "cwd": lb_dir}
            break

    # Fibratus - Windows Service (with exe path for auto-registration if service is missing)
    fibratus_exe = None
    for exe_path in [r"C:\Program Files\Fibratus\Bin\fibratus.exe", r"C:\Program Files\Fibratus\fibratus.exe"]:
        if os.path.isfile(exe_path):
            fibratus_exe = exe_path
            break
    configs["fibratus"] = {"service": "fibratus", "exe": fibratus_exe}

    # Sysmon - Windows Service (ARM64 uses Sysmon64a, x86/x64 uses Sysmon64)
    sysmon_svc = "Sysmon64a" if platform.machine() == "ARM64" else "Sysmon64"
    configs["sysmon"] = {"service": sysmon_svc}

    return configs


def _try_vm_service_start(svc_name):
    """Try to start a service on the VM via WinRM/PSRemoting. Returns a Flask response or None.

    Credentials come from TDC_VM_USER / TDC_VM_PASS and reach PowerShell
    through its environment, not its command line: command lines are visible
    to every process on the box, including a running sample.
    """
    import ipaddress
    user = os.environ.get("TDC_VM_USER", "").strip()
    password = os.environ.get("TDC_VM_PASS", "")
    if not user or not password:
        return None
    try:
        ipaddress.ip_address(VM_IP)
    except ValueError:
        return None
    try:
        ps_cmd = (
            "$pass = ConvertTo-SecureString $env:TDC_VM_PASS -AsPlainText -Force; "
            "$cred = New-Object System.Management.Automation.PSCredential($env:TDC_VM_USER, $pass); "
            f"Invoke-Command -ComputerName '{VM_IP}' -Credential $cred -ScriptBlock {{ "
            f"  Start-Service -Name '{svc_name}' -ErrorAction Stop; "
            f"  (Get-Service -Name '{svc_name}').Status "
            f"}} -ErrorAction Stop"
        )
        child_env = dict(os.environ, TDC_VM_USER=user, TDC_VM_PASS=password)
        result = _run_cmd(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            timeout=15, env=child_env,
        )
        if result.returncode == 0 and "Running" in result.stdout:
            return jsonify({"success": True, "message": f"Service '{svc_name}' started on VM ({VM_IP})"})
        elif result.returncode == 0:
            return jsonify({"success": True, "message": f"Service '{svc_name}' command sent to VM ({VM_IP}): {result.stdout.strip()}"})
    except (subprocess.TimeoutExpired, Exception):
        pass
    return None


@app.route("/api/service/launch", methods=["POST"])
def api_service_launch():
    """Launch a service by name."""
    data = request.get_json(force=True) if request.is_json else request.form
    service_name = data.get("service", "").strip()

    if not service_name:
        return jsonify({"error": "No service specified"}), 400

    configs = _find_service_launch_config()
    if service_name not in configs:
        return jsonify({"error": f"Unknown service: {service_name}", "available": list(configs.keys())}), 404

    config = configs[service_name]

    try:
        # Windows Service start
        if "service" in config:
            svc_name = config["service"]
            result = _run_cmd(
                ["powershell", "-NoProfile", "-Command", f"Start-Service -Name '{svc_name}' -ErrorAction Stop"],
                timeout=10
            )
            if result.returncode != 0:
                # Service might not be registered yet — try to install it first
                exe_path = config.get("exe")
                if exe_path and os.path.isfile(exe_path) and "NoServiceFoundForGivenName" in result.stderr:
                    # Attempt to register the service via the executable
                    install_result = _run_cmd(
                        [exe_path, "install-service"],
                        timeout=15
                    )
                    if install_result.returncode == 0:
                        # Set to automatic and start
                        _run_cmd(
                            ["powershell", "-NoProfile", "-Command",
                             f"Set-Service -Name '{svc_name}' -StartupType Automatic -ErrorAction SilentlyContinue"],
                            timeout=5
                        )
                        start_result = _run_cmd(
                            ["powershell", "-NoProfile", "-Command",
                             f"Start-Service -Name '{svc_name}' -ErrorAction Stop"],
                            timeout=10
                        )
                        if start_result.returncode == 0:
                            return jsonify({"success": True, "message": f"Service '{svc_name}' registered and started"})
                        else:
                            return jsonify({"error": f"Service registered but failed to start: {start_result.stderr.strip()}"}), 500
                    else:
                        return jsonify({"error": f"Service not found and registration failed: {install_result.stderr.strip() or install_result.stdout.strip()}"}), 500
                elif exe_path and not os.path.isfile(exe_path):
                    # Try to start on VM as fallback
                    vm_result = _try_vm_service_start(svc_name)
                    if vm_result:
                        return vm_result
                    return jsonify({"error": f"Service '{svc_name}' not found locally (expected at: {exe_path}). VM also unreachable."}), 500
                elif not exe_path:
                    # Service not installed locally - try VM
                    vm_result = _try_vm_service_start(svc_name)
                    if vm_result:
                        return vm_result
                    return jsonify({"error": f"Service '{svc_name}' is not installed locally. Ensure the VM is running (VM IP: {VM_IP})."}), 500
                else:
                    return jsonify({"error": f"Failed to start service: {result.stderr.strip()}"}), 500
            return jsonify({"success": True, "message": f"Service '{svc_name}' started"})

        # Process launch
        exe = config["exe"]
        args = config.get("args", "")
        cwd = config.get("cwd", "")

        if not os.path.isfile(exe) and exe != "python":
            return jsonify({"error": f"Executable not found: {exe}"}), 404

        # Launch detached process
        cmd_parts = [exe] + (args.split() if args and not args.startswith('-c') else ([args] if args else []))
        if args.startswith('-c'):
            cmd_parts = [exe, "-c", args[3:].strip().strip('"')]

        subprocess.Popen(
            cmd_parts,
            cwd=cwd or None,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=0x00000008 | 0x00000200,  # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
        )

        # Invalidate status caches so next poll picks up new state
        _rustinel_proc_cache["checked_at"] = 0
        _sysmon_proc_cache["checked_at"] = 0
        _fibratus_proc_cache["checked_at"] = 0

        return jsonify({"success": True, "message": f"Launched {service_name}"})

    except subprocess.TimeoutExpired:
        return jsonify({"error": "Launch timed out"}), 500
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/service/configs")
def api_service_configs():
    """Return detected service launch configurations."""
    configs = _find_service_launch_config()
    # Sanitize for frontend (just report which are launchable)
    result = {}
    for name, cfg in configs.items():
        if "service" in cfg:
            result[name] = {"type": "service", "service_name": cfg["service"], "launchable": True}
        else:
            launchable = os.path.isfile(cfg["exe"]) or cfg["exe"] == "python"
            result[name] = {"type": "process", "launchable": launchable, "cwd": cfg.get("cwd", "")}
    return jsonify(result)


# How long the sc/tasklist answer of a status check below is kept, when the Windows API (win_procs) gives none
_STATUS_FALLBACK_TTL = 60

# Cache for rustinel process check (avoid spawning tasklist on every request)
_rustinel_proc_cache = {"online": False, "checked_at": 0}


def _is_rustinel_running():
    """Fast check if Rustinel is running: a process snapshot through the Windows API, or, when that gives no
    answer, tasklist (cached for 60 s).
    """
    running = win_procs.image_running("rustinel.exe")
    if running is not None:
        return running
    now = time.time()
    if 0 <= now - _rustinel_proc_cache["checked_at"] < _STATUS_FALLBACK_TTL:
        return _rustinel_proc_cache["online"]
    try:
        result = _run_cmd(
            ["tasklist", "/FI", "IMAGENAME eq rustinel.exe", "/NH"],
            timeout=5
        )
        online = "rustinel.exe" in result.stdout.lower()
        _rustinel_proc_cache["online"] = online
        _rustinel_proc_cache["checked_at"] = now
        return online
    except Exception:
        _rustinel_proc_cache["online"] = False
        _rustinel_proc_cache["checked_at"] = now
        return False


def _get_rustinel_process():
    """Get detailed Rustinel process info (for detail panel only)."""
    try:
        result = _run_cmd(
            ["powershell", "-NoProfile", "-Command",
             "Get-Process -Name rustinel -ErrorAction SilentlyContinue | "
             "Select-Object Id, StartTime, WorkingSet64 | ConvertTo-Json"],
            timeout=5
        )
        if result.stdout.strip():
            data = json.loads(result.stdout.strip())
            return data
    except Exception:
        pass
    return None


# Cache for Sysmon service check
_sysmon_proc_cache = {"online": False, "checked_at": 0}


_SYSMON_SERVICES = ("Sysmon64a", "Sysmon64")    # ARM64 first, then x86/x64


def _is_sysmon_running():
    """Fast check if the Sysmon service is running: its state through the Windows API, or, when that gives no
    answer, 'sc query' (cached for 60 s).
    """
    states = [win_procs.service_state(name) for name in _SYSMON_SERVICES]
    if "running" in states:
        return True
    if None not in states:
        return False
    now = time.time()
    if 0 <= now - _sysmon_proc_cache["checked_at"] < _STATUS_FALLBACK_TTL:
        return _sysmon_proc_cache["online"]
    try:
        for svc_name in _SYSMON_SERVICES:
            result = _run_cmd(
                ["sc", "query", svc_name],
                timeout=5
            )
            if "RUNNING" in result.stdout:
                _sysmon_proc_cache["online"] = True
                _sysmon_proc_cache["checked_at"] = now
                return True
        _sysmon_proc_cache["online"] = False
        _sysmon_proc_cache["checked_at"] = now
        return False
    except Exception:
        _sysmon_proc_cache["online"] = False
        _sysmon_proc_cache["checked_at"] = now
        return False


# Cache for Fibratus check
_fibratus_proc_cache = {"online": False, "checked_at": 0}


def _is_fibratus_running():
    """Check if Fibratus is running as a service or process: through the Windows API, or, when that gives no
    answer, 'sc query' + tasklist (cached for 60 s).
    """
    if win_procs.service_state("fibratus") == "running":
        return True
    running = win_procs.image_running("fibratus.exe")
    if running is not None:
        return running
    now = time.time()
    if 0 <= now - _fibratus_proc_cache["checked_at"] < _STATUS_FALLBACK_TTL:
        return _fibratus_proc_cache["online"]
    try:
        # First try service check (fast)
        result = _run_cmd(
            ["sc", "query", "fibratus"],
            timeout=5
        )
        if "RUNNING" in result.stdout:
            _fibratus_proc_cache["online"] = True
            _fibratus_proc_cache["checked_at"] = now
            return True
        # Fallback: check if running as a process
        result = _run_cmd(
            ["tasklist", "/FI", "IMAGENAME eq fibratus.exe", "/NH"],
            timeout=5
        )
        online = "fibratus.exe" in result.stdout.lower()
        _fibratus_proc_cache["online"] = online
        _fibratus_proc_cache["checked_at"] = now
        return online
    except Exception:
        _fibratus_proc_cache["online"] = False
        _fibratus_proc_cache["checked_at"] = now
        return False


def _get_rustinel_rules():
    """Count loaded rules from Rustinel's rules directories."""
    rules_dir = os.path.join(RUSTINEL_INSTALL_DIR, "rules")
    counts = {"sigma": 0, "yara": 0, "ioc": {"hashes": 0, "ips": 0, "domains": 0, "paths": 0}}

    # Sigma rules
    sigma_dir = os.path.join(rules_dir, "sigma")
    if os.path.isdir(sigma_dir):
        for f in glob.glob(os.path.join(sigma_dir, "**", "*.yml"), recursive=True):
            counts["sigma"] += 1

    # YARA rules
    yara_dir = os.path.join(rules_dir, "yara")
    if os.path.isdir(yara_dir):
        for f in glob.glob(os.path.join(yara_dir, "**", "*.yar"), recursive=True):
            counts["yara"] += 1

    # IOC feeds
    ioc_dir = os.path.join(rules_dir, "ioc")
    if os.path.isdir(ioc_dir):
        for ioc_file, key in [("hashes.txt", "hashes"), ("ips.txt", "ips"),
                               ("domains.txt", "domains"), ("paths_regex.txt", "paths")]:
            fpath = os.path.join(ioc_dir, ioc_file)
            if os.path.isfile(fpath):
                try:
                    with open(fpath, "r") as f:
                        counts["ioc"][key] = sum(1 for line in f
                                                  if line.strip() and not line.startswith("#"))
                except IOError:
                    pass

    return counts


def _get_rustinel_version():
    """Get Rustinel version from binary."""
    exe = os.path.join(RUSTINEL_INSTALL_DIR, "rustinel.exe")
    if not os.path.isfile(exe):
        return None
    try:
        result = _run_cmd([exe, "--version"], timeout=5)
        if result.stdout.strip():
            # Format: "rustinel x.y.z" or similar
            return result.stdout.strip()
    except Exception:
        pass
    return None


def _get_rustinel_etw_providers():
    """Parse config to list ETW providers Rustinel subscribes to."""
    config_path = os.path.join(RUSTINEL_INSTALL_DIR, "config.toml")
    # Known default providers from Rustinel
    providers = [
        {"name": "Microsoft-Windows-Kernel-Process", "keywords": "0x50"},
        {"name": "Microsoft-Windows-Kernel-Network", "keywords": "0x30"},
        {"name": "Microsoft-Windows-Kernel-File", "keywords": "0xE90"},
        {"name": "Microsoft-Windows-Kernel-Registry", "keywords": "0xF000"},
        {"name": "Microsoft-Windows-DNS-Client", "keywords": "all"},
        {"name": "Microsoft-Windows-PowerShell", "keywords": "all"},
        {"name": "Microsoft-Windows-WMI-Activity", "keywords": "all"},
        {"name": "Microsoft-Windows-Service-Control-Manager", "keywords": "all"},
        {"name": "Microsoft-Windows-TaskScheduler", "keywords": "all"},
    ]
    return providers


_rustinel_info_cache = {"at": 0.0, "static": None}
_RUSTINEL_STATIC_TTL = 120   # rule counts, version: change only on reinstall/update


def _read_log_tail(path, lines=20, chunk=64 * 1024):
    """Last `lines` non-empty lines of a text file without reading all of it."""
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - chunk))
            data = f.read()
    except OSError:
        return []
    text = data.decode("utf-8", errors="ignore")
    out = [l.strip() for l in text.splitlines() if l.strip()]
    return out[-lines:]


@app.route("/api/rustinel")
def api_rustinel():
    """Get detailed Rustinel engine status, loaded rules, and configuration.

    Polled by the dashboard every 10 s. The expensive parts - counting ~740
    rule files, running rustinel --version, and a PowerShell process query
    (2-5 s, and often timing out, which made Rustinel look offline) - are
    either cached or replaced by the tasklist-based check.
    """
    now = time.time()
    static = _rustinel_info_cache["static"]
    if static is None or now - _rustinel_info_cache["at"] > _RUSTINEL_STATIC_TTL:
        static = {
            "version": _get_rustinel_version(),
            "rules": _get_rustinel_rules(),
            "etw_providers": _get_rustinel_etw_providers(),
            # Start time and memory: detail only, refreshed with the cache.
            "process": _get_rustinel_process(),
        }
        _rustinel_info_cache.update(at=now, static=static)

    log_files = sorted(glob.glob(os.path.join(RUSTINEL_ALERTS_DIR, "rustinel.log.*")),
                       reverse=True)
    recent_log_lines = _read_log_tail(log_files[0]) if log_files else []

    info = {
        "online": _is_rustinel_running(),
        "version": static["version"],
        "process": static["process"],
        "install_dir": RUSTINEL_INSTALL_DIR,
        "alerts_dir": RUSTINEL_ALERTS_DIR,
        "rules": static["rules"],
        "etw_providers": static["etw_providers"],
        "alerts_count": len(events_store.get("alerts", [])),
        "recent_log": recent_log_lines,
    }
    return jsonify(info)


_alerts_body_cache = {"entry": None}   # (version, json body, gzip body)
_alerts_body_lock = threading.Lock()

# Raw-event keys that repeat a top-level field verbatim (Rustinel stores ECS
# fields flat). They made up ~30 MB of the ~79 MB list.
_RAW_DUPLICATES = {
    "process.command_line": "command_line",
    "process.parent.command_line": "parent_command_line",
    "rule.description": "rule_description",
}


def _slim_alert(alert):
    """List form of an alert: raw without fields the alert already carries.

    The full event stays available from /api/alerts/<id>; the detail view
    loads it on demand.
    """
    raw = alert.get("raw")
    if not isinstance(raw, dict) or not raw:
        return alert
    slim_raw = {}
    trimmed = False
    for key, value in raw.items():
        dup_of = _RAW_DUPLICATES.get(key)
        if dup_of and alert.get(dup_of) == value:
            trimmed = True
            continue
        if key == "edr.match" and isinstance(value, dict) and set(value) - {"summary"}:
            # The full Sigma match is only shown in the detail view.
            slim_raw[key] = {"summary": value.get("summary")}
            trimmed = True
            continue
        slim_raw[key] = value
    if not trimmed:
        return alert
    out = dict(alert)
    out["raw"] = slim_raw
    out["raw_trimmed"] = True
    return out


@app.route("/api/alerts/<path:alert_id>")
def api_alert_detail(alert_id):
    """One alert with its complete raw event."""
    with store_lock:
        alerts = events_store.get("alerts", [])
    for a in alerts:
        if str(a.get("id")) == alert_id:
            return jsonify(a)
    return jsonify({"error": "Alert not found"}), 404


@app.route("/api/alerts")
def api_alerts():
    """Get all Rustinel/Fibratus alerts.

    The unfiltered list is polled every 5 s per open tab and is tens of MB,
    so it carries an ETag (unchanged list -> 304, no body), drops raw fields
    that duplicate the alert's own fields, and is served gzip-compressed;
    both bodies are built once per list version and shared by all clients.
    """
    filtered = any(request.args.get(k) for k in ("severity", "engine", "pid", "since", "detonated", "limit"))
    if not filtered:
        with store_lock:
            alerts = events_store.get("alerts", [])
            version = events_store.get("alerts_version") or _alerts_version(alerts)
        etag = f'"{version}"'
        if request.headers.get("If-None-Match") == etag:
            resp = app.response_class(status=304)
        else:
            with _alerts_body_lock:
                # Version and bodies are swapped together, so a client can
                # never receive one list's body under another list's ETag.
                cached = _alerts_body_cache.get("entry")
                if not cached or cached[0] != version:
                    import gzip
                    body = json.dumps([_slim_alert(a) for a in alerts]).encode("utf-8")
                    cached = (version, body, gzip.compress(body, compresslevel=5))
                    _alerts_body_cache["entry"] = cached
            if "gzip" in request.headers.get("Accept-Encoding", "").lower():
                resp = app.response_class(cached[2], mimetype="application/json")
                resp.headers["Content-Encoding"] = "gzip"
            else:
                resp = app.response_class(cached[1], mimetype="application/json")
            resp.headers["Vary"] = "Accept-Encoding"
        resp.headers["ETag"] = etag
        resp.headers["Cache-Control"] = "no-cache"
        return resp

    with store_lock:
        alerts = events_store.get("alerts", [])
    # Filter by severity/engine/detonated if requested
    severity = request.args.get("severity")
    engine = request.args.get("engine")
    pid = request.args.get("pid", type=int)
    since = request.args.get("since")  # ISO timestamp - only alerts after this time
    detonated = request.args.get("detonated")

    if severity:
        alerts = [a for a in alerts if a.get("severity", "").lower() == severity.lower()]
    if engine:
        alerts = [a for a in alerts if a.get("engine", "").lower() == engine.lower()]
    if detonated and detonated.lower() in ("true", "1", "yes"):
        alerts = [a for a in alerts if a.get("detonated")]
    if pid:
        alerts = [a for a in alerts if a.get("pid") == pid]
    if since:
        # Compare as instants: alert timestamps mix "Z", "+02:00" and naive
        # local times; comparing those as datetimes raised and fell back to a
        # string comparison that was wrong across time zones.
        since_t = _to_epoch(since)
        if since_t is None:
            return jsonify({"error": "since must be an ISO-8601 timestamp"}), 400
        alerts = [a for a in alerts if (_to_epoch(a.get("timestamp")) or 0) >= since_t]

    limit = request.args.get("limit", type=int)
    if limit:
        # Newest first, so a limit keeps the recent end of the list.
        alerts = sorted(alerts, key=lambda a: _to_epoch(a.get("timestamp")) or 0, reverse=True)[:limit]
        return jsonify([_slim_alert(a) for a in alerts])

    return jsonify(alerts)


@app.route("/api/processes")
def api_processes():
    """Get process tree built from alerts.
    
    Query params:
        max: Maximum number of processes to return (default: 200, 0=unlimited)
        min_threats: Minimum threat count to include (default: 1)
        sort: Sort order - 'threats' (default), 'recent', 'severity'
        detonated: If 'true', only return detonated processes
        include_parents: If 'true' (default), include parent processes for context
    """
    max_procs = request.args.get("max", 200, type=int)
    min_threats = request.args.get("min_threats", 1, type=int)
    sort_by = request.args.get("sort", "threats")
    detonated_only = request.args.get("detonated", "").lower() == "true"
    include_parents = request.args.get("include_parents", "true").lower() != "false"

    with store_lock:
        all_processes = events_store.get("processes", {})

    if not all_processes:
        return jsonify({})

    # Filter by minimum threats
    filtered = {
        pid: proc for pid, proc in all_processes.items()
        if (proc.get("activity", {}).get("threats", 0) >= min_threats)
    }

    # Filter by detonated if requested
    if detonated_only:
        filtered = {pid: proc for pid, proc in filtered.items() if proc.get("detonated")}

    # Sort to prioritize interesting processes
    severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}

    def sort_key(item):
        pid, proc = item
        if sort_by == "recent":
            return proc.get("last_seen", "")
        elif sort_by == "severity":
            max_sev = 0
            for alert in proc.get("alerts", []):
                sev = severity_order.get(alert.get("severity", "unknown"), 0)
                if sev > max_sev:
                    max_sev = sev
            return (max_sev, proc.get("activity", {}).get("threats", 0))
        else:  # threats (default)
            return proc.get("activity", {}).get("threats", 0)

    sorted_procs = sorted(filtered.items(), key=sort_key, reverse=True)

    # Apply limit (0 = no limit)
    if max_procs > 0:
        selected_pids = set(pid for pid, _ in sorted_procs[:max_procs])

        # Include parent processes for graph context (not counted toward limit)
        if include_parents:
            parents_to_add = set()
            for pid in list(selected_pids):
                proc = all_processes.get(pid, {})
                pkey = proc.get("parent_key")
                if pkey and pkey in all_processes and pkey not in selected_pids:
                    parents_to_add.add(pkey)
            selected_pids.update(parents_to_add)

        result = {pid: proc for pid, proc in all_processes.items() if pid in selected_pids}
    else:
        result = filtered

    # Strip the full alert objects from response to reduce payload size
    # (keep only essential fields for graph rendering)
    compact_result = {}
    for pid, proc in result.items():
        compact_proc = dict(proc)
        # Reduce alerts to lightweight format (just timestamp + severity for time filtering)
        if compact_proc.get("alerts"):
            compact_proc["alerts"] = [
                {"timestamp": a.get("timestamp", ""), "severity": a.get("severity", "unknown"),
                 "rule_name": a.get("rule_name", ""), "category": a.get("category", "")}
                for a in compact_proc["alerts"]
            ]
        # Remove raw field from alerts to save bandwidth
        compact_result[pid] = compact_proc

    return jsonify(compact_result)


def _basename(path):
    """Return the last path component of a Windows/Unix path."""
    if not path:
        return ""
    return path.replace("/", "\\").rstrip("\\").split("\\")[-1] or path


def _proc_max_severity(proc):
    """Highest alert severity for a process (as string)."""
    order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}
    best = "unknown"
    for a in proc.get("alerts", []):
        sev = (a.get("severity") or "unknown").lower()
        if order.get(sev, 0) > order.get(best, 0):
            best = sev
    return best


_PROCESS_MAP_TTL = 5         # seconds a built process map is handed out again before Sysmon is read anew
_process_map_lock = threading.Lock()
_process_map_cache = {"at": None, "map": None, "events": None}


def _build_full_process_map():
    """Merge the authoritative Sysmon EID-1 process tree with alert-derived
    enrichment into a single {pid(str): proc} map with a `children` list.

    Returns (proc_map, sysmon_events) where sysmon_events is the raw event list
    (all relevant EIDs) so the caller can attach scoped activity. If Sysmon is
    unavailable locally, falls back to the alert-only process tree. The result is
    kept for 5 s (each read starts a wevtutil); every caller gets a copy of its own.
    """
    with _process_map_lock:
        held = _process_map_cache
        now = time.time()
        if held["at"] is None or not 0 <= now - held["at"] < _PROCESS_MAP_TTL:
            sysmon_events = []
            if _is_sysmon_running():
                # One query covering process-create + all activity EIDs we render.
                sysmon_events = _read_sysmon_events(
                    max_events=4000,
                    event_ids=[1, 3, 8, 11, 12, 13, 14, 22],
                )
                if not isinstance(sysmon_events, list):
                    sysmon_events = []
                # Events with an "error" key mean the query failed — ignore them.
                sysmon_events = [e for e in sysmon_events if isinstance(e, dict) and "error" not in e]
            held.update(at=now, map=_process_map_from(sysmon_events), events=sysmon_events)
        return _process_map_copy(held["map"]), list(held["events"])


def _process_map_copy(proc_map):
    """A copy of `proc_map` whose nodes, with their children lists and activity counts, are the caller's own."""
    out = {}
    for key, node in proc_map.items():
        node = dict(node)
        for field in ("children", "activity", "detonation_sources"):
            if isinstance(node.get(field), (list, dict)):
                node[field] = copy.copy(node[field])
        out[key] = node
    return out


def _process_map_from(sysmon_events, alert_procs=None):
    """The {key: proc} map with `children` links of `_build_full_process_map`, from the Sysmon events given
    (their ProcessCreate and ProcessTerminate records) merged with the alert tree. `alert_procs` is that
    {key: proc} tree; without it the live one in `events_store` is used."""
    proc_map = {}
    if sysmon_events:
        # One node per ProcessCreate (EID 1): each is a distinct process,
        # even when Windows handed out the same PID again later.
        groups = {}
        for ev in sysmon_events:
            if ev.get("event_id") != 1:
                continue
            pid = ev.get("pid")
            if pid is None or str(pid) == "":
                continue
            pid = str(pid)
            ts = ev.get("timestamp", "")
            ppid = ev.get("parent_pid")
            groups.setdefault(pid, []).append({
                "pid": pid,
                "name": _basename(ev.get("image", "")) or "unknown",
                "image": ev.get("image", ""),
                "command_line": ev.get("commandline", ""),
                "user": ev.get("user", ""),
                "parent_pid": str(ppid) if ppid not in (None, "") else None,
                # Sysmon writes "-" when it does not know the parent.
                "parent_name": "" if (ev.get("parent_image") or "-") == "-" else _basename(ev["parent_image"]),
                "integrity": ev.get("integrity", ""),
                "hashes": ev.get("hashes", ""),
                "started": ts,
                "first_seen": ts,
                "last_seen": ts,
                "exit_time": None,
                "children": [],
                "activity": {"file": 0, "network": 0, "dns": 0, "registry": 0,
                             "injection": 0, "threats": 0},
                "alerts_count": 0,
                "severity": "unknown",
                "detonated": False,
                "detonation_sources": [],
                "source": "sysmon",
            })
        for lst in groups.values():
            lst.sort(key=lambda n: _to_epoch(n["started"]) or 0)
        proc_map = _instance_keys(groups)
        # Process exits (EID 5) close the instance that was running.
        exits = _PidInstances(proc_map)
        for ev in sysmon_events:
            if ev.get("event_id") == 5 and ev.get("pid") not in (None, ""):
                k = exits.resolve(ev["pid"], ev.get("timestamp"))
                if k and not proc_map[k].get("exit_time"):
                    proc_map[k]["exit_time"] = ev.get("timestamp")

    # Merge alert-derived enrichment (threats, severity, detonation, activity).
    if alert_procs is None:
        with store_lock:
            alert_procs = dict(events_store.get("processes", {}))

    sysmon_instances = _PidInstances(proc_map)
    for akey, aproc in alert_procs.items():
        pid = str(aproc.get("pid", akey))
        # The Sysmon instance alive when this alert instance was first seen,
        # if it runs the same image - otherwise it is a different process.
        node = None
        skey = sysmon_instances.resolve(pid, aproc.get("first_seen"))
        if skey and proc_map[skey].get("source") == "sysmon":
            a_img = (aproc.get("image") or "").lower()
            s_img = (proc_map[skey].get("image") or "").lower()
            if not a_img or not s_img or a_img == s_img:
                node = proc_map[skey]
        if node is None:
            # Alert-only process (no Sysmon ProcessCreate seen) — include it.
            node = {
                "pid": pid,
                "name": aproc.get("name", "unknown"),
                "image": aproc.get("image", ""),
                "command_line": aproc.get("command_line", ""),
                "user": aproc.get("user", ""),
                "parent_pid": str(aproc["parent_pid"]) if aproc.get("parent_pid") not in (None, "") else None,
                "parent_name": aproc.get("parent_name", ""),
                "integrity": aproc.get("integrity", ""),
                "hashes": "",
                "first_seen": aproc.get("first_seen", ""),
                "last_seen": aproc.get("last_seen", ""),
                "exit_time": aproc.get("exit_time"),
                "children": [],
                "activity": {"file": 0, "network": 0, "dns": 0, "registry": 0,
                             "injection": 0, "threats": 0},
                "alerts_count": 0,
                "severity": "unknown",
                "detonated": False,
                "detonation_sources": [],
                "source": "alert",
            }
            key = akey if akey not in proc_map else f"{pid}@{int(_to_epoch(aproc.get('first_seen')) or 0)}"
            while key in proc_map:
                key += "+"
            node["key"] = key
            proc_map[key] = node
        else:
            node["source"] = "sysmon+alert"
            # Prefer alert parent linkage if Sysmon lacked one.
            if not node.get("parent_pid") and aproc.get("parent_pid") not in (None, ""):
                node["parent_pid"] = str(aproc["parent_pid"])
            if not node.get("name") or node["name"] == "unknown":
                node["name"] = aproc.get("name", node["name"])
            if not node.get("image"):
                node["image"] = aproc.get("image", "")
            if not node.get("command_line"):
                node["command_line"] = aproc.get("command_line", "")

        # Enrichment from the alert tree.
        act = aproc.get("activity", {})
        node["activity"]["threats"] = act.get("threats", 0)
        node["activity"]["file"] = act.get("file", 0)
        node["activity"]["network"] = act.get("network", 0)
        node["activity"]["dns"] = act.get("dns", 0)
        node["activity"]["registry"] = act.get("registry", 0)
        node["activity"]["injection"] = act.get("injection", 0)
        node["alerts_count"] = len(aproc.get("alerts", []))
        node["severity"] = _proc_max_severity(aproc)
        node["detonated"] = bool(aproc.get("detonated"))
        node["detonation_sources"] = aproc.get("detonation_sources", [])
        if aproc.get("exit_time"):
            node["exit_time"] = aproc["exit_time"]
        if aproc.get("last_seen") and aproc["last_seen"] > (node.get("last_seen") or ""):
            node["last_seen"] = aproc["last_seen"]

    # Rebuild children links across the merged map, instance to instance.
    instances = _PidInstances(proc_map)
    for node in proc_map.values():
        node["children"] = []
        node["parent_key"] = None
    stubs = {}
    for key, node in list(proc_map.items()):
        ppid = node.get("parent_pid")
        if not ppid or str(ppid) == str(node.get("pid")):
            continue
        pkey = instances.resolve(ppid, node.get("started") or node.get("first_seen"),
                                 image=node.get("parent_name"))
        if pkey and pkey != key:
            node["parent_key"] = pkey
            proc_map[pkey]["children"].append(key)
        elif node.get("parent_name"):
            # Parent started before the event window (e.g. the agent that
            # launched the sample): a stub with the name Sysmon reported.
            sid = f"{ppid}~{node['parent_name'].lower()}"
            stub_key = stubs.get(sid)
            if stub_key is None:
                t = _to_epoch(node.get("started") or node.get("first_seen"))
                stub_key = str(ppid) if str(ppid) not in proc_map else f"{ppid}@{int(t) if t is not None else 0}"
                while stub_key in proc_map:
                    stub_key += "+"
                stubs[sid] = stub_key
                proc_map[stub_key] = {
                    "pid": str(ppid), "key": stub_key, "name": node["parent_name"], "image": "",
                    "command_line": "", "user": "", "parent_pid": None, "parent_key": None,
                    "parent_name": "", "integrity": "", "hashes": "", "first_seen": "",
                    "last_seen": "", "exit_time": None, "children": [],
                    "activity": {"file": 0, "network": 0, "dns": 0, "registry": 0,
                                 "injection": 0, "threats": 0},
                    "alerts_count": 0, "severity": "unknown", "detonated": False,
                    "detonation_sources": [], "source": "sysmon-parent", "is_stub": True,
                }
            node["parent_key"] = stub_key
            proc_map[stub_key]["children"].append(key)

    return proc_map


@app.route("/api/process-graph")
def api_process_graph():
    """Focused process-graph drilldown rooted on a single PID.

    Query params:
        pid: root process id (required)
        down_depth: descendant depth to expand (default 0 = unlimited)
        up_depth: ancestor levels to include (default 0 = all the way to root)
        max_nodes: safety cap on total process nodes (default 400)
        run: submission id: the tree saved during that run instead of the live log

    Returns the root's ancestor chain + descendant subtree plus the network,
    DNS, file, registry, injection and named pipe activity scoped to that
    process set.
    """
    root_pid = request.args.get("pid", type=str)
    if not root_pid:
        return jsonify({"error": "pid parameter is required"}), 400
    root_pid = str(root_pid)
    down_depth = request.args.get("down_depth", 0, type=int)
    up_depth = request.args.get("up_depth", 0, type=int)
    max_nodes = request.args.get("max_nodes", 400, type=int)
    run_id = request.args.get("run") or None
    record = _run_trees.load(run_id) if run_id else None

    # If Sysmon is offline locally, proxy to the VM (same codebase there).
    if record is None and not _is_sysmon_running() and VM_WEBUI_URL:
        try:
            r = _vm_get("/api/process-graph",
                             params=request.args, timeout=15)
            if r.status_code == 200:
                return jsonify(r.json())
        except Exception:
            pass

    if run_id:
        if record is None:
            return jsonify(_graph_not_found(root_pid, f"Saved run {run_id} not found")), 404
        events = record.get("ancestors", []) + record.get("events", [])
        proc_map = _run_process_map(record)
        body, status = _graph_payload(proc_map, events, root_pid, down_depth, up_depth,
                                      max_nodes, at=request.args.get("at"), pipe_events=events)
        if status == 200:
            body.update(source="saved run", run=run_id, saved_at=record.get("last_read"),
                        ended_reason=record.get("ended_reason"))
            sample = body["processes"].get(_run_root_key(proc_map, record))
            if sample is not None:
                sample["run"] = _run_info(dict(record, id=record.get("submission_id"),
                                               timestamp=record.get("started_at")))
        return jsonify(body), status

    proc_map, sysmon_events = _build_full_process_map()
    body, status = _graph_payload(proc_map, sysmon_events, root_pid, down_depth, up_depth, max_nodes,
                                  at=request.args.get("at"))
    return jsonify(body), status


def _run_process_map(record):
    """The process map of a saved run: its ancestors and events, enriched with the alert processes it saved."""
    return _process_map_from(record.get("ancestors", []) + record.get("events", []),
                             alert_procs=dict(record.get("alerts") or {}))


def _graph_not_found(root_pid, error):
    return {
        "error": error,
        "root_pid": root_pid,
        "processes": {}, "network": [], "dns": [],
        "files": [], "registry": [], "injections": [], "pipes": [],
    }


def _graph_payload(proc_map, sysmon_events, root_pid, down_depth, up_depth, max_nodes, at=None, pipe_events=None):
    """The /api/process-graph body around `root_pid` in `proc_map`, and its status: (body, 200), or (body, 404)
    when no process is found. The activity comes from `sysmon_events`; the named pipes from the EID 17/18 among
    `pipe_events`, or, without them, from a query of the live log (`_graph_pipes`)."""
    # "pid" may be an instance key ("1234@1789...") or a plain PID. With `at`
    # (e.g. an alert's timestamp) a plain PID resolves to the process that
    # had it at that moment rather than its newest holder.
    if at or root_pid not in proc_map:
        resolved = _PidInstances(proc_map).resolve_key(root_pid, at)
        if resolved:
            root_pid = resolved

    if root_pid not in proc_map:
        return _graph_not_found(root_pid, f"Process {root_pid} not found"), 404

    selected = {}  # pid -> role metadata

    # Ancestors: walk the parent instances up.
    ancestors = []
    cur = proc_map[root_pid].get("parent_key")
    seen_anc = {root_pid}
    level = 0
    while cur and cur in proc_map and cur not in seen_anc:
        if up_depth and level >= up_depth:
            break
        ancestors.append(cur)
        seen_anc.add(cur)
        level += 1
        cur = proc_map[cur].get("parent_key")
    for i, apid in enumerate(ancestors):
        selected[apid] = {"is_root": False, "is_ancestor": True, "depth": -(i + 1)}

    # Root + descendants: BFS down children.
    selected[root_pid] = {"is_root": True, "is_ancestor": False, "depth": 0}
    truncated = False
    queue = [(root_pid, 0)]
    while queue:
        pid, depth = queue.pop(0)
        if down_depth and depth >= down_depth:
            continue
        for child in proc_map[pid].get("children", []):
            if child in selected:
                continue
            if len(selected) >= max_nodes:
                truncated = True
                break
            selected[child] = {"is_root": False, "is_ancestor": False, "depth": depth + 1}
            queue.append((child, depth + 1))
        if len(selected) >= max_nodes:
            truncated = True
            break

    selected_pids = set(selected.keys())

    # Assemble process payload (children restricted to the selected set).
    processes = {}
    for pid in selected_pids:
        node = dict(proc_map[pid])
        node["children"] = [c for c in node.get("children", []) if c in selected_pids]
        node.update(selected[pid])
        processes[pid] = node

    # Attach static-scan verdicts (EMBER/capa/ThreatCheck/DefenderCheck) matched
    # to each process by image SHA256, for graph verdict badges + detail panel.
    scan_by_sha, _ = _scan_index()
    for node in processes.values():
        node["scans"] = _scans_for_node(node, scan_by_sha)
    # the run of a submission each process is, which is where its memory scans are found
    try:
        with submissions_lock:
            subs = _load_submissions()
    except Exception:
        subs = []
    for node in processes.values():
        node["run"] = _run_of(node, subs)

    # Scope activity events to the selected process instances. Events carry a
    # PID and a time; the instance alive at that time owns the event, so a
    # later process that reused the PID does not inherit them.
    instances = _PidInstances(proc_map)
    network, dns, files, registry, injections = [], [], [], [], []
    for ev in sysmon_events:
        eid = ev.get("event_id")
        if eid not in (3, 8, 11, 12, 13, 14, 22):
            continue
        ts = ev.get("timestamp", "")
        key = instances.resolve(ev.get("pid"), ts) if ev.get("pid") is not None else None
        pid = str(ev.get("pid")) if ev.get("pid") is not None else ""
        if eid == 3 and key in selected_pids:
            network.append({"pid": pid, "key": key, "dst_ip": ev.get("dst_ip", ""),
                            "dst_port": ev.get("dst_port", ""),
                            "dst_hostname": ev.get("dst_hostname", ""),
                            "protocol": ev.get("protocol", "tcp"),
                            "timestamp": ts})
        elif eid == 22 and key in selected_pids:
            dns.append({"pid": pid, "key": key, "query": ev.get("query", ""),
                        "result": ev.get("result", ""), "timestamp": ts})
        elif eid == 11 and key in selected_pids:
            files.append({"pid": pid, "key": key, "target": ev.get("target", ""), "timestamp": ts})
        elif eid in (12, 13, 14) and key in selected_pids:
            registry.append({"pid": pid, "key": key, "target": ev.get("target", ""),
                             "details": ev.get("details", ""), "timestamp": ts})
        elif eid == 8:
            spid = str(ev.get("source_pid")) if ev.get("source_pid") is not None else pid
            tpid = str(ev.get("target_pid")) if ev.get("target_pid") is not None else ""
            skey = instances.resolve(spid, ts)
            tkey = instances.resolve(tpid, ts)
            if skey in selected_pids and tkey in selected_pids:
                injections.append({"source_pid": spid, "target_pid": tpid,
                                   "source_key": skey, "target_key": tkey,
                                   "target_image": ev.get("target_image", ""),
                                   "timestamp": ts})

    if pipe_events is None:
        pipes, pipes_truncated, pipes_error = _graph_pipes(proc_map, selected, instances)
    else:
        pipes, pipes_truncated, pipes_error = _graph_pipes_of(pipe_events, selected, instances)
    return {
        "root_pid": root_pid,
        "truncated": truncated,
        "node_count": len(processes),
        "processes": processes,
        "network": network,
        "dns": dns,
        "files": files,
        "registry": registry,
        "injections": injections,
        "pipes": pipes,
        "pipes_truncated": pipes_truncated,
        **({"pipes_error": pipes_error} if pipes_error else {}),
    }, 200


_GRAPH_PIPE_MAX_PIDS = 50
_PIPE_XPATH_PIDS = 20           # PIDs per XPath query, keeps the query simple
_GRAPH_PIPE_MAX_EVENTS = 2000


def _instance_window(nodes):
    """(since, until) ISO strings spanning the lifetimes of `nodes` with 60 s
    slack; None for an open end (no known start, or one is still running)."""
    starts, ends, open_ended = [], [], False
    for node in nodes:
        t = _to_epoch(node.get("started") or node.get("first_seen"))
        if t is not None:
            starts.append(t)
        end = _to_epoch(node.get("superseded_at") or node.get("exit_time"))
        if end is None:
            open_ended = True
        else:
            ends.append(max(end, _to_epoch(node.get("last_seen")) or end))
    since = (datetime.datetime.fromtimestamp(min(starts) - 60).astimezone().isoformat()
             if starts else None)
    until = (datetime.datetime.fromtimestamp(max(ends) + 60).astimezone().isoformat()
             if ends and not open_ended else None)
    return since, until


def _graph_pipes(proc_map, selected, instances):
    """Sysmon EID 17/18 of the selected process instances.

    Returns (pipes, truncated, error). Root and descendants are queried apart
    from ancestors, each chunk over only its own instances' lifetimes: a
    long-running ancestor (explorer, the agent) must neither widen the
    sample's window nor fill its event cap. The web UI's own PID is skipped.
    Events are attributed with `instances.resolve`, so other holders of a
    PID are dropped.
    """
    if not _is_sysmon_running():
        return [], False, None
    self_pid = os.getpid()
    order = sorted(selected, key=lambda k: (selected[k].get("depth", 0) < 0,
                                            abs(selected[k].get("depth", 0))))
    by_pid, own, ancestor = {}, [], []
    truncated = False
    for key in order:
        node = proc_map.get(key) or {}
        pid = str(node.get("pid") or "")
        if not pid.isdigit() or pid == str(self_pid):
            continue
        if pid not in by_pid:
            if len(by_pid) >= _GRAPH_PIPE_MAX_PIDS:
                truncated = True
                continue
            by_pid[pid] = []
            (ancestor if selected[key].get("depth", 0) < 0 else own).append(pid)
        by_pid[pid].append(node)
    if not by_pid:
        return [], truncated, None

    chunks = [group[i:i + _PIPE_XPATH_PIDS] for group in (own, ancestor)
              for i in range(0, len(group), _PIPE_XPATH_PIDS)]
    sigs = pipe_analysis.default_signatures()
    out, errors, seen = [], [], set()
    for chunk in chunks:
        since, until = _instance_window([n for p in chunk for n in by_pid[p]])
        raw = _read_sysmon_events(event_ids=[17, 18], since=since, until=until,
                                  pid=chunk, max_events=_GRAPH_PIPE_MAX_EVENTS)
        raw = raw if isinstance(raw, list) else []
        if len(raw) >= _GRAPH_PIPE_MAX_EVENTS:
            truncated = True
        errors += _graph_pipe_rows(raw, selected, instances, sigs, self_pid, seen, out)
    out.sort(key=lambda p: _to_epoch(p["timestamp"]) or 0.0)
    return out, truncated, (errors[0] if errors and not out else None)


def _graph_pipes_of(events, selected, instances):
    """`_graph_pipes` from the EID 17/18 among `events` (a saved run) instead of a query of the live log."""
    out = []
    _graph_pipe_rows([e for e in events if isinstance(e, dict) and e.get("event_id") in (17, 18)], selected,
                     instances, pipe_analysis.default_signatures(), None, set(), out)
    out.sort(key=lambda p: _to_epoch(p["timestamp"]) or 0.0)
    return out, False, None


def _graph_pipe_rows(raw, selected, instances, sigs, self_pid, seen, out):
    """Append to `out` the graph's pipe entry of each pipe event in `raw` that a selected instance made, once per
    (instance, pipe, action, time) in `seen`; returns the errors among `raw`."""
    errors = []
    for ev in raw:
        if isinstance(ev, dict) and "error" in ev:
            errors.append(str(ev["error"]))
            continue
        if not isinstance(ev, dict) or \
                ev.get("type") not in ("PipeCreated", "PipeConnected") or \
                pipe_analysis.is_ignored(ev, self_pid):
            continue
        ts = ev.get("timestamp", "")
        key = instances.resolve(ev.get("pid"), ts)
        if key not in selected:
            continue
        name = pipe_analysis.canonical_name(ev.get("pipe") or "")
        action = "created" if ev["type"] == "PipeCreated" else "connected"
        if (key, name, action, ts) in seen:
            continue
        seen.add((key, name, action, ts))
        hit = pipe_analysis.match_signature(name, sigs)
        out.append({"key": key, "pid": str(ev.get("pid")), "pipe": name,
                    "action": action, "family": hit["family"] if hit else None,
                    "timestamp": ts})
    return errors


@app.route("/api/pipes")
def api_pipes():
    """Sysmon named pipe events (EID 17/18).

    Query params: pid, key (process instance key; only that instance's
    events, window defaults to its lifetime), since (default: one hour ago),
    until, name (case-insensitive substring of the pipe name; a leading
    backslash anchors it at the start), max (default 500).
    """
    since = request.args.get("since") or None
    until = request.args.get("until") or None
    for label, value in (("since", since), ("until", until)):
        if value and _to_epoch(value) is None:
            return jsonify({"error": f"invalid {label}: {value}"}), 400
    raw_pid = (request.args.get("pid") or "").strip()
    if raw_pid and not raw_pid.isdigit():
        return jsonify({"error": f"invalid pid: {raw_pid}"}), 400
    pid = int(raw_pid) if raw_pid else None
    key = request.args.get("key")
    max_events = max(1, min(request.args.get("max", 500, type=int) or 500, 5000))
    raw_name = request.args.get("name") or ""

    if not _is_sysmon_running():
        try:
            r = _vm_get("/api/pipes", params=request.args, timeout=15)
            if r.status_code == 200:
                return jsonify(r.json())
        except Exception:
            pass
        return jsonify({"events": [], "since": since, "available": False,
                        "reason": "Sysmon not running"})

    instance_key, instances = None, None
    if key:
        proc_map, _ = _build_full_process_map()
        instances = _PidInstances(proc_map)
        instance_key = instances.resolve_key(key)
        if not instance_key or instance_key not in proc_map:
            return jsonify({"error": f"Process {key} not found", "events": [], "since": since}), 404
        node = proc_map[instance_key]
        pid = int(node["pid"])
        if not since:
            since, life_until = _instance_window([node])
            until = until or life_until
    if not since:
        since = (datetime.datetime.now().astimezone() - datetime.timedelta(hours=1)).isoformat()

    needle = pipe_analysis.canonical_name(raw_name).lower() if raw_name else ""
    if raw_name and not raw_name.startswith("\\"):
        needle = needle.lstrip("\\")

    raw = _read_sysmon_events(event_ids=[17, 18], since=since, until=until, pid=pid,
                              max_events=max_events)
    raw = raw if isinstance(raw, list) else []
    errors = [e for e in raw if isinstance(e, dict) and "error" in e]
    sigs = pipe_analysis.default_signatures()
    self_pid = os.getpid()
    events = []
    for ev in raw:
        if not isinstance(ev, dict) or "error" in ev or pipe_analysis.is_ignored(ev, self_pid):
            continue
        name = pipe_analysis.canonical_name(ev.get("pipe") or "")
        if needle and needle not in name.lower():
            continue
        if instances is not None:
            if instances.resolve(ev.get("pid"), ev.get("timestamp")) != instance_key:
                continue
        hit = pipe_analysis.match_signature(name, sigs)
        events.append(dict(ev, pipe=name, family=hit["family"] if hit else None,
                           **({"key": instance_key} if instance_key else {})))
    body = {"events": events, "since": since, "truncated": len(raw) >= max_events}
    if errors and not events:
        body["error"] = errors[0]["error"]
    return jsonify(body)


# --- Named pipe interception ---
PIPE_SESSIONS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pipe_sessions")
_INTERCEPT_FIELDS = {"pattern", "mode", "how", "match", "squat", "max_duration",
                     "hold_timeout", "pipe_mode"}
_intercept = None
_intercept_lock = threading.Lock()
# JSON bodies of the interception routes; an edit carries at most 1 MiB as
# base64. Not a global MAX_CONTENT_LENGTH: sample and dump uploads are larger.
_INTERCEPT_MAX_BODY = 2 * 1024 * 1024


def _intercept_body_too_large():
    if (request.content_length or 0) > _INTERCEPT_MAX_BODY:
        return jsonify({"error": f"request body exceeds {_INTERCEPT_MAX_BODY} bytes"}), 413
    return None


def _get_intercept():
    """The interception manager, created on first use (no threads at import)."""
    global _intercept
    with _intercept_lock:
        if _intercept is None:
            backend = pipe_proxy.Win32PipeBackend() if os.name == "nt" \
                else pipe_proxy.FakePipeBackend()
            _intercept = pipe_proxy.InterceptManager(backend, store_dir=PIPE_SESSIONS_DIR)
            atexit.register(_intercept.shutdown)
        return _intercept


def _unknown_session(sid):
    return jsonify({"error": f"Interception session {sid} not found"}), 404


def _int_arg(name, default):
    raw = request.args.get(name)
    if raw is None or raw == "":
        return default
    try:
        return int(raw)
    except ValueError:
        raise ValueError(f"invalid {name}: {raw}") from None


@app.route("/api/pipes/intercept", methods=["GET", "POST"])
def api_pipes_intercept():
    """List interception sessions, or start one.

    POST body (JSON): pattern (required), mode (observe|hold, default observe),
    how (attach|arm, default attach), match (exact|prefix|regex, default
    exact), squat (bool), max_duration, hold_timeout (seconds), pipe_mode
    (byte|message; skips probing the real server for its mode).
    """
    if request.method == "GET":
        return jsonify({"sessions": _get_intercept().list()})
    too_large = _intercept_body_too_large()
    if too_large:
        return too_large
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "JSON object body required"}), 400
    unknown = sorted(set(body) - _INTERCEPT_FIELDS)
    if unknown:
        return jsonify({"error": f"unknown field(s): {', '.join(unknown)}"}), 400
    squat = body.get("squat", False)
    if not isinstance(squat, bool):
        return jsonify({"error": "squat must be true or false"}), 400
    kwargs = {k: body[k] for k in ("max_duration", "hold_timeout", "pipe_mode") if k in body}
    try:
        session = _get_intercept().start(
            body.get("pattern"), body.get("mode", "observe"), body.get("how", "attach"),
            body.get("match", "exact"), squat=squat, **kwargs)
    except pipe_proxy.SessionLimitError as e:
        return jsonify({"error": str(e)}), 429
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    return jsonify(session), 201


@app.route("/api/pipes/intercept/<sid>", methods=["GET", "DELETE"])
def api_pipes_intercept_session(sid):
    """One interception session; DELETE ends it (held messages are forwarded)."""
    m = _get_intercept()
    try:
        return jsonify(m.stop(sid) if request.method == "DELETE" else m.get(sid))
    except KeyError:
        return _unknown_session(sid)


@app.route("/api/pipes/intercept/<sid>/messages")
def api_pipes_intercept_messages(sid):
    """Recorded messages with seq > after (default 0), at most limit (default 200, max 1000)."""
    try:
        after, limit = _int_arg("after", 0), _int_arg("limit", 200)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    try:
        return jsonify({"messages": _get_intercept().messages(sid, after=after, limit=limit)})
    except KeyError:
        return _unknown_session(sid)


@app.route("/api/pipes/intercept/<sid>/messages/<int:seq>", methods=["POST"])
def api_pipes_intercept_act(sid, seq):
    """Decide a held message. Body: {"action": "forward"|"drop"|"edit", "data_b64"}."""
    too_large = _intercept_body_too_large()
    if too_large:
        return too_large
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "JSON object body required"}), 400
    try:
        return jsonify(_get_intercept().act(sid, seq, body.get("action"), body.get("data_b64")))
    except KeyError:
        return _unknown_session(sid)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@app.route("/api/pipes/intercept/<sid>/release", methods=["POST"])
def api_pipes_intercept_release(sid):
    """Forward every held message of the session."""
    m = _get_intercept()
    try:
        m.get(sid)
        return jsonify({"released": m.release_all(sid)})
    except KeyError:
        return _unknown_session(sid)


@app.route("/api/pipes/intercept/<sid>/export")
def api_pipes_intercept_export(sid):
    """Session metadata and every recorded message as a JSON download."""
    try:
        doc = _get_intercept().export(sid)
    except KeyError:
        return _unknown_session(sid)
    except (OSError, ValueError) as e:
        return jsonify({"error": f"export failed: {e}"}), 500
    data = json.dumps(doc, indent=1)
    # Recorded bytes come from the sample; never let a browser render them here.
    return (data, 200, {
        "Content-Type": "application/octet-stream",
        "Content-Disposition": f'attachment; filename="pipe-session-{sid}.json"',
        "Content-Security-Policy": "sandbox; default-src 'none'",
        "X-Content-Type-Options": "nosniff",
    })


@app.route("/api/process-graph/roots")
def api_process_graph_roots():
    """Candidate root processes for the drilldown landing picker:
    detonated samples and highest-threat processes."""
    with store_lock:
        procs = dict(events_store.get("processes", {}))

    candidates = []
    for pid, proc in procs.items():
        threats = proc.get("activity", {}).get("threats", 0)
        detonated = bool(proc.get("detonated"))
        if threats <= 0 and not detonated:
            continue
        candidates.append({
            "pid": str(pid),                  # instance key, used to focus
            "os_pid": str(proc.get("pid", pid)),
            "name": proc.get("name", "unknown"),
            "image": proc.get("image", ""),
            "threats": threats,
            "severity": _proc_max_severity(proc),
            "detonated": detonated,
            "detonation_sources": proc.get("detonation_sources", []),
            "children_count": len(proc.get("children", [])),
            "first_seen": proc.get("first_seen", ""),
        })

    # Detonated first, then by threat count.
    candidates.sort(key=lambda c: (c["detonated"], c["threats"]), reverse=True)
    return jsonify(candidates[:50])


@app.route("/api/graph/samples")
def api_graph_samples():
    """Submitted + scanned files for the graph landing 'Samples' rail. Includes
    files that were only statically scanned and never executed, so a
    static-only sample (e.g. a ransomware binary we must not detonate) is still
    visible with its EMBER/capa/ThreatCheck verdicts."""
    if not _is_sysmon_running() and VM_WEBUI_URL:
        try:
            r = _vm_get("/api/graph/samples", timeout=15)
            if r.status_code == 200:
                return jsonify(r.json())
        except Exception:
            pass
    proc_map, _ = _build_full_process_map()
    by_sha, by_name = _scan_index()
    return jsonify({"samples": _build_samples(proc_map, by_sha, by_name)})


@app.route("/api/sysmon")
def api_sysmon():
    """Get recent Sysmon events from Windows Event Log; with `run`, the events saved during that submission's run."""
    max_events = request.args.get("max", 100, type=int)
    since = request.args.get("since")
    pid = request.args.get("pid", type=int)
    parent_pid = request.args.get("parent_pid", type=int)
    until = request.args.get("until")
    event_id_raw = request.args.get("event_id", "")
    # Support comma-separated event IDs (e.g. "1,3,11")
    event_ids = [int(x) for x in event_id_raw.split(",") if x.strip().isdigit()] if event_id_raw else []
    event_id = event_ids[0] if len(event_ids) == 1 else None
    run_id = request.args.get("run") or None
    record = _run_trees.load(run_id) if run_id else None
    if record is not None:
        return jsonify(_run_sysmon_events(record, max_events=max_events, since=since, until=until, pid=pid,
                                          parent_pid=parent_pid, event_ids=event_ids))

    # If Sysmon not available locally, proxy from VM
    if not _is_sysmon_running():
        try:
            params = {k: v for k, v in {"max": max_events, "since": since, "pid": pid,
                                        "parent_pid": parent_pid, "until": until,
                                        "event_id": event_id_raw or None, "run": run_id}.items() if v is not None}
            r = _vm_get("/api/sysmon", params=params, timeout=10)
            if r.status_code == 200:
                return jsonify(r.json())
        except Exception:
            pass
        return jsonify([{"error": f"Sysmon not available locally and VM ({VM_IP}) unreachable."}])
    if run_id:
        return jsonify([{"error": f"Saved run {run_id} not found"}]), 404

    events = _read_sysmon_events(max_events=max_events, since=since, pid=pid, event_id=event_id,
                                 event_ids=event_ids, parent_pid=parent_pid, until=until)
    return jsonify(events)


def _run_sysmon_events(record, max_events=100, since=None, until=None, pid=None, parent_pid=None, event_ids=()):
    """The events of a saved run that `_read_sysmon_events` would select with these filters, newest first."""
    lo, hi = _to_epoch(since) if since else None, _to_epoch(until) if until else None
    out = []
    for ev in record.get("events", []):
        t = _to_epoch(ev.get("timestamp"))
        if event_ids and ev.get("event_id") not in event_ids:
            continue
        if pid and str(ev.get("pid")) != str(pid):
            continue
        if parent_pid and str(ev.get("parent_pid")) != str(parent_pid):
            continue
        if (lo is not None and (t is None or t < lo)) or (hi is not None and (t is None or t >= hi)):
            continue
        out.append(ev)
    out.sort(key=lambda e: _to_epoch(e.get("timestamp")) or 0.0, reverse=True)
    return out[:max(1, min(int(max_events or 100), 5000))]


# --- ETW Browser ---

ETW_CHANNELS = {
    "sysmon": {
        "name": "Microsoft-Windows-Sysmon/Operational",
        "label": "Sysmon",
        "description": "Process creation, network, file, registry, DNS, image loads (all Sysmon event types)",
    },
    "security": {
        "name": "Security",
        "label": "Security (Audit)",
        "description": "Logon events (4624/4625), privilege use (4672), process audit (4688), account management",
    },
    "powershell": {
        "name": "Microsoft-Windows-PowerShell/Operational",
        "label": "PowerShell",
        "description": "Script block logging (4104), module loads, command invocations — detects obfuscated scripts",
    },
    "defender": {
        "name": "Microsoft-Windows-Windows Defender/Operational",
        "label": "Defender",
        "description": "Malware detections (1116/1117), scan results, real-time protection events, exclusions",
    },
    "wmi": {
        "name": "Microsoft-Windows-WMI-Activity/Operational",
        "label": "WMI Activity",
        "description": "WMI queries, event subscriptions (T1546.003), provider loads — persistence detection",
    },
    "task-scheduler": {
        "name": "Microsoft-Windows-TaskScheduler/Operational",
        "label": "Task Scheduler",
        "description": "Task creation/modification/execution (T1053.005) — persistence and lateral movement",
    },
    "bits": {
        "name": "Microsoft-Windows-Bits-Client/Operational",
        "label": "BITS Client",
        "description": "Background file transfers — often abused for stealthy C2 downloads (T1197)",
    },
    "dns-client": {
        "name": "Microsoft-Windows-DNS-Client/Operational",
        "label": "DNS Client",
        "description": "DNS resolution queries — detect C2 beaconing, DGA domains, DNS tunneling",
    },
    "firewall": {
        "name": "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
        "label": "Firewall",
        "description": "Firewall rule changes, blocked connections — detect evasion and lateral movement",
    },
    "applocker": {
        "name": "Microsoft-Windows-AppLocker/EXE and DLL",
        "label": "AppLocker",
        "description": "Application execution control — blocked/allowed executables and DLLs",
    },
    "winrm": {
        "name": "Microsoft-Windows-WinRM/Operational",
        "label": "WinRM",
        "description": "Remote management activity — detect lateral movement via PS remoting",
    },
    "application": {
        "name": "Application",
        "label": "Application (Fibratus)",
        "description": "Application log — includes Fibratus alerts and crash dumps",
    },
}


@app.route("/api/etw/channels")
def api_etw_channels():
    """List available ETW channels with availability status."""
    probe = request.args.get("probe", "false") == "true"
    if not probe:
        return jsonify(ETW_CHANNELS)

    # A channel counts as available when it exists and holds at least one
    # record - the same meaning as the former PowerShell probe, but answered
    # by one fast `wevtutil gli` per channel, run in parallel.
    from concurrent.futures import ThreadPoolExecutor

    def _probe(log_name):
        try:
            out = _run_cmd(["wevtutil", "gli", log_name], timeout=10)
        except Exception:
            return None
        if out.returncode != 0:
            return False
        for line in out.stdout.splitlines():
            if line.strip().lower().startswith("numberoflogrecords:"):
                try:
                    return int(line.split(":", 1)[1].strip()) > 0
                except ValueError:
                    return None
        # Disabled channels that never wrote a log file report no record count.
        return False

    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = {key: pool.submit(_probe, ch["name"]) for key, ch in ETW_CHANNELS.items()}
        status_map = {key: f.result() for key, f in futures.items()}

    enriched = {}
    for key, ch in ETW_CHANNELS.items():
        enriched[key] = {**ch, "available": status_map.get(key, None)}
    return jsonify(enriched)


@app.route("/api/etw/events")
def api_etw_events():
    """Query events from a specific ETW channel / Windows Event Log.

    Uses `wevtutil /f:RenderedXml`, which includes the localized message and
    level, instead of a PowerShell pipeline (several seconds per call on the
    VM, started every 5 s while the ETW tab was open).
    """
    import xml.etree.ElementTree as ET
    from datetime import datetime as _dt, timezone as _tz

    channel_key = request.args.get("channel", "security")
    max_events = request.args.get("max", 50, type=int)
    since = request.args.get("since")
    keyword_filter = request.args.get("filter", "")
    event_id_filter = request.args.get("event_id", type=int)

    channel_info = ETW_CHANNELS.get(channel_key)
    if not channel_info:
        return jsonify({"error": f"Unknown channel: {channel_key}"}), 400

    log_name = channel_info["name"]
    max_events = max(1, min(max_events or 50, 500))

    # Request values only enter the query as validated integers/timestamps.
    conditions = []
    if event_id_filter:
        conditions.append(f"EventID={int(event_id_filter)}")
    if since:
        try:
            since_dt = _dt.fromisoformat(since.strip().replace("Z", "+00:00"))
        except ValueError:
            return jsonify({"error": "since must be an ISO-8601 timestamp"}), 400
        if since_dt.tzinfo is None:
            since_dt = since_dt.astimezone()
        conditions.append("TimeCreated[@SystemTime>='"
                          + since_dt.astimezone(_tz.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z") + "']")
    query = "*[System[" + " and ".join(conditions) + "]]" if conditions else None

    args = ["wevtutil", "qe", log_name, "/f:RenderedXml", "/uni:true",
            f"/c:{max_events}", "/rd:true"]
    if query:
        args.append(f"/q:{query}")
    try:
        proc = subprocess.run(args, capture_output=True, timeout=20,
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except subprocess.TimeoutExpired:
        return jsonify({"events": [], "channel": channel_info, "error": "Query timed out (20s)"})
    except (FileNotFoundError, OSError) as e:
        return jsonify({"events": [], "channel": channel_info, "error": str(e)})

    raw = (proc.stdout or b"")
    if raw[:2] == b"\xff\xfe":
        raw = raw[2:]
    xml_text = raw.decode("utf-16-le", errors="replace")
    if proc.returncode != 0 and "<Event" not in xml_text:
        err = _decode_console(proc.stderr).strip()
        return jsonify({"events": [], "channel": channel_info,
                        "error": err or f"wevtutil exited with {proc.returncode}"})

    ns = "{http://schemas.microsoft.com/win/2004/08/events/event}"
    events = []
    for chunk in xml_text.split("</Event>"):
        begin = chunk.find("<Event")
        if begin < 0:
            continue
        try:
            ev = ET.fromstring(chunk[begin:] + "</Event>")
        except ET.ParseError:
            continue
        data = {}
        for d in ev.iter(f"{ns}Data"):
            name = d.get("Name")
            if name:
                data[name] = d.text or ""
            elif d.text:
                data["_Message"] = d.text      # unnamed EventData, as before
        provider = ev.find(f"{ns}System/{ns}Provider")
        eid = ev.find(f"{ns}System/{ns}EventID")
        tc = ev.find(f"{ns}System/{ns}TimeCreated")
        message = ev.findtext(f"{ns}RenderingInfo/{ns}Message") or data.get("_Message", "")
        level = ev.findtext(f"{ns}RenderingInfo/{ns}Level") or ""
        ts = tc.get("SystemTime", "") if tc is not None else ""
        try:
            base, _, frac = ts.rstrip("Z").partition(".")
            ts = _dt.fromisoformat(base + "." + (frac + "000000")[:6] + "+00:00").astimezone().isoformat()
        except ValueError:
            pass
        try:
            event_id = int(eid.text) if eid is not None and eid.text else 0
        except ValueError:
            event_id = 0
        item = {
            "timestamp": ts,
            "event_id": event_id,
            "level": level,
            "provider": provider.get("Name", "") if provider is not None else "",
            "message": message.strip().split("\n")[0].strip(),
            "data": {k: v for k, v in data.items() if not k.startswith("_")},
        }
        if keyword_filter and keyword_filter.lower() not in (
                message + " " + json.dumps(item["data"], ensure_ascii=False)).lower():
            continue
        events.append(item)

    if not events:
        return jsonify({"events": [], "channel": channel_info,
                        "note": "No events found or channel not available"})
    return jsonify({"events": events, "channel": channel_info, "count": len(events)})


_sysmon_stats_cache = {"at": 0.0, "data": None}
_SYSMON_STATS_TTL = 30


def _sysmon_recent_ids(count):
    """Event IDs of the newest `count` Sysmon events, or None on timeout."""
    try:
        raw, _ = _wevtutil_query("Microsoft-Windows-Sysmon/Operational", count=count, timeout=20)
    except subprocess.TimeoutExpired:
        return None
    import re as _re
    return _re.findall(r"<EventID>(\d+)</EventID>", raw)


@app.route("/api/sysmon/stats")
def api_sysmon_stats():
    """Get Sysmon event counts by type, with diagnostic info."""
    try:
        # Quick pre-check: if Sysmon service is not running, don't even try querying the log
        if not _is_sysmon_running():
            # Try fetching from VM instead
            try:
                r = _vm_get("/api/sysmon/stats", timeout=5)
                if r.status_code == 200:
                    data = r.json()
                    if data.get("online"):
                        data["source"] = "vm"
                        return jsonify(data)
            except Exception:
                pass
            return jsonify({
                "online": False,
                "stats": [],
                "diagnostic": f"Sysmon service is not running locally. VM ({VM_IP}) also unreachable.",
            })

        # Log metadata via wevtutil (one native call instead of PowerShell).
        gli = _run_cmd(["wevtutil", "gli", "Microsoft-Windows-Sysmon/Operational"], timeout=10)
        if gli.returncode != 0:
            return jsonify({
                "online": False,
                "stats": [],
                "diagnostic": "Event log 'Microsoft-Windows-Sysmon/Operational' does not exist. Sysmon may not be properly installed.",
            })
        record_count = 0
        for line in gli.stdout.splitlines():
            if line.strip().lower().startswith("numberoflogrecords:"):
                try:
                    record_count = int(line.split(":", 1)[1].strip())
                except ValueError:
                    pass
        enabled_line = _run_cmd(["wevtutil", "gl", "Microsoft-Windows-Sysmon/Operational"], timeout=10).stdout
        if "enabled: false" in enabled_line.lower():
            return jsonify({
                "online": False,
                "stats": [],
                "diagnostic": "Sysmon event log exists but is disabled.",
            })

        if record_count == 0:
            return jsonify({
                "online": True,
                "stats": [],
                "diagnostic": "Sysmon event log is empty (0 records). Service is running but no events have been logged yet. Check Sysmon config.",
                "record_count": record_count,
            })

        cached = _sysmon_stats_cache.get("data")
        if cached and time.time() - _sysmon_stats_cache["at"] < _SYSMON_STATS_TTL:
            return jsonify(dict(cached, record_count=record_count))

        # Distribution of the latest 500 events by ID.
        events = _sysmon_recent_ids(500)
        if events is None:
            return jsonify({
                "online": True,
                "stats": [],
                "diagnostic": f"Event log query timed out. Log has {record_count} records.",
                "record_count": record_count,
            })
        if events:
            from collections import Counter
            data = [{"Name": k, "Count": v} for k, v in Counter(events).items()]
            # Map event IDs to names
            event_names = {
                "1": "ProcessCreate", "2": "FileCreateTime", "3": "NetworkConnect",
                "4": "SysmonStateChange", "5": "ProcessTerminate", "6": "DriverLoad",
                "7": "ImageLoad", "8": "CreateRemoteThread", "9": "RawAccessRead",
                "10": "ProcessAccess", "11": "FileCreate", "12": "RegistryEvent",
                "13": "RegistryValueSet", "14": "RegistryRename", "15": "FileCreateStreamHash",
                "17": "PipeCreated", "18": "PipeConnected", "22": "DNSQuery",
                "23": "FileDelete", "25": "ProcessTampering", "26": "FileDeleteDetected",
            }
            stats = []
            for item in data:
                eid = str(item.get("Name", ""))
                stats.append({
                    "event_id": eid,
                    "name": event_names.get(eid, f"Event {eid}"),
                    "count": item.get("Count", 0),
                })
            payload = {"online": True, "stats": stats}
            _sysmon_stats_cache.update(at=time.time(), data=payload)
            return jsonify(dict(payload, record_count=record_count))

        # Command returned empty despite records existing
        return jsonify({
            "online": True,
            "stats": [],
            "diagnostic": f"Event log has {record_count} records but query returned no results. Possible permission issue.",
            "record_count": record_count,
        })
    except Exception as e:
        return jsonify({"online": False, "error": str(e), "stats": []})


def _xpath_safe_name(name):
    """True if `name` can sit inside a quoted XPath literal on wevtutil's
    command line. Pipe names come from samples: no quotes, no control
    characters, bounded length."""
    return isinstance(name, str) and 0 < len(name) <= 256 and \
        not any(c in name for c in "'\"") and name.isprintable()


def _sysmon_xpath(event_ids=None, since=None, pid=None, parent_pid=None, until=None,
                  pipe_names=None):
    """XPath for wevtutil: lets the event log do the filtering.

    Filtering in the log matters for correctness, not only speed: with
    -MaxEvents applied first and the ID/PID filter afterwards, busy event types
    (image loads, process access) pushed the requested ones out of the window.
    `pid` may be a list: events of any of these PIDs. `pipe_names`: events
    whose PipeName equals one of them (ValueError for names that fail
    `_xpath_safe_name`).
    """
    system = []
    ids = [int(i) for i in (event_ids or []) if str(i).isdigit()]
    if ids:
        system.append("(" + " or ".join(f"EventID={i}" for i in ids) + ")")
    if since:
        from datetime import datetime as _dt, timezone as _tz
        try:
            ts = _dt.fromisoformat(str(since).strip().replace("Z", "+00:00"))
            if ts.tzinfo is None:
                ts = ts.astimezone()          # naive input: local time
            system.append("TimeCreated[@SystemTime>='"
                          + ts.astimezone(_tz.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z") + "']")
        except ValueError:
            pass
    if until:
        t = _to_epoch(until)
        if t is not None:
            from datetime import datetime as _dt2, timezone as _tz2
            system.append("TimeCreated[@SystemTime<'"
                          + _dt2.fromtimestamp(t, _tz2.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z") + "']")
    query = "*[System[" + " and ".join(system) + "]]" if system else "*"
    for field, value in (("ProcessId", pid), ("ParentProcessId", parent_pid)):
        if value:
            values = value if isinstance(value, (list, tuple, set)) else [value]
            clause = "EventData[" + " or ".join(
                f"Data[@Name='{field}']='{int(v)}'" for v in values) + "]"
            query = (query[:-1] + f" and {clause}]") if query != "*" else f"*[{clause}]"
    if pipe_names:
        bad = [n for n in pipe_names if not _xpath_safe_name(n)]
        if bad:
            raise ValueError(f"pipe name not usable in an XPath query: {bad[0]!r}")
        clause = "EventData[" + " or ".join(
            f"Data[@Name='PipeName']='{n}'" for n in pipe_names) + "]"
        query = (query[:-1] + f" and {clause}]") if query != "*" else f"*[{clause}]"
    return query


def _read_sysmon_events(max_events=100, since=None, pid=None, event_id=None, event_ids=None,
                        parent_pid=None, until=None, pipe_names=None, newest_first=True):
    """Read Sysmon events from the Windows Event Log with full field extraction.

    Uses wevtutil with an XPath filter and parses the XML here. The former
    PowerShell pipeline converted every event with [xml]$_.ToXml(), which took
    8-17 s on the ARM64 VM for a few thousand events.
    """
    import xml.etree.ElementTree as ET
    max_events = max(1, min(int(max_events or 100), 5000))
    ids = list(event_ids or ([event_id] if event_id else []))
    query = _sysmon_xpath(ids, since=since, pid=pid, parent_pid=parent_pid, until=until,
                          pipe_names=pipe_names)
    try:
        raw, proc = _wevtutil_query("Microsoft-Windows-Sysmon/Operational", query,
                                    count=max_events, newest_first=newest_first, timeout=30)
    except subprocess.TimeoutExpired:
        return [{"error": "Sysmon event query timed out"}]
    except (FileNotFoundError, OSError) as e:
        return [{"error": str(e)}]
    if proc.returncode != 0 and not proc.stdout:
        msg = _decode_console(proc.stderr).strip()
        return [{"error": msg}] if msg else []

    ns = "{http://schemas.microsoft.com/win/2004/08/events/event}"
    data = []
    for chunk in raw.split("</Event>"):
        begin = chunk.find("<Event")
        if begin < 0:
            continue
        try:
            ev = ET.fromstring(chunk[begin:] + "</Event>")
        except ET.ParseError:
            continue
        item = {d.get("Name"): (d.text or "") for d in ev.iter(f"{ns}Data") if d.get("Name")}
        eid = ev.find(f"{ns}System/{ns}EventID")
        tc = ev.find(f"{ns}System/{ns}TimeCreated")
        try:
            item["_EventId"] = int(eid.text) if eid is not None else 0
        except (TypeError, ValueError):
            item["_EventId"] = 0
        rid = ev.find(f"{ns}System/{ns}EventRecordID")
        try:
            item["_RecordId"] = int(rid.text) if rid is not None else None
        except (TypeError, ValueError):
            item["_RecordId"] = None
        # SystemTime is UTC with 7 fractional digits; callers (and the
        # previous PowerShell path) use local time with an offset.
        st = tc.get("SystemTime", "") if tc is not None else ""
        try:
            from datetime import datetime as _dt
            base, _, frac = st.rstrip("Z").partition(".")
            t = _dt.fromisoformat(base + "." + (frac + "000000")[:6] + "+00:00")
            item["_TimeCreated"] = t.astimezone().isoformat()
        except ValueError:
            item["_TimeCreated"] = st
        data.append(item)

    # Structure events with key fields promoted
    events = []
    for item in data:
        eid = item.get("_EventId", 0)
        event = {
            "timestamp": item.get("_TimeCreated", ""),
            "event_id": eid,
            "record_id": item.get("_RecordId"),
            "pid": item.get("ProcessId"),
            "image": item.get("Image", ""),
            "user": item.get("User", ""),
        }
        # Add type-specific fields
        if eid == 1:  # ProcessCreate
            event["type"] = "ProcessCreate"
            event["commandline"] = item.get("CommandLine", "")
            event["parent_image"] = item.get("ParentImage", "")
            event["parent_pid"] = item.get("ParentProcessId")
            event["parent_commandline"] = item.get("ParentCommandLine", "")
            event["hashes"] = item.get("Hashes", "")
            event["integrity"] = item.get("IntegrityLevel", "")
        elif eid == 3:  # NetworkConnect
            event["type"] = "NetworkConnect"
            event["dst_ip"] = item.get("DestinationIp", "")
            event["dst_port"] = item.get("DestinationPort", "")
            event["dst_hostname"] = item.get("DestinationHostname", "")
            event["protocol"] = item.get("Protocol", "")
            event["src_ip"] = item.get("SourceIp", "")
            event["src_port"] = item.get("SourcePort", "")
        elif eid == 5:  # ProcessTerminate
            event["type"] = "ProcessTerminate"
        elif eid == 11:  # FileCreate
            event["type"] = "FileCreate"
            event["target"] = item.get("TargetFilename", "")
        elif eid == 12 or eid == 13 or eid == 14:  # Registry
            event["type"] = "RegistryEvent"
            event["target"] = item.get("TargetObject", "")
            event["details"] = item.get("Details", "")
        elif eid == 22:  # DNSQuery
            event["type"] = "DNSQuery"
            event["query"] = item.get("QueryName", "")
            event["result"] = item.get("QueryResults", "")
            event["status"] = item.get("QueryStatus", "")
        elif eid == 7:  # ImageLoad
            event["type"] = "ImageLoad"
            event["loaded_image"] = item.get("ImageLoaded", "")
            event["hashes"] = item.get("Hashes", "")
        elif eid == 8:  # CreateRemoteThread
            event["type"] = "CreateRemoteThread"
            event["source_pid"] = item.get("SourceProcessId")
            event["target_pid"] = item.get("TargetProcessId")
            event["target_image"] = item.get("TargetImage", "")
        elif eid == 10:  # ProcessAccess
            event["type"] = "ProcessAccess"
            event["source_image"] = item.get("SourceImage", "")
            event["target_image"] = item.get("TargetImage", "")
            event["access"] = item.get("GrantedAccess", "")
        elif eid == 17 or eid == 18:  # PipeEvent
            event["type"] = "PipeCreated" if eid == 17 else "PipeConnected"
            event["pipe"] = pipe_analysis.sysmon_pipe_name(item.get("PipeName", ""))
            event["event_type"] = item.get("EventType", "")
        else:
            event["type"] = f"Event_{eid}"
            # Include raw data for unknown types
            event["raw"] = {k: v for k, v in item.items()
                            if not k.startswith("_")}
        events.append(event)
    return events


@app.route("/api/processes/<key>")
def api_process_detail(key):
    """One process instance: "<pid>" is the newest process with that PID,
    "<pid>@<start epoch>" an earlier one (PIDs are reused)."""
    with store_lock:
        processes = events_store.get("processes", {})
    proc = processes.get(str(key))
    if proc is None or request.args.get("at"):
        # A key from the process graph (Sysmon-based) or a PID plus time.
        resolved = _PidInstances(processes).resolve_key(key, request.args.get("at"))
        proc = processes.get(resolved) if resolved else proc
    if not proc:
        return jsonify({"error": "Process not found"}), 404
    return jsonify(proc)


@app.route("/api/sessions")
def api_sessions():
    """Alert activity grouped into sessions: bursts separated by quiet gaps.

    Query: gap (seconds of silence that end a session, default 600),
    limit (newest sessions returned, default 50). Each session is a summary
    (time span, counts by severity, processes, top rules, alert ids); the
    alerts themselves are at /api/alerts/<id>. The former version returned
    every alert in one "session" - 78 MB per call.
    """
    gap = max(10, min(request.args.get("gap", 600, type=int) or 600, 7 * 86400))
    limit = max(1, min(request.args.get("limit", 50, type=int) or 50, 500))
    with store_lock:
        alerts = list(events_store.get("alerts", []))

    timed = []
    for a in alerts:
        t = _to_epoch(a.get("timestamp"))
        if t is not None:
            timed.append((t, a))
    timed.sort(key=lambda x: x[0])

    sessions, current, last_t = [], None, None
    for t, a in timed:
        if current is None or t - last_t > gap:
            current = {"start": a.get("timestamp"), "start_epoch": t, "alerts": []}
            sessions.append(current)
        current["alerts"].append(a)
        current["end"] = a.get("timestamp")
        last_t = t

    out = []
    for sess in sessions[-limit:][::-1]:
        group = sess.pop("alerts")
        severity, procs, rules = {}, {}, {}
        for a in group:
            sev = (a.get("severity") or "unknown").lower()
            severity[sev] = severity.get(sev, 0) + 1
            if a.get("pid") is not None:
                key = str(a["pid"])
                entry = procs.setdefault(key, {"pid": a["pid"], "name": a.get("process_name") or "", "alerts": 0})
                entry["alerts"] += 1
            rule = a.get("rule_name") or "unknown"
            rules[rule] = rules.get(rule, 0) + 1
        out.append({
            "start": sess["start"],
            "end": sess["end"],
            "duration_s": round(_to_epoch(sess["end"]) - sess["start_epoch"], 1),
            "count": len(group),
            "severity": severity,
            "process_count": len(procs),
            "processes": sorted(procs.values(), key=lambda p: -p["alerts"])[:20],
            "top_rules": [{"rule": r, "count": c} for r, c in
                          sorted(rules.items(), key=lambda x: -x[1])[:10]],
            "alert_ids": [a.get("id") for a in group[-200:]],
        })
    return jsonify({"gap_s": gap, "total_sessions": len(sessions), "sessions": out})


# --- Proxy routes to downstream services ---
def _proxied(r):
    """Relay a DetonatorAgent / LitterBox response without letting it run as a page.

    These services render reports that contain sample-derived text (strings,
    file names, YARA matches). Passed through as text/html on this origin, any
    markup in them would execute with full access to this UI's API. Only data
    types are relayed as-is; everything else is served as plain text in a
    sandbox.
    """
    ctype = r.headers.get("Content-Type", "application/json")
    base = ctype.split(";", 1)[0].strip().lower()
    if base not in ("application/json", "text/plain", "application/octet-stream",
                    "application/zip", "text/csv"):
        ctype = "text/plain; charset=utf-8"
    return (r.content, r.status_code, {
        "Content-Type": ctype,
        "Content-Security-Policy": "sandbox; default-src 'none'",
        "X-Content-Type-Options": "nosniff",
    })


@app.route("/api/detonator/<path:path>", methods=["GET", "POST", "PUT", "DELETE"])
def proxy_detonator(path):
    """Proxy requests to Detonator API. The Detonator starts detonations through its submissions API, so every POST
    and PUT passes the posture gate (over-gating a write is safe); GET and DELETE do not. Its dot segments are
    resolved first, and the resolved path is the one sent."""
    try:
        path = _proxy_path(path)
    except _ProxyPathClimbs:
        return _proxy_climbs_answer(path)
    if request.method in ("POST", "PUT"):
        refused = _proxy_posture_refused("Detonator", path)
        if refused:
            return refused
    url = _proxy_url(f"{DETONATOR_API}/api", path)
    try:
        if request.method == "GET":
            r = requests.get(url, params=request.args, timeout=10)
        elif request.method == "POST":
            r = requests.post(url, json=request.get_json(silent=True),
                            data=request.form if not request.is_json else None,
                            files=request.files, timeout=30)
        elif request.method == "PUT":
            r = requests.put(url, json=request.get_json(silent=True), timeout=10)
        elif request.method == "DELETE":
            r = requests.delete(url, timeout=10)
        else:
            return jsonify({"error": "Method not allowed"}), 405
        return _proxied(r)
    except requests.RequestException as e:
        return jsonify({"error": f"Detonator unavailable: {e}"}), 502


_POSTURE_ACKNOWLEDGED = ("1", "true", "yes", "on")


def _posture_says_yes(value):
    """Whether an `acknowledge_posture` value says yes: 1, true, yes or on, in any case and with white space around
    it (a JSON true too); absent or anything else is no."""
    if value is True:
        return True
    return isinstance(value, str) and value.strip().lower() in _POSTURE_ACKNOWLEDGED


def _posture_refusal(raw, acknowledged, passthrough=False):
    """The one rule of a detonation on this box and the posture it reads `raw` in: the 409 while it stands in the
    workbench posture and the detonation did not acknowledge it, else None. A switch a sample can see is on, and a
    sample detonated now behaves differently (decisions 3 and 4 of plan C1). Only `workbench` refuses; `unread`
    goes through. `passthrough` words the sentence for a run whose result is not TDC's (`driver_posture.refusal`)."""
    reading = driver_posture.stance(raw)
    if reading["stance"] != "workbench" or acknowledged:
        return None
    return jsonify({"error": driver_posture.refusal(raw, passthrough=passthrough), "posture_refused": True,
                    "stance": "workbench",
                    "visible": reading["visible"], "posture": raw | reading}), 409


def _submit_posture_acknowledged(form):
    """Whether the form's `acknowledge_posture` says yes (`_posture_says_yes`)."""
    return _posture_says_yes(form.get("acknowledge_posture"))


def _submit_posture_refused(form, raw):
    """The 409 of a submission in the workbench posture that did not acknowledge it, else None. `raw` is the
    posture the request read; it is read once per request and carried to the record."""
    return _posture_refusal(raw, _submit_posture_acknowledged(form))


def _submit_posture_stamp(form, raw):
    """What every submission record carries of the posture it was submitted in. An acknowledgement is recorded only
    where one was needed: on a box in the workbench posture."""
    acknowledged = (_submit_posture_acknowledged(form)
                    and driver_posture.stance(raw)["stance"] == "workbench")
    return {"posture": driver_posture.compact(raw), "posture_acknowledged": acknowledged}


# The passthroughs that detonate on the box: LitterBox's dynamic analysis and the agent's execute routes. Their
# bodies are not ours to shape, so the acknowledgement may come as a query parameter, a form field or a JSON key.
_LITTERBOX_DETONATING = ("analyze/dynamic",)
_AGENT_DETONATING = ("execute",)


class _ProxyPathClimbs(ValueError):
    """A passthrough path with more `..` segments than segments before them: it names nothing below the service."""


def _proxy_path(path):
    """The passthrough `path` with its dot segments resolved, as `requests` resolves them before it sends: split at
    `/` (and `\\`, which a Windows service may read as one), `.` and empty segments dropped, `..` taking the segment
    before it. Raises _ProxyPathClimbs for a `..` with nothing left to take. Flask has already decoded `%2e`."""
    parts = []
    for segment in re.split(r"[/\\]", str(path or "")):
        if segment in ("", "."):
            continue
        if segment == "..":
            if not parts:
                raise _ProxyPathClimbs(path)
            parts.pop()
            continue
        parts.append(segment)
    return "/".join(parts)


def _proxy_url(base, path):
    """`base` and the resolved `path`, quoted: a `%` in it reaches the service as a `%`, never as what it encodes."""
    return f"{base}/{_url_quote(path, safe='/')}"


def _proxy_detonates(path, prefixes, api_prefix=False):
    """Whether a POST to the resolved passthrough `path` runs a sample: it starts with one of `prefixes` followed by
    its end, a `/` or anything else no route name continues with (`execute;x`, not `executed`), compared without
    case; with `api_prefix` (LitterBox's fallback) with or without a leading `api/`."""
    text = path.lower()
    if api_prefix and text.startswith("api/"):
        text = text[4:]
    return any(re.match(re.escape(p) + r"(?![a-z0-9_-])", text) for p in prefixes)


def _proxy_climbs_answer(path):
    return jsonify({"error": "the path %r climbs above the service's root" % path}), 400


def _request_posture_acknowledged():
    """Whether the request acknowledges the posture: `acknowledge_posture` in the query, the form or a JSON body."""
    if _posture_says_yes(request.args.get("acknowledge_posture")):
        return True
    if _posture_says_yes(request.form.get("acknowledge_posture")):
        return True
    data = request.get_json(silent=True) if request.is_json else None
    return isinstance(data, dict) and _posture_says_yes(data.get("acknowledge_posture"))


def _proxy_posture_refused(service, path):
    """The 409 of a passthrough detonation in the workbench posture without an acknowledgement, else None. An
    acknowledged one goes through and is noted in LOGS (`_proxy_posture_log`, source `drivers`, in memory only): the
    service's own result does not carry the posture, so this event is the one record of it."""
    raw = _posture()
    acknowledged = _request_posture_acknowledged()
    refused = _posture_refusal(raw, acknowledged, passthrough=True)
    if refused is None and acknowledged and driver_posture.stance(raw)["stance"] == "workbench":
        _proxy_posture_log(service, request.method, path, raw)
    return refused


def _proxy_posture_log(service, method, path, raw):
    """One `drivers` event for a passthrough request that acknowledged the workbench posture: the resolved path,
    the stance, the visible switches that were on and when the posture was read. It is written before the upstream
    call, so it says the request was acknowledged and sent, never that the sample ran."""
    reading = driver_posture.stance(raw)
    visible = ", ".join(reading["visible"])
    fields = {"finding": "posture_acknowledged", "path": path, "stance": reading["stance"], "visible": visible,
              "read_at": raw.get("read_at")}
    message = (f"{service} {method} {path}: acknowledged the workbench posture and sent ({visible})")
    try:
        _logs.add("drivers", _log_now(), message, fields)
    except Exception:       # an event that cannot be stored must not stop the detonation it records
        _log_logger.debug("a posture acknowledgement could not be logged", exc_info=True)


@app.route("/api/agent/<path:path>", methods=["GET", "POST"])
def proxy_agent(path):
    """Proxy requests to DetonatorAgent API. The path that is checked is the path that is sent: its dot segments
    resolved first."""
    try:
        path = _proxy_path(path)
    except _ProxyPathClimbs:
        return _proxy_climbs_answer(path)
    if request.method == "POST" and _proxy_detonates(path, _AGENT_DETONATING):
        refused = _proxy_posture_refused("DetonatorAgent", path)
        if refused:
            return refused
    url = _proxy_url(f"{DETONATOR_AGENT_API}/api", path)
    try:
        if request.method == "GET":
            r = requests.get(url, params=request.args, timeout=10)
        else:
            r = requests.post(url, data=request.form, files=request.files, timeout=60)
        return _proxied(r)
    except requests.RequestException as e:
        return jsonify({"error": f"DetonatorAgent unavailable: {e}"}), 502


@app.route("/api/litterbox/<path:path>", methods=["GET", "POST"])
def proxy_litterbox(path):
    """Proxy requests to LitterBox API.
    Routes are passed through directly - LitterBox uses both /api/* and root-level routes. The path that is
    checked is the path that is sent: its dot segments resolved first."""
    try:
        path = _proxy_path(path)
    except _ProxyPathClimbs:
        return _proxy_climbs_answer(path)
    if request.method == "POST" and _proxy_detonates(path, _LITTERBOX_DETONATING, api_prefix=True):
        refused = _proxy_posture_refused("LitterBox", path)
        if refused:
            return refused
    # Try /api/ prefix first, fall back to root path if 404
    url = _proxy_url(LITTERBOX_API, path)
    fallback = _proxy_url(f"{LITTERBOX_API}/api", path)
    try:
        if request.method == "GET":
            r = requests.get(url, params=request.args, timeout=10)
            if r.status_code == 404:
                r = requests.get(fallback, params=request.args, timeout=10)
        else:
            r = requests.post(url, data=request.form, files=request.files, timeout=120)
            if r.status_code == 404:
                r = requests.post(fallback, data=request.form, files=request.files, timeout=120)
        return _proxied(r)
    except requests.RequestException as e:
        return jsonify({"error": f"LitterBox unavailable: {e}"}), 502


_SUBMIT_NETMODES = ("online", "isolated", "isolated+passthrough")


def _submit_network_mode(target, filename, sha256):
    """The network mode of a submission: (netmode, params, None) when it can run - `params` are the arguments of
    `_net_start_session`, None for online, which starts no session - else (None, None, (response, code)) with
    nothing started. Form fields: `netmode` (absent = online) and `passthrough` (names, one field or several, each
    split at commas, white space and new lines)."""
    values = request.form.getlist("netmode")
    if len(values) > 1:
        return None, None, (jsonify({"error": "netmode may be given once only, not %d times" % len(values)}), 400)
    netmode = (values[0] if values else "online").strip().lower()
    if netmode not in _SUBMIT_NETMODES:
        return None, None, (jsonify({"error": "netmode must be one of %s" % ", ".join(_SUBMIT_NETMODES)}), 400)
    names = [name for text in request.form.getlist("passthrough") for name in re.split(r"[,\s]+", text) if name]
    if netmode == "online":
        if names:
            return None, None, (jsonify({"error": "passthrough names are for the netmode isolated+passthrough only"}),
                                400)
        busy = _submit_online_busy()
        if busy:
            return None, None, busy
        return netmode, None, None
    if target not in ("agent", "both"):
        return None, None, (jsonify({"error": "netmode %s is for a sample the DetonatorAgent runs: the target must be "
                                              "agent or both" % netmode}), 400)
    unavailable = _net_session_unavailable()
    if unavailable:
        return None, None, unavailable
    process = re.split(r"[\\/]", filename or "")[-1][:_NET_PROCESS_MAX]
    params, why = _net_session_params({"mode": netmode, "process": process, "sha256": sha256, "passthrough": names})
    if params is None:
        return None, None, (jsonify({"error": why}), 400)
    return netmode, params, None


def _submit_online_busy():
    """The 409 of an online submission while a network session is starting, running, stopping or the recovery runs,
    else None (Ruling 180): its sample would run inside the isolated network, a mode nobody chose for it. Asks the
    runner only when one was made: with none, no session can be under way, and online reads nothing of the machine."""
    runner = _net_runner
    if runner is None:
        return None
    status = runner.status()
    phase = status.get("phase")
    if not status.get("busy"):
        return None
    session = {k: status.get(k) for k in ("id", "mode", "process", "sha256", "passthrough", "started")
               if status.get(k) is not None}
    session["phase"] = phase
    if phase == "recovering":
        why = ("the web UI is taking back what a network session of a killed web UI left (the recovery at its start), "
               "and the machine may still be isolated")
    else:
        why = "a network session is %s: %s (mode %s)" % (phase, status.get("id"), status.get("mode"))
    if phase == "recovering":
        then = "Wait until the recovery has ended, and submit again"
    else:
        then = "Wait until it has ended, or stop it in the Network tab, and submit again"
    error = ("%s; an online submission would run the sample inside the isolated network, a mode nobody chose for it. "
             "%s" % (why, then))
    return _net_session_json({"error": error, "busy": True, "session": session}), 409


def _submit_session_summary(status):
    """What /api/submit says of the session it started (its full state is GET /api/network/session)."""
    keys = ("id", "mode", "passthrough", "started", "deadline", "remaining", "hard_cap_at", "dir")
    return net_analyze.mask_report({k: status.get(k) for k in keys})


def _submit_agent_failed(results, network_session, file_bytes, filename, sha256):
    """The agent did not start the sample of an isolated submission: stop its session (everything is taken back)
    and answer 502 with what the agent said and what became of the session. Nothing is recorded as a detonation."""
    summary = dict(network_session, stopped=False)
    try:
        stopped = _net_session_runner().stop()
        cleanup = stopped.get("cleanup") or {}
        summary.update(stopped=True, report_id=stopped.get("report_id"), reason=stopped.get("reason"),
                       failed=cleanup.get("failed") or [])
    except Exception as e:
        net_runner._say(f"[network] the session of a failed submission could not be stopped: {type(e).__name__}: {e}")
        summary["stop_error"] = "%s: %s" % (type(e).__name__, e)
    agent = results.get("agent") or {}
    why = agent.get("error") or "the agent answered HTTP %s" % agent.get("status")
    error = "the sample was not started (%s); " % why
    error += ("the network session was stopped" if summary["stopped"] else
              "the network session could NOT be stopped (%s): stop it from the Network tab" % summary["stop_error"])
    results["network_session"] = summary
    results["error"] = error
    results["file_info"] = {"name": filename, "size": len(file_bytes), "sha256": sha256}
    return net_analyze.mask_report(results), 502


def _net_note_sample(pid, image):
    """Tell the session the pid the agent started the sample as, so that its stop ends it before the isolation is
    taken back (Ruling 196). A pid the agent did not give, or a session that has ended, is said in the log only."""
    try:
        pid = int(pid) if isinstance(pid, str) and pid.strip().isdigit() else pid
        _net_session_runner().note_sample_process(pid, image)
    except (ValueError, net_runner.NoSession) as e:
        net_runner._say("[network] the sample's pid is not known to the session (%s): its stop ends only the "
                        "processes of its tree" % e)


def _submit_isolated(params, target, filename, file_bytes, sha256, stamp):
    """An isolated submission (Ruling 187): the session's start is claimed now (409 and 400 as before, nothing run),
    the answer is 202 with the submission's `id`, and the session's start, the agent and the rest of the submission
    run in the background. Their result is GET /api/network/session's `submission` and, when the sample ran, the
    submission history as before."""
    global _net_submission
    runner, status, failure = _net_claim_start(*params)
    if failure:
        return failure
    file_info = {"name": filename, "size": len(file_bytes), "sha256": sha256}
    submission = {"id": uuid.uuid4().hex, "phase": "pending", "session_id": status.get("id"), "started": time.time(),
                  "target": target, "file_info": file_info, "results": None, "error": None, "status": None}
    with _net_submission_lock:
        _net_submission = submission
    body = {"submission": dict(submission), "network_session": _submit_session_summary(status),
            "file_info": dict(file_info)}

    def forget():
        global _net_submission
        with _net_submission_lock:
            if _net_submission is submission:
                _net_submission = None

    return _net_accepted_or_release(
        runner, body, lambda: _submit_isolated_run(runner, submission["id"], target, filename, file_bytes, sha256,
                                     stamp),
        release=forget)


def _submit_finish(submission_id, phase, results, status, error=None):
    """Put the end of the isolated submission `submission_id` into GET's `submission` (a newer one is left alone)."""
    with _net_submission_lock:
        current = _net_submission
        if current is None or current.get("id") != submission_id:
            return
        current.update(phase=phase, results=net_analyze.mask_report(results) if results is not None else None,
                       status=status, error=error, ended=time.time())


def _submit_isolated_run(runner, submission_id, target, filename, file_bytes, sha256, stamp):
    """The background half of an isolated submission (see `_submit_isolated_work`). Whatever ends it, the submission
    does not stay pending: one the work did not finish is marked failed with what ended it."""
    ended = None
    try:
        _submit_isolated_work(runner, submission_id, target, filename, file_bytes, sha256, stamp)
    except BaseException as e:      # noqa: BLE001 - said in the submission, then raised for the thread's log
        ended = e
        raise
    finally:
        with _net_submission_lock:
            current = _net_submission
            if current is not None and current.get("id") == submission_id and current.get("phase") == "pending":
                why = "%s: %s" % (type(ended).__name__, ended) if ended is not None else "no reason"
                current.update(phase="failed", status=500, ended=time.time(),
                               error="the submission's background work ended without a result (%s); see the "
                                     "Network tab and the submission history" % why)


def _submit_isolated_work(runner, submission_id, target, filename, file_bytes, sha256, stamp):
    """The session first: one that fails to start ends the submission and the sample is never run (Ruling 160); an
    agent that fails stops the session (502, as before)."""
    status, error = _net_run_start(runner)
    if error is not None:
        error = "the network session could not be started: %s; the sample was not run" % error
        _submit_finish(submission_id, "failed", {"error": error, "dir": runner.status().get("last_start_dir")}, 500,
                       error)
        return
    network_session = _submit_session_summary(status)
    results = {"network_session": network_session}
    try:
        results, code = _submit_run(results, target, filename, file_bytes, sha256, network_session, stamp)
    except Exception as e:
        net_runner._say(f"[network] the isolated submission failed: {type(e).__name__}: {e}")
        error = "the submission failed (%s: %s)" % (type(e).__name__, e)
        if "agent" not in results:
            # the sample never ran: nothing is left to observe, and the machine is given back
            try:
                runner.stop()
                error += "; the sample was not run and the network session was stopped"
            except Exception as stop_error:
                error += "; the network session could NOT be stopped (%s): stop it from the Network tab" % stop_error
        _submit_finish(submission_id, "failed", dict(results, error=error), 500, error)
        return
    if code == 200:
        _submit_finish(submission_id, "done", results, code)
    else:
        _submit_finish(submission_id, "failed", results, code, results.get("error"))


@app.route("/api/submit", methods=["POST"])
def api_submit():
    """Unified submission endpoint - sends to DetonatorAgent and optionally LitterBox.
    When LitterBox is targeted, also triggers static + dynamic analysis automatically."""
    # The posture first, before the file is read or the network mode settled: a box in the workbench posture shows
    # a sample what it would not see on a normal one, so it detonates only when the submission acknowledges it, and
    # a refused submission leaves no trace. The posture is read once here and carried to the record.
    raw_posture = _posture()
    refused = _submit_posture_refused(request.form, raw_posture)
    if refused:
        return refused
    stamp = _submit_posture_stamp(request.form, raw_posture)

    if "file" not in request.files:
        return jsonify({"error": "No file provided"}), 400

    file = request.files["file"]
    target = request.form.get("target", "agent")  # agent, litterbox, both
    results = {}

    file_bytes = file.read()
    filename = file.filename
    file_sha256 = hashlib.sha256(file_bytes).hexdigest()

    # The network mode is settled before anything else runs: a refused submission leaves no trace, and the sample
    # never runs in another mode than the one chosen. An isolated one runs in the background (its session's start
    # would cut this request's answer off, Ruling 187).
    netmode, params, refused = _submit_network_mode(target, filename, file_sha256)
    if refused:
        return refused
    if params:
        return _submit_isolated(params, target, filename, file_bytes, file_sha256, stamp)
    results, _code = _submit_run(results, target, filename, file_bytes, file_sha256, None, stamp)
    return jsonify(results)


def _submit_run(results, target, filename, file_bytes, file_sha256, network_session, stamp):
    """The submission after its network mode was settled (and its session runs, `network_session` its summary, or
    None for online): (results, 200), or (results, 502) for an isolated one whose agent did not start the sample.
    `stamp` is what the submission record carries of the posture (`_submit_posture_stamp`)."""
    # Compute file hash and auto-feed to Rustinel IOC list
    ioc_result = _add_hash_to_ioc(file_sha256, filename)
    results["ioc_feed"] = ioc_result

    # Submit to DetonatorAgent
    agent_pid = None
    agent_started_at = None
    agent_file_path = None
    exit_capture_armed_at = None
    agent_failed = False
    if target in ("agent", "both"):
        # Arm dump-on-exit before the sample starts: a sample that exits within
        # a second is exactly the case the live scanners cannot reach.
        ok, err = _exit_capture_arm(filename)
        if ok:
            exit_capture_armed_at = time.time()
            results["exit_capture"] = {"armed": True, "image": os.path.basename(filename),
                                       "window": EXIT_CAPTURE_WINDOW}
        else:
            results["exit_capture"] = {"armed": False, "reason": err}
        try:
            r = requests.post(
                f"{DETONATOR_AGENT_API}/api/execute/exec",
                files={"file": (filename, file_bytes)},
                timeout=60,
            )
            results["agent"] = {"status": r.status_code, "data": r.json() if r.ok else r.text}
            agent_failed = not r.ok
            if r.ok:
                agent_data = r.json() if r.ok else {}
                if isinstance(agent_data, dict):
                    agent_pid = agent_data.get("pid")
                    if agent_pid:
                        agent_started_at = datetime.datetime.now().isoformat()
                    agent_file_path = agent_data.get("file_path") or agent_data.get("path")
        except Exception as e:
            results["agent"] = {"status": 502, "error": str(e)}
            agent_failed = True
        if network_session and agent_failed:
            # The sample did not start, so nothing is left to observe: the session ends and gives the machine back
            if exit_capture_armed_at is not None:
                _exit_capture_disarm(filename)
            return _submit_agent_failed(results, network_session, file_bytes, filename, file_sha256)
        if network_session:
            _net_note_sample(agent_pid, agent_file_path or filename)

    # Submit to LitterBox + trigger analysis
    lb_hash = None
    if target in ("litterbox", "both"):
        try:
            # Step 1: Upload file to LitterBox
            r = requests.post(
                f"{LITTERBOX_API}/upload",
                files={"file": (filename, file_bytes)},
                timeout=120,
            )
            lb_upload = {"status": r.status_code}
            if r.ok:
                lb_data = r.json()
                lb_upload["data"] = lb_data
                lb_hash = lb_data.get("file_info", {}).get("sha256") or lb_data.get("file_info", {}).get("hash")
            else:
                lb_upload["error"] = r.text
            results["litterbox"] = lb_upload

            # Step 2: Trigger static analysis (non-blocking for response, but fire it)
            if lb_hash:
                try:
                    rs = requests.post(
                        f"{LITTERBOX_API}/analyze/static/{lb_hash}",
                        timeout=180,
                    )
                    results["litterbox_static"] = {
                        "status": rs.status_code,
                        "triggered": rs.status_code < 500,
                    }
                except Exception as e:
                    results["litterbox_static"] = {"status": 502, "error": str(e), "triggered": False}

                # Step 3: Trigger dynamic analysis (uses PID from agent if available, else file hash)
                if agent_pid:
                    try:
                        rd = requests.post(
                            f"{LITTERBOX_API}/analyze/dynamic/{agent_pid}",
                            timeout=300,
                        )
                        results["litterbox_dynamic"] = {
                            "status": rd.status_code,
                            "triggered": rd.status_code < 500,
                            "target": f"pid:{agent_pid}",
                        }
                    except Exception as e:
                        results["litterbox_dynamic"] = {"status": 502, "error": str(e), "triggered": False}
                else:
                    try:
                        rd = requests.post(
                            f"{LITTERBOX_API}/analyze/dynamic/{lb_hash}",
                            timeout=300,
                        )
                        results["litterbox_dynamic"] = {
                            "status": rd.status_code,
                            "triggered": rd.status_code < 500,
                            "target": f"hash:{lb_hash}",
                        }
                    except Exception as e:
                        results["litterbox_dynamic"] = {"status": 502, "error": str(e), "triggered": False}

        except Exception as e:
            results["litterbox"] = {"status": 502, "error": str(e)}

    # --- Memory scanning (async, after agent execution) ---
    # Exit capture first: it only waits for the dump, so it never delays the
    # live scanners, and it needs the PID to pick the right dump folder.
    if exit_capture_armed_at is not None:
        if agent_pid:
            _exit_capture_watch(filename, agent_pid, file_sha256, exit_capture_armed_at)
        else:
            # Nothing ran, so nothing will exit; do not leave the key behind.
            _exit_capture_disarm(filename)
            results["exit_capture"] = {"armed": False, "reason": "agent returned no PID"}

    # Named beacon_scan for backwards compatibility with existing clients,
    # but it now covers every live-memory tool, not just the beacon hunters.
    memory_tools_available = (os.path.isfile(HUNT_SLEEPING_BEACONS_EXE)
                              or os.path.isfile(BEACONEYE_EXE)
                              or os.path.isfile(AETHER_EXE)
                              or os.path.isfile(PROCESSDUMP_EXE)
                              or _syscall_stage_available())
    if agent_pid and memory_tools_available:
        # The agent reports no path, so the stage would search no file at all - and the file is the only source that
        # can prove a bypass. The same look the submission record does, done here, before the scans start.
        _run_memory_scans_async(agent_pid, file_sha256,
                                _sample_path_for(agent_file_path, agent_pid, filename))
        results["beacon_scan"] = {
            "triggered": True,
            "tools": [],
        }
        if os.path.isfile(HUNT_SLEEPING_BEACONS_EXE):
            results["beacon_scan"]["tools"].append("Hunt-Sleeping-Beacons")
        if os.path.isfile(BEACONEYE_EXE):
            results["beacon_scan"]["tools"].append("BeaconEye")
        if os.path.isfile(AETHER_EXE):
            results["beacon_scan"]["tools"].append("Aether")
        if _syscall_stage_available():
            results["beacon_scan"]["tools"].append("Syscalls")
        if os.path.isfile(PROCESSDUMP_EXE):
            results["beacon_scan"]["tools"].append("Process Dump")
    else:
        results["beacon_scan"] = {
            "triggered": False,
            "reason": "No PID available" if not agent_pid else "Memory tools not installed",
        }

    # Include file metadata in response
    results["file_info"] = {
        "name": filename,
        "size": len(file_bytes),
        "sha256": file_sha256,
        "litterbox_hash": lb_hash,
        "agent_pid": agent_pid,
    }

    # Record submission in history
    entry = _record_submission(filename, file_sha256, len(file_bytes), target, results,
                               agent_started_at=agent_started_at, **stamp)
    # Keep the sample's process tree while it runs, where Sysmon sees it
    if entry.get("agent_pid") and _is_sysmon_running():
        _run_tree_start(entry)

    return results, 200


@app.route("/api/submissions")
def api_submissions():
    """Return submission history list."""
    with submissions_lock:
        subs = _load_submissions()
    # Show where a sample actually is when it is still there.
    out = []
    for sub in subs:
        if isinstance(sub, dict):
            found = _submission_file(sub)
            if found and found != sub.get("file_path"):
                sub = dict(sub, file_path=found)
        out.append(sub)
    return jsonify(out)


_lb_online_cache = {"at": 0.0, "online": False}
_LB_ONLINE_TTL = 15


def _litterbox_online():
    """LitterBox reachability, cached briefly (polled every 5 s per open result)."""
    now = time.time()
    if now - _lb_online_cache["at"] < _LB_ONLINE_TTL:
        return _lb_online_cache["online"]
    try:
        online = requests.get(LITTERBOX_API, timeout=2).status_code == 200
    except Exception:
        online = False
    _lb_online_cache.update(at=now, online=online)
    return online


def _fetch_many(specs):
    """GET several URLs concurrently. specs: name -> (url, timeout).

    Returns name -> Response, or None where the request failed.
    """
    from concurrent.futures import ThreadPoolExecutor
    if not specs:
        return {}

    def _one(url, timeout):
        try:
            return requests.get(url, timeout=timeout)
        except Exception:
            return None

    with ThreadPoolExecutor(max_workers=min(8, len(specs))) as pool:
        futures = {name: pool.submit(_one, url, t) for name, (url, t) in specs.items()}
        return {name: f.result() for name, f in futures.items()}


@app.route("/api/detonation/results")
def api_detonation_results():
    """Poll for combined detonation results: LitterBox static/dynamic + Fibratus/Rustinel alerts.
    Query params: sha256 (file hash), pid (agent PID), litterbox_hash (LB hash if different), filename."""
    sha256 = request.args.get("sha256", "")
    pid = request.args.get("pid", "")
    filename = request.args.get("filename", "")
    lb_hash = request.args.get("litterbox_hash", "") or sha256
    # Which run of the history: the newest of this file as this PID, unless the view names one
    submission_id = request.args.get("submission", "")

    results = {"sha256": sha256, "pid": pid, "ready": {}}

    # --- External services, queried concurrently ---
    # Done one after another, the LitterBox and agent calls added their
    # timeouts up on every 5 s poll whenever a service was down.
    litterbox_online = _litterbox_online()
    results["litterbox_online"] = litterbox_online
    requests_to_make = {
        "agent_lock": (f"{DETONATOR_AGENT_API}/api/lock/status", 2),
        "agent_exec": (f"{DETONATOR_AGENT_API}/api/logs/execution", 3),
        "agent_log": (f"{DETONATOR_AGENT_API}/api/logs/agent", 3),
    }
    if litterbox_online:
        if lb_hash:
            requests_to_make["lb_static"] = (f"{LITTERBOX_API}/api/results/static/{lb_hash}", 5)
            requests_to_make["lb_info"] = (f"{LITTERBOX_API}/api/results/info/{lb_hash}", 5)
        dyn_target = pid or lb_hash
        if dyn_target:
            requests_to_make["lb_dynamic"] = (f"{LITTERBOX_API}/api/results/dynamic/{dyn_target}", 5)
    fetched = _fetch_many(requests_to_make)

    def _json_of(key):
        r = fetched.get(key)
        if r is None or r.status_code != 200:
            return None
        try:
            return r.json()
        except ValueError:
            return None

    # --- LitterBox Static Results ---
    if lb_hash and litterbox_online:
        static = _json_of("lb_static")
        if static is not None:
            results["litterbox_static"] = static
        results["ready"]["static"] = static is not None
    else:
        # Offline or nothing to look up: do not block polling on it.
        results["ready"]["static"] = True

    # --- LitterBox Dynamic Results ---
    if litterbox_online and (pid or lb_hash):
        dynamic = _json_of("lb_dynamic")
        if dynamic is not None:
            results["litterbox_dynamic"] = dynamic
        results["ready"]["dynamic"] = dynamic is not None
    else:
        results["ready"]["dynamic"] = True

    # --- LitterBox File Info (includes basic PE info, hashes) ---
    info = _json_of("lb_info")
    if info is not None:
        results["litterbox_info"] = info

    # --- Memory scan results (from async cache), those of this run's submission when it has one ---
    try:
        with submissions_lock:
            subs = _load_submissions()
    except Exception:
        subs = []
    run_index = _submission_index(subs, sha256, pid, submission_id) if pid else None
    window = _run_window(subs, subs[run_index]) if run_index is not None else (None, None)
    results.update(_memory_results_for(pid, sha256, *window))

    # --- The network report imported for this sample (stored masked, sent without its events) ---
    network_report = _net_report_for_sample(sha256)
    if network_report is not None:
        results["network"] = _net_poll_copy(network_report)

    # --- Network beaconing from Sysmon EID 3 (survives process exit) ---
    if pid:
        results["network_beaconing"] = _network_beaconing_for_pid(pid)
        # --- Named pipes from Sysmon EID 17/18 (also survive process exit) ---
        results["named_pipes"] = _pipe_activity_for(pid, sha256 or None)

    # Memory tool status
    results["beacon_tools"] = {
        "hsb_installed": os.path.isfile(HUNT_SLEEPING_BEACONS_EXE),
        "beaconeye_installed": os.path.isfile(BEACONEYE_EXE),
        "aether_installed": os.path.isfile(AETHER_EXE),
        "syscall_stage_available": _syscall_stage_available(),
        "process_dump_installed": os.path.isfile(PROCESSDUMP_EXE),
    }

    # --- Fibratus / Rustinel Alerts matching this detonation ---
    matching_alerts = []

    # PIDs are reused: an alert only matches by PID if it was raised after
    # this submission. Without this bound, months-old alerts of whatever
    # process once had the same PID were attributed to the sample and drove
    # its verdict.
    pid_window = None
    if pid:
        # The run: the named or newest submission of this file as this PID; its start is when the agent answered
        # (the submission is written after LitterBox, minutes later). Its window ends at the next run as this PID.
        run_sub = subs[run_index] if run_index is not None else None
        if run_sub is None and not sha256:
            runs = [sub for sub in subs if str(sub.get("agent_pid")) == str(pid) and _run_start(sub) is not None]
            run_sub = max(runs, key=_run_start) if runs else None
        if run_sub is not None and _run_start(run_sub) is not None:
            begun = _run_start(run_sub)
            start = begun - 60
            later = [t for t in (_run_start(sub) for sub in subs
                                 if str(sub.get("agent_pid")) == str(pid))
                     if t is not None and t > begun]
            pid_window = (start, min([start + 60 + _AGENT_PID_WINDOW] + later))

    with store_lock:
        all_alerts = list(events_store.get("alerts", []))
    for alert in all_alerts:
        # Match by PID (flat field from parse_rustinel_alert / parse_fibratus_alert)
        alert_pid = str(alert.get("pid", ""))
        alert_ppid = str(alert.get("parent_pid", ""))
        # Also check the raw event for nested process.pid (ECS format)
        raw = alert.get("raw", {})
        raw_pid = str(_get_nested(raw, "process.pid", ""))
        raw_ppid = str(_get_nested(raw, "process.parent.pid", ""))
        # Check file hash from raw event
        alert_hash = _get_nested(raw, "file.hash.sha256", "") or ""
        # Also check process.hash.sha256 (some rules attach it there)
        proc_hash = _get_nested(raw, "process.hash.sha256", "") or ""
        # Check command_line and process_image for sample filename
        cmdline = (alert.get("command_line", "") or "").lower()
        proc_image = (alert.get("process_image", "") or "").lower()
        proc_name = (alert.get("process_name", "") or "").lower()

        matched = False
        if pid:
            pid_str = str(pid)
            if alert_pid == pid_str or raw_pid == pid_str or alert_ppid == pid_str or raw_ppid == pid_str:
                t = _to_epoch(alert.get("timestamp"))
                # Unknown submission time: keep the old behaviour. Unknown
                # alert time: cannot be placed, so not attributed by PID.
                matched = pid_window is None or (
                    t is not None and pid_window[0] <= t <= pid_window[1])
        if not matched and sha256 and len(sha256) >= 16:
            sha_lower = sha256.lower()
            if (sha_lower[:16] in alert_hash.lower() or
                sha_lower[:16] in proc_hash.lower()):
                matched = True
        if not matched and filename and len(filename) >= 3:
            # Match by sample filename in command line, process image, or process name
            fn_lower = filename.lower()
            # Strip extension for broader matching (e.g. "mimikatz" matches "mimikatz.exe")
            fn_stem = fn_lower.rsplit(".", 1)[0] if "." in fn_lower else fn_lower
            if len(fn_stem) >= 3 and (fn_lower in cmdline or fn_lower in proc_image or
                fn_stem in proc_name or fn_stem in cmdline):
                matched = True

        if matched:
            matching_alerts.append(alert)

    results["fibratus_alerts"] = matching_alerts[:50]
    results["fibratus_alert_count"] = len(matching_alerts)

    # Include EDR service status so frontend can detect offline state early
    fibratus_online = _is_fibratus_running()
    rustinel_online = os.path.isdir(RUSTINEL_ALERTS_DIR) and _is_rustinel_running()
    results["edr_status"] = {
        "fibratus_online": fibratus_online,
        "rustinel_online": rustinel_online,
    }

    # EDR is "ready" if we have alerts OR if both services are offline (no point waiting)
    if len(matching_alerts) > 0:
        results["ready"]["fibratus"] = True
    elif not fibratus_online and not rustinel_online:
        results["ready"]["fibratus"] = True  # Don't block polling if both are offline
    else:
        results["ready"]["fibratus"] = False

    # --- DetonatorAgent block (live lock status + persisted execution result) ---
    agent_block = {"in_use": None}
    lock = _json_of("agent_lock")
    agent_block["online"] = lock is not None
    if isinstance(lock, dict):
        agent_block["in_use"] = lock.get("in_use", lock.get("locked"))

    # Pull the persisted IOC-feed status from submission history
    try:
        with submissions_lock:
            subs = _load_submissions()
        for sub in subs:
            if (pid and str(sub.get("agent_pid")) == str(pid)) or (sha256 and sub.get("sha256") == sha256):
                agent_block["ioc_feed"] = sub.get("ioc_feed")
                break
    except Exception:
        pass

    # Live execution logs from the agent. GetExecutionLogs returns the LAST
    # execution's stdout/stderr/pid, so only surface it when its PID matches the
    # sample we're polling for (avoids showing an unrelated detonation's output).
    if agent_block["online"]:
        execution = {}
        log_data = _json_of("agent_exec")
        if isinstance(log_data, dict):
            log_pid = str(log_data.get("pid", ""))
            if not pid or log_pid == str(pid):
                execution["pid"] = log_data.get("pid")
                execution["stdout"] = log_data.get("stdout")
                execution["stderr"] = log_data.get("stderr")
        agent_log = fetched.get("agent_log")
        if agent_log is not None and agent_log.status_code == 200:
            execution["agent_logs"] = agent_log.text[:20000]
        if execution:
            agent_block["execution"] = execution
    results["agent"] = agent_block
    if agent_block.get("ioc_feed") and "ioc_feed" not in results:
        results["ioc_feed"] = agent_block["ioc_feed"]

    # --- Aggregated verdict (CLEAN / SUSPICIOUS / MALICIOUS) ---
    results["verdict"] = _compute_verdict(results, matching_alerts)
    # Kept on the submission for the verdict history; the results do not
    # depend on it, so a file that cannot be written is only logged.
    try:
        _store_submission_verdict(sha256, pid, results["verdict"], submission_id)
    except Exception as e:
        print(f"[submissions] could not keep the verdict of {sha256[:12] or pid or '?'}: {e}")

    # The posture the box stood in when this run was submitted: the submission the verdict is kept on; None for no
    # submission and for one recorded before submissions carried their posture. A history that cannot be read
    # leaves the results as they are, as for the verdict.
    try:
        submission = _submission_for(sha256, pid, submission_id)
    except Exception as e:
        print(f"[submissions] could not read the posture of {sha256[:12] or pid or '?'}: {e}")
        submission = None
    posture = submission.get("posture") if submission else None
    results["submission_posture"] = posture if isinstance(posture, dict) else None

    return jsonify(results)


@app.route("/api/detonation/memory")
def api_detonation_memory():
    """The live-memory scan results of one run, under the names of /api/detonation/results, without asking
    LitterBox or the agent. Param: submission (id); 404 for an unknown one."""
    submission_id = request.args.get("submission", "")
    with submissions_lock:
        subs = _load_submissions()
    sub = next((s for s in subs if isinstance(s, dict) and submission_id and s.get("id") == submission_id), None)
    if sub is None:
        return jsonify({"error": f"submission {submission_id or '?'} not found"}), 404
    return jsonify({"submission": submission_id,
                    **_memory_results_for(sub.get("agent_pid"), sub.get("sha256"), *_run_window(subs, sub))})


_net_beacon_cache = {}          # pid -> (fetched_at, result)
_NET_BEACON_TTL = 20            # seconds; polling runs every 5 s


def _sysmon_network_events(pid):
    """Sysmon NetworkConnect events of one PID as (timestamp, ip, port).

    Uses wevtutil with an XPath filter on ProcessId, so the event log does the
    filtering. The generic _read_sysmon_events path starts PowerShell and
    filters in Python, which costs ~8 s per call on the ARM64 VM.
    """
    import datetime as _dt
    import xml.etree.ElementTree as ET
    query = ("*[System[(EventID=3)] and "
             f"EventData[Data[@Name='ProcessId']='{int(pid)}']]")
    raw, _ = _wevtutil_query("Microsoft-Windows-Sysmon/Operational", query, count=500, timeout=15)
    ns = "{http://schemas.microsoft.com/win/2004/08/events/event}"
    conns, image = [], ""
    for chunk in raw.split("</Event>"):
        start = chunk.find("<Event")
        if start < 0:
            continue
        try:
            ev = ET.fromstring(chunk[start:] + "</Event>")
        except ET.ParseError:
            continue
        data = {d.get("Name"): (d.text or "") for d in ev.iter(f"{ns}Data")}
        image = image or os.path.basename(data.get("Image", ""))
        utc = data.get("UtcTime", "")
        try:
            t = _dt.datetime.strptime(utc[:23], "%Y-%m-%d %H:%M:%S.%f").replace(
                tzinfo=_dt.timezone.utc).timestamp()
        except ValueError:
            continue
        conns.append((t, data.get("DestinationIp"), data.get("DestinationPort")))
    return conns, image


_NET_SYSMON_MAX = 5000          # NetworkConnect records one session's correlation reads at most


def _net_sysmon_connections(start_ts, end_ts):
    """Sysmon NetworkConnect events (EID 3) logged between two Unix times, for the network session's correlation
    of connections whose owner the TCP table did not name (``net_session.Attribution``, which owns the contract).

    One wevtutil query with the time range in the XPath, oldest first and at most ``_NET_SYSMON_MAX`` records, so
    that a cut loses the end of the session and not its first contact. Each record: ``ts`` (Sysmon's UtcTime as
    Unix seconds), ``pid``, ``image``, ``protocol``, ``initiated``, ``src_ip``, ``src_port``, ``dest_ip``,
    ``dest_port``, ``dest_hostname``; a record without a readable time, pid or port is left out. Returns the list,
    or, when the cap was reached, ``{"records", "cut_at", "complete_until"}`` (the time of the last record read).
    Raises when Sysmon is not running or wevtutil fails, so the events can say why nothing was correlated.
    """
    import datetime as _dt
    import xml.etree.ElementTree as ET
    if not _is_sysmon_running():
        raise RuntimeError("Sysmon is not running")

    def iso(ts):
        return _dt.datetime.fromtimestamp(float(ts), _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"

    query = ("*[System[(EventID=3) and TimeCreated[@SystemTime>='%s' and @SystemTime<='%s']]]"
             % (iso(start_ts), iso(end_ts)))
    raw, proc = _wevtutil_query("Microsoft-Windows-Sysmon/Operational", query, count=_NET_SYSMON_MAX,
                                newest_first=False, timeout=30)
    if proc is not None and proc.returncode != 0:
        err = proc.stderr or b""
        err = err.decode("utf-16-le" if err[1:2] == b"\x00" else "utf-8", errors="replace").strip()
        raise RuntimeError("wevtutil failed (%s): %s" % (proc.returncode, err[:300] or "no message"))
    ns = "{http://schemas.microsoft.com/win/2004/08/events/event}"
    records = []
    read = 0
    for chunk in raw.split("</Event>"):
        start = chunk.find("<Event")
        if start < 0:
            continue
        read += 1
        try:
            ev = ET.fromstring(chunk[start:] + "</Event>")
        except ET.ParseError:
            continue
        data = {d.get("Name"): (d.text or "") for d in ev.iter(f"{ns}Data")}
        try:
            ts = _dt.datetime.strptime(data.get("UtcTime", "")[:23], "%Y-%m-%d %H:%M:%S.%f").replace(
                tzinfo=_dt.timezone.utc).timestamp()
            pid, sport, dport = (int(data.get(k, "")) for k in ("ProcessId", "SourcePort", "DestinationPort"))
        except ValueError:
            continue
        initiated = data.get("Initiated", "").strip().lower()
        records.append({"ts": ts, "pid": pid, "image": data.get("Image", ""),
                        "protocol": data.get("Protocol", "").strip().lower(),
                        "initiated": True if initiated == "true" else False if initiated == "false" else None,
                        "src_ip": data.get("SourceIp", ""), "src_port": sport,
                        "dest_ip": data.get("DestinationIp", ""), "dest_port": dport,
                        "dest_hostname": data.get("DestinationHostname", "")})
    if read >= _NET_SYSMON_MAX:
        return {"records": records, "cut_at": _NET_SYSMON_MAX,
                "complete_until": max([r["ts"] for r in records] or [float(start_ts)])}
    return records


_NET_TREE_MAX = 5000            # ProcessCreate and CreateRemoteThread records one session's tree reads at most
_NET_TREE_SLACK_S = 60          # the span read around the session's: a sample may start just before its first contact
# A tree member's command line that has the Task Scheduler or WMI start a program (G8, Ruling 179).
_NET_STARTS_A_TASK = re.compile(r"\bschtasks(?:\.exe)?\b.*?/(?:create|run|change)\b|register-scheduledtask|"
                                r"start-scheduledtask|set-scheduledtask|new-scheduledtaskaction|registertaskdefinition|"
                                r"schedule\.service", re.I | re.S)
# Only a create counts: a query of Win32_Process (recon), its GetOwner or its Terminate starts nothing.
_NET_STARTS_BY_WMI = re.compile(r"\bprocess\s+call\s+create\b|win32_process\b.*?\bcreate\b|"
                                r"invoke-(?:cim|wmi)method\b(?=.*?\bcreate\b).*?\bwin32_process\b|"
                                r"commandlineeventconsumer", re.I | re.S)
_NET_ENCODED_ARG = re.compile(r"(?:^|\s)[-/]e[a-z]*\s+[\"']?([A-Za-z0-9+/]{8,}={0,2})", re.I)
_NET_ENCODED_MAX = 4            # -EncodedCommand arguments decoded per command line
# Programs Windows' own tasks and WMI calls start all the time: their name in a member's command line is not enough,
# the arguments they were started with must be there too.
_NET_COMMON_HOSTS = frozenset(("cmd", "powershell", "pwsh", "rundll32", "regsvr32", "mshta", "wscript", "cscript",
                               "conhost"))


def _net_split_program(commandline):
    """(argv[0], the rest) of a Windows command line: a quoted program up to its closing quote, else up to the first
    blank."""
    text = str(commandline or "").strip()
    if text.startswith('"'):
        end = text.find('"', 1)
        return (text[1:end], text[end + 1:]) if end > 0 else (text[1:], "")
    parts = text.split(None, 1)
    return (parts[0], parts[1] if len(parts) > 1 else "") if parts else ("", "")


def _net_command_text(commandline):
    """A member's command line as the text that may name what it started: without its own program (argv[0]: a
    ``cmd.exe /c schtasks ...`` names no cmd.exe), with the scripts of at most ``_NET_ENCODED_MAX`` PowerShell
    ``-EncodedCommand`` arguments (base64 of UTF-16LE, quoted or not) added."""
    text = _net_split_program(commandline)[1]
    for m in itertools.islice(_NET_ENCODED_ARG.finditer(text), _NET_ENCODED_MAX):
        try:
            text += "\n" + base64.b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4)).decode("utf-16-le", "ignore")
        except (ValueError, TypeError):
            continue
    return text


def _net_plain(text):
    return " ".join(str(text or "").replace('"', " ").replace("'", " ").lower().split())


def _net_launcher_kind(image, commandline):
    """"wmi" when a process of this image and command line is WMI's provider host, "task" when it is the Task
    Scheduler (its svchost ``-s Schedule``, taskhostw, taskeng), else None. An svchost whose command line is not
    known is not taken for the scheduler."""
    name = _basename(str(image or "")).lower()
    if name == "wmiprvse.exe":
        return "wmi"
    if name in ("taskhostw.exe", "taskhost.exe", "taskeng.exe"):
        return "task"
    if name == "svchost.exe" and re.search(r"-s\s+schedule\b", str(commandline or ""), re.I):
        return "task"
    return None


def _net_names_program(image, text, commandline=None):
    """Whether a member's command text (``_net_command_text``) names the program of ``image`` (its file name, with or
    without ``.exe``). For one of ``_NET_COMMON_HOSTS`` the arguments of the process's own ``commandline`` must be in
    the text as well; one started with none is never named."""
    name = _basename(str(image or "")).lower()
    stem = name[:-4] if name.endswith(".exe") else name
    if not stem:
        return False
    if re.search(r"(?<![\w.-])%s(?:\.exe)?(?![\w.-])" % re.escape(stem), text.lower()) is None:
        return False
    if stem not in _NET_COMMON_HOSTS:
        return True
    arguments = _net_plain(_net_split_program(commandline)[1])
    return bool(arguments) and arguments in _net_plain(text)


def _net_sample_tree(process, sha256, start_ts, end_ts, agent_pids=()):
    """The process tree of a network session's sample, for its runner at the stop (``net_session.Traffic.set_tree``,
    which owns the contract): ``{"members": [{"pid", "process", "why"}], "note", "error", "complete"}``.

    Sysmon's ProcessCreate (EID 1) and CreateRemoteThread (EID 8) records of the session's span (60 s either side)
    are read in one query, oldest first and at most ``_NET_TREE_MAX``, so that a busy log cannot push the sample's
    own start out of the read; they are merged with the alert tree (``_process_map_from``). The roots are the
    processes started in that span whose Sysmon hash is the sample's ``sha256`` (exactly, ``_extract_sha256``):
    the sample and every copy of it, under any name (Ruling 168). Without one, the roots are the processes whose
    parent is the agent (``agent_pids``) or that a submission marked as the agent's detonation. Only when neither
    finds a process is the sample's name a root, a last resort the note says. Then their descendants (``why``
    "child"), and every process Sysmon saw one of them inject into (``why`` "injected") with that process's own
    descendants, until nothing more is added. A process whose parent is WMI's provider host (``why`` "wmi") or the
    Task Scheduler (``why`` "task", ``_net_launcher_kind``) joins with its descendants only when a member started no
    later than it had a command line that starts one that way (``schtasks /create``, ``Register-ScheduledTask``,
    ``wmic process call create``, ``Win32_Process``..., also inside ``-EncodedCommand``) and names its program: the
    scheduler's and WMI's other children are Windows' own (Ruling 179). A program the shell opened for a member (its
    parent explorer.exe) is not linked: explorer's children are the user's, and no record names the member that
    asked.

    ``complete`` is False when the read was cut (the note names the cap), when Sysmon is not running (the tree is
    then the alerts' only, and the note says so), when the roots are by name, or when there are none. A Sysmon
    query that fails raises, with its reason.
    """
    since = float(start_ts) - _NET_TREE_SLACK_S
    until = float(end_ts) + _NET_TREE_SLACK_S

    def iso(ts):
        return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).isoformat()

    notes, complete, events = [], True, []
    if not _is_sysmon_running():
        notes.append("Sysmon is not running, so the tree is the alerts' only")
        complete = False
    else:
        read = _read_sysmon_events(max_events=_NET_TREE_MAX, event_ids=[1, 8], since=iso(since), until=until,
                                   newest_first=False)
        read = read if isinstance(read, list) else []
        failed = [e for e in read if isinstance(e, dict) and "error" in e]
        if failed:
            raise RuntimeError("Sysmon could not be read: %s" % failed[0]["error"])
        events = [e for e in read if isinstance(e, dict)]
        if len(read) >= _NET_TREE_MAX:
            complete = False
            notes.append("the Sysmon read was cut at %d records (ProcessCreate and CreateRemoteThread, oldest first, "
                         "up to %s): processes started or injected into later are not in the tree"
                         % (_NET_TREE_MAX, events[-1].get("timestamp") if events else iso(since)))
    proc_map = _process_map_from(events)
    instances = _PidInstances(proc_map)
    name = _basename(str(process or "")).lower()
    sha = str(sha256 or "").strip().lower()
    agents = {str(p) for p in agent_pids or ()}
    in_span = {}
    for key, node in proc_map.items():
        began = _to_epoch(node.get("started") or node.get("first_seen"))
        if began is not None and since <= began <= until and not node.get("is_stub"):
            in_span[key] = node
    roots = [k for k, n in in_span.items() if sha and _extract_sha256(n.get("hashes")) == sha]
    if not roots:
        roots = [k for k, n in in_span.items()
                 if str(n.get("parent_pid") or "") in agents or "agent" in (n.get("detonation_sources") or [])]
    if not roots and name:
        roots = [k for k, n in in_span.items()
                 if (_basename(n.get("image") or "").lower() or (n.get("name") or "").lower()) == name]
        if roots:
            complete = False
            notes.append("no process had the sample's hash or the agent as its parent, so the processes named %s are "
                         "the sample's as a last resort" % name)
    if not roots:
        notes.insert(0, "no process of the sample (%s) started between %s and %s in Sysmon or the alerts"
                     % (process or sha256 or "unnamed", iso(since), iso(until)))
        return {"members": [], "error": None, "note": "; ".join(notes), "complete": False}
    why = {key: "sample" for key in roots}
    keys = _subtree_keys(proc_map, roots)
    injections = [ev for ev in events if ev.get("event_id") == 8]
    parent_lines = {(str(ev.get("pid")), ev.get("timestamp", "")): ev.get("parent_commandline") or ""
                    for ev in events if ev.get("event_id") == 1}
    launched = {}
    for key, node in in_span.items():
        parent = proc_map.get(node.get("parent_key") or "") or {}
        kind = _net_launcher_kind(parent.get("image") or node.get("parent_name"),
                                  parent.get("command_line") or parent_lines.get((str(node.get("pid")),
                                                                                  node.get("started") or "")))
        if kind:
            launched[key] = kind
    texts = {}
    starts_found = {}           # (member, kind): whether its command line starts one that way, searched once (M5)

    def started_it(key, kind):
        began_at = _to_epoch(in_span[key].get("started") or in_span[key].get("first_seen")) or 0
        starts = _NET_STARTS_BY_WMI if kind == "wmi" else _NET_STARTS_A_TASK
        for member in keys:
            node = proc_map.get(member) or {}
            if (_to_epoch(node.get("started") or node.get("first_seen")) or 0) > began_at:
                continue
            if member not in texts:
                named = _net_command_text(node.get("command_line"))
                texts[member] = (str(node.get("command_line") or "") + "\n" + named, named)
            # the way it starts is read in the whole command line (schtasks.exe is its own argv[0]), the name in
            # what it was given
            if (member, kind) not in starts_found:
                starts_found[(member, kind)] = starts.search(texts[member][0]) is not None
            if starts_found[(member, kind)] and _net_names_program(in_span[key].get("image"), texts[member][1],
                                                                   in_span[key].get("command_line")):
                return True
        return False

    grown = True
    while grown:
        grown = False
        for key, kind in launched.items():
            if key not in keys and started_it(key, kind):
                why.setdefault(key, kind)
                keys |= _subtree_keys(proc_map, [key])
                grown = True
        for ev in injections:
            ts = ev.get("timestamp", "")
            source = ev.get("source_pid") if ev.get("source_pid") is not None else ev.get("pid")
            if instances.resolve(str(source), ts) not in keys:
                continue
            target = instances.resolve(str(ev.get("target_pid")), ts) if ev.get("target_pid") is not None else None
            if target is None or target in keys:
                continue
            why.setdefault(target, "injected")
            keys |= _subtree_keys(proc_map, [target])
            grown = True
    members = []

    def began(key):
        return _to_epoch(proc_map[key].get("started") or proc_map[key].get("first_seen")) or 0

    for key in sorted(keys, key=began):
        node = proc_map[key]
        try:
            pid = int(node.get("pid"))
        except (TypeError, ValueError):
            continue
        members.append({"pid": pid, "process": _basename(node.get("image") or "") or node.get("name") or "",
                        "why": why.get(key, "child")})
    return {"members": members, "error": None, "note": "; ".join(notes) or None, "complete": complete}


def _network_beaconing_for_pid(pid):
    """Score a process's outbound connections for check-in periodicity.

    Reads Sysmon NetworkConnect events, which are logged as they happen and
    therefore remain available after the process has exited. Cached briefly
    because the result page polls this every few seconds.
    """
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return {"error": "invalid pid"}

    cached = _net_beacon_cache.get(pid)
    if cached and time.time() - cached[0] < _NET_BEACON_TTL:
        return cached[1]

    if not _is_sysmon_running():
        return {"available": False, "reason": "Sysmon not running"}
    try:
        conns, image = _sysmon_network_events(pid)
    except Exception as e:
        return {"available": False, "reason": str(e)}

    findings = memory_evidence.beaconing_from_connections(conns, process=image)
    endpoints = sorted({f"{ip}:{port}" for _, ip, port in conns})
    result = {
        "available": True,
        "connections": len(conns),
        "endpoints": endpoints[:50],
        "evidence_findings": findings,
    }
    _net_beacon_cache[pid] = (time.time(), result)
    if len(_net_beacon_cache) > 200:
        oldest = min(_net_beacon_cache, key=lambda k: _net_beacon_cache[k][0])
        _net_beacon_cache.pop(oldest, None)
    return result


_pipe_cache = {}                # (pid, sha256, at) -> (fetched_at, result)


def _pipe_submission_start(pid, sha256=None, at=None):
    """Start epoch of the submission that ran `pid` (the one at `at`, else the newest)."""
    try:
        with submissions_lock:
            subs = _load_submissions()
    except Exception:
        return None
    at_t = _to_epoch(at) if at else None
    starts = []
    for sub in subs or []:
        if str(sub.get("agent_pid") or "") != str(pid):
            continue
        if sha256 and str(sub.get("sha256") or "").lower() != str(sha256).lower():
            continue
        t = _to_epoch(sub.get("timestamp"))
        if t is not None:
            starts.append(t)
    if not starts:
        return None
    if at_t is not None:
        before = [t for t in starts if t - 60 <= at_t]
        return max(before) if before else min(starts)
    return max(starts)


def _subtree_keys(proc_map, roots):
    """The instance keys of `roots` and of every descendant of them in `proc_map` (its `children` links)."""
    keys, todo = set(), list(roots)
    while todo:
        key = todo.pop()
        if key in keys:
            continue
        keys.add(key)
        todo.extend((proc_map.get(key) or {}).get("children") or [])
    return keys


def _pipe_activity_for(pid, sha256=None, at=None):
    """Named pipes a detonated sample and its descendants created or connected to.

    Sysmon EID 17/18 in the submission's attribution window, scoped to the
    sample's process subtree. Events of this web UI process (the pipe proxy)
    are ignored. Cached briefly like _network_beaconing_for_pid.
    """
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return {"available": False, "reason": "invalid pid", "pipes": [], "evidence_findings": []}

    if not _is_sysmon_running():
        return {"available": False, "reason": "Sysmon not running", "pipes": [], "evidence_findings": []}

    start = _pipe_submission_start(pid, sha256, at)
    # The resolved submission is part of the key: a new detonation that got
    # the same PID within the TTL must not see the previous one's result.
    cache_key = (pid, (sha256 or "").lower() or None, at or None, start)
    cached = _pipe_cache.get(cache_key)
    if cached and time.time() - cached[0] < _NET_BEACON_TTL:
        return cached[1]

    anchor = start if start is not None else (_to_epoch(at) if at else None)
    since = until = None
    if anchor is not None:
        # 60 s slack before the anchor, as in _agent_detonation_index: the
        # submission timestamp and Sysmon's clock can differ slightly.
        since = datetime.datetime.fromtimestamp(anchor - 60).astimezone().isoformat()
        until = datetime.datetime.fromtimestamp(anchor + _AGENT_PID_WINDOW).astimezone().isoformat()

    try:
        proc_map, _ = _build_full_process_map()
    except Exception as e:
        return {"available": False, "reason": str(e), "pipes": [], "evidence_findings": []}

    instances = _PidInstances(proc_map)
    sample_key = instances.resolve(pid, anchor) if anchor is not None else instances.resolve_key(str(pid))
    rejected = None
    if sample_key is not None and anchor is not None:
        node = proc_map.get(sample_key) or {}
        began = _to_epoch(node.get("started") or node.get("first_seen"))
        ended = _to_epoch(node.get("superseded_at"))
        # An instance that was replaced before the detonation, or (with a
        # known submission start) began well before it, is an earlier holder
        # of the PID, not the sample. Same 60 s slack as the window.
        if (ended is not None and ended < anchor - 60) or \
                (start is not None and began is not None and began < start - 60):
            rejected, sample_key = sample_key, None
    if sample_key is None:
        # The sample's ProcessCreate is not in the map: attribute events of
        # its PID that no other known instance explains to a sentinel key.
        # Descendants cannot be found without the ProcessCreate.
        sentinel = f"{pid}?"
        sample_keys = {sentinel}
        pids = [str(pid)]

        def resolve(p, ts):
            key = instances.resolve(p, ts)
            if str(p) == str(pid) and (key is None or key == rejected):
                return sentinel
            return key or str(p)
    else:
        sample_keys = _subtree_keys(proc_map, [sample_key])
        nodes = [proc_map[k] for k in sample_keys if k in proc_map]
        # Once the whole subtree has exited, nothing later belongs to it.
        _, life_until = _instance_window(nodes)
        if life_until and (until is None or _to_epoch(life_until) < _to_epoch(until)):
            until = life_until
        pids = sorted({str(n.get("pid")) for n in nodes if str(n.get("pid") or "").isdigit()},
                      key=int)

        def resolve(p, ts):
            return instances.resolve(p, ts)

    raw_events, truncated = _pipe_events_for(pids, sample_keys, resolve, since, until)
    errors = [e for e in raw_events if isinstance(e, dict) and "error" in e]
    events = [e for e in raw_events if isinstance(e, dict) and "error" not in e]
    if errors and not events:
        return {"available": False, "reason": errors[0]["error"], "pipes": [], "evidence_findings": []}

    result = pipe_analysis.analyze(events, sample_keys, resolve, self_pid=os.getpid())
    result["available"] = True
    result["truncated"] = truncated
    _pipe_cache[cache_key] = (time.time(), result)
    if len(_pipe_cache) > 200:
        oldest = min(_pipe_cache, key=lambda k: _pipe_cache[k][0])
        _pipe_cache.pop(oldest, None)
    return result


_PIPE_ACTIVITY_MAX_EVENTS = 2000
_PIPE_NAME_QUERY_MAX = 20       # pipe names whose other parties are looked up
_PIPE_XPATH_NAMES = 5           # pipe names per XPath query


def _pipe_events_for(pids, sample_keys, resolve, since, until):
    """Sysmon EID 17/18 for a detonation, queried pipe-first.

    First the subtree's own events (PID-list queries), so the busy rest of
    the host cannot push the sample's events out of the event cap; then the
    events of every process on the pipes the sample touched (name equality
    queries), so other parties are still seen for cross_process. Returns
    (events, truncated); `truncated` is also set when pipe names were not
    looked up (over `_PIPE_NAME_QUERY_MAX`, or not safe in an XPath literal).
    """
    self_pid = os.getpid()
    truncated = len(pids) > _GRAPH_PIPE_MAX_PIDS
    pids = [p for p in pids if p != str(self_pid)][:_GRAPH_PIPE_MAX_PIDS]
    events, seen = [], set()

    def add(raw):
        nonlocal truncated
        raw = raw if isinstance(raw, list) else []
        if len(raw) >= _PIPE_ACTIVITY_MAX_EVENTS:
            truncated = True
        for ev in raw:
            if not isinstance(ev, dict):
                continue
            ident = None if "error" in ev else \
                (ev.get("type"), str(ev.get("pid")), ev.get("pipe"), ev.get("timestamp"))
            if ident is not None and ident in seen:
                continue
            seen.add(ident)
            events.append(ev)

    for i in range(0, len(pids), _PIPE_XPATH_PIDS):
        add(_read_sysmon_events(event_ids=[17, 18], since=since, until=until,
                                pid=pids[i:i + _PIPE_XPATH_PIDS],
                                max_events=_PIPE_ACTIVITY_MAX_EVENTS))

    names, wanted = [], set()
    own = sorted((ev for ev in events if "error" not in ev and ev.get("type")
                  and not pipe_analysis.is_ignored(ev, self_pid)
                  and resolve(str(ev.get("pid")), ev.get("timestamp") or "") in sample_keys),
                 key=lambda ev: _to_epoch(ev.get("timestamp")) or 0.0)
    for ev in own:
        name = ev.get("pipe") or ""
        if name in wanted:
            continue
        wanted.add(name)
        if not _xpath_safe_name(name) or len(names) >= _PIPE_NAME_QUERY_MAX:
            truncated = True
            continue
        names.append(name)
    for i in range(0, len(names), _PIPE_XPATH_NAMES):
        add(_read_sysmon_events(event_ids=[17, 18], since=since, until=until,
                                pipe_names=names[i:i + _PIPE_XPATH_NAMES],
                                max_events=_PIPE_ACTIVITY_MAX_EVENTS))
    return events, truncated


def _syscall_stubs_measured(counts):
    """How many stubs a syscall scan measured: every state but `unreadable`, which is a stub nobody read."""
    counts = counts if isinstance(counts, dict) else {}
    return sum(v for k, v in counts.items() if k != "unreadable" and isinstance(v, int) and not isinstance(v, bool))


def _syscall_mark_unobserved(result):
    """A syscall scan `result` that measured no stub is NOT OBSERVED, not CLEAN: what it did not read is not evidence
    of being clean. A label another finding raised (a stub the sample carries) is left as it is."""
    evidence = result.get("evidence")
    if (isinstance(evidence, dict) and evidence.get("label") == "CLEAN"
            and not _syscall_stubs_measured(result.get("counts"))):
        evidence["label"] = "NOT OBSERVED"
        evidence["note"] = f"The syscall scan measured no stub: {result.get('note') or 'nothing was read'}"
    return result


def _syscall_verdict_reasons(stage, evidence, reasons, only_source=False):
    """What the syscall stage of a detonation leaves unsaid by its score, said in the verdict, the way a live scan
    that observed nothing is: a partial measurement, a stub search that did not cover the process, and stubs that
    diverged, which are not scored. Without it a result full of `diverged` or of unread stubs reads as a clean
    process. A stage that measured no stub at all, as the only memory source, is NOT OBSERVED."""
    if not stage:
        return
    counts = stage.get("counts") if isinstance(stage.get("counts"), dict) else {}
    gaps = []
    if stage.get("partial"):
        gaps.append(str(stage.get("note") or "not every stub could be measured"))
    stubs = stage.get("stubs") if isinstance(stage.get("stubs"), dict) else {}
    search = stubs.get("process") if isinstance(stubs.get("process"), dict) else {}
    if search.get("error"):
        gaps.append(f"the search of its memory for stubs failed: {search['error']}")
    elif search.get("partial"):
        gaps.append(f"the search of its memory for stubs is partial: {search.get('note') or 'not all of it was read'}")
    if gaps:
        evidence.setdefault("partial_sources", []).append("syscalls")
        reasons.append(f"Syscall measurement is partial ({'; '.join(gaps)[:400]}) - what it did not read is not "
                       "evidence of being clean")
    # an unreadable stub was not measured: a stage that read none is a stage that observed nothing
    if not _syscall_stubs_measured(counts) and only_source and evidence.get("label") == "CLEAN":
        evidence["label"] = "NOT OBSERVED"
        evidence["note"] = f"The syscall stage measured no stub: {stage.get('note') or 'nothing was read'}"
    renumbered = stage.get("renumbered") if isinstance(stage.get("renumbered"), int) else 0
    diverged = max(0, int(counts.get("diverged") or 0) - renumbered)
    if diverged:
        evidence["syscalls_diverged"] = diverged
        reasons.append(f"{diverged} syscall stub{'s' if diverged != 1 else ''} diverged: the bytes changed, and nothing "
                       "tells a hook from a patch - there is no jump to follow, its owner could not be resolved, or it "
                       "goes straight into ntdll or the stub's own module - not scored, and not evidence of being clean")


def _compute_verdict(results, matching_alerts):
    """Aggregate a single verdict from EDR alerts, LitterBox findings, and beacon scans.
    Mirrors the Detonator reference UI's edr_verdict concept."""
    score = 0
    reasons = []

    # EDR alerts weighted by severity
    crit = high = 0
    for alert in matching_alerts:
        sev = (alert.get("severity") or "").lower()
        if sev in ("critical", "crit"):
            crit += 1
        elif sev in ("high", "medium"):
            high += 1
    if crit:
        score += 3
        reasons.append(f"{crit} critical EDR alert(s)")
    if high:
        score += 2
        reasons.append(f"{high} high/medium EDR alert(s)")
    other_alerts = len(matching_alerts) - crit - high
    if other_alerts > 0:
        score += 1
        reasons.append(f"{other_alerts} low/other EDR alert(s)")

    # LitterBox dynamic indicators
    # PE-Sieve and Moneta are not scored here: they feed the memory evidence
    # model below, so a finding both of them report counts as one corroborated
    # fact rather than twice.

    # LitterBox static score (0-10 scale from LitterBox info)
    info = results.get("litterbox_info") or {}
    if isinstance(info, dict) and isinstance(info.get("score"), (int, float)):
        if info["score"] >= 7:
            score += 3
            reasons.append(f"LitterBox score {info['score']}/10")
        elif info["score"] >= 4:
            score += 1
            reasons.append(f"LitterBox score {info['score']}/10")

    # --- Live-memory evidence (all scanners, one model) ---
    # Every memory scanner's output goes through memory_evidence, which weighs
    # findings by evidence class, persistence across samples, cross-tool
    # corroboration and novelty against this host's baseline. That replaces the
    # old per-tool point rules, which trusted each tool's own severity and so
    # graded a clean explorer.exe as malicious.
    process_name = ""
    agent = results.get("agent") or {}
    if isinstance(agent, dict):
        process_name = (agent.get("execution") or {}).get("process_name") or ""
    if not process_name:
        process_name = (results.get("file_info") or {}).get("name") or ""

    # The capture's findings carry no process: they are the sample's, so they go
    # to its process - the one named above, else the image Sysmon saw for this
    # very PID (network_beaconing is the root PID's own connections; the named
    # pipes cover the whole subtree, so a child's image could come from there)
    network_process = process_name
    block = results.get("network_beaconing")
    for f in (block.get("evidence_findings") or []) if isinstance(block, dict) and not network_process else []:
        if isinstance(f, dict) and f.get("process"):
            network_process = f["process"]
            break
    mem_findings = memory_evidence.collect(results, process=process_name, network_process=network_process)
    mem_findings += _syscall_stage_findings(results.get("syscalls"))
    mem_sources = [k for k in ("aether", "process_dump", "hunt_sleeping_beacons",
                               "beaconeye", "exit_capture_result") if results.get(k)]
    if _syscall_stage_entry(results.get("syscalls")):
        mem_sources.append("syscalls")
    if (results.get("network_beaconing") or {}).get("evidence_findings"):
        mem_sources.append("network_beaconing")
    if (results.get("named_pipes") or {}).get("evidence_findings"):
        mem_sources.append("named_pipes")
    # The network report of the sample: a source as soon as there is one, so a
    # capture that found nothing still says it was looked at
    if isinstance(results.get("network"), dict):
        mem_sources.append("network")
    if mem_sources:
        evidence = memory_evidence.score(mem_findings, baseline=_memory_baseline)

        # Distinguish "scanned and found nothing" from "could not observe".
        # A process that exited before the live scan produces no findings,
        # which must not be read as a clean result - unless the exit dump
        # captured it, in which case it was observed after all.
        aether_res = results.get("aether") or {}
        exit_res = results.get("exit_capture_result") or {}
        exit_observed = isinstance(exit_res, dict) and exit_res.get("observed")
        if (isinstance(aether_res, dict) and aether_res.get("observed") is False
                and not exit_observed):
            evidence["label"] = "NOT OBSERVED"
            evidence["note"] = aether_res.get("observation_note")
            reasons.append(
                "Live-memory scan observed nothing - the process exited before "
                "it ran (not evidence of being clean)"
            )
        elif exit_observed and aether_res.get("observed") is False:
            evidence["note"] = ("Process exited before the live scan; it was "
                                "analyzed from its exit-time memory dump instead.")
        evidence["sources_present"] = mem_sources
        _syscall_verdict_reasons(_syscall_stage_entry(results.get("syscalls")), evidence, reasons,
                                 only_source=mem_sources == ["syscalls"])

        # Emitted even when empty, so the UI can tell "tools ran, nothing
        # scored" apart from "tools never ran".
        results["memory_evidence"] = evidence

        # The evidence score is already calibrated (2.0 suspicious / 6.0
        # malicious); fold it in at the same scale as the other signals.
        if evidence["score"] >= memory_evidence.VERDICT_MALICIOUS:
            score += 4
        elif evidence["score"] >= memory_evidence.VERDICT_SUSPICIOUS:
            score += 2
        # Below VERDICT_SUSPICIOUS the evidence model itself calls the result
        # CLEAN. Adding a point anyway turned every sample with a little
        # uncorroborated noise into SUSPICIOUS overall.
        if evidence["score"] >= memory_evidence.VERDICT_SUSPICIOUS:
            reasons.extend(evidence["reasons"][:4])
        elif evidence["score"] > 0:
            reasons.append(
                f"Weak memory findings only (evidence score {evidence['score']}, "
                f"below the {memory_evidence.VERDICT_SUSPICIOUS} threshold) - not counted"
            )
        if evidence["suppressed_count"]:
            reasons.append(
                f"{evidence['suppressed_count']} finding(s) suppressed by the host baseline"
            )

    if score >= 3:
        label = "MALICIOUS"
    elif score >= 1:
        label = "SUSPICIOUS"
    else:
        label = "CLEAN"
    verdict = {"label": label, "score": score, "reasons": reasons}
    # A capture cut by a cap or a budget may hold the C2 in what was not
    # analysed: the verdict says so, and a CLEAN is then no "nothing found".
    incomplete = memory_evidence.network_incomplete(results.get("network"))
    if incomplete:
        verdict["incomplete"] = True
        verdict["incomplete_reasons"] = incomplete
        # not only a cut capture: a lost isolation or a stop from inside the guest is a reason too (final review M2)
        reasons.append("Network analysis incomplete (" + "; ".join(incomplete)
                       + ") - not everything the sample did is in this verdict")
        if isinstance(results.get("memory_evidence"), dict):
            results["memory_evidence"]["incomplete"] = incomplete
    return verdict


def _add_hash_to_ioc(sha256_hash, filename=""):
    """Add a file hash to Rustinel's IOC hash feed for real-time detection."""
    # Try multiple possible IOC paths
    ioc_paths = [
        os.path.join(RUSTINEL_INSTALL_DIR, "rules", "ioc", "hashes.txt"),
        r"C:\tools\detection-rules\ioc\hashes.txt",
    ]

    for hashes_file in ioc_paths:
        if os.path.isfile(hashes_file):
            try:
                # Check if hash already exists
                with open(hashes_file, "r") as f:
                    existing = f.read()
                if sha256_hash in existing:
                    return {"status": "exists", "path": hashes_file}

                # Append hash with comment
                with open(hashes_file, "a") as f:
                    comment = f"  # {filename}" if filename else ""
                    f.write(f"{sha256_hash}{comment}\n")
                return {"status": "added", "path": hashes_file, "hash": sha256_hash}
            except (IOError, OSError) as e:
                return {"status": "error", "error": str(e)}

    # No IOC file found - create one in the default location
    default_path = os.path.join(RUSTINEL_INSTALL_DIR, "rules", "ioc", "hashes.txt")
    try:
        os.makedirs(os.path.dirname(default_path), exist_ok=True)
        with open(default_path, "a") as f:
            comment = f"  # {filename}" if filename else ""
            f.write(f"{sha256_hash}{comment}\n")
        return {"status": "created", "path": default_path, "hash": sha256_hash}
    except (IOError, OSError) as e:
        return {"status": "error", "error": str(e)}


def _readable_roots():
    """The folders whose files the web UI hands out: /api/file/download and the RIZIN tab."""
    return [
        os.path.normpath(RUSTINEL_ALERTS_DIR),
        r"C:\Users",
        r"C:\Windows\Temp",
        r"C:\Temp",
        # Memory dumps and the artifacts extracted from them
        PROCESSDUMP_DIR,
        RIZIN_UPLOAD_DIR,
        # Secured stage-2 samples of the FIREWALL tab (read only: it is not a write target)
        CAPTURE_DIR,
    ]


def _readable(path):
    """True if `path` is a local path inside one of _readable_roots() (see _readable_path)."""
    return _readable_path(path) is not None


# A drive path on Windows (after normpath): the only form a readable path may have there
_DRIVE_PATH_RE = re.compile(r"[A-Za-z]:\\")


def _readable_path(path):
    r"""The real path of `path` if it is a local path inside one of _readable_roots(), else None. The
    caller opens or sends the real path, the one that was checked: a link swapped in afterwards changes
    nothing.

    Only absolute paths, and on Windows only drive paths (X:\...). UNC, device and NT paths (\\host\share,
    \\?\, \\.\, \??\UNC\host) and drive-relative ones (C:x, \x) are refused before anything resolves
    them: resolving \\host\share would connect to that host.
    """
    if not isinstance(path, str) or not path or "\0" in path:
        return None
    if path.replace("/", "\\").startswith("\\\\"):
        return None
    norm = os.path.normpath(path)
    if not os.path.isabs(norm) or (os.name == "nt" and not _DRIVE_PATH_RE.match(norm)):
        return None
    return _resolve_within(norm, _readable_roots())


@app.route("/api/file/download")
def api_file_download():
    """Serve a file for download given its path (only from monitored directories)."""
    filepath = request.args.get("path", "")
    if not filepath:
        return jsonify({"error": "No path specified"}), 400

    # Security: only allow files from known monitored directories; the file sent is the one checked
    real_path = _readable_path(filepath)
    if real_path is None:
        return jsonify({"error": "Access denied: path outside allowed directories"}), 403

    if not os.path.isfile(real_path):
        return jsonify({"error": "File not found"}), 404

    directory = os.path.dirname(real_path)
    filename = os.path.basename(real_path)
    # Samples can be HTML/SVG; never let the browser render one on this origin.
    resp = send_from_directory(directory, filename, as_attachment=True,
                               mimetype="application/octet-stream")
    resp.headers["Content-Security-Policy"] = "sandbox; default-src 'none'"
    return resp


@app.route("/api/file/hex")
def api_file_hex():
    """Return hex dump of a file's bytes starting from a given offset."""
    filepath = request.args.get("path", "")
    # Negative sizes would make f.read() return the whole file as a JSON int list.
    num_bytes = max(1, min(request.args.get("bytes", 8192, type=int) or 8192, 65536))
    start_offset = max(request.args.get("offset", 0, type=int), 0)

    if not filepath:
        return jsonify({"error": "No path specified"}), 400

    norm_path = os.path.normpath(filepath)
    if not os.path.isfile(norm_path):
        return jsonify({"error": "File not found", "hex": ""}), 404

    try:
        file_size = os.path.getsize(norm_path)
        with open(norm_path, "rb") as f:
            f.seek(start_offset)
            data = f.read(num_bytes)

        # Generate hex dump
        lines = []
        for line_offset in range(0, len(data), 16):
            chunk = data[line_offset:line_offset + 16]
            hex_part = " ".join(f"{b:02x}" for b in chunk[:8])
            hex_part += "  " + " ".join(f"{b:02x}" for b in chunk[8:])
            ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            abs_offset = start_offset + line_offset
            lines.append(f"{abs_offset:08x}  {hex_part:<49s} |{ascii_part}|")

        # Also provide raw bytes as list for the data inspector
        raw_bytes = list(data)

        return jsonify({
            "hex": "\n".join(lines),
            "size": file_size,
            "bytes_shown": len(data),
            "offset": start_offset,
            "raw_bytes": raw_bytes,
        })
    except (IOError, OSError) as e:
        return jsonify({"error": str(e), "hex": ""}), 500


@app.route("/api/file/hex/upload", methods=["POST"])
def api_file_hex_upload():
    """Accept a file upload, save to temp, return hex dump + path for further pagination."""
    if "file" not in request.files:
        return jsonify({"error": "No file provided"}), 400

    file = request.files["file"]
    filename = file.filename or "uploaded_file"
    file_bytes = file.read()

    # Save to a temp directory for subsequent pagination requests
    import tempfile
    hex_temp_dir = os.path.join(tempfile.gettempdir(), "hex_uploads")
    os.makedirs(hex_temp_dir, exist_ok=True)

    # Use hash-based name to avoid conflicts but keep extension
    file_hash = hashlib.sha256(file_bytes).hexdigest()[:16]
    safe_name = "".join(c for c in filename if c.isalnum() or c in ".-_")[:80]
    dest_path = os.path.join(hex_temp_dir, f"{file_hash}_{safe_name}")

    with open(dest_path, "wb") as f:
        f.write(file_bytes)

    # Generate initial hex dump
    num_bytes = max(1, min(request.form.get("bytes", 512, type=int) or 512, 65536))
    lines = []
    for line_offset in range(0, min(len(file_bytes), num_bytes), 16):
        chunk = file_bytes[line_offset:line_offset + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk[:8])
        hex_part += "  " + " ".join(f"{b:02x}" for b in chunk[8:])
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{line_offset:08x}  {hex_part:<49s} |{ascii_part}|")

    return jsonify({
        "hex": "\n".join(lines),
        "size": len(file_bytes),
        "bytes_shown": min(len(file_bytes), num_bytes),
        "offset": 0,
        "raw_bytes": list(file_bytes[:num_bytes]),
        "path": dest_path,
        "filename": filename,
    })


@app.route("/api/file/hex/write", methods=["POST"])
def api_file_hex_write():
    """Write modified bytes back to a file at a specific offset (hex editor save)."""
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "No JSON body provided"}), 400

    filepath = data.get("path", "")
    offset = data.get("offset", 0)
    byte_values = data.get("bytes", [])  # List of int values 0-255

    if not filepath:
        return jsonify({"error": "No path specified"}), 400
    if not byte_values:
        return jsonify({"error": "No bytes to write"}), 400

    norm_path = os.path.normpath(filepath)

    # Writes are limited to places that hold samples and analysis copies.
    # Previously all of C:\Users was writable - including every user's
    # Startup folder, i.e. code execution at next logon. Executable script
    # and shortcut types are refused even inside these folders.
    import tempfile
    allowed_write_dirs = [
        os.path.join(tempfile.gettempdir(), "hex_uploads"),
        r"C:\Temp",
        r"C:\Users\Public\Downloads",    # where the agent drops samples
        PROCESSDUMP_DIR,
    ]
    if not _path_within(norm_path, allowed_write_dirs):
        return jsonify({"error": "Access denied: write not allowed to this path",
                        "allowed": allowed_write_dirs}), 403
    if os.path.splitext(norm_path)[1].lower() in (
            ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".lnk", ".hta", ".py"):
        return jsonify({"error": "Access denied: refusing to modify script/shortcut files"}), 403

    if not os.path.isfile(norm_path):
        return jsonify({"error": "File not found"}), 404

    # Validate types before touching the file: a string offset or non-int byte
    # used to surface as an uncaught TypeError (500).
    if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
        return jsonify({"error": "offset must be a non-negative integer"}), 400
    if not isinstance(byte_values, list) or not all(
            isinstance(b, int) and not isinstance(b, bool) and 0 <= b <= 255 for b in byte_values):
        return jsonify({"error": "bytes must be a list of integers 0-255"}), 400
    if len(byte_values) > 1024 * 1024:
        return jsonify({"error": "at most 1 MiB per write"}), 400
    if offset + len(byte_values) > os.path.getsize(norm_path):
        return jsonify({"error": "write would extend past the end of the file"}), 400

    try:
        raw_bytes = bytes(byte_values)
        with open(norm_path, "r+b") as f:
            f.seek(offset)
            f.write(raw_bytes)

        return jsonify({
            "status": "ok",
            "path": norm_path,
            "offset": offset,
            "bytes_written": len(raw_bytes),
        })
    except (IOError, OSError) as e:
        return jsonify({"error": str(e)}), 500


# --- Rizin (RIZIN tab) ---
# One rizin session per opened file and browser tab (rizin_sessions). The
# views run fixed commands that the server builds from validated numbers; text
# from the browser reaches rizin only through the console and its allowlist.
# Strings and imports are filtered and paged here, from a copy kept per session;
# the flag names for the console's Tab as well. Those copies are bounded: rows as
# tuples, at most RIZIN_ROWS_MAX, none of a list larger than VIEW_ANSWER_MAX. That
# cap is for those three lists only; the function list reads afl's text, which is
# small enough for a dump of any size (see _rizin_functions).
RIZIN_UPLOAD_DIR = os.path.join(tempfile.gettempdir(), "rizin_uploads")
RIZIN_UPLOADS_KEEP = 40
RIZIN_DUMPS_LISTED = 500        # newest dump files in /api/rizin/files
RIZIN_SCAN_MAX = 20000          # files looked at under a folder for that list
RIZIN_REAP_INTERVAL = 60        # seconds; idle sessions also end without any call
RIZIN_DISASM_COUNT = 400
RIZIN_DISASM_MAX = 2000
RIZIN_DISASM_CONTEXT = 64       # at most this many ops after addr on a first page that has to reach addr
RIZIN_HEX_LEN = 512
RIZIN_HEX_MAX = 4096
RIZIN_PAGE = 200
RIZIN_PAGE_MAX = 1000
RIZIN_FLAGS_MAX = 200           # names in one /flags answer (the console's Tab)
# Rows of izj, iij, flj or afl kept per session; the rest is left out (truncated in the answer, which the
# function list's shape has no room for). An answer of the first three over rizin_sessions.VIEW_ANSWER_MAX
# is not read in at all: the list says to filter in the console instead
RIZIN_ROWS_MAX = 200000
RIZIN_FILTER_HINT = {"strings": "iz~text", "imports": "ii~name"}
RIZIN_XREFS_MAX = 500
# Addresses per "pdj 1 @@= ..." command: rizin reads command lines of up to 4 KB.
RIZIN_BATCH = 100
RIZIN_NO_DECOMPILER = "Decompiler not available (rz-ghidra missing)"
# Why a decompile ended the session: pdgj ran over rizin_sessions.DECOMPILE_TIMEOUT and rizin was stopped
RIZIN_DECOMPILE_SLOW = "Decompiling took too long, the session ended."
_RIZIN_TAB_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
# A function or flag name for seek; nothing rizin reads as an operator, modifier or variable.
_RIZIN_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.]{0,255}")
_RIZIN_HEX_RE = re.compile(r"0[xX][0-9a-fA-F]{1,16}")
_RIZIN_DEC_RE = re.compile(r"[0-9]{1,20}")
_RIZIN_NUMBER_RE = re.compile(r"[0-9]{1,10}")
_RIZIN_GHIDRA_RE = re.compile(r"(?m)^\s*ghidra\b")
_rizin_manager = None
_rizin_lock = threading.Lock()
# session -> {"gen": n, key: (version, value)}: strings, imports, flags and whether rz-ghidra loads.
_rizin_cache = weakref.WeakKeyDictionary()
_rizin_cache_lock = threading.Lock()
# session -> {key: _RizinLoad}: the copies being loaded now (see _rizin_cached)
_rizin_loading = weakref.WeakKeyDictionary()
RIZIN_LOAD_WAIT = 2.0           # s a request waits for a copy another one loads, as for rizin's pipe
_rizin_install = {"key": None, "value": None}
_rizin_install_lock = threading.Lock()


def _get_rizin():
    """The rizin sessions of this process, created on first use (no threads at import)."""
    global _rizin_manager
    with _rizin_lock:
        if _rizin_manager is None:
            _rizin_manager = rizin_sessions.RizinSessions(exe=rizin_sessions.RIZIN_EXE)
            atexit.register(_rizin_manager.shutdown)
            threading.Thread(target=_rizin_reaper, args=(_rizin_manager,), daemon=True,
                             name="rizin-reaper").start()
        return _rizin_manager


def _rizin_reaper(manager):
    # Every call reaps too; this ends idle sessions when no tab calls any more.
    while True:
        time.sleep(RIZIN_REAP_INTERVAL)
        try:
            manager.reap()
        except Exception as e:
            print(f"[rizin] reaping idle sessions failed: {e}")


def _rizin_reap():
    manager = _rizin_manager
    if manager is not None:
        manager.reap()


def _rizin_installation():
    """installed, path, version and ghidra for rizin_sessions.RIZIN_EXE; rizin is asked once per file."""
    exe = rizin_sessions.RIZIN_EXE
    try:
        st = os.stat(exe)
    except (OSError, ValueError):
        st = None
    if st is None or not stat.S_ISREG(st.st_mode):
        return {"installed": False, "path": exe, "version": None, "ghidra": False}
    key = (exe, st.st_mtime_ns, st.st_size)
    with _rizin_install_lock:
        if _rizin_install["key"] != key:
            _rizin_install.update(key=key, value=_rizin_probe(exe))
        return dict(_rizin_install["value"], installed=True, path=exe)


def _rizin_probe(exe):
    env = rizin_sessions.rizin_environment(exe)

    def run(*args):
        try:
            return _run_cmd([exe, *args], timeout=60, stdin=subprocess.DEVNULL, cwd=tempfile.gettempdir(),
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), env=env).stdout
        except (OSError, subprocess.SubprocessError):
            return ""

    version = re.match(r"rizin (\S+)", run("-v").strip())
    # Lc lists the core plugins; rz-ghidra is "ghidra" there once it loads (as install-rizin.ps1 checks).
    return {"version": version.group(1) if version else None,
            "ghidra": bool(_RIZIN_GHIDRA_RE.search(run("-N", "-qc", "Lc", "--")))}


def _rizin_refused(reason):
    return jsonify({"refused": reason}), 400


def _rizin_call(sid, view):
    """jsonify(view(session)) for the session `sid`; its states and refusals as HTTP answers."""
    try:
        return jsonify(view(_get_rizin().get(sid)))
    except rizin_sessions.RizinRefused as e:
        return _rizin_refused(e.reason)
    except rizin_sessions.RizinBusy as e:
        return jsonify({"busy": True, "step": e.step}), 409
    except rizin_sessions.SessionMoved:
        return jsonify({"moved": True}), 409
    except rizin_sessions.SessionEnded:
        return jsonify({"error": "session ended"}), 404
    except (rizin_sessions.RizinTimeout, rizin_sessions.RizinDied) as e:
        # rizin was stopped and the session ended with it.
        return jsonify({"error": "session ended", "reason": str(e)}), 404
    except rizin_sessions.RizinTooLarge as e:
        return jsonify({"error": str(e)}), 500
    except ValueError as e:
        return jsonify({"error": f"rizin answered something unexpected: {e}"}), 500
    except OSError as e:
        # a full disk, for one: the pending save that Full analysis writes first
        return jsonify({"error": f"a file could not be read or written on the VM: {e}"}), 500


class _RizinLoad:
    """A copy being loaded for one request; the requests that want the same copy meanwhile wait for it."""

    def __init__(self, gen, version):
        self.gen, self.version = gen, version
        self.done = threading.Event()
        self.value = self.error = None


def _rizin_cached(session, key, load, version=None):
    """load() once per session (and version); a console command (see _rizin_forget) makes it load again.

    Requests that want the copy while another one loads it wait for that load (up to RIZIN_LOAD_WAIT, then
    busy as for rizin's pipe) rather than ask rizin once more: Tab pressed again right after a console
    command runs flj once.
    """
    with _rizin_cache_lock:
        cache = _rizin_cache.setdefault(session, {"gen": 0})
        if key in cache and cache[key][0] == version:
            return cache[key][1]
        gen = cache["gen"]
        loading = _rizin_loading.setdefault(session, {})
        flight = loading.get(key)
        mine = flight is None or flight.gen != gen or flight.version != version
        if mine:
            flight = loading[key] = _RizinLoad(gen, version)
    if not mine:
        if not flight.done.wait(RIZIN_LOAD_WAIT):
            raise rizin_sessions.RizinBusy("view")
        if flight.error is not None:
            raise flight.error
        return flight.value
    try:
        flight.value = load()
    except BaseException as e:
        flight.error = e
        raise
    finally:
        with _rizin_cache_lock:
            if _rizin_loading.get(session, {}).get(key) is flight:
                del _rizin_loading[session][key]
            cache = _rizin_cache.setdefault(session, {"gen": 0})
            if flight.error is None and cache["gen"] == gen:
                cache[key] = (version, flight.value)
        flight.done.set()
    return flight.value


def _rizin_forget(session, keys=None):
    """Drop the session's copies (only those of keys, if given); a load that runs meanwhile keeps nothing."""
    with _rizin_cache_lock:
        cache = _rizin_cache.get(session, {"gen": 0})
        kept = {k: v for k, v in cache.items() if keys is not None and k != "gen" and k not in keys}
        _rizin_cache[session] = dict(kept, gen=cache["gen"] + 1)


def _rizin_address(value, what="addr"):
    """An address from a request: an integer, or text in decimal or 0x hex."""
    if isinstance(value, str):
        text = value.strip()
        if _RIZIN_HEX_RE.fullmatch(text):
            value = int(text, 16)
        elif _RIZIN_DEC_RE.fullmatch(text):
            value = int(text)
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < 2 ** 64:
        raise rizin_sessions.RizinRefused(f"{what} must be an address from 0 to 2^64-1, decimal or 0x...")
    return value


def _rizin_arg_address(session):
    """The addr parameter; without it the session's current address."""
    raw = request.args.get("addr")
    if raw is None:
        seek = session.status()["seek"]
        if seek is None:
            raise rizin_sessions.RizinRefused("addr is missing")
        return seek
    return _rizin_address(raw)


def _rizin_arg_number(name, default, low, high):
    raw = request.args.get(name)
    if raw is None:
        return default
    if not _RIZIN_NUMBER_RE.fullmatch(raw) or not low <= int(raw) <= high:
        raise rizin_sessions.RizinRefused(f"{name} must be a whole number from {low} to {high}")
    return int(raw)


def _rizin_arg_text():
    q = request.args.get("q", "")
    if len(q) > 200 or any(ord(c) < 32 or ord(c) == 127 for c in q):
        raise rizin_sessions.RizinRefused("q must be plain text of up to 200 characters")
    return q.casefold()


def _rizin_body(optional=False):
    """The request's JSON object; with ``optional`` a request without a body counts as an empty one."""
    body = request.get_json(silent=True)
    if body is None and optional:
        return {}
    if not isinstance(body, dict):
        raise rizin_sessions.RizinRefused("a JSON object is expected")
    return body


def _rizin_int(value):
    """An address in rizin's JSON; None for none (rizin also writes 2^64-1 for none)."""
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < 2 ** 64 - 1:
        return None
    return value


def _rizin_function(session, addr):
    """afij's description of the function at (or around) addr, or None."""
    info = session.json(f"afij @ {addr:#x}")
    fn = info[0] if isinstance(info, list) and info else None
    if isinstance(fn, dict) and _rizin_int(fn.get("offset")) is not None and isinstance(fn.get("name"), str):
        return fn
    return None


def _rizin_function_ops(session, fn):
    # pdfj covers the whole function: FUNCTION_ANSWER_MAX bounds what decoding and parsing it can take
    data = session.json(f"pdfj @ {fn['offset']:#x}", limit=rizin_sessions.FUNCTION_ANSWER_MAX)
    return _rizin_ops(data.get("ops") if isinstance(data, dict) else None)


def _rizin_ops(raw):
    """Ops of pdfj/pdj as the views show them, in address order."""
    ops = []
    for op in raw if isinstance(raw, list) else []:
        if not isinstance(op, dict) or _rizin_int(op.get("offset")) is None:
            continue
        comment = op.get("comment")
        try:
            # rizin's JSON carries comments in base64
            comment = base64.b64decode(comment, validate=True).decode("utf-8", "replace") \
                if isinstance(comment, str) else None
        except ValueError:
            comment = None
        size = op.get("size")
        ops.append({"offset": op["offset"],
                    "size": size if isinstance(size, int) and not isinstance(size, bool) and size > 0 else 1,
                    "text": str(op.get("disasm") or op.get("opcode") or "invalid"),
                    "type": str(op.get("type") or "invalid"),
                    "jump": _rizin_int(op.get("jump")),
                    "comment": comment})
    ops.sort(key=lambda op: op["offset"])
    return ops


_AFL_ROW_RE = re.compile(r"^[ \t]*(0x[0-9a-fA-F]{1,16})[ \t]+([0-9]{1,9})[ \t]+([0-9]{1,19})"
                         r"(?:[ \t]*->[ \t]*[0-9]{1,19})?[ \t]+([^ \t\r\n]|[^ \t\n][^\n]*?[^ \t\r\n])"
                         r"[ \t]*\r?$", re.M)


def _rizin_functions(session):
    """The functions as rizin's ``afl`` lists them: [{name, offset, size, nbbs}] by address.

    Read from afl's text, not from aflj: rizin's JSON of a function carries its references and variables
    too (about 2.7 KB per function, 44 MB for a 16 000-function dump), so the list of a big dump ran into
    the answer cap and the tab had none. afl's row is about 63 B (offset, nbbs, size, optionally
    "-> realsz", name), the same four values the answer has. A line that is no row is left out, and at
    most RIZIN_ROWS_MAX rows are kept, as for the other lists.

    The rows are matched one by one, so the cap bounds the memory the list takes, not only the work
    after it. Only "\\n" ends a row: str.splitlines() also breaks at \\x0b, \\x0c, \\x1c-\\x1e, \\x85,
    U+2028 and U+2029, which a function name may hold (the console's afn takes them, and so can a
    symbol in the file), and rizin prints such a name as it is. A name may also start with a "\\r"; one
    that is nothing but a "\\r" is a line ending, not a name.
    """
    text = session.text("afl", timeout=rizin_sessions.CONSOLE_TIMEOUT)
    out = []
    for row in _AFL_ROW_RE.finditer(text):
        offset = _rizin_int(int(row.group(1), 16))
        if offset is None:
            continue
        out.append({"name": row.group(4), "offset": offset, "size": int(row.group(3)),
                    "nbbs": int(row.group(2))})
        if len(out) >= RIZIN_ROWS_MAX:
            break
    return sorted(out, key=lambda f: f["offset"])


def _rizin_disasm(session):
    """The function around addr from its start (the first page reaches addr), else linear from addr.

    `after` continues after that op; `more` says whether another page follows.
    """
    addr = _rizin_arg_address(session)
    after = request.args.get("after")
    after = None if after is None else _rizin_address(after, "after")
    count = _rizin_arg_number("count", RIZIN_DISASM_COUNT, 1, RIZIN_DISASM_MAX)
    fn = _rizin_function(session, addr)
    if fn is None:
        # pdj decodes only rizin's block (256 bytes from the address) and then repeats a broken op, unless the
        # command sets the block for the page (@!): 16 bytes an instruction at most
        if after is None:
            ops = _rizin_ops(session.json(f"pdj {count} @! {count * 16} @ {addr:#x}"))
        else:
            ops = [op for op in _rizin_ops(session.json(f"pdj {count + 1} @! {(count + 1) * 16} @ {after:#x}"))
                   if op["offset"] > after]
        ops = ops[:count]
        # rizin reads on without end; a page of nothing but invalid instructions (data, or memory without
        # bytes, read as 0xff) is no code, and no page follows it
        return {"function": None, "ops": ops,
                "more": len(ops) == count and any(op["type"] != "invalid" for op in ops)}
    ops = _rizin_function_ops(session, fn)
    if after is None:
        at = next((i for i, op in enumerate(ops) if op["offset"] <= addr < op["offset"] + op["size"]), 0)
        context = min(RIZIN_DISASM_CONTEXT, count // 4)
        start, end = 0, count if at + context < count else at + 1 + context
    else:
        start = next((i for i, op in enumerate(ops) if op["offset"] > after), len(ops))
        end = start + count
    return {"function": fn["name"], "ops": ops[start:end], "more": end < len(ops)}


def _rizin_graph(session):
    """The basic blocks of the function around addr, with their instructions and edges."""
    addr = _rizin_arg_address(session)
    fn = _rizin_function(session, addr)
    if fn is None:
        return {"function": None, "offset": None, "nodes": []}
    blocks = session.json(f"afbj @ {fn['offset']:#x}")
    nodes = []
    for block in blocks if isinstance(blocks, list) else []:
        if not isinstance(block, dict) or _rizin_int(block.get("addr")) is None:
            continue
        size = block.get("size")
        switch = block.get("switch_op") if isinstance(block.get("switch_op"), dict) else {}
        cases = switch.get("cases") if isinstance(switch.get("cases"), list) else []
        nodes.append({"offset": block["addr"],
                      "size": size if isinstance(size, int) and not isinstance(size, bool) and size > 0 else 0,
                      "lines": [], "jump": _rizin_int(block.get("jump")), "fail": _rizin_int(block.get("fail")),
                      "cases": [_rizin_int(c.get("jump")) for c in cases if isinstance(c, dict)]})
    nodes.sort(key=lambda n: n["offset"])
    starts = [n["offset"] for n in nodes]
    for op in _rizin_function_ops(session, fn):
        i = bisect.bisect_right(starts, op["offset"]) - 1
        if i >= 0 and op["offset"] < starts[i] + nodes[i]["size"]:
            nodes[i]["lines"].append(op["text"])
    known = set(starts)
    for node in nodes:
        # Edges only between this function's blocks: a tail call or a jump elsewhere has no block here.
        node["jump"] = node["jump"] if node["jump"] in known else None
        node["fail"] = node["fail"] if node["fail"] in known else None
        node["cases"] = list(dict.fromkeys(c for c in node["cases"] if c in known))
    # offset: the function's entry, where the graph starts (a rename keeps it, unlike the name)
    return {"function": fn["name"], "offset": fn["offset"], "nodes": nodes}


def _rizin_decompile(session):
    """rz-ghidra's C for the function around addr, line by line with the addresses of each line."""
    addr = _rizin_arg_address(session)
    if not _rizin_cached(session, "ghidra", lambda: bool(_RIZIN_GHIDRA_RE.search(session.text("Lc")))):
        return {"available": False, "reason": RIZIN_NO_DECOMPILER, "function": None, "lines": []}
    fn = _rizin_function(session, addr)
    if fn is None:
        return {"available": True, "reason": f"No function at {addr:#x}", "function": None, "lines": []}
    try:
        # rz-ghidra takes long on a big function under x64 emulation: a limit of its own, above the console's
        data = session.json(f"pdgj @ {fn['offset']:#x}", timeout=rizin_sessions.DECOMPILE_TIMEOUT,
                            limit=rizin_sessions.FUNCTION_ANSWER_MAX)
    except rizin_sessions.RizinTimeout:
        # rizin was stopped and the session ended with it (RizinSession._call); the tab says why
        raise rizin_sessions.RizinTimeout(RIZIN_DECOMPILE_SLOW) from None
    if not isinstance(data, dict) or not isinstance(data.get("code"), str):
        return {"available": True, "reason": f"rz-ghidra returned no code for {fn['name']}",
                "function": fn["name"], "lines": []}
    return {"available": True, "reason": None, "function": fn["name"],
            "lines": _rizin_code_lines(data["code"], data.get("annotations"))}


def _rizin_code_lines(code, annotations):
    """pdgj's code as [{text, offset, offsets}]: offsets are the addresses of the line's offset annotations,
    offset is the first of them in rizin's order (the address pdgo shows for the line).

    Annotation positions count bytes of the UTF-8 code, not characters.
    """
    raw = code.encode("utf-8", "surrogatepass")
    parts = raw.split(b"\n")
    if len(parts) > 1 and not parts[-1]:
        parts.pop()
    starts, end_of_code = [], 0
    for part in parts:
        starts.append(end_of_code)
        end_of_code += len(part) + 1
    first, every = [None] * len(parts), [set() for _ in parts]
    for note in annotations if isinstance(annotations, list) else []:
        if not isinstance(note, dict) or note.get("type") != "offset":
            continue
        start, end, offset = note.get("start"), note.get("end"), _rizin_int(note.get("offset"))
        if offset is None or not all(isinstance(v, int) and not isinstance(v, bool) for v in (start, end)) \
                or not 0 <= start < end_of_code:
            continue
        line = bisect.bisect_right(starts, start) - 1
        while line < len(parts) and starts[line] < max(end, start + 1):
            if first[line] is None:
                first[line] = offset
            every[line].add(offset)
            line += 1
    return [{"text": part.decode("utf-8", "replace"), "offset": first[i], "offsets": sorted(every[i])}
            for i, part in enumerate(parts)]


def _rizin_hex(session):
    addr = _rizin_arg_address(session)
    length = _rizin_arg_number("len", RIZIN_HEX_LEN, 1, RIZIN_HEX_MAX)
    data = session.json(f"pxj {length} @ {addr:#x}")
    if not isinstance(data, list) or not all(
            isinstance(b, int) and not isinstance(b, bool) and 0 <= b <= 255 for b in data):
        data = []
    return {"offset": addr, "bytes": data[:length], "paddr": _rizin_paddr(session, addr)}


def _rizin_paddr(session, addr):
    """Where the byte at addr is in the file rizin has open (ol.j): the map there (oml.j) is one of that
    file, at delta + (addr - from). None where no byte of the file is: a zero-filled map (a section's room
    past its data, .bss), no map, or past the end of the file."""
    def number(value):
        return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None

    try:
        opened = session.json("ol.j")
        mapped = session.json(f"oml.j @ {addr:#x}")
    except ValueError:
        return None
    if not isinstance(opened, dict) or not isinstance(mapped, dict):
        return None
    fd, start, delta = number(opened.get("fd")), number(mapped.get("from")), number(mapped.get("delta"))
    if fd is None or number(mapped.get("fd")) != fd or start is None or delta is None or addr < start:
        return None
    paddr, size = delta + addr - start, number(opened.get("size"))
    return paddr if size is None or paddr < size else None


def _rizin_refs(raw):
    refs = [{"from": x["from"], "to": x["to"], "type": str(x.get("type") or "")}
            for x in (raw if isinstance(raw, list) else [])
            if isinstance(x, dict) and _rizin_int(x.get("from")) is not None and _rizin_int(x.get("to")) is not None]
    return sorted(refs, key=lambda x: (x["from"], x["to"]))


def _rizin_ops_at(session, addrs):
    """The instruction at each address as pdj shows it ({addr: op}), RIZIN_BATCH addresses per command."""
    found, todo = {}, sorted(set(addrs))
    while todo:
        part = todo[:RIZIN_BATCH]
        lines = session.text("pdj 1 @@= " + " ".join(f"{a:#x}" for a in part)).split("\n")
        done = 0
        for addr, line in zip(part, lines):
            try:
                op = json.loads(line)[0]
            except (ValueError, IndexError, KeyError, TypeError):
                break
            if not isinstance(op, dict) or op.get("offset") != addr:
                break
            found[addr] = op
            done += 1
        # rizin stops the loop at an address it cannot read: that one is left out, the others go on.
        todo = todo[done + (done < len(part)):]
    return found


def _rizin_op_function(op):
    fcn, last = _rizin_int(op.get("fcn_addr")), _rizin_int(op.get("fcn_last"))
    return fcn if fcn is not None and (fcn or last) else None  # 0/0 means: in no function


def _rizin_xrefs(session):
    """References to addr and from it; at a function's entry, from the whole function."""
    addr = _rizin_arg_address(session)
    fn = _rizin_function(session, addr)
    whole = fn is not None and fn["offset"] == addr
    refs_to = _rizin_refs(session.json(f"axtj @ {addr:#x}"))
    refs_from = _rizin_refs(session.json(f"afxj @ {addr:#x}" if whole else f"axfj @ {addr:#x}"))
    truncated = len(refs_to) > RIZIN_XREFS_MAX or len(refs_from) > RIZIN_XREFS_MAX
    refs_to, refs_from = refs_to[:RIZIN_XREFS_MAX], refs_from[:RIZIN_XREFS_MAX]
    ops = _rizin_ops_at(session, [x["from"] for x in refs_to + refs_from])
    names = {}
    if any(_rizin_op_function(op) is not None for op in ops.values()):
        names = {f["offset"]: f["name"] for f in _rizin_functions(session)}
    for ref in refs_to + refs_from:
        op = ops.get(ref["from"])
        ref["text"] = str(op.get("disasm") or op.get("opcode") or "") or None if op else None
        ref["function"] = names.get(_rizin_op_function(op)) if op else None
    return {"scope": "function" if whole else "address", "function": fn["name"] if fn else None,
            "to": refs_to, "from": refs_from, "truncated": truncated}


def _rizin_page(session, key, command, item, fields):
    """One page of izj or iij, filtered by q. The rows are kept per session as tuples (the folded text to
    filter by, then the fields' values), RIZIN_ROWS_MAX of them at most (truncated says that rizin listed
    more); a list larger than rizin_sessions.VIEW_ANSWER_MAX is not read in, and the answer says to filter
    in the console instead (that is kept too: rizin is asked again after a console command)."""
    q = _rizin_arg_text()
    offset = _rizin_arg_number("offset", 0, 0, 10 ** 9)
    limit = _rizin_arg_number("limit", RIZIN_PAGE, 1, RIZIN_PAGE_MAX)

    def load():
        try:
            rows = session.json(command, timeout=rizin_sessions.CONSOLE_TIMEOUT,
                                limit=rizin_sessions.VIEW_ANSWER_MAX)
        except rizin_sessions.RizinTooLarge:
            return None
        rows = rows if isinstance(rows, list) else []
        return [found for found in map(item, rows[:RIZIN_ROWS_MAX]) if found], len(rows) > RIZIN_ROWS_MAX

    copy = _rizin_cached(session, key, load)
    if copy is None:
        raise rizin_sessions.RizinTooLarge(
            f"too many {key} to list here (rizin's list is larger than "
            f"{rizin_sessions.VIEW_ANSWER_MAX / (1024 * 1024):g} MB): filter them in the console, e.g. "
            f"{RIZIN_FILTER_HINT[key]}")
    rows, truncated = copy
    found = [row for row in rows if q in row[0]]
    return {"total": len(found), "items": [dict(zip(fields, row[1:])) for row in found[offset:offset + limit]],
            "truncated": truncated}


def _rizin_shared(text):
    """A text of rizin's that many rows repeat (a section, a type), kept once."""
    return sys.intern(text) if type(text) is str else text


def _rizin_folded(text):
    folded = text.casefold()
    return text if folded == text else folded


_RIZIN_STRING_FIELDS = ("offset", "string", "length", "section", "type")
_RIZIN_IMPORT_FIELDS = ("offset", "name", "library", "type", "ordinal")


def _rizin_string(row):
    if not isinstance(row, dict) or _rizin_int(row.get("vaddr")) is None or not isinstance(row.get("string"), str):
        return None
    return (_rizin_folded(row["string"]), row["vaddr"], row["string"], row.get("length"),
            _rizin_shared(row.get("section")), _rizin_shared(row.get("type")))


def _rizin_import(row):
    if not isinstance(row, dict) or not isinstance(row.get("name"), str):
        return None
    library = row.get("libname") if isinstance(row.get("libname"), str) else ""
    return (f"{row['name']}\0{library}".casefold(), _rizin_int(row.get("plt")) or None, row["name"],
            _rizin_shared(library) or None, _rizin_shared(row.get("type")), row.get("ordinal"))


def _rizin_flags(session):
    """The flag names that start with q, in any case, sorted; at most limit of them (the console's Tab), and
    the start that all of them share (common), also those past the limit.

    rizin 0.9.1 lists the flags with flj. The sorted names are kept per session, like strings and imports,
    and are asked for again after a console command, a rename or a comment, and once the analysis has
    gone on (its steps add and rename flags). As for those, RIZIN_ROWS_MAX rows of flj are kept at most
    (truncated), and none if flj is larger than rizin_sessions.VIEW_ANSWER_MAX: with no name and an
    empty common the tab's Tab lists the names of its function list without completing one.
    """
    prefix = _rizin_arg_text()
    limit = _rizin_arg_number("limit", RIZIN_FLAGS_MAX, 1, RIZIN_FLAGS_MAX)
    analysis = session.analysis

    def load():
        try:
            rows = session.json("flj", timeout=rizin_sessions.CONSOLE_TIMEOUT,
                                limit=rizin_sessions.VIEW_ANSWER_MAX)
        except rizin_sessions.RizinTooLarge:
            return [], True
        rows = rows if isinstance(rows, list) else []
        names = {row["name"] for row in rows[:RIZIN_ROWS_MAX]
                 if isinstance(row, dict) and isinstance(row.get("name"), str) and row["name"]}
        return sorted((_rizin_folded(name), name) for name in names), len(rows) > RIZIN_ROWS_MAX

    names, truncated = _rizin_cached(session, "flags", load,
                                     version=(analysis["state"], len(analysis["done_steps"])))
    found, i = [], bisect.bisect_left(names, (prefix,))
    while i < len(names) and names[i][0].startswith(prefix):
        found.append(names[i][1])
        i += 1
    return {"total": len(found), "names": found[:limit], "common": os.path.commonprefix(found),
            "truncated": truncated}


def _rizin_seek(session):
    value = _rizin_body().get("addr")
    if isinstance(value, str) and _RIZIN_NAME_RE.fullmatch(value.strip()):
        name = value.strip()
        before = session.status()["seek"]
        # A name is text from the browser: it goes through the console and its allowlist.
        out = session.console("s " + name)
        if out["output"].strip() and out["seek"] == before:
            raise rizin_sessions.RizinRefused(f"unknown address or name: '{name}'")
        return {"seek": out["seek"], "function": out["function"]}
    return session.seek(_rizin_address(value))


def _rizin_console(session):
    cmd = _rizin_body().get("cmd")
    if not isinstance(cmd, str):
        raise rizin_sessions.RizinRefused("cmd must be text")
    try:
        return session.console(cmd)
    finally:
        _rizin_forget(session)  # a setting such as bin.demangle changes the imports


def _rizin_rename(session):
    body = _rizin_body()
    try:
        return session.rename(_rizin_address(body.get("addr")), body.get("name"))
    finally:
        _rizin_forget(session, ("flags",))  # the function's flag has the new name


def _rizin_comment(session):
    body = _rizin_body()
    try:
        return session.comment(_rizin_address(body.get("addr")), body.get("text"))
    finally:
        _rizin_forget(session, ("flags",))


def _rizin_comment_at(session):
    """The comment at addr as the disassembly shows it ('' without one): the right-click menu's Comment… field
    shows it also where the disassembly has not loaded it, so that an empty field removes only what was seen."""
    addr = _rizin_arg_address(session)
    op = next((op for op in _rizin_ops(session.json(f"pdj 1 @ {addr:#x}")) if op["offset"] == addr), None)
    return {"offset": addr, "comment": (op["comment"] or "") if op else ""}


def _rizin_emulation_start(session):
    addr = _rizin_body().get("addr")
    return session.emulation_start(None if addr is None else _rizin_address(addr))


def _rizin_emulation_run(session):
    body = _rizin_body()
    addr = body.get("addr")
    try:
        return session.emulation_run(body.get("kind"), None if addr is None else _rizin_address(addr))
    finally:
        _rizin_forget(session)  # a run changes bytes, and with them the strings, imports, flags and functions


def _rizin_emulation_register(session):
    body = _rizin_body()
    return session.emulation_register(body.get("name"), _rizin_address(body.get("value"), "value"))


def _rizin_breakpoint_set(session):
    """POST: addr. There is no disabled breakpoint to ask for: rizin 0.9.1 stops a run at one whose
    `enabled` is false all the same, so an `on` is refused rather than answered with an enabled one."""
    body = _rizin_body()
    if "on" in body:
        raise rizin_sessions.RizinRefused("there is no 'on': rizin 0.9.1 stops at a disabled breakpoint "
                                          "too, so remove it (DELETE) instead of switching it off")
    return session.breakpoint_set(_rizin_address(body.get("addr")))


def _rizin_breakpoint_clear(session):
    """DELETE: addr removes that breakpoint; a request without one (an empty object, or no body) all."""
    addr = _rizin_body(optional=True).get("addr")
    return session.breakpoint_clear(None if addr is None else _rizin_address(addr))


def _rizin_waiting(body):
    """The ``waiting`` flag of a patch request: true says the request is about the patches that wait (held
    back over a run's bytes) at ``addr``, and not about the cache."""
    waiting = body.get("waiting", False)
    if not isinstance(waiting, bool):
        raise rizin_sessions.RizinRefused("waiting is true or false")
    return waiting


def _rizin_patch(session):
    """POST: addr, plus either bytes (hex digits) or kind (one of the four patch kinds), or ``waiting: true``
    alone: write the patches that wait at addr now (only where a run's bytes lie under it again)."""
    body = _rizin_body()
    addr = _rizin_address(body.get("addr"))
    data, kind = body.get("bytes"), body.get("kind")
    try:
        if _rizin_waiting(body):
            if data is not None or kind is not None:
                raise rizin_sessions.RizinRefused("a patch that waits is written as it was held back: "
                                                  "waiting takes no bytes and no kind")
            return session.patch_waiting(addr)
        if (data is None) == (kind is None):
            raise rizin_sessions.RizinRefused("a patch takes bytes or kind, not both and not neither")
        return session.patch(addr, data) if kind is None else session.patch_op(addr, kind)
    finally:
        _rizin_forget(session)  # patched bytes: the strings, imports, flags and functions are stale


def _rizin_unpatch(session):
    """DELETE: addr takes that patch back; a request without one (an empty object, or no body) the whole
    cache, an emulation run's bytes included (rizin has one). With ``waiting: true`` it takes the patches that
    wait at addr out of the project instead, and then addr is required."""
    body = _rizin_body(optional=True)
    addr = body.get("addr")
    try:
        if _rizin_waiting(body):
            if addr is None:
                raise rizin_sessions.RizinRefused("a patch that waits is named by its addr")
            return session.drop_waiting(_rizin_address(addr))
        return session.unpatch(None if addr is None else _rizin_address(addr))
    finally:
        _rizin_forget(session)


def _rizin_restore(session):
    """POST (no body): replay the project's timeline of the emulation and prove the bytes it gave. A replay
    runs the emulation and writes the cache, so the copies of the views are stale after it, whatever came of it."""
    try:
        return session.restore_run()
    finally:
        _rizin_forget(session)


def _rizin_reanalyze(session):
    """POST: start and end (both optional, both or neither; default the range the run wrote). A request
    without a body at all is one without a range, as for DELETE /patch and DELETE /breakpoints."""
    body = _rizin_body(optional=True)
    start, end = body.get("start"), body.get("end")
    try:
        return session.reanalyze(None if start is None else _rizin_address(start, "start"),
                                 None if end is None else _rizin_address(end, "end"))
    finally:
        # the range now holds functions, strings and flags rizin did not have: the copies are stale
        _rizin_forget(session)


def _rizin_call_assist(session):
    """GET: addr (without it the session's current address) -- the call the assistant answers for."""
    return session.call_assist(_rizin_arg_address(session))


def _rizin_call_skip(session):
    """POST: addr, and what to apply -- value (optional: `null` or none leaves the return register as
    it is, decimal or `0x…`) and stack_fix (optional, default 0, a whole number of bytes)."""
    body = _rizin_body()
    value = body.get("value")
    try:
        return session.call_skip(_rizin_address(body.get("addr")),
                                 None if value is None else _rizin_address(value, "value"),
                                 body.get("stack_fix", 0))
    finally:
        # a skip can map memory and copy bytes: the strings, imports, flags and functions are stale
        _rizin_forget(session)


def _rizin_listable(path):
    try:
        return _readable(path) and os.path.isfile(path) and os.path.getsize(path) > 0
    except OSError:
        return False


def _rizin_folder_files(folder, recursive, limit):
    """Non-empty files in `folder` (and below), newest first: [{name relative to folder, path, size}].

    Subfolders are walked newest first, so the newest files are found before RIZIN_SCAN_MAX stops the walk.
    """
    def mtime(path):
        try:
            return os.stat(path).st_mtime
        except OSError:
            return 0

    found = []
    for root, dirs, names in os.walk(folder):
        if recursive:
            dirs.sort(key=lambda d: mtime(os.path.join(root, d)), reverse=True)
        else:
            dirs.clear()
        for name in names:
            path = os.path.join(root, name)
            try:
                st = os.stat(path)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode) and st.st_size > 0 and not name.startswith("."):
                found.append((st.st_mtime, path, st.st_size))
        if len(found) >= RIZIN_SCAN_MAX:
            break
    found.sort(key=lambda f: f[0], reverse=True)
    out = []
    for _, path, size in found:
        if len(out) >= limit:
            break
        if _readable(path):
            out.append({"name": os.path.relpath(path, folder), "path": path, "size": size})
    return out


def _rizin_prune_uploads(keep):
    """The oldest uploads go; `keep` (a path, or several) stays: one that rizin has open (Windows refuses to
    delete it, elsewhere nothing does), an exported copy and the note that says what was changed in it."""
    def same(path):
        return os.path.normcase(os.path.realpath(path))

    kept = {same(path) for path in ((keep,) if isinstance(keep, str) else keep)}
    for old in _rizin_folder_files(RIZIN_UPLOAD_DIR, False, RIZIN_SCAN_MAX)[RIZIN_UPLOADS_KEEP:]:
        if same(old["path"]) not in kept:
            try:
                os.remove(old["path"])
            except OSError:
                pass


RIZIN_NOTE_SUFFIX = ".patch.txt"


def _rizin_patch_paddr(opened, maps, row, size):
    """The file offset of the patch `row`, or None where its bytes are not one run of the file.

    `opened` is `ol.j`, `maps` `omlj` and `size` what the file is long: **exactly one map** of `maps` may
    touch the row's bytes, it has to be a map of the opened file (its fd), and it has to hold all of them.
    Then byte *n* of the row is the file's byte at the map's delta + (address - from) + *n*.

    Two checks that look enough are not. The offsets of the first byte and of the last: a PE with
    SectionAlignment == FileAlignment and its raw data out of order has side-by-side maps whose first and
    last byte are as far apart in the file as in memory while the section between them is somewhere else.
    And the first map that holds the row: where two maps cover the same addresses rizin reads through the
    topmost (`oml.j` and `px` answer it), which `omlj` does not say, so the row would be written where
    rizin does not show it (both measured). With only one map over the bytes, that is the topmost.

    A row in the zero-filled room past a section's data, in memory the emulation mapped, in no map, across
    two maps, or past the end of the map or of the file is None as well."""
    def number(value):
        return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None

    addr, end = row["addr"], row["addr"] + row["size"]
    touching = []
    for m in maps:
        if isinstance(m, dict) and number(m.get("from")) is not None and number(m.get("to")) is not None \
                and m["from"] < end and m["to"] > addr:
            touching.append(m)
    fd = number(opened.get("fd"))
    if len(touching) != 1 or fd is None:
        return None
    m = touching[0]
    delta = number(m.get("delta"))
    if number(m.get("fd")) != fd or delta is None or m["from"] > addr or end > m["to"]:
        return None
    paddr = delta + addr - m["from"]
    sizes = [n for n in (number(opened.get("size")), number(size)) if n is not None]
    return paddr if sizes and paddr + row["size"] <= min(sizes) else None


def _rizin_note_bytes(hexdigits, shown=32):
    """Hex for one line of the note: a long patch shows its first `shown` bytes and says how many there are."""
    if len(hexdigits) <= 2 * shown:
        return hexdigits
    return f"{hexdigits[:2 * shown]}... ({len(hexdigits) // 2} bytes)"


def _rizin_export_note(session, original_sha, copy_name, copy_sha, placed, skipped):
    """The note beside the copy. ``placed`` is [(row, file offset, the **original's** bytes there, hex)].

    A row's ``before`` is rizin's: what stood at the address when the patch was written, which is a
    **run's** byte where the patch went over bytes an emulation run had written (measured on rizin
    0.9.1: a file holding 73317331, a run's `wx 41 @ 1` and then a patch `wx 90 @ 1` give a second row
    with `before: "41"`, and the copy came out 73907331 against an original 73317331). The note is
    about the copy on disk, so the bytes it shows as replaced are the file's own -- and every row where
    the two differ is named, because the copy has the file's bytes around that patch: a patch inside
    code a run decrypted therefore sits in bytes that are still encrypted on disk, and nothing else
    would say so.

    The comparison decides, not the row's ``over_run`` mark: the mark rests on the session's mirror of
    its own writes, and a note that said nothing after a restart lost that mirror would be wrong about
    the file. A row is named where either says so.

    What the three ways into the block have in common is the one thing the predicate tests: rizin's write
    cache already held a write at that address when the patch was made -- a run's (or the console's) byte
    that is not the file's, an **earlier hand patch** that covers the address (no run involved: the same
    address, or one inside a longer patch -- measured: ``wx 90909090 @ 1`` then ``wx ab @ 3`` gives a row
    at 3 with ``before: "90"``), or a run's write of the file's own byte back (the bytes replaced then
    *are* the file's). The header says that and no more; each row's own line says which of the two it is
    as far as the session knows (``over_run``): a run wrote there first -- the copy then holds the patch in
    bytes still as they are on disk -- or no run is known to have, which is an earlier patch of yours.
    """
    over = [(row, paddr, was) for row, paddr, was in placed
            if was != row["before"].lower() or row.get("over_run")]
    lines = [
        "Patched copy made by TDC (RIZIN tab). Only the patches set by hand are in it; what an emulation run",
        "wrote is not.",
        "",
        f"Original:         {session.path}",
        f"Original SHA-256: {original_sha}",
        f"Copy:             {copy_name}",
        f"Copy SHA-256:     {copy_sha}",
        f"Time:             {datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S')} UTC",
        "",
        f"Patches in the copy ({len(placed)}): address, offset in the file, the file's bytes -> the copy's",
    ]
    lines += [f"  {row['addr']:#x}  file {paddr:#x}  {_rizin_note_bytes(was)} -> {_rizin_note_bytes(row['after'])}"
              for row, paddr, was in placed]
    if over:
        lines += ["", f"rizin's write cache already held a write at the address of these patches when they were made ({len(over)}):",
                  "a write by an emulation run (or the console), or an earlier patch of yours that covers it. Each",
                  "line gives what rizin says the patch replaced and what the file holds there; the two are the same",
                  "where that write was the file's own byte. The copy has the file's own bytes everywhere else, so such",
                  "a patch sits in bytes as they are on disk -- still encrypted, where a run had decrypted them:"]
        lines += [f"  {row['addr']:#x}  file {paddr:#x}  the patch replaced {_rizin_note_bytes(row['before'])}; "
                  f"in the file they are {_rizin_note_bytes(was)}; "
                  + ("a run wrote there first" if row.get("over_run") else "no run is known to have written there")
                  for row, paddr, was in over]
    if skipped:
        lines += ["", f"Patches that could not be placed in the file, so the copy does not have them ({len(skipped)}):",
                  "(there is no byte of the file at such an address: memory the emulation created, a section's "
                  "zero-filled room past its data, or a patch that runs out of the file or across two maps)"]
        lines += [f"  {row['addr']:#x}  {_rizin_note_bytes(row['before'])} -> {_rizin_note_bytes(row['after'])}"
                  for row in skipped]
    return "\n".join(lines) + "\n"


def _rizin_export(session):
    """POST: the patched copy -- the original with the hand-made patches at their file offsets, built here
    (rizin writes no file, and the original is only ever read) -- and a note beside it.

    {path, name, sha256 (of the copy), patched (bytes written), skipped (addresses of the patches that have
    no place in the file), note (the note's text)}. The copy is `<digest>_<stem>.patched<suffix>` in
    RIZIN_UPLOAD_DIR (the digest is the original's, as for an upload) and the note `<that>.patch.txt`; a
    second export of the same file replaces both together, so the note always describes the copy beside it.

    The bytes the note shows as the ones a patch replaced are read from the **original**, not taken from
    rizin's cache: see _rizin_export_note.
    """
    mine = [row for row in session.patches_made() if row["mine"]]
    if not mine:
        raise rizin_sessions.RizinRefused(
            "no patches to export: only patches set by hand go into the copy, and what an emulation run wrote "
            "does not")
    opened, maps = session.json("ol.j"), session.json("omlj")
    if not isinstance(opened, dict) or not isinstance(maps, list):
        raise ValueError("ol.j or omlj did not answer what it should")
    placed, skipped = [], []
    for row in mine:
        paddr = _rizin_patch_paddr(opened, maps, row, session.size)
        if paddr is None:
            skipped.append(row)
        else:
            placed.append((row, paddr))
    if not placed:
        addrs = ", ".join(f"{a:#x}" for a in sorted({row["addr"] for row in skipped}))
        raise rizin_sessions.RizinRefused(f"none of the patches could be placed in the file: {addrs}")

    source = session.path
    # the name the upload route gives a file: the digest first, so that two samples of one name (in two
    # folders) do not replace each other's copy and note. The suffix is made apart from the stem, because
    # secure_filename drops a name that has no ASCII in it down to the suffix ("пример.exe" -> "exe")
    stem, ext = os.path.splitext(os.path.basename(source))
    stem, ext = secure_filename(stem) or "sample", secure_filename(ext.lstrip("."))[:15]
    name = f"{session.sha256[:16]}_{stem[:80]}.patched{'.' + ext if ext else ''}"
    dest = os.path.join(RIZIN_UPLOAD_DIR, name)
    note_dest = dest + RIZIN_NOTE_SUFFIX
    if os.path.normcase(os.path.realpath(dest)) == os.path.normcase(os.path.realpath(source)):
        raise rizin_sessions.RizinRefused("the copy would be written over the original: rename the original")
    os.makedirs(RIZIN_UPLOAD_DIR, exist_ok=True)
    tmps = []
    try:
        fd, copy_tmp = tempfile.mkstemp(dir=RIZIN_UPLOAD_DIR, prefix=".export-")
        tmps.append(copy_tmp)
        original_sha = hashlib.sha256()
        with os.fdopen(fd, "wb") as out, open(source, "rb") as src:
            for chunk in iter(lambda: src.read(1024 * 1024), b""):
                original_sha.update(chunk)
                out.write(chunk)
        if original_sha.hexdigest() != session.sha256:
            raise rizin_sessions.RizinRefused("the original changed on disk since it was opened: open it again")
        with open(copy_tmp, "r+b") as out:
            # the file's own bytes at every offset first, from the untouched copy: a row's `before` is
            # what rizin had at the address, which is a run's byte where the patch went over one, and
            # reading after the writes would give an earlier patch's bytes where two overlap
            for i, (row, paddr) in enumerate(placed):
                out.seek(paddr)
                placed[i] = (row, paddr, out.read(row["size"]).hex())
            for row, paddr, _was in placed:  # in the order they were written: a later patch wins
                out.seek(paddr)
                out.write(bytes.fromhex(row["after"]))
        copy_sha = hashlib.sha256()
        with open(copy_tmp, "rb") as out:
            for chunk in iter(lambda: out.read(1024 * 1024), b""):
                copy_sha.update(chunk)
        note = _rizin_export_note(session, original_sha.hexdigest(), name, copy_sha.hexdigest(), placed, skipped)
        fd, note_tmp = tempfile.mkstemp(dir=RIZIN_UPLOAD_DIR, prefix=".export-")
        tmps.append(note_tmp)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as out:
            out.write(note)
        os.replace(copy_tmp, dest)
        try:
            os.replace(note_tmp, note_dest)
        except OSError:
            # a copy with the old note beside it would say what was not changed in it
            try:
                os.remove(dest)
            except OSError:
                pass
            raise
    finally:
        for tmp in tmps:
            try:
                os.remove(tmp)
            except OSError:
                pass
    _rizin_prune_uploads(keep=(dest, note_dest, source))
    return {"path": dest, "name": name, "sha256": copy_sha.hexdigest(),
            "patched": sum(row["size"] for row, *_ in placed),
            "skipped": sorted({row["addr"] for row in skipped}), "note": note}


@app.route("/api/rizin/status")
def api_rizin_status():
    """Whether rizin is installed (TDC_RIZIN), its version and whether rz-ghidra loads."""
    _rizin_reap()
    return jsonify(_rizin_installation())


@app.route("/api/rizin/files")
def api_rizin_files():
    """What the RIZIN tab can open: submitted samples, dump files and uploads (existing, non-empty files)."""
    _rizin_reap()
    with submissions_lock:
        subs = _load_submissions()
    submissions, seen = [], set()
    for sub in subs if isinstance(subs, list) else []:
        path = _submission_file(sub) if isinstance(sub, dict) else None
        key = path and os.path.normcase(os.path.abspath(path))
        if not path or key in seen or not _rizin_listable(path):
            continue
        seen.add(key)
        submissions.append({"filename": sub.get("filename") or os.path.basename(path), "path": path,
                            "sha256": sub.get("sha256"), "time": sub.get("timestamp")})
    return jsonify({"submissions": submissions,
                    "dumps": _rizin_folder_files(PROCESSDUMP_DIR, True, RIZIN_DUMPS_LISTED),
                    "uploads": _rizin_folder_files(RIZIN_UPLOAD_DIR, False, RIZIN_UPLOADS_KEEP)})


@app.route("/api/rizin/upload", methods=["POST"])
def api_rizin_upload():
    """Store an uploaded file (multipart "file") under RIZIN_UPLOAD_DIR, named by its content."""
    _rizin_reap()
    upload = request.files.get("file")
    if upload is None:
        return _rizin_refused("no file was uploaded")
    try:
        os.makedirs(RIZIN_UPLOAD_DIR, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=RIZIN_UPLOAD_DIR, prefix=".upload-")
    except OSError as e:
        return jsonify({"error": f"the upload could not be stored: {e.strerror or e}"}), 500
    digest, size = hashlib.sha256(), 0
    try:
        with os.fdopen(fd, "wb") as out:
            for chunk in iter(lambda: upload.stream.read(1024 * 1024), b""):
                digest.update(chunk)
                size += len(chunk)
                out.write(chunk)
        if not size:
            return _rizin_refused("the file is empty")
        stem, ext = os.path.splitext(secure_filename(upload.filename or "") or "upload.bin")
        dest = os.path.join(RIZIN_UPLOAD_DIR, f"{digest.hexdigest()[:16]}_{stem[:80]}{ext[:16]}")
        if os.path.isfile(dest):  # the same content and name is there already (rizin may have it open)
            try:
                os.utime(dest)  # newest again, so pruning keeps it
            except OSError:
                pass
        else:
            os.replace(tmp, dest)
    except OSError as e:
        # a full disk, for one
        return jsonify({"error": f"the upload could not be stored: {e.strerror or e}"}), 500
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass
    _rizin_prune_uploads(keep=dest)
    return jsonify({"path": dest})


@app.route("/api/rizin/open", methods=["POST"])
def api_rizin_open():
    """Open a file in a rizin session for one browser tab. JSON: path, tab.

    One file per tab: a new file replaces the tab's old session, and the same file
    in another tab moves its session there (the old tab then gets 409 moved).
    """
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return _rizin_refused("a JSON object with path and tab is expected")
    path, tab = body.get("path"), body.get("tab")
    if not isinstance(path, str) or not path or len(path) > 4096 or "\0" in path:
        return _rizin_refused("path must be the path of a file on the VM")
    if not isinstance(tab, str) or not _RIZIN_TAB_RE.fullmatch(tab):
        return _rizin_refused("tab must be 1 to 64 of A-Z a-z 0-9 _ -")
    exe = rizin_sessions.RIZIN_EXE
    if not os.path.isfile(exe):
        return jsonify({"error": "rizin not installed", "path": exe}), 503
    # rizin gets the path that was checked (the real one): a link swapped in afterwards changes nothing
    path = _readable_path(path)
    if path is None:
        return jsonify({"error": "Access denied: path outside allowed directories"}), 403
    if os.path.isdir(path):
        return _rizin_refused("the path is a folder, not a file")
    if not os.path.isfile(path):
        return _rizin_refused("the file does not exist")
    try:
        with open(path, "rb") as fh:
            empty = not fh.read(1)
    except OSError as e:
        return _rizin_refused(f"the file cannot be read: {e.strerror or e}")
    if empty:
        return _rizin_refused("the file is empty")
    try:
        return jsonify(_get_rizin().open(path, tab))
    except FileNotFoundError:
        return _rizin_refused("the file does not exist")
    except rizin_sessions.SessionSuperseded:
        # The tab opened something else meanwhile and drops this answer
        return jsonify({"error": "a newer OPEN of this browser tab came first", "superseded": True}), 409
    except (rizin_sessions.RizinTimeout, rizin_sessions.RizinDied, OSError, ValueError) as e:
        return jsonify({"error": f"rizin could not open the file: {e}"}), 500


@app.route("/api/rizin/<sid>/status")
def api_rizin_session_status(sid):
    """analysis, seek and function of a session, without asking rizin."""
    return _rizin_call(sid, lambda session: session.status())


@app.route("/api/rizin/<sid>/analyze", methods=["POST"])
def api_rizin_analyze(sid):
    """Start the full analysis (aaa's steps one by one)."""
    return _rizin_call(sid, lambda session: {"analysis": session.analyze_full()})


@app.route("/api/rizin/<sid>/close", methods=["POST"])
def api_rizin_close(sid):
    """End a session; also sent by the page's pagehide beacon. An ID that moved leaves the session running."""
    _get_rizin().close(sid)
    return jsonify({"closed": True})


@app.route("/api/rizin/<sid>/functions")
def api_rizin_functions(sid):
    return _rizin_call(sid, _rizin_functions)


@app.route("/api/rizin/<sid>/disasm")
def api_rizin_disasm(sid):
    return _rizin_call(sid, _rizin_disasm)


@app.route("/api/rizin/<sid>/graph")
def api_rizin_graph(sid):
    return _rizin_call(sid, _rizin_graph)


@app.route("/api/rizin/<sid>/decompile")
def api_rizin_decompile(sid):
    return _rizin_call(sid, _rizin_decompile)


@app.route("/api/rizin/<sid>/hex")
def api_rizin_hex(sid):
    return _rizin_call(sid, _rizin_hex)


@app.route("/api/rizin/<sid>/xrefs")
def api_rizin_xrefs(sid):
    return _rizin_call(sid, _rizin_xrefs)


@app.route("/api/rizin/<sid>/strings")
def api_rizin_strings(sid):
    return _rizin_call(sid, lambda session: _rizin_page(session, "strings", "izj", _rizin_string, _RIZIN_STRING_FIELDS))


@app.route("/api/rizin/<sid>/imports")
def api_rizin_imports(sid):
    return _rizin_call(sid, lambda session: _rizin_page(session, "imports", "iij", _rizin_import, _RIZIN_IMPORT_FIELDS))


@app.route("/api/rizin/<sid>/flags")
def api_rizin_flags(sid):
    """Flag names for the console's Tab: q is the start of the name (any case), limit at most 200."""
    return _rizin_call(sid, _rizin_flags)


@app.route("/api/rizin/<sid>/seek", methods=["POST"])
def api_rizin_seek(sid):
    return _rizin_call(sid, _rizin_seek)


@app.route("/api/rizin/<sid>/console", methods=["POST"])
def api_rizin_console(sid):
    return _rizin_call(sid, _rizin_console)


@app.route("/api/rizin/<sid>/rename", methods=["POST"])
def api_rizin_rename(sid):
    return _rizin_call(sid, _rizin_rename)


@app.route("/api/rizin/<sid>/comment", methods=["POST"])
def api_rizin_comment(sid):
    return _rizin_call(sid, _rizin_comment)


@app.route("/api/rizin/<sid>/comment", methods=["GET"])
def api_rizin_comment_at(sid):
    """The comment at addr ('' without one), for the right-click menu's Comment… field."""
    return _rizin_call(sid, _rizin_comment_at)


@app.route("/api/rizin/<sid>/emulation/start", methods=["POST"])
def api_rizin_emulation_start(sid):
    return _rizin_call(sid, _rizin_emulation_start)


@app.route("/api/rizin/<sid>/emulation")
def api_rizin_emulation(sid):
    return _rizin_call(sid, lambda session: session.emulation_state())


@app.route("/api/rizin/<sid>/emulation/stop", methods=["POST"])
def api_rizin_emulation_stop(sid):
    return _rizin_call(sid, lambda session: session.emulation_stop())


@app.route("/api/rizin/<sid>/emulation/run", methods=["POST"])
def api_rizin_emulation_run(sid):
    return _rizin_call(sid, _rizin_emulation_run)


@app.route("/api/rizin/<sid>/emulation/register", methods=["POST"])
def api_rizin_emulation_register(sid):
    return _rizin_call(sid, _rizin_emulation_register)


@app.route("/api/rizin/<sid>/breakpoints")
def api_rizin_breakpoints(sid):
    """The breakpoints rizin holds, lowest address first; they need no running emulation."""
    return _rizin_call(sid, lambda session: session.breakpoints())


@app.route("/api/rizin/<sid>/breakpoints", methods=["POST"])
def api_rizin_breakpoint_set(sid):
    return _rizin_call(sid, _rizin_breakpoint_set)


@app.route("/api/rizin/<sid>/breakpoints", methods=["DELETE"])
def api_rizin_breakpoint_clear(sid):
    return _rizin_call(sid, _rizin_breakpoint_clear)


@app.route("/api/rizin/<sid>/patches")
def api_rizin_patches(sid):
    """What rizin's write cache holds, lowest address first (`mine` tells a patch from a run's bytes), and the
    patches held back over a run's bytes, which are in the project and not in the cache."""
    return _rizin_call(sid, lambda session: session.patches())


@app.route("/api/rizin/<sid>/patch", methods=["POST"])
def api_rizin_patch(sid):
    return _rizin_call(sid, _rizin_patch)


@app.route("/api/rizin/<sid>/patch", methods=["DELETE"])
def api_rizin_unpatch(sid):
    return _rizin_call(sid, _rizin_unpatch)


@app.route("/api/rizin/<sid>/restore", methods=["POST"])
def api_rizin_restore(sid):
    """Replay the timeline of the emulation the project keeps, check it gave the same bytes, then write the
    patches that were held back."""
    return _rizin_call(sid, _rizin_restore)


@app.route("/api/rizin/<sid>/export", methods=["POST"])
def api_rizin_export(sid):
    """Build the patched copy (the hand-made patches at their file offsets) and the note beside it."""
    return _rizin_call(sid, _rizin_export)


@app.route("/api/rizin/<sid>/reanalyze", methods=["POST"])
def api_rizin_reanalyze(sid):
    """Analyse the range an emulation run wrote again, so FUNCTIONS and STRINGS see what it decrypted."""
    return _rizin_call(sid, _rizin_reanalyze)


@app.route("/api/rizin/<sid>/call")
def api_rizin_call_assist(sid):
    """What a SKIP of the call at addr can answer: the API behind it, a value and the stack correction."""
    return _rizin_call(sid, _rizin_call_assist)


@app.route("/api/rizin/<sid>/call", methods=["POST"])
def api_rizin_call_skip(sid):
    """Skip that call and apply the answer: the value in the return register, the stack correction, a
    memory API's buffer and a copying one's copy."""
    return _rizin_call(sid, _rizin_call_skip)


# --- ThreatCheck / DefenderCheck Integration ---
THREATCHECK_EXE = r"C:\tools\ThreatCheck\bin\ThreatCheck.exe"
DEFENDERCHECK_EXE = r"C:\tools\DefenderCheck\bin\DefenderCheck.exe"

# --- EMBER2024 (thrember) ML classifier Integration ---
EMBER_ROOT = r"C:\tools\EMBER2024"
EMBER_PYTHON = r"C:\tools\EMBER2024\venv\Scripts\python.exe"
EMBER_SCRIPT = r"C:\tools\EMBER2024\ember_scan.py"
EMBER_MODELS_DIR = r"C:\tools\EMBER2024\models"
# Binary (malicious/benign) benchmark models exposed by the scanner UI.
EMBER_MODELS = [
    "EMBER2024_all", "EMBER2024_PE", "EMBER2024_Win32", "EMBER2024_Win64",
    "EMBER2024_Dot_Net", "EMBER2024_ELF", "EMBER2024_PDF", "EMBER2024_APK",
]

# --- Mandiant capa (static capability detection) Integration ---
CAPA_EXE = r"C:\tools\capa\capa.exe"


def _parse_capa_attack(entries):
    """Format capa ATT&CK/MBC spec entries into 'Tactic: Technique::Sub [ID]' strings."""
    out = []
    for e in entries or []:
        if not isinstance(e, dict):
            out.append(str(e))
            continue
        # ATT&CK uses tactic/technique/subtechnique; MBC uses objective/behavior.
        head = e.get("tactic") or e.get("objective") or ""
        mid = e.get("technique") or e.get("behavior") or ""
        sub = e.get("subtechnique") or e.get("method") or ""
        ident = e.get("id") or ""
        s = head
        if mid:
            s += f": {mid}"
        if sub:
            s += f"::{sub}"
        if ident:
            s += f" [{ident}]"
        out.append(s.strip(": ").strip() or str(e.get("parts", "")))
    return out

# --- Beacon Scanner Integration ---
HUNT_SLEEPING_BEACONS_EXE = r"C:\tools\Hunt-Sleeping-Beacons\Hunt-Sleeping-Beacons.exe"
BEACONEYE_EXE = r"C:\tools\BeaconEye\BeaconEye.exe"

# --- Live-memory forensics / dumping ---
AETHER_EXE = r"C:\tools\Aether\Aether.exe"
AETHER_RULES_DIR = r"C:\tools\Aether\rules"
PROCESSDUMP_EXE = r"C:\tools\ProcessDump\pd64.exe"
PROCESSDUMP_DIR = r"C:\dumps"

class _ResultStore:
    """Live-memory scanner results per detonation, kept on disk.

    Results used to live only in memory, so every restart of the web UI
    (deploys, crashes, reboots) dropped them: a detonation polled afterwards
    lost its Aether/Process Dump/exit-capture evidence and its verdict
    changed. Each entry is its own JSON file, written atomically, so storing
    one result never rewrites the others.

    Entries are addressed by tool plus PID and/or sample SHA256. PIDs are
    reused by Windows, so a PID match only counts when it belongs to the same
    sample - or, when no sample is given, when it is recent.
    """

    def __init__(self, directory, limit=600):
        self.dir = directory
        self.limit = limit
        self._lock = threading.Lock()
        self._mem = {}            # key -> (meta, value)
        self._index = {}          # key -> meta for entries only on disk
        try:
            os.makedirs(self.dir, exist_ok=True)
            for name in os.listdir(self.dir):
                if not name.endswith(".json"):
                    continue
                try:
                    with open(os.path.join(self.dir, name), "r", encoding="utf-8") as f:
                        doc = json.load(f)
                    self._index[doc["key"]] = doc["meta"]
                except (OSError, ValueError, KeyError, TypeError):
                    continue
        except OSError as e:
            print(f"[results] cannot use {self.dir}: {e} - results stay in memory only")

    def _path(self, key):
        return os.path.join(self.dir, hashlib.sha1(key.encode("utf-8")).hexdigest() + ".json")

    def _write(self, key, meta, value):
        path = self._path(key)
        tmp = path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"key": key, "meta": meta, "value": value}, f, default=str)
            os.replace(tmp, path)
        except (OSError, TypeError, ValueError) as e:
            print(f"[results] could not persist {key}: {e}")

    def _evict(self):
        keys = {**self._index, **{k: m for k, (m, _) in self._mem.items()}}
        if len(keys) <= self.limit:
            return
        for key, _ in sorted(keys.items(), key=lambda kv: kv[1].get("stored_at", 0))[:len(keys) - self.limit]:
            self._mem.pop(key, None)
            self._index.pop(key, None)
            try:
                os.remove(self._path(key))
            except OSError:
                pass

    def put(self, tool, value, pid=None, sha256=None):
        """Store a result under tool+PID and tool+SHA256 (whichever are known)."""
        meta = {"stored_at": time.time(), "pid": str(pid) if pid else None, "sha256": sha256 or None}
        keys = [f"{tool}_{pid}"] if pid else []
        if sha256:
            keys.append(f"{tool}_{sha256}")
        with self._lock:
            for key in keys:
                self._mem[key] = (meta, value)
                self._index.pop(key, None)
            self._evict()
        for key in keys:
            self._write(key, meta, value)

    def _entry(self, key):
        with self._lock:
            hit = self._mem.get(key)
            if hit:
                return hit
            meta = self._index.get(key)
        if meta is None:
            return None
        try:
            with open(self._path(key), "r", encoding="utf-8") as f:
                doc = json.load(f)
        except (OSError, ValueError):
            return None
        with self._lock:
            self._mem[key] = (doc["meta"], doc["value"])
            self._index.pop(key, None)
        return doc["meta"], doc["value"]

    def keys(self, prefix=""):
        """Keys of every stored entry that start with `prefix`."""
        with self._lock:
            names = list(self._mem) + list(self._index)
        return sorted({k for k in names if k.startswith(prefix)})

    def has(self, key):
        with self._lock:
            return key in self._mem or key in self._index

    def lookup(self, tool, pid=None, sha256=None, max_pid_age=6 * 3600, since=None, until=None):
        """Newest matching result, or None.

        With a SHA256, a PID entry from a different sample is ignored, and a SHA256 entry of another PID likewise:
        the hash key is shared by every run of the same file, so between one submit and the moment that run stores
        anything the only entry under it is the run before. Measured on the chamber: injectsim.exe submitted as PID
        5540 got the syscall stage's "the architecture of process 5092 is unknown", 5092 being the earlier run. An
        entry whose PID is unknown still speaks for any run of that file (a scan of the file alone has no PID), and
        a lookup without a PID is untouched - that is how the submission history finds a result at all.

        With only a PID, entries older than max_pid_age are ignored (the PID has
        probably been reused since) - and that holds for the hash key too whenever a PID was asked. It did not:
        with a PID and a hash neither branch applied the age, so a month-old result of the same file under the
        same, since recycled, PID was handed to the new run. Adding the hash made the lookup more permissive than
        leaving it out, which is the opposite of what this is for. Found in an adversarial review; Windows
        recycles PIDs freely, and /api/detonation/results is the route that asks with both.

        `since` (epoch: the run's submission) replaces the age: an entry counts from `since - 60` on, and with
        `until` (the next run of the same file as the same PID) only before `until - 60`, so a run of days ago
        keeps its results and a later run does not lend it its own.
        """
        candidates = []
        if since is not None:
            fresh = lambda meta: since - 60 <= meta.get("stored_at", 0) and (
                until is None or meta.get("stored_at", 0) < until - 60)
        else:
            fresh = lambda meta: not pid or time.time() - meta.get("stored_at", 0) <= max_pid_age
        if sha256:
            hit = self._entry(f"{tool}_{sha256}")
            # no PID asked: take it. A PID asked: only when the entry is that run's, or belongs to no run at all
            if hit and (not pid or hit[0].get("pid") in (None, str(pid))) and fresh(hit[0]):
                candidates.append(hit)
        if pid:
            hit = self._entry(f"{tool}_{pid}")
            if hit and fresh(hit[0]):
                meta = hit[0]
                if not sha256 or meta.get("sha256") in (None, sha256):
                    candidates.append(hit)
        if not candidates:
            return None
        return max(candidates, key=lambda h: h[0].get("stored_at", 0))[1]


_beacon_results_cache = _ResultStore(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "memory_results"))
_beacon_cache_lock = threading.Lock()

# Per-host baseline of benign memory findings, shared by every scanner.
_memory_baseline = memory_evidence.MemoryBaseline(MEMORY_BASELINE_FILE)

# Network reports, one entry per imported capture (a restart keeps them), and the
# network baseline. Both are module objects so the tests can point them elsewhere.
# Every report has two entries: "netreport_<id>" (the report) and "netsummary_<id>"
# (what the list shows), and one imported for a detonated sample a third,
# "netsample_<sha256>" (the id of the newest report of that sample); the limit
# therefore holds three times the reports kept.
NET_REPORTS_KEEP = 100
_net_reports = _ResultStore(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "net_results"),
    limit=3 * NET_REPORTS_KEEP)
_net_baseline = net_baseline.NetBaseline(NET_BASELINE_FILE)

# Driver records of the DRIVERS tab, one JSON per record (a restart keeps them), keyed
# "driver_<sha256>" - and "driver_path:<path>" for a driver whose bytes could not be read,
# which is a finding and not a gap. The limit holds one entry per record, so it is about
# the ~400 drivers of this box plus what samples bring. See the Drivers section below.
DRIVER_RESULTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "driver_results")
_driver_records = _ResultStore(DRIVER_RESULTS_DIR, limit=600)
# The code pass of a driver, kept beside its record and never in it (see _driver_with_code)
DRIVER_CODE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "driver_code_results")
DRIVER_RIZIN_PROJECTS = os.path.join(DRIVER_CODE_DIR, "rizin-projects")
_driver_code = _ResultStore(DRIVER_CODE_DIR, limit=600)


# --- Exit capture (dump-on-exit via Windows Silent Process Exit) -----------
#
# Short-lived samples exit before any live scanner reaches them. Windows can
# write a full-memory dump at the moment a process exits; it is switched on per
# image name through two registry keys. Unlike Process Dump's -closemon this
# injects nothing into other processes - which matters here, because -closemon
# writes x64 hook bytes into every process, including native ARM64 ones it
# cannot tell apart from x64 (its architecture check only looks at PE32+).

EXIT_CAPTURE_DIR = r"C:\dumps\exit"
EXIT_CAPTURE_WINDOW = 120      # seconds a submission stays armed
EXIT_CAPTURE_KEEP = 20         # capture folders retained before pruning
# FullMemory | FullMemoryInfo (region types/protection) | ThreadInfo (start addresses)
EXIT_CAPTURE_DUMP_TYPE = 0x2 | 0x800 | 0x1000
FLG_MONITOR_SILENT_PROCESS_EXIT = 0x200

_IFEO_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
_SPE_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit"

_exit_capture_lock = threading.Lock()
_exit_capture_armed = {}       # image name -> {"armed_at", "prior_globalflag", "spe_existed"}


def _exit_capture_supported():
    try:
        import winreg  # noqa: F401
        return True
    except ImportError:
        return False


def _exit_capture_arm(image_name):
    """Switch dump-on-exit on for one image name. Returns (ok, error)."""
    if not _exit_capture_supported():
        return False, "exit capture requires Windows"
    import winreg
    image_name = os.path.basename(image_name or "")
    if not image_name.lower().endswith((".exe", ".com", ".scr")):
        return False, "only executables can be monitored by image name"
    try:
        os.makedirs(EXIT_CAPTURE_DIR, exist_ok=True)
    except OSError as e:
        return False, f"cannot create {EXIT_CAPTURE_DIR}: {e}"

    with _exit_capture_lock:
        state = _exit_capture_armed.get(image_name.lower())
        try:
            ifeo = winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE,
                                      f"{_IFEO_KEY}\\{image_name}", 0,
                                      winreg.KEY_READ | winreg.KEY_WRITE)
            # Keep whatever GlobalFlag someone else set, and restore it later.
            try:
                prior, _ = winreg.QueryValueEx(ifeo, "GlobalFlag")
            except OSError:
                prior = None
            if state is None:
                state = {"prior_globalflag": prior}
            winreg.SetValueEx(ifeo, "GlobalFlag", 0, winreg.REG_DWORD,
                              (prior or 0) | FLG_MONITOR_SILENT_PROCESS_EXIT)
            winreg.CloseKey(ifeo)

            spe = winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE,
                                     f"{_SPE_KEY}\\{image_name}", 0, winreg.KEY_WRITE)
            winreg.SetValueEx(spe, "ReportingMode", 0, winreg.REG_DWORD, 2)  # local dump
            winreg.SetValueEx(spe, "LocalDumpFolder", 0, winreg.REG_EXPAND_SZ, EXIT_CAPTURE_DIR)
            winreg.SetValueEx(spe, "DumpType", 0, winreg.REG_DWORD, EXIT_CAPTURE_DUMP_TYPE)
            winreg.SetValueEx(spe, "IgnoreSelfExits", 0, winreg.REG_DWORD, 0)
            winreg.CloseKey(spe)
        except OSError as e:
            return False, f"registry write failed: {e}"
        state["armed_at"] = time.time()
        # Overlapping submissions of the same file name share the registry
        # keys; only the last one to finish may remove them.
        state["refs"] = state.get("refs", 0) + 1
        _exit_capture_armed[image_name.lower()] = state
    return True, None


def _exit_capture_disarm(image_name):
    """Undo _exit_capture_arm, restoring any GlobalFlag that was there before."""
    if not _exit_capture_supported():
        return
    import winreg
    image_name = os.path.basename(image_name or "")
    with _exit_capture_lock:
        state = _exit_capture_armed.get(image_name.lower())
        if state and state.get("refs", 1) > 1:
            state["refs"] -= 1
            return
        state = _exit_capture_armed.pop(image_name.lower(), None) or {}
        prior = state.get("prior_globalflag")
        try:
            ifeo = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, f"{_IFEO_KEY}\\{image_name}",
                                  0, winreg.KEY_READ | winreg.KEY_WRITE)
            if prior:
                winreg.SetValueEx(ifeo, "GlobalFlag", 0, winreg.REG_DWORD, prior)
                winreg.CloseKey(ifeo)
            else:
                try:
                    winreg.DeleteValue(ifeo, "GlobalFlag")
                except OSError:
                    pass
                # Remove the key only when we leave it empty.
                empty = winreg.QueryInfoKey(ifeo)[:2] == (0, 0)
                winreg.CloseKey(ifeo)
                if empty:
                    winreg.DeleteKey(winreg.HKEY_LOCAL_MACHINE, f"{_IFEO_KEY}\\{image_name}")
        except OSError:
            pass
        try:
            winreg.DeleteKey(winreg.HKEY_LOCAL_MACHINE, f"{_SPE_KEY}\\{image_name}")
        except OSError:
            pass


def _exit_capture_find_dump(image_name, pid=None, since=0.0):
    """Newest exit dump for an image (optionally one PID) written after `since`."""
    if not os.path.isdir(EXIT_CAPTURE_DIR):
        return None
    prefix = os.path.basename(image_name).lower() + "-(pid-"
    best = None
    for folder in os.listdir(EXIT_CAPTURE_DIR):
        if not folder.lower().startswith(prefix):
            continue
        if pid and f"-(pid-{int(pid)})" not in folder.lower():
            continue
        full = os.path.join(EXIT_CAPTURE_DIR, folder)
        for name in os.listdir(full) if os.path.isdir(full) else []:
            if not name.lower().endswith(".dmp"):
                continue
            path = os.path.join(full, name)
            mtime = os.path.getmtime(path)
            if mtime >= since and (best is None or mtime > best[0]):
                best = (mtime, path)
    return best[1] if best else None


def _exit_capture_prune():
    """Keep the newest EXIT_CAPTURE_KEEP capture folders; full dumps are large."""
    if not os.path.isdir(EXIT_CAPTURE_DIR):
        return
    import shutil
    folders = [os.path.join(EXIT_CAPTURE_DIR, f) for f in os.listdir(EXIT_CAPTURE_DIR)]
    folders = sorted((f for f in folders if os.path.isdir(f)),
                     key=os.path.getmtime, reverse=True)
    for old in folders[EXIT_CAPTURE_KEEP:]:
        shutil.rmtree(old, ignore_errors=True)


def _exit_capture_analyze(dump_path, process_name):
    """Analyze one exit dump and cache-friendly shape the result."""
    extract_dir = os.path.join(os.path.dirname(dump_path), "artifacts")
    rules_dir = AETHER_RULES_DIR if os.path.isdir(AETHER_RULES_DIR) else None
    result = minidump_analysis.analyze(
        dump_path, process=process_name, rules_dir=rules_dir, extract_dir=extract_dir)
    result["evidence"] = memory_evidence.score(
        result["evidence_findings"], baseline=_memory_baseline)
    return result


def _exit_capture_watch(image_name, pid, sha256, armed_at):
    """Wait for the sample to exit (or the window to close), then analyze."""
    def _wait_for_dump():
        deadline = armed_at + EXIT_CAPTURE_WINDOW
        while time.time() < deadline:
            dump = _exit_capture_find_dump(image_name, pid=pid, since=armed_at - 1)
            if dump:
                # The dump is written while the process is held at exit; give
                # the writer a moment to finish before reading it.
                size = -1
                for _ in range(20):
                    try:
                        cur = os.path.getsize(dump)
                    except OSError:
                        return None
                    if cur == size and cur > 0:
                        break
                    size = cur
                    time.sleep(0.5)
                return dump
            time.sleep(2)
        return None

    def _watch():
        try:
            dump = _wait_for_dump()
        finally:
            # Whatever happens above, the IFEO keys must not stay behind: a
            # left-over GlobalFlag would dump that image name forever.
            _exit_capture_disarm(image_name)

        if not dump:
            entry = {
                "tool": "Exit Capture", "process": image_name, "pid": pid,
                "observed": False, "captured": False,
                "note": f"Process did not exit within {EXIT_CAPTURE_WINDOW}s "
                        "(still running - the live scanners cover it).",
            }
        else:
            try:
                entry = _exit_capture_analyze(dump, image_name)
                entry["captured"] = True
                entry["pid"] = pid
                _record_scan("Exit Capture", f"PID {pid}", entry)
            except Exception as e:
                entry = {"tool": "Exit Capture", "pid": pid, "captured": True,
                         "observed": False, "dump_path": dump, "error": str(e)}
        _beacon_results_cache.put("exitcapture", entry, pid=pid, sha256=sha256)
        _exit_capture_prune()

    threading.Thread(target=_watch, daemon=True).start()


SCAN_UPLOADS_KEEP = 40


def _save_scan_upload(file):
    """Store an uploaded sample in its own temp directory.

    A shared fixed name broke as soon as two scans overlapped: the running
    scanner holds the file open, so the next open(..., "wb") fails with
    Errno 22, or one scan analyzes the other upload's bytes. Returns
    (filepath, cleanup_dir).
    """
    import tempfile
    base = os.path.join(tempfile.gettempdir(), "scan_uploads")
    os.makedirs(base, exist_ok=True)
    # Uploads stay around briefly (results link to them, e.g. "open in hex
    # editor"); older ones are pruned so the folder does not grow forever.
    try:
        import shutil
        dirs = sorted((os.path.join(base, d) for d in os.listdir(base)),
                      key=os.path.getmtime, reverse=True)
        for old in [d for d in dirs if os.path.isdir(d)][SCAN_UPLOADS_KEEP:]:
            shutil.rmtree(old, ignore_errors=True)
    except OSError:
        pass
    cleanup_dir = tempfile.mkdtemp(dir=base)
    filepath = os.path.join(cleanup_dir, secure_filename(file.filename or "") or "scan_target")
    file.save(filepath)
    return filepath, cleanup_dir


@app.route("/api/scan/threatcheck", methods=["POST"])
def api_scan_threatcheck():
    """Run ThreatCheck on an uploaded file or a VM path."""
    engine = request.form.get("engine", "Defender")  # Defender or AMSI
    file_type = request.form.get("type", "Bin")  # Bin or Script
    filepath = request.form.get("path", "")

    if not os.path.isfile(THREATCHECK_EXE):
        return jsonify({"error": "ThreatCheck not installed"}), 500

    # If file uploaded, save it to a private temp directory
    cleanup_dir = None
    if "file" in request.files:
        filepath, cleanup_dir = _save_scan_upload(request.files["file"])
    elif not filepath or not os.path.isfile(filepath):
        return jsonify({"error": "No file provided or path not found"}), 400

    try:
        args = [THREATCHECK_EXE, "-f", filepath, "-e", engine]
        if file_type == "Script":
            args.extend(["-t", "Script"])
        result = _run_cmd(
            args, timeout=120,
            cwd=os.path.dirname(THREATCHECK_EXE)
        )
        output = (result.stdout or "") + (result.stderr or "")
        detected = "Identified" in output or "DETECTED" in output.upper()
        clean = "No threat found" in output

        resp = {
            "tool": "ThreatCheck",
            "engine": engine,
            "file_type": file_type,
            "filepath": filepath,
            "output": output.strip(),
            "detected": detected,
            "clean": clean,
            "exit_code": result.returncode,
        }
        _record_scan("ThreatCheck", os.path.basename(filepath), resp)
        return jsonify(resp)
    except subprocess.TimeoutExpired:
        return jsonify({"error": "ThreatCheck timed out (120s)"}), 504
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/scan/defendercheck", methods=["POST"])
def api_scan_defendercheck():
    """Run DefenderCheck on an uploaded file or a VM path."""
    filepath = request.form.get("path", "")

    if not os.path.isfile(DEFENDERCHECK_EXE):
        return jsonify({"error": "DefenderCheck not installed"}), 500

    # If file uploaded, save it to a private temp directory
    cleanup_dir = None
    if "file" in request.files:
        filepath, cleanup_dir = _save_scan_upload(request.files["file"])
    elif not filepath or not os.path.isfile(filepath):
        return jsonify({"error": "No file provided or path not found"}), 400

    try:
        result = _run_cmd(
            [DEFENDERCHECK_EXE, filepath],
            timeout=120,
            cwd=os.path.dirname(DEFENDERCHECK_EXE)
        )
        output = (result.stdout or "") + (result.stderr or "")
        detected = "Identified" in output or "detected" in output.lower()
        clean = "No threat found" in output

        resp = {
            "tool": "DefenderCheck",
            "filepath": filepath,
            "output": output.strip(),
            "detected": detected,
            "clean": clean,
            "exit_code": result.returncode,
        }
        _record_scan("DefenderCheck", os.path.basename(filepath), resp)
        return jsonify(resp)
    except subprocess.TimeoutExpired:
        return jsonify({"error": "DefenderCheck timed out (120s)"}), 504
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/scan/ember", methods=["POST"])
def api_scan_ember():
    """Score a file with an EMBER2024 (thrember) LightGBM classifier.

    Returns the malicious probability (0..1) and a verdict. Params:
      file / path  - uploaded file or a VM-local path
      model        - one of EMBER_MODELS (default EMBER2024_all)
      threshold    - malicious decision threshold (default 0.5)
    """
    model = request.form.get("model", "EMBER2024_all")
    if model not in EMBER_MODELS:
        return jsonify({"error": f"Unknown model '{model}'"}), 400
    try:
        threshold = float(request.form.get("threshold", "0.5"))
    except ValueError:
        return jsonify({"error": "Invalid threshold"}), 400

    if not os.path.isfile(EMBER_PYTHON) or not os.path.isfile(EMBER_SCRIPT):
        return jsonify({"error": "EMBER2024 not installed"}), 500

    filepath = request.form.get("path", "")
    cleanup_dir = None
    if "file" in request.files:
        filepath, cleanup_dir = _save_scan_upload(request.files["file"])
    elif not filepath or not os.path.isfile(filepath):
        return jsonify({"error": "No file provided or path not found"}), 400

    try:
        result = _run_cmd(
            [EMBER_PYTHON, EMBER_SCRIPT, filepath,
             "--model", model,
             "--threshold", str(threshold),
             "--models-dir", EMBER_MODELS_DIR],
            timeout=120,
            cwd=EMBER_ROOT,
        )
        stdout = (result.stdout or "").strip()
        try:
            data = json.loads(stdout.splitlines()[-1]) if stdout else {}
        except (ValueError, IndexError):
            data = {}

        if not data or "error" in data:
            err = data.get("error") if data else ((result.stderr or stdout or "no output").strip())
            return jsonify({"error": f"EMBER scan failed: {err}"}), 500

        # Normalize to the shared scanner-result shape used by the UI/history.
        score = data.get("score")
        malicious = bool(data.get("malicious"))
        data["detected"] = malicious
        data["clean"] = not malicious
        data["output"] = (
            f"Model: {data.get('model')}\n"
            f"Malicious probability: {score:.4f}\n"
            f"Threshold: {data.get('threshold')}\n"
            f"Verdict: {str(data.get('verdict', '')).upper()}\n"
            f"SHA256: {data.get('sha256')}"
        )
        _record_scan("EMBER2024", os.path.basename(filepath), data)
        return jsonify(data)
    except subprocess.TimeoutExpired:
        return jsonify({"error": "EMBER scan timed out (120s)"}), 504
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/scan/capa", methods=["POST"])
def api_scan_capa():
    """Detect capabilities in a file with Mandiant capa (static, ATT&CK-mapped).

    Params:
      file / path  - uploaded file or a VM-local path
    """
    if not os.path.isfile(CAPA_EXE):
        return jsonify({"error": "capa not installed"}), 500

    filepath = request.form.get("path", "")
    cleanup_dir = None
    if "file" in request.files:
        file = request.files["file"]
        file_bytes = file.read()
        import tempfile
        # Each upload gets its OWN directory. capa can run for a very long time
        # on large/packed samples (it is x86-emulated on this ARM64 VM), and a
        # still-running capa.exe keeps the sample file locked. With a shared
        # fixed filename, the next upload's open(...,"wb") then fails with
        # OSError [Errno 22] and every subsequent scan 500s. A unique dir per
        # request isolates that and lets us clean up afterwards.
        base = os.path.join(tempfile.gettempdir(), "scan_uploads")
        os.makedirs(base, exist_ok=True)
        cleanup_dir = tempfile.mkdtemp(dir=base)
        # secure_filename strips spaces / Windows-illegal chars from the name.
        filepath = os.path.join(cleanup_dir, secure_filename(file.filename or "") or "scan_target")
        with open(filepath, "wb") as f:
            f.write(file_bytes)
    elif not filepath or not os.path.isfile(filepath):
        return jsonify({"error": "No file provided or path not found"}), 400

    try:
        proc = subprocess.Popen(
            [CAPA_EXE, "-q", "-j", filepath],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            cwd=os.path.dirname(CAPA_EXE),
        )
        try:
            out, err = proc.communicate(timeout=300)
        except subprocess.TimeoutExpired:
            # Force-kill the whole tree: capa may spawn analysis children, and
            # proc.kill() alone can orphan one that keeps holding the sample.
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                           capture_output=True)
            try:
                proc.communicate(timeout=10)
            except Exception:
                pass
            _record_scan("capa", os.path.basename(filepath),
                         {"tool": "capa", "error": "capa timed out (300s)"},
                         status="timeout")
            return jsonify({"error": "capa timed out (300s) - sample too large or packed for static capa analysis on this ARM64 VM"}), 504
        returncode = proc.returncode
        stdout = (out or "").strip()
        try:
            doc = json.loads(stdout)
        except ValueError:
            errtxt = (err or stdout or "no output").strip()
            low = errtxt.lower()
            # capa is x86 and only understands x86/x64/.NET PEs. On this ARM64
            # VM most local binaries are ARM64, which capa rejects outright.
            if "arm64" in low or "unsupported" in low and "architecture" in low:
                msg = ("capa cannot analyze this file: unsupported architecture "
                       "(capa supports x86/x64 and .NET PEs, not ARM64/other).")
            elif not stdout and not (err or "").strip():
                msg = "capa produced no output (it may not support this file type)."
            else:
                msg = f"capa produced no JSON: {errtxt[:500]}"
            _record_scan("capa", os.path.basename(filepath),
                         {"tool": "capa", "error": msg, "exit_code": returncode,
                          "stderr": errtxt[:1000]},
                         status="error")
            return jsonify({"error": msg}), 422

        meta = doc.get("meta", {}) or {}
        sample = meta.get("sample", {}) or {}
        analysis = meta.get("analysis", {}) or {}
        rules = doc.get("rules", {}) or {}

        capabilities = []
        for name, r in rules.items():
            rm = (r.get("meta", {}) or {})
            if rm.get("lib"):
                continue  # skip library/helper rules
            attack = rm.get("att&ck") or rm.get("attack") or []
            mbc = rm.get("mbc") or []
            capabilities.append({
                "name": rm.get("name", name),
                "namespace": rm.get("namespace", "") or "",
                "matches": len(r.get("matches", []) or []),
                "attack": _parse_capa_attack(attack),
                "mbc": _parse_capa_attack(mbc),
            })
        capabilities.sort(key=lambda c: (c["namespace"], c["name"]))

        # Collect the distinct ATT&CK tactics seen, for a quick summary line.
        tactics = []
        for c in capabilities:
            for a in c["attack"]:
                tac = a.split(":")[0].strip()
                if tac and tac not in tactics:
                    tactics.append(tac)

        data = {
            "tool": "capa",
            "filepath": filepath,
            "sha256": sample.get("sha256", ""),
            "md5": sample.get("md5", ""),
            "format": analysis.get("format", ""),
            "arch": analysis.get("arch", ""),
            "os": analysis.get("os", ""),
            "capability_count": len(capabilities),
            "tactics": tactics,
            "capabilities": capabilities,
            "exit_code": returncode,
        }
        data["output"] = (
            f"Format: {data['format']} / {data['arch']} / {data['os']}\n"
            f"Capabilities: {len(capabilities)}\n"
            f"ATT&CK tactics: {', '.join(tactics) if tactics else 'none'}\n"
            f"SHA256: {data['sha256']}"
        )
        _record_scan("capa", os.path.basename(filepath), data)
        return jsonify(data)
    except Exception as e:
        _record_scan("capa", os.path.basename(filepath),
                     {"tool": "capa", "error": str(e)}, status="error")
        return jsonify({"error": str(e)}), 500
    finally:
        if cleanup_dir:
            import shutil
            shutil.rmtree(cleanup_dir, ignore_errors=True)


@app.route("/api/process/lookup")
def api_process_lookup():
    """Find running PIDs by (partial) image name.

    The sidebar process list is built from Sysmon/ETW telemetry and keeps
    historical entries, so it is not a reliable source of currently running
    PIDs. This asks the OS directly.
    """
    name = (request.args.get("name") or "").strip().lower()
    if not name:
        return jsonify({"error": "No name specified"}), 400

    try:
        proc = _run_cmd(
            ["tasklist", "/fo", "csv", "/nh"],
            timeout=30,
        )
    except FileNotFoundError:
        return jsonify({"error": "tasklist unavailable (not running on Windows)"}), 501
    except subprocess.TimeoutExpired:
        return jsonify({"error": "tasklist timed out"}), 504
    except Exception as e:
        return jsonify({"error": str(e)}), 500

    import csv as _csv
    matches = []
    for row in _csv.reader((proc.stdout or "").splitlines()):
        if len(row) < 2:
            continue
        image, pid_str = row[0], row[1]
        if name not in image.lower():
            continue
        try:
            matches.append({
                "pid": int(pid_str),
                "name": image,
                "memory": row[4] if len(row) > 4 else "",
            })
        except ValueError:
            continue

    matches.sort(key=lambda m: m["pid"])
    return jsonify({"name": name, "count": len(matches), "matches": matches[:50]})


@app.route("/api/scan/status")
def api_scan_status():
    """Return availability status of scanning tools."""
    ember_installed = os.path.isfile(EMBER_PYTHON) and os.path.isfile(EMBER_SCRIPT)
    ember_models = []
    if os.path.isdir(EMBER_MODELS_DIR):
        ember_models = [
            m for m in EMBER_MODELS
            if os.path.isfile(os.path.join(EMBER_MODELS_DIR, m + ".model"))
        ]
    return jsonify({
        "threatcheck": {
            "installed": os.path.isfile(THREATCHECK_EXE),
            "path": THREATCHECK_EXE,
        },
        "defendercheck": {
            "installed": os.path.isfile(DEFENDERCHECK_EXE),
            "path": DEFENDERCHECK_EXE,
        },
        "ember": {
            "installed": ember_installed,
            "path": EMBER_SCRIPT,
            "models": ember_models,
        },
        "capa": {
            "installed": os.path.isfile(CAPA_EXE),
            "path": CAPA_EXE,
        },
        "hunt_sleeping_beacons": {
            "installed": os.path.isfile(HUNT_SLEEPING_BEACONS_EXE),
            "path": HUNT_SLEEPING_BEACONS_EXE,
        },
        "beaconeye": {
            "installed": os.path.isfile(BEACONEYE_EXE),
            "path": BEACONEYE_EXE,
        },
        "aether": {
            "installed": os.path.isfile(AETHER_EXE),
            "path": AETHER_EXE,
            "rules": len(glob.glob(os.path.join(AETHER_RULES_DIR, "*.json")))
                     if os.path.isdir(AETHER_RULES_DIR) else 0,
        },
        "process_dump": {
            "installed": os.path.isfile(PROCESSDUMP_EXE),
            "path": PROCESSDUMP_EXE,
            # Without the baseline every known-good module gets dumped too.
            "clean_db": os.path.isfile(os.path.join(os.path.dirname(PROCESSDUMP_EXE), "clean.hashes")),
            "dump_dir": PROCESSDUMP_DIR,
        },
        "exit_capture": {
            # OS-native, so "installed" just means we run on Windows.
            "installed": _exit_capture_supported(),
            "dump_dir": EXIT_CAPTURE_DIR,
            "window_seconds": EXIT_CAPTURE_WINDOW,
            "armed": sorted(_exit_capture_armed.keys()),
        },
    })


@app.route("/api/scan/history")
def api_scan_history():
    """Return the shared scan-history timeline (most recent first).

    Optional ?limit=N caps the number of entries returned. Each entry says whether the file it scanned
    (result.filepath) is still there for the RIZIN tab to open (exists, by the rule of the rizin routes).
    """
    history = _load_scan_history()
    try:
        limit = int(request.args.get("limit", "0"))
        if limit > 0:
            history = history[:limit]
    except (TypeError, ValueError):
        pass
    found = {}

    def exists(entry):
        result = entry.get("result")
        path = result.get("filepath") if isinstance(result, dict) else None
        if not isinstance(path, str) or not path:
            return False
        if path not in found:
            found[path] = _rizin_listable(path)
        return found[path]

    if isinstance(history, list):
        history = [dict(entry, exists=exists(entry)) if isinstance(entry, dict) else entry for entry in history]
    return jsonify({"count": len(history), "history": history})


@app.route("/api/scan/history/clear", methods=["POST"])
def api_scan_history_clear():
    """Clear the shared scan-history timeline."""
    with scan_history_lock:
        _save_scan_history([])
    return jsonify({"ok": True})


# --- Beacon Scanner Endpoints ---

_ANSI_RE = None


def _strip_ansi(text):
    global _ANSI_RE
    import re
    if _ANSI_RE is None:
        _ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
    return _ANSI_RE.sub("", text or "")


def _cross_arch_note(pid):
    """Why a scan of `pid` may be unreliable on this host, or None.

    Hunt-Sleeping-Beacons and BeaconEye are x64 tools. On ARM64 Windows they
    run emulated and read thread contexts and heaps through x64 structures,
    which only describe x64 (emulated) processes - such as most implants.
    """
    machine = _process_machine(pid)
    if machine and machine != "x64" and platform.machine().upper() == "ARM64":
        return f"target is a native {machine} process; this x64 scanner only sees x64 processes reliably"
    return None


def _run_hsb(pid=None):
    """Run Hunt-Sleeping-Beacons. Returns (result, error)."""
    if not os.path.isfile(HUNT_SLEEPING_BEACONS_EXE):
        return None, "Hunt-Sleeping-Beacons not installed"
    args = [HUNT_SLEEPING_BEACONS_EXE, "--commandline"]
    if pid:
        args += ["-p", str(int(pid))]
    try:
        proc = _run_cmd(args, timeout=120, cwd=os.path.dirname(HUNT_SLEEPING_BEACONS_EXE))
    except subprocess.TimeoutExpired:
        return None, "Hunt-Sleeping-Beacons timed out (120s)"
    except Exception as e:
        return None, str(e)
    output = _strip_ansi((proc.stdout or "") + (proc.stderr or ""))
    findings = _parse_hsb_output(output)
    result = {
        "tool": "Hunt-Sleeping-Beacons",
        "pid": pid,
        "output": output.strip()[-20000:],
        "findings": findings,
        "suspicious_count": len(findings),
        "exit_code": proc.returncode,
    }
    if pid:
        note = _cross_arch_note(pid)
        if note:
            result["limitation"] = note
    return result, None


def _run_beaconeye(pid=None):
    """Run BeaconEye. Returns (result, error).

    BeaconEye has no PID option: it scans every process (well under a
    second) and the report is filtered to the requested PID afterwards.
    """
    if not os.path.isfile(BEACONEYE_EXE):
        return None, "BeaconEye not installed"
    try:
        proc = _run_cmd([BEACONEYE_EXE], timeout=180, cwd=os.path.dirname(BEACONEYE_EXE))
    except subprocess.TimeoutExpired:
        return None, "BeaconEye timed out (180s)"
    except Exception as e:
        return None, str(e)
    output = _strip_ansi((proc.stdout or "") + (proc.stderr or ""))
    findings = _parse_beaconeye_output(output)
    if pid:
        findings = [f for f in findings if str(f.get("pid")) == str(pid)]
    result = {
        "tool": "BeaconEye",
        "pid": pid,
        "output": output.strip()[-20000:],
        "findings": findings,
        "beacons_found": len(findings),
        "exit_code": proc.returncode,
    }
    if pid:
        note = _cross_arch_note(pid)
        if note:
            result["limitation"] = note
    return result, None


def _scan_endpoint(runner, tool_key):
    data = request.get_json(silent=True) if request.is_json else request.form
    data = data or {}
    pid = data.get("pid")
    if pid not in (None, ""):
        try:
            pid = int(pid)
        except (TypeError, ValueError):
            return jsonify({"error": "pid must be an integer"}), 400
    else:
        pid = None
    result, error = runner(pid)
    if error:
        status = 500 if "not installed" in error else 504 if "timed out" in error else 500
        return jsonify({"error": error}), status
    if pid:
        _beacon_results_cache.put(tool_key, result, pid=pid)
    return jsonify(result)


@app.route("/api/scan/beacons", methods=["POST"])
def api_scan_beacons():
    """Run Hunt-Sleeping-Beacons on a specific PID or all processes."""
    return _scan_endpoint(_run_hsb, "hsb")


@app.route("/api/scan/beaconeye", methods=["POST"])
def api_scan_beaconeye():
    """Run BeaconEye to scan process memory for CobaltStrike beacon configs."""
    return _scan_endpoint(_run_beaconeye, "beaconeye")


# --- Live-memory forensics: Aether ---

def _summarize_aether(payload):
    """Condense Aether's JSON report into counts the UI can render directly.

    Aether's "findings" array is heterogeneous: structural memory IOCs carry a
    "type" (MISSING_PEB, HEAP_API_TABLE, TSAV_*), while signature matches carry
    a "category" plus a "hits" list. They are split apart here so each can be
    presented on its own terms.

    Severity comes from Aether itself rather than being inferred from the
    finding type: it grades the same type differently depending on how much
    corroboration its L3 layer found (a MISSING_PEB image, for instance, is
    reported as INFO on its own and escalated only when another signal agrees).
    """
    findings = payload.get("findings") or []

    structural = [f for f in findings if f.get("type")]
    sig_groups = [f for f in findings if f.get("category")]

    by_severity, by_type = {}, {}
    struct_severity = {}
    for f in findings:
        sev = (f.get("severity") or "unknown").lower()
        by_severity[sev] = by_severity.get(sev, 0) + 1
    for f in structural:
        by_type[f["type"]] = by_type.get(f["type"], 0) + 1
        sev = (f.get("severity") or "unknown").lower()
        struct_severity[sev] = struct_severity.get(sev, 0) + 1

    categories, mitre = {}, set()
    sig_hits = 0
    # Generic string patterns match plenty of benign software, so track the
    # high-risk hits separately from the raw count.
    high_risk_hits = 0
    for g in sig_groups:
        cat = g.get("category")
        hits = g.get("hits") or []
        count = g.get("hit_count") or len(hits)
        categories[cat] = categories.get(cat, 0) + count
        sig_hits += count
        if g.get("mitre"):
            mitre.add(g["mitre"])
        for h in hits:
            try:
                if int(h.get("risk_score") or 0) >= 8:
                    high_risk_hits += 1
            except (TypeError, ValueError):
                pass

    return {
        "findings_total": len(findings),
        "structural_total": len(structural),
        "by_severity": by_severity,
        "by_type": by_type,
        "critical": by_severity.get("critical", 0),
        "high": by_severity.get("high", 0),
        "medium": by_severity.get("medium", 0),
        "info": by_severity.get("info", 0),
        # Severity split over structural IOCs only. Signature groups are graded
        # critical even for low-risk string patterns, which makes the combined
        # counts above unsuitable for scoring.
        "structural_critical": struct_severity.get("critical", 0),
        "structural_high": struct_severity.get("high", 0),
        "structural_by_severity": struct_severity,
        # Thread start-address verdicts are the highest-signal subset.
        "tsav": {t: c for t, c in by_type.items() if t.startswith("TSAV_")},
        "signature_groups": len(sig_groups),
        "signature_hits": sig_hits,
        "signature_high_risk": high_risk_hits,
        "signature_categories": categories,
        "mitre": sorted(mitre),
        "pe_headers_in_private": payload.get("pe_headers_in_private", 0),
        "dotnet_assemblies_in_private": payload.get("dotnet_assemblies_in_private", 0),
        "regions_scanned": payload.get("regions_scanned", 0),
        "bytes_scanned": payload.get("bytes_scanned", 0),
        "scan_time_ms": payload.get("scan_time_ms", 0),
    }


def _run_aether_once(pid=None, scan_all=False, timeout=180):
    """Single Aether invocation in JSON mode. Returns (result_dict, error)."""
    if not os.path.isfile(AETHER_EXE):
        return None, "Aether not installed"

    args = [AETHER_EXE, "--scan", "--json"]
    if scan_all:
        args = [AETHER_EXE, "--scan-all", "--json"]
    elif pid:
        args += ["--pid", str(pid)]
    else:
        return None, "No PID specified"

    if os.path.isdir(AETHER_RULES_DIR):
        args += ["--rules", AETHER_RULES_DIR]

    try:
        proc = _run_cmd(
            args, timeout=timeout,
            cwd=os.path.dirname(AETHER_EXE),
        )
    except subprocess.TimeoutExpired:
        return None, f"Aether timed out ({timeout}s)"
    except Exception as e:
        return None, str(e)

    stdout = proc.stdout or ""
    stderr = proc.stderr or ""

    # Aether prints a banner before the JSON object, so locate the report by
    # its first brace rather than parsing the whole stream.
    payload, parse_error = None, None
    start = stdout.find("{")
    if start >= 0:
        try:
            payload = json.loads(stdout[start:])
        except json.JSONDecodeError as e:
            parse_error = f"Could not parse Aether JSON: {e}"
    else:
        parse_error = "Aether produced no JSON output"

    result = {
        "tool": "Aether",
        "pid": pid,
        "scan_all": scan_all,
        "exit_code": proc.returncode,
        "raw_output": stdout.strip()[:20000],
    }
    if stderr.strip():
        result["stderr"] = stderr.strip()[:2000]
    if payload is not None:
        result["report"] = payload
        result["summary"] = _summarize_aether(payload)
    if parse_error:
        result["parse_error"] = parse_error

    return result, None


def _run_aether(pid=None, scan_all=False, timeout=180, samples=1, interval=3.0,
                process_name=""):
    """Scan with Aether, optionally sampling repeatedly.

    Live memory changes between scans, so a single snapshot cannot distinguish
    "this process has an implant" from "this region looked odd for a moment".
    With samples > 1 the same target is scanned several times and each finding
    records how many samples contained it; the scoring layer then discounts
    transient ones.
    """
    samples = max(1, min(int(samples or 1), 10))
    runs, errors = [], []

    for i in range(samples):
        if i:
            time.sleep(max(0.0, min(float(interval or 0), 30.0)))
        result, error = _run_aether_once(pid=pid, scan_all=scan_all, timeout=timeout)
        if error:
            errors.append(error)
            # A tool that is missing or times out will not succeed on retry.
            break
        runs.append(result)

    if not runs:
        return None, (errors[0] if errors else "Aether produced no result")

    # The last run carries the report shown in the UI; earlier ones only
    # contribute persistence information.
    final = dict(runs[-1])
    final["samples"] = len(runs)
    final["sample_interval"] = interval if len(runs) > 1 else 0

    # A scan that read no regions observed nothing - usually because the
    # process exited first. That is a failed observation, not a clean result,
    # and must not be reported as evidence of absence.
    scanned_any = any((r.get("report") or {}).get("regions_scanned") for r in runs)
    final["observed"] = bool(scanned_any)
    if not scanned_any:
        final["observation_note"] = (
            "No memory regions could be read - the process most likely exited "
            "before the scan. This is not evidence that it was clean."
        )

    # Key by full image path where it can be resolved (see _image_path_for_pid).
    identity = (_image_path_for_pid(pid) if pid else "") or process_name
    per_sample = [
        memory_evidence.from_aether(r.get("report") or {}, process=identity)
        for r in runs
    ]
    merged = memory_evidence.merge_samples(per_sample)
    final["evidence_findings"] = merged
    final["evidence"] = memory_evidence.score(merged, baseline=_memory_baseline)
    if not scanned_any:
        final["evidence"]["label"] = "NOT OBSERVED"
        final["evidence"]["note"] = final["observation_note"]

    if errors:
        final["sample_errors"] = errors
    return final, None


@app.route("/api/scan/aether", methods=["POST"])
def api_scan_aether():
    """Scan a live process with Aether (injection / implant memory forensics).

    Accepts ``samples`` (and ``interval`` seconds) to scan repeatedly: findings
    then carry how many samples contained them, and the scoring layer discounts
    the transient ones.
    """
    data = request.get_json(force=True) if request.is_json else request.form
    pid = data.get("pid")
    scan_all = str(data.get("scan_all", "")).lower() in ("1", "true", "yes")
    samples = data.get("samples") or 1
    interval = data.get("interval") or 3
    process_name = (data.get("process") or "").strip()

    if not pid and not scan_all:
        return jsonify({"error": "Provide a pid, or set scan_all"}), 400

    # Resolve the image name so findings are attributed to a process rather
    # than a PID, which is what makes baselines reusable across reboots.
    if pid and not process_name:
        process_name = _image_name_for_pid(pid)

    # A whole-system sweep touches every accessible process, so it gets longer.
    result, error = _run_aether(
        pid=pid, scan_all=scan_all, timeout=600 if scan_all else 180,
        samples=samples, interval=interval, process_name=process_name,
    )
    if error:
        status = 500 if "not installed" in error else 504 if "timed out" in error else 400
        return jsonify({"error": error, "path": AETHER_EXE}), status

    result["process"] = process_name
    if pid:
        _beacon_results_cache.put("aether", result, pid=pid)

    _record_scan("Aether", f"PID {pid}" if pid else "all processes", result)

    return jsonify(result)


def _image_name_for_pid(pid):
    """Best-effort image name for a PID (used to key findings and baselines)."""
    try:
        proc = _run_cmd(
            ["tasklist", "/fi", f"PID eq {int(pid)}", "/fo", "csv", "/nh"],
            timeout=15,
        )
        import csv as _csv
        for row in _csv.reader((proc.stdout or "").splitlines()):
            if row and row[0] and not row[0].startswith("INFO"):
                return row[0]
    except Exception:
        pass
    return ""


# --- Memory baseline management ---------------------------------------


def _parse_json_stream(text):
    """Parse concatenated JSON objects (Aether's --scan-all emits one per PID)."""
    decoder = json.JSONDecoder()
    objs, i, n = [], 0, len(text)
    start = text.find("{")
    if start < 0:
        return objs
    i = start
    while i < n:
        while i < n and text[i] in " \r\n\t,[]":
            i += 1
        if i >= n:
            break
        try:
            obj, i = decoder.raw_decode(text, i)
        except json.JSONDecodeError:
            # Skip to the next object rather than losing the rest of the sweep.
            nxt = text.find("{", i + 1)
            if nxt < 0:
                break
            i = nxt
            continue
        if isinstance(obj, dict):
            objs.append(obj)
    return objs


def _image_path_for_pid(pid):
    """Full image path of a running process, or "" (non-Windows / no access).

    Findings are keyed by path, not name, so a sample calling itself
    svchost.exe does not inherit the real svchost's baseline entries.
    """
    if os.name != "nt":
        return ""
    import ctypes
    from ctypes import wintypes
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    k32.QueryFullProcessImageNameW.argtypes = (
        wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD))
    k32.CloseHandle.argtypes = (wintypes.HANDLE,)
    try:
        handle = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    except (TypeError, ValueError, OverflowError):
        return ""
    if not handle:
        return ""
    try:
        buf = ctypes.create_unicode_buffer(1024)
        size = wintypes.DWORD(len(buf))
        if k32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
            return buf.value
        return ""
    finally:
        k32.CloseHandle(handle)


def _process_machine(pid):
    """'x64', 'ARM64', 'x86', ... for a running process, or None if unknown.

    Read from the image's PE header: on ARM64 Windows, IsWow64Process2
    reports x64 processes as native, so it cannot tell them apart.
    """
    path = _image_path_for_pid(pid)
    if not path:
        return None
    try:
        with open(path, "rb") as f:
            head = f.read(4096)
        off = struct.unpack_from("<I", head, 0x3C)[0]
        machine = struct.unpack_from("<H", head, off + 4)[0]
    except (OSError, struct.error):
        return None
    return {0x8664: "x64", 0xAA64: "ARM64", 0x14C: "x86", 0xA641: "ARM64EC", 0x1C4: "ARM"}.get(machine)


def _running_process_names():
    """PID -> image name for every running process (tasklist)."""
    names = {}
    try:
        proc = _run_cmd(["tasklist", "/fo", "csv", "/nh"],
                              timeout=30)
        import csv as _csv
        for row in _csv.reader((proc.stdout or "").splitlines()):
            if len(row) >= 2:
                try:
                    names[int(row[1])] = row[0]
                except ValueError:
                    continue
    except Exception:
        pass
    return names


# --- System-wide memory sweep (background job) ------------------------
#
# Scans every accessible process. On a clean box this is also the most
# complete way to capture the host baseline in one go.

_sweep_lock = threading.Lock()
_sweep_state = {"running": False}

# The chamber's own security tooling keeps detection rules in memory (rule
# strings such as "sekurlsa::logonpasswords" are exactly what the signature
# scanner looks for), so it matches its own signatures. Those processes are
# reported as excluded rather than scored.
HOST_TOOL_IMAGES = {
    "fibratus.exe", "rustinel.exe", "msmpeng.exe", "mssense.exe", "nissrv.exe",
    "aether.exe", "pd64.exe", "pd32.exe", "sysmon64.exe", "sysmon64a.exe",
    "sysmon.exe", "hunt-sleeping-beacons.exe", "beaconeye.exe",
}


def _is_host_tool(pid, image):
    if pid == os.getpid():
        return True  # this web UI: it loads the signature rules itself
    return (image or "").lower() in HOST_TOOL_IMAGES


def _sweep_entry(per_pid, pid, image):
    """Per-process accumulator; resolves the image path once per PID."""
    entry = per_pid.get(pid)
    if entry is None:
        entry = per_pid[pid] = {"process": image, "findings": [],
                                "identity": _image_path_for_pid(pid) or image}
    return entry


def _sweep_syscalls(names, per_pid, errors, stats):
    """The syscall scan of every process in `names` (pid -> image) that has a baseline and can be opened; the
    others are counted. The findings go into `per_pid` like those of the other tools."""
    scanned = skipped = 0
    allowlist, build = _get_hook_allowlist(), _current_os_build()
    baselines = {}
    for pid, image in sorted(names.items()):
        view = _syscall_view_for_pid(pid)
        if view not in SYSCALL_BASELINE_VIEWS:
            skipped += 1
            continue
        if view not in baselines:
            baselines[view], why = _syscall_baseline_for(view, extract=False)
            if baselines[view] is None:
                errors.append(f"Syscall sweep of the {view} processes: {why}")
        baseline = baselines[view]
        if baseline is None:
            skipped += 1
            continue
        try:
            measured = _syscall_read_process(
                pid, view, build,
                lambda reader: syscall_scan.measure(baseline, reader, view, build, ("ntdll.dll",), allowlist))
        except Exception:
            skipped += 1
            continue
        # a process none of whose stubs could be read was not scanned, whatever else the sweep says of it
        if not _syscall_stubs_measured(measured.get("counts")):
            skipped += 1
            continue
        scanned += 1
        entry = _sweep_entry(per_pid, pid, image)
        entry["findings"] += memory_evidence.collect({"syscall_scan": measured}, process=entry["identity"])
    stats["syscall_processes"] = scanned
    stats["syscall_skipped"] = skipped


def _run_sweep(use_aether, use_processdump, capture_baseline, use_syscalls=False):
    started = time.time()
    names = _running_process_names()
    per_pid, errors, stats = {}, [], {}

    if use_aether and os.path.isfile(AETHER_EXE):
        args = [AETHER_EXE, "--scan-all", "--json"]
        if os.path.isdir(AETHER_RULES_DIR):
            args += ["--rules", AETHER_RULES_DIR]
        try:
            proc = _run_cmd(args, timeout=1200,
                                  cwd=os.path.dirname(AETHER_EXE))
            reports = _parse_json_stream(proc.stdout or "")
            stats["aether_processes"] = len(reports)
            for rep in reports:
                pid = rep.get("pid")
                if pid is None:
                    continue
                image = names.get(int(pid), "")
                entry = _sweep_entry(per_pid, int(pid), image)
                entry["findings"] += memory_evidence.from_aether(rep, process=entry["identity"])
                per_pid[int(pid)]["regions_scanned"] = rep.get("regions_scanned", 0)
        except subprocess.TimeoutExpired:
            errors.append("Aether sweep timed out (1200s)")
        except Exception as e:
            errors.append(f"Aether sweep failed: {e}")

    if use_processdump and os.path.isfile(PROCESSDUMP_EXE):
        result, error = _run_process_dump(dump_system=True, timeout=1800)
        if error:
            errors.append(f"Process Dump sweep failed: {error}")
        else:
            stats["dumps"] = result["dump_count"]
            stats["dump_dir"] = result["output_dir"]
            by_pid = {}
            for d in result["dumps"]:
                if d.get("pid") is not None:
                    by_pid.setdefault(d["pid"], []).append(d)
            for pid, dumps in by_pid.items():
                image = names.get(pid, "")
                entry = _sweep_entry(per_pid, pid, image)
                entry["findings"] += memory_evidence.from_process_dump(
                    {"dumps": dumps}, process=entry["identity"])

    if use_syscalls and _syscall_baseline_present():
        _sweep_syscalls(names, per_pid, errors, stats)

    captured = 0
    pipe_captured = None
    if capture_baseline:
        pipe_captured = 0
        if _is_sysmon_running():
            since = datetime.datetime.fromtimestamp(time.time() - 1800).astimezone().isoformat()
            try:
                raw = _read_sysmon_events(event_ids=[17, 18], since=since, max_events=5000)
            except Exception as e:
                raw = [{"error": str(e)}]
            pipe_errors = [e for e in raw if isinstance(e, dict) and "error" in e]
            pipe_events = [e for e in raw if isinstance(e, dict) and "error" not in e]
            if pipe_errors and not pipe_events:
                errors.append(f"Pipe baseline failed: {pipe_errors[0]['error']}")
            pipe_captured = _memory_baseline.add(
                pipe_analysis.baseline_findings(pipe_events, self_pid=os.getpid()))
    processes, excluded = [], []
    for pid, entry in per_pid.items():
        if _is_host_tool(pid, entry["process"]):
            excluded.append({"pid": pid, "process": entry["process"] or "(this web UI)"})
            continue
        if capture_baseline:
            captured += _memory_baseline.add(entry["findings"])
            continue
        ev = memory_evidence.score(entry["findings"], baseline=_memory_baseline)
        if not ev["findings"] and not ev["suppressed_count"]:
            continue
        processes.append({
            "pid": pid,
            "process": entry["process"],
            "label": ev["label"],
            "score": ev["score"],
            "suppressed": ev["suppressed_count"],
            "regions_scanned": entry.get("regions_scanned"),
            "reasons": ev["reasons"][:4],
            "findings": [
                {k: f.get(k) for k in ("kind", "label", "source", "score",
                                       "confidence", "detail", "evidence")}
                for f in ev["findings"][:8]
            ],
        })
    processes.sort(key=lambda p: (-p["score"], p["process"].lower()))

    return {
        "started": started,
        "finished": time.time(),
        "duration_s": round(time.time() - started, 1),
        "mode": "baseline" if capture_baseline else "scan",
        "processes_seen": len(per_pid),
        "flagged": sum(1 for p in processes if p["label"] != "CLEAN"),
        "processes": processes[:200],
        # Security tools match their own detection rules; listed, not scored.
        "excluded_host_tools": sorted(excluded, key=lambda e: e["process"].lower()),
        "baseline_keys_added": captured if capture_baseline else None,
        "pipe_keys_added": pipe_captured,
        "baseline": _memory_baseline.stats(),
        "stats": stats,
        "errors": errors,
    }


@app.route("/api/memory/sweep", methods=["POST"])
def api_memory_sweep_start():
    """Start a background sweep of every process.

    Body: {"aether": true, "processdump": false, "syscalls": false, "baseline": false}
    With "baseline": true the findings are recorded as the host baseline
    instead of being scored - run that on a clean box. The syscall scan is
    opt-in: a body without "syscalls" leaves it out, so neither SWEEP nor a
    recorded baseline changes until a clean VM is known to sweep clean.
    """
    data = request.get_json(force=True) if request.is_json else request.form
    truthy = lambda v, d: d if v is None else str(v).lower() in ("1", "true", "yes")
    use_aether = truthy(data.get("aether"), True)
    use_pd = truthy(data.get("processdump"), False)
    use_syscalls = truthy(data.get("syscalls"), False)
    capture_baseline = truthy(data.get("baseline"), False)

    if (not (use_aether and os.path.isfile(AETHER_EXE)) and not (use_pd and os.path.isfile(PROCESSDUMP_EXE))
            and not (use_syscalls and _syscall_baseline_present())):
        return jsonify({"error": "No selected sweep tool is installed"}), 400

    with _sweep_lock:
        if _sweep_state.get("running"):
            return jsonify({"error": "A sweep is already running",
                            "started": _sweep_state.get("started")}), 409
        _sweep_state.clear()
        _sweep_state.update({
            "running": True, "started": time.time(),
            "options": {"aether": use_aether, "processdump": use_pd, "syscalls": use_syscalls,
                        "baseline": capture_baseline},
        })

    def _job():
        try:
            result = _run_sweep(use_aether, use_pd, capture_baseline, use_syscalls)
            with _sweep_lock:
                _sweep_state.update({"running": False, "result": result})
        except Exception as e:
            with _sweep_lock:
                _sweep_state.update({"running": False, "error": str(e)})

    threading.Thread(target=_job, daemon=True).start()
    return jsonify({"started": True, "options": _sweep_state["options"]})


@app.route("/api/memory/sweep", methods=["GET"])
def api_memory_sweep_status():
    """Progress or result of the last sweep."""
    with _sweep_lock:
        state = dict(_sweep_state)
    if state.get("running"):
        state["elapsed_s"] = round(time.time() - state.get("started", time.time()), 1)
    return jsonify(state)


# --- Process Dump clean-hash database ---------------------------------
#
# Provisioning only runs "-db genquick" (running processes). The full "-db gen"
# also hashes every PE under WINDIR and Program Files, so modules that simply
# were not loaded during provisioning stop showing up in dumps. It takes tens of
# minutes, hence a background job. Only run it while the box is clean.

_pd_db_lock = threading.Lock()
_pd_db_state = {"running": False}


def _pd_db_counts():
    """Hash counts per database file, parsed from the files themselves."""
    root = os.path.dirname(PROCESSDUMP_EXE)
    out = {}
    for name in ("clean.hashes", "entrypoints.hashes", "shortentrypoints.hashes"):
        path = os.path.join(root, name)
        out[name] = os.path.getsize(path) if os.path.isfile(path) else None
    return out


@app.route("/api/processdump/baseline", methods=["GET"])
def api_pd_baseline_status():
    with _pd_db_lock:
        state = dict(_pd_db_state)
    if state.get("running"):
        state["elapsed_s"] = round(time.time() - state.get("started", time.time()), 1)
    state["files"] = _pd_db_counts()
    return jsonify(state)


@app.route("/api/processdump/baseline", methods=["POST"])
def api_pd_baseline_build():
    """Extend the clean-hash database. Body: {"mode": "gen" | "genquick"}."""
    data = request.get_json(force=True) if request.is_json else request.form
    mode = (data.get("mode") or "gen").lower()
    if mode not in ("gen", "genquick"):
        return jsonify({"error": "mode must be gen or genquick"}), 400
    if not os.path.isfile(PROCESSDUMP_EXE):
        return jsonify({"error": "Process Dump not installed"}), 500

    with _pd_db_lock:
        if _pd_db_state.get("running"):
            return jsonify({"error": "Database generation already running"}), 409
        _pd_db_state.clear()
        _pd_db_state.update({"running": True, "mode": mode, "started": time.time(),
                             "files_before": _pd_db_counts()})

    def _job():
        root = os.path.dirname(PROCESSDUMP_EXE)
        try:
            proc = _run_cmd([PROCESSDUMP_EXE, "-db", mode, "-nh"],
                                  timeout=7200, cwd=root)
            out = (proc.stdout or "") + (proc.stderr or "")
            # Process Dump reports the resulting total on its last summary line.
            total = None
            for line in out.splitlines():
                if "clean hash database now has" in line:
                    digits = "".join(c for c in line.split("has", 1)[1] if c.isdigit())
                    total = int(digits) if digits else None
            with _pd_db_lock:
                _pd_db_state.update({
                    "running": False, "finished": time.time(),
                    "exit_code": proc.returncode, "clean_hashes": total,
                    "output_tail": out.strip()[-3000:],
                })
        except subprocess.TimeoutExpired:
            with _pd_db_lock:
                _pd_db_state.update({"running": False, "error": "timed out after 2h"})
        except Exception as e:
            with _pd_db_lock:
                _pd_db_state.update({"running": False, "error": str(e)})

    threading.Thread(target=_job, daemon=True).start()
    return jsonify({"started": True, "mode": mode})


@app.route("/api/memory/baseline", methods=["GET"])
def api_memory_baseline():
    """Report what the host baseline currently suppresses."""
    stats = _memory_baseline.stats()
    stats["path"] = MEMORY_BASELINE_FILE
    return jsonify(stats)


@app.route("/api/memory/baseline/capture", methods=["POST"])
def api_memory_baseline_capture():
    """Scan processes and record their findings as benign for this host.

    Run this while the box is clean. Everything seen now stops counting as
    evidence later, which is what removes the standing noise (explorer.exe's
    heap API tables, framework string matches) from every later verdict.
    """
    data = request.get_json(force=True) if request.is_json else request.form
    pids = data.get("pids") or []
    names = data.get("names") or []
    samples = data.get("samples") or 2

    if isinstance(pids, str):
        pids = [p.strip() for p in pids.split(",") if p.strip()]
    if isinstance(names, str):
        names = [n.strip() for n in names.split(",") if n.strip()]

    # Default to the processes that generate the standing noise.
    if not pids and not names:
        names = ["explorer.exe", "svchost.exe", "RuntimeBroker.exe", "msedge.exe"]

    targets = []
    for pid in pids:
        try:
            targets.append((int(pid), _image_name_for_pid(pid)))
        except (TypeError, ValueError):
            continue
    for name in names:
        try:
            proc = _run_cmd(
                ["tasklist", "/fi", f"IMAGENAME eq {name}", "/fo", "csv", "/nh"],
                timeout=20,
            )
            import csv as _csv
            for row in _csv.reader((proc.stdout or "").splitlines()):
                if len(row) >= 2 and not row[0].startswith("INFO"):
                    try:
                        targets.append((int(row[1]), row[0]))
                    except ValueError:
                        continue
        except Exception:
            continue

    if not targets:
        return jsonify({"error": "No matching running processes"}), 404

    # Cap the work: a baseline sweep is interactive, not a batch job.
    targets = targets[:12]

    captured, scanned, failures = 0, [], []
    for pid, image in targets:
        result, error = _run_aether(
            pid=pid, samples=samples, interval=2, process_name=image, timeout=180
        )
        if error:
            failures.append({"pid": pid, "process": image, "error": error})
            continue
        findings = result.get("evidence_findings") or []
        added = _memory_baseline.add(findings)
        captured += added
        scanned.append({
            "pid": pid, "process": image,
            "findings": len(findings), "new_keys": added,
        })

    stats = _memory_baseline.stats()
    return jsonify({
        "captured": captured,
        "scanned": scanned,
        "failures": failures,
        "samples_per_process": samples,
        "baseline": stats,
    })


@app.route("/api/memory/baseline", methods=["DELETE"])
def api_memory_baseline_clear():
    """Forget the host baseline (every finding counts as evidence again)."""
    _memory_baseline.clear()
    return jsonify({"ok": True, "baseline": _memory_baseline.stats()})


# --- Network analysis: pcap import, stored reports, baseline ---------------
#
# A capture is only ever read by net_analyze (which parses bytes, never opens or
# runs anything in them). The upload is stored under a name the server makes up,
# so nothing of the client's file name reaches a path.

NET_UPLOADS_KEEP = 20
NET_UPLOAD_MAX = 256 * 1024 * 1024
_NET_FORM_ALLOWANCE = 1024 * 1024    # the other form fields and the multipart framing
_NET_REPORT_ID = re.compile(r"[0-9a-f]{32}")
_NET_SAMPLE_SHA256 = re.compile(r"[0-9a-f]{64}")
_NET_MODES = ("online", "isolated")
_NET_PROCESS_MAX = 260
_net_sample_lock = threading.Lock()
_net_sequence = itertools.count()


def _net_rules_candidates():
    """Where the default network rules may be: the deployed copy next to the app first,
    then the repository, then the Vagrant share. (The parent of the app directory is
    C:\\ on the VM and must not shadow the deployed copy.)"""
    app_dir = os.path.dirname(os.path.abspath(__file__))
    return [os.path.join(base, "rules", "network", "default.yaml")
            for base in (app_dir, os.path.dirname(app_dir), r"C:\vagrant")]


def _net_rules_file():
    """The default network rules file. When none exists the first candidate is returned,
    and net_analyze lists the unreadable file in the report's `errors`."""
    candidates = _net_rules_candidates()
    for path in candidates:
        if os.path.isfile(path):
            return path
    return candidates[0]


def _net_upload_dir():
    return os.path.join(tempfile.gettempdir(), "net_uploads")


def _save_net_upload(file, report_id):
    """Store an uploaded capture as <report id>.pcap, at most NET_UPLOAD_MAX bytes.

    Returns the path, or None when the upload is larger than that (nothing stays).
    Older uploads are pruned like those of _save_scan_upload.
    """
    base = _net_upload_dir()
    os.makedirs(base, exist_ok=True)
    try:
        old = sorted((os.path.join(base, n) for n in os.listdir(base)),
                     key=os.path.getmtime, reverse=True)
        for path in [p for p in old if os.path.isfile(p)][NET_UPLOADS_KEEP:]:
            try:
                os.remove(path)
            except OSError:
                pass
    except OSError:
        pass
    path = os.path.join(base, report_id + ".pcap")
    size = 0
    try:
        with open(path, "wb") as out:
            while True:
                chunk = file.stream.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > NET_UPLOAD_MAX:
                    raise OverflowError
                out.write(chunk)
    except OverflowError:
        os.remove(path)
        return None
    return path


def _net_mode(data):
    mode = (data.get("mode") or "online").strip().lower()
    return mode if mode in _NET_MODES else None


def _net_too_large():
    return jsonify({"error": "the capture is larger than %d MB"
                    % (NET_UPLOAD_MAX // (1024 * 1024))}), 413


def _net_analyze_upload(baseline, with_sample=False):
    """Analyze the uploaded capture of this request against `baseline` (or None).

    Returns (report, error response). The response is a ready (json, status)
    when the request is wrong; the report comes from net_analyze unchanged (it is
    already masked and JSON-safe) with `id` and `filename` added. With
    `with_sample` the optional form field `sha256` (the detonated sample the
    capture belongs to) is checked before anything is stored and kept as
    `sample_sha256` (lower case, or None).

    Without net_analyze (its packages missing, see NET_ANALYZE_ERROR) the
    error is a 503 that names the fix.

    The size is settled before the body is parsed: reading request.form parses
    (and spools) the whole multipart body, so a Content-Length over the limit is
    refused first, and a body without one (chunked) is bounded by the request's
    max_content_length, which Werkzeug enforces while it reads.
    """
    if net_analyze is None:
        return None, (jsonify({"error": NET_ANALYZE_ERROR}), 503)
    limit = NET_UPLOAD_MAX + _NET_FORM_ALLOWANCE
    if (request.content_length or 0) > limit:
        return None, _net_too_large()
    request.max_content_length = limit
    try:
        data = request.form
        upload = request.files.get("file")
    except RequestEntityTooLarge:
        return None, _net_too_large()
    if upload is None:
        return None, (jsonify({"error": "no pcap file uploaded (field 'file')"}), 400)
    mode = _net_mode(data)
    if mode is None:
        return None, (jsonify({"error": "mode must be one of %s"
                               % ", ".join(_NET_MODES)}), 400)
    sample = None
    if with_sample:
        sample = (data.get("sha256") or "").strip().lower() or None
        if sample is not None and not _NET_SAMPLE_SHA256.fullmatch(sample):
            return None, (jsonify({"error": "sha256 must be the 64 hex digits of the sample's SHA256"}), 400)
    process = (data.get("process") or "")[:_NET_PROCESS_MAX]
    report_id = uuid.uuid4().hex
    path = _save_net_upload(upload, report_id)
    if path is None:
        return None, _net_too_large()
    # masked before secure_filename drops the '=' that the mask looks for
    filename = secure_filename(net_analyze.mask_report(upload.filename or "")) or "capture.pcap"
    try:
        report = net_analyze.analyze_pcap(path, rules=_net_rules_file(), baseline=baseline,
                                          process=process, mode=mode)
    except Exception as e:
        return None, (jsonify({"error": "the capture could not be analyzed (%s)"
                               % type(e).__name__}), 500)
    if not report.get("format"):
        try:
            os.remove(path)
        except OSError:
            pass
        # the note is "<what is wrong>; <the capture holds nothing>": the first part is the reason
        reason = (report.get("note") or "").split(";")[0].strip()
        if not reason.lower().startswith("not a pcap"):
            reason = "not a pcap or pcapng file (%s)" % reason if reason else \
                "not a pcap or pcapng file"
        return None, (jsonify({"error": reason}), 400)
    report["id"] = report_id
    report["filename"] = filename
    if with_sample:
        report["sample_sha256"] = sample
    return report, None


def _net_summary(report):
    """What the reports list shows of a report: counts and the verdict, not the events."""
    findings = report.get("evidence_findings") or []
    verdict, score = None, None
    try:
        scored = memory_evidence.score(findings)
        verdict, score = scored.get("label"), scored.get("score")
    except Exception:
        pass
    return {
        "events": len(report.get("events") or []),
        "event_summary": report.get("event_summary") or {},
        "rule_hits": len(report.get("rule_hits") or []),
        "findings": len(findings),
        "iocs": len(report.get("iocs") or []),
        "files": len(report.get("files") or []),
        "suppressed_count": report.get("suppressed_count", 0),
        "observed": bool(report.get("observed")),
        "truncated": bool(report.get("truncated")),
        "errors": len(report.get("errors") or []),
        "verdict": verdict,
        "score": score,
        # what the analysis could not read: the verdict of a cut capture is a lower bound
        "incomplete": memory_evidence.network_incomplete(report),
    }


@app.route("/api/network/import", methods=["POST"])
def api_network_import():
    """Analyze an uploaded pcap and keep the report.
    Params: `file`, `mode` (online|isolated), `process`, `sha256` (optional: the detonated sample)"""
    report, error = _net_analyze_upload(_net_baseline, with_sample=True)
    if error:
        return error
    return jsonify(_net_store_report(report))


def _net_store_report(report):
    """Keep a network report as an import keeps it: the report, its summary for the list and, when it belongs to a
    sample, the sample's index of reports. ``report`` carries ``id``, ``filename`` and ``sample_sha256`` (None for
    none); it gets its ``timestamp`` here and is returned. A fake-internet session stores its report through this too,
    so that a session's report is listed, fetched and polled exactly as an imported one."""
    report["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    summary = {"id": report["id"], "filename": report["filename"],
               "timestamp": report["timestamp"], "mode": report.get("mode"),
               "sample_sha256": report["sample_sha256"],
               "seq": next(_net_sequence), "summary": _net_summary(report)}
    _net_reports.put("netreport", report, sha256=report["id"])
    _net_reports.put("netsummary", summary, sha256=report["id"])
    # after the report: a poll that finds the index finds the report too
    if report["sample_sha256"]:
        with _net_sample_lock:
            ids = _net_sample_ids(_net_reports.lookup("netsample", sha256=report["sample_sha256"]))
            ids = [report["id"]] + [i for i in ids if i != report["id"]]
            _net_reports.put("netsample", {"ids": ids[:NET_REPORTS_KEEP]},
                             sha256=report["sample_sha256"])
    return report


def _net_sample_ids(entry):
    """The report ids of a "netsample_<sha256>" entry, newest first (an entry of the
    first version held one `id`); anything that is no report id is dropped."""
    if not isinstance(entry, dict):
        return []
    ids = entry.get("ids") if isinstance(entry.get("ids"), list) else [entry.get("id")]
    return [i for i in ids if isinstance(i, str) and _NET_REPORT_ID.fullmatch(i)]


def _net_report_for_sample(sha256):
    """The network report of this sample that `/api/detonation/results` carries, as stored, or None.

    The newest one still stored that is **not** a recording's wins, and a recording's is returned only when it is
    the only one there (Ruling 17). A recording of the adapter leaves one report per submission's window with that
    sample's hash on it, and unstopped it would push the report of a fake-internet session of the same sample out
    of `results["network"]` and out of the verdict `memory_evidence.score` builds from it - with the attribution,
    the blocked attempts and the session's own `incomplete` reasons, which are only there. Keeping a recording's
    report out of the sample's index instead would say something false: `results["network"]` is set only when this
    answers, so a sample detonated without a session would then show no network panel at all while its window's
    pcap and its report exist, and an imported capture of the very same window would show one. A recording's
    report is told from a session's by `report["recording"]`, which only `net_record` writes, and never by `mode`,
    which is "online" for a recording and for a plain import alike. That a recording's report is the thin kind is
    carried by the report itself: `recording.incomplete` reaches the verdict through
    `memory_evidence.network_incomplete`.

    /api/detonation/results is polled every 5 s: "netsample_<sha256>" lists the sample's report ids newest first,
    so this is a key lookup and a membership test per id (an evicted newest report falls back to the next), never
    a scan over the reports.
    """
    sample = (sha256 or "").strip().lower()
    if not _NET_SAMPLE_SHA256.fullmatch(sample):
        return None
    recorded = None
    for report_id in _net_sample_ids(_net_reports.lookup("netsample", sha256=sample)):
        if _net_reports.has("netreport_" + report_id):
            report = _net_reports.lookup("netreport", sha256=report_id)
            if report is None:
                continue
            if isinstance(report.get("recording"), dict):
                if recorded is None:
                    recorded = report
                continue
            return report
    return recorded


def _net_poll_copy(report):
    """What the detonation results carry of a report: everything but its events
    (and the behaviour events among them), with their number. The results are
    polled every 5 s; whoever needs the events fetches them once from
    /api/network/report."""
    copy = {k: v for k, v in report.items() if k not in ("events", "behavior")}
    copy["event_count"] = len(report.get("events") or [])
    return copy


@app.route("/api/network/report", methods=["GET"])
def api_network_report():
    """A stored network report. Params: `id`"""
    report_id = request.args.get("id", "")
    if not _NET_REPORT_ID.fullmatch(report_id):
        return jsonify({"error": "invalid report id"}), 400
    report = _net_reports.lookup("netreport", sha256=report_id)
    if report is None:
        return jsonify({"error": "no such report"}), 404
    return jsonify(report)


@app.route("/api/network/reports", methods=["GET"])
def api_network_reports():
    """Stored network reports, newest first: id, filename, timestamp, mode and a summary"""
    rows = []
    for key in _net_reports.keys("netsummary_"):
        report_id = key[len("netsummary_"):]
        summary = _net_reports.lookup("netsummary", sha256=report_id)
        if summary is not None and _net_reports.has("netreport_" + report_id):
            rows.append(summary)
    rows.sort(key=lambda r: (r.get("timestamp", ""), r.get("seq", 0)), reverse=True)
    for r in rows:
        r.pop("seq", None)
    return jsonify({"reports": rows})


@app.route("/api/network/baseline", methods=["GET"])
def api_network_baseline():
    """What the network baseline of this VM holds"""
    stats = _net_baseline.stats()
    stats["count"] = _net_baseline.count
    return jsonify(stats)


@app.route("/api/network/baseline/capture", methods=["POST"])
def api_network_baseline_capture():
    """Record what a capture of the clean VM holds as the network baseline. Params: `file`, or `report`: the id of a
    stored session's report, whose artifacts folder's capture.pcap is learned (G12)"""
    if request.is_json:
        data = request.get_json(silent=True)
        report_id = (data.get("report") if isinstance(data, dict) else None) or request.args.get("report")
    else:
        # the form is read under the upload's limit, as _net_analyze_upload reads it
        limit = NET_UPLOAD_MAX + _NET_FORM_ALLOWANCE
        if (request.content_length or 0) > limit:
            return _net_too_large()
        request.max_content_length = limit
        try:
            report_id = request.args.get("report") or request.form.get("report")
        except RequestEntityTooLarge:
            return _net_too_large()
    # the capture is analyzed without the baseline: all of it is learned
    if report_id:
        report, error = _net_analyze_session_capture(report_id)
    else:
        report, error = _net_analyze_upload(None)
    if error:
        return error
    events = report.get("events") or []
    before = _net_baseline.count
    skipped = {}
    added = _net_baseline.add(events, skipped=skipped)
    learned = []
    seen = set()
    for e in events:
        if not isinstance(e, dict) or net_baseline.fake_internet_event(e):
            continue
        item = (e.get("type"), e.get("dest"), e.get("port"))
        if item not in seen and len(learned) < 200:
            seen.add(item)
            learned.append({"type": item[0], "dest": item[1], "port": item[2]})
    return jsonify(net_analyze.mask_report({
        "added": added, "count": _net_baseline.count, "previous_count": before,
        "events_seen": len(events), "learned": learned, "baseline": _net_baseline.stats(),
        "skipped_fake_internet": skipped.get("events", 0) + len(skipped.get("resolvers") or ()),
        "truncated": bool(report.get("truncated")), "errors": report.get("errors") or [],
        "note": report.get("note") or "", "report": report_id or None}))


def _net_analyze_session_capture(report_id):
    """The analysis, without the baseline, of the capture.pcap a stored session's report has in its artifacts folder:
    a clean isolated session (no sample) becomes the baseline of the VM (G12, Ruling 182). Returns (report, error
    response): 400 for an id that is none, a file uploaded as well, a report that is no session's or a folder outside
    the artifact root; 404 for a report or capture.pcap no longer kept; 409 for a session that ran a sample (its
    traffic would be learned as the clean VM's): one with a sha256 or a process, in the report or its session, or
    with members in its tree."""
    if net_analyze is None or net_runner is None:
        return None, (jsonify({"error": NET_ANALYZE_ERROR or NET_SESSION_ERROR}), 503)
    if not isinstance(report_id, str) or not _NET_REPORT_ID.fullmatch(report_id):
        return None, (jsonify({"error": "invalid report id"}), 400)
    if request.files:
        return None, (jsonify({"error": "give either a file or a report, not both"}), 400)
    stored = _net_reports.lookup("netreport", sha256=report_id)
    if stored is None:
        return None, (jsonify({"error": "no such report"}), 404)
    session = stored.get("session") if isinstance(stored.get("session"), dict) else None
    folder = str((session or {}).get("dir") or "")
    if not folder:
        return None, (jsonify({"error": "the report is not a fake-internet session's: it has no artifacts folder"}),
                      400)
    traffic = session.get("traffic") if isinstance(session.get("traffic"), dict) else {}
    tree = traffic.get("tree") if isinstance(traffic.get("tree"), dict) else {}
    ran = (stored.get("sample_sha256") or stored.get("process") or session.get("sha256") or session.get("process")
           or ("%d process(es) of its tree" % len(tree["members"]) if tree.get("members") else None))
    if ran:
        return None, (jsonify({"error": "the session ran a sample (%s): only a session without one can be the "
                                        "baseline" % ran}), 409)
    root = _net_runner.artifact_root if _net_runner is not None else net_runner.ARTIFACT_ROOT
    name = os.path.basename(folder.rstrip("\\/"))
    if not net_runner._FOLDER.fullmatch(name) or \
            os.path.normcase(os.path.abspath(os.path.dirname(folder.rstrip("\\/")))) != \
            os.path.normcase(os.path.abspath(root)):
        return None, (jsonify({"error": "the report's folder is not a session folder in the artifact root (%s)"
                                        % root}), 400)
    path = os.path.join(root, name, "capture.pcap")
    if not os.path.isfile(path):
        return None, (jsonify({"error": "the session's capture.pcap is no longer kept (%s)" % path}), 404)
    try:
        report = net_analyze.analyze_pcap(path, rules=_net_rules_file(), baseline=None,
                                          process=stored.get("process") or "", mode=net_runner.ANALYSIS_MODE)
    except Exception as e:
        return None, (jsonify({"error": "the capture could not be analyzed (%s)" % type(e).__name__}), 500)
    if not report.get("format"):
        return None, (jsonify({"error": "the session's capture.pcap is not a readable pcap (%s)"
                                        % (report.get("note") or "")}), 400)
    return report, None


# --- Network analysis: the session of the fake internet ---------------------------------------------------
#
# One session runs at a time on this machine, so the routes keep ONE SessionRunner at module level, made at the
# first request (importing this module needs no Windows: the runner reaches the machine only when a session starts).
# A test replaces `_net_runner` with a runner of its own.
#
# The start and the stop run in the background (Ruling 187): a request that is open while the isolation rule is written
# or the adapter is switched never gets its answer (measured on the VM: POST, DELETE and /api/submit all timed out,
# though the guest had finished). So POST and DELETE claim the phase, answer 202 at once and with `Connection: close`,
# and the work starts once the answer has gone out (`call_on_close`, at most `_NET_ANSWER_WAIT_S` later); the client
# follows GET. An isolated /api/submit does the same, its result in GET's `submission`.

_NET_SESSION_MODES = ("isolated", "isolated+passthrough")
_NET_PASSTHROUGH_MAX = 100          # names on the allowlist
_NET_PASSTHROUGH_NAME_MAX = 255     # a DNS name, or an address with a port
_NET_NO_SESSION = "no network session is running"
_NET_ANSWER_WAIT_S = 2.0            # the longest the background work waits for its 202 to have been sent
_net_jobs = []                      # the background threads of the session routes and of isolated submissions
_net_jobs_lock = threading.Lock()
_net_submission = None              # the isolated submission under way, or the last one (GET's `submission`)
_net_submission_lock = threading.Lock()
_net_runner = None
_net_runner_lock = threading.Lock()
_net_recovery_pending = False       # the web UI's recovery is started and has not claimed its phase yet


def _net_own_hosts():
    """The names TDC itself contacts (``net_session.hosts_of`` of ``tool_updates``' URLs): an event to one of them
    without a process is set aside as housekeeping and counted for no sample. One list for the two callers that
    need it, the session's runner and the recorder of the adapter, because what TDC contacts is the same for both
    and two lists that drifted apart would set aside different traffic in two reports of the same wire."""
    return net_runner.net_session.hosts_of(tool_updates.GITHUB_API, tool_updates.SYSMON_BINARY_URL,
                                           tool_updates.SYSMON_CONFIG_URL)


def _net_new_runner():
    return net_runner.SessionRunner(store=lambda report: _net_store_report(_net_with_firewall(report)),
                                    rules=_net_rules_file(), baseline=_net_baseline,
                                    sysmon_reader=_net_sysmon_connections,
                                    tree_provider=_net_sample_tree,
                                    outbound_blocked=_net_outbound_blocked,
                                    own_hosts=_net_own_hosts())


# The FIREWALL tab beside a session (G17; Ruling 205 replaces Ruling 182's "noted, not refused"). Measured on the VM
# (29.11.): under ISOLATED a sample does not reach the fake servers on the guest's own 198.18 addresses (only loopback
# works), and the stop gives the adapter back to DHCP while DHCP is blocked, so the VM fell to 169.254 and off the
# network. So a session does not start while the tab holds ISOLATED or CUT (any stage but open), and the tab's isolate
# press is refused while a session is starting, running, stopping or recovering; leaving isolation always works. Both
# checks run under ``_net_fw_gate`` with what they guard (the claim, the press's mark), so the two never both pass.
# While a session is under way, a download from the fake internet's addresses is the session's own server answering:
# the tab neither asks about it nor blocks its loader, and the report names every one it skipped.
_NET_FAKE_INTERNET = _ipaddress.ip_network("198.18.0.0/15")
_NET_FW_SKIPPED_MAX = 200           # skipped ASK decisions a report lists; the rest are counted
_NET_FW_SEEN_MAX = 2000             # finding ids remembered as skipped, oldest forgotten first (a finding recurs for a
                                    # few sweeps only)
_NET_FW_WHAT = {"isolated": ("ISOLATED", "the default outbound action Block on every profile"),
                "cut": ("CUT", "the catch-all outbound Block rule %s")}
_NET_FW_NOTE = ("the FIREWALL tab's %s was on %s (%s): measured on the VM, the sample cannot reach the fake internet's "
                "servers on this machine's own 198.18 addresses under it (only loopback), and giving the adapter back "
                "to DHCP may fail while outbound is blocked")
_NET_FW_MEASURED = ("Measured on the VM: under it the sample cannot reach the fake internet's servers on this machine's own "
                    "198.18 addresses (only loopback), and the session's stop gives the adapter back to DHCP while DHCP "
                    "is blocked, which left the VM on 169.254 without network")
_NET_FW_REFUSED = ("the FIREWALL tab holds %s (%s): a network session does not start under it. %s. Switch ISOLATED/CUT "
                   "off first (the FIREWALL tab's LEAVE ISOLATED), then start the session again; nothing was changed")
_NET_FW_UNREADABLE = ("%s could not be read: a network session does not start while it is not known whether outbound "
                      "is blocked. %s. Look at the FIREWALL tab (or Get-NetFirewallProfile and Get-NetFirewallRule "
                      "-Name TDC-FW-ISO-cut) and start again; nothing was changed")
_NET_FW_OUTSIDE = ("outbound is blocked by DefaultOutboundAction Block on %s, set outside TDC: a network session does not "
                   "start under it. %s. Switch it off first (Set-NetFirewallProfile -DefaultOutboundAction "
                   "NotConfigured, or the way it was set), then start again; nothing was changed")
_NET_FW_PRESS_REFUSED = ("%s: ISOLATED and CUT are refused until it has ended. %s. Stop the session in the NETWORK tab "
                         "(or wait for its end) and press again; leaving ISOLATED is always allowed. Nothing was changed")
_NET_OUTBOUND_REASON = "outbound was blocked during the session; the sample may not have reached the fake servers"
_net_fw_gate = threading.Lock()     # a session's firewall check and its claim, against the press's check and its mark
_NET_FW_PASSTHROUGH = "; the passthrough names could not get out while it was on"
_NET_FW_SKIP_NOTE = ("%d ASK decision(s) of the FIREWALL tab for the fake internet's addresses (198.18.0.0/15) were "
                     "skipped while the session ran and no loader was blocked for them, as the session's own server "
                     "answered them: %s")
_net_fw_lock = threading.Lock()
_net_fw = {"session": None, "mode": None, "at_start": None, "ask_skipped": [], "ask_skipped_more": 0,
           "seen": {}}


def _net_firewall_state():
    """What the FIREWALL tab holds closed now, from what it keeps in memory (no PowerShell): "cut" while its cut rule
    may stand or the cached rule list names it (a crash can leave one without a marker), "isolated" in ISOLATED's
    thorough stage (DefaultOutboundAction Block), None when neither or when it cannot be told."""
    try:
        if _fw_cut_may_stand() or _fw_cut_rule_listed():
            return "cut"
        return "isolated" if _fw_settings.isolated else None
    except Exception:               # noqa: BLE001 - a note of the report must never stop a session
        return None


def _net_firewall_note(state, when, mode):
    if state is None:
        return None
    word, what = _NET_FW_WHAT[state]
    if "%s" in what:
        what = what % firewall_rules.CUT_RULE
    return (_NET_FW_NOTE % (word, when, what)) + (_NET_FW_PASSTHROUGH if mode == "isolated+passthrough" else "")


def _net_firewall_refusal():
    """(state, text) of the 409 that refuses a session's start while the FIREWALL tab holds ISOLATED or CUT (Ruling
    205), else None. Call it under ``_net_fw_gate``."""
    state = _net_firewall_state()
    if state is None:
        return None
    word, what = _NET_FW_WHAT[state]
    if "%s" in what:
        what = what % firewall_rules.CUT_RULE
    if state == "cut" and _fw_settings.isolated:
        what += ", the stage %s%s" % (_fw_settings.stage, " while it converges" if _fw_converge_running else "")
    return state, _NET_FW_REFUSED % (word, what, _NET_FW_MEASURED)


def _net_isolate_refusal():
    """The text of the 409 that refuses the FIREWALL tab's isolate press while a network session is starting, running,
    stopping or recovering (Ruling 205), else None. Asks the runner only when one was made. Call it under
    ``_net_fw_gate``."""
    if _net_recovery_pending:
        return _NET_FW_PRESS_REFUSED % ("the web UI is about to recover what a network session of a killed web UI "
                                        "left (the recovery has not claimed its phase yet)", _NET_FW_MEASURED)
    runner = _net_runner
    if runner is None:
        return None
    status = runner.status()
    if not status.get("busy"):
        return None
    phase = status.get("phase")
    if phase == "recovering":
        who = ("the web UI is recovering what a network session of a killed web UI left (phase recovering), and gives "
               "the adapter back")
    else:
        who = "a network session is %s (%s, mode %s)" % (phase, status.get("id"), status.get("mode"))
    return _NET_FW_PRESS_REFUSED % (who, _NET_FW_MEASURED)


def _net_fw_reads_machine():
    """Whether the network code may read the Windows Firewall itself (Ruling 207): on Windows only, where it is."""
    return os.name == "nt"


def _net_read_outbound_blocking():
    """The profiles whose default outbound action in force is Block, read as the FIREWALL tab reads them (cached), on
    Windows only; None elsewhere or when unknown."""
    return _fw_outbound_blocking() if _net_fw_reads_machine() else None


def _net_cut_rule_read():
    """Whether the cut rule stands, for a check that must not fail open (Ruling 207): the cached rule list when it
    knows, else one ``Get`` now (a crash and a restart leave a rule without its marker, and an empty cache); None when
    it cannot be read. False off Windows."""
    listed = _fw_cut_rule_listed()
    if listed is not None:
        return listed
    if not _net_fw_reads_machine():
        return False
    try:
        return firewall_rules.cut_rule_present(_fw_runner)
    except Exception:               # noqa: BLE001 - unknown, never taken for "no cut"
        return None


def _net_machine_refusal():
    """(kind, text) of the 409 that refuses a start for what only a read of the firewall can tell (Ruling 207): a cut
    rule the cache does not know, read once; a default outbound action Block set outside TDC; either unreadable.
    None when open. Runs outside ``_net_fw_gate`` (PowerShell calls); the gate's in-memory check runs after it."""
    if not _net_fw_reads_machine():
        return None
    present = _net_cut_rule_read()
    if present is None:
        return "unknown", _NET_FW_UNREADABLE % ("the FIREWALL tab's cut rule %s" % firewall_rules.CUT_RULE,
                                                _NET_FW_MEASURED)
    if present:
        return "cut", _NET_FW_REFUSED % ("CUT", _NET_FW_WHAT["cut"][1] % firewall_rules.CUT_RULE, _NET_FW_MEASURED)
    blocking = _fw_outbound_blocking()
    if blocking is None:
        return "unknown", _NET_FW_UNREADABLE % ("the firewall profiles' default outbound action", _NET_FW_MEASURED)
    if blocking:
        return "outbound", _NET_FW_OUTSIDE % (", ".join(sorted(str(p) for p in blocking)), _NET_FW_MEASURED)
    return None


def _net_outbound_blocked():
    """What blocks outbound now, for the runner before it gives the adapter back to DHCP (Ruling 205 (3)): the
    FIREWALL tab's ISOLATED or CUT, or a default outbound action Block set otherwise; None when nothing does or it
    cannot be told. Only reads: the network code never changes the FIREWALL tab's state."""
    state = _net_firewall_state()
    if state is not None:
        word, what = _NET_FW_WHAT[state]
        return "the FIREWALL tab's %s, %s" % (word, what % firewall_rules.CUT_RULE if "%s" in what else what)
    if _net_fw_reads_machine():
        present = _net_cut_rule_read()
        if present is None:
            return ("the FIREWALL tab's cut rule %s could not be read, so outbound may be blocked"
                    % firewall_rules.CUT_RULE)
        if present:
            return "the FIREWALL tab's CUT, %s" % (_NET_FW_WHAT["cut"][1] % firewall_rules.CUT_RULE)
    try:
        blocking = _net_read_outbound_blocking()
    except Exception:               # noqa: BLE001 - a read for a warning must never stop the take-back
        return None
    if blocking:
        return "DefaultOutboundAction Block on %s" % ", ".join(sorted(str(p) for p in blocking))
    return None


def _net_outbound_blocked_now():
    """What blocks outbound by what the FIREWALL tab holds in memory or last read (no PowerShell): the tab's ISOLATED
    or CUT, or a default outbound action Block in the cached profile read; None when nothing or not known."""
    state = _net_firewall_state()
    if state is not None:
        word, what = _NET_FW_WHAT[state]
        return "the FIREWALL tab's %s, %s" % (word, what % firewall_rules.CUT_RULE if "%s" in what else what)
    try:
        cached = _fw_fresh_profiles()
    except Exception:               # noqa: BLE001 - a read for a report reason
        return None
    blocking = cached[3] if cached else None
    if blocking:
        return "DefaultOutboundAction Block on %s" % ", ".join(sorted(str(p) for p in blocking))
    return None


def _net_fw_watch(now):
    """Every sweep, while a network session is under way: outbound found blocked is told to the runner, whose report
    is then incomplete (Ruling 206). Reads memory only; the press is refused during a session, so this is a change
    made outside TDC."""
    runner = _net_runner
    if runner is None or not _net_session_under_way():
        return
    what = _net_outbound_blocked_now()
    if what:
        runner.note_outbound_blocked(what, at=now)


def _net_fw_record_start(status):
    """At a claimed start: what the FIREWALL tab holds closed, kept for the session's report."""
    mode = status.get("mode")
    state = _net_firewall_state()
    with _net_fw_lock:
        _net_fw.update(session=status.get("id"), mode=mode, ask_skipped=[], ask_skipped_more=0, seen={},
                       at_start={"state": state, "note": _net_firewall_note(state, "when the session started", mode)})


def _net_session_under_way():
    runner = _net_runner
    try:
        return bool(runner is not None and runner.under_way())
    except Exception:               # noqa: BLE001 - the sweep goes on as without a session
        return False


def _net_fake_address(address):
    try:
        return _ipaddress.ip_address(str(address)) in _NET_FAKE_INTERNET
    except ValueError:
        return False


def _net_fw_skip(finding, now):
    """An ASK decision the FIREWALL tab does not open (a download from the fake internet while a session runs): kept
    for the session's report and written to the log once per finding. One skipped after the report was stored (the
    session still ``stopping``) is in the log only."""
    with _net_fw_lock:
        seen = _net_fw["seen"]
        if finding.get("id") in seen:
            return
        seen[finding.get("id")] = now
        while len(seen) > _NET_FW_SEEN_MAX:
            del seen[next(iter(seen))]
        if len(_net_fw["ask_skipped"]) < _NET_FW_SKIPPED_MAX:
            _net_fw["ask_skipped"].append({k: finding.get(k) for k in ("url", "dst_ip", "dst_port", "pid", "image",
                                                                       "source", "observed_at")})
        else:
            _net_fw["ask_skipped_more"] += 1
    _fw_log_action("SKIP", "detector", 200, finding, outcome="skipped",
                   note="a download from the fake internet while a network session runs: not asked, not blocked")


def _net_with_firewall(report):
    """A session's report with ``session.firewall``: ``at_start`` and ``at_stop`` (``state`` "isolated", "cut" or
    None, and a ``note``), ``ask_skipped`` (the downloads the tab did not ask about) and ``ask_skipped_more``; the
    notes are added to the report's ``note``. Nothing of it is a reason the report is incomplete."""
    session = report.get("session") if isinstance(report, dict) else None
    if not isinstance(session, dict):
        return report
    with _net_fw_lock:
        mine = _net_fw["session"] is not None and _net_fw["session"] == session.get("id")
        at_start = dict(_net_fw["at_start"]) if mine and _net_fw["at_start"] else None
        skipped = [dict(s) for s in _net_fw["ask_skipped"]] if mine else []
        more = _net_fw["ask_skipped_more"] if mine else 0
        mode = _net_fw["mode"] if mine else session.get("mode")
    stop_state = _net_firewall_state()
    at_stop = {"state": stop_state, "note": None}
    if stop_state is not None and (at_start or {}).get("state") != stop_state:
        at_stop["note"] = _net_firewall_note(stop_state, "when the session stopped", mode)
    notes = [n for n in ((at_start or {}).get("note"), at_stop["note"]) if n]
    if skipped or more:
        named = ", ".join("%s (%s:%s, pid %s)" % (s["url"], s["dst_ip"], s["dst_port"], s["pid"]) for s in skipped[:10])
        if len(skipped) + more > 10:
            named += " and %d more" % (len(skipped) + more - 10)
        notes.append(_NET_FW_SKIP_NOTE % (len(skipped) + more, named))
    session["firewall"] = {"at_start": at_start, "at_stop": at_stop, "ask_skipped": skipped,
                           "ask_skipped_more": more}
    # Ruling 206: the tab holding ISOLATED or CUT at the start or the stop makes the report incomplete (once: the
    # runner may have found it already)
    held = [(s["state"], when) for s, when in ((at_start or {}, "at the start"), (at_stop, "at the stop"))
            if s.get("state")]
    incomplete = session.get("incomplete") if isinstance(session.get("incomplete"), list) else None
    if held and incomplete is not None and not any(_NET_OUTBOUND_REASON in str(i) for i in incomplete):
        state, when = held[0]
        word, what = _NET_FW_WHAT[state]
        reason = "%s (the FIREWALL tab's %s, %s, found %s)" % (
            _NET_OUTBOUND_REASON, word, what % firewall_rules.CUT_RULE if "%s" in what else what, when)
        incomplete.append(reason)
        report["incomplete"] = memory_evidence.network_incomplete(report)
    if notes:
        report["note"] = "; ".join(([report["note"]] if report.get("note") else []) + notes)
    return report


def _net_session_runner():
    """The module's SessionRunner, made when first asked for. Its reports are kept as an import's are. Making it
    finds the adapter of the default route (a read of the machine, on Windows only)."""
    global _net_runner
    with _net_runner_lock:
        if _net_runner is None:
            _net_runner = _net_new_runner()
        return _net_runner


def _start_net_recovery(windows=None):
    """At the start of the web UI: take back what a session of a killed web UI left on the guest (the adapter static
    with our DNS, the isolation rule, the fake internet's addresses, the session CA), in a background thread so that
    the UI is up at once. The thread makes the runner (which finds the adapter) and claims the recovery under the
    runner's lock, so no request can get the runner before the recovery is claimed: a session start meanwhile is a
    409 naming it. Only on Windows (``windows``: None asks ``os.name``), where the machine is; returns the thread, or
    None when nothing was started."""
    if windows is None:
        windows = os.name == "nt"
    if net_runner is None or not windows:
        return None
    global _net_recovery_pending

    def run():
        global _net_runner, _net_recovery_pending
        try:
            with _net_fw_gate, _net_runner_lock:
                try:
                    if _net_runner is None:
                        _net_runner = _net_new_runner()
                    runner = _net_runner
                    runner.claim_recovery()
                finally:
                    _net_recovery_pending = False      # claimed (the runner's busy check holds now), or failed
            runner.recover_claimed()
        except Exception as e:
            net_runner._say(f"[network] the recovery of what a session left could not run: {type(e).__name__}: {e}")

    # pending before the thread runs: an isolate press between this and the claim is refused (fix round 1, Minor 3)
    _net_recovery_pending = True
    try:
        thread = threading.Thread(target=run, name="net-recovery", daemon=True)
        thread.start()
    except BaseException:
        _net_recovery_pending = False
        raise
    return thread


def _net_session_unavailable():
    """The 503 that names the fix when the session's packages are missing, else None."""
    if net_runner is None:
        return jsonify({"error": NET_SESSION_ERROR}), 503
    return None


def _net_session_json(body):
    """What a session route answers: `body` with every credential masked (the sample's process is the client's text)."""
    return jsonify(net_analyze.mask_report(body))


def _net_session_object():
    """The JSON object of the request, or ({}, None) for no body at all; (None, error response) when it is not an
    object."""
    if not request.get_data():
        return {}, None
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return None, (jsonify({"error": "the body must be a JSON object"}), 400)
    return data, None


def _net_session_params(data):
    """(mode, process, sha256, passthrough) of a start request, or (None, error text)."""
    mode = data.get("mode")
    if mode is None:
        return None, "mode is required: one of %s" % ", ".join(_NET_SESSION_MODES)
    if not isinstance(mode, str):
        return None, "mode must be one of %s" % ", ".join(_NET_SESSION_MODES)
    mode = mode.strip().lower()
    if mode == "online":
        return None, ("mode online never starts a session: it is the detonation with the real network. "
                      "Use one of %s" % ", ".join(_NET_SESSION_MODES))
    if mode not in _NET_SESSION_MODES:
        return None, "mode must be one of %s" % ", ".join(_NET_SESSION_MODES)
    process = data.get("process", "")
    if process is None:
        process = ""
    if not isinstance(process, str):
        return None, "process must be a string"
    if len(process) > _NET_PROCESS_MAX:
        return None, "process must be at most %d characters" % _NET_PROCESS_MAX
    sha256 = data.get("sha256", "")
    if sha256 is None:
        sha256 = ""
    if not isinstance(sha256, str):
        return None, "sha256 must be the 64 hex digits of the sample's SHA256"
    sha256 = sha256.strip().lower()
    if sha256 and not _NET_SAMPLE_SHA256.fullmatch(sha256):
        return None, "sha256 must be the 64 hex digits of the sample's SHA256"
    names = data.get("passthrough", [])
    if names is None:
        names = []
    if not isinstance(names, list):
        return None, "passthrough must be a list of names"
    if len(names) > _NET_PASSTHROUGH_MAX:
        return None, "passthrough may list at most %d names" % _NET_PASSTHROUGH_MAX
    clean = []
    for name in names:
        if not isinstance(name, str):
            return None, "passthrough must be a list of strings"
        name = name.strip()
        if not name or len(name) > _NET_PASSTHROUGH_NAME_MAX or re.search(r"[\s\x00-\x1f\x7f]", name):
            return None, ("every passthrough name must be 1 to %d characters without spaces or control characters"
                          % _NET_PASSTHROUGH_NAME_MAX)
        clean.append(name)
    if clean and mode != "isolated+passthrough":
        return None, "passthrough names are for the mode isolated+passthrough only"
    return (mode, process, sha256, clean), None


def _net_session_busy(exc, runner):
    """The 409 of a session that cannot be started, stopped or extended now: it names the session under way."""
    session = {k: v for k, v in exc.session.items() if k in ("id", "mode", "process", "sha256", "passthrough",
                                                              "started")}
    session["phase"] = runner.status().get("phase")
    return _net_session_json({"error": str(exc), "busy": True, "session": session}), 409


def _net_claim_start(mode, process, sha256, passthrough):
    """Claim the start of validated parameters (see `_net_session_params`): (runner, status, None) with the phase
    `starting` and nothing changed yet, else (runner, None, (response, code)) - the 409 of a busy session, the 400 of
    what the runner refused. The route and /api/submit both start here; `_net_run_start` does the rest."""
    # masked before it is kept: the process reaches the status, the report, its files and the session's log
    params = (mode, net_analyze.mask_report(process), sha256, passthrough)
    # what only a read of the firewall can tell, outside the gate (PowerShell); the gate checks memory once more
    early = _net_firewall_refusal() or _net_machine_refusal()
    if early is not None:
        net_runner._say("[network] session start refused: %s" % early[1])
        return _net_runner, None, (jsonify({"error": early[1], "firewall": early[0]}), 409)
    with _net_fw_gate:
        runner = _net_session_runner()
        refused = _net_firewall_refusal()
        if refused is not None:
            net_runner._say("[network] session start refused: %s" % refused[1])
            return runner, None, (jsonify({"error": refused[1], "firewall": refused[0]}), 409)
        try:
            status = runner.claim_start(*params)
        except net_runner.SessionBusy as e:
            return runner, None, _net_session_busy(e, runner)
        except ValueError as e:
            return runner, None, (jsonify({"error": str(e)}), 400)
    _net_fw_record_start(status)
    return runner, status, None


def _net_run_start(runner):
    """The claimed start, run: (status, None) when the session runs, else (None, error text). A failure is the
    runner's `last_start_error` too, after it took back what it had done; the machine's own text is kept unchanged."""
    try:
        return runner.run_start(), None
    except net_system.SystemOpsError as e:
        return None, str(e)
    except Exception as e:
        net_runner._say(f"[network] session start failed: {type(e).__name__}: {e}")
        return None, "the session could not be started (%s: %s)" % (type(e).__name__, e)


def _net_accepted(body, then):
    """The 202 of a route whose work runs in the background: `body` masked, the connection closed after it (the next
    poll is a new connection), and `then()` started in a thread once the answer has been sent."""
    sent = threading.Event()
    response = _net_session_json(body)
    response.status_code = 202
    response.headers["Connection"] = "close"
    response.call_on_close(sent.set)

    def work():
        sent.wait(_NET_ANSWER_WAIT_S)
        then()

    _net_background(work)
    return response


def _net_accepted_or_release(runner, body, then, release=None):
    """`_net_accepted`, or, when the answer or its thread cannot be made, the claim given back (`release_claim`, and
    `release()` for the caller's own) and a 500 that says so: a claim nobody runs would keep the runner busy for good."""
    try:
        return _net_accepted(body, then)
    except Exception as e:
        runner.release_claim()
        if release is not None:
            release()
        net_runner._say(f"[network] the background work could not be started: {type(e).__name__}: {e}")
        return jsonify({"error": "the background work could not be started (%s: %s); nothing was changed"
                                 % (type(e).__name__, e)}), 500


def _net_background(work):
    """Run `work()` in a daemon thread in the app's context; what it raises is said in the web UI's log."""
    def run():
        try:
            with app.app_context():
                work()
        except BaseException as e:      # noqa: BLE001 - nothing of this thread may die silently
            net_runner._say(f"[network] background work failed: {type(e).__name__}: {e}")

    thread = threading.Thread(target=run, name="net-session-work", daemon=True)
    with _net_jobs_lock:
        _net_jobs[:] = [j for j in _net_jobs if j.is_alive()]
        _net_jobs.append(thread)
    thread.start()
    return thread


def _net_jobs_wait(timeout=60.0):
    """Wait until the background work of the session routes has ended (for the tests); True when it has."""
    deadline = time.time() + timeout
    while True:
        with _net_jobs_lock:
            alive = [j for j in _net_jobs if j.is_alive()]
        if not alive:
            return True
        if time.time() >= deadline:
            return False
        for job in alive:
            job.join(max(0.0, min(1.0, deadline - time.time())))


@app.route("/api/network/session", methods=["POST"])
def api_network_session_start():
    """Start a fake-internet session. JSON body: `mode` (required: isolated|isolated+passthrough), `process`,
    `sha256` (the detonated sample, 64 hex digits or empty), `passthrough` (names, only with isolated+passthrough).
    Answers 202 with the status (phase starting) and starts it in the background: follow GET"""
    unavailable = _net_session_unavailable()
    if unavailable:
        return unavailable
    data, error = _net_session_object()
    if error:
        return error
    params, why = _net_session_params(data)
    if params is None:
        return jsonify({"error": why}), 400
    runner, status, failure = _net_claim_start(*params)
    if failure:
        return failure
    return _net_accepted_or_release(runner, status, lambda: _net_run_start(runner))


@app.route("/api/network/session", methods=["GET"])
def api_network_session_status():
    """The session under way: `phase`, `running`, `mode`, `remaining`, `deadline`, `events`, `log` (every extension)
    and the rest of its state. With none: 200, `phase` idle, `running` false, and `last` (the session that ended).
    `submission`: the isolated submission under way or the last one"""
    unavailable = _net_session_unavailable()
    if unavailable:
        return unavailable
    status = _net_session_runner().status()
    if status.get("phase") == "idle":
        status["message"] = _NET_NO_SESSION
    with _net_submission_lock:
        status["submission"] = copy.deepcopy(_net_submission) if _net_submission else None
    return _net_session_json(status)


@app.route("/api/network/session/extend", methods=["POST"])
def api_network_session_extend():
    """Give the running session more time. JSON body: `seconds` (positive). Answers `granted`, `requested`, `capped`
    and the new `remaining`: less than asked when the hard cap came first (200); 409 with `cap_remaining` when
    nothing is left to grant"""
    unavailable = _net_session_unavailable()
    if unavailable:
        return unavailable
    data, error = _net_session_object()
    if error:
        return error
    seconds = data.get("seconds")
    try:
        valid = (isinstance(seconds, (int, float)) and not isinstance(seconds, bool)
                 and math.isfinite(seconds) and seconds > 0)
    except OverflowError:
        valid = False
    if not valid:
        return jsonify({"error": "seconds must be a positive number"}), 400
    seconds = float(seconds)
    runner = _net_session_runner()
    phase = runner.status().get("phase")
    if phase == "idle":
        return jsonify({"error": _NET_NO_SESSION}), 404
    try:
        if phase != "running":
            raise runner._busy("extended")
        granted = runner.extend(seconds, source=request.remote_addr)
    except net_runner.NoSession:
        return jsonify({"error": _NET_NO_SESSION}), 404
    except net_runner.SessionBusy as e:
        return _net_session_busy(e, runner)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    state = runner.status()
    cap_remaining = max(0.0, state.get("hard_cap_at", 0.0) - float(runner.clock()))
    out = {"granted": granted, "requested": seconds, "capped": granted < seconds,
           "remaining": state.get("remaining"), "deadline": state.get("deadline"),
           "hard_cap_at": state.get("hard_cap_at"), "cap_remaining": cap_remaining}
    if granted <= 0:
        if state.get("stop_reason") is not None:
            out["error"] = "the session is being stopped (%s); it cannot be extended" % state["stop_reason"]
        else:
            out["error"] = ("the session already runs to its hard cap, %d s from now; nothing more can be granted"
                            % int(cap_remaining))
        return _net_session_json(out), 409
    return _net_session_json(out)


@app.route("/api/network/session", methods=["DELETE"])
def api_network_session_stop():
    """Stop the session, take everything back and keep the report. Answers 202 with the status (phase stopping) and
    stops it in the background; once GET says idle, its `last` holds `report_id` (fetch it from /api/network/report),
    `reason`, `stored`, `incomplete` and `failed` (what the take-back could not do)"""
    unavailable = _net_session_unavailable()
    if unavailable:
        return unavailable
    runner = _net_session_runner()
    try:
        status = runner.claim_stop()
    except net_runner.NoSession:
        return jsonify({"error": _NET_NO_SESSION}), 404
    except net_runner.SessionBusy as e:
        return _net_session_busy(e, runner)
    source = request.remote_addr
    return _net_accepted_or_release(runner, dict(status, session_id=status.get("id")),
                                    lambda: _net_run_stop(runner, source))


def _net_run_stop(runner, source=None):
    """The claimed stop, run; a stop that fails outright is the runner's `last_stop_error`. `source` is the address
    the stop was asked from: one inside the guest ends the session as `guest` (Ruling 195)."""
    try:
        return runner.run_stop(source=source)
    except Exception as e:
        net_runner._say(f"[network] session stop failed: {type(e).__name__}: {e}")
        return None


# --- Network analysis: the recording of the adapter (the red record button) --------------------------------
#
# One recording runs at a time, because pktmon has one capture, so the routes keep ONE Recorder at module level,
# made at the first request - exactly as the session keeps one SessionRunner, and for the same reason: importing
# this module needs no Windows, and the recorder reaches the machine only when a recording starts. A test replaces
# `_net_recorder` with a recorder of its own.
#
# The start and the stop answer 202 and do their work in the background (Ruling 187), as the session's do: a
# request that is open while pktmon starts, or while the whole recording is converted, cut and analysed, would
# never get its answer. The client follows GET.
#
# Two things of the recording live here and nowhere else. The first is the watchdog of its time limit
# (`_net_record_watch`): `Recorder.should_stop()` has no caller inside the recorder, as nothing inside net_runner
# reaps a session, so without one a recording nobody stops runs until the disk is full. The second is where the
# reports go (`_net_store_recording_reports`): `stop()` hands them back rather than keeping them, so they are kept
# where every network report is kept.

_NET_NO_RECORDING = "no recording of the adapter is running"
_NET_RECORD_NOT_RUNNING = ("the recorder of the adapter is %s: a recording can only be stopped while it runs. "
                           "Follow GET /api/network/recording; nothing was changed")
_NET_RECORD_NO_STOP = ("the background work of the stop could not be started (%s: %s); nothing was changed and the "
                       "recording runs on - stop it again")
_NET_RECORD_RECOVERING = ("the recovery of what a recording of a killed web UI left behind is running (the web UI has "
                          "just started): a recording cannot be started until it has finished, because the capture it "
                          "may still have to stop is the one capture pktmon has. Follow GET "
                          "/api/network/recording; nothing was changed")
_NET_RECORD_NO_WINDOWS = ("the recording of the adapter is not available on this machine (%s): it records with the "
                          "pktmon of the Windows this chamber runs on, and nothing else here can take its place")
_NET_RECORD_NO_FILE = ("this recording has no file by that name; GET /api/network/recording names the files of the "
                       "recording it holds")
_NET_RECORD_WATCH_S = 5.0           # how often the watchdog asks whether the recording is over its time
_net_recorder = None
_net_recorder_lock = threading.Lock()
_net_recorder_error = None          # why the recorder could not be made here, for the 503 that says so
_net_record_recovery_pending = False    # the recovery of what a recording left is under way: from before its thread
                                        # runs until ``recover()`` has returned


def _net_new_recorder():
    """The recorder of the adapter, with the three arguments of the analysis a session's runner gets
    (`_net_new_runner`): the rules, the baseline of this VM and the names TDC itself contacts.

    The three are not optional here. The operator's browser sits on the host and talks to the guest over the very
    adapter being recorded, and the `POST /api/submit` carries the sample's own bytes across that wire, so without
    `own_hosts` and the session's own attribution and classification the sample would be in its own report as a
    file that crossed the wire (net_record's `_report_of`). The machine comes with it, because a recorder without
    one could start no capture; `net_system.WindowsSystemOps` refuses to exist off Windows, which
    `_net_record_recorder` turns into the 503 of a route.
    """
    return net_record.Recorder(net_system.WindowsSystemOps(), rules=_net_rules_file(), baseline=_net_baseline,
                               own_hosts=_net_own_hosts(), session_status=_net_record_session_status)


def _net_record_recorder():
    """The module's one Recorder, made when first asked for, or None when it cannot be made on this machine.

    Making it reads nothing of the machine - a recording reaches it only when one starts - but it does need the
    machine's `SystemOps`, and off Windows there is none, so the answer is None and `_net_record_unavailable`
    makes the 503 of it. The reason is said in the web UI's log once and not on every poll.
    """
    global _net_recorder, _net_recorder_error
    with _net_recorder_lock:
        if _net_recorder is None:
            try:
                _net_recorder = _net_new_recorder()
                _net_recorder_error = None
            except Exception as e:      # noqa: BLE001 - a route says this; it never raises it
                reason = "%s: %s" % (type(e).__name__, e)
                if reason != _net_recorder_error:
                    net_runner._say("[network] the recorder of the adapter cannot be made here (%s)" % reason)
                _net_recorder_error = reason
        return _net_recorder


def _net_record_session_status():
    """What the fake internet's session runner says is under way, for the reports of a recording
    (`net_record.Recorder`'s `session_status`): the runner **that is already there**, read, and never one made here.

    Making one reads the machine through PowerShell (`_net_session_runner` -> `_net_new_runner`), and this hook is
    read at the start of a recording, at every submission inside it and at its stop - the first submission of a web
    UI whose session routes were never called would pay for it. A recording whose reports name no session is the
    price, and only for a session that ran before any session route was called. The global is read without
    `_net_runner_lock`: it is one assignment, and the lock is held across the whole making of a runner.
    """
    runner = _net_runner
    return runner.status() if runner is not None else None


def _net_record_unavailable():
    """The 503 that names the fix when the recording cannot work here, else None: the packages are missing (the
    shape `_net_session_unavailable` answers, and `net_record` is None only from the one import block that always
    sets `NET_SESSION_ERROR`) or the recorder cannot be made on this machine."""
    if net_record is None:
        return jsonify({"error": NET_SESSION_ERROR}), 503
    if _net_record_recorder() is None:
        return jsonify({"error": _NET_RECORD_NO_WINDOWS % _net_recorder_error}), 503
    return None


def _net_record_busy(exc, recorder):
    """The 409 of a recording that cannot be started now: it names the recording under way, as a busy session's 409
    names the session (`_net_session_busy`). The recorder's own words, because the refusal is its."""
    recording = {k: v for k, v in exc.recording.items() if k in ("id", "dir", "started")}
    recording["phase"] = recorder.status().get("phase")
    return _net_session_json({"error": str(exc), "busy": True, "recording": recording}), 409


def _net_run_recording_start(recorder):
    """The claimed start, run, with the watchdog of its time limit behind it.

    Nothing raises: this runs in the background thread of a 202 and has nobody to raise to. Both ways the start can
    fail are said in the web UI's log, and only one of them is said by the recorder: a machine failure inside
    `_begin` is its `last_start_error` and its own line (`net_record.Recorder.run_start`), while the claim being
    gone between the two halves (`NoRecording` from its guard) sets no `last_start_error` and writes nothing - so
    without the line below the operator would get a 202 and then an idle recorder with the reason nowhere at all.
    A machine failure is therefore said twice, which is the price of never losing the other. A watchdog that could
    not be started is said too, because a recording without one runs until it is stopped by hand.
    """
    try:
        status = recorder.run_start()
    except Exception as e:              # noqa: BLE001 - also the recorder's `last_start_error`, when it got that far
        net_runner._say(f"[network] the recording could not be started: {type(e).__name__}: {e}")
        return None
    try:
        _net_record_watch_spawn(recorder, status["id"])
    except Exception as e:              # noqa: BLE001 - the recording runs; only its time limit is unwatched
        net_runner._say("[network] recording %s: the watchdog of its time limit could not be started (%s: %s); it "
                        "runs until it is stopped by hand" % (status["id"], type(e).__name__, e))
    return status


def _net_run_recording_stop(recorder, reason):
    """The stop, run: the capture stopped, converted, cut into one file per submission, every file analysed, and
    every report it made kept where every network report is kept.

    Nothing raises - this runs in the background thread of a 202, and every step of the stop that failed is in
    `status()["cleanup"]["failed"]` and in `incomplete` already (`net_record.Recorder.stop`). A stop that found no
    recording to stop, or one under way, is said in the log: the operator's DELETE and the watchdog can reach it
    in the same moment, and the one that was too late changes nothing.
    """
    try:
        status = recorder.stop(reason)
    except (net_record.NoRecording, net_record.RecorderBusy) as e:
        net_runner._say("[network] the recording was not stopped: %s" % e)
        return None
    except Exception as e:              # noqa: BLE001 - nothing of a stop may die silently
        net_runner._say(f"[network] the recording's stop failed: {type(e).__name__}: {e}")
        return None
    _net_store_recording_reports(status)
    return status


def _net_store_recording_reports(status):
    """Keep every report a stop made where every network report is kept, so that a recording's reports are listed,
    fetched and polled exactly as an imported capture's are (`_net_store_report`). Returns the ids kept.

    A submission's report carries its sample's hash, so it goes into that sample's index as an import's does; that
    it never displaces the report of a fake-internet session of the same sample is `_net_report_for_sample`'s own
    doing (Ruling 17). A store that fails for one report takes no other report with it and is said in the web UI's
    log: the file it was made of is still named by the status and can still be fetched, and `/api/network/report`
    answers 404 for the report itself.
    """
    kept = []
    for row in status.get("reports") or []:
        report = row.get("report") if isinstance(row, dict) else None
        if not isinstance(report, dict):
            continue
        try:
            _net_store_report(report)
        except Exception as e:          # noqa: BLE001 - one report of a recording; the others are still kept
            net_runner._say("[network] recording %s: the report %s of %s could not be kept (%s: %s)"
                            % (status.get("id"), row.get("id"), os.path.basename(str(row.get("file") or "")),
                               type(e).__name__, e))
            continue
        kept.append(report["id"])
    return kept


def _net_record_watch(recorder, recording, sleep=time.sleep, rounds=None):
    """The watchdog of one recording's time limit: it asks `should_stop()` every `_NET_RECORD_WATCH_S` and stops
    the recording once it has run past `net_record.CAP_S`. True when this is what it did.

    `should_stop()` has no other caller - nothing inside the recorder polls, as nothing inside net_runner reaps a
    session - so without this a recording nobody stops runs until the disk is full, which is the spec's third
    anti-goal. `recording` is the id it was started for, and only while that recording runs is there anything to
    watch: another recording, none, or a stop that is already under way all end the loop, so a recording is never
    stopped by the watchdog of an earlier one. The look and the stop are not one step, and they need not be:
    whatever `should_stop()` says yes about has run past its cap and is to be stopped, whoever noticed it. `sleep`
    and `rounds` are for the tests, which drive it by a clock rather than by waiting.
    """
    done = 0
    while rounds is None or done < rounds:
        done += 1
        status = recorder.status()
        if status["id"] != recording or status["phase"] != net_record.RUNNING:
            return False                # this recording has ended, or somebody is ending it: nothing to watch
        over, reason = recorder.should_stop()
        if over:
            net_runner._say("[network] recording %s: %s; it is being stopped" % (recording, reason))
            _net_run_recording_stop(recorder, reason)
            return True
        sleep(_NET_RECORD_WATCH_S)
    return False


def _net_record_watch_thread(recorder, recording):
    """`_net_record_watch` in a daemon thread of its own, and not through `_net_background`, whose jobs
    `_net_jobs_wait` waits for: this one lives as long as the recording does."""
    def run():
        try:
            _net_record_watch(recorder, recording)
        except BaseException as e:      # noqa: BLE001 - nothing of this thread may die silently
            net_runner._say(f"[network] the watchdog of recording {recording} failed: {type(e).__name__}: {e}")

    thread = threading.Thread(target=run, name="net-recording-watch", daemon=True)
    thread.start()
    return thread


_net_record_watch_spawn = _net_record_watch_thread      # spawn(recorder, recording); tests look themselves


def _net_recording_files(status):
    """The files of a recording that may be fetched, as `{name: path}`: the ones that recording's own `status()`
    names, each one in that recording's own folder - the converted capture of the whole adapter and one window per
    submission.

    The name is the key, so the client's text is only ever looked up in this mapping and never joined onto a
    folder, and the path sent is the one the recording itself wrote. Both places that name a file are read: the
    reports, and the submissions - a window whose own analysis failed has a file and no report, and the file is
    still the operator's to open.

    Nothing else is served. Not the `.etl` (pktmon's own format, which no tool off Windows reads), not
    `recording.json` (GET /api/network/recording is the same thing over HTTP), and nothing of a recording the
    recorder no longer holds: this is the narrow route of the spec's decision 13.

    **What that narrowness is worth, exactly: no text of the client ever becomes a path here, and the operator
    opens what the recording itself names without knowing a path.** It is *not* that these files are out of reach
    otherwise. `_readable_roots()` holds `PROCESSDUMP_DIR` (`C:\\dumps`) and `net_record.ARTIFACT_ROOT`
    (`C:\\dumps\\network`) lies inside it, so `/api/file/download?path=...` serves a recording's files - and a
    fake-internet session's beside them - by path already (measured on the VM: 200 and the whole
    `adapter.pcapng`; `docs/rizin.md` names `C:\\dumps` among the folders that route serves, and the RIZIN tab
    opens a dump through the same list). Decision 13 reads the same way and its Nachtrag carries that measurement:
    this route puts that folder on no list, as decided, and closes no door. Whether `C:\\dumps` should be readable
    at all on a machine that runs malware is a question of `_readable_roots()` and of no route here.
    """
    files = {}
    for row in list(status.get("reports") or []) + list(status.get("submissions") or []):
        path = row.get("file") if isinstance(row, dict) else None
        if isinstance(path, str) and path:
            files.setdefault(os.path.basename(path), path)
    return files


def _net_note_recording_submission(entry):
    """Tell the recording of the adapter, if one runs, of a submission that just went out: it owns a window of that
    recording from now on (`net_record.Recorder.note_submission`).

    Only a recorder that is already there is asked, and nothing of this reaches the submit route: a recording runs
    beside a detonation and is never a reason one fails. Without a recorder there is no recording and
    so nothing to tell; what the recorder says of the submission it says in the web UI's log.
    """
    recorder = _net_recorder
    if net_record is None or recorder is None:
        return
    try:
        recorder.note_submission(entry.get("id"), entry.get("sha256"), entry.get("filename"))
    except Exception as e:              # noqa: BLE001 - the submission went out; a recording never fails one
        net_runner._say("[network] the submission %s could not be noted in the recording (%s: %s)"
                        % (entry.get("id"), type(e).__name__, e))


def _start_net_record_recovery(windows=None):
    """At the start of the web UI: take back what a recording of a killed web UI left - the packet capture it had
    running, which nothing owns any more and which keeps every recording from starting (pktmon has one capture) -
    and name the folders of recordings that never stopped, which are left as they are because their capture file
    may hold a detonation's traffic. In a background thread, so that the UI is up at once; only on Windows
    (``windows``: None asks ``os.name``), where pktmon is. Returns the thread, or None when nothing was started.

    `_net_record_recovery_pending` is set before the thread runs and cleared once `recover()` has returned, and a
    start is refused while it is set (`api_network_recording_start`). The flag and not the recorder's own phase,
    because `recover()` claims `RECOVERING` itself, a moment after this function returns: a start in that moment
    would claim first, the recorder would then refuse the recovery, and the capture the dead web UI left running -
    the one capture pktmon has - would stay unowned, so every start of this process would fail. The flag is
    broader than that moment by the whole duration of the recovery and says nothing false: a recovery is under way
    for all of it. (The session closes its own window differently, by making its runner and claiming under
    `_net_runner_lock` in one block; `net_record.recover()` claims its phase itself, so the flag is the half of
    that mechanism which applies here - and the session has it too, `_net_recovery_pending`.)

    Beside the session's recovery (`_start_net_recovery`) and not inside it: the two take back different things on
    different objects, and one that cannot run must not keep the other from running. They need no order between
    them - the recorder touches pktmon and the folders named `rec-*`, the session the adapter, the rules, the CA
    and its own folders.
    """
    if windows is None:
        windows = os.name == "nt"
    if net_record is None or not windows:
        return None
    global _net_record_recovery_pending

    def run():
        global _net_record_recovery_pending
        try:
            recorder = _net_record_recorder()
            if recorder is not None:    # no machine to take anything back from; the routes say so
                recorder.recover()
        except Exception as e:          # noqa: BLE001 - the web UI comes up whatever a recovery does
            net_runner._say(f"[network] the recovery of what a recording left could not run: {type(e).__name__}: {e}")
        finally:
            _net_record_recovery_pending = False

    # pending before the thread runs, so no start can get in before the recovery owns the recorder
    _net_record_recovery_pending = True
    try:
        thread = threading.Thread(target=run, name="net-record-recovery", daemon=True)
        thread.start()
    except BaseException:
        _net_record_recovery_pending = False
        raise
    return thread


@app.route("/api/network/recording", methods=["POST"])
def api_network_recording_start():
    """Start the recording of every network card of this machine (the red record button). No body. Answers 202 with
    the status (phase starting) and starts it in the background: follow GET. 409 while one is under way or while
    the recovery at the web UI's start runs"""
    unavailable = _net_record_unavailable()
    if unavailable:
        return unavailable
    if _net_record_recovery_pending:
        # before the recorder's own phase says it: `recover()` claims that a moment after its thread starts, and a
        # start that claimed first would leave the dead web UI's capture unowned (`_start_net_record_recovery`)
        return _net_session_json({"error": _NET_RECORD_RECOVERING, "busy": True,
                                  "recording": {"phase": net_record.RECOVERING}}), 409
    recorder = _net_record_recorder()
    try:
        status = recorder.claim_start()
    except net_record.RecorderBusy as e:
        return _net_record_busy(e, recorder)
    return _net_accepted_or_release(recorder, status, lambda: _net_run_recording_start(recorder))


@app.route("/api/network/recording", methods=["GET"])
def api_network_recording_status():
    """The recording under way, or the last one that ran: `phase`, `id`, `dir`, `started`, `stopped`, `elapsed`,
    `remaining` of `cap_s`, `lead_s`, `reason`, `submissions` (each with its window and file), `sessions`,
    `reports` (one row per report the stop made), `incomplete`, `cleanup`, `last_start_error`, `recovery` and
    `orphans`. With none: 200, phase idle and `message`"""
    unavailable = _net_record_unavailable()
    if unavailable:
        return unavailable
    status = _net_record_recorder().status()
    if status["phase"] == net_record.IDLE:
        status["message"] = _NET_NO_RECORDING
    return _net_session_json(status)


@app.route("/api/network/recording", methods=["DELETE"])
def api_network_recording_stop():
    """Stop the recording, convert the capture, cut one file per submission out of it and keep a report of every
    file. Answers 202 with `accepted` ("stop": the stop was taken on and nothing of it has run yet),
    `recording_id` and the status **as it stood before** the work was handed to the background - so its `phase`
    still reads `running`, because net_record has one `stop()` and there is no claim to take between the answer and
    the work. A poll of GET is what shows `stopping`, and then `idle` with `reports` naming the reports (fetch them
    from /api/network/report) and the files to fetch from /api/network/recording/file. 404 without a recording, 409
    while one is starting, stopping or being recovered, 500 when the background work could not be started (the
    recording runs on)"""
    unavailable = _net_record_unavailable()
    if unavailable:
        return unavailable
    recorder = _net_record_recorder()
    status = recorder.status()
    if status["phase"] == net_record.IDLE:
        return jsonify({"error": _NET_NO_RECORDING}), 404
    if status["phase"] != net_record.RUNNING:
        recording = {k: status.get(k) for k in ("id", "dir", "started", "phase")}
        return _net_session_json({"error": _NET_RECORD_NOT_RUNNING % status["phase"], "busy": True,
                                  "recording": recording}), 409
    # `_net_accepted`, and never `_net_accepted_or_release`: a stop takes no claim of its own, so there is nothing
    # of its own to give back - and `release_claim()` would give back whatever claim is there, which in the
    # interleaving "this recording stops, another request claims the next start" is that other request's.
    body = dict(status, recording_id=status.get("id"), accepted="stop")
    try:
        return _net_accepted(body, lambda: _net_run_recording_stop(recorder, net_record.BY_OPERATOR))
    except Exception as e:              # noqa: BLE001 - the recording is untouched; the operator stops it again
        net_runner._say(f"[network] the stop of the recording could not be started: {type(e).__name__}: {e}")
        return jsonify({"error": _NET_RECORD_NO_STOP % (type(e).__name__, e)}), 500


@app.route("/api/network/recording/file", methods=["GET"])
def api_network_recording_file():
    """One capture file of the recording the status names, to open in Wireshark. Params: `id` (the recording),
    `name` (one of the file names its own status lists). 404 for anything else: a recording this web UI does not
    hold any more, a name it does not list, a file no longer on disk"""
    unavailable = _net_record_unavailable()
    if unavailable:
        return unavailable
    recording = request.args.get("id", "")
    name = request.args.get("name", "")
    status = _net_record_recorder().status()
    # The id is compared with the one the recorder holds and the name is looked up among the names it lists.
    # Neither is joined onto a folder, so no text of the client reaches the file system, and the file sent is the
    # one that recording wrote (the spec's decision 13; `_net_recording_files` says what that is worth and what it
    # is not - these files are fetchable by path through /api/file/download as well, because `C:\dumps` is a
    # readable root).
    path = _net_recording_files(status).get(name) if recording and status.get("id") == recording else None
    if path is None or not os.path.isfile(path):
        return jsonify({"error": _NET_RECORD_NO_FILE}), 404
    response = send_from_directory(os.path.dirname(path), os.path.basename(path), as_attachment=True,
                                   mimetype="application/octet-stream")
    # a capture holds whatever crossed the wire, HTML and script among it: never rendered on this origin
    response.headers["Content-Security-Policy"] = "sandbox; default-src 'none'"
    return response


@app.route("/api/memory/evidence", methods=["POST"])
def api_memory_evidence():
    """Re-score the cached memory findings for a PID across all scanners.

    Useful after a baseline change, and the place where cross-tool
    corroboration becomes visible without re-running any scanner.
    """
    data = request.get_json(force=True) if request.is_json else request.form
    pid = data.get("pid")
    if not pid:
        return jsonify({"error": "Provide a pid"}), 400

    with _beacon_cache_lock:
        cached = {
            "aether": _beacon_results_cache.lookup("aether", pid),
            "process_dump": _beacon_results_cache.lookup("processdump", pid),
            "hunt_sleeping_beacons": _beacon_results_cache.lookup("hsb", pid),
            "beaconeye": _beacon_results_cache.lookup("beaconeye", pid),
            "exit_capture_result": _beacon_results_cache.lookup("exitcapture", pid),
            "syscalls": _syscall_stage_entry(_beacon_results_cache.lookup("syscalls", pid)),
        }
    cached = {k: v for k, v in cached.items() if v}
    net = _network_beaconing_for_pid(pid)
    if net.get("evidence_findings"):
        cached["network_beaconing"] = net
    if not cached:
        return jsonify({"error": f"No cached memory results for PID {pid}"}), 404

    # The process may have exited, in which case tasklist knows no name. Use
    # the name recorded with the results so all sources agree on it -
    # corroboration matches findings by process name.
    process_name = ""
    for key in ("aether", "exit_capture_result", "process_dump"):
        entry = cached.get(key) or {}
        if entry.get("process"):
            process_name = entry["process"]
            break
    process_name = process_name or _image_name_for_pid(pid)
    findings = memory_evidence.collect(cached, process=process_name)
    findings += _syscall_stage_findings(cached.get("syscalls"))
    return jsonify({
        "pid": pid,
        "process": process_name,
        "sources": sorted(cached.keys()),
        "evidence": memory_evidence.score(findings, baseline=_memory_baseline),
    })


# --- Syscall map: baseline, measurement, stubs outside ntdll ---

SYSCALL_VIEWS = ("arm64", "x64", "x86")
# NTSleuth extracts a baseline for these two; an x86 process has none
SYSCALL_BASELINE_VIEWS = ("arm64", "x64")
SYSCALL_MODULES = ("ntdll.dll", "win32u.dll")
# The longest a request waits for a process to be read (seconds), and how long a reader that is
# stuck in one call gets to come back after that
SYSCALL_SCAN_TIMEOUT = 120
SYSCALL_SCAN_GRACE = 10
SYSCALL_EXTRACT_TIMEOUT = 300
# A failed extraction of a build and view is not tried again for this long (seconds)
SYSCALL_EXTRACT_RETRY = 600
SYSCALL_PAGE_MAX = 500
SYSCALL_FILE_MAX = 32 * 1024 * 1024     # a file searched for stubs is read whole, and the search holds the GIL
SYMBOL_SERVER = ("msdl.microsoft.com", 443)
SYMBOL_SERVER_WAIT = 3.0
# _process_machine's names for the machine of an image -> the view of its ntdll; ARM64EC code sees the x64 one
# the most bytes of a stub a scan reads, of any view (syscall_baseline.READ_LEN)
SYSCALL_READ_HEX_MAX = max(syscall_baseline.READ_LEN.values())
_SYSCALL_MACHINE_VIEW = {"x64": "x64", "ARM64": "arm64", "ARM64EC": "x64", "x86": "x86"}
_SYSCALL_PARAMETERS_NOTE = ("The parameter table is incomplete: this baseline was extracted without the symbol "
                            "server. The measurement is not affected, numbers, RVAs and stub bytes come from "
                            "the disassembly.")

_syscall_baselines = {}                  # file path -> (stamp, Baseline)
_syscall_baselines_lock = threading.Lock()
_hook_allowlist = None
_hook_allowlist_lock = threading.Lock()


def _new_syscall_extract_state():
    # running: (build, view) being extracted; failed: (build, view) -> (when, why); thread: the latest one;
    # indistinguishable: the failed ones whose reason is that the x64 extraction was the arm64 view
    return {"running": set(), "failed": {}, "indistinguishable": set(), "thread": None}


_syscall_extract_state = _new_syscall_extract_state()
_syscall_extract_lock = threading.Lock()
# NTSleuth writes to one output folder: one run at a time
_syscall_extract_serial = threading.Lock()

_syscall_scans = 0
_syscall_scans_lock = threading.Lock()


def _get_hook_allowlist():
    """The one hook allowlist of this process. A second instance would write its sets over the first's: each
    commits what it holds in memory."""
    global _hook_allowlist
    with _hook_allowlist_lock:
        if _hook_allowlist is None:
            _hook_allowlist = syscall_scan.HookAllowlist(SYSCALL_HOOK_ALLOWLIST_FILE)
        return _hook_allowlist


def _syscall_view_for_pid(pid):
    """'arm64', 'x64' or 'x86': the ntdll a process runs against, or None if unknown. From the image's PE header
    (_process_machine), which tells an x64 process under emulation from a native one."""
    return _SYSCALL_MACHINE_VIEW.get(_process_machine(pid))


def _syscall_default_view():
    return "arm64" if platform.machine().upper() in ("ARM64", "AARCH64") else "x64"


def _current_os_build():
    r"""`<build>.<revision>` of the running system, the form baseline files are named in, or None."""
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as key:
            number = winreg.QueryValueEx(key, "CurrentBuildNumber")[0]
            revision = winreg.QueryValueEx(key, "UBR")[0]
    except (ImportError, OSError):
        return None
    return f"{number}.{revision}"


def _symbol_server_reachable():
    """Whether the Microsoft symbol server answers a connection; the chamber is usually cut off from it."""
    import socket
    try:
        socket.create_connection(SYMBOL_SERVER, timeout=SYMBOL_SERVER_WAIT).close()
        return True
    except OSError:
        return False


def _ntsleuth_exe(view):
    return os.path.join(NTSLEUTH_DIR, f"ntsleuth-{view}.exe")


def _ntsleuth_args(view, symbols=None):
    """The command line that extracts the baseline of `view`. Without the symbol server, `--no-symbols`:
    NTSleuth would wait on downloads that never come. `symbols` None asks the server."""
    if symbols is None:
        symbols = _symbol_server_reachable()
    args = [_ntsleuth_exe(view), "--auto-params", "--format", "json"]
    return args if symbols else args + ["--no-symbols"]


class _ViewNotDistinguishable(RuntimeError):
    """The x64 extraction is the arm64 one: ntsleuth-x64.exe did not see the x64 view of ntdll.dll."""


def _same_view_baseline(parsed, build, other_view):
    """The path of the baseline of `other_view` and `build` if it exists, loads and has the fingerprint of `parsed`,
    else None. With no such baseline (an x64 host, a native-only one, an unreadable file) there is nothing to be
    identical to."""
    path = syscall_baseline.find_baseline(NTSLEUTH_BASELINE_DIR, build, other_view)
    if path is None:
        return None
    try:
        # without the shape check: an x64 lookalike has the arm64 shape, which is what is being looked for
        other = syscall_baseline.load_baseline(path, check_shape=False)
    except syscall_baseline.BaselineError:
        return None
    return path if syscall_baseline.view_fingerprint(other) == syscall_baseline.view_fingerprint(parsed) else None


def _refuse_arm64_lookalike(parsed, build):
    """Raises _ViewNotDistinguishable if `parsed`, an x64 extraction, is the arm64 view: it has the fingerprint of
    the arm64 baseline of `build`, or, whether or not that file exists, the stubs of the arm64 view. Stored, it would
    be the arm64 baseline under another name: every emulated x64 sample would be measured against the wrong
    reference."""
    if syscall_baseline.shape_share(parsed, "arm64") >= syscall_baseline.SHAPE_SHARE:
        raise _ViewNotDistinguishable(
            f"the x64 view is not distinguishable on this host: ntsleuth-x64.exe extracted ARM64 stubs (SVC) for "
            f"build {build}, so it did not see the x64 ntdll.dll. No x64 baseline is stored; measuring emulated x64 "
            f"samples against the ARM64 stubs would be wrong")
    if _same_view_baseline(parsed, build, "arm64"):
        raise _ViewNotDistinguishable(
            f"the x64 view is not distinguishable on this host: ntsleuth-x64.exe extracted the same RVAs and stub "
            f"bytes as the arm64 baseline of build {build}, so it did not see the x64 ntdll.dll. No x64 baseline "
            f"is stored; measuring emulated x64 samples against the ARM64 stubs would be wrong")


def _drop_x64_lookalike(parsed, build):
    """The other order: `parsed`, an arm64 extraction about to be stored, equals an x64 baseline already there. The
    x64 one is the wrong one, whichever came first: ntsleuth-arm64.exe gives the arm64 view by construction on an
    ARM64 host, it is the emulated x64 binary that may not have seen its own. So the arm64 baseline stays and the x64
    one goes, and the x64 view is recorded as not distinguishable, as the other order does."""
    path = _same_view_baseline(parsed, build, "x64")
    if path is None:
        return
    removed = True
    try:
        os.remove(path)
    except OSError:
        removed = False
    why = (f"the x64 view is not distinguishable on this host: the x64 baseline of build {build} had the same RVAs "
           f"and stub bytes as the arm64 one, so ntsleuth-x64.exe had not seen the x64 ntdll.dll. "
           + ("It was removed; emulated x64 samples are not measured" if removed else
              f"It could not be removed: delete {os.path.basename(path)} by hand. It is not used meanwhile, its stubs "
              f"do not have the x64 shape, so emulated x64 samples are not measured"))
    with _syscall_extract_lock:
        _syscall_extract_state["failed"][(build, "x64")] = (time.time(), why)
        _syscall_extract_state["indistinguishable"].add((build, "x64"))


def _extract_baseline(view, symbols, build):
    """Extract the baseline of `view` with NTSleuth and store it as the one of `build`, the build the caller is
    keyed by, where the web UI reads it. True when it did; False when NTSleuth is not installed for that view.
    Raises RuntimeError with the reason when the run fails: nothing is stored then."""
    exe = _ntsleuth_exe(view)
    if not os.path.isfile(exe):
        return False
    # NTSleuth writes output/syscalls.json beside where it runs; a file left by an earlier run must not pass
    output = os.path.join(NTSLEUTH_DIR, "output", "syscalls.json")
    try:
        os.remove(output)
    except OSError:
        pass
    try:
        proc = _run_cmd(_ntsleuth_args(view, symbols), timeout=SYSCALL_EXTRACT_TIMEOUT, cwd=NTSLEUTH_DIR)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"NTSleuth timed out ({SYSCALL_EXTRACT_TIMEOUT}s)") from None
    if proc.returncode != 0:
        tail = ((proc.stderr or proc.stdout or "").strip().splitlines() or [""])[-1][:300]
        raise RuntimeError(f"NTSleuth exited with {proc.returncode}: {tail}")
    try:
        with open(output, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"NTSleuth wrote no usable JSON: {exc}") from None
    entries = payload.get("syscalls") if isinstance(payload, dict) else payload
    document = {"symbols": bool(symbols), "syscalls": entries}
    try:
        parsed = syscall_baseline.parse_baseline(document, build, view)
    except syscall_baseline.BaselineError as exc:
        raise RuntimeError(str(exc)) from None
    if not parsed.syscalls:
        raise RuntimeError("NTSleuth's output holds no usable syscall")
    if view == "x64":
        _refuse_arm64_lookalike(parsed, build)
    try:
        syscall_baseline.check_view_shape(parsed)
    except syscall_baseline.BaselineError as exc:
        raise RuntimeError(f"NTSleuth's output is not stored: {exc}") from None
    os.makedirs(NTSLEUTH_BASELINE_DIR, exist_ok=True)
    target = os.path.join(NTSLEUTH_BASELINE_DIR, f"ntsleuth-{build}-{view}.json")
    with open(target + ".tmp", "w", encoding="utf-8") as fh:
        json.dump(document, fh)
    os.replace(target + ".tmp", target)
    if view == "arm64":
        _drop_x64_lookalike(parsed, build)
    return True


def _syscall_extract_job(build, view):
    key = (build, view)
    why = None
    same_view = False
    try:
        with _syscall_extract_serial:
            if not _extract_baseline(view, _symbol_server_reachable(), build):
                why = f"NTSleuth is not installed for the {view} view ({_ntsleuth_exe(view)})"
    except Exception as exc:
        why = str(exc) or type(exc).__name__
        same_view = isinstance(exc, _ViewNotDistinguishable)
    with _syscall_extract_lock:
        _syscall_extract_state["running"].discard(key)
        _syscall_extract_state["indistinguishable"].discard(key)
        if why is None:
            _syscall_extract_state["failed"].pop(key, None)
        else:
            _syscall_extract_state["failed"][key] = (time.time(), why)
            if same_view:
                _syscall_extract_state["indistinguishable"].add(key)


def _start_baseline_extraction(build, view):
    """Extract the baseline of `build` and `view` in a thread of its own, as a request must not wait for NTSleuth.
    False when one is running for that pair already, or failed too recently to try again: any number of requests
    that find the baseline missing start one run between them. Nothing starts while tools are being updated: the
    update replaces the NTSleuth binary, and a GET, which the maintenance gate lets through, may not run it."""
    key = (build, view)
    if _updating_tools():
        return False
    with _syscall_extract_lock:
        state = _syscall_extract_state
        failed = state["failed"].get(key)
        if key in state["running"] or (failed and time.time() - failed[0] < SYSCALL_EXTRACT_RETRY):
            return False
        state["running"].add(key)
        state["thread"] = threading.Thread(target=_syscall_extract_job, args=(build, view),
                                           name="syscall-baseline", daemon=True)
        state["thread"].start()
    return True


def _forget_extraction_failure(build, view):
    """A usable baseline of `build` and `view` is there: an earlier failure to extract it is refuted, whoever wrote
    the file (the installer writes it without the web UI). Kept, it would contradict the baseline in the status,
    hold back a retry and name a reason that no longer holds."""
    with _syscall_extract_lock:
        _syscall_extract_state["failed"].pop((build, view), None)
        _syscall_extract_state["indistinguishable"].discard((build, view))


def _load_syscall_baseline(path):
    """The baseline in `path`, read again only when the file changed. One that loads clears the failure record of
    its build and view."""
    try:
        info = os.stat(path)
    except OSError as exc:
        raise syscall_baseline.BaselineError(f"cannot read baseline {path}: {exc}") from exc
    stamp = (info.st_mtime_ns, info.st_size)
    with _syscall_baselines_lock:
        hit = _syscall_baselines.get(path)
        if not hit or hit[0] != stamp:
            # a file that cannot be loaded is remembered too, or every request would parse it again
            try:
                hit = (stamp, syscall_baseline.load_baseline(path))
            except syscall_baseline.BaselineError as exc:
                hit = (stamp, exc)
            _syscall_baselines[path] = hit
        loaded = hit[1]
    if isinstance(loaded, syscall_baseline.BaselineError):
        raise syscall_baseline.BaselineError(str(loaded))
    _forget_extraction_failure(loaded.build, loaded.view)
    return loaded


def _syscall_extracting():
    """Whether NTSleuth is being run for a baseline. A tool update must wait for it: it replaces the binary."""
    with _syscall_extract_lock:
        return bool(_syscall_extract_state["running"])


def _updating_tools():
    manager = _update_manager
    return manager is not None and bool(manager.maintenance)


def _syscall_extraction_note(build, view):
    if _updating_tools():
        return " Tool updates are running: no extraction is started while NTSleuth is being updated."
    with _syscall_extract_lock:
        if (build, view) in _syscall_extract_state["running"]:
            return " It is being extracted in the background, try again in a few seconds."
        failed = _syscall_extract_state["failed"].get((build, view))
        same_view = (build, view) in _syscall_extract_state["indistinguishable"]
    if failed and same_view:
        return f" {failed[1][:1].upper()}{failed[1][1:]}."
    return f" The last extraction failed: {failed[1]}." if failed else ""


def _syscall_baseline_for(view, extract=True):
    """`(baseline, None)` for `view` on this system's build, or `(None, why)`. A baseline of another build is no
    baseline: its RVAs are about other bytes. When there is none for this build, one is extracted in the
    background, unless `extract` is False: a detonation does not start NTSleuth."""
    if view not in SYSCALL_BASELINE_VIEWS:
        return None, f"there is no syscall baseline for the {view or 'unknown'} view"
    build = _current_os_build()
    if not build:
        return None, "no syscall baseline can be chosen: the build of this system cannot be determined"
    path = syscall_baseline.find_baseline(NTSLEUTH_BASELINE_DIR, build, view)
    if path is None:
        if extract:
            _start_baseline_extraction(build, view)
        return None, (f"no syscall baseline for build {build}, view {view}."
                      + _syscall_extraction_note(build, view))
    try:
        return _load_syscall_baseline(path), None
    except syscall_baseline.BaselineError as exc:
        return None, (f"the syscall baseline is unusable: {exc}. It is not extracted again by itself: delete "
                      f"{os.path.basename(path)} in {NTSLEUTH_BASELINE_DIR} to have it extracted anew.")


def _get_syscall_baseline(view):
    """The baseline of `view` for this system's build, or None."""
    return _syscall_baseline_for(view)[0]


class _SyscallRouteError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


@app.errorhandler(_SyscallRouteError)
def _syscall_route_error(exc):
    return jsonify({"error": str(exc)}), exc.status


def _syscall_view_param(raw):
    """The view of a request: one of SYSCALL_VIEWS, this host's own when none is given."""
    if raw in (None, ""):
        return _syscall_default_view()
    if raw not in SYSCALL_VIEWS:
        raise _SyscallRouteError("view must be one of " + ", ".join(SYSCALL_VIEWS))
    return raw


def _syscall_int_param(raw, name, default, low, high):
    if raw in (None, ""):
        return default
    try:
        value = int(raw)
    except (TypeError, ValueError):
        raise _SyscallRouteError(f"{name} must be an integer") from None
    return max(low, min(value, high))


def _syscall_flag_param(raw, name):
    """A request flag: 1 or true, 0 or false; absent is false. Anything else is refused, not guessed at."""
    if raw in (None, "", "0", "false"):
        return False
    if raw in ("1", "true"):
        return True
    raise _SyscallRouteError(f"{name} must be 0 or 1")


def _syscall_body():
    data = request.get_json(silent=True) if request.is_json else request.form
    return data if hasattr(data, "get") else {}


def _syscall_pid(raw):
    try:
        pid = int(raw)
    except (TypeError, ValueError):
        pid = 0
    if isinstance(raw, bool) or not 0 < pid < 2 ** 32:
        raise _SyscallRouteError("pid must be a positive integer")
    return pid


def _syscall_modules(raw):
    """The modules to measure, ntdll alone unless the request names more (a list, or names separated by commas)."""
    if raw in (None, "", []):
        return ("ntdll.dll",)
    names = raw.split(",") if isinstance(raw, str) else raw
    if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
        raise _SyscallRouteError("modules must be a list of module names")
    modules = tuple(dict.fromkeys(n.strip().lower() for n in names))
    if not modules or not set(modules) <= set(SYSCALL_MODULES):
        raise _SyscallRouteError("modules must be among " + ", ".join(SYSCALL_MODULES))
    return modules


def _syscall_target(pid):
    """`(view, baseline)` for the process `pid`, or a refusal naming what is missing."""
    view = _syscall_view_for_pid(pid)
    if view is None:
        raise _SyscallRouteError(f"cannot choose a syscall baseline: the architecture of process {pid} is "
                                 "unknown (it is gone, or its image cannot be read)")
    baseline, why = _syscall_baseline_for(view)
    if baseline is None:
        raise _SyscallRouteError(why)
    return view, baseline


def _syscall_identity(pid):
    """What findings of a process are keyed by: its image path, as for the other memory scanners."""
    return _image_path_for_pid(pid) or _image_name_for_pid(pid)


class _SyscallTimeout(Exception):
    pass


class _DeadlineReader(syscall_scan.ProcessReader):
    """`reader` until `deadline` (time.monotonic), then a process that reads nothing. A read cannot be cancelled
    from outside, so the scan stops by finding nothing more to read, and `expired` says that it did."""

    def __init__(self, reader, deadline):
        self._reader, self._deadline, self.expired = reader, deadline, False

    def _live(self):
        if time.monotonic() >= self._deadline:
            self.expired = True
        return not self.expired

    def view(self):
        return self._reader.view()

    def build(self):
        return self._reader.build()

    def modules(self):
        return self._reader.modules() if self._live() else None

    def modules_whole(self):
        return self._reader.modules_whole() if self._live() else None

    def read(self, addr, size):
        return self._reader.read(addr, size) if self._live() else None

    def region(self, addr):
        return self._reader.region(addr) if self._live() else None


def _open_syscall_reader(pid, view, build):
    return syscall_scan.Win32Reader(pid, view, build)


def _syscall_scan_running():
    """Whether a syscall scan is reading a process. Also one whose request has given up waiting: its thread
    holds the process open until its reader returns."""
    with _syscall_scans_lock:
        return _syscall_scans > 0


def _syscall_read_process(pid, view, build, work):
    """`work(reader)` on a thread of its own, for the process `pid`, within SYSCALL_SCAN_TIMEOUT.

    `measure` and the stub search have no clock, so the limit is kept here: the request waits for the thread
    for that long, and a reader that is past its deadline reads nothing, which ends the work. Raises
    _SyscallRouteError for a refusal, a process that cannot be opened, or a scan that ran out of time."""
    global _syscall_scans
    box = {}
    deadline = time.monotonic() + SYSCALL_SCAN_TIMEOUT

    def job():
        global _syscall_scans
        try:
            with _open_syscall_reader(pid, view, build) as reader:
                guard = box["guard"] = _DeadlineReader(reader, deadline)
                box["result"] = work(guard)
        except Exception as exc:
            box["error"] = exc
        finally:
            with _syscall_scans_lock:
                _syscall_scans -= 1

    with _syscall_scans_lock:
        _syscall_scans += 1
    try:
        thread = threading.Thread(target=job, name="syscall-scan", daemon=True)
        thread.start()
    except BaseException:
        with _syscall_scans_lock:
            _syscall_scans -= 1
        raise
    thread.join(SYSCALL_SCAN_TIMEOUT + SYSCALL_SCAN_GRACE)
    error = box.get("error")
    if isinstance(error, syscall_scan.ScanRefused):
        raise _SyscallRouteError(error.reason)
    if isinstance(error, OSError):
        raise _SyscallRouteError(f"cannot read process {pid}: {error}")
    if error is not None:
        raise error
    if thread.is_alive() or "result" not in box or box["guard"].expired:
        raise _SyscallRouteError(f"the scan of process {pid} timed out ({SYSCALL_SCAN_TIMEOUT}s)", 504)
    return box["result"]


def _syscall_measure(pid, modules, allowlist=None):
    """`(measurement, view, build, process)` of the stubs of `modules` in the process `pid`."""
    view, baseline = _syscall_target(pid)
    build = _current_os_build()
    measured = _syscall_read_process(
        pid, view, build,
        lambda reader: syscall_scan.measure(baseline, reader, view, build, modules, allowlist))
    return measured, view, build


def _syscall_measurements():
    """The syscall scans the history kept, newest first, as the list that names one.

    The history is where a measurement outlives both its process and a restart of the web UI: the stage's own cache
    is in memory and keyed by pid. Only what the control needs to name a measurement goes in - never the result,
    which carries every deviation of some 2,000 stubs.
    """
    out = []
    for entry in _load_scan_history():
        if not isinstance(entry, dict) or (entry.get("tool") or "") != "Syscalls":
            continue
        result = entry.get("result")
        if not isinstance(result, dict) or not isinstance(result.get("counts"), dict):
            continue
        process = str(result.get("process") or "")
        out.append({
            "id": entry.get("id") or "",
            "at": entry.get("timestamp") or "",
            "pid": result.get("pid"),
            "process": os.path.basename(process.replace("\\", "/")) or (entry.get("filename") or ""),
            "build": result.get("build") or "",
            "view": result.get("view") or "",
            "counts": result.get("counts"),
            "partial": bool(result.get("partial")),
        })
    return out


@app.route("/api/syscalls/measurements")
def api_syscalls_measurements():
    """The syscall scans the history kept, to put one on the map. The list names them; it does not carry them."""
    return jsonify({"measurements": _syscall_measurements()})


@app.route("/api/syscalls/measurement")
def api_syscalls_measurement():
    """One measurement the history kept, shaped like a scan so the map needs no second way to read it.

    `states` is rebuilt from the deviations against the baseline of the measurement's own build and view, and only
    when the count adds up (syscall_scan.states_from_deviations). Where it cannot be, `states` is null and `problem`
    says why, while the figures and deviations the scan recorded still travel: they are its own either way. `live`
    is false and `measured_at` says when, because nothing here may read as a scan of now.
    """
    wanted = (request.args.get("id") or "").strip()
    if not wanted or len(wanted) > 64 or not re.fullmatch(r"[A-Za-z0-9_-]+", wanted):
        return jsonify({"error": "Provide the id of a measurement"}), 400
    entry = next((e for e in _load_scan_history()
                  if isinstance(e, dict) and (e.get("tool") or "") == "Syscalls" and e.get("id") == wanted), None)
    if entry is None:
        return jsonify({"error": f"no syscall measurement {wanted} in the scan history"}), 404
    result = entry.get("result") if isinstance(entry.get("result"), dict) else {}
    view, build = result.get("view") or "", result.get("build") or ""
    modules = tuple(m for m in (result.get("modules") or ("ntdll.dll",)) if isinstance(m, str))
    states, problem = None, None
    baseline = None
    if view in SYSCALL_BASELINE_VIEWS and build:
        path = syscall_baseline.find_baseline(NTSLEUTH_BASELINE_DIR, build, view)
        if path is None:
            problem = (f"this system has no syscall baseline for build {build}, view {view}: the stubs of another "
                       "build are numbered differently, so its map cannot be drawn here")
        else:
            try:
                baseline = _load_syscall_baseline(path)
            except syscall_baseline.BaselineError as exc:
                problem = f"the syscall baseline of build {build} ({view}) is unusable: {exc}"
    else:
        problem = f"the measurement names no usable build and view (build {build or '?'}, view {view or '?'})"
    if baseline is not None:
        states, problem = syscall_scan.states_from_deviations(
            baseline, modules, result.get("deviations"), result.get("counts") or {})
        states = states or None
    return jsonify({**{k: v for k, v in result.items() if k != "states"},
                    "id": entry.get("id") or "", "measured_at": entry.get("timestamp") or "",
                    "live": False, "states": states, "problem": problem})


def _syscall_stage_enabled():
    """False when the detonation's syscall stage is switched off for the whole web UI: TDC_NO_SYSCALL_STAGE=1."""
    return os.environ.get("TDC_NO_SYSCALL_STAGE") != "1"


def _syscall_baseline_present():
    """Whether a baseline of this system's build exists for some view. Measuring needs the baseline file alone:
    NTSleuth, the binary, is needed only to make one."""
    build = _current_os_build()
    return bool(build) and any(syscall_baseline.find_baseline(NTSLEUTH_BASELINE_DIR, build, view)
                               for view in SYSCALL_BASELINE_VIEWS)


def _syscall_stage_available():
    """Whether a detonation has a syscall stage to run: it is not switched off and there is a baseline to measure by."""
    return _syscall_stage_enabled() and _syscall_baseline_present()


def _syscall_stage_file(path, baseline):
    """`(hits, info)`: the stubs the file at `path` carries and what is known of the search. A file that cannot be
    searched is a note in `info`. The names the file holds (imports and exports) are passed raw and expanded through
    the Win32 to Nt table: only the expanded set can prove a bypass, and only for a syscall a curated row leads to.
    The file speaks for the sample alone; its process memory, searched beside it, speaks for everything loaded there
    and proves only when the binary graph holds every loaded module (_syscall_search_process)."""
    if not isinstance(path, str) or not path:
        return [], {"skipped": "the path of the sample is not known"}
    real = _readable_path(path)
    if real is None:
        return [], {"skipped": "the sample is outside the folders the web UI reads"}
    try:
        if os.path.getsize(real) > SYSCALL_FILE_MAX:
            return [], {"skipped": f"the sample is larger than {SYSCALL_FILE_MAX // (1024 * 1024)} MB"}
        with open(real, "rb") as fh:
            content = fh.read()
    except OSError as exc:
        return [], {"skipped": f"the sample cannot be read: {exc.strerror or exc}"}
    hits, imports, doors_note = _syscall_search_file(content, baseline)
    return hits, {"path": real, "size": len(content), "imports_read": imports is not None,
                  "doors_complete": not doors_note, "doors_note": doors_note}


def _syscall_stage(pid, path):
    """The syscall scan of a detonated process: its stubs measured against the baseline, the stubs it carries
    outside ntdll, and the stubs the sample file carries. Raises _SyscallRouteError for what it cannot do."""
    view = _syscall_view_for_pid(pid)
    if view is None:
        raise _SyscallRouteError(f"the architecture of process {pid} is unknown (it is gone, or its image cannot "
                                 "be read)")
    baseline, why = _syscall_baseline_for(view, extract=False)
    if baseline is None:
        raise _SyscallRouteError(why)
    build = _current_os_build()
    identity = _syscall_identity(pid)
    modules = _syscall_modules(None)
    measured = _syscall_read_process(
        pid, view, build,
        lambda reader: syscall_scan.measure(baseline, reader, view, build, modules, _get_hook_allowlist()))
    # the process first, while it is as the detonation left it. Its private memory is not the sample's alone: a stub
    # there proves a bypass only against the doors of every loaded module, and stays a hint while one is unknown
    try:
        image_path = _image_path_for_pid(pid)
        imports = _pe_import_names_of_file(image_path)
        found, doors_note = _syscall_search_process(pid, view, build, baseline, image_path, imports)
        # StubScan's own attributes are lost to list() and json.dumps: they become keys here
        in_process = {"hits": list(found), "partial": found.partial, "imports_read": imports is not None,
                      "doors_complete": not doors_note, "doors_note": doors_note,
                      "regions_searched": found.regions_searched, "note": found.note}
    except Exception as exc:
        in_process = {"hits": [], "error": str(exc)}
    file_hits, in_file = _syscall_stage_file(path, baseline)
    in_file["hits"] = list(file_hits)
    findings = memory_evidence.collect({"syscall_scan": measured}, process=identity)
    # the file's copies decide a finding's answer whatever their place in the list (the weakest claim among them,
    # Ruling 72): the file speaks for the sample itself, the process for everything loaded beside it
    findings += memory_evidence.from_direct_stubs(in_file["hits"] + in_process["hits"], identity)
    return _syscall_mark_unobserved({
        **{k: v for k, v in measured.items() if k != "states"},
        "tool": "Syscalls", "pid": pid, "process": identity, "modules": list(modules),
        "stubs": {"process": in_process, "file": in_file},
        "evidence_findings": findings,
        "evidence": memory_evidence.score(findings, baseline=_memory_baseline)})


def _run_syscall_stage(pid, path, notes=None):
    """The syscall stage of a detonation, or None when it skips itself, the reason appended to `notes`.

    It never raises and starts no extraction: switched off, without a baseline of this build and view (one being
    extracted is not one yet), for a process that is gone or cannot be read, or for a scan that runs out of time,
    a detonation goes on without it. NTSleuth itself is not needed: only the baseline it once made. `path` is the
    sample's file, searched for stubs as well."""
    def skip(why):
        if notes is not None:
            notes.append(why)
        return None

    if not _syscall_stage_enabled():
        return skip("the syscall stage is switched off (TDC_NO_SYSCALL_STAGE)")
    try:
        return _syscall_stage(pid, path)
    except _SyscallRouteError as exc:
        return skip(str(exc))
    except Exception as exc:
        return skip(f"the syscall scan failed: {exc}")


def _syscall_stage_entry(entry):
    """`entry`, a stored result of the stage, when the scan ran; None for one that skipped or failed."""
    return entry if isinstance(entry, dict) and "evidence_findings" in entry else None


def _syscall_stage_findings(entry):
    """The findings of a stored result of the stage."""
    entry = _syscall_stage_entry(entry)
    return list(entry["evidence_findings"] or []) if entry else []


@app.route("/api/syscalls/status")
def api_syscalls_status():
    """Whether NTSleuth is installed, which baselines exist and whether one is being extracted."""
    build = _current_os_build()
    executables = {view: os.path.isfile(_ntsleuth_exe(view)) for view in SYSCALL_BASELINE_VIEWS}
    try:
        names = sorted(os.listdir(NTSLEUTH_BASELINE_DIR))
    except OSError:
        names = []
    baselines = []
    for name in names:
        parsed = syscall_baseline.parse_baseline_name(name)
        if parsed is None:
            continue
        entry = {"file": name, "build": parsed[0], "view": parsed[1], "current": parsed[0] == build}
        try:
            loaded = _load_syscall_baseline(os.path.join(NTSLEUTH_BASELINE_DIR, name))
        except syscall_baseline.BaselineError as exc:
            entry.update(symbols=None, error=str(exc),
                         note="This file is unusable and is not replaced automatically: delete it to have the "
                              "baseline extracted again.")
        else:
            entry.update(symbols=loaded.symbols, syscalls=len(loaded.syscalls))
            if not loaded.symbols:
                entry["note"] = _SYSCALL_PARAMETERS_NOTE
        baselines.append(entry)
    with _syscall_extract_lock:
        running = sorted(_syscall_extract_state["running"])
        failed = sorted((k, v) for k, v in _syscall_extract_state["failed"].items())
        same_view = set(_syscall_extract_state["indistinguishable"])
    return jsonify({
        "installed": any(executables.values()),
        "path": NTSLEUTH_DIR,
        "executables": executables,
        "build": build,
        "machine": platform.machine(),
        "default_view": _syscall_default_view(),
        "baselines": baselines,
        "extraction": {
            "running": [{"build": b, "view": v} for b, v in running],
            # indistinguishable: not a failed run but the x64 binary seeing the arm64 view, so no x64 baseline
            "failed": [{"build": b, "view": v, "reason": why, "indistinguishable": (b, v) in same_view}
                       for (b, v), (_, why) in failed],
        },
    })


@app.route("/api/syscalls/baseline")
def api_syscalls_baseline():
    """The syscall catalog of a view, filtered and in pages. Params: view, query, module, offset, limit, lean.

    With `lean=1` each item is its name, module and number: what a map of all of them draws, without the
    parameters and stub bytes, which `/api/syscalls/<name>` gives for one syscall."""
    view = _syscall_view_param(request.args.get("view"))
    lean = _syscall_flag_param(request.args.get("lean"), "lean")
    baseline, why = _syscall_baseline_for(view)
    if baseline is None:
        return jsonify({"error": why, "view": view}), 503
    page = syscall_baseline.catalog(
        baseline, query=(request.args.get("query") or "")[:100], module=(request.args.get("module") or "")[:64],
        offset=_syscall_int_param(request.args.get("offset"), "offset", 0, 0, 10 ** 9),
        limit=_syscall_int_param(request.args.get("limit"), "limit", 200, 0, SYSCALL_PAGE_MAX), lean=lean)
    page.update(build=baseline.build, view=baseline.view, symbols=baseline.symbols,
                skipped=len(baseline.skipped), shadowed=len(baseline.shadowed))
    return jsonify(page)


@app.route("/api/syscalls/<name>")
def api_syscalls_lookup(name):
    """One syscall with its parameters and stub, found under its Nt or its Zw name (the baseline holds one of the two;
    a hit and the graph name it by its Nt name). Param: view."""
    view = _syscall_view_param(request.args.get("view"))
    baseline, why = _syscall_baseline_for(view)
    if baseline is None:
        return jsonify({"error": why, "view": view}), 503
    sc = syscall_baseline.find(baseline, name)
    if sc is None:
        return jsonify({"error": f"unknown syscall {name[:100]}", "view": view}), 404
    return jsonify({**syscall_baseline.describe(sc), "build": baseline.build, "view": baseline.view,
                    "prefix_len": syscall_baseline.stub_prefix_len(sc, baseline.view)})


@app.route("/api/syscalls/scan", methods=["POST"])
def api_syscalls_scan():
    """Measure the syscall stubs of a process against the baseline. Params: pid, modules (ntdll.dll, win32u.dll).

    The measurement, scored in the evidence model. A scan that takes longer than SYSCALL_SCAN_TIMEOUT is a 504."""
    data = _syscall_body()
    pid = _syscall_pid(data.get("pid"))
    modules = _syscall_modules(data.get("modules"))
    measured, view, build = _syscall_measure(pid, modules, _get_hook_allowlist())
    process = _syscall_identity(pid)
    findings = memory_evidence.collect({"syscall_scan": measured}, process=process)
    result = _syscall_mark_unobserved({**measured, "tool": "Syscalls", "pid": pid, "process": process,
                                       "modules": list(modules),
                                       "evidence": memory_evidence.score(findings, baseline=_memory_baseline)})
    # the history keeps what a timeline row expands to, not the state of every one of some 2,000 stubs
    _record_scan("Syscalls", f"PID {pid}", {k: v for k, v in result.items() if k != "states"})
    return jsonify(result)


def _syscall_expanded_imports(imports):
    """The keywords of a stub search for the import table `imports`: the table expanded through the curated Win32
    to Nt table, and the syscalls that table leads to. Without an import table, or without the curated table, both
    are None and every hit stays a hint."""
    if imports is None:
        return {"expanded_imports": None, "covered": None}
    try:
        table = win32_to_nt.load_table()
    except win32_to_nt.TableError as exc:
        print(f"[syscalls] the Win32 to Nt table is unusable, every stub stays a hint: {exc}")
        return {"expanded_imports": None, "covered": None}
    return {"expanded_imports": table.expand(imports), "covered": table.covered}


def _syscall_image_record(path):
    """The record of the process image at `path`, read as binary_graph reads a System32 binary (imports by ordinal and
    a table cut short kept as such); None when it cannot be read or is larger than SYSCALL_FILE_MAX."""
    if not isinstance(path, str) or not path:
        return None
    try:
        if os.path.getsize(path) > SYSCALL_FILE_MAX:
            return None
        return binary_graph.extract_binary(path)
    except (OSError, binary_graph.ExtractError):
        return None


def _syscall_module_identity(listed):
    return None if listed is None else sorted((str(m.get("path")), m.get("base")) for m in listed)


def _syscall_imported_by(hit, doors):
    name = hit.get("syscall")
    if not isinstance(name, str):
        return False
    return name in doors or (name.startswith("Nt") and "Zw" + name[2:] in doors)


def _syscall_search_process(pid, view, build, baseline, image_path, imports):
    """`(found, doors_note)`: the stub search of the process `pid`, and why it could not prove, "" when it could.

    A stub in private memory is judged against the union of the doors every loaded module imports
    (binary_graph_query.doors_of_process), never against the image's table alone: the memory is not the image's
    alone. The union needs the binary graph of this system, which is taken as it is and never built from here, and
    is taken from the module list of the reader that searches, before the search and again after it, as
    `modules_whole`: a list the reader thinned (a module whose information or name it could not read) is no list,
    and neither is an empty one.

    The denominator covers every module loaded at any point of the search, so it is the union over both lists: a
    module loaded only for a while still had its doors in the address space, and may be the stub's author. A module
    of either list the cache does not cover makes the union incomplete, and a list that cannot be had after the
    search does too. Both calls are needed; one would miss what came or went while the search ran."""
    graph, _ = _binary_graph_for(start_build=False)
    table, why = None, ""
    if graph is None:
        why = "there is no binary graph of this system to read the imports of the loaded modules from"
    else:
        try:
            table = win32_to_nt.load_table()
        except win32_to_nt.TableError as exc:
            why = f"the Win32 to Nt table is unusable: {exc}"
    image = _syscall_image_record(image_path) if table is not None else None

    def work(reader):
        doors, note = None, why
        listed = reader.modules_whole() if table is not None else None
        if table is not None:
            doors, note = binary_graph_query.doors_of_process(graph, listed, table, view=view,
                                                              image_path=image_path, image=image)
        keywords = {"expanded_imports": doors, "covered": table.covered} if doors is not None else {}
        found = syscall_scan.find_stubs_in_process(reader, baseline, imports, **keywords)
        if doors is None:
            return found, note
        after = reader.modules_whole()
        if _syscall_module_identity(after) == _syscall_module_identity(listed):
            return found, note
        # the first list was found complete and its doors applied during the search, so over both lists the
        # question left is the second one's; listed + after says the rule, and changes no answer beside after alone
        if not after:
            # an empty list is no list: nothing is known of what loaded while the search ran
            doors, note = None, "the modules of the process could not be listed again after the search"
        else:
            doors, note = binary_graph_query.doors_of_process(graph, listed + after, table, view=view,
                                                              image_path=image_path, image=image)
            if doors is None:
                note = f"the modules of the process changed during the search: {note}"
        # only ever weaker: a proof becomes a hint, or the door a module loaded meanwhile brought
        for hit in found:
            if hit.get("import_present") is False:
                hit["import_present"] = None if doors is None else _syscall_imported_by(hit, doors)
        return found, note

    return _syscall_read_process(pid, view, build, work)


def _pe_import_names_of_file(path):
    """The import table of the PE at `path` (a process image), None when it cannot be read or is too large."""
    if not isinstance(path, str) or not path:
        return None
    try:
        if os.path.getsize(path) > SYSCALL_FILE_MAX:
            return None
        with open(path, "rb") as fh:
            return _pe_import_names(fh.read())
    except OSError:
        return None


def _syscall_search_file(content, baseline):
    """`(hits, imports, doors_note)`: the stub search of a file's bytes, judged against its import table run through
    the Win32 to Nt table, that table (None when the file is no PE that can be read), and why no absence could be
    claimed, "" when one could.

    The file is read by binary_graph's reader (_pe_sample_record), as process mode reads its image: a directory
    pefile refused leaves the table unread (None), and a record cut short keeps its True but claims no absence.

    An import by ordinal is named through the binary graph (binary_graph_query.name_ordinal_imports), never built
    from here. One it cannot name may be a door: the hits keep their True, and no stub becomes a proof.

    A stub that is the body of an export under its own Nt or Zw name is the documented path itself, a copy of ntdll,
    and is imported (True): one that starts at the export's address or less than one stub's read length after it.
    Nothing else in the export table counts: the author of a sample writes it, so a door name or the Nt name pointing
    anywhere but at the stub would buy off the proof for one line.

    A view the file's machine does not match claims no absence and reads no export: the export table describes the
    native view only (an ARM64X ntdll names its ARM64 stubs, not its x64 ones)."""
    info, why = _pe_sample_record(content)
    imports = _record_import_names(info) if info is not None else None
    # the reader's reason says what happened: no PE at all, or which of its directories pefile refused
    doors_note = "" if info is not None else f"the file cannot be read as a PE: {why}"
    named = set()
    if info is not None:
        if any(f.startswith("#") for functions in info.imports.values() for f in functions):
            graph, _ = _binary_graph_for(start_build=False)
            named, doors_note = binary_graph_query.name_ordinal_imports(graph, info.imports, view=baseline.view)
        if named:
            imports = imports | named
        if info.partial:
            cut = "a table (import, delay-load or export) of the file was cut short when it was read"
            doors_note = f"{cut}; {doors_note}" if doors_note else cut
    # Ruling 70: the export table pefile reads describes the code of the file's own machine. On an ARM64X image
    # (Machine ARM64) the x64 stubs lie elsewhere, so a stub found in a view the machine does not match cannot be
    # matched against it: the denominator is unreadable, no absence is claimed. A True of the imports still stands
    foreign = info is not None and info.machine != baseline.view
    if foreign:
        other = (f"the file's machine is {info.machine} and the view searched is {baseline.view}: its export table "
                 f"describes the file's native view (as on an ARM64X image), so a stub found in another view cannot "
                 f"be matched against it")
        doors_note = f"{other}; {doors_note}" if doors_note else other
    keywords = _syscall_expanded_imports(imports)
    # what could not be named, or was lost when a table was cut short, may be the door: nothing is claimed absent
    if (named is None or foreign or (info is not None and info.partial)) and keywords["covered"] is not None:
        keywords["covered"] = frozenset()
    hits = syscall_scan.find_stubs_in_bytes(content, baseline, imports, **keywords)
    exported = _pe_export_offsets(content) if imports is not None and not foreign else {}
    # Ruling 71: the stub is the body of the export, so inside it, not only at its first byte (arm64 ntdll has a
    # second SVC 16 bytes into NtUnmapViewOfSection). The bound is one stub's read length of the view: with none, any
    # stub after an export would match it, and the rescue would buy off every proof behind a single Nt export
    span = syscall_baseline.READ_LEN.get(baseline.view, 0)
    for hit in hits:
        name, at = hit.get("syscall"), hit.get("offset")
        hit["own_export"] = False
        if hit.get("import_present") is True or not isinstance(name, str) or not name.startswith("Nt"):
            continue
        if not isinstance(at, int):
            continue
        starts = (exported.get(alias) for alias in (name, "Zw" + name[2:]))
        if any(isinstance(start, int) and 0 <= at - start < span for start in starts):
            hit["import_present"] = True
            hit["own_export"] = True
    return hits, imports, doors_note


def _pe_export_offsets(data):
    """Each name a PE exports with the file offset its address resolves to; {} when there is none or the table cannot
    be read. A forwarded export, or one outside the file, has no offset and is left out."""
    try:
        import pefile
        pe = pefile.PE(data=data, fast_load=True)
        try:
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
            out = {}
            for sym in getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", None) or []:
                if not sym.name or sym.forwarder or not sym.address:
                    continue
                try:
                    out[sym.name.decode("ascii", "replace")] = pe.get_offset_from_rva(sym.address)
                except Exception:
                    continue
            return out
        finally:
            pe.close()
    except Exception:
        return {}


def _pe_sample_record(data):
    """`(record, why)`: a sample's bytes read by binary_graph's reader, the one process mode reads its image and the
    loaded modules with, or `(None, the reason)` when it yields no record. A declared import, delay-load or export
    directory pefile refused yields none, so an unread table never reads as one that imports nothing; one cut short
    yields a record marked partial."""
    try:
        return binary_graph.extract_bytes(data, "sample"), ""
    except binary_graph.ExtractError as exc:
        return None, str(exc)


def _record_import_names(info):
    """The names `info` imports, delay-loaded ones included; its imports by ordinal ("#<n>") are left to the graph.
    Expanded through the Win32 to Nt table the set can say that a function is not imported, so a function the sample
    delay-loads has to be in it: it is a path the sample has."""
    return {f for functions in info.imports.values() for f in functions if not f.startswith("#")}


def _pe_import_names(data):
    """The names a PE imports (_record_import_names), None when `data` yields no record (_pe_sample_record)."""
    info, _ = _pe_sample_record(data)
    return None if info is None else _record_import_names(info)


@app.route("/api/syscalls/stubs", methods=["POST"])
def api_syscalls_stubs():
    """Search for syscall stubs outside ntdll: in a running process (pid) or in a file (path, with view).

    Each hit names the syscall of its number. For a file `import_present` is tri-state: False for a syscall a curated
    Win32 to Nt row leads to and the file's imports and exports, expanded through that table, do not hold (a proven
    bypass); True for one they hold; None where no row leads to the syscall, the file is no PE that can be read, a
    table of it was cut short, or it imports by an ordinal the binary graph cannot name (see
    syscall_scan.find_stubs_in_bytes). For a process it is judged against the doors every loaded module imports
    (_syscall_search_process): False only when the binary graph of this system holds every loaded module and none of
    them, the image included, imports a door to the syscall; True when one does, or the image imports the function;
    None otherwise. `doors_complete` says whether that union could be built, and `doors_note` why not."""
    data = _syscall_body()
    pid_given, path_given = data.get("pid") not in (None, ""), data.get("path") not in (None, "")
    if pid_given == path_given:
        raise _SyscallRouteError("give a pid or a path")
    if pid_given:
        pid = _syscall_pid(data.get("pid"))
        view, baseline = _syscall_target(pid)
        build = _current_os_build()
        # the raw table of the image can say that the function is imported as well, without the binary graph too
        image_path = _image_path_for_pid(pid)
        imports = _pe_import_names_of_file(image_path)
        found, doors_note = _syscall_search_process(pid, view, build, baseline, image_path, imports)
        process = _syscall_identity(pid)
        result = {"mode": "process", "pid": pid, "process": process, "imports_read": imports is not None,
                  "doors_complete": not doors_note, "doors_note": doors_note,
                  "partial": found.partial, "regions_searched": found.regions_searched, "note": found.note}
    else:
        if data.get("view") in (None, ""):
            raise _SyscallRouteError("a path needs the view to search it for: arm64, x64 or x86")
        view = _syscall_view_param(data.get("view"))
        real = _readable_path(data.get("path"))
        if real is None:
            raise _SyscallRouteError("Access denied: path outside allowed directories", 403)
        if not os.path.isfile(real):
            raise _SyscallRouteError("the file does not exist")
        if os.path.getsize(real) > SYSCALL_FILE_MAX:
            raise _SyscallRouteError(f"the file is larger than {SYSCALL_FILE_MAX // (1024 * 1024)} MB")
        baseline, why = _syscall_baseline_for(view)
        if baseline is None:
            raise _SyscallRouteError(why)
        try:
            with open(real, "rb") as fh:
                content = fh.read()
        except OSError as exc:
            raise _SyscallRouteError(f"the file cannot be read: {exc.strerror or exc}")
        found, imports, doors_note = _syscall_search_file(content, baseline)
        process = os.path.basename(real)
        result = {"mode": "file", "path": real, "size": len(content), "process": process,
                  "imports_read": imports is not None, "doors_complete": not doors_note, "doors_note": doors_note,
                  "partial": False, "note": ""}
    hits = list(found)
    findings = memory_evidence.from_direct_stubs(hits, process)
    result.update(tool="Syscalls", view=baseline.view, build=baseline.build, hits=hits,
                  evidence=memory_evidence.score(findings, baseline=_memory_baseline))
    return jsonify(result)


def _hook_scope():
    """`(build, view)` from the query, or `(None, None)`: one of them alone is a mistake, not a wildcard."""
    build, view = request.args.get("build"), request.args.get("view")
    if build is None and view is None:
        return None, None
    if not build or not view:
        raise _SyscallRouteError("build and view are given together, or neither")
    return build, _syscall_view_param(view)


@app.route("/api/syscalls/hook-baseline", methods=["GET"])
def api_syscalls_hook_baseline():
    """The hooks known on this host, as (syscall, owner) pairs per build and view. Params: build and view,
    together, to list one set."""
    build, view = _hook_scope()
    allowlist = _get_hook_allowlist()
    return jsonify({"entries": allowlist.entries(build, view), "problem": allowlist.problem,
                    "path": SYSCALL_HOOK_ALLOWLIST_FILE})


@app.route("/api/syscalls/hook-baseline", methods=["POST"])
def api_syscalls_hook_baseline_capture():
    """Record the hooks found in a process as known on this host. Params: pid.

    Only on a host known to be clean: whatever hooks the process holds now stops counting as evidence. A patch
    is never recorded, only a jump into a module."""
    pid = _syscall_pid(_syscall_body().get("pid"))
    measured, view, build = _syscall_measure(pid, ("ntdll.dll",))
    allowlist = _get_hook_allowlist()
    try:
        added = allowlist.add_from(measured)
    except OSError as exc:
        return jsonify({"error": f"cannot write the hook allowlist: {exc}"}), 500
    return jsonify({"pid": pid, "build": build, "view": view, "added": added,
                    "entries": len(allowlist.entries(build, view)), "partial": measured["partial"]})


@app.route("/api/syscalls/hook-baseline", methods=["DELETE"])
def api_syscalls_hook_baseline_clear():
    """Forget the known hooks: those of one build and view (params build and view, together), or all."""
    build, view = _hook_scope()
    allowlist = _get_hook_allowlist()
    try:
        allowlist.clear(build, view)
    except OSError as exc:
        return jsonify({"error": f"cannot write the hook allowlist: {exc}"}), 500
    return jsonify({"ok": True, "entries": len(allowlist.entries())})


def _draft_error(exc):
    """A refusal of the rule module, as a route error. Its messages name what is wrong, never what the request held."""
    return _SyscallRouteError(str(exc))


@app.route("/api/syscalls/rule", methods=["POST"])
def api_syscalls_rule():
    """Draft a detection rule from what the tab observed, and write nothing.

    Params: `hit` (a stub found outside ntdll, as /api/syscalls/stubs lists it; it may carry `sample`), with `build`
    (default: this system's), `view` (this one or the hit's own, never guessed) and `source`: a YARA rule. Or
    `deviation` (a stub measured in ntdll) with `view`: an entry for syscall_signatures.json, to be added by hand.
    A rule is applied, or downloaded, as a second step."""
    data = _syscall_body()
    hit, deviation = data.get("hit"), data.get("deviation")
    if (hit is None) == (deviation is None):
        raise _SyscallRouteError("give a hit (a stub found outside ntdll) or a deviation (a stub measured in ntdll)")
    subject = hit if hit is not None else deviation
    if not isinstance(subject, dict):
        raise _SyscallRouteError("the hit or deviation must be an object")
    view = data.get("view") if data.get("view") not in (None, "") else subject.get("view")
    if hit is not None and data.get("view") not in (None, "") and subject.get("view") not in (None, data.get("view")):
        raise _SyscallRouteError("the view of the request and the view of the hit differ")
    if view in (None, ""):
        raise _SyscallRouteError("give the view the rule is for: arm64, x64 or x86")
    if not isinstance(view, str) or view not in SYSCALL_VIEWS:
        raise _SyscallRouteError("view must be one of " + ", ".join(SYSCALL_VIEWS))
    build = data.get("build") if data.get("build") not in (None, "") else _current_os_build()
    if build is not None and not isinstance(build, str):
        raise _SyscallRouteError("build must be a string like 26220.5770")
    try:
        if hit is not None:
            if not build:
                raise _SyscallRouteError("the build of this system is unknown: give the build the rule is for")
            return jsonify(syscall_rules.draft_yara(hit, build, view, data.get("source") or "direct_syscall_stub"))
        if (deviation.get("state") == syscall_baseline.STATE_HOOKED and build
                and _get_hook_allowlist().knows(str(deviation.get("name")), deviation.get("target_owner"), build, view)):
            deviation = {**deviation, "allowlisted": True}
        entry = syscall_rules.draft_signature(deviation, view)
    except ValueError as exc:
        raise _draft_error(exc) from None
    # the catalog names forms longer than the compared prefix (ADRP; LDR; BR, MOVZ/MOVK; BR): it is asked about
    # every byte the scan read, where the deviation has them, and about the prefix otherwise
    read = deviation.get("read")
    if not (isinstance(read, str) and 0 < len(read) <= 2 * SYSCALL_READ_HEX_MAX and len(read) % 2 == 0
            and re.fullmatch(r"[0-9a-fA-F]+", read)):
        read = deviation["actual"]
    covered = syscall_rules.matching(read, view)
    return jsonify({"kind": "signature", "entry": entry, "text": json.dumps(entry, indent=2),
                    "target": "webui/syscall_signatures.json",
                    "covered_by": [{"family": c["family"], "pattern": c["pattern"], "match": c["match"]}
                                   for c in covered]})


@app.route("/api/syscalls/rule/apply", methods=["POST"])
def api_syscalls_rule_apply():
    """Write a drafted YARA rule where Rustinel reads its rules; it should take effect within about two seconds
    (not verified on a VM).

    The body is the draft as /api/syscalls/rule returned it. Only a rule of exactly that form is written, one file
    named after the rule, into YARA_RULES_DIR and nowhere else. A rule of that name already there is a 409."""
    draft = _syscall_body()
    try:
        name, _ = syscall_rules.check_draft(draft)
    except ValueError as exc:
        raise _draft_error(exc) from None
    if not _path_within(os.path.join(YARA_RULES_DIR, name + ".yar"), [YARA_RULES_DIR]):
        return jsonify({"error": "Access denied: write not allowed to this path", "allowed": [YARA_RULES_DIR]}), 403
    try:
        result = syscall_rules.apply_draft(draft, YARA_RULES_DIR)
    except ValueError as exc:
        raise _draft_error(exc) from None
    except syscall_rules.RulesFull as exc:
        return jsonify({"error": f"{exc} (the cap keeps a flood of rules out of {YARA_RULES_DIR})"}), 507
    except OSError as exc:
        return jsonify({"error": f"cannot write the rule into {YARA_RULES_DIR}: {exc.strerror or exc}"}), 500
    if result["status"] == "exists":
        return jsonify({**result, "error": "a rule of this name is already there: it is the same stub, build and "
                                           "view, and was left alone"}), 409
    return jsonify(result)


@app.route("/api/syscalls/rule/download", methods=["GET"])
def api_syscalls_rule_download():
    """A drafted YARA rule as a file, to be committed under rules/yara/: the copy written by /apply is lost with
    this VM. Params: `name` and `text`, as the draft route returned them (checked, then handed back as they are)."""
    try:
        name, text = syscall_rules.check_draft({"name": request.args.get("name"), "text": request.args.get("text")})
    except ValueError as exc:
        raise _draft_error(exc) from None
    return Response(text, mimetype="text/plain",
                    headers={"Content-Disposition": f'attachment; filename="{name}.yar"'})


# --- SYSCALLS tab: the import graph of the System32 binaries ---

# binary_graph.py reads every PE of System32: minutes, and a few hundred MB, so it runs as a process of its own and
# the web UI only ever holds the finished cache. build-binary-graph.ps1 waits as long for the same build.
BINARY_GRAPH_BUILD_TIMEOUT = 1800
# A failed build of a build and architecture is not tried again for this long (seconds)
BINARY_GRAPH_BUILD_RETRY = 600
# and not at all after this many failures in a row: a build reads all of System32 for minutes, CPU taken from the
# sample under analysis, and a failure that persists (a disk fault, a bug of our encoder) is not cured by trying again
BINARY_GRAPH_BUILD_ATTEMPTS = 3
BINARY_GRAPH_PARAM_MAX = 512
_binary_graph_log = logging.getLogger("tdc.binary_graph")


def _new_binary_graph_build_state():
    # running: (build, arch) being built; failed: (build, arch) -> (when, why); built: (build, arch) -> the stamp of
    # the cache the last build that ended well left behind, to tell a rebuild that did not help; attempts:
    # (build, arch) -> failures in a row, cleared only by a usable cache; thread: the latest one
    return {"running": set(), "failed": {}, "built": {}, "attempts": {}, "thread": None}


_binary_graph_build_state = _new_binary_graph_build_state()
_binary_graph_build_lock = threading.Lock()
# binary_graph.py writes one cache per build and architecture into one directory: one build at a time
_binary_graph_build_serial = threading.Lock()
# The one graph this process holds, loaded once and kept: "path", "stamp" (mtime and size of the file it was read
# from) and "graph", the Graph or the CacheMismatch the file gave. A changed file is read once more; nothing else is.
_binary_graph_held = {}
_binary_graph_held_lock = threading.Lock()


def _build_binary_graph(build, arch):
    """Build the cache of `build` and `arch` into NTSLEUTH_BASELINE_DIR with binary_graph.py. Raises RuntimeError with
    the reason when it fails; binary_graph.py then leaves an earlier cache as it was. A cache the web UI still holds
    open on Windows makes its os.replace fail with PermissionError, which it reports as a non-zero exit: that is a
    failure here like any other, named, never a silent end."""
    args = [sys.executable, os.path.join(APP_DIR, "binary_graph.py"), "--out", NTSLEUTH_BASELINE_DIR,
            "--build", build, "--arch", arch]
    try:
        # below normal priority: the build must not take the CPU from a sample being observed
        proc = _run_cmd(args, timeout=BINARY_GRAPH_BUILD_TIMEOUT, cwd=APP_DIR,
                        creationflags=getattr(subprocess, "BELOW_NORMAL_PRIORITY_CLASS", 0)
                        | getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"binary_graph.py timed out ({BINARY_GRAPH_BUILD_TIMEOUT}s)") from None
    except OSError as exc:
        raise RuntimeError(f"binary_graph.py could not be started ({exc.__class__.__name__})") from None
    if proc.returncode != 0:
        tail = ((proc.stderr or proc.stdout or "").strip().splitlines() or [""])[-1][:300]
        raise RuntimeError(f"binary_graph.py exited with {proc.returncode}: {tail}")


def _binary_graph_stat(path):
    """`(mtime_ns, size)` of `path`, None when it cannot be read."""
    try:
        info = os.stat(path)
    except OSError:
        return None
    return info.st_mtime_ns, info.st_size


def _record_binary_graph_failure(key, why):
    """Record a failed build of `key` and count it. Called with _binary_graph_build_lock held."""
    state = _binary_graph_build_state
    state["failed"][key] = (time.time(), why)
    state["attempts"][key] = state["attempts"].get(key, 0) + 1


def _binary_graph_build_job(build, arch):
    key = (build, arch)
    why = None
    try:
        with _binary_graph_build_serial:
            _build_binary_graph(build, arch)
    except Exception as exc:
        why = str(exc) or type(exc).__name__
        _binary_graph_log.warning("the binary graph of build %s (%s) was not built: %s", build, arch, why)
    path = binary_graph.find_cache(NTSLEUTH_BASELINE_DIR, build, arch) if why is None else None
    stamp = _binary_graph_stat(path) if path else None
    with _binary_graph_build_lock:
        state = _binary_graph_build_state
        state["running"].discard(key)
        state["built"].pop(key, None)
        if why is not None:
            _record_binary_graph_failure(key, why)
        elif stamp is None:
            # it said it wrote the cache and there is none: without a count, the next request would build again
            _record_binary_graph_failure(key, "binary_graph.py ended well but left no cache")
        else:
            state["failed"].pop(key, None)
            state["built"][key] = stamp


def _start_binary_graph_build(build, arch):
    """Build the graph of `build` and `arch` in a thread of its own. False when one is running already, one failed
    too recently to try again, BINARY_GRAPH_BUILD_ATTEMPTS failed in a row, or tools are being updated: an update
    that swaps files in System32 or the web UI's Python under a build is the opposite of help.

    The update flag is read under the same lock that marks `running`. Outside it, a build could read the flag
    before an update set it and register afterwards, and both would run - which is what both checks exist to
    prevent. The other direction is still open: the update's preconditions ask `_binary_graph_building()` before
    the manager marks maintenance, so a build that registers in between slips past. Closing that needs one lock
    over both subsystems.

    What the graph reads is measured and narrow: only the .dll and .exe directly in System32, no subdirectory
    (binary_graph.extract_tree), so a driver under System32's drivers folder is out of scope either way. What an update
    writes is NOT established: TDC's own scripts write no PE into System32, but the catalog is built from
    `choco outdated` at run time, and a chocolatey package that carries a VC++ or UCRT payload does write
    .dll files there. So an update can change a file the graph reads, and how often was not measured - an
    adversarial review found this claim resting on a grep of TDC's own scripts, which cannot see that. A swapped
    web UI Python kills the build subprocess, which is recorded as a failure.

    Lock order, for whoever touches this next: this now runs inside `_binary_graph_build_lock` and reaches
    UpdateManager's own RLock through the `maintenance` property. The reverse order does not exist today -
    `_update_preconditions`, the only path from the update side into the build lock, is called outside that RLock
    on purpose (tool_updates.py: "The callback may probe other services; do not hold the lock for it"). No test
    pins that, so moving the call inside the lock would make an AB-BA deadlock with a green suite."""
    key = (build, arch)
    with _binary_graph_build_lock:
        if _updating_tools():
            return False
        state = _binary_graph_build_state
        failed = state["failed"].get(key)
        if (state["running"] or state["attempts"].get(key, 0) >= BINARY_GRAPH_BUILD_ATTEMPTS
                or (failed and time.time() - failed[0] < BINARY_GRAPH_BUILD_RETRY)):
            return False
        state["running"].add(key)
        state["thread"] = threading.Thread(target=_binary_graph_build_job, args=(build, arch),
                                           name="binary-graph", daemon=True)
        state["thread"].start()
    return True


def _binary_graph_building():
    """Whether a binary graph is being built. A tool update must wait for it."""
    with _binary_graph_build_lock:
        return bool(_binary_graph_build_state["running"])


def _forget_binary_graph_failure(build, arch):
    """A usable cache of `build` and `arch` is there: an earlier failure to build it is refuted, whoever wrote the
    file (build-binary-graph.ps1 writes it without the web UI), and so is the count of attempts. Kept, it would
    contradict the graph being served and hold back the next build for nothing."""
    with _binary_graph_build_lock:
        for field in ("failed", "built", "attempts"):
            _binary_graph_build_state[field].pop((build, arch), None)


def _rebuild_did_not_help(build, arch, stamp, reason):
    """The cache that does not load is the very file the last build left: record that as a failure, so the throttle
    holds the next rebuild back instead of building on every request."""
    key = (build, arch)
    with _binary_graph_build_lock:
        state = _binary_graph_build_state
        if stamp is not None and state["built"].get(key) == stamp:
            state["built"].pop(key)
            _record_binary_graph_failure(key, f"the cache the build wrote does not load either ({reason})")


def _utc(seconds):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seconds))


def _binary_graph_refusal(error, build=None, arch=None):
    """The body of a 404 without a graph: `cache` null, `building`, and `failed` (`reason`, `at`, `attempts` and
    `retry_at`, UTC, null once no attempt is left) or null. `error` gets a sentence on which of them it is."""
    with _binary_graph_build_lock:
        building = (build, arch) in _binary_graph_build_state["running"]
        failed = _binary_graph_build_state["failed"].get((build, arch))
        attempts = _binary_graph_build_state["attempts"].get((build, arch), 0)
    record = None
    if building:
        error += " It is being built in the background; that takes a minute or two."
    elif failed:
        at, why = failed
        retry = at + BINARY_GRAPH_BUILD_RETRY if attempts < BINARY_GRAPH_BUILD_ATTEMPTS else None
        record = {"reason": why, "at": _utc(at), "attempts": attempts, "retry_at": _utc(retry) if retry else None}
        if retry is None:
            error += (f" Building it failed {attempts} attempts in a row, the last at {_utc(at)}: {why}. It is not "
                      f"built again by itself: rebuild it by hand with scripts\\build-binary-graph.ps1 -Force, and "
                      f"the tab takes the new graph without a restart.")
        else:
            error += f" The last build failed at {_utc(at)}: {why}."
            error += (f" It is tried again from {_utc(retry)} on." if retry > time.time() else
                      " It is tried again on the next request.")
    elif build and _updating_tools():
        error += " Tool updates are running: no graph is built while they are."
    return {"error": error, "cache": None, "building": building, "failed": record}


def _binary_graph_for(start_build=True):
    """`(graph, None)` for this system's build and architecture, or `(None, refusal)`: the JSON body of a 404, with
    `cache` null, that says why. A cache of another build or architecture is no graph: there is exactly one per
    system, and the architecture is the registry's (binary_graph.host_arch), never `platform.machine()`, which an
    emulated x64 Python on ARM64 answers with AMD64. A cache that is missing or does not load is built in the
    background, as build-binary-graph.ps1 does at provisioning; a failed build is not tried again for
    BINARY_GRAPH_BUILD_RETRY seconds, and a build that ended well but left a cache that still does not load counts as
    failed. With `start_build` False nothing is built: a syscall scan takes the graph that is there, and does not start
    minutes of reading System32 under a sample being observed."""
    build = _current_os_build()
    if not build:
        return None, _binary_graph_refusal("No binary graph can be chosen: the build of this system cannot be "
                                           "determined.")
    arch = binary_graph.host_arch()
    path = binary_graph.find_cache(NTSLEUTH_BASELINE_DIR, build, arch)
    stamp = _binary_graph_stat(path) if path else None
    if stamp is None:
        with _binary_graph_held_lock:
            _binary_graph_held.clear()          # its file is gone: no reason to keep 40-90 MB of it
        if start_build:
            _start_binary_graph_build(build, arch)
        return None, _binary_graph_refusal(f"There is no binary graph for build {build} ({arch}) yet.", build, arch)
    with _binary_graph_held_lock:
        if _binary_graph_held.get("path") != path or _binary_graph_held.get("stamp") != stamp:
            _binary_graph_held.clear()          # the old graph goes before the new one is read, not after
            try:
                loaded = binary_graph.load_graph(path, build, arch)
            except binary_graph.CacheMismatch as exc:
                loaded = exc
            # a file that cannot be opened right now (a scanner holding it without read sharing) is not a broken
            # one: it is not held, and is read again on the next request rather than rebuilt
            if not (isinstance(loaded, binary_graph.CacheMismatch) and loaded.reason == "unreadable"):
                _binary_graph_held.update(path=path, stamp=stamp, graph=loaded)
        else:
            loaded = _binary_graph_held["graph"]
    if isinstance(loaded, binary_graph.CacheMismatch) and loaded.reason == "unreadable":
        return None, _binary_graph_refusal(f"The binary graph {os.path.basename(path)} cannot be opened right now; "
                                           f"it is read again on the next request.", build, arch)
    if isinstance(loaded, binary_graph.CacheMismatch):
        _rebuild_did_not_help(build, arch, stamp, loaded.reason)
        if start_build:
            _start_binary_graph_build(build, arch)
        return None, _binary_graph_refusal(
            f"The binary graph {os.path.basename(path)} cannot be used ({loaded.reason}: {loaded}).", build, arch)
    _forget_binary_graph_failure(build, arch)
    return loaded, None


def _binary_graph_preload():
    """Read the binary graph into `_binary_graph_held` in the background, and return the thread.

    Measured on the chamber: the first call of the stubs route after a restart took 14.66 s, the next 0.4 to 0.6 s.
    `_binary_graph_for` parses the 28.2 MB cache inside `_binary_graph_held_lock`, on the calling thread, so that
    first request pays for all of it and every other request wanting the graph waits at the same lock. Doing it at
    start moves that off whoever asks first.

    It never builds: a start must not set minutes of reading System32 going, which is why the syscall scan passes
    `start_build=False` too. And it swallows whatever it meets - a graph that cannot be read is the next request's
    business to report, not a reason for the web UI not to come up.

    The cost it moves, named because the latency win was measured and this was not: the held graph is 40 to 90 MB
    resident (see `_binary_graph_held`), and it is now held on every start rather than on the first request that
    wants it - including on a chamber where nobody opens the syscall tab.
    """
    def job():
        try:
            _binary_graph_for(start_build=False)
        except Exception:
            pass                                 # the request that needs it says why; a start must not fail here

    thread = threading.Thread(target=job, name="binary-graph-preload", daemon=True)
    thread.start()
    return thread


def _binary_graph_param(name):
    value = request.args.get(name) or ""
    if len(value) > BINARY_GRAPH_PARAM_MAX:
        raise _SyscallRouteError(f"{name} is longer than {BINARY_GRAPH_PARAM_MAX} characters")
    return value


def _binary_graph_stamp(graph):
    return {"build": graph.build, "arch": graph.arch, "created": graph.created,
            "cache": binary_graph.cache_name(graph.build, graph.arch)}


def _binary_graph_context(graph, query):
    """What query `query` reads besides its parameters. The path to a syscall reads the curated Win32 to Nt table and
    the syscall baseline, each None where it cannot be had (the answer then says so); the list behind a figure reads the
    table only. No baseline is extracted for a question about the graph."""
    if query not in ("path-to-syscall", "metric"):
        return binary_graph_query.Context(graph)
    table = _curated_table()
    baseline = _syscall_baseline_for(graph.arch, extract=False)[0] if query == "path-to-syscall" else None
    return binary_graph_query.Context(graph, table, baseline)


def _curated_table():
    """The curated Win32 to Nt table, or None where it cannot be read: what reads it says so, it never reads it as empty."""
    try:
        return win32_to_nt.load_table()
    except win32_to_nt.TableError as exc:
        print(f"[binary graph] the Win32 to Nt table is unusable, no path can reach a syscall and no row of it is listed: {exc}")
        return None


@app.route("/api/binary-graph/query")
def api_binary_graph_query():
    """One query over the import graph. Params: `q` (a name of binary_graph_query.QUERIES) and what it reads of
    `module`, `function`, `syscall`, `other` and `metric`."""
    run = binary_graph_query.QUERIES.get(request.args.get("q") or "")
    if run is None:
        return jsonify({"error": "q must be one of " + ", ".join(binary_graph_query.QUERIES)}), 400
    params = {name: _binary_graph_param(name) for name in ("module", "function", "syscall", "other", "metric")}
    try:
        binary_graph_query.check_parameters(request.args.get("q"), params)
    except (binary_graph_query.MissingParameter, binary_graph_query.BadParameter) as exc:
        return jsonify({"error": str(exc)}), 400
    graph, refusal = _binary_graph_for()
    if graph is None:
        return jsonify(refusal), 404
    try:
        answer = run(_binary_graph_context(graph, request.args.get("q")), params)
    except binary_graph_query.MissingParameter as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({**binary_graph_query.answer_json(answer), **_binary_graph_stamp(graph)})


@app.route("/api/binary-graph/metrics")
def api_binary_graph_metrics():
    """The figures of the whole stock (binary_graph_query.metrics), with the stamp of the graph; the list behind each is
    the query `metric`. `curated_transitions` is null where the Win32 to Nt table cannot be read."""
    graph, refusal = _binary_graph_for()
    if graph is None:
        return jsonify(refusal), 404
    return jsonify({**binary_graph_query.metrics(graph, _curated_table()), **_binary_graph_stamp(graph)})


@app.route("/api/binary-graph/node")
def api_binary_graph_node():
    """What the import graph knows of one name. Param: `name`. `404` when it is neither a binary nor an api set."""
    name = _binary_graph_param("name").strip()
    if not name:
        return jsonify({"error": "the parameter name is required"}), 400
    graph, refusal = _binary_graph_for()
    if graph is None:
        return jsonify(refusal), 404
    detail = binary_graph_query.node_detail(graph, name)
    if detail["is"] == "none":
        return jsonify({"error": f"{detail['name']} is neither a binary nor an api set in the binary graph of this "
                                 f"system.", "in_degree": detail["in_degree"], **_binary_graph_stamp(graph)}), 404
    return jsonify({**detail, **_binary_graph_stamp(graph)})


# --- Memory dumping: Process Dump ---

def _parse_processdump_filename(name):
    """Pull the metadata Process Dump encodes into each dump's filename.

    Examples:
      notepad_exe_PID2990_hiddenmodule_16B8ABB0000_x86.dll
      notepad_exe_PID2c54_codechunk_17BD0000_x64.exe
    """
    info = {"filename": name, "kind": "module"}
    stem = os.path.splitext(name)[0]
    parts = stem.split("_")

    for part in parts:
        if part.startswith("PID"):
            info["pid_hex"] = part[3:]
            try:
                # Process Dump writes the PID in hex in the filename.
                info["pid"] = int(part[3:], 16)
            except ValueError:
                pass
    if "hiddenmodule" in stem:
        # Module was never registered in the PEB: stomping or manual mapping.
        info["kind"] = "hiddenmodule"
    elif "codechunk" in stem:
        # Executable memory with no PE header; headers were synthesized.
        info["kind"] = "codechunk"
    if parts and parts[-1] in ("x86", "x64"):
        info["arch"] = parts[-1]
        if len(parts) >= 2:
            info["base_address"] = parts[-2]
    return info


PROCESSDUMP_KEEP = 30  # per-run dump folders retained under C:\dumps


def _processdump_prune():
    """Keep the newest PROCESSDUMP_KEEP run folders (the exit\\ folder is separate)."""
    if not os.path.isdir(PROCESSDUMP_DIR):
        return
    import shutil
    runs = []
    for name in os.listdir(PROCESSDUMP_DIR):
        full = os.path.join(PROCESSDUMP_DIR, name)
        # Run folders are named <YYYYmmdd-HHMMSS>_<label>; leave anything else alone.
        if os.path.isdir(full) and len(name) > 16 and name[8] == "-" and name[:8].isdigit():
            runs.append(full)
    runs.sort(key=os.path.getmtime, reverse=True)
    for old in runs[PROCESSDUMP_KEEP:]:
        shutil.rmtree(old, ignore_errors=True)


def _classify_codechunk(entry, raw):
    """Mark Process Dump code chunks that are host artifacts, not sample code.

    Process Dump wraps a header-less executable region in a synthetic PE whose
    first section holds the region. On ARM64 hosts running x64 samples, that
    region is frequently the emulator's ARM64 translation cache; the same
    classifier the exit-capture analysis uses decides that from the bytes.
    """
    if platform.machine().upper() not in ("ARM64", "AARCH64"):
        return
    try:
        import pefile
        pe = pefile.PE(data=raw, fast_load=True)
        payload = pe.sections[0].get_data() if pe.sections else b""
        pe.close()
    except Exception:
        return
    cls, why = minidump_analysis.classify_private_exec({}, payload, emulated=True)
    if cls != "code":
        entry["host_class"] = cls
        entry["host_reason"] = why


def _run_process_dump(pid=None, dump_system=False, ignore_db=False,
                      process_name="", timeout=None):
    """Run Process Dump and describe what it produced.

    Returns (result_dict, error_or_None). Shared by the HTTP endpoint and the
    post-detonation scan chain so both produce identically shaped results.
    """
    if not os.path.isfile(PROCESSDUMP_EXE):
        return None, "Process Dump not installed"
    if not pid and not dump_system:
        return None, "No PID specified"

    # Each run gets its own folder so the result lists exactly what this dump
    # produced, instead of everything ever dumped.
    stamp = time.strftime("%Y%m%d-%H%M%S")
    label = f"pid{pid}" if pid else "system"
    out_dir = os.path.join(PROCESSDUMP_DIR, f"{stamp}_{label}")
    try:
        os.makedirs(out_dir, exist_ok=True)
    except OSError as e:
        return None, f"Cannot create dump folder: {e}"

    args = [PROCESSDUMP_EXE, "-o", out_dir]
    if dump_system:
        args.append("-system")
    else:
        args += ["-pid", str(pid)]
    if ignore_db:
        # Dump known-good modules too; useful when the baseline is suspect.
        args += ["-db", "ignore"]

    if timeout is None:
        timeout = 900 if dump_system else 300

    try:
        proc = _run_cmd(
            args, timeout=timeout,
            cwd=os.path.dirname(PROCESSDUMP_EXE),
        )
    except subprocess.TimeoutExpired:
        return None, f"Process Dump timed out ({timeout}s)"
    except Exception as e:
        return None, str(e)

    output = (proc.stdout or "") + (proc.stderr or "")

    dumps = []
    try:
        for name in sorted(os.listdir(out_dir)):
            full = os.path.join(out_dir, name)
            if not os.path.isfile(full):
                continue
            entry = _parse_processdump_filename(name)
            entry["path"] = full
            entry["size"] = os.path.getsize(full)
            try:
                if entry["kind"] == "codechunk":
                    # Chunks are small and their bytes are needed anyway.
                    with open(full, "rb") as f:
                        raw = f.read()
                    entry["sha256"] = hashlib.sha256(raw).hexdigest()
                    _classify_codechunk(entry, raw)
                else:
                    # A -system dump writes thousands of modules; hash them
                    # in chunks instead of loading each one into memory.
                    h = hashlib.sha256()
                    with open(full, "rb") as f:
                        for block in iter(lambda: f.read(1024 * 1024), b""):
                            h.update(block)
                    entry["sha256"] = h.hexdigest()
            except OSError:
                pass
            dumps.append(entry)
    except OSError:
        pass

    host_chunks = sum(1 for d in dumps if d.get("host_class"))
    _processdump_prune()
    return {
        "tool": "Process Dump",
        "pid": pid,
        "process": process_name,
        "system": dump_system,
        # Flagged so the evidence layer can discount the dumps: without the
        # baseline the dump is "everything", not "what is new".
        "clean_db_ignored": ignore_db,
        "output_dir": out_dir,
        "dumps": dumps,
        "dump_count": len(dumps),
        "hidden_modules": sum(1 for d in dumps if d["kind"] == "hiddenmodule"),
        # Header-less chunks the host explains (emulator cache) are listed but
        # not counted, so the headline matches what the evidence model scores.
        "code_chunks": sum(1 for d in dumps if d["kind"] == "codechunk" and not d.get("host_class")),
        "host_code_chunks": host_chunks,
        "output": output.strip()[:20000],
        "exit_code": proc.returncode,
    }, None


@app.route("/api/scan/processdump", methods=["POST"])
def api_scan_processdump():
    """Dump a live process's memory components to disk with Process Dump.

    The resulting PE files are regular samples on disk, so each one can be fed
    straight back into the file map, PE analyzer, capa or EMBER.
    """
    data = request.get_json(force=True) if request.is_json else request.form
    pid = data.get("pid")
    dump_system = str(data.get("system", "")).lower() in ("1", "true", "yes")
    ignore_db = str(data.get("ignore_clean_db", "")).lower() in ("1", "true", "yes")

    if not os.path.isfile(PROCESSDUMP_EXE):
        return jsonify({"error": "Process Dump not installed", "path": PROCESSDUMP_EXE}), 500
    if not pid and not dump_system:
        return jsonify({"error": "Provide a pid, or set system"}), 400

    result, error = _run_process_dump(
        pid=pid, dump_system=dump_system, ignore_db=ignore_db,
        process_name=_image_name_for_pid(pid) if pid else "",
    )
    if error:
        status = 504 if "timed out" in error else 500
        return jsonify({"error": error}), status

    if pid:
        _beacon_results_cache.put("processdump", result, pid=pid)

    _record_scan("Process Dump", f"PID {pid}" if pid else "all processes", result)

    return jsonify(result)


def _parse_hsb_output(output):
    """Parse Hunt-Sleeping-Beacons output.

    Format (logger.hpp):
        * Detections for: <image> (<pid>) <cmdline>
            ! Thread <tid> | <title> | <description> | Severity: <level>
    One finding per process, carrying its thread detections.
    """
    import re
    head = re.compile(r"^\* Detections for: (.+?) \((\d+)\)\s*(.*)$")
    det = re.compile(r"^!\s*Thread (\d+)\s*\|\s*(.*?)\s*\|\s*(.*?)\s*\|\s*Severity:\s*(\w+)", re.I)
    findings, current = [], None
    for raw in _strip_ansi(output).splitlines():
        line = raw.strip()
        m = head.match(line)
        if m:
            current = {"process": m.group(1), "pid": int(m.group(2)),
                       "cmdline": m.group(3).strip(), "detections": [], "indicators": []}
            findings.append(current)
            continue
        m = det.match(line)
        if m and current is not None:
            d = {"thread": int(m.group(1)), "title": m.group(2), "detail": m.group(3),
                 "severity": m.group(4).lower()}
            current["detections"].append(d)
            current["indicators"].append(f"{d['title']}: {d['detail']} ({d['severity']})")
    for f in findings:
        sev = [d["severity"] for d in f["detections"]]
        f["severity"] = "high" if "high" in sev else "medium" if "mid" in sev or "medium" in sev else "low"
    return findings


def _parse_beaconeye_output(output):
    """Parse BeaconEye output.

    Format (BeaconEye.cs):
          <image> (<pid>), Keys Found:<bool>, Configuration Address: 0x<addr> [...]
              <Name>: <Value>        (one line per config item)
    """
    import re
    head = re.compile(r"^(.+?) \((\d+)\), Keys Found:(\w+), Configuration Address: (0x[0-9A-Fa-f]+)")
    findings, current = [], None
    for raw in _strip_ansi(output).splitlines():
        line = raw.strip()
        m = head.match(line)
        if m:
            current = {"process": m.group(1), "pid": int(m.group(2)),
                       "keys_found": m.group(3).lower() == "true",
                       "config_address": m.group(4), "config": {},
                       "summary": f"Cobalt Strike beacon config in {m.group(1)} ({m.group(2)}) at {m.group(4)}"}
            findings.append(current)
            continue
        if current is not None and raw.startswith("\t") and ": " in line:
            k, v = line.split(": ", 1)
            current["config"][k.strip()] = v.strip()
        elif not raw.startswith("\t"):
            current = None
    for f in findings:
        c2 = f["config"].get("C2Server")
        if c2:
            f["config"]["c2"] = c2
            f["summary"] += f", C2 {c2}"
    return findings


def _run_memory_scans_async(pid, sha256, path=None):
    """Run every live-memory tool against a detonated process, in background.

    Order matters. The syscall stage goes first, before the wait for a beacon to settle: it is the only tool that
    needs the process to still be there and it is the fastest, and behind that wait a sample living a few seconds
    was always gone. The other read-only scanners follow, and Process Dump runs last because it writes files.
    `path` is the sample's file, which the syscall stage searches as well - the only source that can prove a bypass.
    """
    def _scan():
        try:
            _scan_all()
        finally:
            _scan_finished()

    def _scan_all():
        import time as _time

        # Syscalls first, before the wait below. Measured on the chamber: injectsim.exe lives 4.2 s and
        # shortlived.exe 6.7 s, so behind a five-second wait plus the beacon hunters plus Aether's three samples the
        # stage reached neither and skipped with "the architecture of process N is unknown (it is gone)". The stage
        # itself takes under two seconds (a scan of 0.12-0.41 s, a stub search of 1.3-1.5 s) and it only reads, so
        # among the read-only scanners its place is free and first is the only one where it can still measure. The
        # wait is for the beacon hunters, which need a beacon that has entered its sleep; the stage needs the
        # opposite, a process that is still there. Process Dump stays last: it writes files.
        if _syscall_stage_enabled():
            try:
                notes = []
                syscall_result = _run_syscall_stage(pid, path, notes)
                if syscall_result:
                    # recorded first: the id it gets back is how the memory block names this measurement to the map
                    history_id = _record_scan("Syscalls", f"PID {pid}", syscall_result)
                    _beacon_results_cache.put("syscalls", {**syscall_result, "history_id": history_id},
                                              pid=pid, sha256=sha256)
                else:
                    _beacon_results_cache.put("syscalls", {"tool": "Syscalls", "skipped": "; ".join(notes) or "skipped"},
                                              pid=pid, sha256=sha256)
            except Exception as e:
                _beacon_results_cache.put("syscalls", {"tool": "Syscalls", "error": str(e)}, pid=pid, sha256=sha256)

        # Wait a few seconds for the beacon to initialize and enter sleep
        _time.sleep(5)

        # Beacon scanners (read-only, fast). Errors are stored too, so the
        # result view shows why a tool produced nothing.
        for tool, runner in (("hsb", _run_hsb), ("beaconeye", _run_beaconeye)):
            result, error = runner(pid)
            if result is None and error and "not installed" in error:
                continue
            _beacon_results_cache.put(tool, result or {"error": error}, pid=pid, sha256=sha256)

        # Aether: injection / implant structure scan of the live process.
        # Sampled three times so the evidence layer can tell a persistent
        # implant from memory that briefly looked odd.
        process_name = _image_name_for_pid(pid)
        if os.path.isfile(AETHER_EXE):
            try:
                aether_result, aether_error = _run_aether(
                    pid=pid, timeout=180, samples=3, interval=3,
                    process_name=process_name,
                )
                entry = aether_result or {"tool": "Aether", "error": aether_error}
                _beacon_results_cache.put("aether", entry, pid=pid, sha256=sha256)
                if aether_result:
                    _record_scan("Aether", f"PID {pid}", aether_result)
            except Exception as e:
                _beacon_results_cache.put("aether", {"tool": "Aether", "error": str(e)}, pid=pid, sha256=sha256)

        # Process Dump last: it writes files, and running it after the scanners
        # keeps their view of the process undisturbed. The clean-hash database
        # stays active, so the dump holds what is new on this box rather than
        # every module the process loaded.
        if os.path.isfile(PROCESSDUMP_EXE):
            try:
                dump_result, dump_error = _run_process_dump(
                    pid=pid, process_name=process_name, timeout=300
                )
                entry = dump_result or {"tool": "Process Dump", "error": dump_error}
                _beacon_results_cache.put("processdump", entry, pid=pid, sha256=sha256)
                if dump_result:
                    _record_scan("Process Dump", f"PID {pid}", dump_result)
            except Exception as e:
                _beacon_results_cache.put("processdump", {"tool": "Process Dump", "error": str(e)},
                                          pid=pid, sha256=sha256)

    # Counted from here, not from the thread's first line, so no tool update
    # slips in between the detonation and the scans it starts
    _scan_started()
    try:
        thread = threading.Thread(target=_scan, daemon=True)
        thread.start()
    except Exception:
        _scan_finished()
        raise


# --- PE Analysis ---
# Suspicious API calls grouped by category (IOC indicators)
SUSPICIOUS_IMPORTS = {
    "process_injection": [
        "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
        "NtCreateThreadEx", "QueueUserAPC", "SetThreadContext",
        "NtUnmapViewOfSection", "NtWriteVirtualMemory", "RtlCreateUserThread",
    ],
    "process_hollowing": [
        "NtUnmapViewOfSection", "ZwUnmapViewOfSection", "NtWriteVirtualMemory",
    ],
    "code_injection": [
        "VirtualAlloc", "VirtualProtect", "VirtualProtectEx",
        "NtProtectVirtualMemory", "WriteProcessMemory",
    ],
    "privilege_escalation": [
        "AdjustTokenPrivileges", "OpenProcessToken", "LookupPrivilegeValue",
        "ImpersonateLoggedOnUser", "DuplicateToken",
    ],
    "defense_evasion": [
        "NtSetInformationThread", "CheckRemoteDebuggerPresent",
        "IsDebuggerPresent", "OutputDebugString", "NtQueryInformationProcess",
        "GetTickCount", "QueryPerformanceCounter",
    ],
    "persistence": [
        "RegSetValueEx", "RegCreateKeyEx", "CreateService",
        "StartServiceCtrlDispatcher", "RegisterServiceCtrlHandler",
    ],
    "credential_access": [
        "CredEnumerate", "CryptUnprotectData", "LsaEnumerateLogonSessions",
        "SamIConnect", "SamrQueryInformationUser",
    ],
    "networking": [
        "InternetOpen", "InternetOpenUrl", "HttpSendRequest",
        "URLDownloadToFile", "WinHttpOpen", "WinHttpConnect",
        "WSAStartup", "connect", "send", "recv", "socket",
    ],
    "crypto": [
        "CryptEncrypt", "CryptDecrypt", "CryptCreateHash",
        "CryptHashData", "CryptDeriveKey", "CryptGenKey",
        "BCryptEncrypt", "BCryptDecrypt",
    ],
    "shellcode": [
        "GetProcAddress", "LoadLibrary", "LoadLibraryA", "LoadLibraryW",
        "GetModuleHandle", "GetModuleHandleA",
    ],
}
binary_graph_query.set_categories(SUSPICIOUS_IMPORTS)

# Known packer/protector section names
PACKER_SECTIONS = {
    "UPX0": "UPX", "UPX1": "UPX", "UPX2": "UPX",
    ".aspack": "ASPack", ".adata": "ASPack",
    ".nsp0": "NsPack", ".nsp1": "NsPack",
    ".themida": "Themida", ".tls": "Possible Themida/VMProtect",
    ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".vmp2": "VMProtect",
    "pec": "PECompact", "pec2": "PECompact",
    ".petite": "Petite", ".shrink": "Shrinker",
    ".enigma1": "Enigma Protector", ".enigma2": "Enigma Protector",
    "MEW": "MEW Packer", ".mpress1": "MPRESS", ".mpress2": "MPRESS",
    ".rpcsscn": "RPCScan", ".packed": "Generic Packer",
    ".RLPack": "RLPack",
}

ENTROPY_HIGH_THRESHOLD = 7.0  # Shannon entropy indicating encrypted/compressed
ENTROPY_WARN_THRESHOLD = 6.5

# Upper bound for the file map visualizer: samples beyond this are plotted
# from their first 64 MB so one huge file cannot stall the UI thread.
VISUALIZE_MAX_BYTES = 64 * 1024 * 1024

# Recently computed file maps, keyed by path + mtime + size + grid parameters.
from collections import OrderedDict as _OrderedDict
_visualize_cache = _OrderedDict()
VISUALIZE_CACHE_SIZE = 12

# --- DiE-style Detection Signatures ---
# Compiler/Linker detection based on linker version and import patterns
PE_LINKER_SIGNATURES = {
    (14, 0): "Microsoft Visual C++ 2015-2022",
    (14, 16): "Microsoft Visual C++ 2019-2022",
    (14, 29): "Microsoft Visual C++ 2019-2022 (v16.x)",
    (14, 30): "Microsoft Visual C++ 2022 (v17.0+)",
    (14, 36): "Microsoft Visual C++ 2022 (v17.6+)",
    (12, 0): "Microsoft Visual C++ 2013",
    (11, 0): "Microsoft Visual C++ 2012",
    (10, 0): "Microsoft Visual C++ 2010",
    (9, 0): "Microsoft Visual C++ 2008",
    (8, 0): "Microsoft Visual C++ 2005",
    (7, 10): "Microsoft Visual C++ 2003",
    (7, 0): "Microsoft Visual C++ 2002",
    (6, 0): "Microsoft Visual C++ 6.0",
    (2, 25): "Borland Delphi / C++ Builder",
    (2, 56): "Borland Delphi 7+",
    (1, 71): "MinGW / GCC (Cygwin)",
    (2, 22): "MinGW-w64 / GCC",
    (2, 36): "MinGW-w64 / GCC 10+",
}

# Import-based compiler detection patterns
PE_COMPILER_IMPORT_PATTERNS = {
    "mscoree.dll": ("Language", ".NET CLR Assembly"),
    "msvbvm60.dll": ("Compiler", "Visual Basic 6.0"),
    "python3": ("Language", "Python (CPython)"),
    "python2": ("Language", "Python 2.x (CPython)"),
    "libgcc_s_dw2-1.dll": ("Compiler", "GCC (MinGW 32-bit)"),
    "libgcc_s_seh-1.dll": ("Compiler", "GCC (MinGW-w64)"),
    "libstdc++-6.dll": ("Compiler", "GCC (C++ Runtime)"),
    "go.buildid": ("Language", "Go (Golang)"),
    "cygwin1.dll": ("Compiler", "GCC (Cygwin)"),
    "vcruntime140.dll": ("Runtime", "MSVC 2015-2022 Runtime"),
    "vcruntime140d.dll": ("Runtime", "MSVC Debug Runtime"),
    "ucrtbased.dll": ("Runtime", "Universal CRT (Debug)"),
}

# Packer/Protector entry point heuristics
PE_EP_SECTION_DETECTORS = {
    "UPX1": "UPX (Ultimate Packer for Executables)",
    "UPX0": "UPX (Ultimate Packer for Executables)",
    ".aspack": "ASPack",
    ".adata": "ASPack",
    ".nsp0": "NsPack",
    ".themida": "Themida / WinLicense",
    ".vmp0": "VMProtect",
    ".vmp1": "VMProtect",
    ".enigma1": "Enigma Protector",
    "pec": "PECompact",
    ".mpress1": "MPRESS",
    ".petite": "Petite",
    ".packed": "Unknown Packer",
    ".RLPack": "RLPack",
}

# Byte signatures for common packers (at entry point or file offsets)
PE_PACKER_BYTE_SIGS = [
    # (offset_type, offset, bytes, name, version)
    ("ep", 0, b"\x60\xBE", "UPX", "0.89-3.x"),
    ("ep", 0, b"\xE9\x00\x00\x00\x00\x60", "UPX", "modified"),
    ("ep", 0, b"\x83\xEC\x04\x53\x55\x56\x57", "ASPack", "2.x"),
    ("ep", 0, b"\x90\x90\x90\x90\x68", "PECompact", "1.x"),
    ("ep", 0, b"\xB8\x00\x00\x00\x00\x60\x0B\xC0", "Petite", "2.x"),
    ("ep", 0, b"\xEB\x06\x68", "Themida", "2.x+"),
    ("ep", 0, b"\x68\x00\x00\x00\x00\xE8\x01\x00\x00\x00\xC3\xC3", "VMProtect", "2.x+"),
    ("ep", 0, b"\x55\x8B\xEC\x83\xC4", "Borland Delphi", "EP signature"),
    ("ep", 0, b"\x55\x8B\xEC\x6A\xFF\x68", "MSVC", "Standard EP"),
    ("ep", 0, b"\x48\x83\xEC\x28\xE8", "MSVC x64", "Standard EP"),
    ("file", 0, b"MZ", "PE", "DOS Header"),
]

# ELF compiler detection based on .comment section or build-id
ELF_COMPILER_PATTERNS = [
    (b"GCC:", "Compiler", "GCC"),
    (b"clang version", "Compiler", "LLVM/Clang"),
    (b"rustc", "Compiler", "Rust (rustc)"),
    (b"Go build", "Compiler", "Go (gc)"),
    (b"Free Pascal", "Compiler", "Free Pascal"),
    (b"Zig", "Compiler", "Zig"),
]


def calculate_entropy(data):
    """Calculate Shannon entropy of a byte sequence."""
    if not data:
        return 0.0
    # Counter tallies the bytes in C; the former per-byte Python loop was the
    # single largest cost when analyzing multi-MB samples.
    from collections import Counter
    length = len(data)
    entropy = 0.0
    for count in Counter(data).values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def calculate_entropy_map(data, num_blocks=64):
    """Calculate entropy for equal-sized blocks across the file (for visual heatmap)."""
    if not data or len(data) < num_blocks:
        return []
    block_size = len(data) // num_blocks
    entropy_map = []
    for i in range(num_blocks):
        start = i * block_size
        end = start + block_size if i < num_blocks - 1 else len(data)
        block = data[start:end]
        entropy_map.append(round(calculate_entropy(block), 3))
    return entropy_map


def detect_pe_characteristics(pe, file_data, sections_info):
    """
    DiE-style detection: identify compiler, linker, packer, protector, overlay.
    Returns a dict with detection results.
    """
    detections = []  # list of {type, name, version, confidence}
    assessment = "clean"  # clean, packed, encrypted, protected, suspicious

    # --- 1. Linker Version Detection ---
    oh = pe.OPTIONAL_HEADER
    linker_key = (oh.MajorLinkerVersion, oh.MinorLinkerVersion)
    linker_name = PE_LINKER_SIGNATURES.get(linker_key)
    if linker_name:
        detections.append({
            "type": "linker",
            "name": linker_name,
            "version": f"{oh.MajorLinkerVersion}.{oh.MinorLinkerVersion:02d}",
            "confidence": "high",
        })
    else:
        # Try range-based matching for MSVC
        if oh.MajorLinkerVersion == 14:
            detections.append({
                "type": "linker",
                "name": "Microsoft Visual C++ (2015+)",
                "version": f"{oh.MajorLinkerVersion}.{oh.MinorLinkerVersion:02d}",
                "confidence": "medium",
            })
        elif oh.MajorLinkerVersion >= 2 and oh.MajorLinkerVersion <= 6:
            detections.append({
                "type": "linker",
                "name": f"Unknown Linker v{oh.MajorLinkerVersion}.{oh.MinorLinkerVersion}",
                "version": f"{oh.MajorLinkerVersion}.{oh.MinorLinkerVersion:02d}",
                "confidence": "low",
            })

    # --- 2. Compiler/Language Detection via Imports ---
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll_lower = entry.dll.decode("utf-8", errors="replace").lower()
            for pattern, (det_type, det_name) in PE_COMPILER_IMPORT_PATTERNS.items():
                if pattern.lower() in dll_lower:
                    detections.append({
                        "type": det_type.lower(),
                        "name": det_name,
                        "version": "",
                        "confidence": "high",
                    })
                    break

    # --- 3. .NET Detection ---
    has_dotnet = hasattr(pe, "DIRECTORY_ENTRY_COM_DESCRIPTOR")
    if not has_dotnet and hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        has_dotnet = any(b"mscoree.dll" in (e.dll or b"") for e in pe.DIRECTORY_ENTRY_IMPORT)
    if not has_dotnet:
        # Check CLR data directory (index 14) even if pefile didn't parse it
        try:
            clr_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
            if clr_dir.VirtualAddress > 0 and clr_dir.Size > 0:
                has_dotnet = True
        except (IndexError, AttributeError):
            pass
    if has_dotnet:
        detections.append({
            "type": "language",
            "name": ".NET Assembly (CLR)",
            "version": "",
            "confidence": "high",
        })

    # --- 4. Packer/Protector Detection ---
    packer_detected = False

    # 4a. Section name matching
    for sec_info in sections_info:
        sec_name = sec_info["name"]
        for packer_sec, packer_label in PE_EP_SECTION_DETECTORS.items():
            if sec_name.lower().startswith(packer_sec.lower()):
                detections.append({
                    "type": "packer",
                    "name": packer_label,
                    "version": f"Section: {sec_name}",
                    "confidence": "high",
                })
                packer_detected = True
                break

    # 4b. Entry point section analysis
    ep_offset = oh.AddressOfEntryPoint
    ep_section_name = ""
    for section in pe.sections:
        sec_start = section.VirtualAddress
        sec_end = sec_start + section.Misc_VirtualSize
        if sec_start <= ep_offset < sec_end:
            ep_section_name = section.Name.decode("utf-8", errors="replace").rstrip("\x00")
            break

    if ep_section_name and ep_section_name not in (".text", ".code", "CODE", ".init"):
        # Entry point in unusual section
        for packer_sec, packer_name in PE_EP_SECTION_DETECTORS.items():
            if ep_section_name.lower().startswith(packer_sec.lower()):
                if not any(d["type"] == "packer" and packer_name in d["name"] for d in detections):
                    detections.append({
                        "type": "packer",
                        "name": packer_name,
                        "version": f"EP in section: {ep_section_name}",
                        "confidence": "high",
                    })
                    packer_detected = True
                break

    # 4c. Entry point byte signature matching
    if ep_section_name:
        try:
            ep_file_offset = pe.get_offset_from_rva(ep_offset)
            if ep_file_offset and ep_file_offset < len(file_data) - 16:
                ep_bytes = file_data[ep_file_offset:ep_file_offset + 16]
                for (sig_type, sig_off, sig_bytes, sig_name, sig_ver) in PE_PACKER_BYTE_SIGS:
                    if sig_type == "ep" and ep_bytes[sig_off:sig_off + len(sig_bytes)] == sig_bytes:
                        # Don't duplicate MSVC standard EP if linker already detected
                        if "MSVC" in sig_name and any(d["type"] == "linker" and "Visual C" in d["name"] for d in detections):
                            continue
                        if not any(d["name"] == sig_name for d in detections):
                            detections.append({
                                "type": "packer" if sig_name not in ("MSVC", "MSVC x64", "Borland Delphi") else "compiler",
                                "name": sig_name,
                                "version": sig_ver,
                                "confidence": "medium",
                            })
                            if sig_name not in ("MSVC", "MSVC x64", "Borland Delphi", "PE"):
                                packer_detected = True
        except Exception:
            pass

    # --- 5. Entropy-based Packing/Encryption Detection ---
    high_entropy_sections = [s for s in sections_info if s["entropy"] >= ENTROPY_HIGH_THRESHOLD]
    total_raw = sum(s["raw_size"] for s in sections_info)
    high_entropy_raw = sum(s["raw_size"] for s in high_entropy_sections)

    if total_raw > 0 and high_entropy_raw / total_raw > 0.6:
        if not packer_detected:
            detections.append({
                "type": "packer",
                "name": "Unknown Packer/Crypter",
                "version": f"{len(high_entropy_sections)} section(s) with entropy > 7.0",
                "confidence": "medium",
            })
        assessment = "encrypted" if high_entropy_raw / total_raw > 0.8 else "packed"
    elif packer_detected:
        assessment = "packed"

    # --- 6. Overlay Detection ---
    overlay_offset = 0
    overlay_size = 0
    if pe.sections:
        last_section = max(pe.sections, key=lambda s: s.PointerToRawData + s.SizeOfRawData)
        last_end = last_section.PointerToRawData + last_section.SizeOfRawData
        if last_end < len(file_data):
            overlay_offset = last_end
            overlay_size = len(file_data) - last_end
            if overlay_size > 512:  # Significant overlay
                overlay_entropy = calculate_entropy(file_data[overlay_offset:overlay_offset + min(overlay_size, 65536)])
                detections.append({
                    "type": "overlay",
                    "name": "Data Overlay",
                    "version": f"{overlay_size} bytes, entropy {overlay_entropy:.2f}",
                    "confidence": "high",
                })
                if overlay_entropy >= ENTROPY_HIGH_THRESHOLD:
                    if assessment == "clean":
                        assessment = "suspicious"

    # --- 7. Anti-Debug / Protector Indicators ---
    has_tls = hasattr(pe, "DIRECTORY_ENTRY_TLS") and pe.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks != 0
    has_rwx = any(s.get("rwx_warning") for s in sections_info)
    has_no_imports = not hasattr(pe, "DIRECTORY_ENTRY_IMPORT") or len(pe.DIRECTORY_ENTRY_IMPORT) < 3

    if has_tls and (has_rwx or packer_detected):
        if not any(d["type"] == "protector" for d in detections):
            detections.append({
                "type": "protector",
                "name": "Anti-Debug Protection",
                "version": "TLS callbacks + suspicious characteristics",
                "confidence": "medium",
            })
        if assessment == "clean":
            assessment = "protected"

    if has_no_imports and packer_detected:
        assessment = "packed"

    # --- 8. Rich Header analysis (MSVC build tool versions) ---
    rich_header_info = None
    try:
        rich = pe.parse_rich_header()
        if rich and rich.get("values"):
            rich_entries = []
            values = rich["values"]
            # Values come in pairs: (compID, count), where compID = (prodID << 16 | buildID)
            for i in range(0, len(values) - 1, 2):
                comp_id = values[i]
                count = values[i + 1]
                prod_id = (comp_id >> 16) & 0xFFFF
                build_id = comp_id & 0xFFFF
                # Map known product IDs
                tool_names = {
                    0x01: "Import", 0x02: "Linker (old)", 0x04: "Linker",
                    0x06: "MASM", 0x07: "MASM (x64)",
                    0x0A: "C Compiler", 0x0B: "C++ Compiler",
                    0x0D: "Resource", 0x0F: "ASM (x64)",
                    0x5D: "C Compiler (x64)", 0x5E: "C++ Compiler (x64)",
                    0x93: "LTCG", 0x95: "C/C++ Compiler (new)",
                    0xFF: "Export", 0x100: "CVTRES",
                    0x101: "Linker (x64)", 0x103: "MASM (ARM)",
                    0x104: "C Compiler (ARM)", 0x105: "C++ Compiler (ARM)",
                    0xFD: "CVTRES (new)",
                }
                tool_name = tool_names.get(prod_id, f"Tool_{prod_id:04X}")
                rich_entries.append({
                    "tool": tool_name,
                    "id": prod_id,
                    "build": build_id,
                    "count": count,
                })
            rich_header_info = rich_entries[:30]  # Cap entries
    except Exception:
        pass

    # --- Build section layout for visualization ---
    section_layout = []
    file_size = len(file_data)
    for sec_info in sections_info:
        raw_offset = sec_info.get("raw_offset_dec", 0)
        raw_size = sec_info["raw_size"]
        if file_size > 0:
            section_layout.append({
                "name": sec_info["name"],
                "offset": raw_offset,
                "size": raw_size,
                "pct_start": round(raw_offset / file_size * 100, 2),
                "pct_size": round(raw_size / file_size * 100, 2),
                "entropy": sec_info["entropy"],
                "entropy_status": sec_info["entropy_status"],
                "executable": sec_info.get("executable", False),
                "writable": sec_info.get("writable", False),
                "packer": sec_info.get("packer_indicator", ""),
            })

    # Entropy map (64 blocks for heatmap visualization)
    entropy_map = calculate_entropy_map(file_data, 64)

    return {
        "detections": detections,
        "assessment": assessment,
        "ep_section": ep_section_name,
        "overlay": {"offset": overlay_offset, "size": overlay_size} if overlay_size > 0 else None,
        "rich_header": rich_header_info,
        "section_layout": section_layout,
        "entropy_map": entropy_map,
        "file_size": file_size,
    }


def detect_elf_characteristics(data, sections_info, security_info, has_pie, interpreter, needed_libs):
    """
    DiE-style detection for ELF: identify compiler, packer, protector.
    """
    detections = []
    assessment = "clean"

    # --- 1. Compiler Detection via .comment section ---
    # Search for .comment section content in raw data
    comment_content = b""
    for sec in sections_info:
        if sec.get("name") == ".comment" and sec.get("offset_dec", 0) > 0 and sec.get("size", 0) > 0:
            start = sec["offset_dec"]
            end = start + min(sec["size"], 4096)
            if end <= len(data):
                comment_content = data[start:end]
            break

    if comment_content:
        for pattern, det_type, det_name in ELF_COMPILER_PATTERNS:
            if pattern in comment_content:
                # Extract version string
                version = ""
                try:
                    idx = comment_content.index(pattern)
                    ver_str = comment_content[idx:idx + 80].decode("utf-8", errors="replace")
                    ver_str = ver_str.split("\x00")[0].strip()
                    version = ver_str
                except Exception:
                    pass
                detections.append({
                    "type": det_type.lower(),
                    "name": det_name,
                    "version": version,
                    "confidence": "high",
                })
                break

    # --- 2. Compiler detection via section names and patterns ---
    section_names = [s["name"] for s in sections_info]

    if ".gopclntab" in section_names or ".go.buildinfo" in section_names:
        if not any(d["name"] == "Go (gc)" for d in detections):
            detections.append({
                "type": "compiler",
                "name": "Go (gc)",
                "version": "Detected via .gopclntab/.go.buildinfo",
                "confidence": "high",
            })
    elif ".rustc" in section_names or any(".rodata" in s and s.get("size", 0) > 100000 for s in sections_info):
        # Rust binaries often have large .rodata
        # Check for rust-specific symbols or panic messages in data
        if b"rustc" in data[:65536] or b"panicked at" in data[:262144]:
            if not any("Rust" in d["name"] for d in detections):
                detections.append({
                    "type": "compiler",
                    "name": "Rust (rustc)",
                    "version": "Detected via binary patterns",
                    "confidence": "medium",
                })

    # --- 3. Interpreter/Linker Detection ---
    if interpreter:
        if "ld-linux" in interpreter or "ld.so" in interpreter:
            detections.append({
                "type": "linker",
                "name": "GNU ld (glibc dynamic linker)",
                "version": interpreter,
                "confidence": "high",
            })
        elif "ld-musl" in interpreter:
            detections.append({
                "type": "linker",
                "name": "musl libc linker",
                "version": interpreter,
                "confidence": "high",
            })
    elif not interpreter and not needed_libs:
        detections.append({
            "type": "linker",
            "name": "Static binary (no dynamic linker)",
            "version": "",
            "confidence": "high",
        })

    # --- 4. Packer Detection ---
    packer_detected = False
    for sec in sections_info:
        sec_name = sec.get("name", "")
        for packer_sec, packer_label in ELF_PACKER_SECTIONS.items():
            if sec_name.lower() == packer_sec.lower() or sec_name.lower().startswith(packer_sec.lower()):
                detections.append({
                    "type": "packer",
                    "name": packer_label,
                    "version": f"Section: {sec_name}",
                    "confidence": "high",
                })
                packer_detected = True
                break

    # UPX detection via magic bytes
    if b"UPX!" in data[:4096]:
        if not any("UPX" in d["name"] for d in detections):
            detections.append({
                "type": "packer",
                "name": "UPX (Ultimate Packer for Executables)",
                "version": "Magic 'UPX!' found",
                "confidence": "high",
            })
            packer_detected = True

    # --- 5. Entropy-based detection ---
    high_entropy_sections = [s for s in sections_info if s.get("entropy", 0) >= ENTROPY_HIGH_THRESHOLD and s.get("size", 0) > 1024]
    total_raw = sum(s.get("size", 0) for s in sections_info if s.get("size", 0) > 0)
    high_entropy_raw = sum(s.get("size", 0) for s in high_entropy_sections)

    if total_raw > 0 and high_entropy_raw / total_raw > 0.6:
        if not packer_detected:
            detections.append({
                "type": "packer",
                "name": "Unknown Packer/Crypter",
                "version": f"{len(high_entropy_sections)} section(s) with entropy > 7.0",
                "confidence": "medium",
            })
        assessment = "encrypted" if high_entropy_raw / total_raw > 0.8 else "packed"
    elif packer_detected:
        assessment = "packed"

    # --- 6. Protector indicators ---
    has_wx = any(s.get("wx_warning") for s in sections_info)
    has_anti_debug = any("ptrace" in s.get("name", "") or "anti" in s.get("name", "").lower() for s in sections_info)

    if has_wx and packer_detected:
        if not any(d["type"] == "protector" for d in detections):
            detections.append({
                "type": "protector",
                "name": "Self-modifying code / Protector",
                "version": "W+X sections with packer indicators",
                "confidence": "medium",
            })
        assessment = "protected"

    # --- 7. Section layout for visualization ---
    section_layout = []
    file_size = len(data)
    for sec in sections_info:
        offset = sec.get("offset_dec", 0)
        size = sec.get("size", 0)
        if file_size > 0 and size > 0:
            section_layout.append({
                "name": sec.get("name", ""),
                "offset": offset,
                "size": size,
                "pct_start": round(offset / file_size * 100, 2),
                "pct_size": round(size / file_size * 100, 2),
                "entropy": sec.get("entropy", 0),
                "entropy_status": sec.get("entropy_status", "normal"),
                "executable": "X" in sec.get("flags_str", ""),
                "writable": "W" in sec.get("flags_str", ""),
                "packer": sec.get("packer_indicator", ""),
            })

    entropy_map = calculate_entropy_map(data, 64)

    return {
        "detections": detections,
        "assessment": assessment,
        "section_layout": section_layout,
        "entropy_map": entropy_map,
        "file_size": file_size,
    }


def _quarantine_hint(path, base_msg):
    """Append a Defender-quarantine hint when an upload vanished or can't be read.

    Uploaded malware (e.g. mimikatz) staged under %TEMP%\\hex_uploads is deleted
    by Defender real-time protection unless that folder is excluded, which
    surfaces as 'File not found' or '[Errno 22]'. Point the user at the cause."""
    lowered = (path or "").lower()
    if "hex_uploads" in lowered:
        return (f"{base_msg}. The uploaded file appears to have been removed or locked by "
                f"Windows Defender. Exclude the upload folder (C:\\WINDOWS\\TEMP\\hex_uploads) "
                f"from Defender, or disable real-time monitoring, then re-upload the sample.")
    return base_msg


@app.route("/api/file/pe")
def api_file_pe():
    """Parse PE header and return structured analysis with IOC indicators."""
    filepath = request.args.get("path", "")
    if not filepath:
        return jsonify({"error": "No path specified"}), 400

    norm_path = os.path.normpath(filepath)
    if not os.path.isfile(norm_path):
        return jsonify({"error": _quarantine_hint(norm_path, "File not found")}), 404

    try:
        import pefile
    except ImportError:
        return jsonify({"error": "pefile module not installed"}), 500

    try:
        # Read the bytes ourselves and hand them to pefile via data= rather than
        # letting pefile mmap the path. mmap fails with [Errno 22] on Windows when
        # the file is locked (e.g. AV scanning a sample in TEMP), and reading the
        # bytes also avoids holding a file handle open on the sample.
        with open(norm_path, "rb") as f:
            pe_bytes = f.read()
        pe = pefile.PE(data=pe_bytes, fast_load=False)
    except pefile.PEFormatError as e:
        return jsonify({"error": f"Not a valid PE file: {e}"}), 400
    except (IOError, OSError) as e:
        return jsonify({"error": _quarantine_hint(norm_path, f"Unable to read file: {e}")}), 500
    except Exception as e:
        return jsonify({"error": str(e)}), 500

    result = {"valid": True, "path": filepath}

    # --- DOS Header ---
    result["dos_header"] = {
        "e_magic": hex(pe.DOS_HEADER.e_magic),
        "e_lfanew": hex(pe.DOS_HEADER.e_lfanew),
    }

    # --- File Header ---
    machine_map = {0x14c: "i386", 0x8664: "AMD64", 0xaa64: "ARM64", 0x1c0: "ARM"}
    fh = pe.FILE_HEADER
    result["file_header"] = {
        "machine": machine_map.get(fh.Machine, hex(fh.Machine)),
        "machine_raw": hex(fh.Machine),
        "num_sections": fh.NumberOfSections,
        "timestamp": fh.TimeDateStamp,
        "timestamp_utc": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(fh.TimeDateStamp)),
        "characteristics": hex(fh.Characteristics),
        "is_dll": bool(fh.Characteristics & 0x2000),
        "is_exe": bool(fh.Characteristics & 0x0002),
        "is_large_address_aware": bool(fh.Characteristics & 0x0020),
        "symbols_stripped": bool(fh.Characteristics & 0x0008),
    }

    # --- Optional Header ---
    oh = pe.OPTIONAL_HEADER
    result["optional_header"] = {
        "magic": hex(oh.Magic),
        "is_pe32_plus": oh.Magic == 0x20b,
        "linker_version": f"{oh.MajorLinkerVersion}.{oh.MinorLinkerVersion}",
        "entry_point": hex(oh.AddressOfEntryPoint),
        "image_base": hex(oh.ImageBase),
        "section_alignment": oh.SectionAlignment,
        "file_alignment": oh.FileAlignment,
        "os_version": f"{oh.MajorOperatingSystemVersion}.{oh.MinorOperatingSystemVersion}",
        "subsystem": oh.Subsystem,
        "subsystem_name": pefile.SUBSYSTEM_TYPE.get(oh.Subsystem, "Unknown"),
        "dll_characteristics": hex(oh.DllCharacteristics),
        "aslr": bool(oh.DllCharacteristics & 0x0040),
        "dep_nx": bool(oh.DllCharacteristics & 0x0100),
        "no_seh": bool(oh.DllCharacteristics & 0x0400),
        "cfg": bool(oh.DllCharacteristics & 0x4000),
        "size_of_image": oh.SizeOfImage,
        "size_of_headers": oh.SizeOfHeaders,
        "checksum": hex(oh.CheckSum),
        "checksum_valid": pe.verify_checksum(),
    }

    # --- Sections with entropy ---
    sections = []
    # Reuse the bytes already read for pefile: a second open() here doubled
    # the I/O and left the handle open (the AV-lock issue noted above).
    file_data = pe_bytes
    total_entropy = calculate_entropy(file_data)
    result["total_entropy"] = total_entropy

    for section in pe.sections:
        sec_name = section.Name.decode("utf-8", errors="replace").rstrip("\x00")
        sec_data = section.get_data()
        entropy = calculate_entropy(sec_data)
        sec_info = {
            "name": sec_name,
            "virtual_address": hex(section.VirtualAddress),
            "virtual_size": section.Misc_VirtualSize,
            "raw_size": section.SizeOfRawData,
            "raw_offset": hex(section.PointerToRawData),
            "raw_offset_dec": section.PointerToRawData,
            "characteristics": hex(section.Characteristics),
            "executable": bool(section.Characteristics & 0x20000000),
            "writable": bool(section.Characteristics & 0x80000000),
            "readable": bool(section.Characteristics & 0x40000000),
            "entropy": entropy,
            "entropy_status": "high" if entropy >= ENTROPY_HIGH_THRESHOLD else "warn" if entropy >= ENTROPY_WARN_THRESHOLD else "normal",
            "size_ratio": round(section.SizeOfRawData / max(section.Misc_VirtualSize, 1), 3) if section.Misc_VirtualSize > 0 else 0,
        }
        # Check for packer section names
        for packer_name, packer_label in PACKER_SECTIONS.items():
            if sec_name.lower().startswith(packer_name.lower()):
                sec_info["packer_indicator"] = packer_label
                break
        # Flag if section is both writable and executable (RWX)
        if sec_info["executable"] and sec_info["writable"]:
            sec_info["rwx_warning"] = True
        sections.append(sec_info)

    result["sections"] = sections

    # --- Imports analysis ---
    imports = []
    suspicious_found = {}
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll_name = entry.dll.decode("utf-8", errors="replace")
            funcs = []
            for imp in entry.imports:
                func_name = imp.name.decode("utf-8", errors="replace") if imp.name else f"Ordinal_{imp.ordinal}"
                funcs.append({"name": func_name, "address": hex(imp.address) if imp.address else None})
                # Check against suspicious list
                for category, api_list in SUSPICIOUS_IMPORTS.items():
                    if func_name in api_list:
                        if category not in suspicious_found:
                            suspicious_found[category] = []
                        suspicious_found[category].append({"dll": dll_name, "function": func_name})
            imports.append({"dll": dll_name, "functions": funcs, "count": len(funcs)})

    result["imports"] = imports
    result["suspicious_imports"] = suspicious_found
    result["import_count"] = sum(i["count"] for i in imports)
    result["dll_count"] = len(imports)

    # --- Exports ---
    exports = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            exp_name = exp.name.decode("utf-8", errors="replace") if exp.name else f"Ordinal_{exp.ordinal}"
            exports.append({"name": exp_name, "ordinal": exp.ordinal, "address": hex(exp.address)})
    result["exports"] = exports

    # --- Resources (brief) ---
    resources = []
    if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        def _walk_resources(entries, level=0):
            for entry in entries:
                r = {"id": entry.id, "name": entry.name.string.decode() if entry.name else None}
                if hasattr(entry, "directory"):
                    _walk_resources(entry.directory.entries, level + 1)
                else:
                    data_entry = entry.data
                    r["size"] = data_entry.struct.Size
                    r["offset"] = hex(data_entry.struct.OffsetToData)
                    r["entropy"] = calculate_entropy(
                        pe.get_data(data_entry.struct.OffsetToData, data_entry.struct.Size)
                    )
                    resources.append(r)
        _walk_resources(pe.DIRECTORY_ENTRY_RESOURCE.entries)
    result["resources"] = resources[:50]  # Cap at 50

    # --- TLS callbacks (anti-debug indicator) ---
    tls_callbacks = []
    if hasattr(pe, "DIRECTORY_ENTRY_TLS"):
        tls = pe.DIRECTORY_ENTRY_TLS
        if tls.struct.AddressOfCallBacks:
            callback_rva = tls.struct.AddressOfCallBacks - pe.OPTIONAL_HEADER.ImageBase
            # The callback array holds pointers: 8 bytes in PE32+. Reading
            # DWORDs there interleaved the halves and stopped at the first
            # zero high half.
            is64 = pe.OPTIONAL_HEADER.Magic == 0x20B
            stride = 8 if is64 else 4
            read_ptr = pe.get_qword_at_rva if is64 else pe.get_dword_at_rva
            try:
                idx = 0
                while True:
                    cb_addr = read_ptr(callback_rva + idx * stride)
                    if not cb_addr:
                        break
                    tls_callbacks.append(hex(cb_addr))
                    idx += 1
                    if idx > 20:
                        break
            except Exception:
                pass
    result["tls_callbacks"] = tls_callbacks

    # --- IOC Summary / Flags ---
    flags = []
    if suspicious_found:
        for cat, items in suspicious_found.items():
            sev = "high" if cat in ("process_injection", "process_hollowing", "credential_access") else "medium"
            evidence = {
                "matched_apis": [f"{i['dll']}!{i['function']}" for i in items],
                "why": f"Imports from category '{cat}' are commonly used in malicious techniques ({cat.replace('_', ' ')})",
                "reference_apis": SUSPICIOUS_IMPORTS.get(cat, []),
            }
            flags.append({"type": "suspicious_import", "category": cat, "severity": sev, "detail": f"{len(items)} suspicious API(s) in category '{cat}'", "evidence": evidence})
    for sec in sections:
        if sec.get("rwx_warning"):
            flags.append({"type": "rwx_section", "severity": "high", "detail": f"Section '{sec['name']}' is Read+Write+Execute", "evidence": {"section": sec["name"], "permissions": sec.get("permissions", "RWX"), "why": "Sections with Read+Write+Execute permissions allow self-modifying code, a hallmark of shellcode and packers"}})
        if sec["entropy_status"] == "high":
            flags.append({"type": "high_entropy", "severity": "medium", "detail": f"Section '{sec['name']}' entropy {sec['entropy']:.2f} (encrypted/packed)", "evidence": {"section": sec["name"], "entropy": sec["entropy"], "threshold": ENTROPY_HIGH_THRESHOLD, "why": f"Entropy {sec['entropy']:.2f} exceeds threshold {ENTROPY_HIGH_THRESHOLD} indicating compressed, encrypted, or packed content"}})
        if sec.get("packer_indicator"):
            flags.append({"type": "packer", "severity": "medium", "detail": f"Section '{sec['name']}' matches packer: {sec['packer_indicator']}", "evidence": {"section": sec["name"], "packer": sec["packer_indicator"], "why": f"Section name matches known packer/protector signature: {sec['packer_indicator']}"}})
    if tls_callbacks:
        flags.append({"type": "tls_callback", "severity": "medium", "detail": f"{len(tls_callbacks)} TLS callback(s) detected (possible anti-debug)", "evidence": {"callbacks": tls_callbacks, "why": "TLS callbacks execute before the entry point and are commonly used for anti-debugging or to run code before analysis tools attach"}})
    if not result["optional_header"]["aslr"]:
        flags.append({"type": "no_aslr", "severity": "low", "detail": "ASLR not enabled", "evidence": {"why": "Address Space Layout Randomization is disabled, making ROP/exploit development easier"}})
    if not result["optional_header"]["dep_nx"]:
        flags.append({"type": "no_dep", "severity": "low", "detail": "DEP/NX not enabled", "evidence": {"why": "Data Execution Prevention is disabled, allowing shellcode execution from data segments"}})
    if total_entropy >= ENTROPY_HIGH_THRESHOLD:
        flags.append({"type": "high_total_entropy", "severity": "medium", "detail": f"Overall file entropy {total_entropy:.2f} suggests packing/encryption", "evidence": {"entropy": total_entropy, "threshold": ENTROPY_HIGH_THRESHOLD, "why": f"Whole-file entropy {total_entropy:.2f} exceeds {ENTROPY_HIGH_THRESHOLD}, typical of packed/encrypted executables (normal code is 5.0-6.5)"}})

    result["flags"] = flags
    result["flag_count"] = {"high": len([f for f in flags if f["severity"] == "high"]), "medium": len([f for f in flags if f["severity"] == "medium"]), "low": len([f for f in flags if f["severity"] == "low"])}

    # --- DiE-style Detection Analysis ---
    try:
        detection_result = detect_pe_characteristics(pe, file_data, sections)
        result["detection"] = detection_result
    except Exception as e:
        result["detection"] = {"detections": [], "assessment": "clean", "error": str(e),
                               "entropy_map": [], "section_layout": [], "file_size": len(file_data)}

    pe.close()
    return jsonify(result)


def _parse_cert_subject(dn):
    """Pull a human-friendly name out of an X.500 DN string.
    Returns the CN if present, else the O, else the raw DN."""
    if not dn:
        return ""
    fields = {}
    # DNs look like "CN=Microsoft Corporation, O=Microsoft Corporation, C=US".
    for part in dn.split(","):
        if "=" in part:
            k, _, v = part.partition("=")
            fields.setdefault(k.strip().upper(), v.strip())
    return fields.get("CN") or fields.get("O") or dn.strip()


def _pe_embedded_signature(pe):
    """Report whether the PE carries an embedded Authenticode signature
    (the IMAGE_DIRECTORY_ENTRY_SECURITY / certificate table)."""
    import pefile
    try:
        idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
        sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[idx]
        return {
            "has_embedded": bool(sec_dir.VirtualAddress and sec_dir.Size),
            "offset": hex(sec_dir.VirtualAddress) if sec_dir.VirtualAddress else None,
            "size": sec_dir.Size,
        }
    except Exception:
        return {"has_embedded": False, "offset": None, "size": 0}


def _authenticode_verify(norm_path):
    """Run Get-AuthenticodeSignature to determine the signer and trust status.
    Windows-only; returns None when PowerShell is unavailable (e.g. dev on macOS)."""
    escaped = norm_path.replace("'", "''")
    # Force UTF-8 output: Get-AuthenticodeSignature's StatusMessage is localized
    # (e.g. German "Signatur wurde überprüft.") and non-ASCII bytes crash the
    # subprocess reader thread under text=True, yielding empty stdout. We capture
    # bytes and decode with errors='replace' below. Also silence the progress stream.
    ps_cmd = (
        "$OutputEncoding=[Text.Encoding]::UTF8;"
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
        "$ProgressPreference='SilentlyContinue';"
        f"$s = Get-AuthenticodeSignature -LiteralPath '{escaped}';"
        "$o = [ordered]@{ status = $s.Status.ToString(); status_message = $s.StatusMessage };"
        "if ($s.SignerCertificate) { $c = $s.SignerCertificate;"
        "  $o.signer_subject = $c.Subject; $o.signer_issuer = $c.Issuer;"
        "  $o.signer_thumbprint = $c.Thumbprint; $o.signer_serial = $c.SerialNumber;"
        "  $o.not_before = $c.NotBefore.ToString('o'); $o.not_after = $c.NotAfter.ToString('o') };"
        "if ($s.TimeStamperCertificate) { $t = $s.TimeStamperCertificate;"
        "  $o.timestamp_subject = $t.Subject; $o.timestamp_thumbprint = $t.Thumbprint };"
        "[PSCustomObject]$o | ConvertTo-Json -Compress"
    )
    try:
        # Capture bytes (not text=True) and decode ourselves with errors='replace'
        # so localized non-ASCII output can't crash the reader thread.
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True, timeout=25,
        )
    except (FileNotFoundError, OSError):
        return None  # No PowerShell here (non-Windows host).
    except subprocess.TimeoutExpired:
        return {"status": "UnknownError", "status_message": "Signature verification timed out"}
    out = (result.stdout or b"").decode("utf-8", errors="replace").strip()
    if not out:
        err = (result.stderr or b"").decode("utf-8", errors="replace").strip()
        return {"status": "UnknownError",
                "status_message": err or "No output from Get-AuthenticodeSignature"}
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        return {"status": "UnknownError", "status_message": "Unparseable signature output"}


@app.route("/api/file/signature")
def api_file_signature():
    """Report who signed a file (Authenticode) and whether the signature is trusted.

    Combines the embedded certificate-table check (cross-platform, via pefile)
    with Windows' Get-AuthenticodeSignature for signer identity + trust status
    (which also covers catalog-signed OS binaries with no embedded signature).
    """
    filepath = request.args.get("path", "")
    if not filepath:
        return jsonify({"error": "No path specified"}), 400

    norm_path = os.path.normpath(filepath)
    if not os.path.isfile(norm_path):
        return jsonify({"error": _quarantine_hint(norm_path, "File not found")}), 404

    try:
        import pefile  # noqa: F401  (module-level alias used by helpers)
    except ImportError:
        return jsonify({"error": "pefile module not installed"}), 500

    result = {"path": filepath}

    # 1. Embedded certificate table (works anywhere). Non-fatal for non-PE files —
    # Get-AuthenticodeSignature still works for scripts, MSI, catalog-signed files.
    try:
        with open(norm_path, "rb") as f:
            pe_bytes = f.read()
        pe = pefile.PE(data=pe_bytes, fast_load=True)
        result["embedded"] = _pe_embedded_signature(pe)
        pe.close()
    except pefile.PEFormatError:
        result["embedded"] = {"has_embedded": False, "offset": None, "size": 0, "not_pe": True}
    except (IOError, OSError) as e:
        return jsonify({"error": _quarantine_hint(norm_path, f"Unable to read file: {e}")}), 500
    except Exception as e:
        result["embedded"] = {"has_embedded": False, "offset": None, "size": 0, "error": str(e)}

    # 2. Authenticode signer + trust status (Windows only).
    auth = _authenticode_verify(norm_path)
    if auth is None:
        # No PowerShell: fall back to the embedded-table indicator alone.
        has = result["embedded"]["has_embedded"]
        result["signed"] = has
        result["status"] = "EmbeddedSignaturePresent" if has else "NotSigned"
        result["verification_available"] = False
        result["note"] = ("Signer identity and trust could not be verified here "
                           "(PowerShell/Get-AuthenticodeSignature unavailable on this host). "
                           "Run the analysis on the Windows VM for full signer details.")
        return jsonify(result)

    status = auth.get("status", "UnknownError")
    result["verification_available"] = True
    result["status"] = status
    result["status_message"] = auth.get("status_message", "")
    result["signed"] = status not in ("NotSigned", "NotSupportedFileFormat")
    result["trusted"] = status == "Valid"

    if auth.get("signer_subject"):
        result["signer"] = {
            "name": _parse_cert_subject(auth.get("signer_subject")),
            "subject": auth.get("signer_subject"),
            "issuer": auth.get("signer_issuer", ""),
            "issuer_name": _parse_cert_subject(auth.get("signer_issuer", "")),
            "thumbprint": auth.get("signer_thumbprint", ""),
            "serial": auth.get("signer_serial", ""),
            "valid_from": auth.get("not_before", ""),
            "valid_to": auth.get("not_after", ""),
        }
    if auth.get("timestamp_subject"):
        result["timestamp"] = {
            "name": _parse_cert_subject(auth.get("timestamp_subject")),
            "subject": auth.get("timestamp_subject"),
            "thumbprint": auth.get("timestamp_thumbprint", ""),
        }

    return jsonify(result)


@app.route("/api/file/pe/section")
def api_file_pe_section():
    """Return detailed data for a specific PE section including hex dump and strings."""
    filepath = request.args.get("path", "")
    section_idx = request.args.get("index", type=int)
    max_bytes = max(1, min(request.args.get("max_bytes", 4096, type=int) or 4096, 16 * 1024 * 1024))

    if not filepath:
        return jsonify({"error": "No path specified"}), 400
    if section_idx is None:
        return jsonify({"error": "No section index specified"}), 400

    norm_path = os.path.normpath(filepath)
    if not os.path.isfile(norm_path):
        return jsonify({"error": _quarantine_hint(norm_path, "File not found")}), 404

    try:
        import pefile
    except ImportError:
        return jsonify({"error": "pefile module not installed"}), 500

    try:
        # See api_file_pe: read bytes and pass via data= to avoid mmap [Errno 22]
        # on Windows when the sample file is locked by AV.
        with open(norm_path, "rb") as f:
            pe_bytes = f.read()
        pe = pefile.PE(data=pe_bytes, fast_load=False)
    except pefile.PEFormatError as e:
        return jsonify({"error": f"Not a valid PE file: {e}"}), 400
    except (IOError, OSError) as e:
        return jsonify({"error": _quarantine_hint(norm_path, f"Unable to read file: {e}")}), 500
    except Exception as e:
        return jsonify({"error": str(e)}), 500

    if section_idx < 0 or section_idx >= len(pe.sections):
        pe.close()
        return jsonify({"error": f"Section index {section_idx} out of range (0-{len(pe.sections)-1})"}), 400

    section = pe.sections[section_idx]
    sec_name = section.Name.decode("utf-8", errors="replace").rstrip("\x00")
    sec_data = section.get_data()
    entropy = calculate_entropy(sec_data)

    # Build characteristic flags detail
    char_flags = []
    char_val = section.Characteristics
    flag_defs = [
        (0x00000020, "CNT_CODE", "Contains executable code"),
        (0x00000040, "CNT_INITIALIZED_DATA", "Contains initialized data"),
        (0x00000080, "CNT_UNINITIALIZED_DATA", "Contains uninitialized data"),
        (0x00000200, "LNK_INFO", "Contains comments or other info"),
        (0x00000800, "LNK_REMOVE", "Will not become part of image"),
        (0x00001000, "LNK_COMDAT", "Contains COMDAT data"),
        (0x00004000, "NO_DEFER_SPEC_EXC", "Reset speculative exception handling"),
        (0x00008000, "GPREL", "Contains GP-relative data"),
        (0x01000000, "LNK_NRELOC_OVFL", "Extended relocations"),
        (0x02000000, "MEM_DISCARDABLE", "Can be discarded as needed"),
        (0x04000000, "MEM_NOT_CACHED", "Cannot be cached"),
        (0x08000000, "MEM_NOT_PAGED", "Not pageable"),
        (0x10000000, "MEM_SHARED", "Can be shared in memory"),
        (0x20000000, "MEM_EXECUTE", "Can be executed as code"),
        (0x40000000, "MEM_READ", "Readable"),
        (0x80000000, "MEM_WRITE", "Writable"),
    ]
    for mask, name, desc in flag_defs:
        if char_val & mask:
            char_flags.append({"flag": name, "description": desc})

    # Generate hex dump of section data (limited)
    display_size = min(len(sec_data), max_bytes)
    hex_lines = []
    for offset in range(0, display_size, 16):
        chunk = sec_data[offset:offset + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        hex_lines.append(f"{offset:08x}  {hex_part:<48s} |{ascii_part}|")

    # Extract printable strings (min length 4)
    strings_found = []
    current = []
    str_offset = 0
    for i, b in enumerate(sec_data):
        if 32 <= b < 127:
            if not current:
                str_offset = i
            current.append(chr(b))
        else:
            if len(current) >= 4:
                strings_found.append({"offset": str_offset, "value": "".join(current)})
            current = []
    if len(current) >= 4:
        strings_found.append({"offset": str_offset, "value": "".join(current)})

    # Also look for wide (UTF-16 LE) strings
    wide_strings = []
    current = []
    str_offset = 0
    i = 0
    while i < len(sec_data) - 1:
        lo, hi = sec_data[i], sec_data[i + 1]
        if hi == 0 and 32 <= lo < 127:
            if not current:
                str_offset = i
            current.append(chr(lo))
        else:
            if len(current) >= 4:
                wide_strings.append({"offset": str_offset, "value": "".join(current), "encoding": "UTF-16LE"})
            current = []
        i += 2
    if len(current) >= 4:
        wide_strings.append({"offset": str_offset, "value": "".join(current), "encoding": "UTF-16LE"})

    result = {
        "index": section_idx,
        "name": sec_name,
        "virtual_address": hex(section.VirtualAddress),
        "virtual_size": section.Misc_VirtualSize,
        "raw_offset": hex(section.PointerToRawData),
        "raw_offset_dec": section.PointerToRawData,
        "raw_size": section.SizeOfRawData,
        "characteristics": hex(section.Characteristics),
        "characteristic_flags": char_flags,
        "entropy": entropy,
        "total_data_size": len(sec_data),
        "display_size": display_size,
        "hex_dump": "\n".join(hex_lines),
        "strings": strings_found[:500],
        "wide_strings": wide_strings[:200],
        "string_count": len(strings_found),
        "wide_string_count": len(wide_strings),
    }

    pe.close()
    return jsonify(result)


# --- ELF Analysis ---

# Suspicious ELF symbols/function imports (similar to PE suspicious imports)
SUSPICIOUS_ELF_IMPORTS = {
    "process_injection": ["ptrace", "process_vm_writev", "process_vm_readv", "__libc_dlopen_mode"],
    "code_execution": ["mprotect", "mmap", "execve", "execvp", "execl", "system", "popen", "dlopen", "dlsym"],
    "anti_debug": ["ptrace", "prctl", "getppid", "kill"],
    "networking": ["socket", "connect", "bind", "listen", "accept", "send", "recv", "sendto", "recvfrom", "getaddrinfo"],
    "file_operations": ["unlink", "rename", "chmod", "chown", "fchmod", "link", "symlink", "mount"],
    "privilege_escalation": ["setuid", "setgid", "seteuid", "setreuid", "setregid", "capset"],
    "crypto": ["EVP_EncryptInit", "EVP_DecryptInit", "AES_encrypt", "AES_decrypt", "RSA_public_encrypt", "RC4"],
    "evasion": ["fork", "daemon", "setsid", "dup2", "memfd_create", "fexecve"],
}

# Known ELF section names indicating packers/protectors
ELF_PACKER_SECTIONS = {
    "upx": "UPX",
    ".upx": "UPX",
    "UPX!": "UPX",
    ".themida": "Themida",
    ".enigma": "Enigma Protector",
    ".vmprotect": "VMProtect",
    ".packed": "Generic Packer",
    ".crypted": "Encrypted/Packed",
}


@app.route("/api/file/elf")
def api_file_elf():
    """Parse ELF header and return structured analysis with IOC indicators."""
    filepath = request.args.get("path", "")
    if not filepath:
        return jsonify({"error": "No path specified"}), 400

    norm_path = os.path.normpath(filepath)
    if not os.path.isfile(norm_path):
        return jsonify({"error": "File not found"}), 404

    try:
        with open(norm_path, "rb") as f:
            data = f.read()
    except Exception as e:
        return jsonify({"error": f"Cannot read file: {e}"}), 500

    # Verify ELF magic
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return jsonify({"error": "Not a valid ELF file (missing \\x7fELF magic)"}), 400

    result = {"valid": True, "path": filepath, "file_size": len(data)}

    # --- ELF Identification (e_ident) ---
    ei_class = data[4]  # 1=32bit, 2=64bit
    ei_data = data[5]   # 1=little-endian, 2=big-endian
    ei_version = data[6]
    ei_osabi = data[7]

    is_64 = ei_class == 2
    is_le = ei_data == 1
    endian = "<" if is_le else ">"

    class_map = {1: "ELF32", 2: "ELF64"}
    data_map = {1: "Little-endian (LSB)", 2: "Big-endian (MSB)"}
    osabi_map = {
        0: "UNIX System V", 1: "HP-UX", 2: "NetBSD", 3: "Linux",
        6: "Solaris", 7: "AIX", 8: "IRIX", 9: "FreeBSD",
        10: "Tru64", 11: "Novell Modesto", 12: "OpenBSD",
        64: "ARM EABI", 97: "ARM", 255: "Standalone"
    }

    result["ident"] = {
        "class": class_map.get(ei_class, f"Unknown ({ei_class})"),
        "is_64bit": is_64,
        "data": data_map.get(ei_data, f"Unknown ({ei_data})"),
        "is_little_endian": is_le,
        "version": ei_version,
        "osabi": osabi_map.get(ei_osabi, f"Unknown ({ei_osabi})"),
        "osabi_raw": ei_osabi,
    }

    # --- ELF Header ---
    type_map = {0: "NONE", 1: "REL (Relocatable)", 2: "EXEC (Executable)", 3: "DYN (Shared Object/PIE)", 4: "CORE"}
    machine_map = {
        0: "None", 2: "SPARC", 3: "x86 (i386)", 6: "Intel 80486",
        8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 22: "S390",
        40: "ARM", 43: "SPARC V9", 50: "IA-64", 62: "x86-64 (AMD64)",
        183: "AArch64 (ARM64)", 243: "RISC-V", 247: "eBPF",
    }

    if is_64:
        if len(data) < 64:
            return jsonify({"error": "File too small for ELF64 header"}), 400
        # ELF64 header: e_type(2) e_machine(2) e_version(4) e_entry(8) e_phoff(8) e_shoff(8) e_flags(4) e_ehsize(2) e_phentsize(2) e_phnum(2) e_shentsize(2) e_shnum(2) e_shstrndx(2)
        hdr = struct.unpack(f"{endian}HHI QQQ I HHHHHH", data[16:64])
        e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = hdr
    else:
        if len(data) < 52:
            return jsonify({"error": "File too small for ELF32 header"}), 400
        # ELF32 header
        hdr = struct.unpack(f"{endian}HHI III I HHHHHH", data[16:52])
        e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = hdr

    result["header"] = {
        "type": type_map.get(e_type, f"Unknown ({e_type})"),
        "type_raw": e_type,
        "machine": machine_map.get(e_machine, f"Unknown ({e_machine})"),
        "machine_raw": e_machine,
        "version": e_version,
        "entry_point": hex(e_entry),
        "program_header_offset": e_phoff,
        "section_header_offset": e_shoff,
        "flags": hex(e_flags),
        "header_size": e_ehsize,
        "ph_entry_size": e_phentsize,
        "ph_count": e_phnum,
        "sh_entry_size": e_shentsize,
        "sh_count": e_shnum,
        "sh_str_index": e_shstrndx,
        "is_executable": e_type == 2,
        "is_shared_object": e_type == 3,
        "is_pie": e_type == 3,  # DYN with entry point often means PIE
        "is_relocatable": e_type == 1,
    }

    # --- Security Features ---
    has_pie = e_type == 3
    has_nx = False  # Will check PT_GNU_STACK
    has_relro = False
    has_full_relro = False
    has_stack_canary = False  # Will check symbols
    has_fortify = False  # Will check symbols
    is_stripped = True  # Assume stripped unless we find .symtab

    # --- Section Headers ---
    sections = []
    shstrtab_data = b""

    # Read section header string table first
    if e_shstrndx < e_shnum and e_shoff > 0:
        if is_64:
            str_sec_offset = e_shoff + e_shstrndx * e_shentsize
            if str_sec_offset + e_shentsize <= len(data):
                sh_entry = struct.unpack(f"{endian}IIQQQQIIQQ", data[str_sec_offset:str_sec_offset + 64])
                shstrtab_offset = sh_entry[4]  # sh_offset
                shstrtab_size = sh_entry[5]    # sh_size
                if shstrtab_offset + shstrtab_size <= len(data):
                    shstrtab_data = data[shstrtab_offset:shstrtab_offset + shstrtab_size]
        else:
            str_sec_offset = e_shoff + e_shstrndx * e_shentsize
            if str_sec_offset + e_shentsize <= len(data):
                sh_entry = struct.unpack(f"{endian}IIIIIIIIII", data[str_sec_offset:str_sec_offset + 40])
                shstrtab_offset = sh_entry[4]
                shstrtab_size = sh_entry[5]
                if shstrtab_offset + shstrtab_size <= len(data):
                    shstrtab_data = data[shstrtab_offset:shstrtab_offset + shstrtab_size]

    def get_shstr(offset):
        """Get null-terminated string from section header string table."""
        if offset >= len(shstrtab_data):
            return ""
        end = shstrtab_data.find(b"\x00", offset)
        if end == -1:
            end = min(offset + 64, len(shstrtab_data))
        return shstrtab_data[offset:end].decode("utf-8", errors="replace")

    # Section type map
    sh_type_map = {
        0: "NULL", 1: "PROGBITS", 2: "SYMTAB", 3: "STRTAB", 4: "RELA",
        5: "HASH", 6: "DYNAMIC", 7: "NOTE", 8: "NOBITS", 9: "REL",
        10: "SHLIB", 11: "DYNSYM", 14: "INIT_ARRAY", 15: "FINI_ARRAY",
        0x6ffffff6: "GNU_HASH", 0x6ffffffd: "VERDEF", 0x6ffffffe: "VERNEED",
        0x6fffffff: "VERSYM",
    }

    total_entropy = calculate_entropy(data)
    result["total_entropy"] = total_entropy

    for i in range(e_shnum):
        offset = e_shoff + i * e_shentsize
        if offset + e_shentsize > len(data):
            break

        if is_64:
            sh = struct.unpack(f"{endian}IIQQQQIIQQ", data[offset:offset + 64])
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = sh
        else:
            sh = struct.unpack(f"{endian}IIIIIIIIII", data[offset:offset + 40])
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = sh

        sec_name = get_shstr(sh_name)

        # Calculate entropy for this section
        sec_entropy = 0.0
        if sh_type != 8 and sh_size > 0 and sh_offset + sh_size <= len(data):  # Not NOBITS
            sec_data_bytes = data[sh_offset:sh_offset + sh_size]
            sec_entropy = calculate_entropy(sec_data_bytes)

        sec_info = {
            "index": i,
            "name": sec_name,
            "type": sh_type_map.get(sh_type, f"0x{sh_type:x}"),
            "type_raw": sh_type,
            "flags": sh_flags,
            "flags_str": _elf_section_flags_str(sh_flags),
            "address": hex(sh_addr),
            "offset": hex(sh_offset),
            "offset_dec": sh_offset,
            "size": sh_size,
            "link": sh_link,
            "info": sh_info,
            "alignment": sh_addralign,
            "entry_size": sh_entsize,
            "entropy": sec_entropy,
            "entropy_status": "high" if sec_entropy >= ENTROPY_HIGH_THRESHOLD else "warn" if sec_entropy >= ENTROPY_WARN_THRESHOLD else "normal",
            "executable": bool(sh_flags & 0x4),
            "writable": bool(sh_flags & 0x1),
            "allocatable": bool(sh_flags & 0x2),
        }

        # Check for packer indicators
        for packer_name, packer_label in ELF_PACKER_SECTIONS.items():
            if sec_name.lower().startswith(packer_name.lower()):
                sec_info["packer_indicator"] = packer_label
                break

        # Flag WX (writable + executable) sections
        if sec_info["executable"] and sec_info["writable"]:
            sec_info["wx_warning"] = True

        # Check if .symtab exists (means not fully stripped)
        if sec_name == ".symtab":
            is_stripped = False

        sections.append(sec_info)

    result["sections"] = sections
    result["is_stripped"] = is_stripped

    # --- Program Headers (Segments) ---
    segments = []
    pt_type_map = {
        0: "NULL", 1: "LOAD", 2: "DYNAMIC", 3: "INTERP", 4: "NOTE",
        5: "SHLIB", 6: "PHDR", 7: "TLS",
        0x6474e550: "GNU_EH_FRAME", 0x6474e551: "GNU_STACK",
        0x6474e552: "GNU_RELRO", 0x6474e553: "GNU_PROPERTY",
    }

    for i in range(e_phnum):
        offset = e_phoff + i * e_phentsize
        if offset + e_phentsize > len(data):
            break

        if is_64:
            ph = struct.unpack(f"{endian}IIQQQQQQ", data[offset:offset + 56])
            p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = ph
        else:
            ph = struct.unpack(f"{endian}IIIIIIII", data[offset:offset + 32])
            p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = ph

        seg_info = {
            "index": i,
            "type": pt_type_map.get(p_type, f"0x{p_type:x}"),
            "type_raw": p_type,
            "flags": p_flags,
            "flags_str": _elf_segment_flags_str(p_flags),
            "offset": hex(p_offset),
            "vaddr": hex(p_vaddr),
            "paddr": hex(p_paddr),
            "filesz": p_filesz,
            "memsz": p_memsz,
            "align": p_align,
            "readable": bool(p_flags & 4),
            "writable": bool(p_flags & 2),
            "executable": bool(p_flags & 1),
        }

        # Check security features
        if p_type == 0x6474e551:  # GNU_STACK
            if not (p_flags & 1):  # Not executable
                has_nx = True
            seg_info["security_note"] = "NX stack" if not (p_flags & 1) else "Executable stack (no NX!)"

        if p_type == 0x6474e552:  # GNU_RELRO
            has_relro = True
            seg_info["security_note"] = "RELRO (read-only relocations)"

        # Extract interpreter path
        if p_type == 3 and p_filesz > 0 and p_offset + p_filesz <= len(data):  # PT_INTERP
            interp = data[p_offset:p_offset + p_filesz].rstrip(b"\x00").decode("utf-8", errors="replace")
            seg_info["interpreter"] = interp
            result["interpreter"] = interp

        segments.append(seg_info)

    result["segments"] = segments

    # --- Dynamic Section (imports, needed libraries) ---
    dynamic_entries = []
    needed_libs = []
    soname = None
    rpath = None
    runpath = None
    dynamic_strtab_offset = 0
    dynamic_strtab_size = 0

    # Find .dynstr section for resolving dynamic string table
    dynstr_data = b""
    for sec in sections:
        if sec["name"] == ".dynstr" and sec["offset_dec"] + sec["size"] <= len(data):
            dynstr_data = data[sec["offset_dec"]:sec["offset_dec"] + sec["size"]]
            break

    def get_dynstr(offset):
        if offset >= len(dynstr_data):
            return ""
        end = dynstr_data.find(b"\x00", offset)
        if end == -1:
            end = min(offset + 256, len(dynstr_data))
        return dynstr_data[offset:end].decode("utf-8", errors="replace")

    # Find and parse .dynamic section
    for sec in sections:
        if sec["name"] == ".dynamic" and sec["offset_dec"] + sec["size"] <= len(data):
            dyn_offset = sec["offset_dec"]
            dyn_size = sec["size"]
            entry_size = 16 if is_64 else 8

            dt_tag_map = {
                0: "NULL", 1: "NEEDED", 2: "PLTRELSZ", 3: "PLTGOT", 4: "HASH",
                5: "STRTAB", 6: "SYMTAB", 7: "RELA", 8: "RELASZ", 9: "RELAENT",
                10: "STRSZ", 11: "SYMENT", 12: "INIT", 13: "FINI", 14: "SONAME",
                15: "RPATH", 16: "SYMBOLIC", 17: "REL", 20: "PLTREL", 21: "DEBUG",
                23: "JMPREL", 24: "BIND_NOW", 25: "INIT_ARRAY", 26: "FINI_ARRAY",
                29: "RUNPATH", 30: "FLAGS", 0x6ffffffb: "FLAGS_1",
                0x6ffffff0: "VERSYM", 0x6ffffffe: "VERNEED", 0x6fffffff: "VERNEEDNUM",
            }

            i = 0
            while i < dyn_size:
                if is_64:
                    if dyn_offset + i + 16 > len(data):
                        break
                    d_tag, d_val = struct.unpack(f"{endian}qQ", data[dyn_offset + i:dyn_offset + i + 16])
                else:
                    if dyn_offset + i + 8 > len(data):
                        break
                    d_tag, d_val = struct.unpack(f"{endian}iI", data[dyn_offset + i:dyn_offset + i + 8])

                if d_tag == 0:  # DT_NULL
                    break

                tag_name = dt_tag_map.get(d_tag, f"0x{d_tag:x}")

                if d_tag == 1:  # DT_NEEDED
                    lib = get_dynstr(d_val)
                    needed_libs.append(lib)
                elif d_tag == 14:  # DT_SONAME
                    soname = get_dynstr(d_val)
                elif d_tag == 15:  # DT_RPATH
                    rpath = get_dynstr(d_val)
                elif d_tag == 29:  # DT_RUNPATH
                    runpath = get_dynstr(d_val)
                elif d_tag == 24:  # DT_BIND_NOW
                    has_full_relro = has_relro  # RELRO + BIND_NOW = Full RELRO
                elif d_tag == 0x6ffffffb:  # DT_FLAGS_1
                    if d_val & 0x1:  # DF_1_NOW
                        has_full_relro = has_relro

                i += entry_size
            break

    result["needed_libraries"] = needed_libs
    result["soname"] = soname
    result["rpath"] = rpath
    result["runpath"] = runpath

    # --- Symbol Analysis (from .dynsym) ---
    imported_symbols = []
    exported_symbols = []
    dynsym_data = b""
    dynsym_entsize = 24 if is_64 else 16

    for sec in sections:
        if sec["name"] == ".dynsym" and sec["offset_dec"] + sec["size"] <= len(data):
            dynsym_data = data[sec["offset_dec"]:sec["offset_dec"] + sec["size"]]
            break

    if dynsym_data:
        num_syms = len(dynsym_data) // dynsym_entsize
        for i in range(1, min(num_syms, 2000)):  # Skip index 0, cap at 2000
            sym_offset = i * dynsym_entsize
            if is_64:
                st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack(
                    f"{endian}IBBHQQ", dynsym_data[sym_offset:sym_offset + 24]
                )
            else:
                st_name, st_value, st_size, st_info, st_other, st_shndx = struct.unpack(
                    f"{endian}IIIBBH", dynsym_data[sym_offset:sym_offset + 16]
                )

            sym_name = get_dynstr(st_name)
            if not sym_name:
                continue

            st_bind = st_info >> 4
            st_type = st_info & 0xf

            sym_entry = {
                "name": sym_name,
                "bind": ["LOCAL", "GLOBAL", "WEAK"][st_bind] if st_bind < 3 else f"OTHER({st_bind})",
                "type": ["NOTYPE", "OBJECT", "FUNC", "SECTION", "FILE"][st_type] if st_type < 5 else f"OTHER({st_type})",
                "value": hex(st_value),
                "size": st_size,
                "shndx": st_shndx,
            }

            if st_shndx == 0:  # UND - imported
                imported_symbols.append(sym_entry)
            else:
                exported_symbols.append(sym_entry)

            # Check for stack canary / fortify
            if sym_name == "__stack_chk_fail" or sym_name == "__stack_chk_guard":
                has_stack_canary = True
            if "__fortify" in sym_name.lower() or sym_name.endswith("_chk"):
                has_fortify = True

    result["imported_symbols"] = imported_symbols[:500]
    result["exported_symbols"] = exported_symbols[:500]
    result["import_count"] = len(imported_symbols)
    result["export_count"] = len(exported_symbols)

    # --- Suspicious Import Detection ---
    suspicious_found = {}
    for sym in imported_symbols:
        for category, api_list in SUSPICIOUS_ELF_IMPORTS.items():
            if sym["name"] in api_list:
                if category not in suspicious_found:
                    suspicious_found[category] = []
                suspicious_found[category].append(sym["name"])
    result["suspicious_imports"] = suspicious_found

    # --- Security Summary ---
    result["security"] = {
        "pie": has_pie,
        "nx": has_nx,
        "relro": "Full" if has_full_relro else ("Partial" if has_relro else "None"),
        "stack_canary": has_stack_canary,
        "fortify": has_fortify,
        "stripped": is_stripped,
    }

    # --- IOC Flags ---
    flags = []

    if not has_nx:
        flags.append({"type": "no_nx", "severity": "high", "detail": "NX (non-executable stack) not enabled — stack is executable", "evidence": {"why": "Without NX, the stack is executable — shellcode placed on the stack via buffer overflows can run directly"}})
    if not has_pie:
        flags.append({"type": "no_pie", "severity": "medium", "detail": "Not a position-independent executable (no ASLR for main binary)", "evidence": {"why": "Without PIE, the main binary loads at a fixed address, making ROP gadgets and return-to-libc attacks trivial"}})
    if not has_relro:
        flags.append({"type": "no_relro", "severity": "medium", "detail": "No RELRO — GOT is writable (GOT overwrite attacks possible)", "evidence": {"why": "The Global Offset Table remains writable at runtime, allowing attackers to redirect function calls by overwriting GOT entries"}})
    elif not has_full_relro:
        flags.append({"type": "partial_relro", "severity": "low", "detail": "Partial RELRO — GOT partially protected", "evidence": {"why": "GOT is partially protected (read-only after relocation for some entries), but lazy-bound entries remain writable"}})
    if not has_stack_canary:
        flags.append({"type": "no_canary", "severity": "medium", "detail": "No stack canary detected (__stack_chk_fail not imported)", "evidence": {"why": "No stack-smashing protector — buffer overflows won't be detected by canary checks before return"}})
    if is_stripped:
        flags.append({"type": "stripped", "severity": "low", "detail": "Binary is stripped (no .symtab — harder to analyze)", "evidence": {"why": "Symbol table removed — function names and debug info unavailable, complicating reverse engineering (common in malware)"}})
    if rpath:
        flags.append({"type": "rpath", "severity": "medium", "detail": f"RPATH set: {rpath} (potential DLL hijacking)", "evidence": {"path": rpath, "why": f"RPATH '{rpath}' overrides standard library search order — an attacker can place a malicious .so in this path to hijack execution"}})
    if runpath:
        flags.append({"type": "runpath", "severity": "low", "detail": f"RUNPATH set: {runpath}", "evidence": {"path": runpath, "why": f"RUNPATH '{runpath}' is set (lower priority than RPATH but still influences library loading)"}})

    if suspicious_found:
        for cat, syms in suspicious_found.items():
            sev = "high" if cat in ("process_injection", "privilege_escalation", "anti_debug") else "medium"
            evidence = {
                "matched_apis": syms,
                "why": f"Imports from category '{cat}' are commonly used in malicious techniques ({cat.replace('_', ' ')})",
                "reference_apis": SUSPICIOUS_ELF_IMPORTS.get(cat, []),
            }
            flags.append({"type": "suspicious_import", "category": cat, "severity": sev, "detail": f"{len(syms)} suspicious symbol(s): {', '.join(syms[:5])}", "evidence": evidence})

    for sec in sections:
        if sec.get("wx_warning"):
            flags.append({"type": "wx_section", "severity": "high", "detail": f"Section '{sec['name']}' is Writable+Executable (W^X violation)", "evidence": {"section": sec["name"], "why": "Writable+Executable sections violate W^X policy, allowing self-modifying code — a strong indicator of shellcode or runtime unpacking"}})
        if sec["entropy_status"] == "high":
            flags.append({"type": "high_entropy", "severity": "medium", "detail": f"Section '{sec['name']}' entropy {sec['entropy']:.2f} (packed/encrypted)", "evidence": {"section": sec["name"], "entropy": sec["entropy"], "threshold": ENTROPY_HIGH_THRESHOLD, "why": f"Entropy {sec['entropy']:.2f} exceeds threshold {ENTROPY_HIGH_THRESHOLD} indicating compressed, encrypted, or packed content"}})
        if sec.get("packer_indicator"):
            flags.append({"type": "packer", "severity": "medium", "detail": f"Section '{sec['name']}' matches packer: {sec['packer_indicator']}", "evidence": {"section": sec["name"], "packer": sec["packer_indicator"], "why": f"Section name matches known packer/protector signature: {sec['packer_indicator']}"}})

    if total_entropy >= ENTROPY_HIGH_THRESHOLD:
        flags.append({"type": "high_total_entropy", "severity": "medium", "detail": f"Overall file entropy {total_entropy:.2f} suggests packing/encryption", "evidence": {"entropy": total_entropy, "threshold": ENTROPY_HIGH_THRESHOLD, "why": f"Whole-file entropy {total_entropy:.2f} exceeds {ENTROPY_HIGH_THRESHOLD}, typical of packed/encrypted executables (normal code is 4.5-6.0)"}})

    result["flags"] = flags
    result["flag_count"] = {
        "high": len([f for f in flags if f["severity"] == "high"]),
        "medium": len([f for f in flags if f["severity"] == "medium"]),
        "low": len([f for f in flags if f["severity"] == "low"]),
    }

    # --- DiE-style Detection Analysis ---
    try:
        detection_result = detect_elf_characteristics(
            data, sections, result.get("security", {}),
            has_pie, result.get("interpreter", ""), needed_libs
        )
        result["detection"] = detection_result
    except Exception as e:
        result["detection"] = {"detections": [], "assessment": "clean", "error": str(e),
                               "entropy_map": [], "section_layout": [], "file_size": len(data)}

    return jsonify(result)


def _elf_section_flags_str(flags):
    """Convert ELF section flags to human-readable string."""
    parts = []
    if flags & 0x1: parts.append("W")
    if flags & 0x2: parts.append("A")
    if flags & 0x4: parts.append("X")
    if flags & 0x10: parts.append("M")
    if flags & 0x20: parts.append("S")
    if flags & 0x40: parts.append("I")
    if flags & 0x80: parts.append("L")
    if flags & 0x100: parts.append("O")
    if flags & 0x200: parts.append("G")
    if flags & 0x400: parts.append("T")
    return "".join(parts) if parts else "—"


def _elf_segment_flags_str(flags):
    """Convert ELF segment flags to human-readable string."""
    parts = []
    if flags & 4: parts.append("R")
    if flags & 2: parts.append("W")
    if flags & 1: parts.append("X")
    return "".join(parts) if parts else "—"


# =====================================================================
# FILE MAP VISUALIZER
# Builds the three planes shown side by side in the file map views:
#   BytePlot  - every cell colored by the byte class it contains
#   Entropy   - local Shannon entropy heatmap (0..1, normalized by 8 bits)
#   Structure - PE/ELF structural regions mapped onto raw file offsets
# The planes are returned as base64 byte arrays so the browser can paint
# them onto a canvas without shipping the whole sample to the client.
# =====================================================================

# Byte classes used by the BytePlot plane (index -> legend entry).
BYTEPLOT_CLASS_NULL = 0      # 0x00
BYTEPLOT_CLASS_FF = 1        # 0xFF
BYTEPLOT_CLASS_VISIBLE = 2   # printable ASCII
BYTEPLOT_CLASS_INVISIBLE = 3 # control characters
BYTEPLOT_CLASS_NONASCII = 4  # >= 0x80

BYTEPLOT_LEGEND = [
    {"id": BYTEPLOT_CLASS_FF, "label": "0xFF", "color": "#ffffff"},
    {"id": BYTEPLOT_CLASS_NULL, "label": "0x00", "color": "#000000"},
    {"id": BYTEPLOT_CLASS_VISIBLE, "label": "visible ASCII", "color": "#1a3bff"},
    {"id": BYTEPLOT_CLASS_INVISIBLE, "label": "invisible ASCII", "color": "#00c814"},
    {"id": BYTEPLOT_CLASS_NONASCII, "label": "non-ASCII", "color": "#e6e600"},
]

ENTROPY_LEGEND = [
    {"value": 0.2, "label": "0.2 (repetition)", "color": "#2f4f54"},
    {"value": 0.5, "label": "0.5 (code)", "color": "#1f9aa8"},
    {"value": 0.8, "label": "0.8 (packed)", "color": "#22d3e0"},
]

# Structure colors: one hue family per structural role.
STRUCT_COLORS = {
    "msdos": "#1a3bff",
    "dos_stub": "#2b4fd4",
    "coff": "#00c814",
    "optional": "#ee2222",
    "section_table": "#e6e600",
    "section": "#dcdcdc",
    "resources": "#19c85a",
    "imports": "#00e000",
    "exports": "#ff9d00",
    "relocations": "#8b22ee",
    "debug": "#3b6dff",
    "tls": "#ff5fc8",
    "certificate": "#00bcbc",
    "load_config": "#b8a600",
    "iat": "#00b894",
    "delay_imports": "#7fd400",
    "exception": "#c05fff",
    "entry_point": "#ff2b3c",
    "overlay": "#6b7280",
    "elf_header": "#1a3bff",
    "program_headers": "#00c814",
    "section_headers": "#e6e600",
    "dynamic": "#8b22ee",
    "symbols": "#ff9d00",
    "notes": "#00bcbc",
}

# Greys cycled through consecutive sections so neighbours stay distinguishable.
SECTION_GREYS = ["#e4e4e4", "#c6c6c6", "#a9a9a9", "#8d8d8d"]


def _byteplot_plane(data, cols, max_rows):
    """Build the byteplot grid.

    Returns (plane_bytes, rows, bytes_per_cell, mode).

    When one cell maps to exactly one byte the plane is a stream of class
    indices ("class" mode) and the browser paints the legend colors directly.
    For bigger files a cell covers several bytes, so the plane carries blended
    RGB triples ("rgb" mode): the cell color is the average of its bytes'
    class colors. Averaging is what preserves texture - picking the majority
    class instead flattens mixed data into solid blocks.
    """
    size = len(data)
    if size == 0:
        return b"", 0, 1, "class"

    bytes_per_cell = max(1, math.ceil(size / (cols * max_rows)))
    rows = math.ceil(size / (bytes_per_cell * cols))

    # Translation table: byte value -> class index, so counting is done in C.
    table = bytearray(256)
    for b in range(256):
        if b == 0x00:
            table[b] = BYTEPLOT_CLASS_NULL
        elif b == 0xFF:
            table[b] = BYTEPLOT_CLASS_FF
        elif 0x20 <= b <= 0x7E:
            table[b] = BYTEPLOT_CLASS_VISIBLE
        elif b < 0x80:
            table[b] = BYTEPLOT_CLASS_INVISIBLE
        else:
            table[b] = BYTEPLOT_CLASS_NONASCII
    classified = data.translate(bytes(table))

    if bytes_per_cell == 1:
        # One byte per cell: the classified buffer already is the plane.
        return classified, rows, 1, "class"

    # Class colors in plane order, used to average a cell's bytes.
    rgb = [(0, 0, 0)] * 5
    for entry in BYTEPLOT_LEGEND:
        h = entry["color"].lstrip("#")
        rgb[entry["id"]] = (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16))

    plane = bytearray(rows * cols * 3)
    class_bytes = [bytes([c]) for c in range(5)]
    for idx in range(rows * cols):
        start = idx * bytes_per_cell
        if start >= size:
            break
        chunk = classified[start:start + bytes_per_cell]
        n = len(chunk)
        r = g = b = 0
        for cls in range(5):
            count = chunk.count(class_bytes[cls])
            if count:
                cr, cg, cb = rgb[cls]
                r += cr * count
                g += cg * count
                b += cb * count
        p = idx * 3
        plane[p] = r // n
        plane[p + 1] = g // n
        plane[p + 2] = b // n

    return bytes(plane), rows, bytes_per_cell, "rgb"


def _entropy_plane(data, rows, cols, min_window=64):
    """Local Shannon entropy per cell, scaled to 0..255 (1.0 == 8 bits/byte).

    Cells covering fewer than min_window bytes are widened with surrounding
    bytes, so a short block still yields a meaningful value instead of noise.
    """
    from collections import Counter

    size = len(data)
    total_cells = rows * cols
    if size == 0 or total_cells == 0:
        return b""

    cell_bytes = size / total_cells
    plane = bytearray(total_cells)
    log2 = math.log2

    for idx in range(total_cells):
        start = int(idx * cell_bytes)
        end = int((idx + 1) * cell_bytes)
        if end <= start:
            end = start + 1
        if end - start < min_window:
            # Widen symmetrically around the cell, clamped to the file.
            pad = (min_window - (end - start)) // 2
            start = max(0, start - pad)
            end = min(size, start + min_window)
            start = max(0, end - min_window)
        chunk = data[start:end]
        if not chunk:
            continue
        length = len(chunk)
        entropy = 0.0
        for count in Counter(chunk).values():
            p = count / length
            entropy -= p * log2(p)
        plane[idx] = min(255, int(entropy / 8.0 * 255))

    return bytes(plane)


def _clip_region(offset, size, file_size):
    """Clamp a region to the real file bounds; return None when it is outside."""
    if offset is None or size is None:
        return None
    try:
        offset, size = int(offset), int(size)
    except (TypeError, ValueError):
        return None
    if size <= 0 or offset < 0 or offset >= file_size:
        return None
    return offset, min(size, file_size - offset)


def _region(name, kind, offset, size, file_size, color=None, detail=None, priority=0):
    """Build a structure region entry, or None when it does not fit the file."""
    clipped = _clip_region(offset, size, file_size)
    if not clipped:
        return None
    offset, size = clipped
    return {
        "name": name,
        "kind": kind,
        "offset": offset,
        "size": size,
        "end": offset + size,
        "color": color or STRUCT_COLORS.get(kind, "#9ca3af"),
        "detail": detail or {},
        # Higher priority regions are painted last (on top of enclosing ones).
        "priority": priority,
    }


def _pe_structure_regions(pe, data):
    """Map PE headers, sections, data directories and overlay onto file offsets."""
    import pefile

    file_size = len(data)
    regions = []

    def add(*args, **kwargs):
        r = _region(*args, **kwargs)
        if r:
            regions.append(r)

    e_lfanew = pe.DOS_HEADER.e_lfanew
    add("MSDOS Header", "msdos", 0, min(64, e_lfanew or 64), file_size)
    if e_lfanew > 64:
        add("DOS Stub", "dos_stub", 64, e_lfanew - 64, file_size,
            detail={"note": "DOS stub / rich header area"})

    # PE signature + COFF file header.
    coff_size = 4 + 20
    add("COFF File Header", "coff", e_lfanew, coff_size, file_size, detail={
        "machine": hex(pe.FILE_HEADER.Machine),
        "sections": pe.FILE_HEADER.NumberOfSections,
    })

    opt_offset = e_lfanew + coff_size
    opt_size = pe.FILE_HEADER.SizeOfOptionalHeader
    add("Optional Header", "optional", opt_offset, opt_size, file_size, detail={
        "magic": hex(pe.OPTIONAL_HEADER.Magic),
        "entry_point_rva": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
    })

    table_offset = opt_offset + opt_size
    add("Section Table", "section_table", table_offset,
        pe.FILE_HEADER.NumberOfSections * 40, file_size,
        detail={"entries": pe.FILE_HEADER.NumberOfSections})

    # Sections (raw data on disk).
    end_of_sections = 0
    for i, section in enumerate(pe.sections):
        name = section.Name.decode("utf-8", errors="replace").rstrip("\x00") or f"section{i}"
        raw_off, raw_size = section.PointerToRawData, section.SizeOfRawData
        perms = "".join([
            "R" if section.Characteristics & 0x40000000 else "-",
            "W" if section.Characteristics & 0x80000000 else "-",
            "X" if section.Characteristics & 0x20000000 else "-",
        ])
        add(name, "section", raw_off, raw_size, file_size,
            color=SECTION_GREYS[i % len(SECTION_GREYS)],
            detail={
                "virtual_address": hex(section.VirtualAddress),
                "virtual_size": section.Misc_VirtualSize,
                "raw_size": raw_size,
                "permissions": perms,
                "entropy": round(calculate_entropy(section.get_data()), 3),
            })
        if raw_size:
            end_of_sections = max(end_of_sections, raw_off + raw_size)

    # Data directories, translated from RVA to raw file offsets.
    dir_map = [
        ("IMAGE_DIRECTORY_ENTRY_EXPORT", "Exports", "exports"),
        ("IMAGE_DIRECTORY_ENTRY_IMPORT", "Imports", "imports"),
        ("IMAGE_DIRECTORY_ENTRY_RESOURCE", "Resources", "resources"),
        ("IMAGE_DIRECTORY_ENTRY_EXCEPTION", "Exception Table", "exception"),
        ("IMAGE_DIRECTORY_ENTRY_BASERELOC", "Relocations", "relocations"),
        ("IMAGE_DIRECTORY_ENTRY_DEBUG", "Debug Info", "debug"),
        ("IMAGE_DIRECTORY_ENTRY_TLS", "TLS Directory", "tls"),
        ("IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG", "Load Config", "load_config"),
        ("IMAGE_DIRECTORY_ENTRY_IAT", "Import Address Table", "iat"),
        ("IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT", "Delay Imports", "delay_imports"),
    ]
    for entry_name, label, kind in dir_map:
        try:
            idx = pefile.DIRECTORY_ENTRY[entry_name]
            d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[idx]
            if not d.VirtualAddress or not d.Size:
                continue
            offset = pe.get_offset_from_rva(d.VirtualAddress)
            add(label, kind, offset, d.Size, file_size, priority=2,
                detail={"rva": hex(d.VirtualAddress), "size": d.Size})
        except Exception:
            continue

    # The certificate table is stored as a raw file offset, not an RVA.
    try:
        idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
        d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[idx]
        if d.VirtualAddress and d.Size:
            add("Certificate Table", "certificate", d.VirtualAddress, d.Size, file_size,
                priority=2, detail={"file_offset": hex(d.VirtualAddress), "size": d.Size})
    except Exception:
        pass

    # Entry point marker (small but always visible).
    try:
        ep_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        if ep_rva:
            ep_offset = pe.get_offset_from_rva(ep_rva)
            ep_section = ""
            for section in pe.sections:
                if section.contains_rva(ep_rva):
                    ep_section = section.Name.decode("utf-8", errors="replace").rstrip("\x00")
                    break
            add("Entry Point", "entry_point", ep_offset, 16, file_size, priority=5,
                detail={"rva": hex(ep_rva), "file_offset": hex(ep_offset), "section": ep_section})
    except Exception:
        pass

    # Overlay: everything appended behind the last section.
    if end_of_sections and end_of_sections < file_size:
        overlay_size = file_size - end_of_sections
        add("Overlay", "overlay", end_of_sections, overlay_size, file_size, priority=1,
            detail={
                "size": overlay_size,
                "entropy": round(calculate_entropy(data[end_of_sections:]), 3),
            })

    return regions


def _elf_structure_regions(data):
    """Map ELF header, program/section headers and sections onto file offsets."""
    file_size = len(data)
    if file_size < 16 or data[:4] != b"\x7fELF":
        return []

    is_64 = data[4] == 2
    endian = "<" if data[5] == 1 else ">"
    regions = []

    def add(*args, **kwargs):
        r = _region(*args, **kwargs)
        if r:
            regions.append(r)

    try:
        if is_64:
            hdr = struct.unpack(f"{endian}HHI QQQ I HHHHHH", data[16:64])
        else:
            hdr = struct.unpack(f"{endian}HHI III I HHHHHH", data[16:52])
    except struct.error:
        return []

    (_e_type, _e_machine, _e_version, e_entry, e_phoff, e_shoff,
     _e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) = hdr

    add("ELF Header", "elf_header", 0, e_ehsize or (64 if is_64 else 52), file_size)
    if e_phoff:
        add("Program Headers", "program_headers", e_phoff, e_phnum * e_phentsize, file_size,
            detail={"entries": e_phnum})
    if e_shoff:
        add("Section Headers", "section_headers", e_shoff, e_shnum * e_shentsize, file_size,
            detail={"entries": e_shnum})

    sh_fmt = f"{endian}IIQQQQIIQQ" if is_64 else f"{endian}IIIIIIIIII"
    sh_len = 64 if is_64 else 40

    # Section header string table, needed for section names.
    shstrtab = b""
    if e_shoff and e_shstrndx < e_shnum:
        try:
            off = e_shoff + e_shstrndx * e_shentsize
            entry = struct.unpack(sh_fmt, data[off:off + sh_len])
            if entry[4] + entry[5] <= file_size:
                shstrtab = data[entry[4]:entry[4] + entry[5]]
        except struct.error:
            pass

    def shname(name_off):
        if name_off >= len(shstrtab):
            return ""
        end = shstrtab.find(b"\x00", name_off)
        if end == -1:
            end = len(shstrtab)
        return shstrtab[name_off:end].decode("utf-8", errors="replace")

    # Sections that get their own color instead of the grey cycle.
    special = {
        ".dynamic": "dynamic", ".dynsym": "symbols", ".dynstr": "symbols",
        ".symtab": "symbols", ".strtab": "symbols",
        ".note.ABI-tag": "notes", ".note.gnu.build-id": "notes",
        ".rela.dyn": "relocations", ".rela.plt": "relocations",
        ".rel.dyn": "relocations", ".rel.plt": "relocations",
    }

    grey_idx = 0
    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        if off + sh_len > file_size:
            break
        try:
            sh = struct.unpack(sh_fmt, data[off:off + sh_len])
        except struct.error:
            break
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = sh[0], sh[1], sh[2], sh[3], sh[4], sh[5]
        name = shname(sh_name)
        sections.append({"name": name, "addr": sh_addr, "offset": sh_offset, "size": sh_size})
        # SHT_NULL has no content, SHT_NOBITS (.bss) occupies no file space.
        if sh_type in (0, 8) or sh_size == 0:
            continue
        perms = "".join([
            "A" if sh_flags & 0x2 else "-",
            "W" if sh_flags & 0x1 else "-",
            "X" if sh_flags & 0x4 else "-",
        ])
        kind = special.get(name)
        if kind:
            color = None
        else:
            kind = "section"
            color = SECTION_GREYS[grey_idx % len(SECTION_GREYS)]
            grey_idx += 1
        if name.startswith(".debug"):
            kind, color = "debug", None
        add(name or f"section{i}", kind, sh_offset, sh_size, file_size, color=color, detail={
            "address": hex(sh_addr),
            "size": sh_size,
            "flags": perms,
            "entropy": round(calculate_entropy(data[sh_offset:sh_offset + sh_size]), 3),
        })

    # Entry point: translate the virtual address through its containing section.
    if e_entry:
        for sec in sections:
            if sec["addr"] and sec["addr"] <= e_entry < sec["addr"] + sec["size"]:
                ep_offset = sec["offset"] + (e_entry - sec["addr"])
                add("Entry Point", "entry_point", ep_offset, 16, file_size, priority=5, detail={
                    "virtual_address": hex(e_entry),
                    "file_offset": hex(ep_offset),
                    "section": sec["name"],
                })
                break

    return regions


def _pe_import_tree(pe):
    """DLL -> function tree for the import graph, with suspicious APIs tagged."""
    tree = []
    if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        return tree

    # Flatten the suspicious API catalog once for quick lookups.
    api_category = {}
    for category, api_list in SUSPICIOUS_IMPORTS.items():
        for api in api_list:
            api_category[api] = category

    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll = entry.dll.decode("utf-8", errors="replace") if entry.dll else "?"
        funcs = []
        suspicious = 0
        for imp in entry.imports:
            name = imp.name.decode("utf-8", errors="replace") if imp.name else f"Ordinal_{imp.ordinal}"
            category = api_category.get(name)
            if category:
                suspicious += 1
            funcs.append({
                "name": name,
                "address": hex(imp.address) if imp.address else None,
                "category": category,
            })
        funcs.sort(key=lambda f: (f["category"] is None, f["name"].lower()))
        tree.append({
            "dll": dll,
            "count": len(funcs),
            "suspicious_count": suspicious,
            "functions": funcs[:400],
        })

    tree.sort(key=lambda d: (-d["suspicious_count"], d["dll"].lower()))
    return tree


def _pe_export_tree(pe):
    """Exported symbols, grouped under the reported DLL name."""
    if not hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        return None
    exp_dir = pe.DIRECTORY_ENTRY_EXPORT
    dll_name = ""
    try:
        if exp_dir.name:
            dll_name = exp_dir.name.decode("utf-8", errors="replace")
    except Exception:
        pass
    symbols = []
    for exp in exp_dir.symbols:
        name = exp.name.decode("utf-8", errors="replace") if exp.name else f"Ordinal_{exp.ordinal}"
        symbols.append({
            "name": name,
            "ordinal": exp.ordinal,
            "address": hex(exp.address) if exp.address else None,
        })
    symbols.sort(key=lambda s: s["name"].lower())
    return {
        "dll": dll_name or "(this image)",
        "count": len(symbols),
        "functions": symbols[:400],
    }


def _elf_symbol_trees(data):
    """Needed libraries and dynamic symbols for the ELF import/export graph.

    ELF does not record which library a symbol comes from, so imports are
    grouped as 'undefined dynamic symbols' with the DT_NEEDED list alongside.
    """
    file_size = len(data)
    if file_size < 64 or data[:4] != b"\x7fELF":
        return [], None

    is_64 = data[4] == 2
    endian = "<" if data[5] == 1 else ">"
    try:
        if is_64:
            hdr = struct.unpack(f"{endian}HHI QQQ I HHHHHH", data[16:64])
        else:
            hdr = struct.unpack(f"{endian}HHI III I HHHHHH", data[16:52])
    except struct.error:
        return [], None

    e_shoff, e_shentsize, e_shnum, e_shstrndx = hdr[5], hdr[10], hdr[11], hdr[12]
    sh_fmt = f"{endian}IIQQQQIIQQ" if is_64 else f"{endian}IIIIIIIIII"
    sh_len = 64 if is_64 else 40

    shstrtab = b""
    if e_shoff and e_shstrndx < e_shnum:
        try:
            off = e_shoff + e_shstrndx * e_shentsize
            entry = struct.unpack(sh_fmt, data[off:off + sh_len])
            if entry[4] + entry[5] <= file_size:
                shstrtab = data[entry[4]:entry[4] + entry[5]]
        except struct.error:
            pass

    def cstr(buf, offset):
        if offset >= len(buf):
            return ""
        end = buf.find(b"\x00", offset)
        if end == -1:
            end = len(buf)
        return buf[offset:end].decode("utf-8", errors="replace")

    named = {}
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        if off + sh_len > file_size:
            break
        try:
            sh = struct.unpack(sh_fmt, data[off:off + sh_len])
        except struct.error:
            break
        named[cstr(shstrtab, sh[0])] = {"offset": sh[4], "size": sh[5], "entsize": sh[9]}

    dynstr = b""
    if ".dynstr" in named:
        s = named[".dynstr"]
        if s["offset"] + s["size"] <= file_size:
            dynstr = data[s["offset"]:s["offset"] + s["size"]]

    # DT_NEEDED entries from .dynamic
    needed = []
    if ".dynamic" in named and dynstr:
        s = named[".dynamic"]
        ent = 16 if is_64 else 8
        fmt = f"{endian}qQ" if is_64 else f"{endian}iI"
        pos = s["offset"]
        end = min(s["offset"] + s["size"], file_size)
        while pos + ent <= end:
            try:
                d_tag, d_val = struct.unpack(fmt, data[pos:pos + ent])
            except struct.error:
                break
            if d_tag == 0:  # DT_NULL
                break
            if d_tag == 1:  # DT_NEEDED
                needed.append(cstr(dynstr, d_val))
            pos += ent

    # Dynamic symbols, split into undefined (imports) and defined (exports).
    imports, exports = [], []
    if ".dynsym" in named and dynstr:
        s = named[".dynsym"]
        ent = s["entsize"] or (24 if is_64 else 16)
        count = s["size"] // ent if ent else 0
        for i in range(min(count, 2000)):
            off = s["offset"] + i * ent
            if off + ent > file_size:
                break
            try:
                if is_64:
                    st_name, st_info, _st_other, st_shndx, st_value, _st_size = struct.unpack(
                        f"{endian}IBBHQQ", data[off:off + 24])
                else:
                    st_name, st_value, _st_size, st_info, _st_other, st_shndx = struct.unpack(
                        f"{endian}IIIBBH", data[off:off + 16])
            except struct.error:
                break
            name = cstr(dynstr, st_name)
            if not name:
                continue
            sym_type = {1: "OBJECT", 2: "FUNC", 6: "TLS"}.get(st_info & 0xF, "OTHER")
            if st_shndx == 0:  # SHN_UNDEF -> resolved at load time
                imports.append({"name": name, "category": None, "address": None, "type": sym_type})
            else:
                exports.append({"name": name, "ordinal": i, "address": hex(st_value), "type": sym_type})

    # Tag imported symbols that match the suspicious API catalog.
    api_category = {}
    for category, api_list in SUSPICIOUS_IMPORTS.items():
        for api in api_list:
            api_category[api] = category
    for sym in imports:
        sym["category"] = api_category.get(sym["name"])

    import_tree = []
    for lib in needed:
        import_tree.append({
            "dll": lib,
            "count": 0,
            "suspicious_count": 0,
            "functions": [],
            "note": "DT_NEEDED (symbol attribution not recorded in ELF)",
        })
    if imports:
        imports.sort(key=lambda f: (f["category"] is None, f["name"].lower()))
        import_tree.insert(0, {
            "dll": "undefined dynamic symbols",
            "count": len(imports),
            "suspicious_count": len([s for s in imports if s["category"]]),
            "functions": imports[:400],
        })

    export_tree = None
    if exports:
        exports.sort(key=lambda s: s["name"].lower())
        export_tree = {
            "dll": ".dynsym (defined symbols)",
            "count": len(exports),
            "functions": exports[:400],
        }

    return import_tree, export_tree


@app.route("/api/file/visualize")
def api_file_visualize():
    """File map planes (byteplot, entropy, structure) plus import/export trees."""
    import base64

    filepath = request.args.get("path", "")
    cols = min(max(request.args.get("cols", 256, type=int), 32), 512)
    max_rows = min(max(request.args.get("rows", 512, type=int), 64), 1024)
    entropy_cols = min(max(request.args.get("entropy_cols", 96, type=int), 4), 256)

    if not filepath:
        return jsonify({"error": "No path specified"}), 400

    norm_path = os.path.normpath(filepath)
    if not os.path.isfile(norm_path):
        return jsonify({"error": _quarantine_hint(norm_path, "File not found")}), 404

    # The same file is mapped by the hex minimap, the analysis panel and the
    # FileMap tab; computing the planes takes seconds for large samples.
    try:
        st = os.stat(norm_path)
        cache_key = (norm_path.lower(), st.st_mtime_ns, st.st_size, cols, max_rows, entropy_cols)
    except OSError:
        cache_key = None
    cached = _visualize_cache.get(cache_key) if cache_key else None
    if cached is not None:
        _visualize_cache.move_to_end(cache_key)
        return jsonify(dict(cached, path=filepath))

    try:
        with open(norm_path, "rb") as f:
            data = f.read(VISUALIZE_MAX_BYTES + 1)
    except (IOError, OSError) as e:
        return jsonify({"error": _quarantine_hint(norm_path, f"Unable to read file: {e}")}), 500

    truncated = len(data) > VISUALIZE_MAX_BYTES
    if truncated:
        data = data[:VISUALIZE_MAX_BYTES]

    if not data:
        return jsonify({"error": "File is empty"}), 400

    # --- Format detection + structure mapping ---
    fmt, regions, import_tree, export_tree = "raw", [], [], None
    parse_error = None

    if data[:2] == b"MZ":
        fmt = "PE"
        try:
            import pefile
            # Full parsing also walks resources, relocations and debug data,
            # which the map does not use and which dominate on large DLLs.
            pe = pefile.PE(data=data, fast_load=True)
            pe.parse_data_directories(directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
            ])
            regions = _pe_structure_regions(pe, data)
            import_tree = _pe_import_tree(pe)
            export_tree = _pe_export_tree(pe)
            pe.close()
        except ImportError:
            parse_error = "pefile module not installed"
        except Exception as e:
            parse_error = f"PE parsing failed: {e}"
    elif data[:4] == b"\x7fELF":
        fmt = "ELF"
        try:
            regions = _elf_structure_regions(data)
            import_tree, export_tree = _elf_symbol_trees(data)
        except Exception as e:
            parse_error = f"ELF parsing failed: {e}"

    # --- Planes ---
    byteplot, rows, bytes_per_cell, byteplot_mode = _byteplot_plane(data, cols, max_rows)
    entropy = _entropy_plane(data, rows, entropy_cols)

    # Legend entries for the structure column, deduplicated in paint order.
    # The offset lets the UI jump straight to a region from the legend.
    struct_legend, seen = [], set()
    for r in sorted(regions, key=lambda x: (x["priority"], x["offset"])):
        key = (r["name"], r["color"])
        if key in seen:
            continue
        seen.add(key)
        struct_legend.append({
            "label": r["name"],
            "color": r["color"],
            "kind": r["kind"],
            "offset": r["offset"],
        })

    result = {
        "format": fmt,
        "path": filepath,
        "filename": os.path.basename(norm_path),
        "file_size": len(data),
        "truncated": truncated,
        "rows": rows,
        "cols": cols,
        "bytes_per_cell": bytes_per_cell,
        "entropy_cols": entropy_cols,
        "byteplot": base64.b64encode(byteplot).decode("ascii"),
        "byteplot_mode": byteplot_mode,
        "entropy": base64.b64encode(entropy).decode("ascii"),
        "total_entropy": round(calculate_entropy(data), 3),
        "regions": sorted(regions, key=lambda r: (r["priority"], r["offset"])),
        "import_tree": import_tree,
        "export_tree": export_tree,
        "legend": {
            "byteplot": BYTEPLOT_LEGEND,
            "entropy": ENTROPY_LEGEND,
            "structure": struct_legend,
        },
        "parse_error": parse_error,
    }
    if cache_key:
        _visualize_cache[cache_key] = result
        while len(_visualize_cache) > VISUALIZE_CACHE_SIZE:
            _visualize_cache.popitem(last=False)
    return jsonify(result)


# --- Tool updates ---
_update_manager_lock = threading.Lock()


def _close_all_rizin():
    """End every rizin session; a rizin update replaces the files they run from."""
    manager = _rizin_manager
    if manager is not None:
        manager.shutdown()


ISOLATED_UPDATE_MESSAGE = ("Isolated mode is on: tool updates need the network and would run into TDC's own "
                           "block. Leave ISOLATED in the FIREWALL tab first.")


def _update_preconditions():
    """Why an update must not start now, or None. Runs without the manager lock."""
    if _fw_settings.isolated:
        return ISOLATED_UPDATE_MESSAGE
    resp = _probe_http(f"{DETONATOR_AGENT_API}/api/lock/status")
    if resp is not None:
        try:
            lock = resp.json()
        except ValueError:
            lock = None
        # An unreachable agent or an unreadable answer is not a running detonation
        if isinstance(lock, dict) and (lock.get("in_use") or lock.get("locked")):
            return "A detonation is running. Wait until it finishes."
    with _sweep_lock:
        sweeping = bool(_sweep_state.get("running"))
    if sweeping:
        return "A memory sweep is running."
    with _pd_db_lock:
        dumping = bool(_pd_db_state.get("running"))
    if dumping:
        return "A process dump is running."
    if _scans_running() > 0:
        return "A scan is running. Wait until it finishes."
    if _syscall_scan_running():
        return "A syscall scan is running. Wait until it finishes."
    if _syscall_extracting():
        return "A syscall baseline is being extracted. Wait until it finishes."
    if _binary_graph_building():
        return "A binary graph is being built. Wait until it finishes."
    return None


def _get_update_manager():
    global _update_manager
    with _update_manager_lock:
        if _update_manager is None:
            default_log = (r"C:\tools\logs\tool-updates.log" if os.name == "nt"
                           else os.path.join(APP_DIR, "tool-updates.log"))
            _update_manager = tool_updates.UpdateManager(
                tool_updates.Env(),
                state_path=os.path.join(APP_DIR, "tool_updates_state.json"),
                log_path=os.environ.get("TDC_UPDATE_LOG") or default_log,
                scripts_dir=os.environ.get("TDC_SCRIPTS_DIR") or r"C:\tdc\scripts",
                preconditions=_update_preconditions,
                close_rizin=_close_all_rizin)
        return _update_manager


@app.route("/api/updates")
def api_updates():
    """State of the tool updates: mode, last check, one entry per tool, progress."""
    return jsonify(_get_update_manager().snapshot())


@app.route("/api/updates/check", methods=["POST"])
def api_updates_check():
    """Start an update check in the background (202; 409 while busy or while ISOLATED is on)."""
    if _fw_settings.isolated:
        return jsonify({"error": ISOLATED_UPDATE_MESSAGE}), 409
    status, body = _get_update_manager().start_check()
    return jsonify(body), status


@app.route("/api/updates/apply", methods=["POST"])
def api_updates_apply():
    """Install updates. Body: {"tools": [ids] | "all", "include_pinned": false}."""
    data = request.get_json(silent=True)
    tools = data.get("tools") if isinstance(data, dict) else None
    include_pinned = data.get("include_pinned", False) if isinstance(data, dict) else False
    valid = tools == "all" or (isinstance(tools, list) and all(isinstance(t, str) for t in tools))
    if not valid:
        return jsonify({"error": 'tools must be "all" or a list of tool ids'}), 400
    if not isinstance(include_pinned, bool):
        return jsonify({"error": "include_pinned must be true or false"}), 400
    status, body = _get_update_manager().start_apply(tools, include_pinned=include_pinned)
    return jsonify(body), status


def _update_check_hours():
    """TDC_UPDATE_CHECK_HOURS: hours between automatic checks, 0 = never (default 24).

    Anything that is not a finite number (junk, nan, inf) counts as the default."""
    try:
        hours = float(os.environ.get("TDC_UPDATE_CHECK_HOURS", "24"))
    except ValueError:
        return 24
    return hours if math.isfinite(hours) else 24


def _update_check_loop(hours, sleep=time.sleep, rounds=None):
    """Check for updates every ``hours`` hours, after a first wait of 5 minutes.

    Only looks, never installs, and skips a round while a check or install is
    already running. ``rounds`` limits the loop for tests."""
    log = logging.getLogger(__name__)
    seconds = hours * 3600 if math.isfinite(hours) and hours > 0 else 24 * 3600

    def pause(span):
        # a sleep that raises (a huge or odd value) must not end the thread
        try:
            sleep(span)
        except Exception as exc:
            log.warning("Daily tool update check: cannot sleep %s s (%s); using 24 h", span, exc)
            try:
                sleep(24 * 3600)
            except Exception:
                pass

    pause(300)
    done = 0
    while rounds is None or done < rounds:
        done += 1
        try:
            manager = _get_update_manager()
            if _fw_settings.isolated:
                log.info("Daily tool update check skipped: Isolated mode is on")
            elif manager.snapshot()["mode"] == "idle":
                manager.start_check()
        except Exception as exc:
            log.warning("Daily tool update check failed: %s", exc)
        pause(seconds)


def _start_update_check_thread():
    hours = _update_check_hours()
    if hours <= 0:
        return None
    thread = threading.Thread(target=_update_check_loop, args=(hours,), name="tool-update-check", daemon=True)
    thread.start()
    return thread


# --- LOGS tab: sources, search and the collector -----------------------
_IS_WINDOWS = sys.platform == "win32"
_WINDOWS_ONLY_HINT = "Windows event logs are only available on the VM."
POWERSHELL_LOG = "Microsoft-Windows-PowerShell/Operational"
_PS_EVENT_IDS = "(EventID=4103 or EventID=4104 or EventID=4100)"
_RECORD_ID = re.compile(r"<EventRecordID>(\d+)</EventRecordID>")
LOG_POLL_SECONDS = 10
LOG_READ_LIMIT = 5000
FIREWALL_LOG = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                            "System32", "LogFiles", "Firewall", "pfirewall.log")
FIREWALL_FIRST_READ_BYTES = 4 * 1024 * 1024
FIREWALL_READ_BYTES = 8 * 1024 * 1024
FIREWALL_HEADER_BYTES = 8192
FIREWALL_MAX_LINE = 65536
FIREWALL_OFF_HINT = "Firewall is off; no packets are logged."
FIREWALL_MISSING_HINT = ("The firewall log does not exist yet; run scripts/configure-logging.ps1 "
                         "to log allowed and blocked packets.")
_firewall_off_cache = (0.0, False)
_firewall_off_lock = threading.Lock()


def _read_powershell_log(since_record_id):
    """The PowerShell events (4100, 4103, 4104) of the operational log; see log_store.Collector."""
    if not _IS_WINDOWS:
        raise RuntimeError(_WINDOWS_ONLY_HINT)
    if since_record_id is None:
        # first read: the newest events of the last 24 h
        query = f"*[System[{_PS_EVENT_IDS} and TimeCreated[timediff(@SystemTime) <= 86400000]]]"
        newest_first = True
    else:
        query = f"*[System[{_PS_EVENT_IDS} and EventRecordID>{int(since_record_id)}]]"
        newest_first = False       # oldest first: a cut-off count never skips events
    raw, proc = _wevtutil_query(POWERSHELL_LOG, query, count=LOG_READ_LIMIT, newest_first=newest_first,
                                timeout=60)
    if proc.returncode != 0 and not proc.stdout:
        msg = _decode_console(proc.stderr).strip()
        raise RuntimeError(msg.splitlines()[0] if msg else f"wevtutil failed ({proc.returncode})")
    ids = [int(m) for m in _RECORD_ID.findall(raw or "")]
    return raw or "", max(ids) if ids else since_record_id


def _read_sysmon_for_logs(event_ids, since_iso):
    if not _IS_WINDOWS:
        raise RuntimeError(_WINDOWS_ONLY_HINT)
    # oldest first: when more than LOG_READ_LIMIT events are due, the rest comes with the next tick
    return _read_sysmon_events(event_ids=list(event_ids), since=since_iso, max_events=LOG_READ_LIMIT,
                               newest_first=False)


def _firewall_is_off():
    """True when the Windows Firewall is off in every profile (registry, cached for a minute)."""
    global _firewall_off_cache
    with _firewall_off_lock:
        stamp, value = _firewall_off_cache
        if time.time() - stamp < 60:
            return value
    off = False
    try:
        import winreg
        base = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"
        states = []
        for profile in ("DomainProfile", "StandardProfile", "PublicProfile"):
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base + "\\" + profile) as key:
                states.append(int(winreg.QueryValueEx(key, "EnableFirewall")[0]))
        off = bool(states) and not any(states)
    except Exception:
        off = False
    with _firewall_off_lock:
        _firewall_off_cache = (time.time(), off)
    return off


def _whole_lines(data, at_eof_limit=FIREWALL_MAX_LINE):
    """The bytes of ``data`` up to its last newline (all of it for an overlong unfinished line)."""
    cut = data.rfind(b"\n") + 1
    if cut == 0 and len(data) >= at_eof_limit:
        return data
    return data[:cut]


def _read_firewall_log(offset):
    """New text of the Windows Firewall log: ``(text, new_offset, hint)``; see log_store.Collector.

    Only complete lines are returned; the first read takes the header and the
    end of the file, because the collector only keeps the last 24 h anyway.
    """
    if not _IS_WINDOWS:
        raise RuntimeError(_WINDOWS_ONLY_HINT)
    try:
        size = os.path.getsize(FIREWALL_LOG)
    except OSError:
        return "", None, (FIREWALL_OFF_HINT if _firewall_is_off() else FIREWALL_MISSING_HINT)
    header = b""
    with open(FIREWALL_LOG, "rb") as f:
        if offset is None:
            start = max(0, size - FIREWALL_FIRST_READ_BYTES)
            if start > 0:
                head = f.read(FIREWALL_HEADER_BYTES)
                header = b"".join(line for line in head.splitlines(keepends=True)
                                  if line.startswith(b"#") and line.endswith(b"\n"))
        else:
            start = offset if 0 <= offset <= size else 0       # a smaller file was rotated
        limit = FIREWALL_READ_BYTES
        f.seek(start)
        data = f.read(min(limit, max(0, size - start)))
        skipped = 0
        if offset is None and start > 0:
            nl = data.find(b"\n")
            skipped = nl + 1 if nl >= 0 else len(data)           # the cut-off start of a line
            data = data[skipped:]
    data = _whole_lines(data)
    new_offset = start + (skipped if offset is None else 0) + len(data)
    return (header + data).decode("utf-8", errors="replace"), new_offset, ""


def make_log_collector(store):
    """A ``Collector`` for ``store`` reading the real Windows sources."""
    return log_store.Collector(
        store, _read_powershell_log, _read_sysmon_for_logs, _read_firewall_log,
        now=lambda: datetime.datetime.now(datetime.timezone.utc))


def _log_collector_loop(collector, seconds=LOG_POLL_SECONDS, rounds=None, sleep=time.sleep):
    done = 0
    while rounds is None or done < rounds:
        done += 1
        try:
            collector.tick()
        except Exception:
            _log_logger.exception("log collector tick failed")
        sleep(seconds)


def _start_log_collector_thread():
    # one thread only: Collector.tick is not thread-safe
    thread = threading.Thread(target=_log_collector_loop, args=(make_log_collector(_logs),),
                              name="log-collector", daemon=True)
    thread.start()
    return thread


def _json_safe(value):
    """``value`` with NaN and infinity replaced by None (JSON cannot carry them)."""
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {k: _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    return value


def _json_response(payload, status=200):
    try:
        body = json.dumps(payload, allow_nan=False)
    except ValueError:
        body = json.dumps(_json_safe(payload), allow_nan=False)
    return app.response_class(body, status=status, mimetype="application/json")


LOG_VALUE_LIMIT = 65536        # characters of one value in a search response; /api/logs/event/<id> has it all


def _cap_log_value(value):
    """``(value, cut)``: every string in ``value`` shortened to LOG_VALUE_LIMIT characters."""
    if isinstance(value, str):
        return (value[:LOG_VALUE_LIMIT], True) if len(value) > LOG_VALUE_LIMIT else (value, False)
    if isinstance(value, (list, tuple)):
        pairs = [_cap_log_value(v) for v in value]
        return ([p[0] for p in pairs], True) if any(p[1] for p in pairs) else (value, False)
    if isinstance(value, dict):
        pairs = {k: _cap_log_value(v) for k, v in value.items()}
        return ({k: p[0] for k, p in pairs.items()}, True) if any(p[1] for p in pairs.values()) else (value, False)
    return value, False


def _cap_log_event(event):
    """The event itself when all its values are short, else a copy with cut values and ``truncated_fields``."""
    if not isinstance(event, dict):
        return event
    message, cut_message = _cap_log_value(event.get("message"))
    fields, cut_fields = _cap_log_value(event.get("fields"))
    if not (cut_message or cut_fields):
        return event
    out = dict(event)
    out["message"], out["fields"], out["truncated_fields"] = message, fields, True
    return out


@app.route("/api/logs/search")
def api_logs_search():
    """Search the LOGS store: ?q= (default *), earliest (default -24h), latest, limit (1-1000, default 200)."""
    query = request.args.get("q", "*")
    if not query.strip():
        query = "*"
    earliest = request.args.get("earliest")
    earliest = "-24h" if earliest is None else (earliest.strip() or None)
    latest = (request.args.get("latest") or "").strip() or None
    limit = request.args.get("limit", 200, type=int)
    limit = max(1, min(200 if limit is None else limit, 1000))
    started = time.perf_counter()
    try:
        result = log_search.run(query, _logs.snapshot(), datetime.datetime.now(datetime.timezone.utc),
                                earliest=earliest, latest=latest, max_rows=limit)
    except log_search.SearchError as e:
        return jsonify({"error": str(e), "pos": e.pos}), 400
    except Exception:
        _log_logger.exception("log search failed: %r", query[:200])
        return jsonify({"error": "The search failed; see the web UI log."}), 500
    result["events"] = [_cap_log_event(e) for e in result["events"]]
    result["rows"] = [[_cap_log_value(cell)[0] for cell in row] for row in result["rows"]]
    result["took_ms"] = round((time.perf_counter() - started) * 1000, 1)
    return _json_response(result)


@app.route("/api/logs/event/<event_id>")
def api_logs_event(event_id):
    """One event of the LOGS store in full (the search response cuts long values)."""
    event = _logs.get(event_id)
    if event is None:
        return jsonify({"error": "Event not found; it may have left the store."}), 404
    return _json_response(event)


@app.route("/api/logs/sources")
def api_logs_sources():
    """The seven log sources with event count, last event time, status and hint."""
    return _json_response(_logs.sources())


# --- FIREWALL tab: readers, decisions, guarded fetch, capture store and routes ---------------
# firewall_store keeps the events, firewall judges them, firewall_rules acts, firewall_fetch fetches; this
# block is the wiring. The collector thread (tick + sweep) never waits for a fetch: a fetch runs on _fw_executor.
CAPTURE_DIR = r"C:\tdc\samples"
CAPTURES_FILE = os.path.join(APP_DIR, "captures.json")
PENDING_FILE = os.path.join(APP_DIR, "pending.json")
FIREWALL_STATE_FILE = os.path.join(APP_DIR, "firewall_state.json")
MAX_CAPTURES = 500
FETCH_MAX_BYTES = 64 * 1024 * 1024     # the three limits of the spec; firewall_fetch holds the fetch to them
FETCH_TIMEOUT = 30
FETCH_MAX_REDIRECTS = 3
FETCH_DEFAULT_UA = firewall_fetch.DEFAULT_USER_AGENT
FIREWALL_DECIDE_SECONDS = 30
FIREWALL_FINDING_WINDOW_S = 1800       # the connections a sweep looks at for a download (the first sweep: all)
FIREWALL_FINDING_FRESH_S = 3600        # an older finding is marked but no longer asked about
FIREWALL_WINDOW_GRACE_S = 60           # a detonation window stays open this long after its process ended
FIREWALL_RULES_TTL_S = 60              # every enforcement route forgets it, so only a change made outside TDC waits
FIREWALL_MARK_LIMIT = 5000
FETCH_CLOSE_ATTEMPTS = 3               # tries to take the per-fetch allow rule away again
FETCH_CLOSE_PAUSE = 0.2
FETCH_PATH_WAIT_S = 120                # how long a fetch waits for another one's rule write or removal
FIREWALL_FETCH_SWEEP_S = 60            # how often the sweep looks for a per-fetch rule no fetch is using
# What ISOLATED does not close, for the banner of the tab. Two things: Windows' own outbound Allow rules, which
# DefaultOutboundAction Block does not stop (ISOLATED switches the local ones off; what is still enabled is read
# back into ``allowed_out``), and TDC's fetcher, the venv's python.exe: a rule naming that program lets out
# whatever can run it, so it is written per fetch, for one address, and taken away when the fetch ends
# (firewall_rules.allow_fetch); what is left is that window.
FIREWALL_ISOLATED_RESIDUAL = (
    "ISOLATED sets the default outbound action to Block, which stops only what no rule allows, so it also switches "
    "off Windows' own outbound Allow rules (Core Networking's DNS among them) and switches exactly those on again "
    "when it is left. A rule a group policy sets cannot be switched off from here: what is still enabled is read "
    "back and named. Loopback stays open. TDC's own fetch is let out one address at a time, only while it runs: "
    "the fetcher is a Python interpreter, so a sample able to run it could reach that one address during those "
    "seconds. Part B's proxy closes this.")

_fw_store = firewall_store.FirewallStore()
_fw_settings = firewall_store.Settings(FIREWALL_STATE_FILE)
_fw_pending = firewall_store.PendingStore(PENDING_FILE)
_fw_runner = firewall_rules.run_powershell        # run(args) -> (rc, out, err); tests swap it
_fw_startup = None                                # what startup_state said at start (None before it ran)
_FW_START_ID = base64.b32encode(os.urandom(5)).decode("ascii").lower()   # names this server start for the toast
_fw_downloads = {}                                # (pid, dst_ip, dst_port) -> epoch of a download finding
_fw_scan_state = {"done": False}
_fw_decision_lock = threading.Lock()              # a decision and its firewall effect are one step
_fw_rules_lock = threading.Lock()
_fw_rules_cache = None                            # (epoch, rules | None, error | None)
_fw_windows_lock = threading.Lock()
_fw_windows_cache = (0.0, {})
_fw_window_alive = {}                             # submission id -> last time its process was seen running
_fw_ioc_cache = (0.0, (frozenset(), frozenset()))
_captures_lock = threading.Lock()
_fw_executor = None                               # runs the fetches; created on first use, tests inject one


def _fw_int(value):
    try:
        return None if isinstance(value, bool) else int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _fw_iso(epoch):
    if isinstance(epoch, bool) or not isinstance(epoch, (int, float)) or not math.isfinite(epoch):
        return None
    return datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).isoformat(
        timespec="milliseconds").replace("+00:00", "Z")


def _fw_json(payload, status=200):
    """``_json_response`` with every long string cut the way the LOGS routes do it."""
    return _json_response(_cap_log_value(payload)[0], status)


def _fw_error(message, status):
    return _fw_json({"error": message}, status)


def _firewall_decide_seconds():
    """TDC_FIREWALL_DECIDE_SECONDS: seconds an open decision waits before TDC acts (default 30).

    0 means fetch at once without asking. Junk, nan, inf and negative numbers count as the default; the
    value is held to an hour."""
    try:
        seconds = float(os.environ.get("TDC_FIREWALL_DECIDE_SECONDS", FIREWALL_DECIDE_SECONDS))
    except ValueError:
        return float(FIREWALL_DECIDE_SECONDS)
    if not math.isfinite(seconds) or seconds < 0:
        return float(FIREWALL_DECIDE_SECONDS)
    return min(seconds, 3600.0)


def _fw_fetcher_paths():
    """Every program TDC's own fetch can run as: the one that is never blocked, and the one ISOLATED lets out.

    On Windows a venv's ``python.exe`` is a launcher that starts the base interpreter (``sys._base_executable``)
    as a child, and that child owns the socket. A rule or a guard naming only one of the two would therefore
    have a blind spot - the fetch in ISOLATED would be blocked by TDC's own default action, with nothing saying
    why - so both are used wherever the fetcher is an identity. They are the same path outside a venv, and on a
    venv whose launcher *is* the interpreter; the duplicate is dropped.
    """
    paths = [sys.executable]
    base = getattr(sys, "_base_executable", None)
    if isinstance(base, str) and base.strip() and not any(
            base.strip().lower().replace("/", "\\") == p.strip().lower().replace("/", "\\") for p in paths):
        paths.append(base)
    return tuple(paths)


# ---- detonation windows ---------------------------------------------------------------------


def _process_started_at(pid):
    """Creation time (epoch) of the running process ``pid``; None when there is none (and off Windows)."""
    if os.name != "nt":
        return None
    import ctypes
    from ctypes import wintypes
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.restype = wintypes.HANDLE
    handle = kernel32.OpenProcess(0x1000, False, int(pid))      # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return None
    try:
        created, exited, kernel, user = (wintypes.FILETIME() for _ in range(4))
        code = wintypes.DWORD()
        if not kernel32.GetProcessTimes(handle, ctypes.byref(created), ctypes.byref(exited),
                                        ctypes.byref(kernel), ctypes.byref(user)):
            return None
        if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)) or code.value != 259:   # STILL_ACTIVE
            return None
        return ((created.dwHighDateTime << 32) | created.dwLowDateTime) / 1e7 - 11644473600
    finally:
        kernel32.CloseHandle(handle)


def _firewall_open_windows(now=None):
    """``{pid: submission id}`` of the detonation windows that are open now.

    A window is open while the submission's process runs, and ``FIREWALL_WINDOW_GRACE_S`` after it was last seen
    running (a dropper that ends within a second of its submission counts for that long, too). It is *not* every
    submission ever recorded: the BITS test of ``download_findings`` takes these PIDs as "a submission is
    active", and a six-hour-old one would make every BITS job of the day a detonation.
    """
    global _fw_windows_cache
    now = time.time() if now is None else now
    with _fw_windows_lock:
        stamp, cached = _fw_windows_cache
        if 0 <= now - stamp < 1.0:
            return dict(cached)
        try:
            with submissions_lock:
                subs = _load_submissions()
        except Exception:
            subs = []
        newest = {}
        for sub in sorted((s for s in subs if isinstance(s, dict)), key=lambda s: _to_epoch(s.get("timestamp")) or 0):
            try:
                pid = int(sub.get("agent_pid"))
            except (TypeError, ValueError):
                continue
            start = _to_epoch(sub.get("timestamp"))
            if start is not None and 0 <= now - start <= _AGENT_PID_WINDOW and pid > 0:
                newest[pid] = (start, str(sub.get("id") or pid))
        open_windows = {}
        for pid, (start, sub_id) in newest.items():
            try:
                began = _process_started_at(pid)
            except Exception:
                began = None
            if began is not None and began <= start + 30:        # the process the submission started, not a later one
                _fw_window_alive[sub_id] = now
            last = _fw_window_alive.get(sub_id, start)
            if now - last <= FIREWALL_WINDOW_GRACE_S:
                open_windows[pid] = sub_id
        for sub_id in set(_fw_window_alive) - {v[1] for v in newest.values()}:
            del _fw_window_alive[sub_id]
        _fw_windows_cache = (now, dict(open_windows))
        return open_windows


# ---- readers (Windows) ----------------------------------------------------------------------


def _fw_newest_record_id(log):
    """The newest EventRecordID of a log (0 when it is empty): what a reader reports when no event came back."""
    raw, proc = _wevtutil_query(log, None, count=1, newest_first=True, timeout=30)
    if proc.returncode != 0 and not proc.stdout:
        msg = _decode_console(proc.stderr).strip()
        raise RuntimeError(msg.splitlines()[0] if msg else f"wevtutil failed ({proc.returncode})")
    ids = [int(m) for m in _RECORD_ID.findall(raw or "")]
    return max(ids) if ids else 0


def _fw_read_record_log(log, event_filter, since, parse):
    """``(events, newest record id of the log)`` of an event log read by EventRecordID.

    When events came back the id is the newest of them (a cut-off read must not skip the rest). When none did it
    is the newest id of the *log*, so that the collector sees a cleared log: its ids start again below its cursor.
    """
    if not _IS_WINDOWS:
        raise RuntimeError(_WINDOWS_ONLY_HINT)
    if since is None:
        query = f"*[System[{event_filter} and TimeCreated[timediff(@SystemTime) <= 86400000]]]"
        newest_first = True
    else:
        query = f"*[System[{event_filter} and EventRecordID>{int(since)}]]"
        newest_first = False
    raw, proc = _wevtutil_query(log, query, count=LOG_READ_LIMIT, newest_first=newest_first, timeout=60)
    if proc.returncode != 0 and not proc.stdout:
        msg = _decode_console(proc.stderr).strip()
        raise RuntimeError(msg.splitlines()[0] if msg else f"wevtutil failed ({proc.returncode})")
    ids = [int(m) for m in _RECORD_ID.findall(raw or "")]
    return parse(raw or ""), (max(ids) if ids else _fw_newest_record_id(log))


def _fw_read_powershell(since=None):
    return _fw_read_record_log(POWERSHELL_LOG, _PS_EVENT_IDS, since, log_store.parse_powershell_events)


def _fw_parse_bits(raw):
    """BITS client EID 59/60 as ``{timestamp, event_id, record_id, data}``.

    No top-level ``pid``: the event's own ProcessID is the BITS service, not the process that asked."""
    out = []
    for chunk in log_store._event_chunks(raw):
        ev = log_store._xml_event(chunk)
        if ev is None or ev["record_id"] is None:
            continue
        data = dict(ev["data"])
        data["url"] = next((v for k, v in ev["data"].items() if k.lower() == "url"), "")
        out.append({"timestamp": _fw_iso(ev["epoch"]), "event_id": ev["event_id"],
                    "record_id": ev["record_id"], "data": data})
    return sorted(out, key=lambda e: e["record_id"])


def _fw_read_bits(since=None):
    return _fw_read_record_log("Microsoft-Windows-Bits-Client/Operational", "(EventID=59 or EventID=60)", since,
                               _fw_parse_bits)


class _FirewallLogReader:
    """The Windows Firewall log by byte offset; the answer always carries an int offset (or the reader raises)."""

    def __init__(self):
        self.fields = None

    def __call__(self, since=None):
        text, new_offset, hint = _read_firewall_log(since)
        if new_offset is None:
            raise RuntimeError(hint or "the firewall log cannot be read")
        found = log_store.firewall_fields(text)
        if found:
            self.fields = found
        return log_store.parse_firewall_log(text, None, self.fields), int(new_offset)


def _firewall_readers():
    return {"connections": _read_sysmon_for_logs, "dns": _read_sysmon_for_logs,
            "processes": _read_sysmon_for_logs, "powershell": _fw_read_powershell,
            "firewall": _FirewallLogReader(), "bits": _fw_read_bits}


# ---- the context and the rules --------------------------------------------------------------


# One debug line per PowerShell call of firewall_rules (its op, who asked, the wait for firewall_rules' lock, how long
# it ran), and one per wait for the rule cache's lock where that lock is held across a call: a press whose seconds
# vary is waiting for work it did not start, and these lines say whose. Only names TDC chose itself go in (the op,
# the route's rule, the thread's name), never a parameter or anything Windows answered, with one exception: the way
# a read answered (via=fast or via=cmdlet) and, on a fallback, its reason, quoted with %r so it stays one line.
_fw_call_logger = _log_logger.getChild("firewall_calls")


def _fw_caller():
    """The route that asked (method and its rule, not the requested path), or ``thread`` outside a request."""
    try:
        if has_request_context() and request.url_rule is not None:
            return f"{request.method} {request.url_rule.rule}"
    except Exception:
        pass
    return "thread"


def _fw_ms(value):
    return "-" if value is None else f"{value:.1f}"


def _fw_log_call(record):
    if not _fw_call_logger.isEnabledFor(logging.DEBUG):
        return
    way = ""
    if record.get("via") in firewall_rules.WAYS:
        way = f" via={record['via']}"
        if record.get("fallback"):
            way += f" fallback={str(record['fallback'])!r}"
    _fw_call_logger.debug("firewall call op=%r caller=%r thread=%r lock=%s wait_ms=%s run_ms=%s rc=%s%s",
                          record["op"], _fw_caller(), record["thread"], record["lock"] or "-",
                          _fw_ms(record["wait_ms"]), _fw_ms(record["run_ms"]),
                          "-" if record["rc"] is None else record["rc"], way)


firewall_rules.CALL_OBSERVER = _fw_log_call
FIREWALL_CALL_LOG_BYTES = 1024 * 1024
FIREWALL_CALL_LOG_KEEP = 3


def _fw_keep_call_log():
    """Write the lines of _fw_call_logger to ``firewall-calls.log`` beside the access log (rotated, a few MB at
    most), and nowhere else. Only the server itself does this (``__main__``); an import, a test above all, does not."""
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        handler = logging.handlers.RotatingFileHandler(os.path.join(LOG_DIR, "firewall-calls.log"),
                                                       maxBytes=FIREWALL_CALL_LOG_BYTES,
                                                       backupCount=FIREWALL_CALL_LOG_KEEP, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
        _fw_call_logger.addHandler(handler)
        _fw_call_logger.setLevel(logging.DEBUG)
        _fw_call_logger.propagate = False
    except Exception as e:      # a log that cannot be kept must not stop the web UI
        _log_logger.warning("firewall: the call log cannot be written: %s", e)


def _fw_take_rules_lock():
    """Take _fw_rules_lock; returns how long that waited in ms (it can be held across another thread's ``List``)."""
    started = time.perf_counter()
    _fw_rules_lock.acquire()
    return (time.perf_counter() - started) * 1000.0


def _fw_log_rules_wait(waited):
    if not _fw_call_logger.isEnabledFor(logging.DEBUG):
        return
    try:
        _fw_call_logger.debug("firewall wait lock=rules-cache caller=%r thread=%r wait_ms=%s", _fw_caller(),
                              threading.current_thread().name, _fw_ms(waited))
    except Exception:
        pass


def _fw_rules(force=False):
    """``(rules, error)`` of the TDC firewall rules; one PowerShell call per ``FIREWALL_RULES_TTL_S``.

    The cache's lock is held across that call. Its wait is logged only when a call follows, because a cache hit
    waits for nothing worth a line."""
    global _fw_rules_cache
    waited = _fw_take_rules_lock()
    try:
        cached = _fw_rules_cache
        if not force and cached is not None and 0 <= time.time() - cached[0] < FIREWALL_RULES_TTL_S:
            return cached[1], cached[2]
        _fw_log_rules_wait(waited)
        started = time.monotonic()
        try:
            found, error = firewall_rules.rules(_fw_runner), None
        except Exception as e:
            found, error = None, str(e).splitlines()[0][:300] if str(e) else type(e).__name__
        _fw_rules_cache = (time.time(), found, error)
        if found is not None:
            _fw_saw_cut(any(r.get("name") == firewall_rules.CUT_RULE and r.get("cuts") for r in found), started)
        return found, error
    finally:
        _fw_rules_lock.release()


def _fw_forget_rules():
    """Something may have changed in the firewall: the rules and the profiles are read again next time."""
    global _fw_rules_cache
    _fw_log_rules_wait(_fw_take_rules_lock())
    try:
        _fw_rules_cache = None
    finally:
        _fw_rules_lock.release()
    _fw_forget_profiles()


# Which firewall profiles are off, for the state GET /isolate shows every LIVE tick. Reading it is a PowerShell
# call and it changes about as often as somebody opens the firewall settings, so it is cached (an error, and any
# read while ISOLATED is on, for less time: see _fw_isolate_fact_ttl); an enforcement route forgets it. The enforcement
# routes themselves never use the cache: they read the profiles fresh (_fw_firewall_off_message) and store what
# they found.
FIREWALL_PROFILES_TTL_S = 60
# How far Sysmon's time of a connection and Windows' start time of a process may disagree (kill's PID-reuse test):
# both read the same clock, so only Sysmon's millisecond precision, which cuts the time down
FIREWALL_KILL_CLOCK_SLACK_S = 0.001
FIREWALL_PROFILES_ERROR_TTL_S = 10
_fw_profiles_cache = None                         # (stamp, off, error, blocking) or None
_fw_profiles_lock = threading.Lock()


def _fw_forget_profiles():
    global _fw_profiles_cache, _fw_allowed_cache
    with _fw_profiles_lock:
        _fw_profiles_cache = None
        _fw_allowed_cache = None


def _fw_read_profiles():
    """``(off, error)`` read now, and kept for _fw_profiles_off. ``off`` is None when they could not be read.

    The same read gives the profiles whose default outbound action in force is Block (``blocking``), kept beside
    them for _fw_outbound_blocking."""
    global _fw_profiles_cache
    try:
        states = firewall_rules.profile_states(_fw_runner)
        off, error = [s["name"] for s in states if not s["enabled"]], None
        blocking = [s["name"] for s in states if s["outbound"] == "Block"]
    except Exception as e:
        off, error, blocking = None, _fw_reason(e), None
    with _fw_profiles_lock:
        _fw_profiles_cache = (time.monotonic(), off, error, blocking)
    return off, error


def _fw_keep_profiles(off):
    """Keep ``off`` (the profiles that are off, as an enforcement route just read them back) for _fw_profiles_off.
    The default action is not in that answer, so it is kept as unknown and read when it is asked for."""
    global _fw_profiles_cache
    with _fw_profiles_lock:
        _fw_profiles_cache = (time.monotonic(), list(off), None, None)


def _fw_fresh_profiles():
    """The cached ``(stamp, off, error, blocking)`` while it is fresh, else None."""
    with _fw_profiles_lock:
        cached = _fw_profiles_cache
    if cached is not None and time.monotonic() - cached[0] < _fw_isolate_fact_ttl(cached[2]):
        return cached
    return None


def _fw_isolate_fact_ttl(error):
    """How long a read of the profiles or of the Allow list holds. While TDC isolates (the marker stands) as short
    as an error: ``verified`` rests on both, and a minute-old fact is the green badge lying. A rule does nothing on
    a profile whose firewall is off, so a profile switched off after the cut must show within a poll or two; and in
    stage ``isolated`` the cut rule is gone, so Block plus an empty Allow list is the only thing holding the egress,
    and a rule switched on again from outside must show as soon. Being isolated is a deliberate, attended state, so
    a call every 10 s there is the right price; otherwise these change about as often as someone opens the
    firewall settings."""
    if error or _fw_settings.isolated:
        return FIREWALL_PROFILES_ERROR_TTL_S
    return FIREWALL_PROFILES_TTL_S


def _fw_profiles_off():
    """``(off, error)`` from the cache while it is fresh, else read now. No lock is held across the PowerShell call."""
    cached = _fw_fresh_profiles()
    if cached is not None:
        return cached[1], cached[2]
    return _fw_read_profiles()


def _fw_outbound_blocking():
    """The profiles whose default outbound action in force is Block, from the same cached read as _fw_profiles_off
    (read now when the cache does not hold it); None when the profiles cannot be read."""
    cached = _fw_fresh_profiles()
    if cached is None or (cached[3] is None and cached[2] is None):
        _fw_read_profiles()
        cached = _fw_fresh_profiles() or (0.0, None, None, None)
    return cached[3]


# What still lets traffic out while ISOLATED is on (Windows' own outbound Allow rules that are enabled), for the
# band: read back by isolate itself, then cached like the profiles (for as short a time while ISOLATED is on, which
# is the only time it is read: see _fw_isolate_fact_ttl) and forgotten with them. Not read while
# ISOLATED is off: then everything is let out anyway.
_fw_allowed_cache = None                          # (stamp, rules | None, error | None) or None


def _fw_keep_allowed_out(found, error):
    global _fw_allowed_cache
    with _fw_profiles_lock:
        _fw_allowed_cache = (time.monotonic(), found, error)


def _fw_allowed_out():
    """``(rules, error)`` of what ISOLATED does not close; ``(None, None)`` while ISOLATED is off, and in stage ``cut``,
    where it is not read on purpose: the catch-all rule closes whatever they allow, and ``converge`` reads them."""
    if not _fw_settings.isolated or _fw_settings.stage == "cut":
        return None, None
    with _fw_profiles_lock:
        cached = _fw_allowed_cache
    if cached is not None:
        stamp, found, error = cached
        if time.monotonic() - stamp < _fw_isolate_fact_ttl(error):
            return found, error
    try:
        found, error = firewall_rules.allowed_out(_fw_runner), None
    except Exception as e:
        found, error = None, _fw_reason(e)
    _fw_keep_allowed_out(found, error)
    return found, error


def _fw_rule_keys(found):
    """``{key: rule_id}`` of the rules that stand. Several rules can share a key (tcp and udp): any one id will do."""
    keys = {}
    for rule in found or ():
        if rule.get("blocking") and rule.get("key"):
            keys.setdefault(rule["key"], rule["rule_id"])
    return keys


def _fw_ioc_sets():
    """``(ips, domains)`` of Rustinel's IOC lists, normalised; read again after a minute."""
    global _fw_ioc_cache
    stamp, cached = _fw_ioc_cache
    if time.time() - stamp < 60:
        return cached
    base = os.path.join(RUSTINEL_INSTALL_DIR, "rules", "ioc")

    def lines(name):
        try:
            with open(os.path.join(base, name), "r", encoding="utf-8", errors="replace") as f:
                return [l.strip() for l in f if l.strip() and not l.lstrip().startswith("#")]
        except OSError:
            return []
    ips = set()
    for text in lines("ips.txt"):
        try:
            addr = _ipaddress.ip_address(text.split()[0])
            ips.add(str(addr.ipv4_mapped if addr.version == 6 and addr.ipv4_mapped else addr))
        except ValueError:
            continue
    domains = {text.split()[0].lower().rstrip(".") for text in lines("domains.txt")}
    _fw_ioc_cache = (time.time(), (frozenset(ips), frozenset(domains)))
    return _fw_ioc_cache[1]


def _fw_url_host(url):
    try:
        return (_urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def _firewall_context(now=None):
    """The ``firewall.Context`` of this moment, and the error that kept the rules from it (or None)."""
    now = time.time() if now is None else now
    with store_lock:
        alerts = list(events_store.get("alerts") or [])
    found, error = _fw_rules()
    pending = {firewall.rule_key(i["finding"].get("image") or "", i["finding"].get("dst_ip") or "", None)
               for i in _fw_pending.open() if isinstance(i.get("finding"), dict)}
    targets = set()
    for item in _fw_pending.open() + _fw_pending.history(200):
        finding = item.get("finding") or {}
        targets.update(v for v in (finding.get("dst_ip"), _fw_url_host(finding.get("url") or "")) if v)
    for cap in _capture_store():
        targets.update(v for v in (cap.get("dst_ip"), _fw_url_host(cap.get("url") or "")) if v)
    ips, domains = _fw_ioc_sets()
    ctx = firewall.Context(
        dns=_fw_store.dns(), alerts=alerts, submission_pids=set(_firewall_open_windows(now)),
        ioc_ips=set(ips), ioc_domains=set(domains), processes=_fw_store.processes(),
        rules=_fw_rule_keys(found), pending=pending, fetch_targets=targets,
        downloads=set(_fw_downloads))      # one C-level pass: the collector thread adds to it meanwhile
    return ctx, error


def _fw_classified(since=None, until=None):
    """``(flows, rules_error)``: the connections of a window, bundled, tagged and placed, with captures attached."""
    events = _fw_store.events(since, until)
    ctx, error = _firewall_context()
    flows = firewall.classify(events, _fw_store.firewall_events(since, until), ctx)
    by_endpoint = {}
    for cap in _capture_store():
        by_endpoint.setdefault((str(cap.get("image") or "").lower(), cap.get("dst_ip"), cap.get("dst_port")),
                               []).append(cap["id"])
    for flow in flows:
        flow["capture_ids"] = by_endpoint.get((flow["image"].lower(), flow["dst_ip"], flow["dst_port"]), [])
    return flows, error


# ---- the capture store ----------------------------------------------------------------------


def _capture_store():
    """The recorded captures, oldest first (``captures.json``); a damaged file reads as empty."""
    with _captures_lock:
        try:
            with open(CAPTURES_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            return []
    return [c for c in data if isinstance(c, dict) and isinstance(c.get("id"), str)] if isinstance(data, list) else []


def _record_capture(meta):
    """Add ``meta`` to ``captures.json`` (500 entries at most, the oldest entry goes first; its file stays) and
    return it with its ``id``. Written like ``submissions.json``: beside the file, flushed, then put in its place."""
    entry = dict(meta, id=hashlib.sha256(f"{meta.get('sha256')}{meta.get('url')}{time.time()}{os.urandom(4).hex()}"
                                         .encode()).hexdigest()[:12])
    with _captures_lock:
        try:
            with open(CAPTURES_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            data = []
        data = [c for c in data if isinstance(c, dict)] if isinstance(data, list) else []
        data = (data + [entry])[-MAX_CAPTURES:]
        tmp = CAPTURES_FILE + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
                f.flush()
                os.fsync(f.fileno())
            for attempt in range(1, _REPLACE_ATTEMPTS + 1):
                try:
                    os.replace(tmp, CAPTURES_FILE)
                    break
                except PermissionError:
                    if attempt == _REPLACE_ATTEMPTS:
                        raise
                    time.sleep(_REPLACE_PAUSE)
        except BaseException:
            try:
                os.remove(tmp)
            except OSError:
                pass
            raise
    return entry


def _ensure_capture_dir(run=None):
    """Create ``CAPTURE_DIR``, empty its staging folder and exclude it from Defender (idempotent; only logs).

    Without the exclusion Defender eats the stage-2 file before anyone looks at it. install-webui.ps1 does the
    same at provisioning; doing it here as well is what makes the feature work on a VM that only got a deploy.
    ``.incoming`` is emptied because a fetch that was killed leaves a partial body in a folder that Defender
    ignores and ``/api/file/download`` can read."""
    try:
        os.makedirs(CAPTURE_DIR, exist_ok=True)
    except OSError as e:
        _log_logger.warning("cannot create %s: %s", CAPTURE_DIR, e)
        return False
    left = firewall_fetch.clear_staging(CAPTURE_DIR)
    if left:
        _log_logger.info("firewall: removed %d unfinished download(s) from %s", left,
                         os.path.join(CAPTURE_DIR, firewall_fetch.STAGING))
    if os.name != "nt" and run is None:
        return True
    quoted = CAPTURE_DIR.replace("'", "''")      # our own constant, not malware text
    try:
        rc, _, err = (run or firewall_rules.run_powershell)(
            [firewall_rules.POWERSHELL, "-NoProfile", "-NonInteractive", "-Command",
             f"Add-MpPreference -ExclusionPath '{quoted}' -ErrorAction Stop"])
        if rc != 0:
            _log_logger.warning("Defender exclusion for %s failed (%s): %s", CAPTURE_DIR, rc, (err or "").strip()[:200])
            return False
    except Exception as e:
        _log_logger.warning("Defender exclusion for %s failed: %s", CAPTURE_DIR, e)
        return False
    return True


# ---- what TDC did by itself, in LOGS --------------------------------------------------------


def _fw_log_action(method, by, status, finding=None, **fields):
    """Write one ``access`` event for something the FIREWALL tab did by itself, so LOGS can find it.

    A route becomes an ``access`` event through ``_log_request``; the block the detector places, the decision a
    deadline takes and the fetch that follows pass through no route at all, and the spec names all three among
    the actions that have to be traceable ("nothing happens silently"). The unattended contact with a C2 is the
    one action an analyst most needs to find again, so it is an event with the endpoint, the URL, the
    User-Agent that was sent and the outcome. ``by`` is ``detector``, ``analyst`` or ``deadline``.
    """
    finding = finding if isinstance(finding, dict) else {}
    path = "/internal/firewall/" + method.lower()
    event = {"method": method, "path": path, "query": "", "status": int(status), "duration_ms": 0.0,
             "remote_addr": "", "user_agent": "", "client": "tdc", "poll": False, "by": by,
             "image": str(finding.get("image") or "")[:_LOG_TEXT_LIMIT],
             "dst_ip": finding.get("dst_ip"), "dst_port": finding.get("dst_port"),
             "url": str(finding.get("url") or "")[:_LOG_TEXT_LIMIT], "finding_id": finding.get("id")}
    event.update({k: (v[:_LOG_TEXT_LIMIT] if isinstance(v, str) else v) for k, v in fields.items()})
    detail = " ".join(str(v) for v in (event.get("outcome"), event["dst_ip"], event["url"]) if v)
    try:
        _logs.add("access", _log_now(), f"{method} {path} ({event['status']}) {by}: {detail}".strip(), event)
    except Exception:       # an event that cannot be stored must not stop the action
        _log_logger.debug("firewall: action not written to the log", exc_info=True)


# ---- the guarded fetch ----------------------------------------------------------------------
# The mechanism - one address, one deadline, one size - is ``firewall_fetch``. What is here is the policy
# around it: which addresses this lab allows, the loader's own User-Agent, the way out of ISOLATED for the
# seconds a fetch takes, and the record that is kept of it.

_UA_PATTERNS = (
    re.compile(r"-UserAgent\s+['\"]([^'\"\r\n]{1,300})['\"]", re.I),
    re.compile(r"User-?Agent['\"]?\s*[,=:]\s*['\"]([^'\"\r\n]{1,300})['\"]", re.I),
    re.compile(r"(?:^|\s)(?:-A|--user-agent)\s+['\"]([^'\"\r\n]{1,300})['\"]", re.I),
)

_fw_fetch_paths = {}                     # the allow rules of a fetch (a tuple of names) -> its shared state
_fw_fetch_open = {}                      # rule name -> why it is still standing, for one that would not go
_fw_fetch_swept = 0.0                    # when the per-fetch rules were last swept for forgotten ones
_fw_fetch_sweeping = False               # that sweep is running: it removes every per-fetch rule, so wait
# Guards the two maps above and tells a fetch when another one's rule write or removal is done. Only the
# bookkeeping happens under it: a PowerShell call never does, or a collector tick would wait behind it.
_fw_fetch_cond = threading.Condition()


def _fw_reason(exc):
    """The first line of an exception, short enough for a field."""
    return (str(exc).splitlines() or [type(exc).__name__])[0][:300] or type(exc).__name__


def _fw_still_open(names):
    """Why a caller should worry, when a per-fetch allow rule would not go away; None when all of them went."""
    if not names:
        return None
    return ("the way out of ISOLATED could not be closed again: " + ", ".join(names) +
            " still allows TDC's fetcher out to that address")


def _loader_user_agent(finding):
    """The User-Agent the loader's own script or command line names for this URL, or None."""
    url = finding.get("url") or ""
    texts = [ev.get("message") for ev in _fw_store.powershell()] + [ev.get("commandline") for ev in _fw_store.process_events()]
    for text in texts:
        if not isinstance(text, str) or url not in text:
            continue
        for pattern in _UA_PATTERNS:
            for match in pattern.finditer(text):
                agent = firewall_fetch.clean_header_text(match.group(1))
                if agent:
                    return agent
    return None


def _fw_fetch_lan():
    """``TDC_FIREWALL_FETCH_LAN=1``: TDC may fetch from private addresses (a lab whose stage 2 sits on the LAN)."""
    return (os.environ.get("TDC_FIREWALL_FETCH_LAN") or "").strip().lower() in ("1", "true", "yes", "on")


def _fw_refuse_address(ip):
    """Why TDC will not connect to ``ip``, or None (``firewall_fetch.refuse_address`` with this lab's setting)."""
    return firewall_fetch.refuse_address(ip, allow_lan=_fw_fetch_lan())


def _fw_submission_for(finding):
    """The id of the submission whose process, or an ancestor of it, ran the loader; None if none did."""
    procs = _fw_store.processes()
    chain, pid = [], finding.get("origin_pid") if finding.get("origin_pid") is not None else finding.get("pid")
    while isinstance(pid, int) and pid not in chain and len(chain) < 32:
        chain.append(pid)
        pid = _fw_int((procs.get(pid) or {}).get("parent_pid"))
    wanted = {str(p) for p in chain}
    try:
        with submissions_lock:
            subs = _load_submissions()
    except Exception:
        return None
    for sub in reversed([s for s in subs if isinstance(s, dict)]):
        if str(sub.get("agent_pid")) in wanted:
            return sub.get("id")
    return None


def _fw_remember_open(name, problem, by, key=None):
    """Remember an allow rule that would not go away: the sweep retries it, LOGS and the tab show it.

    One event per hole, not one per retry, and the time it was first seen is kept. ``key`` is the rule set the
    fetch held it under, so a retry can claim the same set and no fetch is surprised by a removal.
    """
    with _fw_fetch_cond:
        before = _fw_fetch_open.get(name) or {}
        first = not before
        _fw_fetch_open[name] = {"rule_id": name, "problem": problem,
                                "key": list(key or before.get("key") or (name,)),
                                "since": before.get("since") or _fw_iso(time.time())}
    if first:
        _log_logger.warning("firewall: the per-fetch allow rule %s could not be removed (%s); TDC's fetcher "
                            "stays allowed out to that address until it goes", name, problem)
        _fw_log_action("ALLOW", by, 500, None, outcome="still open", rule_id=name, problem=problem)
    else:        # one warning and one event per hole, not one per retry
        _log_logger.debug("firewall: %s still stands (%s)", name, problem)


def _fw_forget_open(name):
    with _fw_fetch_cond:
        _fw_fetch_open.pop(name, None)


def _fw_claim_fetch_path(names, timeout=None):
    """Take a share of the allow rules ``names``: ``(writer, problem, held)``.

    ``writer`` is True for the one call that has to write them; everybody else waits until it has and then gets
    **its** problem, so two fetches sharing a rule tell the same story about it. A set of names that is being
    removed, and a full sweep, are waited out, so no removal can take away a rule a new fetch just made. The
    waiting happens on the condition and never on a PowerShell call, which is why the collector thread is only
    ever behind the bookkeeping. Waiting longer than ``FETCH_PATH_WAIT_S`` gives up. Against a sweep or a
    removal of these rules ``held`` is then False, nothing was claimed and there is nothing to give back; against
    another fetch's write the call takes a share anyway (``held`` True), which has to be given back like any other.
    """
    deadline = time.monotonic() + (FETCH_PATH_WAIT_S if timeout is None else timeout)
    with _fw_fetch_cond:
        while True:
            state = _fw_fetch_paths.get(names)
            if state is None and not _fw_fetch_sweeping:
                _fw_fetch_paths[names] = {"holders": 1, "busy": True, "problem": None}
                return True, None, True
            if state is not None and not state["busy"]:
                state["holders"] += 1
                return False, state["problem"], True
            left = deadline - time.monotonic()
            if left <= 0:
                if state is None:            # a sweep is removing every per-fetch rule; it owns them
                    return False, "a sweep of the per-fetch allow rules is still running", False
                if state["holders"] == 0:    # busy with no holder: they are being removed, and the entry goes too
                    return False, "the allow rules of this endpoint are still being removed", False
                state["holders"] += 1
                return False, (state["problem"] or
                               "another fetch to this endpoint is still writing its allow rule"), True
            _fw_fetch_cond.wait(left)


def _fw_wrote_fetch_path(names, problem):
    """The writer is done: let everyone waiting for these rules through, with what it found."""
    with _fw_fetch_cond:
        state = _fw_fetch_paths.get(names)
        if state is not None:
            state["busy"], state["problem"] = False, problem
        _fw_fetch_cond.notify_all()


def _fw_open_fetch_path(ip, port):
    """While ISOLATED, let TDC's own fetch out to this one endpoint for as long as this fetch lasts.

    ``(names, problem)``: the allow rules of this fetch - one per program the fetch may run as - and what is
    wrong with them, or None. ISOLATED shuts the default way out, so without a rule the fetch cannot
    happen; a standing allow rule for the fetcher would be much wider, because the fetcher is a Python
    interpreter (``firewall_rules.allow_fetch`` spells out the residual). A rule that cannot be written is not
    fatal: the fetch is tried and the problem is recorded with its result, for every fetch that shares it.
    """
    if not _fw_settings.isolated:
        return (), None
    programs = _fw_fetcher_paths()
    try:
        names = tuple(firewall_rules.fetch_rule_name(ip, port, program) for program in programs)
    except Exception as e:
        return (), _fw_reason(e)
    writer, problem, held = _fw_claim_fetch_path(names)
    if not held:
        return (), problem          # nothing was claimed, so this fetch holds nothing to give back
    if not writer:
        return names, problem
    problem = None
    try:
        for program, name in zip(programs, names):
            done = firewall_rules.allow_fetch(_fw_runner, fetcher=program, ip=ip, port=port)
            problem = problem or done["problem"]
            _fw_forget_open(name)                # it stands again, so it is no longer a hole left open
    except Exception as e:
        problem = _fw_reason(e)
    finally:
        _fw_forget_rules()
        _fw_wrote_fetch_path(names, problem)
    return names, problem


def _fw_close_fetch_path(names, by="fetch"):
    """Give up this fetch's share of the allow rules: ``(stuck, still_held)``.

    ``stuck`` are the rules that would not go - retried here, then remembered for the sweep, for LOGS and for
    the tab, because a way out of ISOLATED that nobody sees is worse than one they do. ``still_held`` says
    another fetch is using them, so they stand on purpose and this fetch left nothing open. The removal runs
    without the lock; while it does, the names stay claimed (``busy``), so a new fetch waits instead of
    watching its rule disappear.
    """
    if not names:
        return [], False
    with _fw_fetch_cond:
        state = _fw_fetch_paths.get(names)
        if state is None:                        # nobody holds them any more (ISOLATED was left, say)
            return [], False
        state["holders"] = max(0, state["holders"] - 1)
        if state["holders"] > 0:
            return [], True
        state["busy"] = True
    try:
        return _fw_remove_fetch_rules(names, by=by), False
    finally:
        with _fw_fetch_cond:
            _fw_fetch_paths.pop(names, None)
            _fw_fetch_cond.notify_all()


def _fw_remove_fetch_rules(names, attempts=None, sleep=time.sleep, by="fetch"):
    """Remove per-fetch allow rules, trying ``attempts`` times (``FETCH_CLOSE_ATTEMPTS``); what still stands.

    PowerShell runs without the fetch-path lock; only the bookkeeping takes it. What will not go is remembered
    (``_fw_remember_open``) so that the next sweep tries again; what goes is forgotten there.
    """
    attempts = FETCH_CLOSE_ATTEMPTS if attempts is None else max(1, int(attempts))
    stuck = []
    try:
        for name in names:
            problem = None
            for attempt in range(1, attempts + 1):
                try:
                    firewall_rules.deny_fetch(_fw_runner, name)
                    problem = None
                    break
                except Exception as e:
                    problem = _fw_reason(e)
                    if attempt < attempts:
                        sleep(FETCH_CLOSE_PAUSE)
            if problem is None:
                _fw_forget_open(name)
            else:
                stuck.append(name)
                _fw_remember_open(name, problem, by, key=tuple(names))
    finally:
        _fw_forget_rules()
    return stuck


def _fw_retry_fetch_paths(now=None):
    """Try again to close the ways out that would not close, and sweep for forgotten ones; what is left.

    Runs at every sweep, in the collector thread. Nothing else would close them: the fetch they belonged to is
    over, and while one stands TDC's fetcher is allowed out to that address. Every decision is taken under the
    lock and every PowerShell call outside it, so a tick is never behind a rule write.

    The full sweep removes *every* per-fetch rule - including one a crash left behind, which only it can find,
    because the names of those are gone with the process. It therefore runs only while ISOLATED is on and no
    fetch is in flight, at most every ``FIREWALL_FETCH_SWEEP_S``, and a fetch starting meanwhile waits for it.
    """
    global _fw_fetch_swept, _fw_fetch_sweeping
    now = time.time() if now is None else now
    with _fw_fetch_cond:
        in_flight = {name for names in _fw_fetch_paths for name in names}
        stuck = {tuple((_fw_fetch_open[name].get("key") or [name])) for name in _fw_fetch_open
                 if name not in in_flight}
        sweep = (bool(_fw_settings.isolated) and not _fw_fetch_paths
                 and now - _fw_fetch_swept >= FIREWALL_FETCH_SWEEP_S and not _fw_fetch_sweeping)
        if sweep:
            _fw_fetch_swept, _fw_fetch_sweeping = now, True
    for names in sorted(stuck):
        # Claiming the set a fetch would use keeps a new fetch from watching its rule disappear. A rule a crash
        # left behind has no such set (its names died with the process), so for that one the window stays: a
        # fetch to the very same endpoint, starting in the same moment, can lose its rule and fail once.
        writer, _, held = _fw_claim_fetch_path(names, timeout=0)
        if not held:
            continue                         # a sweep has them; it removes every per-fetch rule anyway
        if writer:
            _fw_close_fetch_path(names, by="sweep")
        else:
            _fw_close_fetch_path(names)      # a fetch holds these rules: it only gives the share back
    if sweep:
        try:
            removed, left = firewall_rules.forget_fetch_rules(_fw_runner)
            for name in removed:
                _fw_forget_open(name)
            if removed:
                _log_logger.warning("firewall: removed %d per-fetch allow rule(s) no fetch was using: %s",
                                    len(removed), ", ".join(removed))
            for rule in left:
                _fw_remember_open(rule["rule_id"], rule["problem"], "sweep")
        except Exception as e:
            _log_logger.warning("firewall: the per-fetch allow rules could not be checked: %s", e)
        finally:
            _fw_forget_rules()
            with _fw_fetch_cond:
                _fw_fetch_sweeping = False
                _fw_fetch_cond.notify_all()
    with _fw_fetch_cond:
        return sorted(_fw_fetch_open)


def _fw_fetch_failed(finding, message, by, agent, problem, closed=None, trouble=None):
    """Record a fetch that stored nothing in LOGS and answer with its reason."""
    _fw_log_action("FETCH", by, 500, finding, outcome="failed", error=message[:300],
                   user_agent=agent or firewall_fetch.DEFAULT_USER_AGENT, allow_problem=problem,
                   allow_closed=closed, close_problem=trouble)
    return {"error": message}


def _fetch_capture(pending, by="tdc"):
    """Fetch the file of a download finding, check it and store it; it is never executed and never reported.

    ``pending`` is the finding (``url``, ``dst_ip``, ``dst_port``, ``image``, ``pid``). The limits and the
    pinning to the observed address are ``firewall_fetch``; what this adds is the lab's address policy, the
    loader's User-Agent, the way out of ISOLATED for the time of the fetch, the geo and submission of the
    capture, the record in ``captures.json`` and the entry in LOGS. Returns the capture record, or
    ``{"error": ...}`` (with no ``sha256``) when nothing was stored.

    ``FETCH_TIMEOUT`` is the budget for all of it, the address checks and the firewall rule included, so the
    HTTP exchange gets what those left over. ``allow_closed`` is True when this fetch's way out is gone again,
    False while it still stands (``close_problem`` says why: it would not go, or another fetch is using it) and
    None when there was nothing to close, because ISOLATED is off.
    """
    finding = pending if isinstance(pending, dict) else {}
    started = time.monotonic()
    ip, port = finding.get("dst_ip"), finding.get("dst_port")
    agent = firewall_fetch.clean_header_text(_loader_user_agent(finding))
    rules, problem, out, error = (), None, None, None
    try:
        # checked here as well as inside fetch(): what TDC will not fetch must not even get a firewall rule
        refusal = _fw_refuse_address(ip) if isinstance(ip, str) else "no address"
        if refusal:
            raise firewall_fetch.FetchError("refused: " + refusal)
        firewall_fetch.target_of(finding.get("url"), ip, port)
        rules, problem = _fw_open_fetch_path(ip, port)
        out = firewall_fetch.fetch(finding.get("url"), ip, port, capture_dir=CAPTURE_DIR, user_agent=agent,
                                   timeout=FETCH_TIMEOUT - (time.monotonic() - started),
                                   max_bytes=FETCH_MAX_BYTES, max_redirects=FETCH_MAX_REDIRECTS,
                                   refuse=_fw_refuse_address)
    except firewall_fetch.FetchError as e:
        error = str(e)
    except Exception as e:
        _log_logger.warning("fetch failed: %s: %s", type(e).__name__, e)
        error = f"fetch failed: {type(e).__name__}"
    stuck, held = _fw_close_fetch_path(rules)     # whatever happened, this fetch's share is given back
    closed = None if not rules else not (stuck or held)
    trouble = _fw_still_open(stuck) or ("another fetch is still using these rules" if held else None)
    if error is not None:
        return _fw_fetch_failed(finding, error, by, agent, problem, closed, trouble)
    meta = {"sha256": out["sha256"], "size": out["size"], "url": finding.get("url"), "dst_ip": ip,
            "dst_port": port, "geo": firewall.geo_info(ip), "pid": finding.get("pid"),
            "image": finding.get("image"), "fetched_at": _fw_iso(time.time()), "origin": "fetch",
            "content_type": out["content_type"], "magic": out["magic"],
            "submission_id": _fw_submission_for(finding), "executed": False, "path": out["path"],
            "status": out["status"], "redirects": out["redirects"], "user_agent": out["user_agent"],
            "user_agent_source": "loader" if agent else "default", "finding_id": finding.get("id"),
            "source": finding.get("source"), "allow_rules": list(rules), "allow_problem": problem,
            "allow_closed": closed, "close_problem": trouble}
    entry = _record_capture(meta)
    _fw_log_action("FETCH", by, 200, finding, outcome="stored", capture_id=entry["id"], sha256=entry["sha256"],
                   size=entry["size"], magic=entry["magic"], user_agent=entry["user_agent"],
                   http_status=out["status"], redirects=out["redirects"], allow_problem=problem,
                   allow_closed=closed, close_problem=trouble)
    return entry


# ---- decisions ------------------------------------------------------------------------------


def _fw_block_key(finding):
    return firewall.rule_key(finding.get("image") or "", finding.get("dst_ip") or "", None)


def _fw_ensure_block(finding):
    """Make sure the loader is blocked from the endpoint (program-scoped, so TDC's own fetch is not); say what stands.

    ``{rule_id, verified, problem}``, or ``{error}``. Nothing is claimed that was not read back: the rules are read
    fresh, never from the cache, because a rule removed outside TDC (the hatch, wf.msc, the sample) must not make a
    confirmed block."""
    try:
        found, _ = _fw_rules(force=True)
        rule_id = _fw_rule_keys(found).get(_fw_block_key(finding))
        if rule_id:
            return {"rule_id": rule_id, "verified": True, "problem": None}
        done = firewall_rules.block(_fw_runner, image=finding.get("image"), ip=finding.get("dst_ip"),
                                    fetcher=_fw_fetcher_paths())
        _fw_forget_rules()
        return {"rule_id": done["rule_id"], "verified": done["verified"], "problem": done["problem"]}
    except Exception as e:
        _fw_forget_rules()
        return {"error": (str(e).splitlines() or [type(e).__name__])[0][:300]}


def _fw_other_holds(item_id, finding):
    """Whether another decision keeps this endpoint blocked: an open one, or one that was taken as block."""
    key = _fw_block_key(finding)
    for other in _fw_pending.open() + _fw_pending.history(1000):
        if other["id"] == item_id or not isinstance(other.get("finding"), dict):
            continue
        if _fw_block_key(other["finding"]) == key and (other["action"] in (None, "block", "block_fetch")):
            return True
    return False


def _fw_release(item_id, finding):
    """ZULASSEN: remove every rule of the endpoint's key, unless another decision still holds it."""
    if _fw_other_holds(item_id, finding):
        return {"unblocked": False, "reason": "another decision for the same endpoint keeps it blocked"}
    key = _fw_block_key(finding)
    try:
        found, _ = _fw_rules(force=True)
        ids = [r["rule_id"] for r in found or () if r.get("kind") == "block" and r.get("key") == key]
        for rule_id in ids:
            firewall_rules.unblock(_fw_runner, rule_id)
        _fw_forget_rules()
        return {"unblocked": True, "rule_ids": ids}
    except Exception as e:
        _fw_forget_rules()
        return {"unblocked": False, "error": (str(e).splitlines() or [type(e).__name__])[0][:300]}


def _fw_address_wide_block(finding, force=False):
    """Whether a block for every program stands on the endpoint: it would cut TDC's own fetch off as well.

    ``force`` reads the rules fresh: what enforces (a decision's refusal, the deadline) passes it; only the poll
    path's ``can_fetch`` takes the cache."""
    found, _ = _fw_rules(force=force)
    return _fw_address_wide_in(found, finding)


def _fw_address_wide_in(found, finding):
    """Whether the rule list ``found`` holds a block for every program on the finding's endpoint."""
    keys = _fw_rule_keys(found)
    ip = finding.get("dst_ip") or ""
    return any(firewall.rule_key("", ip, port) in keys for port in (None, finding.get("dst_port")))


# Why TDC's fetch cannot go (what a settled decision's note keeps), and what to do about it (only for the live refusal
# of a decision that is still open: advice written into the record of a settled one would be stale)
_FW_NO_FETCH_CUT = ("The cut stands: one Block rule for every program beats every Allow rule, so no exception lets "
                    "TDC's own fetch out.")
_FW_NO_FETCH_WIDE = "A block for every program stands on that endpoint, so TDC's own fetch would be cut off."
_FW_ADVICE_CUT = "Leave the cut first to secure a sample, or choose block only."
_FW_ADVICE_WIDE = "Remove it, or choose block only."


class _FwFetchRefused(Exception):
    """``block_fetch`` cannot work now: the cut stands, so no Allow exception for the fetch gets through."""


def _fw_fetch_refusal(finding):
    """Why TDC's own fetch of this finding cannot get out right now, as a sentence; None when nothing says so.

    The cut (stage ``cut``/``cut_policy``, a press under way, or a cut rule a crash left behind) comes first: a
    Block rule for every program beats every Allow rule, the per-fetch exception included. Then a block for
    every program on the endpoint. What enforces reads the rules fresh; an unreadable list refuses nothing here
    (the poll's ``can_fetch`` is None then, and says it does not know). The reason only: the live refusal adds the
    advice (``_fw_refusal_text``)."""
    if _fw_cut_may_stand():
        return _FW_NO_FETCH_CUT
    found, _ = _fw_rules(force=True)
    if any(r.get("name") == firewall_rules.CUT_RULE for r in found or ()):
        return _FW_NO_FETCH_CUT
    if _fw_address_wide_in(found, finding):
        return _FW_NO_FETCH_WIDE
    return None


def _fw_refusal_text(reason):
    """The 409 of a decision that is still open: the reason and what to do about it."""
    return f"{reason} {_FW_ADVICE_CUT if reason == _FW_NO_FETCH_CUT else _FW_ADVICE_WIDE}"


def _fw_decide(item_id, action, by, note=None):
    """Take the decision ``action`` for an open item. ``(item, won)``; ``KeyError`` for an unknown id.

    The decision and its effect on the firewall are one step under a lock. Only the call that wins (``won``)
    acts, and a fetch is started outside the lock on the executor. What was decided and what it did to the
    firewall goes to LOGS, because a deadline's decision passes through no route. ``note`` is why a decision is
    not the one that was wanted (the deadline's block where the fetch could not go), kept in its result.

    ``block_fetch`` while a cut may stand raises ``_FwFetchRefused`` and settles nothing. The routes check first;
    this catches a press that landed before this check (``_fw_pressing`` is raised under another lock, so one
    that lands after it is not caught here: ``_fw_fetch_item`` looks again when the fetch starts, and says the
    cut is why when it stands then)."""
    with _fw_decision_lock:
        before = _fw_pending.get(item_id)
        if before is None:
            raise KeyError(item_id)
        if action == "block_fetch" and before["action"] is None and _fw_cut_may_stand():
            raise _FwFetchRefused(_FW_NO_FETCH_CUT)
        item, won = _fw_pending.settle(item_id, action, dict(before.get("result") or {}, by=by,
                                                              **({"note": note} if note else {})))
        if not won:
            return item, False
        effect = {}
        if action == "allow":
            effect.update(_fw_release(item_id, item["finding"]))
        else:
            effect["block"] = _fw_ensure_block(item["finding"])
        item = _fw_pending.set_result(item_id, effect) or item
    done = effect.get("block") or effect
    _fw_log_action("DECIDE", by, 500 if done.get("error") else 200, item["finding"], action=action,
                   outcome=action, decision=item_id, rule_id=done.get("rule_id"),
                   verified=done.get("verified"), unblocked=effect.get("unblocked"), note=note,
                   problem=done.get("problem") or done.get("error") or effect.get("reason"))
    if action == "block_fetch":
        _fw_start_fetch(item_id, by)
    return _fw_pending.get(item_id) or item, True


def _fw_start_fetch(item_id, by="tdc"):
    global _fw_executor
    if _fw_executor is None:
        from concurrent.futures import ThreadPoolExecutor
        _fw_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="firewall-fetch")
    _fw_executor.submit(_fw_fetch_item, item_id, by)


def _fw_fetch_item(item_id, by="tdc"):
    """Fetch for a decided item and add the outcome to it. A pruned item is no error: the capture is kept."""
    try:
        item = _fw_pending.get(item_id)
        if item is None:
            return
        # a press can land between the decision and this job: say the cut is why, not a timeout of a fetch it cut off
        out = {"error": _FW_NO_FETCH_CUT} if _fw_cut_may_stand() else _fetch_capture(item["finding"], by)
        summary = ({"error": out["error"]} if out.get("error") else
                   {"capture_id": out["id"], "sha256": out["sha256"], "size": out["size"], "magic": out["magic"]})
        if _fw_pending.set_result(item_id, {"fetch": summary}) is None:
            _log_logger.info("firewall: item %s left the history before its fetch finished", item_id)
    except Exception:
        _log_logger.exception("firewall: fetch for %s failed", item_id)


def _fw_open_decision(finding, now):
    """A new open decision for ``finding``: the loader is blocked first, then the analyst is asked."""
    if _fw_pending.get(finding["id"]) is not None:
        return
    with _fw_decision_lock:
        if _fw_pending.get(finding["id"]) is not None:
            return
        block = _fw_ensure_block(finding)
        item = _fw_pending.add(finding, now + _firewall_decide_seconds())
        _fw_pending.set_result(item["id"], {"block": block})
    _fw_log_action("BLOCK", "detector", 500 if block.get("error") else 200, finding,
                   outcome="blocked" if block.get("verified") else "not verified", decision=item["id"],
                   rule_id=block.get("rule_id"), verified=block.get("verified"),
                   problem=block.get("problem") or block.get("error"),
                   deadline=_fw_iso(item["deadline"]))


def _fw_descends_from_webui(pid):
    """Whether ``pid`` is a process the web UI itself started (its tool updater): TDC's own, whatever its image."""
    procs = _fw_store.processes()
    seen = set()
    while isinstance(pid, int) and pid not in seen and len(seen) < 32:
        if pid == os.getpid():
            return True
        seen.add(pid)
        pid = _fw_int((procs.get(pid) or {}).get("parent_pid"))
    return False


def _fw_scan_downloads(now):
    """Find downloads in the recent connections and scripts, mark them, and open a decision where the policy says so.

    The tag is never suppressed: every finding is remembered for ``Context.downloads``. Policy (``ask_mode``):
    ``detonation`` takes findings in a detonation window, ``all`` any finding of a process that is not TDC's own,
    ``off`` none. A URL on an update host or from a process the web UI started is marked and never asked about, and
    while a network session is under way neither is one to the fake internet's addresses (198.18.0.0/15): no
    decision, no block of its loader, and the session's report names it (``_net_fw_skip``, G17)."""
    since = None if not _fw_scan_state["done"] else now - FIREWALL_FINDING_WINDOW_S
    events = _fw_store.events(since)
    if not events:
        return
    flows = firewall.bundle(events)
    dns = _fw_store.dns()
    for flow in flows:
        flow["dst_hostname"] = flow["dst_hostname"] or dns.get(flow["dst_ip"])
    windows = set(_firewall_open_windows(now))
    findings = firewall_store.download_findings(_fw_store.powershell(), _fw_store.process_events(), _fw_store.bits(),
                                                flows, windows, now=now)
    _fw_scan_state["done"] = True
    mode = _fw_settings.ask_mode
    for finding in findings:
        _fw_downloads[(finding["pid"], finding["dst_ip"], finding["dst_port"])] = now
        if mode == "off":
            continue
        if mode == "detonation" and not finding["in_detonation"]:
            continue
        # The self list is a list of paths, and a sample chooses its own: C:\Program Files\Git\ ships curl.exe,
        # and any file named git.exe counts. Inside a detonation the ancestry from a submission says whose
        # process it really is, so only a finding outside one is left to TDC's own programs.
        if finding["self"] and not finding["in_detonation"]:
            continue
        if firewall.is_update_host(_fw_url_host(finding["url"])):
            continue
        origin = finding.get("origin_pid") if finding.get("origin_pid") is not None else finding["pid"]
        if _fw_descends_from_webui(origin):
            continue
        observed = firewall.epoch_of(finding.get("observed_at"))
        if observed is not None and now - observed > FIREWALL_FINDING_FRESH_S:
            continue
        if _net_fake_address(finding.get("dst_ip")) and _net_session_under_way():
            _net_fw_skip(finding, now)          # the session's own server answered it (G17)
            continue
        _fw_open_decision(finding, now)
    if len(_fw_downloads) > FIREWALL_MARK_LIMIT:
        for key in sorted(_fw_downloads, key=_fw_downloads.get)[:len(_fw_downloads) - FIREWALL_MARK_LIMIT]:
            del _fw_downloads[key]


def _fw_decide_at_deadline(item):
    """The unattended default: block and fetch, or only block, with the reason in the decision when the fetch cannot go.

    Where TDC's own fetch would be cut off (the cut stands, or a block for every program stands on the endpoint)
    the default is a plain block, no capture is written and the result says ``could not secure``: a sample that
    was not secured is never reported as one.

    A write of the block waits behind a running convergence (``firewall_rules`` holds its lock across all of it,
    tens of seconds), and this runs in the collector's thread, so a deadline can hold up a tick. It is the only
    part of a cut-stage deadline that waits, and a deadline shortly after a press nearly always meets the
    convergence that follows the press: this is the common case in the cut, not a corner. It is left as it is.
    Raising the cancel flag from here would stop the analyst's cut midway, and a block the sweep gave up on would
    be a deadline that did nothing. What stands meanwhile is honest: the decision is settled as ``block`` and its
    result still holds the ``block`` written when the decision was opened (the same per-program rule key), which
    the tab keeps showing until this write replaces it; a write that fails is recorded as the failure it is."""
    reason = _fw_fetch_refusal(item["finding"])
    if reason is None:
        try:
            _fw_decide(item["id"], "block_fetch", "deadline")
            return
        except _FwFetchRefused as e:                    # a press landed after the check: it is the cut now
            reason = str(e)
    _fw_decide(item["id"], "block", "deadline", note=f"TDC could not secure the file: {reason}")


def _firewall_sweep(now=None):
    """One pass after a collector tick, in the collector's thread: look for new downloads, close a way out of
    ISOLATED that a fetch left open, then act on the open decisions whose deadline has passed (block and fetch,
    TDC's unattended default). Nothing here waits for the network: a fetch is handed to the executor. With
    ``ask_mode`` off nothing is blocked and nothing is fetched."""
    now = time.time() if now is None else now
    try:
        _net_fw_watch(now)
    except Exception:
        _log_logger.exception("firewall: telling the network session about a blocked outbound failed")
    try:
        _fw_scan_downloads(now)
    except Exception:
        _log_logger.exception("firewall: scan for downloads failed")
    try:
        _fw_retry_fetch_paths(now)      # a way out of ISOLATED that would not close is tried again every round
    except Exception:
        _log_logger.exception("firewall: the per-fetch allow rules could not be closed")
    if _fw_settings.ask_mode == "off":
        return
    for item in _fw_pending.expired(now):
        try:
            _fw_decide_at_deadline(item)
        except KeyError:
            continue
        except Exception:
            _log_logger.exception("firewall: default action for %s failed", item.get("id"))


def _fw_prepare():
    """The first step of the collector thread: everything at start-up that has to wait for Windows.

    It runs there and not at import, so that a PowerShell which hangs cannot hold up the web UI: Flask already
    serves while this works, and ``/api/firewall/isolate`` answers ``startup: null`` until it is done. The
    per-fetch allow rules of a run that was interrupted are removed here, because they are a way out of
    ISOLATED that nothing would otherwise close."""
    global _fw_startup
    _ensure_capture_dir()
    try:
        firewall_fetch.own_addresses(refresh=True)      # a fetch must not pay for this lookup itself
    except Exception as exc:
        _log_logger.warning("firewall: this VM's own addresses could not be read: %s", exc)
    try:
        _fw_startup = firewall_rules.startup_state(_fw_runner, _fw_settings)
    except Exception as exc:
        _log_logger.warning("firewall start-up state unreadable: %s", exc)
    try:
        removed, stuck = firewall_rules.forget_fetch_rules(_fw_runner)
        if removed:
            _log_logger.warning("firewall: removed %d per-fetch allow rule(s) left by an earlier run: %s",
                                len(removed), ", ".join(removed))
        for rule in stuck:          # a way out a crash left behind that will not go: say so, do not hide it
            _fw_remember_open(rule["rule_id"], rule["problem"], "startup")
    except Exception as exc:
        _log_logger.warning("firewall: the per-fetch allow rules could not be checked: %s", exc)
    _fw_forget_rules()


def _firewall_loop(collector, rounds=None, sleep=time.sleep):
    try:
        _fw_prepare()
    except Exception:
        _log_logger.exception("firewall start-up step failed")
    done = 0
    while rounds is None or done < rounds:
        done += 1
        try:
            collector.tick()
        except Exception:
            _log_logger.exception("firewall collector tick failed")
        try:
            _firewall_sweep()
        except Exception:
            _log_logger.exception("firewall sweep failed")
        sleep(collector.interval())


def _start_firewall():
    """Start-up of the FIREWALL tab: load the geo data once and start the collector thread, which does the rest
    (the capture directory, its Defender exclusion, the state a previous run left) as its first step."""
    try:
        geoip.load()               # without data the tab runs on: geo is only scope and nulls
    except Exception:
        _log_logger.exception("geoip.load failed")
    collector = firewall_store.FirewallCollector(_fw_store, _fw_settings, _firewall_readers(),
                                                 lambda: bool(_firewall_open_windows()))
    thread = threading.Thread(target=_firewall_loop, args=(collector,), name="firewall-collector", daemon=True)
    thread.start()
    return thread


# ISOLATED has two stages (see firewall_rules.isolate): the press cuts with one catch-all Block rule and answers, and
# the thorough part (firewall_rules.converge, tens of seconds) runs afterwards in one background worker. There is
# never more than one: a press while it runs asks it for one more round (``_fw_converge_again``) instead. Never two
# rule runs at once either, because converge holds firewall_rules' own lock for its whole run; so a press and a leave
# raise the cancel flag **before** they call in, converge sees it at its next step and lets go of the lock after the
# one call it is in, instead of after all of them. The flag is an Event per round, so a press that restarts the work
# never lowers the flag a leave raised for the round still running. The worker writes nothing to a request, catches
# everything, and leaves what it found in ``_fw_converge_note`` for GET /isolate: a worker that dies quietly would be
# a surface that says nothing.
_fw_converge_lock = threading.Lock()
_fw_converge_event = threading.Event()            # the cancel flag of the current round
_fw_converge_running = False                      # a worker is started and has not finished
_fw_converge_again = False                        # a press came while it ran: one more round
_fw_converge_note = None                          # the note of the last round, or why it failed; None when all went
_fw_converge_gen = 0                              # counts the presses, so a round's result never outranks a later cut
_fw_cut_verified = None                           # the cut rule read back by the press (or by converge in cut_policy)
_fw_leaving = 0                                   # leaves under way: every round stops at its next step meanwhile
_fw_pressing = 0                                  # presses under way: a cut rule may stand before the stage says so
# The newest read of the cut rule, whoever made it (the press, converge, the rule list of a poll, _fw_cut_stands):
# ``(monotonic time of the read, stands)``: when a List or a Get started; when the press or converge returned, because
# their read-back is their last step (a List that began during the press saw no rule and must not outrank it).
# ``stands`` is True, False or None (not readable). ``verified`` in the cut stages rests on it as well as on the
# press's read-back, so that a rule removed or disabled from outside after
# the press (wf.msc, the hatch, a sample with admin rights) stops reading as closed within the isolate TTL.
_fw_cut_seen = None
_fw_cut_unseen_at = float("-inf")                # reads that started before this are not kept
_fw_cut_seen_lock = threading.Lock()


def _fw_saw_cut(stands, started):
    """Keep a read of the cut rule that started at ``started`` (monotonic), unless a read that started later is kept
    or the reads were forgotten after it started (_fw_unsee_cut)."""
    global _fw_cut_seen
    with _fw_cut_seen_lock:
        if started < _fw_cut_unseen_at:
            return
        if _fw_cut_seen is None or started >= _fw_cut_seen[0]:
            _fw_cut_seen = (started, stands)


def _fw_unsee_cut():
    """Forget every read of the cut rule, and any still under way: the next ``verified`` in a cut stage reads it again."""
    global _fw_cut_seen, _fw_cut_unseen_at
    with _fw_cut_seen_lock:
        _fw_cut_seen = None
        _fw_cut_unseen_at = time.monotonic()


def _fw_cut_stands():
    """Whether the cut rule stands as the catch-all, from the newest read of it while that is younger than the isolate
    TTL; otherwise read now (one ``Get``, no lock: never behind a convergence). False when it cannot be read.

    The rule list the tab's polls read anyway is one of those reads, so a poll costs a ``Get`` only when the list is
    older than the TTL; the price of not reading at all would be a green band over a rule that is gone."""
    with _fw_cut_seen_lock:
        seen = _fw_cut_seen
    now = time.monotonic()
    if seen is not None and 0 <= now - seen[0] < _fw_isolate_fact_ttl(None):
        return seen[1] is True
    stands = firewall_rules.cut_stands(_fw_runner)
    _fw_saw_cut(stands, now)
    return stands is True


def _fw_converge_thread(target):
    threading.Thread(target=target, name="firewall-converge", daemon=True).start()


_fw_converge_spawn = _fw_converge_thread          # spawn(target); tests run the worker themselves


def _fw_converge_worker():
    """The background half of ISOLATED: ``converge`` until no press asks for another round."""
    global _fw_converge_running, _fw_converge_again, _fw_converge_note, _fw_cut_verified
    finished = False
    try:
        while True:
            with _fw_converge_lock:
                event, gen, _fw_converge_again = _fw_converge_event, _fw_converge_gen, False
            result = None
            try:
                result = firewall_rules.converge(_fw_runner, settings=_fw_settings,
                                                 cancelled=lambda: event.is_set() or _fw_leaving > 0)
                note = result.get("note")
            except Exception as e:
                _log_logger.exception("firewall: the convergence of ISOLATED failed")
                note = (f"The thorough part of ISOLATED failed ({_fw_reason(e)}); whether the cut rule still stands "
                        "was not read back.")
            try:
                _fw_forget_rules()
            except Exception:
                _log_logger.exception("firewall: the caches could not be forgotten after the convergence")
            with _fw_converge_lock:
                _fw_converge_note = note
                if gen == _fw_converge_gen:            # no later press cut again meanwhile
                    if result is None:
                        _fw_cut_verified = None        # unknown: the failure may have been in removing the rule
                    elif result["stage"] == "isolated" and _fw_settings.stage != "isolated":
                        _fw_cut_verified = None        # the rule is gone but the stage was not saved: nothing to verify
                    elif result["stage"] == "cut_policy" and not result["cancelled"] and not result["refused"]:
                        _fw_cut_verified = bool(result["verified"])    # converge read the rule back itself
                        # its read-back is its last step, so the round's end is about when it read
                        _fw_saw_cut(_fw_cut_verified, time.monotonic())
                    # every other answer read nothing back (cancelled, refused, a step failed): the press's stands
                if not _fw_converge_again:
                    _fw_converge_running = False
                    finished = True
                    return
    except BaseException:
        _log_logger.exception("firewall: the convergence worker of ISOLATED stopped unexpectedly")
        raise
    finally:
        if not finished:                               # something above the catches failed: never stay "converging"
            with _fw_converge_lock:
                _fw_converge_running = False
                _fw_converge_note = _fw_converge_note or "The thorough part of ISOLATED stopped unexpectedly."


def _fw_converge_start(verified):
    """After a press: keep what it read back (``verified``; None keeps what is known) and have one worker converge.
    True when one works."""
    global _fw_converge_event, _fw_converge_running, _fw_converge_again, _fw_converge_note, _fw_converge_gen
    global _fw_cut_verified
    with _fw_converge_lock:
        if _fw_converge_event.is_set():                # it belonged to the round a cancel stopped
            _fw_converge_event = threading.Event()
        if verified is not None:
            _fw_converge_gen += 1
            _fw_cut_verified = bool(verified)
        _fw_converge_note = None
        if _fw_converge_running:
            _fw_converge_again = True
            return True
        try:
            _fw_converge_spawn(_fw_converge_worker)
        except Exception as e:
            _fw_converge_note = f"The thorough part of ISOLATED could not be started ({_fw_reason(e)}); the cut stands."
            return False
        _fw_converge_running = True
        return True


def _fw_converge_cancel(leaving=False):
    """Stop the running round at its next step (and no further round); call it **before** calling firewall_rules.
    True when a worker was running."""
    global _fw_converge_again, _fw_leaving, _fw_pressing
    with _fw_converge_lock:
        _fw_converge_again = False
        _fw_converge_event.set()
        if leaving:
            _fw_leaving += 1
        else:
            _fw_pressing += 1
        return _fw_converge_running


def _fw_left():
    """After a leave, whether it worked or not: a failed one may have put the default action back to Allow before it
    stopped, and it read nothing back about the cut rule, so the press's read-back no longer says anything."""
    global _fw_leaving, _fw_cut_verified
    with _fw_converge_lock:
        _fw_leaving -= 1
        _fw_cut_verified = None
    _fw_unsee_cut()


def _fw_pressed():
    global _fw_pressing
    with _fw_converge_lock:
        _fw_pressing -= 1


# ---- routes ---------------------------------------------------------------------------------


def _fw_time_arg(name):
    """A ``since``/``until`` query value (ISO-8601 or epoch seconds) as the store takes it; ``ValueError`` if unreadable."""
    value = (request.args.get(name) or "").strip()
    if not value:
        return None
    try:
        return float(value)
    except ValueError:
        if firewall.epoch_of(value) is None:
            raise ValueError(f"{name} must be an ISO-8601 time or epoch seconds")
        return value


def _fw_flow_view(flow):
    out = dict(flow)
    out["first_seen"], out["last_seen"] = _fw_iso(flow["first_seen"]), _fw_iso(flow["last_seen"])
    return out


def _fw_item_view(item, now):
    out = dict(item)
    out["remaining"] = max(0.0, item["deadline"] - now) if item["action"] is None else 0.0
    for key in ("deadline", "created_at", "resolved_at"):
        out[key] = _fw_iso(item.get(key))
    return out


@app.route("/api/firewall/connections")
def api_firewall_connections():
    """Bundled flows with tags and geo. Params: since, until (ISO-8601 or epoch), process, tag, state, max (1-5000, 500)."""
    try:
        since, until = _fw_time_arg("since"), _fw_time_arg("until")
    except ValueError as e:
        return _fw_error(str(e), 400)
    state = request.args.get("state")
    if state not in (None, "", "allowed", "blocked", "pending"):
        return _fw_error("state must be allowed, blocked or pending", 400)
    limit = max(1, min(request.args.get("max", 500, type=int) or 500, 5000))
    flows, rules_error = _fw_classified(since, until)
    process, tag = (request.args.get("process") or "").strip().lower(), (request.args.get("tag") or "").strip()
    flows = [f for f in flows
             if (not process or process in f["image"].lower()) and (not tag or tag in f["tags"])
             and (not state or f["state"] == state)]
    rank = {s: i for i, s in enumerate(firewall.SEVERITIES)}
    flows.sort(key=lambda f: (-rank.get(f["severity"], 0), -f["last_seen"]))
    return _fw_json({"connections": [_fw_flow_view(f) for f in flows[:limit]], "count": len(flows),
                     "truncated": len(flows) > limit, "rules_error": rules_error,
                     "isolated": bool(_fw_settings.isolated), "ask_mode": _fw_settings.ask_mode,
                     "sources": _fw_store.stats()})


@app.route("/api/firewall/summary")
def api_firewall_summary():
    """Totals and tops of the same window as /connections (since, until), plus open decisions and captures.

    A display: the rules come from the cache (``_fw_classified``), never forced. It reads no list of its own, but it
    waits on the cache's lock behind any read that is under way, which is why a forced read in ``/rules`` slowed it."""
    try:
        since, until = _fw_time_arg("since"), _fw_time_arg("until")
    except ValueError as e:
        return _fw_error(str(e), 400)
    flows, rules_error = _fw_classified(since, until)
    summary = firewall.summarize(flows)
    summary.update({"open_decisions": len(_fw_pending.open()), "captures_total": len(_capture_store()),
                    "rules_error": rules_error, "isolated": bool(_fw_settings.isolated),
                    "ask_mode": _fw_settings.ask_mode, "geo_available": geoip.available(),
                    "bytes_note": "Sysmon has no byte counts; the tab counts connections and firewall records."})
    return _fw_json(summary)


@app.route("/api/firewall/geo")
def api_firewall_geo():
    """One offline lookup: ?ip= gives ``{ip, geo}`` (``geo`` as in /connections)."""
    ip = (request.args.get("ip") or "").strip()
    try:
        ip = str(_ipaddress.ip_address(ip))
    except ValueError:
        return _fw_error("ip must be an IPv4 or IPv6 address", 400)
    return _fw_json({"ip": ip, "geo": firewall.geo_info(ip), "available": geoip.available()})


@app.route("/api/firewall/rules")
def api_firewall_rules():
    """The ``TDC-FW-*`` rules that stand, each with its own ``rule_id``, ``protocol`` and ``blocking`` verdict.

    A display, so it takes the rule cache (``FIREWALL_RULES_TTL_S``) and does not force a read: every path that changes
    a rule forgets the cache itself (block, unblock, the isolate press, the leave, the fetch's rules), so the list can
    show no stale picture of anything TDC did, only lag a change made outside TDC by up to the TTL. What enforces reads
    with ``force=True`` and never goes through this route. The forced read cost a PowerShell call every 30 s, and
    ``/summary``, fired with it, queued behind that call on the cache's lock."""
    found, error = _fw_rules()
    if error:
        return _fw_error(error, 500)
    return _fw_json({"rules": found})


def _fw_body(allowed, required=()):
    """The JSON body as a dict that has exactly keys of ``allowed`` (all of ``required``), else ``(None, message)``."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return None, "send a JSON object"
    extra = sorted(set(data) - set(allowed))
    if extra:
        return None, "unknown field: " + ", ".join(k[:40] for k in extra)
    missing = [k for k in required if k not in data]
    return (None, "missing field: " + ", ".join(missing)) if missing else (data, None)


def _fw_firewall_off_message():
    """The reason enforcement is impossible (a profile is off or unreadable), or None."""
    off, error = _fw_read_profiles()
    if error is not None:
        return error or "the Windows Firewall cannot be read"
    if not off:
        return None
    return (f"Windows Firewall is switched off for: {', '.join(off)}. A rule or a default action would be "
            "accepted and do nothing, so nothing is enforced.")


@app.route("/api/firewall/block", methods=["POST"])
def api_firewall_block():
    """Block outbound traffic. Body: ``{scope, image, ip, port, protocol}``.

    ``endpoint``: this program to ``ip`` (needs ``image`` and ``ip``; ``port`` needs ``protocol``). ``endpoint_all``:
    every program to ``ip``, a decision of its own, because it includes TDC's fetcher. ``process``: ``image`` anywhere."""
    data, problem = _fw_body(("scope", "image", "ip", "port", "protocol"), ("scope",))
    if problem:
        return _fw_error(problem, 400)
    scope, image, ip, port, protocol = (data.get(k) for k in ("scope", "image", "ip", "port", "protocol"))
    if scope not in ("endpoint", "endpoint_all", "process"):
        return _fw_error("scope must be endpoint, endpoint_all or process", 400)
    if not all(v is None or isinstance(v, str) for v in (image, ip, protocol)) \
            or not (port is None or (isinstance(port, int) and not isinstance(port, bool))):
        return _fw_error("image, ip and protocol are text, port is a number", 400)
    if scope == "process":
        if not image or ip or port is not None:
            return _fw_error("scope process takes an image and nothing else", 400)
        args = {"image": image}
    elif scope == "endpoint":
        if not image or not ip:
            return _fw_error("scope endpoint takes an image and an ip", 400)
        args = {"image": image, "ip": ip, "port": port, "protocol": protocol}
    else:
        if image or not ip:
            return _fw_error("scope endpoint_all takes an ip and no image", 400)
        args = {"ip": ip, "port": port, "protocol": protocol}
    off = _fw_firewall_off_message()
    if off:
        return _fw_error(off, 409)
    try:
        done = firewall_rules.block(_fw_runner, fetcher=_fw_fetcher_paths(), **args)
    except firewall_rules.RuleError as e:
        return _fw_error(str(e), 409)
    finally:
        _fw_forget_rules()
    done["scope"] = scope
    if not done["verified"]:
        return _fw_json(dict(done, error=done["problem"] or "the rule could not be verified"), 409)
    return _fw_json(done)


@app.route("/api/firewall/unblock", methods=["POST"])
def api_firewall_unblock():
    """Remove a block. Body: ``{rule_id}``; every rule that shares its key goes too (tcp and udp of one endpoint)."""
    data, problem = _fw_body(("rule_id",), ("rule_id",))
    if problem:
        return _fw_error(problem, 400)
    rule_id = data["rule_id"]
    if not isinstance(rule_id, str):
        return _fw_error("rule_id is text", 400)
    ids = [rule_id]
    found, _ = _fw_rules(force=True)
    mine = next((r for r in found or () if r["rule_id"] == rule_id), None)
    if mine and mine.get("key"):
        ids = [rule_id] + [r["rule_id"] for r in found if r.get("key") == mine["key"] and r["kind"] == "block"
                           and r["rule_id"] != rule_id]
    try:
        for each in ids:
            firewall_rules.unblock(_fw_runner, each)
    except firewall_rules.RuleError as e:
        return _fw_error(str(e), 400 if "not a TDC block rule" in str(e) else 500)
    finally:
        _fw_forget_rules()
    return _fw_json({"removed": ids})


def _fw_cut_rule_listed():
    """Whether the rule list in the cache (never read for this) names the cut rule; None when nothing is cached."""
    with _fw_rules_lock:
        cached = _fw_rules_cache
    found = cached[1] if cached else None
    if found is None:
        return None
    return any(r.get("name") == firewall_rules.CUT_RULE for r in found)


def _fw_cut_may_stand():
    """True while TDC's own cut rule may stand: a press is under way (its ``Cut`` can be written before the stage
    is saved, and the cached rule list predates it), or the marker is there and the thorough stage is not reached.

    The marker is the authority, not the stage: start-up can save stage ``open`` beside a marker while the cut rule
    holds (a profile was off), and that is no state in which a fetch gets out."""
    return _fw_pressing > 0 or (bool(_fw_settings.isolated) and _fw_settings.stage != "isolated")


def _fw_state_can_fetch():
    """``can_fetch`` of the state, for any address: False while the cut may stand or the rule list names the cut rule,
    True only when the list was read and names none, and None when it is not known (nothing read yet, or unreadable):
    a cut rule a crash left behind can stand with no marker, and an unread list must not be taken for its absence.
    The list is never read for this, so the state costs no call for it; the polls of the tab fill it."""
    if _fw_cut_may_stand():
        return False
    listed = _fw_cut_rule_listed()
    return None if listed is None else not listed


def _fw_isolate_verified(allowed, off):
    """``verified`` of the state: whether what closes the egress in this stage was read back. None while not isolated.

    In **every** stage it needs every firewall profile read and on (``off == []``): a rule does nothing on a profile
    whose firewall is off, so a rule read back as written is not in force there. ``cut()`` refuses while a profile is
    off, so in the cut stages this is a profile switched off after the cut, the case that must not read as closed.
    In ``cut`` and ``cut_policy`` it is the catch-all rule as the press read it back (or ``converge`` in
    ``cut_policy``), **and** the newest read of that rule younger than the isolate TTL still finding it in the
    catch-all shape (_fw_cut_stands: the rule list a poll read, or one ``Get``): the press's read-back is one moment,
    and a rule removed or disabled from outside afterwards must stop reading as closed, all the more in
    ``cut_policy``, where the rule is the only thing holding the egress for as long as the stage lasts. Nothing about
    the Allow list: a Block rule beats every Allow rule. In ``isolated`` the rule
    is gone, so it is the default action Block in force on every profile, all of them on, **and** the Allow list as
    read now empty: either changed from outside (a group policy refresh, a rule switched on again) makes it False,
    and TDC writes nothing by itself about that (it changes enforcement on a press only)."""
    if not _fw_settings.isolated:
        return None
    if off != []:                                  # a profile off, or the profiles unreadable: nothing confirmed in force
        return False
    stage = _fw_settings.stage
    if stage == "isolated":
        # the cut rule is gone here, so the default action is the one thing that holds the egress: Block in force
        # on all three profiles, read now, and nothing let out beside it
        blocking = _fw_outbound_blocking()
        return (allowed == [] and blocking is not None
                and sorted(blocking) == sorted(firewall_rules.PROFILE_NAMES))
    if stage in ("cut", "cut_policy"):
        return _fw_cut_verified is True and _fw_cut_stands()
    return False                                   # a marker with stage open: nothing in force was read back


def _fw_isolate_state():
    # A way out that a fetch could not close again: the analyst has to be able to see it. Read without the
    # lock, because the sweep can hold that across a PowerShell call and this route must not wait for it:
    # list(dict.values()) is one atomic step, so the snapshot is never a half-changed dict.
    open_paths = [dict(entry) for entry in list(_fw_fetch_open.values())]
    in_flight = sum(state.get("holders", 0) for state in list(_fw_fetch_paths.values()))
    isolated = bool(_fw_settings.isolated)
    out = {"isolated": isolated, "outbound_before": _fw_settings.outbound_before,
           "isolated_since": _fw_iso(_fw_settings.isolated_since), "ask_mode": _fw_settings.ask_mode,
           "settings_error": _fw_settings.load_error, "startup": _fw_startup,
           "stage": _fw_settings.stage if isolated else "open", "converging": bool(_fw_converge_running),
           "converge_note": _fw_converge_note,
           "can_fetch": _fw_state_can_fetch(),
           "profiles_off": None, "profiles_error": None, "residual": FIREWALL_ISOLATED_RESIDUAL,
           "allowed_out": None, "allowed_out_error": None,
           "allow_disabled": len(_fw_settings.allow_disabled or ()),
           "fetch_paths_open": open_paths, "fetches_in_flight": in_flight}
    # Everything above is in memory and as fresh as the request; only the profiles and, while ISOLATED is on,
    # what it does not close cost PowerShell (both cached)
    out["profiles_off"], out["profiles_error"] = _fw_profiles_off()
    out["allowed_out"], out["allowed_out_error"] = _fw_allowed_out()
    out["verified"] = _fw_isolate_verified(out["allowed_out"], out["profiles_off"])
    return out


@app.route("/api/firewall/isolate", methods=["GET", "POST"])
def api_firewall_isolate():
    """GET: the state (isolated, the remembered outbound action, which firewall profiles are off, the start-up
    note, ``residual``: what ISOLATED does not close, ``allowed_out``: Windows' own outbound Allow rules that are
    still enabled while ISOLATED is on, read back (``null`` with no ``allowed_out_error`` while it is off and in stage
    ``cut``, where they are not read on purpose because the catch-all rule closes whatever they allow; ``null`` with
    ``allowed_out_error`` when they could not be read), ``allow_disabled``: how many of them ISOLATED holds switched off, and
    ``fetch_paths_open``: a way out of a finished fetch that would not close again — all for the banner).
    POST ``{on: bool}``: switch ISOLATED; 409 when the Windows Firewall is off (it would accept the change and do nothing).

    ISOLATED on has two stages. The press writes one catch-all outbound Block rule, reads it back and answers
    (``stage`` ``cut``, ``converging`` true, ``verified``: that rule read back); the thorough part runs afterwards in
    one background worker (Windows' own Allow rules switched off, the default Block, then the rule dropped: ``stage``
    ``isolated``, or kept where something still lets traffic out: ``cut_policy``). GET adds ``stage``,
    ``converging`` (the worker runs), ``converge_note`` (what its last round said, or why it failed), ``verified``
    (see _fw_isolate_verified) and ``can_fetch``: **always false in** ``cut`` **and** ``cut_policy``, because no
    per-fetch Allow exception gets through a catch-all Block rule, so TDC cannot secure a sample there. Leaving stops
    the worker at its next step and works from any stage."""
    if request.method == "GET":
        return _fw_json(_fw_isolate_state())
    data, problem = _fw_body(("on",), ("on",))
    if problem or not isinstance(data["on"], bool):
        return _fw_error(problem or "on must be true or false", 400)
    on = data["on"]
    # The flag goes up before the call: converge holds firewall_rules' lock, and only sees the flag between its steps
    # (and between the chunks of switching Windows' Allow rules off). A press while a network session is under way is
    # refused before anything (Ruling 205); its check and the press's mark (_fw_pressing) are one step against a
    # session's start. Leaving is never refused.
    if on:
        with _net_fw_gate:
            refused = _net_isolate_refusal()
            if refused:
                return _fw_error(refused, 409)
            stopped = _fw_converge_cancel(leaving=False)
    else:
        stopped = _fw_converge_cancel(leaving=True)
    # No separate profile check first: isolate reads the profiles itself, in its first call, and refuses with
    # ProfileOffError (nothing changed) while one is off. Every PowerShell call costs seconds.
    done = None
    read_at = None
    try:
        done = firewall_rules.isolate(_fw_runner, on, settings=_fw_settings)
        # its read-back of the cut rule is the last thing isolate() did: stamped when it returned, so a poll's List
        # that began during the press, before Cut wrote, never outranks it
        read_at = time.monotonic()
    except firewall_rules.ProfileOffError as e:
        return _fw_error(str(e), 409)
    except firewall_rules.RuleError as e:
        if on:
            _fw_unsee_cut()     # cut() can fail after it wrote: what the cut rule is now is not known
        return _fw_error(str(e), 500)
    finally:
        try:
            _fw_forget_rules()
            if on and done is not None:
                _fw_saw_cut(bool(done["verified"]), read_at)    # the press's Cut read the rule back
                # only the press's own read-back counts as verified; converge's answer is never laid over it
                _fw_converge_start(done["verified"])
            elif on and stopped and _fw_settings.isolated:
                _fw_converge_start(None)       # a refused press stopped the round of an isolation that stays on
        finally:
            # each counter comes down whatever the lines above did, or can_fetch (a press) and every convergence (a
            # leave) would stay held until a restart
            if on:
                _fw_pressed()              # after the start: the stage the press saved now says what holds
            else:
                _fw_left()
    if done.get("profiles_off") is not None:
        _fw_keep_profiles(done["profiles_off"])                                      # just read back
    if on:
        done = dict(done, converging=bool(_fw_converge_running))
    return _fw_json(dict(done, state=_fw_isolate_state()))


def _fw_can_fetch(finding):
    """Whether TDC's own fetch could reach the finding's endpoint: False while the cut may stand (stages ``cut`` and
    ``cut_policy``, or a marker in any stage but ``isolated``: no per-fetch Allow exception gets through a catch-all
    Block rule), False while the rule list names the cut rule (a crash can leave one without a marker), False while a
    block for every program stands there (``block_fetch`` is refused then, and the deadline only blocks), None when
    the rules cannot be read."""
    if _fw_cut_may_stand():
        return False
    found, _ = _fw_rules()
    if found is None:
        return None
    if any(r.get("name") == firewall_rules.CUT_RULE for r in found):
        return False
    return not _fw_address_wide_block(finding)


@app.route("/api/firewall/pending")
def api_firewall_pending():
    """Open decisions with their remaining seconds and ``can_fetch`` (see ``_fw_can_fetch``), the decisions
    of the last 24 h (``history``), ``isolated``, and ``startup``: what the firewall was like when this server
    started (``{id, announce, note}``, ``null`` until it was read) - the poll every tab runs, so a restart into
    ISOLATED or into a shut egress is told on whatever tab the analyst is on, once per ``id``."""
    now = time.time()
    startup = None
    if isinstance(_fw_startup, dict):
        startup = {"id": _FW_START_ID, "announce": bool(_fw_startup.get("announce")), "note": _fw_startup.get("note")}
    return _fw_json({"pending": [dict(_fw_item_view(i, now), can_fetch=_fw_can_fetch(i["finding"])) for i in _fw_pending.open()],
                     "history": [_fw_item_view(i, now) for i in _fw_pending.history(100)],
                     "ask_mode": _fw_settings.ask_mode, "decide_seconds": _firewall_decide_seconds(),
                     "isolated": bool(_fw_settings.isolated), "startup": startup,
                     "server_time": _fw_iso(now)})


@app.route("/api/firewall/decide", methods=["POST"])
def api_firewall_decide():
    """Decide an open item. Body: exactly ``{id, action}``, action ``allow``, ``block`` or ``block_fetch``.

    There is no URL here and there never will be: a URL would let malware in the guest use TDC as its proxy.
    An id works once; a second answer gets the decision that was taken, with 200."""
    data, problem = _fw_body(("id", "action"), ("id", "action"))
    if problem:
        return _fw_error(problem, 400)
    item_id, action = data["id"], data["action"]
    if not isinstance(item_id, str) or action not in firewall_store.DECISIONS:
        return _fw_error("id is text and action is one of " + ", ".join(firewall_store.DECISIONS), 400)
    item = _fw_pending.get(item_id)
    if item is None:
        return _fw_error("No such decision; it may be older than 24 hours.", 404)
    if item["action"] is None and action == "block_fetch":
        reason = _fw_fetch_refusal(item["finding"])
        if reason:
            return _fw_error(_fw_refusal_text(reason), 409)
    try:
        item, won = _fw_decide(item_id, action, "analyst")
    except KeyError:
        return _fw_error("No such decision; it may be older than 24 hours.", 404)
    except _FwFetchRefused as e:
        return _fw_error(_fw_refusal_text(str(e)), 409)
    return _fw_json({"id": item_id, "action": item["action"], "won": won, "item": _fw_item_view(item, time.time())})


@app.route("/api/firewall/ask", methods=["POST"])
def api_firewall_ask():
    """Set the ASK switch. Body: ``{mode: "detonation" | "all" | "off"}`` (kept on the server)."""
    data, problem = _fw_body(("mode",), ("mode",))
    if problem or data["mode"] not in firewall_store.ASK_MODES:
        return _fw_error(problem or "mode must be one of " + ", ".join(firewall_store.ASK_MODES), 400)
    try:
        _fw_settings.set(ask_mode=data["mode"])
    except OSError as e:
        return _fw_error(f"The setting could not be saved: {e}", 500)
    return _fw_json({"ask_mode": _fw_settings.ask_mode})


@app.route("/api/firewall/enable", methods=["POST"])
def api_firewall_enable():
    """Switch the Windows Firewall on for Domain, Private and Public. Body: ``{}``.

    TDC never does this by itself: it changes what the malware sees, so it is the analyst's call (the UI asks
    first). Answers ``{enabled, profiles_off, state}`` (``state`` as GET /isolate); 500 when a profile stays off."""
    data, problem = _fw_body(())
    if problem:
        return _fw_error(problem, 400)
    try:
        firewall_rules.enable_firewall(_fw_runner)
    except firewall_rules.RuleError as e:
        _fw_forget_rules()
        state = _fw_isolate_state()
        return _fw_json({"error": _fw_reason(e), "enabled": False, "profiles_off": state["profiles_off"],
                         "state": state}, 500)
    _fw_forget_rules()
    state = _fw_isolate_state()
    return _fw_json({"enabled": True, "profiles_off": state["profiles_off"], "state": state})


@app.route("/api/firewall/kill", methods=["POST"])
def api_firewall_kill():
    """End a process with ``taskkill /PID <pid> /F``. Body: ``{pid}``.

    Only a process the tab shows, and only the one that made its connections: the process holding ``pid`` now
    must have started no later than (``FIREWALL_KILL_CLOCK_SLACK_S``) a connection the collector saw under that
    pid, or Windows has given the pid to another process since. The image and TDC's own check come from those
    connections alone. 409 otherwise (also for a pid ``firewall_rules.kill`` refuses), 500 when taskkill fails."""
    data, problem = _fw_body(("pid",), ("pid",))
    if problem:
        return _fw_error(problem, 400)
    pid = data["pid"]
    if isinstance(pid, bool) or not isinstance(pid, int):
        return _fw_error("pid is a number", 400)
    flows, _ = _fw_classified(None, None)
    named = [f for f in flows if f["pid"] == pid]
    if not named:
        return _fw_error(f"PID {pid} is not a process with connections in this tab.", 409)
    started = _process_started_at(pid)
    if started is None:
        return _fw_error(f"PID {pid} is not running, or its start time cannot be read, so it is not killed.", 409)
    # A connection the running process can have made: not before it started (the same test as the detonation
    # windows use against a reused submission PID)
    mine = [f for f in named if f["last_seen"] >= started - FIREWALL_KILL_CLOCK_SLACK_S]
    if not mine:
        return _fw_error(f"PID {pid} now belongs to a process that started after its connections were seen: "
                         "Windows has given the PID to another process, which is not killed.", 409)
    if any(f["self"] for f in mine):
        return _fw_error(f"PID {pid} is one of TDC's own processes; it is not killed from here.", 409)
    try:
        firewall_rules.kill(_fw_runner, pid)
    except firewall_rules.RuleError as e:
        return _fw_error(_fw_reason(e), 409 if "may be killed" in str(e) else 500)
    return _fw_json({"pid": pid, "killed": True, "image": mine[0]["image"]})


@app.route("/api/firewall/captures")
def api_firewall_captures():
    """The secured samples, newest first."""
    return _fw_json({"captures": list(reversed(_capture_store()))})


@app.route("/api/firewall/capture/<capture_id>")
def api_firewall_capture(capture_id):
    """One capture with its metadata, and whether its file is still there."""
    cap = next((c for c in _capture_store() if c["id"] == capture_id), None)
    if cap is None:
        return _fw_error("Capture not found.", 404)
    path = cap.get("path")
    return _fw_json(dict(cap, exists=isinstance(path, str) and os.path.isfile(path)))


# --- Drivers (DRIVERS tab) ---
# The tab answers one question about a `.sys`: is this a known-vulnerable driver, and is
# it blocked on this machine? Four modules that know neither Windows nor Flask answer it
# - driver_policy reads the deny rules of a Code Integrity policy, driver_catalog says
# what a file is and what a rule says about it, driver_inventory finds the drivers and
# driver_record joins the three into the record the store keeps. What is here is only
# what those cannot be: the ctypes fetcher for this box, the Authenticode batch, the
# posture read, the mirror of every finding into the LOGS store and the routes. Every
# decision stays in the modules.
#
# One run reads every driver file of this box twice (Ruling 13: the inventory reads it
# for its state, the record for its digests), identifies each as a PE and verifies the
# signatures, so a run takes seconds to minutes. It therefore runs on a thread of its own
# and the request gives up after DRIVER_INVENTORY_TIMEOUT with a 504, as
# _syscall_read_process does - but the run goes on and stores what it built, because the
# next run would take just as long and a dropped one would leave the tab empty for good.

LOLDRIVERS_DIR = r"C:\tools\loldrivers"      # install-loldrivers.ps1 writes both files here
CATALOG_FILE = LOLDRIVERS_DIR + r"\loldrivers.json"
POLICY_FILE = LOLDRIVERS_DIR + r"\policy.xml"
DRIVER_INVENTORY_TIMEOUT = 240   # s one run may take before the request gives up on it
DRIVER_INVENTORY_GRACE = 5       # s more the thread is waited for, as the syscall scan is
DRIVER_VERIFY_TIMEOUT = 180      # s for the one Get-AuthenticodeSignature run of a whole run
DRIVER_VERIFY_KILL_WAIT = 10     # s its pipes are read for after it was killed, and no more
# s one run's thread may take. Checked cooperatively, before every phase and every file it
# reads and builds: a run past it fails at its next check and frees the box, where a hung
# one used to keep every later POST a 409 for good. A single read that never returns is not
# interrupted by it, and the store phase is not cut: what was built is stored whole.
DRIVER_INVENTORY_DEADLINE = 900
DRIVER_PROGRESS_EVERY = 25       # files between two publishes of a run's progress
DRIVER_READ_MAX = 64 * 1024 * 1024    # a "driver" larger than this is not read into memory
POSTURE_TTL = 15                 # s a read posture is reused; the banner of the tab polls it
_DRIVER_KEY = "driver"           # the store's tool name, so a record is "driver_<sha256>"
_DRIVER_CODE_KEY = "drvcode"     # ... and a code pass is "drvcode_<sha256>" in _driver_code
DRIVER_ANALYZE_TIMEOUT = 300     # s a code pass may take before the request gives up on it
DRIVER_RIZIN_TAB = "drivers-code-pass"     # the "tab" the private rizin manager opens a copy for
DRIVER_ANALYSIS_POLL = 0.05      # s between two looks at whether rizin's own analysis has ended
DRIVER_RIZIN_WAIT = 30.0         # s one command waits for the session's pipe
DRIVER_ANALYSIS_GRACE = 30       # s past the manager's analysis_limit before the wait gives up
DRIVER_COPY_CHANGED = "the copy changed before rizin opened it"
DRIVER_CHANGED = ("the driver's file changed or is gone since its record was made: "
                  "run the inventory again")
_DRIVER_SEVERITIES = ("high", "medium", "low")        # the loudest finding first in the list
DRIVER_BLOCKLIST_STATES = ("blocked", "allowed", "unknown")
DRIVER_ENUMERATIONS = ("kernel_modules", "kernel_services", "driver_files")
# What a source says about itself in a run's report, before it has said anything
_DRIVER_SOURCE_OK = {"state": "ok", "count": 0, "skipped": 0, "detail": None}
# What the last run of the inventory says about itself, in one shape whatever happened to
# it: every field a finished run reports is a key while it still runs, because a client
# that polls after a 504 reads the run's own `sources` here and a missing key would read
# as "nothing came up short" (review Important 1). `signatures` is the fourth source of a
# run beside the three enumerations: one PowerShell run with one timeout answers for the
# whole box, so a batch that failed takes the signer half of every record with it.
#
# `phase` is where the run stands (`enumerate`, `read`, `verify`, `build`, `store`, `done`)
# and `progress` how far it is in it, `{"done", "total"}` with `total` the rows of the
# phase - so a run that hangs or passes its deadline says where.
_DRIVER_RUN_FIELDS = ("state", "analyzed_at", "took", "detail", "sources", "signatures",
                      "count", "found", "known_vulnerable", "blocked", "allowed", "unknown",
                      "flag_count", "catalog", "policy", "posture", "phase", "progress")
DRIVER_WINDOWS_ONLY = "the drivers of this machine can only be read on Windows"
POSTURE_WINDOWS_ONLY = "the posture of this machine can only be read on Windows"
VERIFY_WINDOWS_ONLY = "a signature can only be verified on Windows"
_SHA256_RE = re.compile(r"[0-9a-f]{64}")

# What NtQuerySystemInformation is asked, and the two registry values that are not in it.
SYSTEM_MODULE_INFORMATION = 11
SYSTEM_KERNEL_DEBUGGER_INFORMATION = 35
SYSTEM_CODE_INTEGRITY_INFORMATION = 103
STATUS_INFO_LENGTH_MISMATCH = 0xC0000004
CODEINTEGRITY_OPTION_TESTSIGN = 0x02
CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED = 0x400
SECURE_BOOT_KEY = r"SYSTEM\CurrentControlSet\Control\SecureBoot\State"
CI_CONFIG_KEY = r"SYSTEM\CurrentControlSet\Control\CI\Config"
SERVICES_KEY = r"SYSTEM\CurrentControlSet\Services"
SERVICE_KERNEL_DRIVER = 1        # the two service types that are a driver; the rest is not
SERVICE_FILE_SYSTEM_DRIVER = 2
MAKEMEPPL_MODULE = "makemeppl.sys"
_MODULE_BUFFER = 1 << 20         # the module list of this box is ~120 KB; one call usually does
_NT_BUFFER_SLACK = 64 * 1024     # room for what loads between asking for the size and reading
_NT_BUFFER_TRIES = 4
_MODULE_PATH_BYTES = 256         # RTL_PROCESS_MODULE_INFORMATION.FullPathName, ANSI

POSTURE_FIELDS = ("secure_boot", "hvci", "blocklist", "testsigning", "kernel_debug", "makemeppl")
_SYSTEM_ROOT_PREFIXES = ("\\systemroot\\", "%systemroot%\\", "%windir%\\")
_OBJECT_PREFIX = "\\??\\"        # the object namespace, which `sc create` writes
_UNC_PREFIX = "unc\\"            # ... and \??\UNC\host\share for a share
# What may be opened, hashed and verified: a path on a drive of this box, with no control
# character in it. Every path of this tab comes out of a registry a detonated sample can
# write, and three shapes of it are not a driver file at all - see `_driver_openable`.
_LOCAL_PATH_RE = re.compile(r"[A-Za-z]:\\[^\x00-\x1f]*")
# A path the user wrote with a variable in it. Nothing expands it - the web UI's own
# environment is not the one the user meant - so nothing reached out to anything, and the
# share/device sentence below would name a cause that did not happen.
EDR_PATH_UNEXPANDED = ("this path holds a variable (`%NAME%`) that nothing here expands, so the file was "
                       "never looked for: write the path out, as the box has it")
# The rule itself lives in edr_agents, which already needs it for `path_reason`. A second copy
# here would be the two-readers-of-one-rule defect one file away from its own fix (KV-3).
_unexpanded_variable = edr_agents.unexpanded_variable

DRIVER_PATH_REFUSED = ("not a path on a drive of this box, so it was not opened: "
                       "a share would be reached out to and authenticated against from "
                       "inside the chamber, and a device is not a driver file")

_posture_lock = threading.Lock()
_posture_cache = (0.0, None)     # (monotonic, the posture read then)
_driver_artifacts = {}           # path -> ((mtime, size), the parsed artifact or its error)
_driver_artifacts_lock = threading.Lock()
_driver_inventory_lock = threading.Lock()
_driver_inventory_running = False
_driver_run_lock = threading.Lock()
_driver_last_run = None          # what the last run of the inventory said about itself
_driver_rizin_lock = threading.Lock()
_driver_rizin_manager = None     # the code pass's own rizin sessions, never _get_rizin()'s
_driver_analyze_lock = threading.Lock()
_driver_analyzing = None         # the SHA-256 of the driver whose code pass runs now
# What the last code pass of this process said about itself: {sha256, state (running, done,
# failed), detail, started_at, finished_at}, or None before the first. Written by the thread,
# so a pass that ends after its request answered 504 still says how it ended.
_driver_last_analysis = None


def _driver_stamp(epoch=None):
    """A time as the records of this tab spell it: UTC, ISO-8601, to the second."""
    when = (datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc) if epoch
            else datetime.datetime.now(datetime.timezone.utc))
    return when.isoformat(timespec="seconds")


def _driver_system_root():
    """Where this Windows is: what every `\\SystemRoot\\...` path is relative to."""
    return os.environ.get("SystemRoot") or os.environ.get("windir") or r"C:\Windows"


# --- the posture of the box -----------------------------------------------------------
#
# Read as the box *is*, never as it was meant to be: bcdedit says what the next boot was
# asked for and prints it in the system's language ("testsigning  Ja" on the German box
# this is developed on), while the code integrity options are what the kernel is enforcing
# now and are numbers. So the two switches that can be asked of the kernel are asked of it
# (NtQuerySystemInformation, the house's way to Win32 - net_system.py, syscall_scan.py),
# the two that are registry values are read with winreg, and MakeMePPL is answered by the
# loaded module list, which says "loaded" where `sc query` would only say "registered".
#
# Every field is in the answer even when nothing could be read: a field with no value is
# None with its reason beside it in `detail`, because a missing key reads as "off".


def _posture():
    """The state of the box every finding of this tab is read in.

    `{<switch>: True | False | None, "detail": {<switch>: why or what it was read from},
    "read_at": ISO}`. Kept for POSTURE_TTL seconds: the banner of the tab polls this, and
    nothing of the posture changes without a reboot.
    """
    global _posture_cache
    with _posture_lock:
        read_at, posture = _posture_cache
        if posture is not None and time.monotonic() - read_at < POSTURE_TTL:
            return copy.deepcopy(posture)
    posture = _read_posture()
    with _posture_lock:
        _posture_cache = (time.monotonic(), posture)
    return copy.deepcopy(posture)


def _read_posture():
    """The six switches, each read on its own and none of them the posture's fate."""
    if os.name != "nt":
        return _posture_answer({}, {field: POSTURE_WINDOWS_ONLY for field in POSTURE_FIELDS})
    integrity = _posture_field(_posture_code_integrity, "the code integrity options")
    answers = {
        "secure_boot": _posture_field(_posture_secure_boot, "the Secure Boot state"),
        "blocklist": _posture_field(
            lambda: _posture_registry(CI_CONFIG_KEY, "VulnerableDriverBlocklistEnable"),
            "the vulnerable driver blocklist"),
        "hvci": _posture_option(integrity, CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED, "HVCI"),
        "testsigning": _posture_option(integrity, CODEINTEGRITY_OPTION_TESTSIGN, "test signing"),
        "kernel_debug": _posture_field(_posture_kernel_debugger, "the kernel debugger state"),
        "makemeppl": _posture_field(_posture_makemeppl, "whether MakeMePPL is loaded"),
    }
    return _posture_answer({field: value for field, (value, _) in answers.items()},
                           {field: detail for field, (_, detail) in answers.items()})


def _posture_answer(values, details):
    posture = {field: values.get(field) for field in POSTURE_FIELDS}
    posture["detail"] = {field: details.get(field) or "nothing was read for this switch"
                         for field in POSTURE_FIELDS}
    posture["read_at"] = _driver_stamp()
    return posture


def _posture_field(read, what):
    """`(value, detail)` of one switch: whatever `read` raises becomes the reason the
    switch has no value. One switch that cannot be read is not the banner's fate - the
    other five still say what the box is doing."""
    try:
        return read()
    except Exception as exc:
        return None, f"{what} could not be read: {type(exc).__name__}: {exc}"


def _posture_secure_boot(read_registry=None, firmware=None):
    """`(whether Secure Boot is on, what was read)`: the registry value, and - only where its key is not there at
    all - the firmware. A UEFI firmware without a SecureBoot variable (GetFirmwareEnvironmentVariable fails with
    203, ERROR_ENVVAR_NOT_FOUND) has no Secure Boot to be on. Measured on the UTM box with the TPM off: it boots
    edk2-aarch64-code.fd, Windows writes no SecureBoot\\State key, and the variable is not defined. Every other
    missing or unreadable answer is raised as it came, so the switch stays unread."""
    read_registry = read_registry or (lambda: _posture_registry(SECURE_BOOT_KEY, "UEFISecureBootEnabled"))
    try:
        return read_registry()
    except FileNotFoundError:
        kind, error = (firmware or _firmware_secure_boot_variable)()
        if kind == "uefi" and error == 203:
            return False, ("the UEFI firmware has no Secure Boot: HKLM\\" + SECURE_BOOT_KEY + " is not there, and "
                           "GetFirmwareEnvironmentVariable(SecureBoot) answers 203, the variable is not defined")
        raise


def _firmware_secure_boot_variable():
    """`(firmware type, error)`: "uefi", "bios" or None, and the error GetFirmwareEnvironmentVariableW gave for
    the SecureBoot variable of the EFI global namespace - None when it answered, or when it was not asked."""
    import ctypes
    from ctypes import wintypes
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kind = wintypes.DWORD(0)
    kernel32.GetFirmwareType.argtypes = [ctypes.POINTER(wintypes.DWORD)]
    if not kernel32.GetFirmwareType(ctypes.byref(kind)):
        return None, None
    firmware = {1: "bios", 2: "uefi"}.get(kind.value)
    if firmware != "uefi":
        return firmware, None

    class _Luid(ctypes.Structure):
        _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]

    class _Privileges(ctypes.Structure):
        _fields_ = [("PrivilegeCount", wintypes.DWORD), ("Luid", _Luid), ("Attributes", wintypes.DWORD)]

    # SeSystemEnvironmentPrivilege: without it every variable answers 1314, which is no answer about Secure Boot
    token = wintypes.HANDLE()
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    if advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0020 | 0x0008, ctypes.byref(token)):
        try:
            privileges = _Privileges(1, _Luid(), 0x2)
            advapi32.LookupPrivilegeValueW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.POINTER(_Luid)]
            if advapi32.LookupPrivilegeValueW(None, "SeSystemEnvironmentPrivilege", ctypes.byref(privileges.Luid)):
                advapi32.AdjustTokenPrivileges.argtypes = [wintypes.HANDLE, wintypes.BOOL, ctypes.c_void_p,
                                                           wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p]
                advapi32.AdjustTokenPrivileges(token, False, ctypes.byref(privileges), 0, None, None)
        finally:
            kernel32.CloseHandle(token)
    buffer = ctypes.create_string_buffer(4)
    kernel32.GetFirmwareEnvironmentVariableW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p,
                                                         wintypes.DWORD]
    kernel32.GetFirmwareEnvironmentVariableW.restype = wintypes.DWORD
    got = kernel32.GetFirmwareEnvironmentVariableW("SecureBoot", "{8be4df61-93ca-11d2-aa0d-00e098032b8c}",
                                                   buffer, 4)
    return "uefi", (None if got else ctypes.get_last_error())


def _posture_registry(key, name):
    """`(whether the DWORD is set, what was read)`. A value that is not there is not
    "off": the default of a value Windows does not write is not this code's to know."""
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as handle:
        value, _ = winreg.QueryValueEx(handle, name)
    return bool(value), f"HKLM\\{key}\\{name} is {value}"


def _posture_code_integrity():
    """The CODEINTEGRITY_OPTION flags of this kernel, which carry both test signing and
    HVCI. Read once for the two switches: it is one call for both."""
    information = _nt_system_struct(SYSTEM_CODE_INTEGRITY_INFORMATION,
                                   _SYSTEM_CODE_INTEGRITY_INFORMATION, length="Length")
    return information.CodeIntegrityOptions, None


def _posture_option(integrity, flag, what):
    """One switch out of the code integrity options, or the reason there are none."""
    options, detail = integrity
    if options is None:
        return None, detail
    return bool(options & flag), f"CodeIntegrityOptions 0x{options:X}: {what} is " + (
        "on" if options & flag else "off")


def _posture_kernel_debugger():
    """Whether a kernel debugger is enabled for this boot - which is what a sample reads
    too, through the same information class (the design's note on the kd session)."""
    information = _nt_system_struct(SYSTEM_KERNEL_DEBUGGER_INFORMATION,
                                    _SYSTEM_KERNEL_DEBUGGER_INFORMATION)
    enabled = bool(information.KernelDebuggerEnabled)
    present = not information.KernelDebuggerNotPresent
    return enabled, ("SystemKernelDebuggerInformation: KernelDebuggerEnabled is %s and a "
                     "debugger is %spresent" % (enabled, "" if present else "not "))


def _posture_makemeppl():
    """Whether MakeMePPL is loaded, read off the loaded kernel modules.

    `sc query MakeMePPL` is what the design names, and the module list is the stronger
    answer to the same question: a service can be registered and stopped, while a module
    in this list is in the kernel now - which is what the banner means by "MakeMePPL".
    """
    modules, _ = _driver_modules(_nt_system_buffer(SYSTEM_MODULE_INFORMATION, _MODULE_BUFFER))
    loaded = any(module["name"].lower() == MAKEMEPPL_MODULE for module in modules)
    return loaded, "%s is %samong the %d loaded kernel modules" % (
        MAKEMEPPL_MODULE, "" if loaded else "not ", len(modules))


# --- the drivers of this machine, through ctypes --------------------------------------


class _RTL_PROCESS_MODULE_INFORMATION(ctypes.Structure):
    """One row of what NtQuerySystemInformation(SystemModuleInformation) answers."""
    _fields_ = [("Section", ctypes.c_void_p), ("MappedBase", ctypes.c_void_p),
                ("ImageBase", ctypes.c_void_p), ("ImageSize", ctypes.c_ulong),
                ("Flags", ctypes.c_ulong), ("LoadOrderIndex", ctypes.c_ushort),
                ("InitOrderIndex", ctypes.c_ushort), ("LoadCount", ctypes.c_ushort),
                ("OffsetToFileName", ctypes.c_ushort),
                ("FullPathName", ctypes.c_char * _MODULE_PATH_BYTES)]


class _RTL_PROCESS_MODULES(ctypes.Structure):
    """The list itself: a count, then that many rows. `Modules` is declared with one row
    and read as an array of `NumberOfModules` - its offset comes from the structure and
    not from a constant, which is 8 on a 64-bit Windows and 4 on a 32-bit one."""
    _fields_ = [("NumberOfModules", ctypes.c_ulong),
                ("Modules", _RTL_PROCESS_MODULE_INFORMATION * 1)]


class _SYSTEM_CODE_INTEGRITY_INFORMATION(ctypes.Structure):
    """`Length` is set by the caller; `CodeIntegrityOptions` are the CODEINTEGRITY_OPTION
    flags of this kernel."""
    _fields_ = [("Length", ctypes.c_ulong), ("CodeIntegrityOptions", ctypes.c_ulong)]


class _SYSTEM_KERNEL_DEBUGGER_INFORMATION(ctypes.Structure):
    _fields_ = [("KernelDebuggerEnabled", ctypes.c_ubyte),
                ("KernelDebuggerNotPresent", ctypes.c_ubyte)]


def _nt_query_system():
    """NtQuerySystemInformation, declared as net_system and syscall_scan declare their
    imports: the signature pinned, the last error kept."""
    if os.name != "nt":
        raise OSError(DRIVER_WINDOWS_ONLY)
    ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
    query = ntdll.NtQuerySystemInformation
    query.restype = ctypes.c_long
    query.argtypes = [ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong,
                      ctypes.POINTER(ctypes.c_ulong)]
    return query


def _nt_system_buffer(information_class, size, tries=_NT_BUFFER_TRIES):
    """The buffer NtQuerySystemInformation filled for `information_class`.

    STATUS_INFO_LENGTH_MISMATCH is the kernel asking for a larger buffer; it is granted
    with the length it named plus slack, up to `tries` times, because modules load
    between the two calls - the retry net_system uses for the TCP table. Any other status
    is an OSError with it in, which is the caller's to turn into a state.
    """
    query = _nt_query_system()
    for _ in range(max(1, tries)):
        buffer = ctypes.create_string_buffer(size)
        needed = ctypes.c_ulong(0)
        status = query(information_class, buffer, size, ctypes.byref(needed)) & 0xFFFFFFFF
        if status == 0:
            return buffer
        if status != STATUS_INFO_LENGTH_MISMATCH:
            raise OSError("NtQuerySystemInformation(%d) answered status 0x%08X"
                          % (information_class, status))
        size = max(needed.value, size) + _NT_BUFFER_SLACK
    raise OSError("NtQuerySystemInformation(%d) keeps asking for a larger buffer than %d bytes"
                  % (information_class, size))


def _nt_system_struct(information_class, structure, length=None):
    """One fixed-size answer of NtQuerySystemInformation, as `structure`. `length` names
    the field the caller has to fill with the structure's own size first."""
    query = _nt_query_system()
    value = structure()
    if length:
        setattr(value, length, ctypes.sizeof(value))
    needed = ctypes.c_ulong(0)
    status = query(information_class, ctypes.byref(value), ctypes.sizeof(value),
                   ctypes.byref(needed)) & 0xFFFFFFFF
    if status:
        raise OSError("NtQuerySystemInformation(%d) answered status 0x%08X"
                      % (information_class, status))
    return value


def _driver_modules(buffer):
    """`(the loaded kernel modules, how many were left out)`: `name`, `path`, `base` and
    `size` each.

    Paths come out as Windows wrote them (`\\SystemRoot\\System32\\drivers\\x.sys`);
    _DriverSources resolves them. A module that names no path is left out *and counted* -
    nothing could read or hash it, but a row the inventory never saw must not read as a
    module that is not there (the shape of syscall_scan.Win32Reader._listing). The count
    and the rows are in one buffer the kernel filled, so a count that does not fit in it
    is read down to what does, and the rest counts as left out. `OffsetToFileName` is not
    used: the base name comes from the path, which cannot point outside itself.
    """
    at = _RTL_PROCESS_MODULES.Modules.offset
    row = ctypes.sizeof(_RTL_PROCESS_MODULE_INFORMATION)
    listed = _RTL_PROCESS_MODULES.from_buffer(buffer).NumberOfModules
    count = max(0, min(listed, (len(buffer) - at) // row))
    out = []
    if count:
        for module in (_RTL_PROCESS_MODULE_INFORMATION * count).from_buffer(buffer, at):
            # a driver path is ASCII in practice; the house decoder answers for the rest
            # without raising, which is what a path off a machine under analysis needs
            path = _decode_console(module.FullPathName).strip()
            if not path:
                continue
            out.append({"name": ntpath.basename(path), "path": path,
                        "base": module.ImageBase or 0, "size": module.ImageSize})
    return out, listed - len(out)


class _Win32DriverReader:
    """The three driver sources of this box, fetched and nothing else.

    Paths come back as Windows wrote them: `\\SystemRoot\\...` out of the kernel's module
    list, `System32\\drivers\\...` or `\\??\\C:\\...` out of a service's ImagePath. Resolving
    them is _DriverSources', and so is the catch: an enumeration that fails raises here,
    and loses its own source there rather than the whole inventory.

    What it *can* answer but had to leave out is in `skipped`, per source, and
    _DriverSources puts it in the run's report: a registry key that is refused is a row
    that may be gone, and a source that dropped one must not read as complete.
    """

    def __init__(self):
        if os.name != "nt":
            raise OSError(DRIVER_WINDOWS_ONLY)
        self.skipped = {}

    def _skip(self, source, count, detail=None):
        """What one enumeration had to leave out: how many, and the first reason."""
        self.skipped[source] = {"count": int(count or 0), "detail": detail}

    def kernel_modules(self):
        """The modules loaded in the kernel. Reading them needs the privilege this
        process is started with; without it the call fails rather than answering less."""
        rows, left_out = _driver_modules(_nt_system_buffer(SYSTEM_MODULE_INFORMATION,
                                                           _MODULE_BUFFER))
        self._skip("kernel_modules", left_out,
                   "the kernel listed a module with no path, or more than the buffer held"
                   if left_out else None)
        return rows

    def kernel_services(self):
        """The kernel and file-system driver services out of the registry.

        Every subkey of Services is looked at and only `Type` 1 and 2 are drivers. A key
        this process may not open or read is counted in `skipped` and left out: it is the
        one source that can name a driver outside System32\\drivers - `C:\\temp\\vuln.sys`
        from an `sc create`, the BYOVD row this tab exists for - so losing one is a loss
        of the inventory and not a quietly shorter list (review Important 2). A key that
        is no driver at all is not a loss and is not counted.

        A driver service without an `ImagePath` is left out too, and not counted either:
        Windows defaults it to System32\\drivers\\<name>.sys, nothing here guesses that,
        and the file itself is found by `driver_files` anyway - only without its service
        name.
        """
        import winreg
        out, skipped = [], []
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SERVICES_KEY) as services:
            for index in range(winreg.QueryInfoKey(services)[0]):
                try:
                    name = winreg.EnumKey(services, index)
                except OSError as exc:
                    skipped.append(f"the service key at index {index}: {exc}")
                    continue
                try:
                    service = _driver_service(services, name)
                except OSError as exc:
                    skipped.append(f"{name}: {exc}")
                    continue
                if service:
                    out.append(service)
        self._skip("kernel_services", len(skipped), skipped[0] if skipped else None)
        return out

    def driver_files(self):
        """The `.sys` files in System32\\drivers. Nothing here can lose a row: the whole
        directory is one listing, and a listing that fails fails as a source."""
        folder = ntpath.join(_driver_system_root(), "System32", "drivers")
        with os.scandir(folder) as entries:
            return [entry.path for entry in entries
                    if entry.name.lower().endswith(".sys") and entry.is_file()]

    def read_file(self, path):
        """The bytes of one file, raising whatever the file system raises - which
        driver_inventory turns into the row's state. A file over DRIVER_READ_MAX is
        refused rather than read: under a `.sys` name there can be anything."""
        size = os.stat(path).st_size
        if size > DRIVER_READ_MAX:
            raise OSError("%d bytes is larger than the %d a driver is read up to"
                          % (size, DRIVER_READ_MAX))
        with open(path, "rb") as handle:
            return handle.read(DRIVER_READ_MAX)

    def stat(self, path):
        """What the file system says about `path`, None where there is no file. Only
        "there is nothing here" is None; a path that may not be looked at raises, so that
        the row reads `unreadable` and not `missing`."""
        try:
            info = os.stat(path)
        except (FileNotFoundError, NotADirectoryError):
            return None
        return {"size": info.st_size}


def _win32_system_reader():
    """The fetcher for this machine. Raises OSError where it is not Windows, which the
    route answers with a 501 - the request is fine, this box is not."""
    return _Win32DriverReader()


def _driver_resolve_path(value, system_root):
    """A path a driver source named, as the file system can open it.

    Windows writes the same file in four shapes, and only the first can be opened as it
    stands:

      * `C:\\Windows\\System32\\drivers\\foo.sys` - a full path, as a service's ImagePath
        and everything under System32\\drivers carries it;
      * `\\SystemRoot\\System32\\drivers\\foo.sys` - what the kernel's module list and most
        driver services carry, with `%SystemRoot%\\...` as its spelling in a REG_EXPAND_SZ;
      * `System32\\drivers\\foo.sys` - the bare-relative shape of an ImagePath: relative to
        %SystemRoot%, with nothing in it that says so;
      * `\\??\\C:\\temp\\vuln.sys` - the object namespace, which `sc create` writes (the
        BYOVD case), and `\\??\\UNC\\host\\share\\...` for a path on a share.

    Unresolved, a driver that is there reads as `state: missing`, which the tab would show
    as a fact. A shape nothing here can resolve - a `\\Device\\HarddiskVolume3\\...` path
    needs the drive letter map - is answered as it came rather than guessed at: its row
    then says `missing` about the path it really names.

    Resolving is not permission to open: every one of these values comes out of a registry
    a detonated sample can write, and `_driver_openable` is what decides whether the
    resolved path may be touched at all.
    """
    path = value.strip() if isinstance(value, str) else ""
    if not path:
        return ""
    low = path.lower()
    if low.startswith(_OBJECT_PREFIX):
        path = path[len(_OBJECT_PREFIX):]
        if path.lower().startswith(_UNC_PREFIX):
            return "\\\\" + path[len(_UNC_PREFIX):]
        return path
    for prefix in _SYSTEM_ROOT_PREFIXES:
        if low.startswith(prefix):
            return ntpath.join(system_root, path[len(prefix):])
    return path if ntpath.isabs(path) else ntpath.join(system_root, path)


def _driver_local(path):
    """Whether `path` is a file on a drive of this box: `C:\\...`, no control character.

    The three shapes this keeps out are all reachable from a service's `ImagePath`, which
    a detonated sample writes:

      * `\\??\\UNC\\host\\share\\x.sys`, which resolves to `\\\\host\\share\\x.sys`. An
        `os.stat` of it is a reach-out and an SMB authentication from inside the chamber,
        against the run's own budget - and the one thing this tab is not allowed to do is
        to act on what a sample wrote.
      * `\\\\.\\PhysicalDrive0` and its kin, which `ntpath.isabs` calls absolute and which
        would be read up to DRIVER_READ_MAX. A device is not a driver file.
      * a path with a newline in it, which would write a second line into the list
        `_driver_verify_batch` hands PowerShell and make the real path's answer
        unfindable. NTFS allows no control character in a name, so none is lost.

    This module's own doctrine, one step earlier: a path that may not be opened is a row
    with a state and a reason, never a row that was quietly acted on.
    """
    return bool(_LOCAL_PATH_RE.fullmatch(path or ""))


def _driver_openable(path):
    """`path` where it may be opened, an OSError with the reason where it may not.

    The row then reads `unreadable` with that reason (driver_inventory._reachable), which
    is what the tab shows - and the path itself is still in the record, so a driver
    service pointing at a share is a finding and not a missing row.
    """
    if not _driver_local(path):
        raise OSError(DRIVER_PATH_REFUSED)
    return path


class _DriverSources(driver_inventory.SystemReader):
    """The `SystemReader` of one inventory run: a fetcher's three sources, each enumerated
    once, caught on its own, counted, and every path it names resolved.

    All of that lives here rather than in the fetcher, so that it holds for any fetcher
    and can be held to one off Windows:

      * A source that cannot be enumerated is a source with a state. `collect` calls the
        three without a catch of its own, so one failure - EnumDeviceDrivers or the module
        list without the privilege for it, a registry key that is refused - would take the
        whole inventory with it. Here it costs its own source, names itself in `report`,
        and the run answers with the two it has.
      * A source that answered but had to leave rows out says so: `partial`, with how many
        in `skipped` and the first reason in `detail`. A short count with nothing beside
        it is not readable as short (review Important 2).
      * A path is resolved before anything opens it (`_driver_resolve_path`), and only a
        path on a drive of this box is opened at all (`_driver_openable`): every one of
        them comes out of a registry a detonated sample can write.

    `read_file` and `stat` go through that one guard and are otherwise passed through
    untouched: driver_inventory catches both per path, where a file's own state is the
    answer, so a refused path is a row that says why.
    """

    def __init__(self, fetcher, system_root=None):
        self._fetcher = fetcher
        self._root = system_root or _driver_system_root()
        self.report = {source: dict(_DRIVER_SOURCE_OK) for source in DRIVER_ENUMERATIONS}

    def kernel_modules(self):
        return [dict(module, path=self._resolve(module.get("path")))
                for module in self._enumerate("kernel_modules", self._fetcher.kernel_modules)]

    def kernel_services(self):
        return [dict(service, image_path=self._resolve(service.get("image_path")))
                for service in self._enumerate("kernel_services", self._fetcher.kernel_services)]

    def driver_files(self):
        return [self._resolve(path)
                for path in self._enumerate("driver_files", self._fetcher.driver_files)]

    def read_file(self, path):
        return self._fetcher.read_file(_driver_openable(path))

    def stat(self, path):
        return self._fetcher.stat(_driver_openable(path))

    def _enumerate(self, source, read):
        try:
            rows = list(read() or ())
        except Exception as exc:
            self.report[source] = {"state": "failed", "count": 0, "skipped": 0,
                                   "detail": f"{type(exc).__name__}: {exc}"}
            return []
        self.report[source] = self._answered(source, len(rows))
        return rows

    def _answered(self, source, count):
        """What a source that answered says: `ok`, or `partial` with what it left out.

        A fetcher that can lose a row names it in `skipped` - the registry can refuse a
        service key, and the kernel can list a module without a path - and a fetcher that
        cannot lose one has nothing there. A key that is simply no driver is not a loss and
        does not degrade the state: only a refusal does.
        """
        left = dict(getattr(self._fetcher, "skipped", None) or {}).get(source) or {}
        skipped = int(left.get("count") or 0)
        if skipped <= 0:
            return {"state": "ok", "count": count, "skipped": 0, "detail": None}
        detail = "%d of %d could not be read" % (skipped, count + skipped)
        if left.get("detail"):
            detail += ": %s" % left["detail"]
        return {"state": "partial", "count": count, "skipped": skipped, "detail": detail}

    def _resolve(self, value):
        return _driver_resolve_path(value, self._root)


def _driver_service(services, name):
    """One driver service as driver_inventory reads one, None where this key is no driver.

    The two answers are kept apart, because they are not the same thing: a key whose
    `Type` is not a driver is a row that is not there, while a key that cannot be opened
    or read **raises** - a row that may be gone, which only the caller can count. They
    used to be one `None` (review Important 2), and a refused key then read as "not a
    driver" and left the source saying `ok`.
    """
    import winreg
    with winreg.OpenKey(services, name) as key:
        return _driver_service_row(name, _driver_registry(key, "Type"),
                                   _driver_registry(key, "ImagePath"),
                                   _driver_registry(key, "Start"))


def _driver_service_row(name, kind, image_path, start):
    """A service key's values as driver_inventory reads a service, None for every `Type`
    that is not a kernel (1) or file-system (2) driver - a key with no `Type` included.
    Takes the values, so what counts as a driver is decided without a registry."""
    if kind not in (SERVICE_KERNEL_DRIVER, SERVICE_FILE_SYSTEM_DRIVER):
        return None
    return {"service": name, "image_path": image_path, "start": start}


def _driver_registry(key, name):
    """One registry value, None where this key does not carry it.

    Only "there is no such value" is None; anything else raises, so that a value which
    could not be read is not read as a value that is not there - which for `Type` would
    turn a refused driver service into "not a driver".
    """
    import winreg
    try:
        return winreg.QueryValueEx(key, name)[0]
    except FileNotFoundError:
        return None


# --- who signed a driver: one PowerShell run for a whole inventory --------------------

# The paths go in through a file and come back as one JSON array. Nothing of the list is
# part of the command line: it holds 32767 characters and an inventory of this box names
# some 400 paths, so a line would be over the limit before anything else went wrong. The
# file is UTF-8 with a BOM, which is what .NET reads without being told. `StatusMessage`
# is deliberately not carried: a record keeps five signature fields and its `detail` says
# that the question could not be asked, which prose about a status is not.
_DRIVER_VERIFY_SCRIPT = (
    "$ProgressPreference='SilentlyContinue';"
    "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
    "$out=foreach($p in [IO.File]::ReadAllLines($env:TDC_DRIVER_PATHS)){"
    "$o=[ordered]@{path=$p;status='UnknownError';subject=$null};"
    "try{$s=Get-AuthenticodeSignature -LiteralPath $p;"
    "$o.status=$s.Status.ToString();"
    "if($s.SignerCertificate){$o.subject=$s.SignerCertificate.Subject}}"
    "catch{}"            # the row keeps its UnknownError: one file is not the batch's fate
    "[PSCustomObject]$o}"
    "ConvertTo-Json -Compress -Depth 3 @($out)")


def _driver_verify_batch(paths):
    """`({path, lower case: its Authenticode answer}, why a path has none)`.

    _authenticode_verify starts a PowerShell for one path, and one inventory of this box
    has some 400 of them: a process each would take longer than the whole run's timeout.
    They go in one run instead - and each path still keeps its own answer, because the
    same bytes under two paths are not the same signature question (driver_record._signed
    takes the answer that found a signer, which is the copy in System32 and not the one a
    sample dropped in Temp).

    `tbs` is None in every answer of the batch: a policy denies a signer by the TBS hash of
    a certificate of the chain, which is not the thumbprint Get-AuthenticodeSignature
    publishes. It is computed from the image's own bytes instead, in `_driver_tbs`, which is
    what `_driver_verifier` adds to each answer before a record is built from it.
    """
    if os.name != "nt":
        return {}, VERIFY_WINDOWS_ONLY
    wanted = _driver_verify_paths(paths)
    if not wanted:
        return {}, "no path was given to verify"
    try:
        handle, listing = tempfile.mkstemp(prefix="tdc-drivers-", suffix=".txt")
        with os.fdopen(handle, "w", encoding="utf-8-sig") as fh:
            fh.write("\n".join(wanted))
    except OSError as exc:
        return {}, f"the list of paths to verify could not be written: {exc}"
    try:
        done, why = _driver_verify_run(
            ["powershell", "-NoProfile", "-Command", _DRIVER_VERIFY_SCRIPT],
            env=dict(os.environ, TDC_DRIVER_PATHS=listing),
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if done is None:
            return {}, why
    except (OSError, subprocess.SubprocessError) as exc:
        return {}, f"Get-AuthenticodeSignature could not be run: {exc}"
    finally:
        try:
            os.remove(listing)
        except OSError:
            pass
    return _driver_signatures(done)


def _driver_verify_run(args, **kwargs):
    """`(the CompletedProcess, None)` of the batch, or `(None, why there is none)`.

    Not `_run_cmd`: `subprocess.run` kills a child that overran its timeout and then, on
    Windows, reads its pipes with a `communicate()` that has no timeout - and a process
    that inherited them keeps that read, and with it the whole inventory run, waiting for
    good. Here the read after the kill has a bound of its own, and past it the pipes are
    closed and given up. The output is decoded as `_run_cmd` decodes it.
    """
    proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, **kwargs)
    try:
        out, err = proc.communicate(timeout=DRIVER_VERIFY_TIMEOUT)
    except subprocess.TimeoutExpired:
        proc.kill()
        why = f"Get-AuthenticodeSignature did not answer within {DRIVER_VERIFY_TIMEOUT}s"
        try:
            proc.communicate(timeout=DRIVER_VERIFY_KILL_WAIT)
        except subprocess.TimeoutExpired:
            # Abandoned, not closed: communicate's reader threads (daemon threads) are still
            # blocked in a read of these pipes, and closing a buffered pipe waits for the
            # lock that read holds - so a close() here would hang just as the read does.
            why += (f", and its pipes were still open {DRIVER_VERIFY_KILL_WAIT}s after it "
                    "was killed: reading them was given up")
        return None, why
    return subprocess.CompletedProcess(args, proc.returncode, _decode_console(out),
                                       _decode_console(err)), None


def _driver_verify_paths(paths):
    """The paths one batch asks about: each once, and only the ones that may be opened.

    The list goes into a file PowerShell reads line by line, so a path with a newline in
    it would be two lines there and the real path's answer would be unfindable. The same
    guard as `_DriverSources` (`_driver_local`), at the place the lines are written: a
    path that is no file on a drive of this box is already an `unreadable` row and never
    reaches here, and this is what makes that true of the listing as well.
    """
    return [path for path in dict.fromkeys(paths) if _driver_local(path)]


def _driver_signatures(done):
    """What the PowerShell run said, as the five fields driver_record keeps."""
    text = (done.stdout or "").strip()
    if not text:
        reason = next((line.strip() for line in (done.stderr or "").splitlines() if line.strip()),
                      "it wrote nothing")
        return {}, f"Get-AuthenticodeSignature: {reason[:300]}"
    try:
        answered = json.loads(text)
    except ValueError as exc:
        return {}, f"the answer of Get-AuthenticodeSignature is not JSON: {exc}"
    out = {}
    for answer in (answered if isinstance(answered, list) else [answered]):
        if not isinstance(answer, dict) or not answer.get("path"):
            continue
        subject = (answer.get("subject") or "").strip()
        # `signer` is the name a person reads, `publisher` the subject as the certificate
        # spells it. A policy's `CertPublisher` is the common name of that subject, so the
        # whole of it is carried and `driver_catalog` reads the name it compares out of it -
        # 20 of the 217 signer rules of Microsoft's list are answered by this field.
        # `signed_at` stays None: when a file was signed is in the counter-signature,
        # which Get-AuthenticodeSignature does not publish, and a certificate's NotBefore
        # is when it was issued and not when it signed.
        out[str(answer["path"]).lower()] = {
            "signer": _parse_cert_subject(subject) or None, "publisher": subject or None,
            "tbs": None, "status": answer.get("status") or "unknown", "signed_at": None}
    return out, "Get-AuthenticodeSignature named no answer for this path"


# --- the TBS hash a signer rule denies a driver by -----------------------------------

# The lengths a `CertRoot Type="TBS"` carries. Microsoft's published list spells 116 of its
# 217 signer rules as 20 bytes, 84 as 32 and 17 as 48, and a rule says no more about its
# value than how long it is - so a certificate is hashed under each of them and a value of
# the wrong length matches nothing (Ruling 7's reading, for signers).
_TBS_ALGORITHMS = ("sha1", "sha256", "sha384")
WIN_CERT_PKCS7 = 0x0002          # WIN_CERTIFICATE.wCertificateType: a PKCS#7 SignedData
WIN_CERT_HEADER = 8              # dwLength, wRevision, wCertificateType


def _tbs_hash(der, algorithm="sha1"):
    """`algorithm` over the TBSCertificate of a DER certificate, lower-case hex.

    This is not the certificate's thumbprint, and the difference is the whole point. A
    thumbprint is a digest over the whole certificate, the issuer's signature included; a
    policy's `CertRoot Type="TBS"` carries one over the TBSCertificate alone - the part the
    issuer signed. They are different digests over overlapping bytes, so a thumbprint held
    against a signer rule matches nothing and would read as "no rule matched".

    `cryptography` hands over exactly those bytes, so nothing here parses ASN.1:
    `tbs_certificate_bytes` is the element the certificate carries, as it carries it.
    Raises for bytes that are not a certificate; the caller decides what that is worth.
    """
    from cryptography import x509
    certificate = x509.load_der_x509_certificate(der)
    return hashlib.new(algorithm, certificate.tbs_certificate_bytes).hexdigest()


def _signer_tbs(data):
    """`(the TBS hash of the signature's topmost certificate, every one a rule could name)`.

    A policy denies a signer by the TBS hash of a certificate, and which certificate of a
    chain it means depends on the level the rule was made at, which the rule does not
    carry: Microsoft's list denies drivers by the CA above the vendor (`d8be9e4d...` is
    "Microsoft Windows Third Party Component CA 2014", under 14 of its rules) and others by
    the vendor's own certificate. So every certificate of the signature is a candidate,
    each under all three lengths, and the comparison is `driver_catalog`'s - as with the
    hash rules, whose digest a policy does not name either (Ruling 5). What is compared
    there is narrower than what is computed here, and in two steps: a rule that denies a
    root outright is answered by these hashes alone, a rule that narrows its root to a
    publisher by them **and** by the subject the batch reported (20 of the 217 live signer
    rules), and a rule narrowed to file attributes, to an OEM id or to an EKU is compared
    with nothing at all (`driver_policy.narrowed_signers`).

    The first value is the one the record shows: the topmost certificate the signature
    carries - for a driver the CA under the root on the machine, which is what a rule's
    `CertRoot` usually names, the root certificate itself not being in the file - hashed
    with the algorithm the certificate's own signature names. For that CA it is the value
    Microsoft's blocklist carries, byte for byte; that the rule is general is an inference
    from the lengths the published list uses (the SHA-1 era CAs under the 20-byte rules,
    the SHA-256 ones under the 32-byte rules), and no verdict rests on it, because every
    length is a candidate either way.

    Two limits, and both of them can only miss a rule, never invent a match:

      * Only the certificates of the outer SignedData are read. A timestamp
        counter-signature's chain, and the second signature of a dual-signed image, sit in
        the SignerInfo's `unauthenticatedAttributes`, which is not descended into - so a
        rule that names a certificate only such a second signature carries is missed.
      * Only an *embedded* signature has a chain to hash. A catalog-signed driver (most of
        the OS's own) carries none, and then there is nothing for a signer rule to be held
        against: no value, and `complete` false - the honest answer, as before this.
    """
    certificates = _embedded_certificates(data)
    if not certificates:
        return None, []
    candidates = []
    for der in _root_first(certificates):
        for algorithm in _tbs_algorithms(der):
            try:
                digest = _tbs_hash(der, algorithm)
            except Exception:
                break                  # not a certificate: nothing of it is a candidate
            if digest not in candidates:
                candidates.append(digest)
    return (candidates[0] if candidates else None), candidates


def _embedded_certificates(data):
    """The DER certificates of an image's embedded signature, in the order it carries them.

    The attribute certificate table is a row of WIN_CERTIFICATE structures at a *file*
    offset (the one data directory that is not an RVA), each a header and a PKCS#7
    SignedData. The bytes are a file off a machine under analysis, so every failure of a
    parser's own is answered with no certificate and never with a guess.
    """
    try:
        import pefile
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.serialization import pkcs7
    except ImportError:
        return []
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except Exception:
        return []
    try:
        directory = _certificate_table(pe)
        if directory is None:
            return []
        start, size = directory.VirtualAddress, directory.Size
        if not (size and 0 < start and start + size <= len(data)):
            return []
        out = []
        for blob in _win_certificates(data[start:start + size]):
            try:
                # Authenticode blobs are BER in practice (the certificates of the chain in
                # chain order, not sorted as a DER SET must be), which `cryptography` reads
                # with a fallback and a warning. Should a later version raise there instead,
                # this answers with no certificate and the matcher reports `complete` false -
                # the gap, honestly, and never a verdict over bytes nothing could read.
                certificates = pkcs7.load_der_pkcs7_certificates(blob)
            except Exception:
                continue               # one unreadable blob is not the other blobs' fate
            for certificate in certificates:
                der = certificate.public_bytes(serialization.Encoding.DER)
                if der not in out:
                    out.append(der)
        return out
    except Exception:
        return []
    finally:
        pe.close()


def _certificate_table(pe):
    """The certificate table's entry in the data directory, None where the image has none:
    `NumberOfRvaAndSizes` is a field of the file and may be smaller than five."""
    directories = getattr(pe.OPTIONAL_HEADER, "DATA_DIRECTORY", None) or ()
    index = driver_record.CERTIFICATE_TABLE
    return directories[index] if len(directories) > index else None


def _win_certificates(table):
    """The PKCS#7 blobs of an attribute certificate table, one per WIN_CERTIFICATE.

    An entry states its own length including the header and the next one starts at the next
    8-byte boundary; an entry that claims more than the table holds ends the reading, as a
    table that was cut short is not a table of other entries.
    """
    out, at = [], 0
    while at + WIN_CERT_HEADER <= len(table):
        length, _revision, kind = struct.unpack_from("<IHH", table, at)
        if length < WIN_CERT_HEADER or at + length > len(table):
            break
        if kind == WIN_CERT_PKCS7:
            out.append(bytes(table[at + WIN_CERT_HEADER:at + length]))
        at += length + (-length % 8)
    return out


def _root_first(certificates):
    """`certificates` with the roots of their chains first, each chain's leaves behind them.

    A rule's `CertRoot` names the root of the chain in its sense: the highest certificate
    the signature carries, which for a driver is the CA under Microsoft's root (the root
    itself is on the machine and not in the file). A certificate no other certificate of
    the set issued is such a root; the rest keep the order the signature has them in, so
    the answer is the same for the same bytes.
    """
    from cryptography import x509
    subjects = set()
    for der in certificates:
        try:
            subjects.add(x509.load_der_x509_certificate(der).subject.public_bytes())
        except Exception:
            continue

    def issued_here(der):
        try:
            certificate = x509.load_der_x509_certificate(der)
        except Exception:
            return True                # not a certificate: never the root of anything
        return (certificate.issuer != certificate.subject
                and certificate.issuer.public_bytes() in subjects)
    return sorted(certificates, key=issued_here)


def _tbs_algorithms(der):
    """The three lengths for one certificate, the one a policy written for it carries first:
    the algorithm its own signature names, which is how Windows computes its TBS hash."""
    from cryptography import x509
    try:
        own = x509.load_der_x509_certificate(der).signature_hash_algorithm.name
    except Exception:
        own = None
    if own not in _TBS_ALGORITHMS:
        own = "sha256"                 # a certificate signed with none of the three: no
                                       # policy value would be its, so no order is better
    return (own,) + tuple(a for a in _TBS_ALGORITHMS if a != own)


def _driver_verifier(paths, read=None):
    """The `verify` driver_record.build takes and what the batch answered, out of one
    batch for all of `paths`.

    A path the batch has no answer for raises, which is the channel `_signature` turns
    into a `detail` on the record: without it a file nobody could ask about would read as
    unsigned, which is a different statement.

    The second half is that same statement about the run: `{"state", "asked", "answered",
    "detail"}`, which goes into the run's own report as `signatures`. The batch is one
    PowerShell run with one timeout for all ~400 paths, so it fails for the whole box at
    once - and a run line that said `ok` for its three sources while the signer half of
    every answer is absent would read as a complete inventory (review Important 2).

    `read` is how the file's bytes are had, for the half of the answer PowerShell does not
    give: Get-AuthenticodeSignature publishes a thumbprint and no TBS hash, so the hashes
    the signer rules of a policy are held against are computed from the image itself. That
    reads the file a second time - driver_record read it for its digests - and the price is
    paid rather than widening the `verify(path)` contract, which five tasks rest on.
    """
    answers, missing = _driver_verify_batch(paths)
    asked = _driver_verify_paths(paths)
    answered = [path for path in asked if (path or "").lower() in answers]
    state = ("ok" if len(answered) == len(asked)
             else "partial" if answered else "failed")
    report = {"state": state, "asked": len(asked), "answered": len(answered),
              "detail": None if state == "ok" else missing}

    def verify(path):
        answer = answers.get((path or "").lower())
        if answer is None:
            raise OSError(missing)
        return dict(answer, **_driver_tbs(path, read))
    return verify, report


def _driver_tbs(path, read):
    """`{"tbs", "tbs_candidates"}` out of the file's embedded signature, or nothing at all.

    Nothing is a file with no signature, a reader that has no bytes for the path any more,
    or a signature nothing could be read out of: an absent key is "nothing to compare",
    which the matcher reports as `complete` false, and that is the one honest answer here -
    a digest over the wrong bytes would be compared against a real deny rule.
    """
    if read is None:
        return {}
    try:
        data = read(path)
    except Exception:
        return {}
    if not data:
        return {}
    tbs, candidates = _signer_tbs(data)
    return {"tbs": tbs, "tbs_candidates": candidates} if candidates else {}


# --- the catalog and the deny rules, as files on this box ------------------------------


def _driver_artifact(path, parse):
    """`(what `parse` made of the file at `path`, the state of the file)`.

    Read again only when the file changed, as _load_syscall_baseline does: the published
    catalog is megabytes of JSON and every request of this tab would otherwise parse it
    anew. A broken file is remembered as broken for the same reason.

    The state is `missing`, `unreadable` with the reason, or `ok`. A broken download is
    never an artifact of nothing - that would leave every driver `unknown` and read like
    an answer.
    """
    try:
        info = os.stat(path)
    except OSError as exc:
        return None, {"state": "missing", "detail": f"{path}: {exc.strerror or exc}"}
    stamp = (info.st_mtime_ns, info.st_size)
    with _driver_artifacts_lock:
        hit = _driver_artifacts.get(path)
    if not hit or hit[0] != stamp:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                loaded = parse(handle.read(), info)
        except (OSError, ValueError, driver_catalog.CatalogError, driver_policy.PolicyError) as exc:
            loaded = exc
        hit = (stamp, loaded)
        with _driver_artifacts_lock:
            _driver_artifacts[path] = hit
    if isinstance(hit[1], Exception):
        return None, {"state": "unreadable", "detail": str(hit[1])}
    return hit[1], {"state": "ok", "detail": None}


def _driver_catalog_state():
    """The LOLDrivers catalog of this box and what there is to say about its file. The
    catalog cannot know when it was downloaded, so `fetched_at` is the file's own mtime:
    when this copy arrived here."""
    catalog, state = _driver_artifact(
        CATALOG_FILE,
        lambda text, info: driver_catalog.load_catalog(text, fetched_at=_driver_stamp(info.st_mtime)))
    state.update(path=CATALOG_FILE, source=driver_catalog.SOURCE,
                 entries=len(catalog.entries) if catalog else 0,
                 skipped=catalog.skipped if catalog else 0,
                 fetched_at=catalog.fetched_at if catalog else None)
    return catalog, state


def _driver_policy_state():
    """The deny rules of this box's policy XML, and the state of the file. `note` is what
    driver_policy says about a policy that denies nothing: an empty policy is not a clean
    machine, and nothing here may read it as one."""
    policy, state = _driver_artifact(POLICY_FILE,
                                     lambda text, info: driver_policy.parse_policy_xml(text))
    state.update(path=POLICY_FILE, version=policy.version if policy else None,
                 rules=len(policy.rules) if policy else 0,
                 counts=dict(policy.counts) if policy else {},
                 note=policy.note if policy else None)
    return policy, state


# --- the records: built, stored, listed ------------------------------------------------


def _driver_identity(record):
    """What a record is stored and addressed under: its SHA-256, and its first path where
    the bytes could not be read. The twin of driver_record._key, which groups a record the
    same way - a file is its bytes, and a missing digest is not an identity two files
    share."""
    if record.get("sha256"):
        return record["sha256"]
    paths = record.get("paths") or []
    return "path:" + (paths[0].lower() if paths else "")


def _driver_severity(record):
    """What a record is worth: the ladder of Ruling 14, read from driver_record, which keeps
    one ladder instead of two that drift apart. Nothing of the record but its catalog entry
    and blocklist state is read, so a malformed stored flag cannot change it. None where a
    stored record is of too old a shape to say - the store outlives a deploy.
    """
    return driver_record.severity(record)


def _driver_static_level(record):
    """What was measured of a record's file: `code` where the code pass is done, `imports`
    where the import pass is, `none` otherwise. A record stored before the import pass has no
    `static` key, and its empty `flags` are no measurement - the row reads `none` for it, and
    the list shows a dash where it would otherwise show a zero nobody counted."""
    static = record.get("static")
    static = static if isinstance(static, dict) else {}

    def done(name):
        state = static.get(name)
        return isinstance(state, dict) and state.get("state") == "done"
    return "code" if done("code") else "imports" if done("imports") else "none"


def _driver_row(record):
    """One record as the row the list shows: the columns of the tab (name, signer, the
    BYOVD state, how many static findings, whether it is loaded) and what names it.

    `blocklist` goes in whole, as driver_catalog returned it. Its `unknown` has three
    causes - no policy, nothing that could be compared, a file the catalog does not know -
    and only `policy_source` with an empty `basis` tells them apart; a row that collapsed
    that would show "nothing is known" as "nothing is wrong".
    """
    return {"id": _driver_identity(record), "sha256": record.get("sha256"),
            "name": record.get("name"), "paths": record.get("paths") or [],
            "source": record.get("source"), "sources": record.get("sources") or [],
            "signer": record.get("signer"),
            "signature_status": (record.get("signature") or {}).get("status"),
            "blocklist": record.get("blocklist"), "catalog": record.get("catalog"),
            "kind": record.get("kind"), "arch": record.get("arch"),
            "state": record.get("state"), "detail": record.get("detail"),
            "loaded": record.get("loaded"), "flag_count": len(record.get("flags") or []),
            "flag_severity": driver_static.flag_severity(
                [flag for flag in record.get("flags") or [] if isinstance(flag, dict)]),
            "static": _driver_static_level(record),
            "severity": _driver_severity(record), "analyzed_at": record.get("analyzed_at")}


def _driver_order(row):
    """The order of the list: the loudest finding first, then by name. A BYOVD driver is
    what the tab is for, and a severity nothing could say sorts last."""
    severity = row.get("severity")
    rank = (_DRIVER_SEVERITIES.index(severity) if severity in _DRIVER_SEVERITIES
            else len(_DRIVER_SEVERITIES))
    return rank, (row.get("name") or "").lower(), row.get("id") or ""


def _driver_rows(records):
    return sorted((_driver_row(record) for record in records), key=_driver_order)


def _driver_store(record, store):
    """One record in the store, under `driver_<sha256>`.

    A run replaces the stored record of a file whole and never merges into it.
    driver_record.merge keeps the posture of the strongest source with the later
    `analyzed_at`, so a stored record merged with a fresh one across a change of posture
    would hand one half of the finding the other half's posture - and a BYOVD verdict is
    only readable in the posture it was taken in. A record is what one file was under one
    posture at one time, and the run that found the file again knows all three. What a run
    did not find keeps its own record, with its own `analyzed_at` to say how old it is.
    """
    store.put(_DRIVER_KEY, record, sha256=_driver_identity(record))


def _driver_log_time(stamp):
    """A record's `analyzed_at` as the LOGS store spells a time: ISO-8601 UTC ending in
    `Z`. `_driver_stamp` writes the offset as `+00:00`, and the store sorts its events and
    reports the newest time of a source as text."""
    if isinstance(stamp, str) and stamp.endswith("+00:00"):
        return stamp[:-len("+00:00")] + "Z"
    return stamp


def _driver_log(record):
    """One record's findings in the LOGS store, as the source `drivers`.

    It is what makes a BYOVD verdict searchable beside the events it was found in -
    `blocklist=allowed`, `sha256=<hex>`, `severity=high` - and what puts it on the shared
    timeline. `driver_record.log_events` decides what a finding says; nothing is judged
    here.

    The store is a set of ring buffers and these findings age out of it: the durable copy
    is the record, which the tab reads. So the records are what a run must not lose - a
    store that cannot take the events costs only them, and never a record or the run.
    """
    try:
        for event in driver_record.log_events(record):
            _logs.add("drivers", _driver_log_time(event["time"]), event["message"], event["fields"])
    except Exception:
        _log_logger.debug("a driver finding could not be logged", exc_info=True)


def _driver_stored():
    """Every stored record, including those of runs before this one."""
    prefix = _DRIVER_KEY + "_"
    out = []
    for key in _driver_records.keys(prefix):
        record = _driver_records.lookup(_DRIVER_KEY, sha256=key[len(prefix):])
        if isinstance(record, dict):
            out.append(record)
    return out


# What of a stored code pass goes into `record["static"]["code"]`: the pass state, and the
# depth rizin's own analysis reached (`aaa`, or `aa` over a big file)
_DRIVER_CODE_PASS = ("state", "detail", "limits", "analyzed_at", "posture", "level")
# What ends a code pass without an answer worth keeping: rizin itself gave up on the copy
_DRIVER_RIZIN_BROKE = (rizin_sessions.RizinTimeout, rizin_sessions.RizinDied,
                       rizin_sessions.RizinTooLarge, rizin_sessions.RizinBusy,
                       rizin_sessions.SessionEnded)          # SessionSuperseded is one too


class _DriverChanged(Exception):
    """No path of a record has the bytes the record was made of any more."""


class _DriverCopyChanged(Exception):
    """rizin opened a file whose SHA-256 is not the record's."""


class _DriverRizinFailed(Exception):
    """rizin's own analysis of the copy failed: there is nothing to read the code from."""


class _DriverAnswer(Exception):
    """An answer of the analyze route that its job decided on: `status` and `body`."""

    def __init__(self, status, body):
        super().__init__(body.get("error"))
        self.status, self.body = status, body


def _driver_with_code(record):
    """`record` with its code pass joined in: `static.code` the stored pass (`not_run`
    where there is none) and `flags` the record's and the pass's, loudest first.

    The code pass is never written into a record (Entscheidung 4): it hangs on the bytes,
    under `drvcode_<sha256>`, so an inventory that replaces the record of the same bytes
    keeps it and a file whose bytes changed (another SHA-256) inherits nothing. Every read
    of a record goes through here; the stored record is not touched.
    """
    out = copy.deepcopy(record)
    sha = out.get("sha256")
    code = _driver_code.lookup(_DRIVER_CODE_KEY, sha256=sha) if sha else None
    static = out.get("static") if isinstance(out.get("static"), dict) else {}
    if isinstance(code, dict) and code.get("sha256") == sha:
        static["code"] = {key: copy.deepcopy(code.get(key)) for key in _DRIVER_CODE_PASS}
        flags = [flag for flag in (out.get("flags") or []) + (code.get("flags") or [])
                 if isinstance(flag, dict)]
        out["flags"] = driver_static.sorted_flags(copy.deepcopy(flags))
    else:
        static["code"] = copy.deepcopy(driver_record.NOT_RUN)
    out["static"] = static
    return out


def _driver_rizin():
    """The rizin sessions of the code pass: its own manager, one session at a time.

    Never `_get_rizin()`: that one holds the user's sessions, evicts the oldest past three,
    and a second "tab" of the same file would move the user's session away. This one is
    created on first use with the `RIZIN_EXE` of that moment (a new one where it changed),
    reaped on every use and shut down at exit.
    """
    global _driver_rizin_manager
    exe = rizin_sessions.RIZIN_EXE
    retired = None
    with _driver_rizin_lock:
        manager = _driver_rizin_manager
        if manager is not None and manager.exe != exe:
            retired, manager = manager, None
        if manager is None:
            manager = rizin_sessions.RizinSessions(exe=exe, max_sessions=1,
                                                   projects_dir=DRIVER_RIZIN_PROJECTS)
            atexit.register(manager.shutdown)
            _driver_rizin_manager = manager
    if retired is not None:
        retired.shutdown()
    manager.reap()
    return manager


def _driver_rizin_missing():
    """The rizin the code pass would start, where it is not there; None where it is."""
    exe = rizin_sessions.RIZIN_EXE
    return None if os.path.isfile(exe) or shutil.which(exe) else exe


def _driver_file_sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class _DriverTooLarge(OSError):
    """A file larger than DRIVER_READ_MAX: not read."""


def _driver_read_local(path):
    """The bytes of a file this process may read, refused over DRIVER_READ_MAX."""
    if os.stat(path).st_size > DRIVER_READ_MAX:
        raise _DriverTooLarge("larger than the %d bytes a driver is read up to" % DRIVER_READ_MAX)
    with open(path, "rb") as fh:
        return fh.read(DRIVER_READ_MAX)


def _driver_rizin_copy(path, sha256, read=None):
    """The path of a copy of the driver at `path` in RIZIN_UPLOAD_DIR, which rizin may open:
    `<sha256[:16]>_<stem>.sys`. Rizin never opens the original, and `_readable_roots()`
    is not widened for it (Entscheidung 7).

    A copy that is there and hashes to `sha256` is answered as it is; otherwise the bytes
    are read (`read`, a plain read by default), held against `sha256` - `_DriverChanged`
    where they differ - and written as `_rizin_export` writes: a temporary file in the
    folder, hashed again, then `os.replace`. Nobody owns the copy, so the upload pruning
    may take it; the next call simply makes it again.
    """
    stem = secure_filename(os.path.splitext(ntpath.basename(path))[0]) or "driver"
    dest = os.path.join(RIZIN_UPLOAD_DIR, f"{sha256[:16]}_{stem[:80]}.sys")
    if os.path.isfile(dest) and _driver_file_sha256(dest) == sha256:
        return dest
    data = (read or _driver_read_local)(path)
    if hashlib.sha256(data).hexdigest() != sha256:
        raise _DriverChanged(DRIVER_CHANGED)
    os.makedirs(RIZIN_UPLOAD_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=RIZIN_UPLOAD_DIR, prefix=".driver-")
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
        if _driver_file_sha256(tmp) != sha256:
            raise OSError("the copy written to %s does not hash to the record" % RIZIN_UPLOAD_DIR)
        os.replace(tmp, dest)
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass
    _rizin_prune_uploads(keep=(dest, path))
    return dest


def _driver_reread(record):
    """`(path, bytes)` of the first path of `record` whose bytes still have its SHA-256,
    `(None, None)` where none has. Read through the inventory's own reader and its path
    guard (`_DriverSources.read_file` -> `_driver_openable`): a record's paths came out of
    a registry a detonated sample can write. Raises OSError where this is not Windows."""
    reader = _DriverSources(_win32_system_reader())
    for path in record.get("paths") or []:
        try:
            data = reader.read_file(path)
        except OSError:
            continue
        if hashlib.sha256(data).hexdigest() == record.get("sha256"):
            return path, data
    return None, None


def _driver_image(data):
    """What `driver_code.analyze` is told about the image: ImageBase, SizeOfImage and the
    entry point as a virtual address."""
    import pefile
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except Exception as exc:              # pefile raises more than PEFormatError over a hostile file
        raise _DriverAnswer(422, {"error": f"not a PE image this can read, so it has no code to read: "
                                           f"{type(exc).__name__}: {exc}"})
    try:
        header = getattr(pe, "OPTIONAL_HEADER", None)
        base = getattr(header, "ImageBase", None)
        if not isinstance(base, int) or not base:
            raise _DriverAnswer(422, {"error": "a PE image without an ImageBase, so it has no code to read"})
        return {"image_base": base, "size_of_image": header.SizeOfImage,
                "entry": base + header.AddressOfEntryPoint}
    finally:
        pe.close()


def _driver_uploaded(path, data):
    """The record of a file someone handed the analyze route: one row, `uploaded`, built,
    stored and logged as an inventory stores and logs its own."""
    analyzed_at = _driver_stamp()
    catalog, _ = _driver_catalog_state()
    policy, _ = _driver_policy_state()
    read = lambda _path: data                                  # noqa: E731 - read once already
    verify, _ = _driver_verifier([path], read=read)
    found = [driver_inventory.Found(path, "uploaded", None, None, None, "ok", None)]
    record = driver_record.build(found, read=read, verify=verify, catalog=catalog, policy=policy,
                                 posture=_posture(), now=analyzed_at)[0]
    _driver_store(record, _driver_records)
    _driver_log(record)
    return record


def _driver_code_pass(record, copy_path, image):
    """The code pass over the copy at `copy_path` in a session of the private manager: wait
    for rizin's own analysis, ask what `driver_code.analyze` asks, and close the session
    whatever happened. The pass as it is stored."""
    manager = _driver_rizin()
    described = manager.open(copy_path, DRIVER_RIZIN_TAB)
    sid = described["session"]
    try:
        if (described.get("file") or {}).get("sha256") != record["sha256"]:
            raise _DriverCopyChanged(DRIVER_COPY_CHANGED)
        session = manager.get(sid)
        # rizin's own limit stops the analysis; this is the bound should it not
        limit = (getattr(manager, "analysis_limit", None) or 0) + DRIVER_ANALYSIS_GRACE
        deadline = time.monotonic() + limit
        while session.analysis["state"] == "running":
            if getattr(session, "closed", False):
                raise _DriverRizinFailed("the session ended while rizin was still analysing the copy")
            if time.monotonic() > deadline:
                raise _DriverRizinFailed(f"rizin's analysis of the copy did not end in {limit:g} s")
            time.sleep(DRIVER_ANALYSIS_POLL)
        analysis = session.analysis
        if analysis.get("state") == "failed":
            raise _DriverRizinFailed(analysis.get("note") or "rizin's analysis of the copy failed")
        broke = []

        def ask(cmd):
            try:
                return session.json(cmd, wait=DRIVER_RIZIN_WAIT)
            except _DRIVER_RIZIN_BROKE as exc:
                broke.append(exc)
                raise

        result = driver_code.analyze(ask, arch=record.get("arch"), kind=record.get("kind"), **image)
        if broke:
            raise broke[0]
    finally:
        try:
            manager.close(sid)
        except Exception:
            _log_logger.debug("the code pass's rizin session did not close", exc_info=True)
    limits = list(result.get("limits") or [])
    if analysis.get("state") == "stopped" and analysis.get("note"):
        limits.append(analysis["note"])
    return dict(result, limits=limits, sha256=record["sha256"], analyzed_at=_driver_stamp(),
                posture=_posture(), level=analysis.get("level"))


def _driver_code_store(record, result):
    """Keep `result` under `drvcode_<sha256>` and put its findings into LOGS. A pass that
    failed never replaces one that is done, and a pass that found what the stored one found
    is not logged again: the LOGS ring is shared with the driver loads Sysmon reports."""
    sha = record["sha256"]
    previous = _driver_code.lookup(_DRIVER_CODE_KEY, sha256=sha)
    if result.get("state") == "failed" and isinstance(previous, dict) and previous.get("state") == "done":
        return
    _driver_code.put(_DRIVER_CODE_KEY, result, sha256=sha)
    if isinstance(previous, dict) and previous.get("flags") == result.get("flags"):
        return
    try:
        for event in driver_record.flag_events(record, result.get("flags") or [],
                                               _driver_log_time(result["analyzed_at"])):
            _logs.add("drivers", event["time"], event["message"], event["fields"])
    except Exception:
        _log_logger.debug("a code finding could not be logged", exc_info=True)


def _driver_analyze_job(prepare):
    """One code pass, on a thread of its own: the record and the bytes (`prepare()`), the
    copy, the session, the store. The record the answer is made of."""
    record, path, data = prepare()
    image = _driver_image(data)
    copy_path = _driver_rizin_copy(path, record["sha256"], read=lambda _path: data)
    _driver_code_store(record, _driver_code_pass(record, copy_path, image))
    return record


def _driver_analyze_claim(sha):
    """Take the box for the code pass of `sha`; the SHA-256 of the running one where it is taken."""
    global _driver_analyzing, _driver_last_analysis
    with _driver_analyze_lock:
        if _driver_analyzing is not None:
            return _driver_analyzing
        _driver_analyzing = sha
        _driver_last_analysis = {"sha256": sha, "state": "running", "detail": None,
                                 "started_at": _driver_stamp(), "finished_at": None}
    return None


def _driver_analyze_release(error=None):
    """The box is free again, and the last analysis says how its pass ended."""
    global _driver_analyzing, _driver_last_analysis
    with _driver_analyze_lock:
        _driver_analyzing = None
        if _driver_last_analysis is not None:
            _driver_last_analysis = dict(
                _driver_last_analysis, state="failed" if error is not None else "done",
                detail=None if error is None else f"{type(error).__name__}: {error}",
                finished_at=_driver_stamp())


def _driver_analysis_state():
    with _driver_analyze_lock:
        return copy.deepcopy(_driver_last_analysis)


def _driver_analyze_error(exc):
    """The HTTP answer for what ended a code pass."""
    if isinstance(exc, _DriverAnswer):
        return jsonify(exc.body), exc.status
    if isinstance(exc, _DriverChanged):
        return jsonify({"error": DRIVER_CHANGED}), 409
    if isinstance(exc, _DriverCopyChanged):
        return jsonify({"error": DRIVER_COPY_CHANGED}), 409
    if isinstance(exc, _DriverRizinFailed):
        return jsonify({"error": f"rizin's analysis of the copy failed: {exc}"}), 502
    if isinstance(exc, (*_DRIVER_RIZIN_BROKE, rizin_sessions.RizinBusy, rizin_sessions.RizinRefused,
                        rizin_sessions.SessionMoved, rizin_sessions.SessionEnded)):
        return jsonify({"error": f"{type(exc).__name__}: {exc}"}), 502
    if isinstance(exc, OSError):
        return jsonify({"error": f"a file could not be read or written: {exc}"}), 500
    return jsonify({"error": f"the code pass failed: {type(exc).__name__}: {exc}"}), 500


def _driver_counters(rows):
    """What a run found, in the numbers the history entry and the tab count."""
    states = [(row.get("blocklist") or {}).get("state") for row in rows]
    return {"known_vulnerable": len([row for row in rows if row.get("catalog")]),
            "blocked": states.count("blocked"), "allowed": states.count("allowed"),
            "unknown": states.count("unknown"),
            "flag_count": sum(row["flag_count"] for row in rows)}


def _driver_run(state, **what):
    """What a run says about itself: `state` (`running`, `done`, `failed`) and every field
    a finished run reports - None where it has not been read yet. One shape for all three
    states, so nothing has to guess whether a missing key means "nothing came up short" or
    "not known yet"."""
    run = {key: None for key in _DRIVER_RUN_FIELDS}
    run.update(state=state, **what)
    return run


def _driver_run_publish(run):
    """The run state the next request will read. Written by the thread, because the thread
    is what knows: a request that gave up after DRIVER_INVENTORY_TIMEOUT has stopped
    listening, and its per-source report would otherwise be thrown away on exactly the
    path that was designed to survive (review Important 1)."""
    global _driver_last_run
    with _driver_run_lock:
        _driver_last_run = run


def _driver_run_state():
    """What the last run of this process said, None where none has run. In this process
    only: a restart keeps the records, which carry their own `analyzed_at`, and not the
    report of the run that built them."""
    with _driver_run_lock:
        return copy.deepcopy(_driver_last_run)


class _DriverDeadline(Exception):
    """A run past DRIVER_INVENTORY_DEADLINE, raised by the check before its next phase or
    file. Its message is the run's `detail`: the phase it stood in and how far it was."""


class _DriverProgress:
    """Where one run stands, and the check that ends it at its deadline.

    `enter` starts a phase of `total` rows; the instance itself is the `check` that
    driver_inventory.collect and driver_record.build call before every row. Both look at
    the deadline, which is measured from `started` - cooperatively, so a run is stopped at
    its next check and not inside a read. A phase entered with `deadline=False` is not
    stopped at all: the store, where stopping would throw away what was built. A phase
    change is published at once, the rows of a phase every DRIVER_PROGRESS_EVERY files.
    """

    def __init__(self, started, publish):
        self.started, self.publish = started, publish
        self.phase, self.done, self.total, self._next = None, 0, 0, 0
        self.bound = True

    def enter(self, phase, total, *, deadline=True):
        self.phase, self.done, self.total, self._next = phase, 0, total, 0
        self.bound = deadline
        self._deadline()
        self.publish(phase=self.phase, progress=self.progress())

    def __call__(self):
        self.done, self._next = self._next, self._next + 1
        self._deadline()
        if self.done and self.done % DRIVER_PROGRESS_EVERY == 0:
            self.publish(phase=self.phase, progress=self.progress())

    def progress(self):
        return None if self.phase is None else {"done": self.done, "total": self.total}

    def _deadline(self):
        if self.bound and time.monotonic() - self.started > DRIVER_INVENTORY_DEADLINE:
            raise _DriverDeadline(
                f"the run was past its deadline of {DRIVER_INVENTORY_DEADLINE:g} s at its "
                f"next check, in phase {self.phase} after {self.done} of {self.total}")


class _DriverEnumerated(driver_inventory.SystemReader):
    """The three sources of one run as they answered in its `enumerate` phase, so that the
    `read` phase knows how many files it has before it reads the first. Reading and
    stat'ing go to the run's `_DriverSources` as before."""

    def __init__(self, sources, listed):
        self._sources, self._listed = sources, listed

    def kernel_modules(self):
        return self._listed["kernel_modules"]

    def kernel_services(self):
        return self._listed["kernel_services"]

    def driver_files(self):
        return self._listed["driver_files"]

    def read_file(self, path):
        return self._sources.read_file(path)

    def stat(self, path):
        return self._sources.stat(path)


def _driver_inventory_job(reader, store):
    """One inventory run, on a thread of its own: the rows of the three sources, read,
    hashed, identified, verified and matched into records, and the records stored.

    Nothing is decided here - every step of it belongs to one of the four modules. Two
    things are published as they happen, because the request may already be gone: the
    records are stored before the answer is returned, so that a request which gave up does
    not throw the work away, and the run's own state (what each source answered above all)
    is published at its start, at every phase and every DRIVER_PROGRESS_EVERY files of
    one, and at its end. A run past DRIVER_INVENTORY_DEADLINE fails at its next check -
    before a phase or a file, never inside a read and never in the store - with where it
    stood, and the box is free again.
    """
    started, analyzed_at = time.monotonic(), _driver_stamp()
    sources = _DriverSources(reader)
    signatures = None
    progress = _DriverProgress(started, lambda **where: _driver_run_publish(_driver_run(
        "running", analyzed_at=analyzed_at, sources=sources.report, signatures=signatures,
        **where)))
    try:
        progress.enter("enumerate", len(DRIVER_ENUMERATIONS))
        catalog, catalog_state = _driver_catalog_state()
        policy, policy_state = _driver_policy_state()
        posture = _posture()
        listed = {}
        for source in DRIVER_ENUMERATIONS:
            progress()
            listed[source] = getattr(sources, source)()
        enumerated = _DriverEnumerated(sources, listed)
        progress.enter("read", len({claim["path"].lower()
                                    for claim in driver_inventory._claims(enumerated, (), ())}))
        found = driver_inventory.collect(enumerated, check=progress)
        ok = [row.path for row in found if row.state == "ok"]
        progress.enter("verify", len(ok))
        verify, signatures = _driver_verifier(ok, read=sources.read_file)
        progress.enter("build", len(found))
        records = driver_record.build(found, read=sources.read_file, verify=verify,
                                      catalog=catalog, policy=policy, posture=posture,
                                      now=analyzed_at, check=progress)
        progress.enter("store", len(records), deadline=False)
        for record in records:
            progress()
            _driver_store(record, store)
            _driver_log(record)
        rows = _driver_rows([_driver_with_code(record) for record in records])
    except BaseException as exc:
        _driver_run_publish(_driver_run(
            "failed", analyzed_at=analyzed_at, sources=sources.report, signatures=signatures,
            took=round(time.monotonic() - started, 2),
            detail=str(exc) if isinstance(exc, _DriverDeadline) else f"{type(exc).__name__}: {exc}",
            phase=progress.phase, progress=progress.progress()))
        raise
    answer = {"ok": True, "count": len(rows), "drivers": rows, "found": len(found),
              "sources": sources.report, "signatures": signatures,
              "catalog": catalog_state, "policy": policy_state,
              "posture": posture, "analyzed_at": analyzed_at,
              "took": round(time.monotonic() - started, 2), **_driver_counters(rows)}
    _driver_run_publish(_driver_run(
        "done", phase="done", progress={"done": len(records), "total": len(records)},
        **{key: value for key, value in answer.items() if key in _DRIVER_RUN_FIELDS}))
    return answer


def _driver_summary(answer):
    """What the history keeps of a run: its numbers and the state everything was read in,
    never the records. One run of this box carries some 400 of them, and they are in the
    store - the syscall stage keeps its own history entry the same way."""
    return dict({key: value for key, value in answer.items() if key != "drivers"},
                tool="drivers")


def _driver_run_name(count):
    return "%d driver%s" % (count, "" if count == 1 else "s")


def _driver_inventory_wait(seconds):
    """Wait for a run that is going on to end; True when none is.

    The thread outlives a request that gave up on it - its records are still stored - so
    whoever has to know that the box is quiet again waits here, as _net_jobs_wait is
    waited for.
    """
    deadline = time.monotonic() + seconds
    while _driver_inventory_running and time.monotonic() < deadline:
        time.sleep(0.02)
    return not _driver_inventory_running


def _driver_inventory_release():
    """The box is free for the next run. Only the thread that took it releases it: a
    request that gave up does not, because the run goes on."""
    global _driver_inventory_running
    with _driver_inventory_lock:
        _driver_inventory_running = False


@app.route("/api/posture")
def api_posture():
    """The posture of the box: Secure Boot, HVCI, the vulnerable driver blocklist, test
    signing, kernel debugging, MakeMePPL.

    The state as it is, not as it was meant to be, and every field is in the answer:
    True, False, or None with the reason in `detail` - a field nothing could read is a
    named state and not a missing key. Every finding of this tab is only readable in the
    posture it was taken in, which is why each record carries its own copy.

    The answer also says which stance the box stands in (`stance`) and which switches put
    it there: `visible` (a sample sees the difference), `capable` (only the box can load
    more), `unread` (nothing could read them).
    """
    posture = _posture()
    answer = posture | driver_posture.stance(posture)
    # how PPL would be granted on this box: on arm64 through kd, so "MakeMePPL not loaded" says nothing about PPL
    try:
        answer["ppl"] = _ppl_grant_route()
    except Exception as exc:
        answer["ppl"] = {"via": None, "ready": False, "reason": f"the grant's way could not be read: {exc}"}
    return jsonify(answer)


# --- switching the posture: the button of the DASHBOARD -----------------------------------------------------------
# The posture changes by a press on the DASHBOARD after its one warning was accepted, and never while a detonation is
# under way: the route runs set-workbench-mode.ps1 -On|-Off -Reboot in the guest (the web UI's task runs as SYSTEM)
# and nothing else. Secure Boot and the TPM stay the host's step, and no MCP tool reaches the route.
POSTURE_MODE_SCRIPT = r"C:\tdc\scripts\set-workbench-mode.ps1"
POSTURE_MODE_TIMEOUT = 120          # the script writes three boot options and a registry value, then restarts
_WEBUI_INSTANCE = uuid.uuid4().hex  # a restarted web UI is another instance: the dashboard waits for one
_posture_switching = None           # {"mode", "at"} once the script ran and the box restarts
_posture_switch_lock = threading.Lock()
_POSTURE_MODE_FLAGS = {"on": "-On", "off": "-Off"}


def _posture_mode_unavailable():
    """Why this box cannot run the script, or None."""
    if os.name != "nt":
        return "the posture is switched in the Windows guest only"
    if not os.path.isfile(POSTURE_MODE_SCRIPT):
        return f"{POSTURE_MODE_SCRIPT} is not on this box (make deploy puts it there)"
    return None


def _posture_mode_busy():
    """Why the posture cannot be switched now, or None: the restart would cut off a detonation under way."""
    said = "The posture cannot be switched while %s: the restart would end it. Wait for it to end, or end it."
    if _submits_running():
        return said % "a submission runs"
    pending = _net_submission
    if isinstance(pending, dict) and pending.get("phase") == "pending":
        return said % "an isolated submission runs"
    if _net_session_under_way():
        return said % "a network session runs"
    if _ppl_session is not None:
        return said % "an INSIDE session (PPL) is open"
    return None


def _posture_mode_run(mode):
    """(exit code, output) of set-workbench-mode.ps1 -On|-Off -Reboot. On success it has asked Windows to restart."""
    done = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                           "-File", POSTURE_MODE_SCRIPT, _POSTURE_MODE_FLAGS[mode], "-Reboot"],
                          capture_output=True, text=True, encoding="utf-8", errors="replace",
                          timeout=POSTURE_MODE_TIMEOUT)
    return done.returncode, (done.stdout or "") + (done.stderr or "")


def _posture_mode_answer():
    posture = _posture()
    target = driver_posture.mode_target(posture)
    with _posture_switch_lock:
        switching = dict(_posture_switching) if _posture_switching else None
    return driver_posture.mode_plan(posture, target) | {
        "target": target, "busy": _posture_mode_busy(), "switching": switching,
        "unavailable": _posture_mode_unavailable(), "instance": _WEBUI_INSTANCE}


@app.route("/api/posture/mode")
def api_posture_mode():
    """Where the button of the DASHBOARD goes (`target`: "off" out of the workbench stance, else "on"), what it
    changes (`changes`, `after`), and why it cannot be pressed now (`refused`, `busy`, `switching`, `unavailable`).
    `instance` names this run of the web UI: after a restart another one answers."""
    return jsonify(_posture_mode_answer())


@app.route("/api/posture/mode", methods=["POST"])
def api_posture_mode_switch():
    """Switch the posture: `{"mode": "on"|"off", "accepted": true}` runs set-workbench-mode.ps1 -On|-Off -Reboot
    and answers 202 before the box restarts. 400 without a mode or without the accepted warning, 403 for the MCP
    server, 409 while a submission, a network session or an INSIDE session runs, while the box already restarts,
    and for -On while Secure Boot is on or unread; 501 where the script cannot run, 500 when it failed."""
    global _posture_switching
    if request.headers.get("X-TDC-Client") == "mcp":
        return jsonify({"error": "the posture is switched on the DASHBOARD of the web UI, never by an MCP tool"}), 403
    data = request.get_json(silent=True)
    mode = data.get("mode") if isinstance(data, dict) else None
    if mode not in _POSTURE_MODE_FLAGS:
        return jsonify({"error": "mode is 'on' (the workbench posture) or 'off'"}), 400
    if data.get("accepted") is not True:
        return jsonify({"error": "the warning was not accepted: send accepted true once it was read"}), 400
    with _posture_switch_lock:
        if _posture_switching is not None:
            return jsonify({"error": "the box is already restarting into the switched posture",
                            "switching": dict(_posture_switching)}), 409
        unavailable = _posture_mode_unavailable()
        if unavailable:
            return jsonify({"error": unavailable}), 501
        busy = _posture_mode_busy()
        if busy:
            return jsonify({"error": busy, "busy": True}), 409
        plan = driver_posture.mode_plan(_posture(), mode)
        if plan["refused"]:
            return jsonify({"error": plan["refused"], "refused": True}), 409
        _posture_switching = {"mode": mode, "at": _driver_stamp()}
    flag = _POSTURE_MODE_FLAGS[mode]
    try:
        code, output = _posture_mode_run(mode)
    except Exception as exc:        # noqa: BLE001 - a run that could not be made is said, and nothing restarts
        code, output = None, f"{type(exc).__name__}: {exc}"
    if code != 0:
        with _posture_switch_lock:
            _posture_switching = None
        return jsonify({"error": f"set-workbench-mode.ps1 {flag} -Reboot failed (exit {code}); the box does not "
                                 "restart, and what the output names as changed stays changed",
                        "output": output}), 500
    try:
        _logs.add("drivers", _log_now(), f"posture switch: set-workbench-mode.ps1 {flag} -Reboot ran, the box restarts",
                  {"finding": "posture_switched", "mode": mode, "after": plan["after"],
                   "changes": ", ".join(c["switch"] for c in plan["changes"])})
    except Exception:               # an event that cannot be stored must not hide the restart under way
        _log_logger.debug("a posture switch could not be logged", exc_info=True)
    return jsonify({"restarting": True, "mode": mode, "after": plan["after"], "output": output}), 202


@app.route("/api/drivers")
def api_drivers():
    """The driver records this box has, the loudest first, and what the last run said.

    Every record the store holds, from this run and from the ones before it - each with
    its own `analyzed_at` and the posture it was taken in. `run` is the provenance of the
    last run of this process (`state` `running`, `done` or `failed`, with `sources`,
    `analyzed_at`, the counters and the state the catalog and the policy were read in), or
    null where none has run; `analysis` is the same for the last code pass
    (`sha256`, `state` running/done/failed, `detail`, `started_at`, `finished_at`). A run that overran its request still publishes it from its
    thread, so a client that polls after a 504 can see which source came up short instead
    of reading a short inventory as a complete one.

    Filters: `source` (one of driver_inventory.SOURCES, held against every source of a
    record, not only the one it is shown under) and `blocklist` (blocked, allowed,
    unknown).
    """
    source = (request.args.get("source") or "").strip()
    state = (request.args.get("blocklist") or "").strip()
    if source and source not in driver_inventory.SOURCES:
        return jsonify({"error": "source must be one of " + ", ".join(driver_inventory.SOURCES)}), 400
    if state and state not in DRIVER_BLOCKLIST_STATES:
        return jsonify({"error": "blocklist must be one of " + ", ".join(DRIVER_BLOCKLIST_STATES)}), 400
    rows = _driver_rows([_driver_with_code(record) for record in _driver_stored()])
    if source:
        rows = [row for row in rows if source in row["sources"]]
    if state:
        rows = [row for row in rows if (row.get("blocklist") or {}).get("state") == state]
    return jsonify({"drivers": rows, "count": len(rows), "run": _driver_run_state(),
                    "analysis": _driver_analysis_state()})


@app.route("/api/drivers/catalog")
def api_drivers_catalog():
    """What this box has to recognise a driver with: the LOLDrivers catalog and the deny
    rules of the policy, each with the state of its file.

    `missing` and `unreadable` are states, not an empty catalog: without either file every
    driver is `unknown`, and that must not read like an answer.
    """
    _, catalog = _driver_catalog_state()
    _, policy = _driver_policy_state()
    return jsonify({"catalog": catalog, "policy": policy, "directory": LOLDRIVERS_DIR})


@app.route("/api/drivers/inventory", methods=["POST"])
def api_drivers_inventory():
    """Build the inventory anew: the loaded kernel modules, the driver services and the
    `.sys` files of System32\\drivers, matched against the catalog and the deny rules.

    The run is on a thread of its own and the request gives up after
    DRIVER_INVENTORY_TIMEOUT with a 504; the run itself goes on and stores what it built,
    until DRIVER_INVENTORY_DEADLINE, past which it fails at its next check and frees the
    box.
    A source that could not be enumerated is named in `sources` and costs only itself. A
    second run while one is going on is a 409, and a box that is not Windows a 501.
    """
    global _driver_inventory_running
    with _driver_inventory_lock:
        if _driver_inventory_running:
            return jsonify({"error": "an inventory run is already going on"}), 409
        _driver_inventory_running = True
    released = False
    try:
        try:
            reader = _win32_system_reader()
        except OSError as exc:
            return jsonify({"error": str(exc)}), 501
        box, store = {}, _driver_records

        def job():
            global _driver_inventory_running
            try:
                box["answer"] = _driver_inventory_job(reader, store)
            except Exception as exc:
                box["error"] = exc
            finally:
                _driver_inventory_release()

        # From here the thread owns the release: a request that gives up does not, because
        # the run goes on. Anything that goes wrong before it starts releases here - in a
        # `finally`, because an exception no `except` of this route names would otherwise
        # leave the box busy and answer every later POST with a 409 until a restart.
        thread = threading.Thread(target=job, name="driver-inventory", daemon=True)
        thread.start()
        released = True
    finally:
        if not released:
            _driver_inventory_release()
    thread.join(DRIVER_INVENTORY_TIMEOUT + DRIVER_INVENTORY_GRACE)
    error = box.get("error")
    if error is not None:
        message = f"the driver inventory failed: {type(error).__name__}: {error}"
        run = _driver_run_state()
        _record_scan("Drivers", "inventory", {"tool": "drivers", "error": message, "run": run},
                     status="error")
        return jsonify({"error": message, "run": run}), 500
    answer = box.get("answer")
    if answer is None:
        message = f"the driver inventory timed out ({DRIVER_INVENTORY_TIMEOUT}s)"
        # The run goes on, and what it found is reachable afterwards: the records in the
        # store, and what each source answered in the `run` of GET /api/drivers. The
        # history entry keeps the run as it stood when the request gave up, so a timeout
        # in the shared timeline is not a measurement without provenance either.
        run = _driver_run_state()
        _record_scan("Drivers", "inventory", {"tool": "drivers", "error": message, "run": run},
                     status="timeout")
        return jsonify({"error": message, "run": run}), 504
    # one history entry per run and not one per record: a run is one measurement of this
    # box, and 400 entries would bury the shared timeline
    answer["scan_id"] = _record_scan("Drivers", _driver_run_name(answer["count"]),
                                     _driver_summary(answer))
    return jsonify(answer)


@app.route("/api/drivers/<sha256>")
def api_driver(sha256):
    """One record whole, by the SHA-256 that names it: the dossier of the tab.

    A record whose bytes could not be read has no digest and is reachable only in the
    list - a missing digest is not an identity, and the record says all it knows (its
    path and why the bytes were not there) in the row already.
    """
    digest = (sha256 or "").strip().lower()
    if not _SHA256_RE.fullmatch(digest):
        return jsonify({"error": "a driver record is addressed by its SHA-256 "
                                 "(64 hexadecimal characters)"}), 400
    record = _driver_records.lookup(_DRIVER_KEY, sha256=digest)
    if not isinstance(record, dict):
        return jsonify({"error": f"no driver record for {digest}"}), 404
    analysis = _driver_analysis_state()
    return jsonify({"driver": _driver_with_code(record),
                    "analysis": analysis if analysis and analysis.get("sha256") == digest else None})


def _driver_digest(value):
    """`(digest, None)` for a SHA-256 as a record is addressed by, else `(None, answer)`."""
    digest = (value or "").strip().lower() if isinstance(value, str) else ""
    if not _SHA256_RE.fullmatch(digest):
        return None, (jsonify({"error": "a driver record is addressed by its SHA-256 "
                                        "(64 hexadecimal characters)"}), 400)
    return digest, None


@app.route("/api/drivers/analyze", methods=["POST"])
def api_drivers_analyze():
    """The code pass of one driver: DriverEntry, its IOCTL handler and the codes it answers,
    read by rizin from a copy in RIZIN_UPLOAD_DIR, in a session of this pass's own.

    Body `{"sha256": hex}` for a stored record - its bytes are read again from the first of
    its paths that still has them, through the inventory's path guard, and `409` where none
    has - or `{"path": str}` for a file inside the readable roots (`403` outside), which
    becomes a record of its own with `source: "uploaded"`. The pass is kept beside the
    record (`drvcode_<sha256>`) and joined into it on every read; it never replaces a pass
    that is done with one that failed.

    One pass at a time: a second is `409 {"busy": true, "sha256": <the running one>}`. The
    pass runs on a thread of its own and the request gives up after DRIVER_ANALYZE_TIMEOUT
    with `504 {"running": true}`; the thread still stores what it read. `503` where rizin is
    not installed, `502` where rizin's analysis failed or rizin itself gave up (named). How
    the last pass ended - after a 504 too - is the `analysis` of GET /api/drivers.

    A `path` whose bytes already have a record keeps that record as it is; only bytes that
    have none become an `uploaded` one, and only when they are a PE the pass can read (422).
    """
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or ("sha256" in body) == ("path" in body):
        return jsonify({"error": 'the body is {"sha256": <hex>} or {"path": <file>}'}), 400
    if "sha256" in body:
        sha, error = _driver_digest(body["sha256"])
        if error:
            return error
        record = _driver_records.lookup(_DRIVER_KEY, sha256=sha)
        if not isinstance(record, dict):
            return jsonify({"error": f"no driver record for {sha}"}), 404

        def prepare():
            try:
                path, data = _driver_reread(record)
            except OSError as exc:
                raise _DriverAnswer(501, {"error": str(exc)})
            if path is None:
                raise _DriverChanged(DRIVER_CHANGED)
            return record, path, data
    else:
        real = _readable_path(body["path"])
        if real is None:
            return jsonify({"error": "path is outside the readable folders"}), 403
        try:
            data = _driver_read_local(real)
        except _DriverTooLarge as exc:
            return jsonify({"error": f"the file is not read: {exc}", "limit": DRIVER_READ_MAX}), 413
        except OSError as exc:
            return jsonify({"error": f"the file could not be read: {exc}"}), 404
        sha = hashlib.sha256(data).hexdigest()
        try:
            _driver_image(data)          # a file the code pass cannot read becomes no record
        except _DriverAnswer as exc:
            return jsonify(exc.body), exc.status

        def prepare():
            # bytes that already have a record keep it - its sources, its loaded image - and
            # only bytes nobody has seen become a record of their own
            stored = _driver_records.lookup(_DRIVER_KEY, sha256=sha)
            if isinstance(stored, dict):
                return stored, real, data
            return _driver_uploaded(real, data), real, data
    missing = _driver_rizin_missing()
    if missing:
        return jsonify({"error": f"rizin is not installed at {missing}", "path": missing}), 503
    running = _driver_analyze_claim(sha)
    if running is not None:
        return jsonify({"busy": True, "sha256": running}), 409
    box = {}
    released = False
    try:
        def job():
            error = None
            try:
                box["record"] = _driver_analyze_job(prepare)
            except Exception as exc:
                error = box["error"] = exc
                _log_logger.warning("the code pass of driver %s failed: %s: %s",
                                    sha, type(exc).__name__, exc)
            finally:
                _driver_analyze_release(error)

        # From here the thread owns the release, as the inventory's does.
        thread = threading.Thread(target=job, name="driver-code-pass", daemon=True)
        thread.start()
        released = True
    finally:
        if not released:
            _driver_analyze_release(RuntimeError("the code pass could not be started"))
    thread.join(DRIVER_ANALYZE_TIMEOUT)
    if "error" in box:
        return _driver_analyze_error(box["error"])
    if "record" not in box:
        return jsonify({"running": True}), 504
    driver = _driver_with_code(box["record"])
    return jsonify({"ok": True, "driver": driver, "row": _driver_row(driver)})


@app.route("/api/drivers/<sha256>/rizin-copy", methods=["POST"])
def api_driver_rizin_copy(sha256):
    """A copy of a driver in RIZIN_UPLOAD_DIR, which the RIZIN tab may open: `{"path"}`.

    The bytes are read again as the analyze route reads them and the copy is held against
    the record's SHA-256: `409` where no path of the record still has them.
    """
    digest, error = _driver_digest(sha256)
    if error:
        return error
    record = _driver_records.lookup(_DRIVER_KEY, sha256=digest)
    if not isinstance(record, dict):
        return jsonify({"error": f"no driver record for {digest}"}), 404
    try:
        path, data = _driver_reread(record)
        if path is None:
            raise _DriverChanged(DRIVER_CHANGED)
        return jsonify({"path": _driver_rizin_copy(path, digest, read=lambda _path: data)})
    except _DriverChanged:
        return jsonify({"error": DRIVER_CHANGED}), 409
    except OSError as exc:
        return jsonify({"error": str(exc)}), 501 if str(exc) == DRIVER_WINDOWS_ONLY else 500


# --- EDR HUNTING ---
# The tab says what an EDR is on this box: its processes with their protection, its drivers,
# services and minifilter, each found by a name the definition lists and then held against
# the signers the definition names. edr_agents decides every part and every verdict and
# edr_system reads the box; what is here is the store of the user's own agents, the path of
# a service's ImagePath, the signature cache and the routes.
#
# Every ImagePath comes out of a registry a detonated sample can write. A path is stat'ed or
# handed to the Authenticode batch only where `_driver_local` lets it: a share would be an
# SMB reach-out from inside the chamber. Such a part keeps its path - it is a finding - and
# its signature says why it was not checked.

EDR_RESULTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "edr_results")
EDR_AGENTS_FILE = os.path.join(EDR_RESULTS_DIR, "agents.json")
EDR_SIGNATURE_CACHE_MAX = 4096      # answers kept before the cache starts over
EDR_BUILTIN_REFUSED = "the built-in agent cannot be replaced"
EDR_BAD_ID = "an agent id is 1 to 40 characters of a-z, 0-9 and -"
EDR_FILE_GONE = "there is no file at this path, so its signature was not checked"
_EDR_ID_RE = re.compile(r"[a-z0-9-]{1,40}")
_EDR_QUOTED_RE = re.compile(r'^"([^"]*)"')
_EDR_IMAGE_RE = re.compile(r"^(.*?\.(?:exe|sys))(?=\s|$)", re.I)
_EDR_VAR_RE = re.compile(r"%([^%\\/]+)%")

_edr_system_api = None          # a test's own reader; None is edr_system's Win32 one
_edr_signature_cache = {}       # (path lower case, size, mtime_ns) -> the batch's answer
_edr_signature_lock = threading.Lock()
# Held around one signature batch, so two cold readers do not each start a PowerShell run
_edr_batch_lock = threading.Lock()
EDR_BATCH_WAIT = 20.0            # s a second reader waits for the one batch
_edr_agents_lock = threading.Lock()


def _edr_agents_load():
    """The user's own agents, as stored. A missing file is none; a file that cannot be read,
    is not JSON, is not a list or holds a definition `edr_agents.validate` refuses is a
    `ValueError` with the reason - never `[]`, which would let the next save erase it."""
    path = EDR_AGENTS_FILE
    try:
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as exc:
        raise ValueError(f"{path} could not be read: {exc}") from exc
    try:
        stored = json.loads(text)
    except ValueError as exc:
        raise ValueError(f"{path} is not JSON: {exc}") from exc
    if not isinstance(stored, list):
        raise ValueError(f"{path} does not hold a list of agents")
    if len(stored) > edr_agents.MAX_AGENTS:
        raise ValueError(f"{path} holds {len(stored)} agents; the most is {edr_agents.MAX_AGENTS}")
    agents, seen = [], set()
    for index, entry in enumerate(stored, 1):
        try:
            agent = edr_agents.validate(entry)
        except edr_agents.DefinitionError as exc:
            raise ValueError(f"{path}: agent {index}: {exc}") from exc
        if agent["id"] in edr_agents.RESERVED:
            raise ValueError(f"{path}: agent {index} has the id of the built-in agent")
        if agent["id"] in seen:
            raise ValueError(f"{path}: agent {index} has the id `{agent['id']}` of an earlier one")
        seen.add(agent["id"])
        agents.append(agent)
    return agents


def _edr_agents_save(agents):
    """The agents written whole or not at all: a temporary file beside the store, then
    `os.replace`, so a crash leaves the old file and never half of the new one."""
    directory = os.path.dirname(EDR_AGENTS_FILE)
    os.makedirs(directory, exist_ok=True)
    handle, temp = tempfile.mkstemp(prefix=".agents-", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as fh:
            json.dump(agents, fh, indent=2)
            # Flushed to the disk before the replace, not after: `os.replace` is atomic for
            # the name, not for the bytes, and a crash in between would publish a file whose
            # content is not there yet - which `_edr_agents_load` then reads as a broken store.
            fh.flush()
            os.fsync(fh.fileno())
        # On POSIX this is mkstemp's own 0600, set again on purpose rather than inherited by
        # accident: the store is written and read by the one user the web UI runs as. On
        # Windows it only clears FILE_ATTRIBUTE_READONLY - the file keeps the directory's
        # inherited ACL, and this is not a protection there. Said plainly because the box the
        # web UI runs on **is** Windows.
        os.chmod(temp, 0o600)
        os.replace(temp, EDR_AGENTS_FILE)
    except BaseException:
        try:
            os.remove(temp)
        except OSError:
            pass
        raise


def _edr_agents_all():
    """`(Defender and then the own agents, why the own ones are missing or None)`. A broken
    store costs the own agents and not the built-in one."""
    try:
        own, error = _edr_agents_load(), None
    except ValueError as exc:
        own, error = [], str(exc)
    return [copy.deepcopy(edr_agents.DEFENDER)] + own, error


def _edr_image_path(value, system_root, env=None):
    """The file a service's ImagePath starts, as the file system can open it, or None.

    The executable is cut out first - the quoted part, else everything up to and including
    the first `.exe` or `.sys` that a blank or the end follows (a user service carries its
    arguments: `svchost.exe -k netsvcs -p`). Then `%VAR%` is expanded as Windows would, case
    blind: `%SystemRoot%` and `%windir%` to `system_root`, the others from `env` (the
    process's environment by default). A variable nobody knows stays as it is, and the path
    is then answered as it came rather than joined to a root it may not belong to (a part
    built from it has no `path`: `edr_agents` keeps only an absolute one). What is
    left goes through `_driver_resolve_path`, which knows the bare-relative, `\\SystemRoot\\`
    and `\\??\\` shapes."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    quoted = _EDR_QUOTED_RE.match(text)
    if quoted:
        image = quoted.group(1).strip()
    else:
        cut = _EDR_IMAGE_RE.match(text)
        image = cut.group(1).strip() if cut else text
    if not image:
        return None
    environ = {str(k).upper(): v for k, v in (os.environ if env is None else env).items()}
    unknown = []

    def expand(match):
        name = match.group(1).upper()
        if name in ("SYSTEMROOT", "WINDIR"):
            return system_root
        if environ.get(name):
            return environ[name]
        unknown.append(match.group(0))
        return match.group(0)

    image = _EDR_VAR_RE.sub(expand, image)
    if unknown:
        return image
    return _driver_resolve_path(image, system_root) or None


def _edr_snapshot():
    """`edr_system.snapshot()` with a `path` on every service row: its ImagePath resolved,
    or None where it names none. A source's `error` and `skipped` stay as they were."""
    snapshot = edr_system.snapshot(api=_edr_system_api)
    root = _driver_system_root()
    services = snapshot.get("services")
    if isinstance(services, dict):
        services["rows"] = [dict(row, path=_edr_image_path(row.get("image_path"), root))
                            for row in services.get("rows") or []]
    return snapshot


def _edr_file_state(path):
    """`(size, mtime_ns)` of the file at `path`, None where there is none. A path that is no
    file on a drive of this box is None without being touched (`_driver_local`)."""
    if not isinstance(path, str) or not _driver_local(path):
        return None
    try:
        info = os.stat(path)
    except (OSError, ValueError):
        return None
    if not stat.S_ISREG(info.st_mode):
        return None
    return info.st_size, info.st_mtime_ns


def _edr_files_readable():
    """Whether a missing file here says the file is missing: off Windows a `C:\\` path is
    looked for in the wrong place, and its absence says nothing about the box."""
    return os.name == "nt"


def _edr_signatures(paths):
    """`({path lower case: the Authenticode answer}, why a path has none or None)`.

    An answer is kept per path, size and mtime, so a file that changed is asked again;
    what is not kept goes in one `_driver_verify_batch`. A path with no file state (gone,
    or not one that may be opened) is not asked and has no answer. Only answers are
    kept: a path the batch did not answer is asked again next time."""
    answers, wanted = {}, {}
    for path in paths:
        low = (path or "").lower()
        if not low or low in answers or low in wanted:
            continue
        state = _edr_file_state(path)
        if state is None:
            continue
        key = (low,) + tuple(state)
        with _edr_signature_lock:
            cached = _edr_signature_cache.get(key)
        if cached is not None:
            answers[low] = cached
        else:
            wanted[low] = (path, key)
    if not wanted:
        return answers, None
    # One batch at a time. A cold page is the expensive case, and two readers arriving
    # together would each start a PowerShell run for the same files; the second's answers
    # were then thrown away by the first's cache write. The cache is read again after the
    # wait, so the second reader usually finds everything and asks nothing.
    if not _edr_batch_lock.acquire(timeout=EDR_BATCH_WAIT):
        # The batch itself is bounded at DRIVER_VERIFY_TIMEOUT, so an unbounded wait here could
        # hold a request for minutes with nothing to show for it. A reader that cannot wait
        # gets the cached answers it has and the reason for the rest.
        return answers, ("another signature batch is running and did not finish within "
                         f"{EDR_BATCH_WAIT:g} s: the signature was not checked")
    try:
        with _edr_signature_lock:
            for low in list(wanted):
                cached = _edr_signature_cache.get(wanted[low][1])
                if cached is not None:
                    answers[low] = cached
                    del wanted[low]
        if not wanted:
            return answers, None
        found, reason = _driver_verify_batch([path for path, _ in wanted.values()])
        unanswered = False
        with _edr_signature_lock:
            if len(_edr_signature_cache) + len(wanted) > EDR_SIGNATURE_CACHE_MAX:
                _edr_signature_cache.clear()
            for low, (_, key) in wanted.items():
                answer = (found or {}).get(low)
                if answer:
                    _edr_signature_cache[key] = answer
                    answers[low] = answer
                else:
                    unanswered = True
    finally:
        _edr_batch_lock.release()
    return answers, (reason or "the signature was not checked") if unanswered else None


def _edr_measurements():
    """The syscall measurements of the scan history, as `edr_agents.hooks` reads them:
    `{id, at, process, pid, deviations}`. None where the history could not be read."""
    try:
        out = []
        for entry in _load_scan_history():
            if not isinstance(entry, dict) or (entry.get("tool") or "") != "Syscalls":
                continue
            result = entry.get("result")
            if not isinstance(result, dict):
                continue
            process = str(result.get("process") or "")
            deviations = result.get("deviations")
            out.append({
                "id": entry.get("id") or "",
                "at": entry.get("timestamp") or "",
                "process": ntpath.basename(process.replace("/", "\\")) or (entry.get("filename") or ""),
                "pid": result.get("pid"),
                "deviations": [d for d in deviations if isinstance(d, dict)] if isinstance(deviations, list) else [],
            })
        return out
    except Exception:
        _log_logger.debug("the scan history could not be read for EDR HUNTING", exc_info=True)
        return None


def _edr_records():
    """`(the DRIVERS records as `edr_agents.find_parts` reads them, why there are none or None)`.

    A stored record (`driver_record`) is one file by its bytes and holds `paths`, a list, and
    no `path`: it is adapted to one entry per path, `{sha256, name, path, loaded}`. `loaded`
    is the record's own dict only where it has a `base`, which only the kernel's module list
    gives; a service alone is a driver that is registered, not one that is in the kernel."""
    try:
        stored = _driver_stored()
    except Exception as exc:
        return [], f"the driver records could not be read: {type(exc).__name__}: {exc}"
    entries = []
    for record in stored:
        loaded = record.get("loaded")
        loaded = loaded if isinstance(loaded, dict) and loaded.get("base") is not None else None
        paths = record.get("paths")
        for path in paths if isinstance(paths, list) else []:
            if isinstance(path, str) and path:
                entries.append({"sha256": record.get("sha256"), "name": ntpath.basename(path),
                                "path": path, "loaded": loaded})
    return entries, None


def _edr_sources(snapshot, records_error):
    """Why each source could not answer for a name it does not hold: it failed, or it left
    entries out. Both, because a part reads `unread` for either and a reader comparing the
    parts against this block would otherwise find a reason with no origin here."""
    sources = {}
    for name in ("processes", "services", "minifilters"):
        error = ((snapshot or {}).get(name) or {}).get("error")
        sources[name] = error or edr_agents.left_out(snapshot, name)
    sources["drivers"] = records_error
    return sources


def _edr_absent(part):
    r"""A path the user named is `present` in `find_parts`, which opens nothing: here it
    becomes `expected` where the box was looked at and has no file there.

    Not where the path still carries a `%VAR%` nothing expanded. `validate` refuses a path
    that *begins* with one, because that is not a drive path - but `C:\%ProgramData%\x.exe`
    is, and is stored. `expected` would then read as "this box was looked at and has no file
    there", when nothing expanded the variable and nothing looked.
    """
    if part["kind"] != "path" or part["state"] != "present" or not _edr_files_readable():
        return part
    if _unexpanded_variable(part.get("path")):
        return dict(part, state="unread", unread_reason=EDR_PATH_UNEXPANDED)
    if _driver_local(part.get("path")) and _edr_file_state(part["path"]) is None:
        return dict(part, state="expected", state_reason=None)
    return part


def _edr_unchecked(part, answers, signers):
    """A signature the batch was never asked about says why, instead of the batch's reason:
    the path may not be opened, or there is no file at it."""
    sig = part.get("signature") or {}
    path = part.get("path")
    if (not signers or sig.get("verdict") != "unread" or not path
            or part["state"] in ("expected", "unread") or path.lower() in answers):
        return part
    if _unexpanded_variable(path):
        detail = EDR_PATH_UNEXPANDED
    elif not _driver_local(path):
        detail = DRIVER_PATH_REFUSED
    elif _edr_files_readable() and _edr_file_state(path) is None:
        detail = EDR_FILE_GONE
    else:
        return part
    return dict(part, signature=dict(sig, detail=detail))


def _edr_resolve(definitions, snapshot, records, records_error):
    """`([(definition, parts with signatures)], the batch's reason)` for all definitions
    at once: one snapshot, one signature batch. Where the driver records could not be read,
    a driver no service names is unread, not expected."""
    found = []
    for definition in definitions:
        parts = [_edr_absent(p) for p in edr_agents.find_parts(definition, snapshot, records)]
        if records_error:
            parts = [dict(p, state="unread", unread_reason=records_error)
                     if p["kind"] == "driver" and p["state"] == "expected" else p for p in parts]
        found.append(parts)
    paths = [p["path"] for parts in found for p in parts
             if p.get("path") and p["state"] not in ("expected", "unread")]
    answers, reason = _edr_signatures(paths)
    out = []
    for definition, parts in zip(definitions, found):
        signers = definition.get("signers") or []
        signed = edr_agents.with_signatures(parts, answers, reason, signers)
        out.append((definition, [_edr_unchecked(p, answers, signers) for p in signed]))
    return out, reason


def _edr_closed():
    artifact, posture = _ppl_artifact()
    return edr_agents.closed_sections(posture, artifact, _ppl_grant_route(artifact, posture))


def _edr_dossier(definition):
    """Everything the tab says about one agent, with what each sentence rests on."""
    snapshot = _edr_snapshot()
    records, records_error = _edr_records()
    [(definition, parts)], reason = _edr_resolve([definition], snapshot, records, records_error)
    return {"agent": definition, "parts": parts, "summary": edr_agents.summary(parts),
            "hooks": edr_agents.hooks(definition, _edr_measurements()),
            "closed": _edr_closed(),
            "read_at": snapshot.get("read_at"), "sources": _edr_sources(snapshot, records_error),
            "signature_error": reason}


@app.route("/api/edr/agents", methods=["GET"])
def api_edr_agents():
    """Every agent with its summary, Defender first, all of them out of one snapshot. A
    store that cannot be read still lists Defender and names why the own agents are not
    there in `agents_error`."""
    agents, error = _edr_agents_all()
    snapshot = _edr_snapshot()
    records, records_error = _edr_records()
    resolved, _ = _edr_resolve(agents, snapshot, records, records_error)
    body = {"agents": [{"id": d["id"], "name": d["name"], "builtin": bool(d.get("builtin")),
                        "summary": edr_agents.summary(parts)} for d, parts in resolved],
            "read_at": snapshot.get("read_at"), "sources": _edr_sources(snapshot, records_error)}
    if error:
        body["agents_error"] = error
    return jsonify(body)


@app.route("/api/edr/agents/<agent_id>", methods=["GET"])
def api_edr_agent(agent_id):
    """The dossier of one agent. A store that cannot be read costs the own agents, never
    Defender, and no GET answers 500 for it: Defender's dossier carries `agents_error`, and
    an id that is not Defender's is a 404 that says it could not be read, not that it is not there."""
    if not _EDR_ID_RE.fullmatch(agent_id or ""):
        return jsonify({"error": EDR_BAD_ID}), 400
    agents, error = _edr_agents_all()
    definition = next((a for a in agents if a["id"] == agent_id), None)
    if definition is None:
        if error:
            # the store could not be read, so it is not known that there is no such agent
            return jsonify({"error": f"agent `{agent_id}` could not be read: the store of own agents is broken",
                            "agents_error": error}), 404
        return jsonify({"error": f"no agent `{agent_id}`"}), 404
    body = {"dossier": _edr_dossier(definition)}
    if error:
        body["agents_error"] = error
    return jsonify(body)


@app.route("/api/edr/agents", methods=["POST"])
def api_edr_agent_save():
    """An own agent created or replaced. Which of the two, and under which id:

      * the body names an `id`: that id decides. An agent stored under it is **replaced**
        whole, and a free one is **created** under it - the name is then only a label, and
        the id the name would have made is left alone.
      * the body names none: the id is made from the name. A free one is created under it;
        one that is taken is a **409** naming the agent and saying to send its `id`, because
        two names that make one id are two agents asking for one place.

    The store is read first and written only when it could be read: a broken one is a **409**
    and stays exactly as it is - its state conflicts with the request, and the operator fixes
    it in one command, which is not what a 500 says. A GET of the same broken store answers
    404: it cannot say that there is no such agent. A 500 is kept for the server's own
    failure - the store read fine and the machine refused the write."""
    body = request.get_json(silent=True)
    try:
        definition = edr_agents.validate(body)
    except edr_agents.DefinitionError as exc:
        return jsonify({"error": str(exc)}), 400
    named_id = body.get("id") not in (None, "")
    if definition["id"] in edr_agents.RESERVED:
        return jsonify({"error": EDR_BUILTIN_REFUSED}), 409
    with _edr_agents_lock:
        try:
            agents = _edr_agents_load()
        except ValueError as exc:
            # 409, not 500: the store is in a state that conflicts with this request, and the
            # operator fixes it in one command. A 500 says "this server is broken" and makes
            # routine store corruption read as a crash to a browser, a log scraper or an
            # uptime check. The store is left exactly as it is.
            return jsonify({"error": str(exc)}), 409
        index = next((i for i, a in enumerate(agents) if a["id"] == definition["id"]), None)
        if index is not None and not named_id:
            # two names that make one id are two agents asking for one place: nothing is overwritten
            # unless the body says which agent it means
            return jsonify({"error": f"the agent `{agents[index]['id']}` ({agents[index]['name']}) already "
                                     f"exists: send its `id` to replace it, or choose another name"}), 409
        if index is not None:
            agents[index] = definition
        elif len(agents) >= edr_agents.MAX_AGENTS:
            return jsonify({"error": f"the store holds {edr_agents.MAX_AGENTS} agents, the most there may "
                                     f"be: delete one first"}), 400
        else:
            agents.append(definition)
        try:
            _edr_agents_save(agents)
        except OSError as exc:
            return jsonify({"error": f"the agents could not be saved: {exc}"}), 500
    return jsonify({"agent": definition})


@app.route("/api/edr/agents/<agent_id>", methods=["DELETE"])
def api_edr_agent_delete(agent_id):
    """An own agent deleted; the built-in one is not the store's to delete."""
    if not _EDR_ID_RE.fullmatch(agent_id or ""):
        return jsonify({"error": EDR_BAD_ID}), 400
    if agent_id in edr_agents.RESERVED:
        return jsonify({"error": "the built-in agent cannot be deleted"}), 409
    with _edr_agents_lock:
        try:
            agents = _edr_agents_load()
        except ValueError as exc:
            # 409 for the same reason as the save above: the store's state is what stands in
            # the way, not a failure of this server.
            return jsonify({"error": str(exc)}), 409
        kept = [a for a in agents if a["id"] != agent_id]
        if len(kept) == len(agents):
            return jsonify({"error": f"no agent `{agent_id}`"}), 404
        try:
            _edr_agents_save(kept)
        except OSError as exc:
            return jsonify({"error": f"the agents could not be saved: {exc}"}), 500
    return jsonify({"deleted": agent_id})


# --- The kernel debugger (KERNEL of DRIVERS and EDR HUNTING) ------------
#
# Whether local kernel debugging works on this box is **measured**, by
# scripts\probe-local-kd.ps1, and read from its marker here. Nothing in this
# section guesses it: no marker is `unprobed`, which is not "does not work".
#
# The session itself is kd_session's; this adds the paths, the two PDB
# signatures and the HTTP codes. A query that kd_probe says is unavailable is
# refused here, **before** kd is asked, so that a question nobody could answer
# never looks like an empty answer.

KD_DIR = r"C:\tools\kd"
KD_PROBE_FILE = KD_DIR + r"\probe.json"
# What `make ppl-spike` measured on this box (scripts/spike-ppl-kd.py)
PPL_SPIKE_FILE = KD_DIR + r"\ppl-spike.json"
# Where `make symbols` lands: the deploy paths carry the repo's prebuilt\ into the VM, and the
# store goes with it. `C:\tools\kd\symbols` is read as well, so a box that copied it there by
# hand works too - the first of the two that has a store.json wins.
SYMBOL_DIRS = (r"C:\vagrant\prebuilt\symbols", r"C:\tdc\prebuilt\symbols", KD_DIR + r"\symbols")
SYMBOL_DIR = SYMBOL_DIRS[0]
# The native debugger of the OS architecture. kd -kl does not run under WOW64, so on arm64
# this is the arm64 build - the one exception to TDC's "x64 under emulation" rule.
KD_EXE = None
KD_COMMAND_TIMEOUT = kd_session.COMMAND_TIMEOUT
KD_QUERY_TIMEOUT = kd_session.QUERY_TIMEOUT
KD_IDLE_SECONDS = kd_session.IDLE_SECONDS
KD_REAP_INTERVAL = 60            # s; a session nobody used is ended by the reaper
_kd_sessions = None
_kd_guard = threading.Lock()


def _kd_symbol_store():
    """The symbol store this box has, or None. The first of SYMBOL_DIRS with a store.json."""
    for directory in (SYMBOL_DIR,) + tuple(SYMBOL_DIRS):
        if directory and os.path.isfile(os.path.join(directory, "store.json")):
            return directory
    return None


def _kd_manager():
    """The one session manager, built on first use (never by a status read).

    kd is told where the symbols are through `_NT_SYMBOL_PATH`, pointed at the local store
    with **no** server fallback: the box has no real internet, and a debugger that silently
    reached for msdl.microsoft.com would hang instead of saying it has no symbols.
    """
    global _kd_sessions
    with _kd_guard:
        if _kd_sessions is None:
            store = _kd_symbol_store()
            _kd_sessions = kd_session.KdSessions(exe=_kd_exe(), idle_seconds=KD_IDLE_SECONDS,
                                                 command_timeout=KD_COMMAND_TIMEOUT,
                                                 query_timeout=KD_QUERY_TIMEOUT,
                                                 symbol_path=store)
            atexit.register(_kd_sessions.close_all)
            threading.Thread(target=_kd_reaper, args=(_kd_sessions,), daemon=True,
                             name="kd-reaper").start()
        return _kd_sessions


def _kd_reaper(manager):
    """Ends a session nobody used for KD_IDLE_SECONDS.

    Without this the one local debugger slot the kernel allows is held until the web UI goes,
    and `idle_seconds` would be a number with no caller.
    """
    # Waits on the manager's own stop signal rather than sleeping: a closed manager ends its
    # reaper at once instead of leaving a thread asleep for the life of the process.
    while not manager.stopped.wait(KD_REAP_INTERVAL):
        try:
            manager.reap()
        except Exception as e:
            print(f"[kd] reaping an idle session failed: {e}")


def _kd_exe_text():
    """What would be started, as text, whether or not it is installed."""
    manager = _kd_sessions
    if manager is not None:
        return manager.describe()["exe"]
    exe = KD_EXE
    if isinstance(exe, (list, tuple)) and exe:
        return " ".join(str(part) for part in exe)
    if isinstance(exe, str) and exe.strip():
        return exe
    # The debugger of **this** box. None where the architecture could not be read: the status
    # then names no path, because an invented one is a claim about where a debugger is.
    return _kd_exe()


def _kd_exe():
    """The debugger of **this** box, or None. The one place that decides.

    `kd_session` does not read the architecture itself: this project has one reader of it
    (`binary_graph.host_arch`, out of the registry), because the web UI's Python can be an x64
    build under emulation on ARM64, where `platform.machine()` answers "AMD64". The manager and
    the status have to name the same path, or `/api/kd/status` changes its answer the moment a
    session exists.
    """
    return KD_EXE or os.environ.get(kd_session.KD_EXE_ENV) or kd_session.default_exe(binary_graph.host_arch())


def _kd_marker():
    r"""The marker of the probe, as text, or None when there is none to read.

    Off Windows there is nothing to read: `C:\tools\kd\probe.json` would open a file of that
    literal name in the working directory, and a box that is not this one has not measured
    anything about this one. A test points KD_PROBE_FILE at its own path and sets that aside.
    """
    if os.name != "nt" and KD_PROBE_FILE == KD_DIR + r"\probe.json":
        return None
    try:
        with open(KD_PROBE_FILE, "r", encoding="utf-8") as handle:
            return handle.read()
    except OSError:
        return None


def _kd_build():
    """The build this box runs, as the probe writes it. None off Windows."""
    if os.name != "nt":
        return None
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as handle:
            build, _ = winreg.QueryValueEx(handle, "CurrentBuildNumber")
            revision, _ = winreg.QueryValueEx(handle, "UBR")
        return f"{build}.{revision}"
    except Exception:
        return None


_kd_signature_cache = (0.0, None, None)   # (monotonic, the kernel's signature, the store's)


def _kd_signatures():
    """`(the kernel's PDB signature, the store's)`, both cached for POSTURE_TTL seconds.

    Reading the signature means reading a ~14 MB `ntoskrnl.exe` and parsing it, and three
    routes ask for it while the tab polls. Uncached that is seconds of work per poll, on a box
    that may be detonating something.
    """
    global _kd_signature_cache
    now = time.monotonic()
    when, kernel, store = _kd_signature_cache
    if when == 0.0 or (now - when) >= POSTURE_TTL:
        kernel, store = _kd_signature(), _kd_store_signature()
        _kd_signature_cache = (now or 1e-9, kernel, store)
    return kernel, store


def _kd_signature():
    """The PDB signature of this box's own kernel, or None when it cannot be read."""
    kernel = os.path.join(_driver_system_root(), "System32", "ntoskrnl.exe") if os.name == "nt" else None
    if not kernel or not os.path.isfile(kernel):
        return None
    try:
        with open(kernel, "rb") as handle:
            data = handle.read()
    except OSError:
        return None
    try:
        return kd_probe.codeview_of_pe(data)
    except kd_probe.PefileMissing:
        # The web UI runs in the venv, where pefile is, so this is a net and not a path. None
        # makes the symbol state `unread` - "one of the two signatures could not be read" -
        # which is true, and is not a claim that this kernel carries no record.
        return None


def _kd_store_signature():
    """What the local symbol store says it holds, out of the record make symbols wrote."""
    store = _kd_symbol_store()
    if not store:
        return None
    try:
        with open(os.path.join(store, "store.json"), "r", encoding="utf-8") as handle:
            record = json.load(handle)
    except (OSError, ValueError):
        return None
    if not isinstance(record, dict):
        return None
    guid, age, pdb = record.get("guid"), record.get("age"), record.get("pdb")
    if not isinstance(guid, str) or not isinstance(age, int):
        return None
    return {"guid": guid, "age": age, "pdb": pdb if isinstance(pdb, str) else None}


def _kd_state():
    """What `/api/kd/status` answers, and what the two asking routes check themselves."""
    marker = kd_probe.read_marker(_kd_marker())
    kd_probe.marker_build_matches(marker, _kd_build())
    posture = _posture()
    kd_probe.marker_posture_matches(marker, posture)
    kernel_signature, store_signature = _kd_signatures()
    symbols = kd_probe.symbol_state(kernel_signature, store_signature)
    return {"arch": binary_graph.host_arch(),
            "exe": _kd_exe_text(),
            "posture": {"secure_boot": posture.get("secure_boot"), "kernel_debug": posture.get("kernel_debug")},
            "probe": marker,
            "symbols": symbols,
            "queries": kd_probe.queries_available(marker, symbols),
            "session": (_kd_sessions.describe()["session"] if _kd_sessions is not None else None)}


@app.route("/api/kd/status")
def api_kd_status():
    """The state of local kernel debugging on this box. It opens nothing and asks kd nothing.

    `probe` is what scripts\\probe-local-kd.ps1 measured, `unprobed` where nothing has;
    `symbols` tells a store that matches from one that is stale, missing or unreadable; and
    `queries` says, per named query, whether it can be asked and why not.
    """
    return jsonify(_kd_state())


@app.route("/api/kd/open", methods=["POST"])
def api_kd_open():
    """Open the one local session, but only where the probe measured that it works."""
    state = _kd_state()
    if state["probe"]["verdict"] != "works":
        return jsonify({"error": state["probe"]["reason"], "probe": state["probe"]}), 409
    try:
        return jsonify(_kd_manager().open())
    except kd_session.KdBusy as exc:
        return jsonify({"error": str(exc), "busy": True}), 409
    except kd_session.KdTimeout as exc:
        return jsonify({"error": str(exc)}), 504
    except kd_session.KdDied as exc:
        return jsonify({"error": str(exc)}), 500


@app.route("/api/kd/query", methods=["POST"])
def api_kd_query():
    """One named query. Refused with 409 where the state says it cannot be asked."""
    body = request.get_json(silent=True) or {}
    name = body.get("name")
    if not isinstance(name, str) or name not in kd_session.QUERIES:
        return jsonify({"error": f"{name!r} is not one of the named queries"}), 400
    state = _kd_state()
    available = state["queries"].get(name) or {}
    if not available.get("available"):
        return jsonify({"error": available.get("reason") or "this query cannot be asked on this box",
                        "unavailable": True, "reason": available.get("reason")}), 409
    return _kd_answer(lambda manager: manager.query(body.get("session"), name, body.get("argument")))


@app.route("/api/kd/command", methods=["POST"])
def api_kd_command():
    """One command from the console, after the read-only allowlist."""
    body = request.get_json(silent=True) or {}
    return _kd_answer(lambda manager: {"output": manager.command(body.get("session"), body.get("command"))})


def _kd_answer(ask):
    """One call into the session, with each failure under its own code."""
    manager = _kd_sessions
    if manager is None:
        return jsonify({"error": "no local kernel debugging session is open"}), 404
    try:
        return jsonify(ask(manager))
    except kd_session.KdRefused as exc:
        return jsonify({"error": str(exc), "refused": str(exc)}), 400
    except kd_session.KdNotOpen as exc:
        return jsonify({"error": str(exc)}), 404
    except kd_session.KdBusy as exc:
        return jsonify({"error": str(exc), "busy": True}), 409
    except kd_session.KdTimeout as exc:
        return jsonify({"error": str(exc)}), 504
    except (kd_session.KdDied, kd_session.KdTooLarge) as exc:
        return jsonify({"error": str(exc)}), 500


@app.route("/api/kd/close", methods=["POST"])
def api_kd_close():
    """Close the open session."""
    body = request.get_json(silent=True) or {}
    manager = _kd_sessions
    if manager is None:
        return jsonify({"error": "no local kernel debugging session is open"}), 404
    try:
        return jsonify({"closed": manager.close(body.get("session"))})
    except kd_session.KdNotOpen as exc:
        return jsonify({"error": str(exc)}), 404


# --- PPL: the inside view of a protected process (INSIDE of EDR HUNTING) ---
#
# Nothing of this works on an arm64 box, and the state says why rather than
# saying "not supported": MakeMePPL is x64-only upstream, ships no release, and
# a kernel driver has no compatibility mode on arm64. ppl_grant carries that
# sentence; this adds the paths and the posture.

MAKEMEPPL_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "prebuilt", "makemeppl")


def _ppl_artifact():
    """What of the artifact is on this host, for the architecture this box runs."""
    arch = binary_graph.host_arch()
    directory = os.path.join(MAKEMEPPL_DIR, arch) if isinstance(arch, str) and arch else None
    present = {}
    for name in ppl_grant.ARTIFACT_FILES:
        present[name] = bool(directory) and os.path.isfile(os.path.join(directory, name))
    posture = _ppl_posture()
    state = ppl_grant.artifact_state(arch, present, posture.get("makemeppl"), _kd_build())
    return state, posture


def _ppl_posture():
    """The posture with its stance, as /api/posture answers it: `_posture()` carries the switches only, and the
    stance is driver_posture's to work out (a grant read `stance` off the switches once and saw None)."""
    posture = _posture()
    return posture | driver_posture.stance(posture)


@app.route("/api/ppl/status")
def api_ppl_status():
    """What the inside view of a protected process waits for, and what else is in the way.

    `artifact` names the architecture, the directory and the three files with their state;
    `closed` is the same reason INSIDE shows, out of the one place that writes it; `posture`
    is what a reader needs beside it (Secure Boot and test signing decide whether a
    test-signed driver could start at all).
    """
    artifact, posture = _ppl_artifact()
    grant = _ppl_grant_route(artifact, posture)
    closed = edr_agents.closed_sections(posture, artifact, grant)
    with _ppl_lock:
        held = _ppl_session
    return jsonify({"artifact": artifact, "session": _ppl_session_said(held),
                    "posture": {field: posture.get(field)
                                for field in ("secure_boot", "testsigning", "hvci", "makemeppl")},
                    "grant": grant,
                    "closed": closed["inside"]})


# --- One inside session (EDR HUNTING > INSIDE) --------------------------------------------------
# One raised helper at a time, for one process of an agent, at most ppl_grant.SESSION_LIMIT seconds, and only
# in the workbench posture. The routes are the web UI's: no MCP tool names them (docs/kernel-views.md).
PPL_DIR = r"C:\tools\ppl"
PPL_SESSION_FILE = PPL_DIR + r"\session.json"
PPL_DUMP_DIR = PPL_DIR + r"\dumps"
PPL_HELPER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ppl_helper.py")
_ppl_lock = threading.Lock()
_ppl_session = None              # (sid, session, via, agent, expires_at) of the one open session, or None


def _ppl_agent_process(agent_id, pid):
    """Whether `pid` is a running process of the agent `agent_id`, as its dossier finds it."""
    agents, _ = _edr_agents_all()
    definition = next((a for a in agents if a["id"] == agent_id), None)
    if definition is None:
        return False
    parts = _edr_dossier(definition)["parts"]
    return any(p.get("kind") == "process" and str(p.get("pid")) == str(pid) for p in parts)


class _PplKdGrant:
    """A KdGrant on the one local kd session: the console's when one is open, else one of its own for the
    grant or the clear, closed again after it."""

    def _run(self, work):
        manager = _kd_manager()
        held = manager.describe()["session"]
        sid = held or manager.open()["session"]
        try:
            return work(ppl_grant.KdGrant(lambda command: manager.ask_fixed(sid, command)))
        finally:
            if not held:
                manager.close(sid)

    def grant(self, pid, image):
        return self._run(lambda grant: grant.grant(pid, image))

    def clear(self, token, image=ppl_grant.HELPER_IMAGE):
        return self._run(lambda grant: grant.clear(token, image))


class _PplHelperProcess:
    """`ppl_helper.py` for one protected process, started suspended with pipes (Windows only)."""

    CREATE_SUSPENDED = 0x00000004

    def __init__(self, target, view, build):
        # the base interpreter, not the venv's launcher, which would start the real python.exe as a child
        python = getattr(sys, "_base_executable", None) or sys.executable
        env = dict(os.environ, PYTHONPATH=os.path.dirname(PPL_HELPER))
        self.popen = subprocess.Popen([python, PPL_HELPER, "--pid", str(target), "--view", str(view),
                                       "--build", str(build)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      text=True, creationflags=self.CREATE_SUSPENDED, env=env)
        self.pid = self.popen.pid

    def write_line(self, line):
        self.popen.stdin.write(line + "\n")
        self.popen.stdin.flush()

    def read_line(self):
        return self.popen.stdout.readline()

    def resume(self):
        import ctypes
        ntdll = ctypes.WinDLL("ntdll")
        ntdll.NtResumeProcess.argtypes = [ctypes.c_void_p]
        status = ntdll.NtResumeProcess(ctypes.c_void_p(int(self.popen._handle)))
        if status != 0:
            raise OSError(f"NtResumeProcess failed: {status:#x}")

    def kill(self):
        if self.popen.poll() is None:
            self.popen.kill()
            self.popen.wait(timeout=10)


def _ppl_new_session(target, via):
    """The GrantSession of `via` for the protected process `target`."""
    # the view of the process for the helper, not a baseline: that one is the measurement's (_ppl_inside_view)
    view = _syscall_view_for_pid(target) or binary_graph.host_arch()
    build = _current_os_build()
    return ppl_grant.GrantSession(target, _PplKdGrant(), lambda pid: _PplHelperProcess(pid, view, build),
                                  PPL_SESSION_FILE)


def _ppl_inside_view(session):
    """What INSIDE shows of the process behind `session`: its modules and the syscall measurement of ntdll."""
    reader = session.reader()
    answer = {"modules": reader.modules(), "measurement": None, "measurement_error": None}
    try:
        view, baseline = _syscall_target(session.target)
    except _SyscallRouteError as exc:
        answer["measurement_error"] = str(exc)
        return answer
    build = _current_os_build()
    answer["measurement"] = syscall_scan.measure(baseline, reader, view, build, ("ntdll.dll",), _get_hook_allowlist())
    return answer


def _ppl_session_said(held):
    """The open session as a page needs it to show and close it, also one it did not open (a reload, a second
    click whose 409 came after the first one's session): its id, agent, process, way and end. None without one."""
    if held is None:
        return None
    sid, session, via, agent = held[:4]
    return {"session": sid, "agent": agent, "pid": session.target, "via": via,
            "expires_at": held[4] if len(held) > 4 else None}


def _ppl_held(sid):
    with _ppl_lock:
        held = _ppl_session
    return held if held is not None and held[0] == sid else None


def _ppl_reap():
    """Close the open session once it has expired and is not answering: a dump of MsMpEng took 16 minutes on the
    box, and a session closed under it lost its helper with the grant still on. A clear that fails keeps the
    session, says so, and is tried again on the next round (and the web UI's start clears it as well)."""
    global _ppl_session
    with _ppl_lock:
        held = _ppl_session
    if held is None or not held[1].expired() or held[1].busy():
        return
    if not held[1].close():
        print(f"[ppl] the inside session {held[0]} has expired but could not be cleared: tried again in a moment")
        return
    with _ppl_lock:
        if _ppl_session is held:
            _ppl_session = None


def _ppl_reaper():
    while True:
        time.sleep(15)
        try:
            _ppl_reap()
        except Exception as exc:
            print(f"[ppl] the reaper could not close an expired inside session: {exc}")


def _ppl_clear_left_open():
    """At start: the grant of a session a web UI that died left open, cleared, and its helper ended."""
    if os.name != "nt":
        return
    import signal
    try:
        done = ppl_grant.clear_left_open(PPL_SESSION_FILE, _PplKdGrant(),
                                         end=lambda pid: os.kill(int(pid), signal.SIGTERM))
    except Exception as exc:
        print(f"[ppl] the inside session left open could not be cleared: {exc}")
        return
    if done is False:
        print(f"[ppl] the inside session left open in {PPL_SESSION_FILE} could not be cleared: its helper stays PPL")


@app.route("/api/ppl/inside", methods=["POST"])
def api_ppl_inside_open():
    """Open the one inside session for a process of an agent: `{agent, pid}` -> `{session, via, expires_at}`."""
    global _ppl_session
    body = request.get_json(silent=True) or {}
    agent, pid = body.get("agent"), body.get("pid")
    if not isinstance(agent, str) or not _EDR_ID_RE.fullmatch(agent) or isinstance(pid, bool) \
            or not isinstance(pid, int) or pid <= 0:
        return jsonify({"error": "an inside session needs `agent` (its id) and `pid` (a number)"}), 400
    posture = _ppl_posture()
    if posture.get("stance") != "workbench":
        return jsonify({"error": "PPL is granted only in the workbench posture (set-workbench-mode.ps1 -On)",
                        "stance": posture.get("stance")}), 409
    artifact, _ = _ppl_artifact()
    grant = _ppl_grant_route(artifact, posture)
    if not grant.get("ready"):
        return jsonify({"error": "no grant is ready on this box",
                        "closed": edr_agents.closed_sections(posture, artifact, grant)["inside"]}), 409
    if not _ppl_agent_process(agent, pid):
        return jsonify({"error": f"process {pid} is not a running process of the agent `{agent}`"}), 400
    if grant.get("via") != "kd":
        return jsonify({"error": "a grant through the MakeMePPL artifact is not wired to the inside view yet; "
                                 "on this box only the local kernel debugger is", "via": grant.get("via")}), 501
    with _ppl_lock:
        if _ppl_session is not None:
            return jsonify({"error": "an inside session is open; close it first", "busy": True,
                            "session": _ppl_session_said(_ppl_session)}), 409
        session = _ppl_new_session(pid, grant["via"])
        try:
            opened = session.open()
        except ppl_grant.GrantRefused as exc:
            return jsonify({"error": f"the grant was refused: {exc}"}), 409
        sid = uuid.uuid4().hex[:12]
        _ppl_session = (sid, session, grant["via"], agent, opened.get("expires_at"))
    return jsonify({"session": sid, "via": grant["via"], "expires_at": opened["expires_at"]})


@app.route("/api/ppl/inside/<sid>", methods=["GET"])
def api_ppl_inside_read(sid):
    held = _ppl_held(sid)
    if held is None:
        return jsonify({"error": f"no inside session `{sid}`"}), 404
    try:
        return jsonify(_ppl_inside_view(held[1]))
    except (OSError, RuntimeError, syscall_scan.ScanRefused) as exc:
        return jsonify({"error": f"the inside view could not be read: {exc}"}), 502


@app.route("/api/ppl/inside/<sid>/dump", methods=["POST"])
def api_ppl_inside_dump(sid):
    held = _ppl_held(sid)
    if held is None:
        return jsonify({"error": f"no inside session `{sid}`"}), 404
    path = PPL_DUMP_DIR + "\\" + f"{held[3]}-{held[1].target}-{time.strftime('%Y%m%d-%H%M%S')}.dmp"
    try:
        return jsonify(held[1].dump(path))
    except (OSError, RuntimeError, ValueError) as exc:
        return jsonify({"error": f"the dump could not be written: {exc}"}), 502


@app.route("/api/ppl/inside/<sid>", methods=["DELETE"])
def api_ppl_inside_close(sid):
    global _ppl_session
    with _ppl_lock:
        held = _ppl_session
        if held is None or held[0] != sid:
            return jsonify({"error": f"no inside session `{sid}`"}), 404
        _ppl_session = None
    return jsonify({"cleared": bool(held[1].close())})


def _ppl_spike():
    r"""What the spike measured on this box, or None: no file, a file that is not JSON, or one off Windows that
    is not a test's own (C:\tools\kd\ppl-spike.json would be a file of that literal name here)."""
    if os.name != "nt" and PPL_SPIKE_FILE == KD_DIR + r"\ppl-spike.json":
        return None
    try:
        with open(PPL_SPIKE_FILE, "r", encoding="utf-8") as handle:
            spike = json.load(handle)
    except (OSError, ValueError):
        return None
    return spike if isinstance(spike, dict) else None


def _ppl_grant_route(artifact=None, posture=None):
    if artifact is None or posture is None:
        artifact, posture = _ppl_artifact()
    return ppl_grant.grant_route(artifact, posture, _ppl_spike())


# --- Own dashboards (Dashboard tab) -------------------------------------
# A tile is a saved log search; nothing is computed here. The browser fetches
# every tile's numbers from /api/logs/search, one tile after the other.
DASHBOARDS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboards.json")
_default_dashboard_store = dashboards.DashboardStore(DASHBOARDS_FILE)
_dashboards = _default_dashboard_store

# What a body may carry; anything else is named in a 400 so a typo is visible.
_DASHBOARD_FIELDS = frozenset(("name",))
_PANEL_FIELDS = frozenset(("name", "query", "form", "earliest", "latest"))
_PANEL_PATCH_FIELDS = frozenset(("name", "form", "move"))
DASHBOARD_SAVE_ERROR = "The dashboards could not be saved; see the web UI log."


def set_dashboard_store(store):
    """Use ``store`` for the own dashboards (tests); ``None`` goes back to the default one."""
    global _dashboards
    _dashboards = store if store is not None else _default_dashboard_store


def _dashboard_body(allowed):
    """``(body, None)`` for a JSON object that only carries ``allowed`` fields,
    else ``(None, answer)`` with the 400 that says what was wrong."""
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return None, (jsonify({"error": "JSON object body required"}), 400)
    unknown = sorted(set(body) - allowed)
    if unknown:
        return None, (jsonify({"error": f"unknown field(s): {', '.join(unknown)}"}), 400)
    return body, None


def _dashboard_answer(key, work, status=200):
    """Run one write on the store and answer in the house style: the reason with
    400 for a refused value or a reached limit, 404 for a dashboard or tile that
    is gone (another browser tab deleted it), 500 for a write that failed."""
    try:
        value = work()
    except dashboards.Invalid as e:         # LimitReached is one of these
        return jsonify({"error": str(e)}), 400
    except dashboards.NotFound as e:
        return jsonify({"error": str(e)}), 404
    except Exception:
        # Everything else - a failed write, or a bug in the store - answers the
        # documented message; the log entry stays neutral about which it was, the
        # traceback says it.
        _log_logger.exception("a dashboard write failed (%s)", getattr(_dashboards, "path", "?"))
        return jsonify({"error": DASHBOARD_SAVE_ERROR}), 500
    return jsonify({key: value} if key else {"deleted": True}), status


@app.route("/api/dashboards", methods=["GET", "POST"])
def api_dashboards():
    """The own dashboards with their tiles, or add one. POST body: {"name"}."""
    if request.method == "GET":
        return jsonify({"dashboards": _dashboards.all()})
    body, error = _dashboard_body(_DASHBOARD_FIELDS)
    if error:
        return error
    return _dashboard_answer("dashboard", lambda: _dashboards.add(body.get("name")), 201)


@app.route("/api/dashboards/<did>", methods=["PATCH", "DELETE"])
def api_dashboard(did):
    """Rename a dashboard (body: {"name"}) or delete it with all its tiles."""
    if request.method == "DELETE":
        return _dashboard_answer(None, lambda: _dashboards.remove(did))
    body, error = _dashboard_body(_DASHBOARD_FIELDS)
    if error:
        return error
    return _dashboard_answer("dashboard", lambda: _dashboards.rename(did, body.get("name")))


@app.route("/api/dashboards/<did>/panels", methods=["POST"])
def api_dashboard_panels(did):
    """Save a search as a tile. Body: {"name", "query", "form", "earliest", "latest"}."""
    body, error = _dashboard_body(_PANEL_FIELDS)
    if error:
        return error
    return _dashboard_answer("panel", lambda: _dashboards.add_panel(
        did, body.get("name"), body.get("query"), body.get("form"),
        body.get("earliest", ""), body.get("latest", "")), 201)


@app.route("/api/dashboards/<did>/panels/<pid>", methods=["PATCH", "DELETE"])
def api_dashboard_panel(did, pid):
    """Change a tile (body: {"name", "form", "move"}, ``move``: "up"/"down") or delete it."""
    if request.method == "DELETE":
        return _dashboard_answer(None, lambda: _dashboards.remove_panel(did, pid))
    body, error = _dashboard_body(_PANEL_PATCH_FIELDS)
    if error:
        return error
    return _dashboard_answer("panel", lambda: _dashboards.update_panel(
        did, pid, name=body.get("name"), form=body.get("form"), move=body.get("move")))


# --- The offline wiki -------------------------------------------------------
# `make docs` (or `.\make.ps1 docs`) builds docs/ into one self-contained file
# beside this app; the three deploy paths carry it up when it is there. It is
# generated, so it may be missing: the help asks here and shows either the link
# or the way to build it. Flask serves the file itself as a static file, so
# nothing reads 15 MB into memory here.
WIKI_FILE = os.path.join(APP_DIR, "static", "wiki.html")


@app.route("/api/wiki")
def api_wiki():
    """The offline wiki: {"present", "built"} - its mtime in UTC, or null."""
    try:
        if not os.path.isfile(WIKI_FILE):
            return jsonify({"present": False, "built": None})
        # The aware form, not utcfromtimestamp, which Python 3.12 deprecates
        built = datetime.datetime.fromtimestamp(os.path.getmtime(WIKI_FILE),
                                                datetime.timezone.utc)
    except OSError:
        # Unreadable directory, a path that is no longer there: the help says
        # how to build one rather than linking a file nobody can serve.
        return jsonify({"present": False, "built": None})
    return jsonify({"present": True, "built": built.strftime("%Y-%m-%dT%H:%M:%SZ")})


# --- Main ---
# Start background alert loader (works with both direct run and import by dev_server)
# When Flask reloader is active, only start in the child process to avoid duplicate threads
_is_reloader_child = os.environ.get("WERKZEUG_RUN_MAIN") == "true"
_reloader_active = os.environ.get("FLASK_DEBUG") == "1" or os.environ.get("FLASK_ENV") == "development"
# Tests import the module without the loader polling services in the background.
_background_disabled = os.environ.get("TDC_NO_BACKGROUND") == "1"

if not _background_disabled and (_is_reloader_child or not _reloader_active):
    loader = threading.Thread(target=alert_loader_thread, daemon=True)
    loader.start()
    _start_update_check_thread()
    _start_log_collector_thread()
    _start_firewall()
    _start_net_recovery()
    _start_net_record_recovery()
    _binary_graph_preload()

if __name__ == "__main__":
    print(f"[*] Detonation Chamber UI starting on http://0.0.0.0:{WEBUI_PORT}")
    print(f"    Rustinel alerts: {RUSTINEL_ALERTS_DIR}")
    print(f"    Detonator API:   {DETONATOR_API}")
    print(f"    Agent API:       {DETONATOR_AGENT_API}")
    print(f"    LitterBox:       {LITTERBOX_API}")
    _fw_keep_call_log()
    _ppl_clear_left_open()
    threading.Thread(target=_ppl_reaper, daemon=True, name="ppl-reaper").start()
    _run_trees_resume()

    # 0.0.0.0 keeps the UI reachable from the host over the VM network; set
    # WEBUI_HOST=127.0.0.1 to restrict it to the VM itself.
    app.run(host=os.environ.get("WEBUI_HOST", "0.0.0.0"), port=WEBUI_PORT, debug=False)
