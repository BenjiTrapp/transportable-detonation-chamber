#!/usr/bin/env python3
"""
Transportable Detonation Chamber - MCP Server

Exposes TDC functionality as MCP tools for use with Claude Code and other MCP clients.
Connects to the TDC Web UI API running on the analysis VM.
"""

import base64
import contextvars
import datetime
import functools
import json
import os
import re
import sys
from typing import Optional

import httpx
from mcp.server.fastmcp import FastMCP

TDC_BASE_URL = os.environ.get("TDC_URL", "http://192.168.64.4:9000")

mcp = FastMCP(
    "Transportable Detonation Chamber",
    instructions="Malware analysis lab - submit samples, query Sysmon/ETW events, inspect processes, and manage detonations",
)

# Every request tells the web UI that it comes from this server and from which
# tool (the LOGS tab shows it). The tool name travels in a ContextVar that a
# wrapper around each registered tool sets, so no tool has to pass it on.
_current_tool: contextvars.ContextVar = contextvars.ContextVar("tdc_mcp_tool", default="")


def _mcp_headers() -> dict:
    headers = {"X-TDC-Client": "mcp"}
    tool = _current_tool.get()
    if tool:
        headers["X-TDC-MCP-Tool"] = tool
    return headers


_register_tool = mcp.tool


def _tool(*args, **kwargs):
    """``mcp.tool`` whose tools set ``_current_tool`` while they run."""
    register = _register_tool(*args, **kwargs)

    def decorate(fn):
        @functools.wraps(fn)
        def run(*a, **kw):
            token = _current_tool.set(fn.__name__)
            try:
                return fn(*a, **kw)
            finally:
                _current_tool.reset(token)

        return register(run)

    return decorate


mcp.tool = _tool


def _raise_with_body(r: httpx.Response) -> None:
    """raise_for_status, but carry the API's {"error": ...} text along.

    The endpoints explain failures in the body (tool not installed, timeout,
    bad parameter); a bare HTTPStatusError dropped that explanation.
    """
    if not r.is_error:
        return
    try:
        detail = r.json().get("error")
    except (ValueError, AttributeError):
        detail = None
    raise RuntimeError(f"HTTP {r.status_code}: {detail or r.text[:300]}")


def _get(path: str, params: dict | None = None, timeout: float = 15.0) -> dict | list:
    """GET request to TDC API."""
    r = httpx.get(f"{TDC_BASE_URL}{path}", params=params, timeout=timeout, headers=_mcp_headers())
    _raise_with_body(r)
    return r.json()


def _post(path: str, data: dict | None = None, files: dict | None = None, timeout: float = 60.0) -> dict | list:
    """POST request to TDC API."""
    r = httpx.post(f"{TDC_BASE_URL}{path}", data=data, files=files, timeout=timeout, headers=_mcp_headers())
    _raise_with_body(r)
    return r.json()


def _call(method: str, path: str, timeout: float = 60.0, **kwargs) -> dict:
    """Request that returns the API's JSON error body instead of raising.

    The live-memory endpoints answer 4xx with an explanatory {"error": ...}
    (e.g. no cached results for a PID); surfacing that text is more useful to
    an MCP client than an HTTP exception.
    """
    try:
        headers = {**(kwargs.pop("headers", None) or {}), **_mcp_headers()}
        r = httpx.request(method, f"{TDC_BASE_URL}{path}", timeout=timeout, headers=headers, **kwargs)
    except httpx.TimeoutException:
        return {"error": f"No answer within {timeout:.0f}s - the server may still be working"}
    except httpx.HTTPError as e:
        return {"error": f"Request failed: {e}"}
    try:
        body = r.json()
    except ValueError:
        r.raise_for_status()
        return {"error": f"Unexpected non-JSON response ({r.status_code})"}
    if r.is_error and isinstance(body, dict) and "error" not in body:
        body["error"] = f"HTTP {r.status_code}"
    return body


# --- Status & Services ---


@mcp.tool()
def tdc_status() -> str:
    """Get the overall status of all TDC services (Sysmon, Rustinel, Detonator, Fibratus, LitterBox)."""
    status = _get("/api/status")
    lines = []
    for svc, info in status.items():
        online = info.get("online", False) if isinstance(info, dict) else False
        extra = ""
        if isinstance(info, dict):
            if "alerts_count" in info:
                extra = f" ({info['alerts_count']} alerts)"
            elif "data" in info and isinstance(info["data"], dict):
                extra = f" (in_use={info['data'].get('in_use', '?')})"
        lines.append(f"{'✓' if online else '✗'} {svc}{extra}")
    return "\n".join(lines)


@mcp.tool()
def tdc_service_launch(service: str) -> str:
    """Start/restart a TDC service on the VM.

    Args:
        service: Service name (sysmon, rustinel, fibratus, detonator, litterbox)
    """
    result = _post("/api/service/launch", data={"service": service})
    return json.dumps(result, indent=2)


# --- Sysmon Events ---


@mcp.tool()
def tdc_sysmon_events(
    event_id: Optional[str] = None,
    pid: Optional[int] = None,
    max_events: int = 50,
) -> str:
    """Query Sysmon events from the Windows Event Log on the analysis VM.

    Args:
        event_id: Filter by Sysmon Event ID(s), comma-separated (e.g. "1,3,11"). Common IDs: 1=ProcessCreate, 3=NetworkConnect, 5=ProcessTerminate, 7=ImageLoad, 8=CreateRemoteThread, 10=ProcessAccess, 11=FileCreate, 12/13=Registry, 22=DNSQuery
        pid: Filter by Process ID
        max_events: Maximum number of events to return (default 50)
    """
    params = {"max": max_events}
    if event_id:
        params["event_id"] = event_id
    if pid:
        params["pid"] = pid
    events = _get("/api/sysmon", params=params)
    if not events:
        return "No Sysmon events found."
    if isinstance(events, list) and events and events[0].get("error"):
        return f"Error: {events[0]['error']}"

    lines = []
    for ev in events:
        ts = ev.get("timestamp", "")[:19]
        eid = ev.get("event_id", "?")
        etype = ev.get("type", f"Event_{eid}")
        pid_val = ev.get("pid", "")
        image = (ev.get("image", "") or "").split("\\")[-1]
        detail = ""
        if eid == 1:
            detail = ev.get("commandline", "")[:120]
        elif eid == 3:
            detail = f"{ev.get('dst_ip', '')}:{ev.get('dst_port', '')}"
        elif eid == 11:
            detail = ev.get("target", "")[:100]
        elif eid == 22:
            detail = ev.get("query", "")
        elif eid == 7:
            detail = (ev.get("loaded_image", "") or "").split("\\")[-1]
        elif eid == 8:
            detail = f"src={ev.get('source_pid','')} -> tgt={ev.get('target_pid','')}"
        lines.append(f"[{ts}] EID:{eid} ({etype}) PID:{pid_val} {image} | {detail}")

    return f"{len(events)} events:\n" + "\n".join(lines)


@mcp.tool()
def tdc_sysmon_stats() -> str:
    """Get Sysmon event statistics - counts by event type from the last 500 events."""
    stats = _get("/api/sysmon/stats")
    if stats.get("error"):
        return f"Error: {stats['error']}"
    if stats.get("diagnostic"):
        return f"Diagnostic: {stats['diagnostic']}"

    entries = stats.get("stats", [])
    if not entries:
        return "No statistics available."

    total = sum(s["count"] for s in entries)
    lines = [f"Total: {total} events (last 500)"]
    for s in sorted(entries, key=lambda x: x["count"], reverse=True):
        lines.append(f"  EID {s['event_id']:>2}: {s['name']:<20} {s['count']:>4}")
    return "\n".join(lines)


# --- ETW Events ---


@mcp.tool()
def tdc_etw_events(
    channel: str = "security",
    max_events: int = 20,
    event_id: Optional[int] = None,
) -> str:
    """Query Windows ETW (Event Tracing for Windows) events from various log channels.

    Args:
        channel: One of sysmon, security, powershell, defender, wmi,
            task-scheduler, bits, dns-client, firewall, applocker, winrm,
            application (see tdc_etw_channels)
        max_events: Maximum events to return (default 20, max 500)
        event_id: Only events with this Windows Event ID
    """
    params = {"channel": channel, "max": max_events}
    if event_id:
        params["event_id"] = event_id
    data = _call("GET", "/api/etw/events", params=params, timeout=30.0)
    # The endpoint answers {"events": [...], "channel": ..., "note"/"error"}.
    if data.get("error"):
        return f"Error: {data['error']}"
    events = data.get("events") or []
    if not events:
        return data.get("note") or f"No ETW events from channel '{channel}'."
    lines = []
    for ev in events:
        ts = (ev.get("timestamp") or "")[:19]
        eid = ev.get("event_id", "?")
        msg = (ev.get("message") or "")[:150]
        lines.append(f"[{ts}] EID:{eid} {msg}")
    return f"{len(lines)} events from '{channel}':\n" + "\n".join(lines)


@mcp.tool()
def tdc_etw_channels() -> str:
    """List available ETW log channels and their availability status."""
    channels = _get("/api/etw/channels", params={"probe": "true"})
    lines = []
    for key, info in channels.items():
        avail = "✓" if info.get("available") else "✗"
        lines.append(f"{avail} {key:<16} {info.get('label', '')} - {info.get('description', '')[:80]}")
    return "\n".join(lines)


# --- Alerts ---


@mcp.tool()
def tdc_alerts(
    severity: Optional[str] = None,
    engine: Optional[str] = None,
    pid: Optional[int] = None,
    since: Optional[str] = None,
    detonated_only: bool = False,
    max_alerts: int = 30,
) -> str:
    """Query security alerts from the Rustinel/Fibratus/LitterBox detection engines, newest first.

    Args:
        severity: Filter by severity (critical, high, medium, low)
        engine: Filter by detection engine (e.g. sigma, yara, fibratus)
        pid: Filter by Process ID
        since: Only alerts at or after this ISO-8601 time (e.g. 2026-10-20T08:00:00Z)
        detonated_only: Only alerts attributed to a detonated sample
        max_alerts: Maximum alerts to return (default 30)
    """
    params = {"limit": max(1, min(max_alerts, 1000))}
    if severity:
        params["severity"] = severity
    if engine:
        params["engine"] = engine
    if pid:
        params["pid"] = pid
    if since:
        params["since"] = since
    if detonated_only:
        params["detonated"] = "true"
    alerts = _call("GET", "/api/alerts", params=params, timeout=120.0)
    if isinstance(alerts, dict) and alerts.get("error"):
        return f"Error: {alerts['error']}"
    if not alerts:
        return "No alerts found."
    lines = []
    for a in alerts:
        ts = (a.get("timestamp") or "")[:19]
        sev = (a.get("severity") or "?").upper()
        name = a.get("rule_name") or a.get("name") or "unknown"
        lines.append(f"[{ts}] [{sev}] {name} (engine={a.get('engine', '?')}, pid={a.get('pid', '')}, "
                     f"proc={a.get('process_name', '')}, id={a.get('id')})")
    return (f"{len(alerts)} alert(s), newest first - full event via tdc_alert_detail(id):\n"
            + "\n".join(lines))


@mcp.tool()
def tdc_alert_detail(alert_id: str) -> str:
    """Get one alert with its complete raw event (Sigma/YARA match, process, parent, rule).

    Args:
        alert_id: The alert id shown by tdc_alerts / tdc_sessions
    """
    d = _call("GET", f"/api/alerts/{alert_id}")
    if d.get("error"):
        return f"Error: {d['error']}"
    head = [f"{(d.get('severity') or '?').upper()} {d.get('rule_name')} [{d.get('engine')}] at {d.get('timestamp')}",
            f"Process: {d.get('process_name')} (PID {d.get('pid')}) {d.get('process_image') or ''}"]
    if d.get("command_line"):
        head.append(f"Command: {d['command_line'][:500]}")
    if d.get("parent_name") or d.get("parent_pid"):
        head.append(f"Parent: {d.get('parent_name')} (PID {d.get('parent_pid')}) {d.get('parent_command_line') or ''}"[:500])
    if d.get("rule_description"):
        head.append(f"Rule: {d['rule_description'][:400]}")
    if d.get("tags"):
        head.append("Tags: " + ", ".join(map(str, d["tags"])))
    return "\n".join(head) + "\n\nRaw event:\n" + json.dumps(d.get("raw") or {}, indent=1, default=str)[:6000]


@mcp.tool()
def tdc_sessions(gap_minutes: int = 10, limit: int = 10) -> str:
    """Group alerts into activity sessions (bursts separated by quiet periods), newest first.

    Good for "what happened during the last detonation": each session lists
    its time span, severity counts, the busiest processes and top rules.

    Args:
        gap_minutes: Minutes without alerts that end a session (default 10)
        limit: Number of sessions to return (default 10)
    """
    d = _call("GET", "/api/sessions", params={"gap": gap_minutes * 60, "limit": limit})
    if d.get("error"):
        return f"Error: {d['error']}"
    lines = [f"{d.get('total_sessions')} session(s) with a {gap_minutes} min gap; newest {len(d.get('sessions') or [])}:"]
    for sess in d.get("sessions") or []:
        sev = ", ".join(f"{k} {v}" for k, v in sorted(sess["severity"].items(), key=lambda x: -x[1]))
        lines.append(f"\n[{(sess['start'] or '')[:19]} .. {(sess['end'] or '')[:19]}] {sess['count']} alerts "
                     f"({sev}) in {sess['process_count']} process(es)")
        procs = ", ".join(f"{p['name']}({p['pid']}) x{p['alerts']}" for p in sess["processes"][:6])
        lines.append(f"  processes: {procs}")
        rules = "; ".join(f"{r['rule']} x{r['count']}" for r in sess["top_rules"][:5])
        lines.append(f"  rules: {rules}")
    return "\n".join(lines)


# --- Process Tree ---


@mcp.tool()
def tdc_processes(max_procs: int = 50) -> str:
    """Get the process tree showing active/monitored processes with threat counts.

    Args:
        max_procs: Maximum processes to return (default 50, sorted by threats)
    """
    procs = _get("/api/processes", params={"max": max_procs, "sort": "threats", "include_parents": "true"})
    if not procs:
        return "No processes found."

    lines = []
    for pid, proc in sorted(procs.items(), key=lambda x: x[1].get("activity", {}).get("threats", 0), reverse=True):
        name = proc.get("name", "?")
        threats = proc.get("activity", {}).get("threats", 0)
        image = proc.get("image", "")
        cmdline = proc.get("command_line", "")[:100]
        user = proc.get("user", "")
        status = "exited" if proc.get("exit_time") else "running"
        threat_marker = f" ⚠ {threats} threats" if threats > 0 else ""
        lines.append(f"PID {pid}: {name} [{status}]{threat_marker}")
        if image:
            lines.append(f"  Image: {image}")
        if cmdline:
            lines.append(f"  Cmd: {cmdline}")
        if user:
            lines.append(f"  User: {user}")
    return f"{len(procs)} processes:\n" + "\n".join(lines)


@mcp.tool()
def tdc_process_detail(pid: str) -> str:
    """Get detailed information about a specific process: identity, parent,
    activity counters, detonation attribution and its most recent alerts.

    Args:
        pid: Process ID (the newest process with that PID) or an instance key
            "<pid>@<start epoch>" for an earlier process that had the same PID
            (shown by tdc_process_graph / tdc_processes)
    """
    p = _call("GET", f"/api/processes/{pid}")
    if p.get("error"):
        return f"Process {pid}: {p['error']}"
    act = p.get("activity") or {}
    lines = [
        f"PID {p.get('pid')}" + (f" (instance {p['key']})" if p.get("key") and p["key"] != str(p.get("pid")) else "")
        + f": {p.get('name')} [{'exited ' + str(p.get('exit_time')) if p.get('exit_time') else 'running/unknown'}]",
        f"Image: {p.get('image')}",
        f"Command: {(p.get('command_line') or '')[:500]}",
        f"User: {p.get('user')}  Integrity: {p.get('integrity')}",
        f"Parent: {p.get('parent_name')} (PID {p.get('parent_pid')}"
        + (f", instance {p['parent_key']}" if p.get("parent_key") and p.get("parent_key") != str(p.get("parent_pid")) else "") + ")",
        f"Children: {', '.join(map(str, p.get('children') or [])) or '-'}",
        f"First/last seen: {p.get('first_seen')} / {p.get('last_seen')}",
        "Activity: " + ", ".join(f"{k} {v}" for k, v in act.items() if v),
    ]
    if p.get("detonated"):
        lines.append(f"Detonated: yes ({', '.join(p.get('detonation_sources') or [])})")
    alerts = sorted(p.get("alerts") or [], key=lambda a: a.get("timestamp") or "", reverse=True)
    if alerts:
        lines.append(f"\n{len(alerts)} alert(s), newest 15:")
        for a in alerts[:15]:
            lines.append(f"  [{(a.get('timestamp') or '')[:19]}] [{(a.get('severity') or '?').upper()}] "
                         f"{a.get('rule_name')} [{a.get('engine')}] id={a.get('id')}")
    return "\n".join(lines)


@mcp.tool()
def tdc_process_graph(pid: str, depth: int = 0, max_nodes: int = 150, at: Optional[str] = None) -> str:
    """Show the process tree around a PID: its ancestors, the PID itself and its
    descendants, with alerts, detonation marks, network connections, DNS queries
    and remote-thread (injection) edges per process.

    PIDs are reused by Windows: a plain PID means its newest process; pass `at`
    (e.g. an alert timestamp) for the process that had the PID at that time,
    or an instance key "<pid>@<start epoch>".

    Args:
        pid: Process ID or instance key to center the tree on
        depth: Descendant levels to include (0 = all)
        max_nodes: Cap on processes returned (default 150)
        at: Optional ISO-8601 time to pick the process that had this PID then
    """
    params = {"pid": pid, "down_depth": depth, "max_nodes": max_nodes}
    if at:
        params["at"] = at
    g = _call("GET", "/api/process-graph", params=params, timeout=60.0)
    if g.get("error"):
        return f"Error: {g['error']}"
    procs = g.get("processes") or {}
    if not procs:
        return f"No process data for PID {pid}."
    net, dns = {}, {}
    for ev in g.get("network") or []:
        net.setdefault(str(ev.get("key") or ev.get("pid")), set()).add(f"{ev.get('dst_ip')}:{ev.get('dst_port')}")
    for ev in g.get("dns") or []:
        dns.setdefault(str(ev.get("key") or ev.get("pid")), set()).add(ev.get("query") or "")
    inj = {}
    for ev in g.get("injections") or []:
        inj.setdefault(str(ev.get("source_key") or ev.get("source_pid")), set()).add(str(ev.get("target_pid")))

    def line(p, indent):
        marks = []
        if p.get("is_root"):
            marks.append("FOCUS")
        if p.get("detonated"):
            marks.append("DETONATED")
        if p.get("alerts_count"):
            marks.append(f"{p['alerts_count']} alert(s), max {p.get('severity')}")
        if p.get("exit_time"):
            marks.append("exited")
        inst = f", instance {p['key']}" if p.get("key") and p["key"] != str(p.get("pid")) else ""
        out = [f"{'  ' * indent}{'└ ' if indent else ''}{p.get('name') or '?'} (PID {p.get('pid')}{inst})"
               + (f"  [{'; '.join(marks)}]" if marks else "")]
        pad = "  " * indent + ("  " if indent else "") + "    "
        if p.get("command_line"):
            out.append(f"{pad}cmd: {p['command_line'][:160]}")
        key = str(p.get("key") or p.get("pid"))
        if net.get(key):
            out.append(f"{pad}net: {', '.join(sorted(net[key])[:8])}")
        if dns.get(key):
            out.append(f"{pad}dns: {', '.join(sorted(dns[key])[:8])}")
        if inj.get(key):
            out.append(f"{pad}remote thread into PID {', '.join(sorted(inj[key]))}")
        return out

    for k, p in procs.items():
        p.setdefault("key", k)
    roots = [p for p in procs.values() if str(p.get("parent_key") or p.get("parent_pid")) not in procs]
    lines, seen = [], set()

    def walk(p, indent):
        key = str(p.get("key"))
        if key in seen:
            return
        seen.add(key)
        lines.extend(line(p, indent))
        kids = [procs[str(c)] for c in p.get("children") or []
                if str(c) in procs and str(procs[str(c)].get("parent_key") or procs[str(c)].get("parent_pid")) == key]
        for k in sorted(kids, key=lambda k: k.get("first_seen") or ""):
            walk(k, indent + 1)

    for r in sorted(roots, key=lambda r: r.get("depth") or 0):
        walk(r, 0)
    header = f"{len(procs)} process(es) around {g.get('root_pid') or pid}" + (" (truncated)" if g.get("truncated") else "")
    return header + ":\n" + "\n".join(lines)


@mcp.tool()
def tdc_process_lookup(name: str) -> str:
    """Find running processes on the VM by (partial) image name, e.g. to get a PID
    for tdc_memory_scan.

    Args:
        name: Part of the image name, e.g. 'explorer' or 'rundll32'
    """
    d = _call("GET", "/api/process/lookup", params={"name": name})
    if d.get("error"):
        return f"Error: {d['error']}"
    if not d.get("matches"):
        return f"No running process matches '{name}'."
    return f"{d['count']} match(es):\n" + "\n".join(
        f"  PID {m['pid']}: {m['name']} ({m.get('memory', '?')})" for m in d["matches"])


# --- Submissions & Detonation ---


# The six posture switches in the order the API lists them: name, group, and the value that puts the box in
# the workbench posture. The texts are a copy of webui/driver_posture.py SWITCHES (this server does not import
# the web UI); tests/test_mcp.py holds the two together.
_POSTURE_ORDER = (("testsigning", "visible", True), ("kernel_debug", "visible", True),
                  ("makemeppl", "visible", True), ("secure_boot", "capable", False),
                  ("hvci", "capable", False), ("blocklist", "capable", False))
_POSTURE_MEANS = {
    "testsigning": "test signing is on: Windows draws a watermark and a sample can read the code-integrity options",
    "kernel_debug": "kernel debugging is on: every process can read KdDebuggerEnabled",
    "makemeppl": "MakeMePPL is loaded: a sample that lists the kernel modules sees a tool driver",
    "secure_boot": "Secure Boot is off: unsigned boot components and test-signed drivers can load",
    "hvci": "HVCI is off: drivers that memory integrity would refuse can load",
    "blocklist": "the vulnerable-driver blocklist is off: drivers Microsoft denies can load",
}
_POSTURE_STANCES = {
    "workbench": "a switch a sample can see is on - a sample detonated now sees it and behaves differently, "
                 "so a submission has to acknowledge it",
    "unread": "a switch a sample could see could not be read - whether a sample sees a difference is not known",
    "capable": "a switch that only loosens what may load stands away from a detonation chamber; a sample sees "
               "nothing different from a normal box",
    "detonation": "a sample sees nothing different and nothing is loosened: the detonation posture",
}


@mcp.tool()
def tdc_posture() -> str:
    """Read the posture of the box: which stance it stands in and each of the six switches.

    The stance says what a sample would see: 'workbench' (a switch a sample can see is on: test signing,
    kernel debugging, a loaded MakeMePPL - a sample behaves differently, and tdc_submit_file refuses
    until acknowledged), 'unread' (such a switch could not be read), 'capable' (Secure Boot, HVCI or the driver
    blocklist is off: a switch that only loosens what may load stands away from a detonation chamber, a sample
    sees nothing; with Secure Boot on the workbench posture cannot be switched on yet) or 'detonation'. A switch
    nothing could read is 'not read' with the reason, never 'off'. This only reads; no tool changes the posture - that is the
    button of the web UI's DASHBOARD behind its warning, a script run in the guest and a make target on the host.
    """
    r = _get("/api/posture")
    if not isinstance(r, dict):
        return "Unexpected answer from /api/posture"
    if r.get("error"):
        return f"Error: {r['error']}"
    stance = r.get("stance")
    said = _POSTURE_STANCES.get(stance, "not a stance this server knows")
    if stance == "capable" and r.get("secure_boot") is True:
        said += ". Secure Boot is on, so the workbench posture cannot be switched on yet."
    lines = [f"Stance: {stance or '?'} - {said}"]
    detail = r.get("detail") if isinstance(r.get("detail"), dict) else {}
    for name, group, workbench in _POSTURE_ORDER:
        value = r.get(name)
        if not isinstance(value, bool):
            lines.append(f"  {name} ({group}): not read: {_one_line(detail.get(name) or 'no reason given', 200)}")
            continue
        line = f"  {name} ({group}): {'on' if value else 'off'}"
        if value is workbench:
            line += f" - {_POSTURE_MEANS[name]}"
        lines.append(line)
    lines.append(f"Read at: {r.get('read_at') or '?'}")
    return "\n".join(lines)


def _post_submit(data: dict, files: dict, timeout: float) -> dict:
    """POST /api/submit; the one 4xx it answers as a body is the posture refusal, every other one raises."""
    r = httpx.post(f"{TDC_BASE_URL}/api/submit", data=data, files=files, timeout=timeout, headers=_mcp_headers())
    if r.status_code == 409:
        try:
            body = r.json()
        except ValueError:
            body = None
        if isinstance(body, dict) and body.get("posture_refused"):
            return body
    _raise_with_body(r)
    return r.json()


def _posture_refusal_text(body: dict) -> str:
    visible = [n for n in (body.get("visible") or []) if isinstance(n, str)]
    lines = [f"Not submitted: nothing was detonated. The box stands in the {body.get('stance') or 'workbench'} "
             "posture, and a sample detonated now sees this and behaves differently:"]
    lines += [f"  {name}: {_POSTURE_MEANS.get(name, 'on')}" for name in visible]
    lines.append("To detonate anyway, call tdc_submit_file again with acknowledge_posture=True; the result will "
                 "carry the posture. tdc_posture shows all six switches.")
    return "\n".join(lines)


@mcp.tool()
def tdc_submit_file(file_path: str, target: str = "both", acknowledge_posture: bool = False) -> str:
    """Submit a malware sample for detonation and analysis.

    The file is sent to DetonatorAgent for execution and optionally to LitterBox for
    static+dynamic analysis. Sysmon, Rustinel, and Fibratus will monitor the execution.

    While the box stands in the workbench posture (see tdc_posture) a sample would see test signing, kernel
    debugging or a MakeMePPL driver, so the submission is refused with the switches named and nothing is
    detonated. Acknowledging it detonates anyway, and the submission carries the posture it was made in.

    Args:
        file_path: Local path to the file to submit
        target: Where to submit - 'agent' (execute only), 'litterbox' (analyze only), 'both' (default)
        acknowledge_posture: True to detonate although the box stands in the workbench posture (default False)
    """
    if not os.path.isfile(file_path):
        return f"Error: File not found: {file_path}"

    filename = os.path.basename(file_path)
    with open(file_path, "rb") as f:
        files = {"file": (filename, f)}
        data = {"target": target}
        if acknowledge_posture:
            data["acknowledge_posture"] = "1"
        # target=both runs agent, upload, static and dynamic analysis in one
        # request (up to ~11 min); a shorter client timeout reported a failure
        # for a detonation that had in fact started.
        result = _post_submit(data, files, timeout=720.0)
    if isinstance(result, dict) and result.get("posture_refused"):
        return _posture_refusal_text(result)
    return json.dumps(result, indent=2, default=str)


@mcp.tool()
def tdc_submissions() -> str:
    """List all submitted samples and their status."""
    subs = _get("/api/submissions")
    if not subs:
        return "No submissions found."
    if isinstance(subs, dict) and subs.get("error"):
        return f"Error: {subs['error']}"

    lines = []
    entries = subs if isinstance(subs, list) else subs.get("submissions", [])
    for sub in entries[:30]:
        ts = sub.get("timestamp", "")[:19]
        fname = sub.get("filename", "?")
        sha = sub.get("sha256", "")[:16]
        pid = sub.get("agent_pid", "")
        verdict = (sub.get("verdict") or {}).get("label") if isinstance(sub.get("verdict"), dict) else sub.get("verdict")
        lines.append(f"[{ts}] {fname} (sha256={sha}...) agent={sub.get('agent_status') or '-'} "
                     f"litterbox={sub.get('litterbox_status') or '-'} pid={pid}"
                     + (f" verdict={verdict}" if verdict else ""))
    return f"{len(entries)} submissions:\n" + "\n".join(lines)


def _pipe_user_label(pipes: list):
    """Formatter for the process keys in named_pipes created_by/connected_by.

    "<pid>?" (the sample, whose ProcessCreate Sysmon missed) reads "<pid> (sample)".
    "<pid>@<epoch>" instance keys shrink to the plain PID, unless two instances
    of that PID appear among these pipes - then the full key tells them apart.
    """
    instances: dict = {}
    for p in pipes:
        for k in (p.get("created_by") or []) + (p.get("connected_by") or []):
            pid, at, _ = str(k).partition("@")
            if at:
                instances.setdefault(pid, set()).add(str(k))

    def show(key) -> str:
        key = str(key)
        if key.endswith("?"):
            return f"{key[:-1]} (sample)"
        pid = key.partition("@")[0]
        return key if len(instances.get(pid, ())) > 1 else pid
    return show


@mcp.tool()
def tdc_detonation_results(sha256: Optional[str] = None, pid: Optional[int] = None,
                           filename: Optional[str] = None) -> str:
    """Get the combined verdict and results of a detonation: overall verdict with
    reasons, EDR alerts, memory evidence (live scan + exit dump), network beaconing,
    LitterBox and the sample's stdout/stderr.

    Args:
        sha256: SHA256 hash of the sample
        pid: Process ID from detonation
        filename: Sample file name (improves alert matching)
    """
    params = {k: v for k, v in {"sha256": sha256, "pid": pid, "filename": filename}.items() if v}
    if not params:
        return "Give sha256 and/or pid (see tdc_submissions)."
    d = _call("GET", "/api/detonation/results", params=params, timeout=60.0)
    if d.get("error"):
        return f"Error: {d['error']}"
    v = d.get("verdict") or {}
    lines = [f"VERDICT: {v.get('label')} (score {v.get('score')})"]
    lines += [f"  - {r}" for r in (v.get("reasons") or [])[:10]]
    me = d.get("memory_evidence")
    if isinstance(me, dict):
        lines.append(f"\nMemory evidence: {me.get('label')} ({me.get('score')})"
                     + (f" - {me['note']}" if me.get("note") else ""))
    nb = d.get("network_beaconing")
    if isinstance(nb, dict) and nb.get("evidence_findings"):
        lines.append(f"Network beaconing: {len(nb['evidence_findings'])} periodic destination(s)")
    np_ = d.get("named_pipes")
    if isinstance(np_, dict) and np_.get("available") is False:
        lines.append(f"Named pipes: unavailable ({np_.get('reason') or 'unknown reason'})")
    elif isinstance(np_, dict) and np_.get("available"):
        pipes = np_.get("pipes") or []
        families = list(dict.fromkeys(p["family"] for p in pipes if p.get("family")))
        lines.append(f"Named pipes: {len(pipes)}"
                     + (f" (families {', '.join(families)})" if families else "")
                     + (" [truncated]" if np_.get("truncated") else ""))
        show = _pipe_user_label(pipes)
        for p in [p for p in pipes if p.get("family") or p.get("flags")][:10]:
            users = [f"{role} by {', '.join(show(k) for k in p.get(field) or [])}"
                     for field, role in (("created_by", "created"), ("connected_by", "connected"))
                     if p.get(field)]
            lines.append(f"  {p.get('pipe')}" + (f" [{p['family']}]" if p.get("family") else "")
                         + (f" {', '.join(p['flags'])}" if p.get("flags") else "")
                         + (f" - {', '.join(users)}" if users else ""))
    ec = d.get("exit_capture_result")
    if isinstance(ec, dict):
        lines.append(f"Exit capture: {'observed' if ec.get('observed') else ec.get('status') or 'no dump'}")
    alerts = d.get("fibratus_alerts") or []
    lines.append(f"\nEDR alerts: {d.get('fibratus_alert_count', 0)}")
    for a in alerts[:10]:
        lines.append(f"  [{(a.get('timestamp') or '')[:19]}] [{(a.get('severity') or '?').upper()}] "
                     f"{a.get('rule_name')} ({a.get('process_name')} PID {a.get('pid')}) id={a.get('id')}")
    edr = d.get("edr_status") or {}
    lines.append(f"EDR online: fibratus={edr.get('fibratus_online')} rustinel={edr.get('rustinel_online')}; "
                 f"LitterBox online={d.get('litterbox_online')}")
    for key, label in (("litterbox_static", "LitterBox static"), ("litterbox_dynamic", "LitterBox dynamic")):
        if d.get(key):
            lines.append(f"{label}: {json.dumps(d[key], default=str)[:600]}")
    ex = ((d.get("agent") or {}).get("execution") or {})
    if ex.get("stdout") or ex.get("stderr"):
        lines.append(f"\nSample stdout: {(ex.get('stdout') or '')[:800]}")
        if ex.get("stderr"):
            lines.append(f"Sample stderr: {ex['stderr'][:800]}")
    ready = d.get("ready") or {}
    pending = [k for k, ok in ready.items() if not ok]
    if pending:
        lines.append(f"\nStill pending: {', '.join(pending)} (poll again)")
    lines.append("Memory details: tdc_detonation_memory(pid, sha256)")
    return "\n".join(lines)


# --- Scanning ---


@mcp.tool()
def tdc_scan_threatcheck(file_path: str) -> str:
    """Run ThreatCheck against a file to find AV signature detection offsets.

    Splits the file binary to identify exactly which bytes trigger Windows Defender.

    Args:
        file_path: Local path to the file to scan
    """
    if not os.path.isfile(file_path):
        return f"Error: File not found: {file_path}"

    with open(file_path, "rb") as f:
        files = {"file": (os.path.basename(file_path), f)}
        result = _post("/api/scan/threatcheck", files=files, timeout=180.0)
    return json.dumps(result, indent=2, default=str)[:4000]


@mcp.tool()
def tdc_scan_defendercheck(file_path: str) -> str:
    """Run DefenderCheck against a file to identify detection signatures.

    Args:
        file_path: Local path to the file to scan
    """
    if not os.path.isfile(file_path):
        return f"Error: File not found: {file_path}"

    with open(file_path, "rb") as f:
        files = {"file": (os.path.basename(file_path), f)}
        result = _post("/api/scan/defendercheck", files=files, timeout=180.0)
    return json.dumps(result, indent=2, default=str)[:4000]


@mcp.tool()
def tdc_scan_ember(
    file_path: str,
    model: str = "EMBER2024_all",
    threshold: float = 0.5,
) -> str:
    """Score a file with an EMBER2024 (thrember) LightGBM ML classifier.

    Extracts EMBERv3 static features and returns a malicious probability (0..1)
    plus a benign/malicious verdict. Works on PE/ELF/PDF/APK samples.

    Args:
        file_path: Local path to the file to scan
        model: Benchmark model to use. One of EMBER2024_all, EMBER2024_PE,
            EMBER2024_Win32, EMBER2024_Win64, EMBER2024_Dot_Net, EMBER2024_ELF,
            EMBER2024_PDF, EMBER2024_APK (default EMBER2024_all)
        threshold: Malicious decision threshold (default 0.5)
    """
    if not os.path.isfile(file_path):
        return f"Error: File not found: {file_path}"

    with open(file_path, "rb") as f:
        files = {"file": (os.path.basename(file_path), f)}
        data = {"model": model, "threshold": str(threshold)}
        result = _post("/api/scan/ember", data=data, files=files, timeout=180.0)
    return json.dumps(result, indent=2, default=str)[:4000]


@mcp.tool()
def tdc_scan_capa(file_path: str) -> str:
    """Detect capabilities in a file with Mandiant capa (static, ATT&CK-mapped).

    Identifies what a PE/.NET/ELF/shellcode sample can do (e.g. process injection,
    persistence, C2) and maps findings to MITRE ATT&CK and the Malware Behavior
    Catalog. Complements tdc_scan_ember (which gives an ML malicious score).

    Args:
        file_path: Local path to the file to analyze
    """
    if not os.path.isfile(file_path):
        return f"Error: File not found: {file_path}"

    with open(file_path, "rb") as f:
        files = {"file": (os.path.basename(file_path), f)}
        result = _post("/api/scan/capa", files=files, timeout=360.0)
    return json.dumps(result, indent=2, default=str)[:6000]


# --- PE Analysis ---


@mcp.tool()
def tdc_pe_analyze(path: str) -> str:
    """Analyze a PE file in the VM - headers, security flags, sections, imports, IOC flags.

    Args:
        path: File path inside the analysis VM (e.g. a sample path from
            tdc_submissions or a dump path from tdc_memory_dump)
    """
    result = _call("GET", "/api/file/pe", params={"path": path}, timeout=120.0)
    if result.get("error"):
        return f"Error: {result['error']}"

    fh = result.get("file_header") or {}
    oh = result.get("optional_header") or {}
    output = [
        f"Machine: {fh.get('machine', '?')}  Type: {'DLL' if fh.get('is_dll') else 'EXE'}",
        f"Compiled: {fh.get('timestamp_utc', '?')}",
        f"Subsystem: {oh.get('subsystem_name', '?')}  Entry point: {oh.get('entry_point', '?')}",
        f"ASLR={oh.get('aslr')} DEP={oh.get('dep_nx')} CFG={oh.get('cfg')}  "
        f"Total entropy: {result.get('total_entropy')}",
    ]
    sections = result.get("sections") or []
    if sections:
        output.append(f"\nSections ({len(sections)}):")
        for sec in sections:
            output.append(f"  {sec.get('name','?'):<10} VSize={sec.get('virtual_size',0):>8}  "
                          f"RSize={sec.get('raw_size',0):>8}  Entropy={sec.get('entropy',0):.2f}"
                          + ("  RWX" if sec.get("rwx_warning") else ""))
    imports = result.get("imports") or []
    if imports:
        output.append(f"\nImports ({result.get('dll_count')} DLLs, {result.get('import_count')} functions):")
        for imp in imports[:10]:
            output.append(f"  {imp.get('dll','?')}: {imp.get('count', 0)} functions")
    flags = result.get("flags") or []
    if flags:
        output.append(f"\nIOC flags ({len(flags)}):")
        for f in flags[:15]:
            output.append(f"  [{f.get('severity','?').upper()}] {f.get('detail','')}")
    det = (result.get("detection") or {}).get("detections") or []
    if det:
        output.append("\nDetections: " + ", ".join(d.get("name", "?") for d in det[:8]))
    return "\n".join(output)


# --- Search (unified) ---


@mcp.tool()
def tdc_search(query: str) -> str:
    """Search across all TDC data - processes, alerts, sysmon events - for a keyword.

    Useful for finding all activity related to a specific malware, tool name, IP, domain, etc.

    Args:
        query: Search term (e.g. 'mimikatz', 'powershell', '192.168.1.100', 'cmd.exe')
    """
    q = query.lower()
    results = {"processes": [], "alerts": [], "sysmon_events": []}

    # Search processes
    results["submissions"] = []
    procs = _get("/api/processes", params={"max": 0, "min_threats": 0, "sort": "threats",
                                           "include_parents": "true"}, timeout=60.0)
    for pid, proc in procs.items():
        searchable = " ".join([
            proc.get("name", ""), proc.get("image", ""),
            proc.get("command_line", ""), proc.get("user", ""), str(pid)
        ]).lower()
        if q in searchable:
            results["processes"].append({
                "pid": pid, "name": proc.get("name"),
                "cmdline": proc.get("command_line", "")[:150],
                "threats": proc.get("activity", {}).get("threats", 0),
            })

    # Search alerts
    alerts = _get("/api/alerts", timeout=120.0)  # full list, tens of MB
    for a in alerts:
        searchable = " ".join(str(x or "") for x in [
            a.get("rule_name"), a.get("process_name"), a.get("process_image"),
            a.get("command_line"), a.get("parent_command_line"), a.get("pid"),
            json.dumps(a.get("raw", {}), default=str),
        ]).lower()
        if q in searchable:
            results["alerts"].append({
                "timestamp": (a.get("timestamp") or "")[:19],
                "severity": a.get("severity"),
                "name": a.get("rule_name"),
                "pid": a.get("pid"),
                "process": a.get("process_name"),
            })

    # Search sysmon events
    events = _get("/api/sysmon", params={"max": 1000}, timeout=60.0)
    for ev in events if isinstance(events, list) else []:
        searchable = " ".join([
            ev.get("image", ""), ev.get("commandline", ""),
            ev.get("type", ""), ev.get("target", ""),
            ev.get("query", ""), ev.get("dst_ip", ""),
            ev.get("loaded_image", ""), str(ev.get("pid", "")),
        ]).lower()
        if q in searchable:
            results["sysmon_events"].append({
                "timestamp": ev.get("timestamp", "")[:19],
                "event_id": ev.get("event_id"),
                "type": ev.get("type"),
                "pid": ev.get("pid"),
                "image": (ev.get("image", "") or "").split("\\")[-1],
                "detail": ev.get("commandline", ev.get("target", ev.get("query", "")))[:100],
            })

    subs = _get("/api/submissions")
    for sub in subs if isinstance(subs, list) else subs.get("submissions", []):
        if q in " ".join(str(sub.get(k) or "") for k in ("filename", "sha256", "agent_pid", "file_path")).lower():
            results["submissions"].append(sub)

    # Format output
    lines = [f"Search results for '{query}':"]
    if results["submissions"]:
        lines.append(f"\n--- Submissions ({len(results['submissions'])}) ---")
        for sub in results["submissions"][:10]:
            lines.append(f"  [{(sub.get('timestamp') or '')[:19]}] {sub.get('filename')} "
                         f"pid={sub.get('agent_pid')} sha256={(sub.get('sha256') or '')[:16]}...")

    if results["processes"]:
        lines.append(f"\n--- Processes ({len(results['processes'])}) ---")
        for p in results["processes"][:15]:
            threat_mark = f" ⚠{p['threats']}" if p["threats"] > 0 else ""
            lines.append(f"  PID {p['pid']}: {p['name']}{threat_mark} | {p['cmdline']}")

    if results["alerts"]:
        lines.append(f"\n--- Alerts ({len(results['alerts'])}) ---")
        for a in results["alerts"][:20]:
            lines.append(f"  [{a['timestamp']}] [{a['severity']}] {a['name']} (pid={a['pid']} {a['process']})")

    if results["sysmon_events"]:
        lines.append(f"\n--- Sysmon Events ({len(results['sysmon_events'])}) ---")
        for ev in results["sysmon_events"][:20]:
            lines.append(f"  [{ev['timestamp']}] EID:{ev['event_id']} ({ev['type']}) PID:{ev['pid']} {ev['image']} | {ev['detail']}")

    total = sum(len(v) for v in results.values())
    if total == 0:
        return f"No results found for '{query}'."

    lines.append(f"\nTotal: {total} matches")
    return "\n".join(lines)


# --- PowerShell Commands ---


@mcp.tool()
def tdc_powershell_activity(pid: Optional[int] = None, max_events: int = 30) -> str:
    """Get PowerShell execution activity from Sysmon (ProcessCreate events with powershell).

    Args:
        pid: Optional PID to filter (shows powershell launched by this process)
        max_events: Maximum events to return
    """
    events = []
    if pid:
        # The process itself (if it is PowerShell) and everything it started.
        events += _get("/api/sysmon", params={"event_id": "1", "pid": pid, "max": 50})
        events += _get("/api/sysmon", params={"event_id": "1", "parent_pid": pid, "max": 500}, timeout=60.0)
    else:
        events = _get("/api/sysmon", params={"event_id": "1", "max": 1000}, timeout=60.0)
    events = [e for e in events if isinstance(e, dict) and "error" not in e]
    if not events or not isinstance(events, list):
        return "No Sysmon ProcessCreate events available."

    ps_events = []
    for ev in events:
        image = (ev.get("image", "") or "").lower()
        cmdline = (ev.get("commandline", "") or "").lower()
        if "powershell" not in image and "powershell" not in cmdline and "pwsh" not in image:
            continue
        if pid and str(ev.get("pid")) != str(pid) and str(ev.get("parent_pid")) != str(pid):
            continue
        ps_events.append(ev)

    if not ps_events:
        return "No PowerShell activity found."

    lines = [f"{len(ps_events)} PowerShell executions:"]
    for ev in ps_events[:max_events]:
        ts = ev.get("timestamp", "")[:19]
        epid = ev.get("pid", "?")
        ppid = ev.get("parent_pid", "?")
        cmd = ev.get("commandline", "")[:200]
        user = ev.get("user", "")
        lines.append(f"\n[{ts}] PID:{epid} (parent:{ppid}) User:{user}")
        lines.append(f"  {cmd}")

    return "\n".join(lines)


# --- Live memory (Aether, Process Dump, exit capture, evidence model) ---


def _fmt_evidence(ev: dict, limit: int = 8) -> list[str]:
    """Render a memory-evidence verdict as readable lines."""
    lines = [f"Verdict: {ev.get('label')} (score {ev.get('score')}; "
             f"suspicious >= {ev.get('thresholds', {}).get('suspicious')}, "
             f"malicious >= {ev.get('thresholds', {}).get('malicious')})"]
    if ev.get("note"):
        lines.append(f"Note: {ev['note']}")
    if ev.get("suppressed_count"):
        lines.append(f"{ev['suppressed_count']} finding(s) suppressed by the host baseline")
    for f in (ev.get("findings") or [])[:limit]:
        if not f.get("score"):
            continue
        why = [f"confidence {f.get('confidence')}"]
        if (f.get("samples") or 1) > 1:
            why.append(f"seen {f.get('seen_in')}/{f.get('samples')} samples")
        if f.get("corroborated_by"):
            why.append("corroborated by " + ", ".join(f["corroborated_by"]))
        lines.append(f"  {f['score']:5.2f}  {f.get('label')} [{f.get('source')}] - "
                     f"{(f.get('detail') or '')[:120]} ({'; '.join(why)})")
    return lines


@mcp.tool()
def tdc_memory_scan(pid: int, samples: int = 3, interval: int = 3) -> str:
    """Scan a running process's memory with Aether and score the findings.

    Repeated sampling separates findings that persist from memory that only
    briefly looked suspicious. The verdict comes from TDC's evidence model
    (evidence class, persistence, corroboration, host baseline), not from
    Aether's own severity labels.

    Args:
        pid: Process ID inside the analysis VM
        samples: Number of scans (1-10, default 3)
        interval: Seconds between scans (default 3)
    """
    result = _call("POST", "/api/scan/aether",
                   data={"pid": pid, "samples": samples, "interval": interval},
                   # server worst case: 180 s per sample plus the pauses
                   timeout=60.0 + samples * 180 + max(0, samples - 1) * min(interval, 30))
    if result.get("error"):
        return f"Error: {result['error']}"
    head = [f"Aether scan of PID {pid} ({result.get('process') or '?'}), "
            f"{result.get('samples')} sample(s)"]
    if result.get("observed") is False:
        head.append(result.get("observation_note") or "Nothing observed.")
    return "\n".join(head + _fmt_evidence(result.get("evidence") or {}))


@mcp.tool()
def tdc_memory_dump(pid: int, ignore_clean_db: bool = False) -> str:
    """Dump a running process's memory components to disk with Process Dump.

    Modules matching the clean-hash database are skipped, so the dump holds
    what is new on the box: unpacked payloads, hidden modules and header-less
    code chunks. Returned paths can be passed to tdc_file_map.

    Args:
        pid: Process ID inside the analysis VM
        ignore_clean_db: Also dump known-good modules (default False)
    """
    result = _call("POST", "/api/scan/processdump",
                   data={"pid": pid, "ignore_clean_db": str(ignore_clean_db).lower()},
                   timeout=360.0)
    if result.get("error"):
        return f"Error: {result['error']}"
    lines = [f"{result.get('dump_count')} dump(s) in {result.get('output_dir')}: "
             f"{result.get('hidden_modules')} hidden module(s), "
             f"{result.get('code_chunks')} code chunk(s)"
             + (f", {result['host_code_chunks']} host-explained chunk(s) (emulator cache)"
                if result.get("host_code_chunks") else "")]
    for d in (result.get("dumps") or [])[:40]:
        tag = f" [host: {d['host_class']}]" if d.get("host_class") else ""
        lines.append(f"  {d.get('kind'):13} {d.get('arch') or '':4} {d.get('size'):>9}  {d.get('path')}{tag}")
    return "\n".join(lines)


@mcp.tool()
def tdc_memory_evidence(pid: int) -> str:
    """Re-score every cached memory result for a PID across all sources.

    Combines Aether, Process Dump, exit-capture and beacon scanners into one
    verdict. Use after a detonation or after changing the host baseline.

    Args:
        pid: Process ID the results were recorded under
    """
    result = _call("POST", "/api/memory/evidence", data={"pid": pid}, timeout=60.0)
    if result.get("error"):
        return f"Error: {result['error']}"
    head = [f"PID {pid} ({result.get('process') or '?'}) - sources: "
            + ", ".join(result.get("sources") or [])]
    return "\n".join(head + _fmt_evidence(result.get("evidence") or {}, limit=12))


@mcp.tool()
def tdc_detonation_memory(pid: int, sha256: str = "") -> str:
    """Memory results of a detonation: live scans, exit capture, beaconing.

    Includes the analysis of the exit-time memory dump, which covers samples
    that terminated before any live scanner could reach them.

    Args:
        pid: PID returned by tdc_submit
        sha256: Sample hash (optional, helps match cached results)
    """
    params = {"pid": pid}
    if sha256:
        params["sha256"] = sha256
    d = _call("GET", "/api/detonation/results", params=params, timeout=60.0)
    lines = []
    ev = d.get("memory_evidence")
    if ev:
        lines.append("Sources: " + ", ".join(ev.get("sources_present") or []))
        lines += _fmt_evidence(ev, limit=12)
    else:
        lines.append("No memory results yet (scans run for ~1-2 minutes after detonation).")
    ec = d.get("exit_capture_result") or {}
    if ec.get("captured"):
        lines.append(f"Exit capture: {len(ec.get('artifacts') or [])} artifact(s) extracted")
        for a in (ec.get("artifacts") or [])[:10]:
            lines.append(f"  {a.get('kind'):18} {a.get('size'):>9}  {a.get('path')}")
    net = d.get("network_beaconing") or {}
    if net.get("available"):
        lines.append(f"Network: {net.get('connections')} connection(s) to "
                     f"{len(net.get('endpoints') or [])} endpoint(s)")
    return "\n".join(lines)


@mcp.tool()
def tdc_memory_baseline(action: str = "status", names: str = "") -> str:
    """Inspect or manage the host memory baseline.

    The baseline holds findings this host produces on its own (framework
    strings, pointer tables in explorer.exe ...). They stop counting as
    evidence. Capture only while the box is clean.

    Args:
        action: "status", "capture" (named processes), "sweep" (every process,
            runs in background) or "clear"
        names: Comma-separated image names for "capture" (default: the usual
            noisy processes)
    """
    if action == "status":
        d = _call("GET", "/api/memory/baseline")
        if d.get("stale"):
            return f"Baseline OUTDATED: {d.get('note')} ({d.get('stale_keys')} old key(s) ignored)"
        return (f"Baseline: {d.get('total')} key(s), updated {d.get('updated')}\n"
                + json.dumps(d.get("by_kind"), indent=2))
    if action == "capture":
        d = _call("POST", "/api/memory/baseline/capture",
                  data={"names": names} if names else {}, timeout=4500.0)
        if d.get("error"):
            return f"Error: {d['error']}"
        return (f"Captured {d.get('captured')} new key(s); total {d['baseline']['total']}\n"
                + "\n".join(f"  {s['process']} (PID {s['pid']}): {s['new_keys']} new"
                            for s in d.get("scanned") or []))
    if action == "sweep":
        d = _call("POST", "/api/memory/sweep", data={"aether": "true", "baseline": "true"})
        return "Baseline sweep started; check with tdc_memory_sweep_status." if d.get("started") \
            else f"Error: {d.get('error')}"
    if action == "clear":
        d = _call("DELETE", "/api/memory/baseline", timeout=15.0)
        return f"Error: {d['error']}" if d.get("error") else "Baseline cleared."
    return "Unknown action (use status, capture, sweep or clear)."


@mcp.tool()
def tdc_memory_sweep(dump_unknown: bool = False) -> str:
    """Start a background memory sweep of every process in the VM.

    Each process is scored against the host baseline. Takes several minutes;
    poll with tdc_memory_sweep_status.

    Args:
        dump_unknown: Also run Process Dump -system (slow, writes many files)
    """
    d = _call("POST", "/api/memory/sweep",
              data={"aether": "true", "processdump": str(dump_unknown).lower()})
    return "Sweep started." if d.get("started") else f"Error: {d.get('error')}"


@mcp.tool()
def tdc_memory_sweep_status() -> str:
    """Progress or result of the last memory sweep."""
    d = _call("GET", "/api/memory/sweep")
    if d.get("running"):
        return f"Sweep running for {d.get('elapsed_s')}s."
    if d.get("error"):
        return f"Sweep failed: {d['error']}"
    r = d.get("result")
    if not r:
        return "No sweep has run yet."
    flagged = [p for p in r.get("processes") or [] if p.get("score")]
    lines = [f"{r['mode']} sweep: {r['processes_seen']} processes in {r['duration_s']}s; "
             f"{len(flagged)} with findings beyond the baseline"]
    if r.get("excluded_host_tools"):
        lines.append("Excluded host tools: " + ", ".join(e["process"] for e in r["excluded_host_tools"]))
    for p in flagged[:20]:
        lines.append(f"  {p['label']:10} {p['score']:5}  {p['process']} (PID {p['pid']})")
        for reason in p.get("reasons", [])[:2]:
            lines.append(f"      {reason}")
    return "\n".join(lines)


@mcp.tool()
def tdc_file_map(path: str) -> str:
    """Structure overview of a PE/ELF file in the VM (sections, directories, imports).

    Works on dumped artifacts too, e.g. paths returned by tdc_memory_dump.

    Args:
        path: File path inside the analysis VM
    """
    d = _call("GET", "/api/file/visualize", params={"path": path, "rows": 64}, timeout=60.0)
    if d.get("error"):
        return f"Error: {d['error']}"
    lines = [f"{d.get('filename')}: {d.get('format')}, {d.get('file_size')} bytes, "
             f"entropy {d.get('total_entropy')}"]
    if d.get("parse_error"):
        lines.append(f"Parse error: {d['parse_error']}")
    for r in d.get("regions") or []:
        lines.append(f"  {r['offset']:#010x} {r['size']:>9}  {r['name']}")
    for t in (d.get("import_tree") or [])[:15]:
        susp = f", {t['suspicious_count']} suspicious" if t.get("suspicious_count") else ""
        lines.append(f"  import {t['dll']} ({t['count']}{susp})")
    return "\n".join(lines)


# --- File inspection (paths inside the VM) ---


@mcp.tool()
def tdc_file_hex(path: str, offset: int = 0, length: int = 256) -> str:
    """Hex dump of a file in the VM (e.g. at an offset reported by ThreatCheck,
    tdc_pe_analyze or tdc_file_map).

    Args:
        path: File path inside the analysis VM
        offset: Start offset in bytes (decimal)
        length: Number of bytes, at most 4096
    """
    d = _call("GET", "/api/file/hex",
              params={"path": path, "offset": max(0, offset), "bytes": max(1, min(length, 4096))})
    if d.get("error"):
        return f"Error: {d['error']}"
    return (f"{path} @ {d.get('offset')} ({d.get('bytes_shown')} of {d.get('size', '?')} bytes)\n"
            + (d.get("hex") or ""))


@mcp.tool()
def tdc_pe_section(path: str, index: int, max_bytes: int = 1024) -> str:
    """Inspect one PE section: characteristics, entropy, hex dump and its
    ASCII/UTF-16 strings. Section indexes come from tdc_pe_analyze.

    Args:
        path: PE file path inside the analysis VM
        index: Section index (0-based)
        max_bytes: Bytes of the hex dump (default 1024)
    """
    d = _call("GET", "/api/file/pe/section",
              params={"path": path, "index": index, "max_bytes": max(16, min(max_bytes, 65536))}, timeout=60.0)
    if d.get("error"):
        return f"Error: {d['error']}"
    lines = [f"Section {index} {d.get('name', '')}: characteristics {d.get('characteristics')}, "
             f"entropy {d.get('entropy')}",
             "Flags: " + ", ".join(f.get("flag", "?") for f in d.get("characteristic_flags") or [])]
    if d.get("hex_dump"):
        lines += ["", d["hex_dump"]]
    for key, label in (("strings", "ASCII strings"), ("wide_strings", "UTF-16 strings")):
        items = d.get(key) or []
        if items:
            lines.append(f"\n{label} ({d.get(key[:-1] + '_count', len(items))}):")
            for it in items[:40]:
                text = it.get("value") if isinstance(it, dict) else it
                off = it.get("offset") if isinstance(it, dict) else None
                lines.append(f"  {hex(off) if isinstance(off, int) else ''} {str(text)[:120]}")
    return "\n".join(lines)


@mcp.tool()
def tdc_elf_analyze(path: str) -> str:
    """Analyze an ELF file in the VM - header, hardening (PIE/NX/RELRO/canary),
    needed libraries, suspicious symbols and IOC flags.

    Args:
        path: ELF file path inside the analysis VM
    """
    d = _call("GET", "/api/file/elf", params={"path": path}, timeout=120.0)
    if d.get("error"):
        return f"Error: {d['error']}"
    h, sec = d.get("header") or {}, d.get("security") or {}
    lines = [f"{h.get('machine')} {h.get('type')}  entry {h.get('entry_point')}",
             "Hardening: " + ", ".join(f"{k}={v}" for k, v in sec.items()),
             f"Total entropy: {d.get('total_entropy')}"]
    if d.get("needed_libraries"):
        lines.append("Needs: " + ", ".join(d["needed_libraries"][:20]))
    sections = d.get("sections") or []
    if sections:
        lines.append(f"\nSections ({len(sections)}):")
        for s_ in sections[:30]:
            lines.append(f"  {str(s_.get('name')):<20} {s_.get('flags_str', ''):<5} size={s_.get('size')} "
                         f"entropy={s_.get('entropy')}")
    flags = d.get("flags") or []
    if flags:
        lines.append(f"\nIOC flags ({len(flags)}):")
        lines += [f"  [{(f.get('severity') or '?').upper()}] {f.get('detail')}" for f in flags[:20]]
    return "\n".join(lines)


@mcp.tool()
def tdc_file_signature(path: str) -> str:
    """Check a file's Authenticode signature in the VM: signed or not, signer,
    issuer, trust status and whether a signature blob is embedded.

    Args:
        path: File path inside the analysis VM
    """
    d = _call("GET", "/api/file/signature", params={"path": path}, timeout=60.0)
    if d.get("error"):
        return f"Error: {d['error']}"
    signer = d.get("signer") or {}
    lines = [f"{path}: {'signed' if d.get('signed') else 'NOT signed'}, "
             f"{'trusted' if d.get('trusted') else 'not trusted'} - {d.get('status', '?')}"
             + (f" ({d['status_message']})" if d.get('status_message') else "")]
    if signer:
        lines += [f"Signer: {signer.get('subject')}", f"Issuer: {signer.get('issuer')}",
                  f"Serial: {signer.get('serial')}  Thumbprint: {signer.get('thumbprint')}",
                  f"Valid: {signer.get('valid_from')} .. {signer.get('valid_to')}"]
    emb = d.get("embedded") or {}
    if emb.get("has_embedded"):
        lines.append(f"Embedded signature at offset {emb.get('offset')} ({emb.get('size')} bytes)")
    return "\n".join(lines)


# --- Beacon scanners, scan history, tool status ---


@mcp.tool()
def tdc_scan_beacons(pid: Optional[int] = None) -> str:
    """Run Hunt-Sleeping-Beacons: finds threads that sleep in suspicious ways
    (beacon-style waits, abnormal call stacks). Without a PID it scans all processes.

    Args:
        pid: Process to scan (omit for all)
    """
    d = _call("POST", "/api/scan/beacons", data={"pid": pid} if pid else {}, timeout=120.0)
    if d.get("error"):
        return f"Error: {d['error']}"
    lines = [f"Hunt-Sleeping-Beacons: {d.get('suspicious_count', 0)} suspicious process(es)"]
    if d.get("limitation"):
        lines.append(f"Limited: {d['limitation']}")
    for f in (d.get("findings") or [])[:20]:
        lines.append(f"  {f.get('process')} (PID {f.get('pid')}) [{f.get('severity')}]")
        lines += [f"    thread {x.get('thread')}: {x.get('title')} - {x.get('detail')} ({x.get('severity')})"
                  for x in (f.get("detections") or [])[:10]]
    summary = [l for l in (d.get("output") or "").splitlines() if l.strip().startswith("* Scanned")]
    if summary:
        lines.append(summary[-1].strip())
    return "\n".join(lines)


@mcp.tool()
def tdc_scan_beaconeye(pid: Optional[int] = None) -> str:
    """Run BeaconEye: searches process memory for Cobalt Strike beacon
    configurations. Without a PID it scans all processes.

    Args:
        pid: Process to scan (omit for all)
    """
    d = _call("POST", "/api/scan/beaconeye", data={"pid": pid} if pid else {}, timeout=150.0)
    if d.get("error"):
        return f"Error: {d['error']}"
    lines = [f"BeaconEye: {d.get('beacons_found', 0)} beacon(s)"]
    if d.get("limitation"):
        lines.append(f"Limited: {d['limitation']}")
    for f in (d.get("findings") or [])[:10]:
        lines.append(f"  {f.get('summary')}")
        lines += [f"    {k}: {v}" for k, v in (f.get("config") or {}).items() if k != "c2"][:25]
    summary = [l for l in (d.get("output") or "").splitlines() if l.strip().startswith("[+] Scanned")]
    if summary:
        lines.append(summary[-1].strip())
    return "\n".join(lines)


@mcp.tool()
def tdc_scan_history(limit: int = 20) -> str:
    """List recent static scans (EMBER, capa, ThreatCheck, DefenderCheck) with
    their verdicts, newest first.

    Args:
        limit: Number of entries (default 20)
    """
    d = _call("GET", "/api/scan/history", params={"limit": limit})
    if d.get("error"):
        return f"Error: {d['error']}"
    items = d.get("history") or []
    if not items:
        return "No scans recorded."
    return f"{len(items)} scan(s):\n" + "\n".join(
        f"  [{(h.get('timestamp') or '')[:19]}] {h.get('tool'):<14} {h.get('filename')} -> "
        f"{h.get('verdict') or h.get('status')}"
        + (f" (score {h['score']})" if h.get("score") is not None else "")
        + (f" sha256={h['sha256'][:16]}..." if h.get("sha256") else "")
        for h in items)


@mcp.tool()
def tdc_tools_status() -> str:
    """Which analysis tools are installed on the VM (Aether, Process Dump,
    exit capture, EMBER, capa, ThreatCheck, DefenderCheck, BeaconEye, ...)."""
    d = _call("GET", "/api/scan/status")
    if d.get("error"):
        return f"Error: {d['error']}"
    lines = []
    for name, info in sorted(d.items()):
        if not isinstance(info, dict):
            continue
        state = "installed" if info.get("installed") else "NOT installed"
        extra = {k: v for k, v in info.items() if k not in ("installed", "path")}
        lines.append(f"  {'✓' if info.get('installed') else '✗'} {name:<20} {state}"
                     + (f"  {json.dumps(extra, default=str)[:160]}" if extra else ""))
    return "Analysis tools:\n" + "\n".join(lines)


@mcp.tool()
def tdc_processdump_baseline(action: str = "status", mode: str = "genquick") -> str:
    """Process Dump's clean-hash database (modules it skips when dumping).

    Args:
        action: 'status' or 'build' (run on a clean VM; 'gen' takes 20+ minutes)
        mode: For build: 'genquick' (fast) or 'gen' (full)
    """
    if action == "build":
        d = _call("POST", "/api/processdump/baseline", data={"mode": mode}, timeout=30.0)
        return f"Error: {d['error']}" if d.get("error") else f"Build started ({mode}): {json.dumps(d, default=str)}"
    d = _call("GET", "/api/processdump/baseline")
    if d.get("error"):
        return f"Error: {d['error']}"
    files = ", ".join(f"{k} {v}" for k, v in (d.get("files") or {}).items())
    return f"Clean-hash database: {files or 'empty'}{' (build running)' if d.get('running') else ''}"


@mcp.tool()
def tdc_rustinel_info() -> str:
    """Rustinel EDR engine details: loaded Sigma/YARA/IOC rules, ETW providers, alert count."""
    d = _call("GET", "/api/rustinel")
    if d.get("error"):
        return f"Error: {d['error']}"
    rules = d.get("rules") or {}
    lines = [f"Rustinel {d.get('version') or ''} - {d.get('alerts_count')} alerts in {d.get('alerts_dir')}",
             "Rules: " + ", ".join(f"{k} {v}" for k, v in rules.items() if not isinstance(v, dict)),
             "ETW providers: " + ", ".join(p.get("name", "?") for p in d.get("etw_providers") or [])]
    return "\n".join(lines)


# --- Tool updates ---


@mcp.tool()
def tdc_updates_status() -> str:
    """Tool updates on the VM: the mode (idle, checking, updating), when the last
    check ran, progress of a running update, and one line per tool with its
    installed version, the available version and its status. While mode is
    'updating' the VM is in maintenance: detonations, scans and uploads are paused."""
    d = _call("GET", "/api/updates")
    if d.get("error"):
        return f"Error: {d['error']}"
    lines = [f"Mode: {d.get('mode')}; last check: {d.get('checked_at') or 'never'}"]
    prog = d.get("progress") or {}
    if d.get("mode") == "updating":
        lines.append(f"Updating {prog.get('done', 0)}/{prog.get('total', 0)}: {prog.get('current') or '-'}")
    for t in d.get("tools") or []:
        versions = f"{t.get('installed') or '?'} -> {t.get('available') or '?'}"
        pin = f" [pinned {t['pinned']}]" if t.get("pinned") else ""
        detail = f" - {t['detail']}" if t.get("detail") else ""
        lines.append(f"  {t.get('id')}: {t.get('status')} ({versions}){pin}{detail}")
    return "\n".join(lines)


@mcp.tool()
def tdc_updates_check() -> str:
    """Start a check for tool updates in the background (needs internet access
    from the VM). Read the result with tdc_updates_status. Nothing is installed."""
    d = _call("POST", "/api/updates/check", timeout=30.0)
    if d.get("error"):
        return f"Error: {d['error']}"
    return "Check started. Read the result with tdc_updates_status."


@mcp.tool()
def tdc_updates_apply(tools: str = "all", include_pinned: bool = False) -> str:
    """Install tool updates. The VM goes into maintenance mode until the run is
    done: detonations, scans and uploads are paused, and services that use a
    tool are stopped and restarted. Refused while a detonation, memory sweep or
    process dump runs. Follow progress with tdc_updates_status.

    Args:
        tools: "all" (every tool with an update that is not pinned; do not mix it with IDs) or tool IDs, comma-separated (e.g. "capa,litterbox,choco:git"); IDs come from tdc_updates_status
        include_pinned: Also install a newer version of a pinned tool (Rustinel, Fibratus, Rizin, python312) that was not tested with TDC (default False). Packages pinned in Chocolatey are refused: unpin them with choco pin remove first
    """
    ids = "all" if tools.strip().lower() == "all" else [t.strip() for t in tools.split(",") if t.strip()]
    if not ids:
        return "Error: tools must be 'all' or a comma-separated list of tool IDs"
    d = _call("POST", "/api/updates/apply", json={"tools": ids, "include_pinned": include_pinned}, timeout=30.0)
    if d.get("error"):
        return f"Error: {d['error']}"
    return f"Update started for: {', '.join(d.get('tools') or [])}. Follow it with tdc_updates_status."


# --- Named pipes (read-only: interception is driven from the web UI) ---


def _clock(value) -> str:
    """Epoch seconds or ISO text as HH:MM:SS.mmm (UTC for epochs)."""
    if isinstance(value, (int, float)):
        return datetime.datetime.fromtimestamp(value, datetime.timezone.utc).strftime("%H:%M:%S.%f")[:-3] + "Z"
    return str(value or "")[11:23] or "?"


def _hex_preview(b64: str, limit: int = 64) -> str:
    """First `limit` bytes as hex plus printable ASCII."""
    try:
        data = base64.b64decode(b64 or "")
    except (ValueError, TypeError):
        return "(undecodable)"
    if not data:
        return "(empty)"
    head = data[:limit]
    text = "".join(chr(c) if 32 <= c < 127 else "." for c in head)
    return f"{head.hex(' ')}{' ...' if len(data) > limit else ''}  |{text}|"


@mcp.tool()
def tdc_pipes(pid: Optional[str] = None, name: Optional[str] = None, since: Optional[str] = None,
              max_events: int = 100) -> str:
    """Sysmon named pipe events (EID 17 PipeCreated / 18 PipeConnected) with the
    C2 family when the pipe name matches a known default (Cobalt Strike, ...).

    Args:
        pid: Process ID, or a process instance key "<pid>@<epoch>" (only that
             instance's events, over its lifetime)
        name: Case-insensitive substring of the pipe name; a leading backslash
              anchors it at the start (e.g. "\\MSSE-")
        since: ISO timestamp to start from (default: one hour ago, or the
               instance's start when a key is given)
        max_events: Maximum number of events to return (default 100)
    """
    params: dict = {"max": max_events}
    if pid:
        params["pid" if str(pid).isdigit() else "key"] = str(pid)
    if name:
        params["name"] = name
    if since:
        params["since"] = since
    d = _call("GET", "/api/pipes", params=params)
    if d.get("error"):
        return f"Error: {d['error']}"
    if d.get("available") is False:
        return f"Named pipe events unavailable: {d.get('reason') or 'unknown reason'}"
    events = d.get("events") or []
    if not events:
        return f"No named pipe events since {d.get('since')}."
    lines = [f"{len(events)} pipe event(s) since {d.get('since')}"
             + (" (truncated, raise max_events or narrow the filter)" if d.get("truncated") else "")]
    for ev in events:
        image = (ev.get("image") or "").split("\\")[-1]
        lines.append(f"[{(ev.get('timestamp') or '')[:23]}] {(ev.get('type') or '?'):<13} {ev.get('pipe')}"
                     + (f" [{ev['family']}]" if ev.get("family") else "")
                     + f"  PID {ev.get('pid')} {image}"
                     + (f" ({ev['user']})" if ev.get("user") else ""))
    families = list(dict.fromkeys(ev["family"] for ev in events if ev.get("family")))
    if families:
        lines.append(f"Families: {', '.join(families)}")
    return "\n".join(lines)


@mcp.tool()
def tdc_pipe_sessions(session_id: Optional[str] = None, max_messages: int = 20, after: int = 0) -> str:
    """Named pipe interception sessions (read-only; start, stop and forward in
    the web UI's Pipes tab). Without an ID: list all sessions. With an ID: the
    session and its recorded messages as hex previews (64 bytes each), page by
    page via after.

    Args:
        session_id: Interception session ID (omit to list sessions)
        max_messages: Messages to show for a session (default 20)
        after: Show messages with a sequence number above this (default 0 =
               from the start; the output names the value for the next page)
    """
    if not session_id:
        d = _call("GET", "/api/pipes/intercept")
        if d.get("error"):
            return f"Error: {d['error']}"
        sessions = d.get("sessions") or []
        if not sessions:
            return "No interception sessions."
        return f"{len(sessions)} session(s):\n" + "\n".join(
            f"  {s.get('id')}  {(s.get('state') or '?'):<8} {s.get('pattern')} ({s.get('match')}, {s.get('how')}, "
            f"{s.get('mode')}{', squat' if s.get('squat') else ''})  "
            f"{s.get('message_count', 0)} msg(s), {s.get('connections', 0)} conn(s)"
            + (f"  error: {s['last_error']}" if s.get("last_error") else "")
            for s in sessions)
    s = _call("GET", f"/api/pipes/intercept/{session_id}")
    if s.get("error"):
        return f"Error: {s['error']}"
    lines = [f"Session {s.get('id')}: {s.get('state') or '?'} - {s.get('pattern')} ({s.get('match')}, "
             f"{s.get('how')}, {s.get('mode')}{', squat' if s.get('squat') else ''})",
             f"  {s.get('connections', 0)} connection(s), {s.get('message_count', 0)} message(s), "
             f"{s.get('held_count', 0)} held, {s.get('self_connect_retries', 0)} self-connect retries"]
    if s.get("recording_truncated"):
        lines.append("  Recording limit reached: later messages were relayed but not recorded")
    if s.get("last_error"):
        lines.append(f"  Last error: {s['last_error']}")
    if s.get("end_reason"):
        lines.append(f"  Ended: {s['end_reason']}")
    m = _call("GET", f"/api/pipes/intercept/{session_id}/messages",
              params={"after": after, "limit": max_messages})
    if m.get("error"):
        return "\n".join(lines + [f"Messages: error: {m['error']}"])
    msgs = m.get("messages") or []
    total = s.get("message_count") or 0
    where = f" after #{after}" if after else ""
    if total > len(msgs):
        more = f"; next page: after={msgs[-1].get('seq')}" if msgs and len(msgs) >= max_messages else ""
        lines.append(f"\n{'First ' if not after else ''}{len(msgs)} of {total} message(s){where}{more}:")
    else:
        lines.append(f"\n{len(msgs)} message(s){where}:")
    for msg in msgs:
        lines.append(f"  #{msg.get('seq')} [{_clock(msg.get('ts'))}] conn {msg.get('conn')} {msg.get('dir')} "
                     f"{msg.get('size')} B {msg.get('state')}"
                     + (" (recording cut)" if msg.get("truncated") else ""))
        lines.append(f"    {_hex_preview(msg.get('data_b64'))}")
        if msg.get("original_b64") is not None:
            lines.append(f"    original: {_hex_preview(msg['original_b64'])}")
    return "\n".join(lines)


# --- Logs ---


def _one_line(value, limit: int = 300) -> str:
    text = " ".join(str(value if value is not None else "").split())
    return text if len(text) <= limit else text[:limit - 3] + "..."


@mcp.tool()
def tdc_logs_search(query: str = "*", earliest: str = "-24h", limit: int = 100) -> str:
    """Search the logs the web UI keeps (the LOGS tab) with an SPL-like query.

    Sources: powershell (script blocks, module logging), access (every request to the web UI),
    mcp (the requests made by these tools), netflow and dns (from Sysmon), firewall (Windows Firewall log),
    drivers (the findings of the DRIVERS tab - `finding=driver_found`, `finding=known_vulnerable_driver` -
    and the driver loads Sysmon reports as EID 6, `finding=driver_load`).
    Examples: `source=dns evil.example`, `source=mcp | stats count by tool`,
    `source=firewall action=DROP | top 10 dst_ip`. Pipes: head, tail, sort, dedup, table, fields,
    stats, top, rare, timechart.

    Args:
        query: Search text, field=value comparisons, AND/OR/NOT and pipes (default "*" = everything)
        earliest: Start of the time range: -15m, -2h, -1d, now or an ISO time (default -24h)
        limit: Most event lines or table rows to return, 1-1000 (default 100)
    """
    r = _call("GET", "/api/logs/search", params={"q": query, "earliest": earliest, "limit": limit})
    if r.get("error"):
        pos = r.get("pos")
        return f"Search error: {r['error']}" + (f" (at position {pos})" if pos is not None else "")
    kind = r.get("type")
    count = r.get("count", 0)
    matched = r.get("matched", count)
    note = f"; {matched} events matched" if matched != count else ""
    cut = " (truncated)" if r.get("truncated") else ""
    if kind in ("table", "timechart"):
        columns = r.get("columns") or []
        rows = r.get("rows") or []
        lines = [f"{count} rows{note}{cut}", " | ".join(str(c) for c in columns)]
        lines += [" | ".join(_one_line(v, 120) for v in row) for row in rows]
        return "\n".join(lines)
    events = r.get("events") or []
    lines = [f"{count} events{note}{cut}"]
    for ev in events:
        lines.append(f"{ev.get('time', '')} {ev.get('source', ''):<10} {_one_line(ev.get('message'))}")
    if count > len(events):
        lines.append(f"... {count - len(events)} more; narrow the query or raise limit")
    return "\n".join(lines)


# --- Firewall (read-only: nothing here blocks, isolates, decides, kills or enables) ---

_RELATIVE_UNITS = {"m": 60, "h": 3600, "d": 86400}


def _fw_since(since: str) -> Optional[str]:
    """The ``since`` the API takes (ISO-8601 or epoch seconds) for -15m / -2h / -7d, an ISO time, or all."""
    text = (since or "").strip()
    if not text or text.lower() == "all":
        return None
    if text.startswith("-") and text[1:-1].isdigit() and text[-1:].lower() in _RELATIVE_UNITS:
        seconds = int(text[1:-1]) * _RELATIVE_UNITS[text[-1].lower()]
        return f"{datetime.datetime.now(datetime.timezone.utc).timestamp() - seconds:.0f}"
    return text


# The schemes that are always one, as in the FIREWALL tab's fwDefang (app.js), which this follows rule for rule
_FW_SCHEMES = frozenset({
    "http", "https", "ftp", "ftps", "sftp", "file", "smb", "javascript", "vbscript", "jscript", "data", "blob",
    "about", "mailto", "tel", "ws", "wss", "ldap", "ms-msdt", "search-ms", "ms-officecmd", "ms-word", "ms-excel",
    "mhtml"})
_BIDI = re.compile("[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def _defang(text) -> str:
    """A URL or host name as the FIREWALL tab shows it: hxxp://, example[.]com. Never a working link.

    A known scheme is always one (javascript:1/alert(1)); another word before a colon is one only without a dot and
    not followed by digits (host:port). The host is what follows the scheme, with or without // or \\\\ before it."""
    s = _BIDI.sub("", _one_line(text, 300))
    if not s:
        return ""
    m = re.match(r"([a-z][a-z0-9+.-]*):", s, re.I)
    scheme = ""
    if m:
        after = s[m.end():]
        if m.group(1).lower() in _FW_SCHEMES or ("." not in m.group(1) and not re.match(r"\d+(?:[/?#\\]|$)", after)):
            scheme = m.group(1)
    head, rest = "", s
    if scheme:
        rest = s[len(scheme) + 1:]
        web = scheme.lower() in ("http", "https")
        head = (scheme.replace("t", "x").replace("T", "X") + ":") if web else scheme + "[:]"
        if not web and not re.match(r"[/\\]{2}", rest):
            return head + rest.replace(".", "[.]")
    lead = re.match(r"[/\\]*", rest).group(0)
    after = rest[len(lead):]
    cut = re.search(r"[/\\?#]", after)
    host, tail = (after, "") if cut is None else (after[:cut.start()], after[cut.start():])
    return head + lead + host.replace(".", "[.]") + tail


def _fw_base(image) -> str:
    return str(image or "?").replace("/", "\\").rsplit("\\", 1)[-1]


@mcp.tool()
def tdc_firewall_connections(since: str = "-24h", tag: str = "", process: str = "", limit: int = 100) -> str:
    """List the chamber's network connections as the FIREWALL tab bundles and tags them (read-only).

    One line per flow (process, PID, protocol, destination): severity, state (allowed, blocked by a TDC-FW-*
    rule, or pending a decision), the image, the endpoint with its host name (defanged), country and AS
    organisation, the number of connections, the tags and the last packet. Most severe first. There are no
    byte counts: Sysmon records none. "blocked" means a verified rule stands, not that packets were dropped,
    and a tcp rule also marks a udp flow to the same endpoint as blocked (the rule's protocol is not
    compared). The firewall log's drops belong to the endpoint, not the process (endpoint_dropped).
    Nothing in this tool blocks, isolates or decides anything.

    Tags: ioc, beacon (critical); sigma, detonated, direct-ip, download, tdc-anomaly (high); lolbin, dga,
    risky-tld, dead-drop, rare-port (medium); newborn (low).

    Args:
        since: Start of the range: -15m, -4h, -7d (on this machine's clock), an ISO-8601 time, or "all" (default -24h)
        tag: Only flows with this tag, e.g. beacon, download, direct-ip (default: all)
        process: Only flows whose image contains this text, case-insensitive (default: all)
        limit: Most flows to list, 1-5000 (default 100)
    """
    params = {"max": max(1, min(int(limit), 5000))}
    start = _fw_since(since)
    if start is not None:
        params["since"] = start
    if tag:
        params["tag"] = tag
    if process:
        params["process"] = process
    r = _call("GET", "/api/firewall/connections", params=params)
    if not isinstance(r, dict):
        return "Unexpected answer from /api/firewall/connections"
    if r.get("error"):
        return f"Error: {r['error']}"
    flows = r.get("connections") or []
    count = r.get("count", len(flows))
    head = f"{count} connections" + (f", the {len(flows)} most severe shown" if r.get("truncated") else "")
    head += f" | ISOLATED {'on' if r.get('isolated') else 'off'} | ASK {r.get('ask_mode', '?')}"
    lines = [head]
    if r.get("rules_error"):
        lines.append(f"The firewall rules could not be read ({_one_line(r['rules_error'], 200)}): nothing is claimed as blocked.")
    for f in flows:
        geo = f.get("geo") or {}
        where = "local" if geo.get("scope") == "local" else " ".join(
            str(v) for v in (geo.get("cc"), f"AS{geo['asn']}" if geo.get("asn") else None, geo.get("as_org")) if v) or "-"
        host = f" ({_defang(f['dst_hostname'])})" if f.get("dst_hostname") else ""
        rule = f" {f['rule_id']}" if f.get("state") == "blocked" and f.get("rule_id") else ""
        tags = ",".join(f.get("tags") or []) or "-"
        dropped = f" endpoint_dropped={f['fw_dropped']}" if f.get("fw_dropped") else ""
        own = " [TDC]" if f.get("self") else ""
        lines.append(f"{f.get('severity', 'info'):<8} {f.get('state', '?')}{rule} | {_fw_base(f.get('image'))} "
                     f"(PID {f.get('pid', '?')}){own} -> {f.get('protocol', '?')} {f.get('dst_ip', '?')}:{f.get('dst_port', '?')}"
                     f"{host} | {where} | {f.get('count', 0)}x, last {f.get('last_seen', '?')} | {tags}{dropped}")
    if not flows:
        lines.append("No connections in this range.")
    return "\n".join(lines)


@mcp.tool()
def tdc_firewall_captures(limit: int = 50) -> str:
    """List the samples TDC fetched itself when a detonated process tried to download a file (read-only).

    Newest first: when, SHA-256, size, file type by its first bytes, the URL (defanged), the endpoint, the
    process that asked for it, and the path in the VM. A capture is never executed; the path can go to
    tdc_pe_analyze, tdc_file_hex or tdc_file_signature. Nothing in this tool fetches, blocks or decides.

    Args:
        limit: Most captures to list, newest first (default 50)
    """
    r = _call("GET", "/api/firewall/captures")
    if not isinstance(r, dict):
        return "Unexpected answer from /api/firewall/captures"
    if r.get("error"):
        return f"Error: {r['error']}"
    caps = r.get("captures") or []
    shown = caps[:max(1, int(limit))]
    lines = [f"{len(caps)} captures" + (f", the newest {len(shown)} shown" if len(shown) < len(caps) else "")]
    for c in shown:
        lines.append(f"{c.get('fetched_at', '?')} {c.get('sha256', '?')} {c.get('size', '?')} B "
                     f"{c.get('magic') or '?'} | {_defang(c.get('url'))} via {c.get('dst_ip', '?')}:{c.get('dst_port', '?')} "
                     f"| {_fw_base(c.get('image'))} (PID {c.get('pid', '?')}) | {c.get('path') or '-'}")
    if not caps:
        lines.append("No samples secured yet.")
    return "\n".join(lines)


# --- Drivers (read-only: nothing here loads, unloads or installs a driver, and no kd) ---

# The word each state of the blocklist is shown under, as the DRIVERS tab spells them
# (DRIVER_STATE_LABEL of app.js): the API's `allowed` reads as "proven not blocked" and
# means "no rule matched", and `unknown` gets no word of its own - a row carries the word
# of its cause instead, so the three causes are not one word in a list.
_DRIVER_WORDS = {"blocked": "blocked", "allowed": "no rule matched", "unknown": "nothing is known"}
# What a comparison was made over, as the findings panel says it
_DRIVER_BASIS_WORDS = {"sha256": "the file's SHA-256", "sha1": "the file's SHA-1", "md5": "the file's MD5",
                       "authenticode_sha256": "the image's Authenticode SHA-256",
                       "authenticode_sha1": "the image's Authenticode SHA-1",
                       "signer_tbs": "the signer's TBS hash",
                       "signer_publisher": "the signer's root and publisher",
                       "filename": "the file name"}
# What `uncompared` names: a kind of rule the *policy* carries that nothing of any record
# could be held against. A statement about the policy, the same on every record of a run -
# which is why it is not in `complete`, and why it is reported beside it and not as it.
_DRIVER_UNCOMPARED_WORDS = {
    "signer_narrowed": "signer deny rules narrowed below their certificate root to file attributes, to an "
                       "OEM id or to an EKU, which a record carries nothing to answer - a rule narrowed to "
                       "a publisher as well among them, because only one of its two conditions can be",
    "filename_narrowed": "file-name deny rules scoped to a window of file versions, which Code Integrity "
                         "holds against the file's own version resource and a record carries none of",
    "unenforced": "deny rules the driver's own signing scenario does not carry - a file rule no "
                  "scenario references, or a signer only the user-mode scenario denies - which Code "
                  "Integrity never applies to a driver load: a file one of them names loads",
}
# Both limits are structural and neither is visible in a policy, so they are named with
# every state, as the tab names them.
_DRIVER_BLIND_SPOTS = ("a hash rule of a policy may be a page hash, which is never computed here, so such a rule "
                       "is compared with nothing and matches nothing, and no count can say how many there were",
                       "a signer deny rule that narrows its certificate root to file attributes, to an OEM id "
                       "or to an EKU is compared with nothing: a record carries none of those, so only the "
                       "root is left - a TBS hash - and matching that alone would read blocked for every other "
                       "vendor under the same CA. 178 of the 217 signer rules of Microsoft's published list are "
                       "narrowed that way; the 19 that deny a root outright and the 20 that narrow it to a "
                       "publisher alone are compared, the second by root and publisher together")
# The posture, in the order the banner reads it: the switch, its name, the words of its two
# positions, and the value that puts the box in the workbench posture.
_DRIVER_POSTURE = (("secure_boot", "Secure Boot", ("on", "off"), False),
                   ("hvci", "HVCI", ("on", "off"), False),
                   ("blocklist", "MS driver blocklist", ("on", "off"), False),
                   ("testsigning", "Test signing", ("on", "off"), True),
                   ("kernel_debug", "Kernel debugging", ("on", "off"), True),
                   ("makemeppl", "MakeMePPL", ("loaded", "not loaded"), True))
_DRIVER_LIST_MAX = 20            # a box carries some 400 drivers; what an answer is for is the loudest of them
_DRIVER_PATHS_MAX = 6
_DRIVER_FLAGS_MAX = 20           # the findings of one driver, the loudest first; the rest are counted
_DRIVER_LIMITS_MAX = 10          # the limit lines of both passes; a file can make many, the rest are counted
_DRIVER_SEVERITIES = ("high", "medium", "low")
_DRIVER_PASSES = (("imports", "Imports and strings pass"), ("code", "Code pass"))


def _driver_word(blocklist) -> str:
    """The word a state is shown under, and for an `unknown` the word of its cause.

    The three causes are told apart the only way the answer allows: no `policy_source` is
    no deny rule at all (no policy, or one that was read and denies nothing - the answer
    cannot tell those apart), an empty `basis` under a policy that was read is "nothing
    could be compared", and a basis compared without a match is a file the catalog does
    not know.
    """
    state = blocklist if isinstance(blocklist, dict) else {}
    if state.get("state") != "unknown":
        return _DRIVER_WORDS.get(state.get("state"), "nothing is known")
    if state.get("policy_source") is None:
        return "no deny rule"
    return "not in the catalog" if (state.get("basis") or []) else "nothing comparable"


def _driver_said(blocklist, entry) -> str:
    """The same answer as a sentence: what it says, and what it does not say."""
    state = blocklist if isinstance(blocklist, dict) else {}
    word = state.get("state")
    if word == "blocked":
        rule = " ".join(str(v) for v in (state.get("rule_kind"), state.get("rule_id")) if v)
        return ("a deny rule of the policy matches this file" + (f" ({rule})" if rule else "")
                + ", so Code Integrity refuses to load it while the policy is in force")
    if word == "allowed":
        return ('a comparison was made and no deny rule matched - that is all it says, never "proven not blocked"'
                + (". The catalog knows this driver and the policy of this box does not stop it: that is the "
                   "BYOVD case, and the loudest finding this tab has" if entry else ""))
    if state.get("policy_source") is None:
        return ("there is no deny rule on this box to check it against - either there is no policy, or the "
                "policy was read and denies nothing: nothing was compared and nothing was said, which is not "
                "the same as a deny rule looked for and not found")
    if not (state.get("basis") or []):
        return ("the policy was read and carries deny rules, but nothing of this file could be held against them, "
                "so no comparison was made at all")
    return ("the deny rules were compared and none matched, and the LOLDrivers catalog does not know this file: "
            "no rule matching says nothing about a file nobody published as vulnerable")


def _driver_signer_word(row) -> str:
    """The word for a row's or a record's signer, and never "no signer" where nobody could
    ask: the signature check is one PowerShell run with one timeout for all ~400 paths of a
    box, and a run that did not answer leaves every record with `signer: null`,
    `status: "unknown"` and a `detail`. That is a different statement from `NotSigned`."""
    said = row if isinstance(row, dict) else {}
    signature = said.get("signature") if isinstance(said.get("signature"), dict) else {}
    signer = said.get("signer") or signature.get("signer")
    if signer:
        return str(signer)
    status = signature.get("status") or said.get("signature_status")
    return "not asked" if (signature.get("detail") or status in (None, "", "unknown")) else "no signer"


def _driver_posture(posture) -> str:
    """The posture a record was taken under, switch by switch, and which one it is.

    A switch nothing could read is "not read" and never "off": the default of a value
    Windows does not write is not ours to know, and "off" would be an answer.
    """
    read = posture if isinstance(posture, dict) else {}
    if not read:
        return "not kept with this record, so what it says cannot be put in one"
    words, away, unread = [], [], []
    for key, label, (on, off), workbench in _DRIVER_POSTURE:
        value = read.get(key)
        if value is None:
            words.append(f"{label} not read")
            unread.append(label)
            continue
        words.append(f"{label} {on if value else off}")
        if bool(value) is workbench:
            away.append(label)
    said = ", ".join(words)
    if away:
        return (f"{said} - the workbench posture: a sample detonated in it behaves differently, and this record "
                "was taken in it")
    if unread:
        return f'{said} - not fully known: a switch nothing read is not "off"'
    return f"{said} - the detonation posture"


def _driver_source_report(run: dict) -> str:
    """What each of the three enumerations and the signature batch answered: `ok`,
    `partial` with how many it left out, or `failed`. A run that came up short must not
    read as a complete inventory - and the batch is one PowerShell run with one timeout
    for the whole box, so a batch that failed takes the signer half of every record."""
    parts = []
    for name, info in (run.get("sources") or {}).items():
        said = info if isinstance(info, dict) else {}
        count = said.get("count")
        part = f"{name} {said.get('state', '?')}" + (f" {count}" if count is not None else "")
        if said.get("skipped"):
            part += f" ({said['skipped']} skipped: {_one_line(said.get('detail') or 'no reason given', 120)})"
        elif said.get("detail"):
            part += f" ({_one_line(said['detail'], 120)})"
        parts.append(part)
    batch = run.get("signatures")
    if isinstance(batch, dict):
        part = (f"signatures {batch.get('state', '?')} "
                f"{batch.get('answered')} of {batch.get('asked')} answered")
        if batch.get("detail"):
            part += f" ({_one_line(batch['detail'], 120)})"
        parts.append(part)
    return ", ".join(parts)


def _driver_measured(record: dict) -> str:
    """What was measured of a record: `code`, `imports` or `none` (the API's `static` of a row)."""
    static = record.get("static") if isinstance(record.get("static"), dict) else {}

    def done(name):
        return isinstance(static.get(name), dict) and static[name].get("state") == "done"
    return "code" if done("code") else "imports" if done("imports") else "none"


def _driver_flag_tally(flags: list) -> str:
    counts = {s: sum(1 for f in flags if isinstance(f, dict) and f.get("severity") == s)
              for s in _DRIVER_SEVERITIES}
    return _driver_tally_words(counts)


def _driver_tally_words(counts) -> str:
    counts = counts if isinstance(counts, dict) else {}
    return ", ".join(f"{counts.get(s) or 0} {s}" for s in _DRIVER_SEVERITIES)


def _driver_static_lines(record: dict) -> list[str]:
    """The static findings of one record in text: what was measured, every finding loudest first and capped
    with its address, and the limits of both passes - what a pass did not read is part of what it says."""
    measured = _driver_measured(record)
    static = record.get("static") if isinstance(record.get("static"), dict) else {}
    flags = [f for f in (record.get("flags") or []) if isinstance(f, dict)]
    flags.sort(key=lambda f: _DRIVER_SEVERITIES.index(f["severity"]) if f.get("severity") in _DRIVER_SEVERITIES
               else len(_DRIVER_SEVERITIES))
    lines = []
    ended = next(((key, static[key]) for key, _ in _DRIVER_PASSES if isinstance(static.get(key), dict)
                  and static[key].get("state") in ("skipped", "failed")), None)
    if measured == "none" and ended:
        key, one = ended
        lines.append(f"Static findings: none - the {key} pass {one['state']}: "
                     f"{_one_line(one.get('detail') or 'no reason given', 200)}; nothing of the file was read by it, "
                     "so this is not \"nothing found\"")
    elif measured == "none":
        lines.append("Static findings: not analysed - no static pass has produced a result for this record, so "
                     "nothing is said about it; that is not \"nothing found\"")
    elif not flags:
        lines.append(f"Static findings: no static findings in what was read ({measured}); that is a statement "
                     "about what was read and not about the driver")
    else:
        lines.append(f"Static findings: {len(flags)} ({_driver_flag_tally(flags)}), the loudest first")
    for flag in flags[:_DRIVER_FLAGS_MAX]:
        lines.append(f"  {flag.get('severity') or '?':<7}{flag.get('type') or '?'} at {flag.get('address') or '?'}: "
                     f"{_one_line(flag.get('detail'), 240)}"
                     + (" (needs corroboration)" if flag.get("needs_corroboration") else ""))
    if len(flags) > _DRIVER_FLAGS_MAX:
        lines.append(f"  ... {len(flags) - _DRIVER_FLAGS_MAX} more findings, not listed: "
                     "the DRIVERS tab and /api/drivers/<sha256> have them all")
    limits = []
    for key, label in _DRIVER_PASSES:
        one = static.get(key) if isinstance(static.get(key), dict) else {"state": "not_run"}
        state = one.get("state") or "not_run"
        lines.append(f"{label}: {state.replace('_', ' ')}"
                     + (f" at {one['analyzed_at']}" if one.get("analyzed_at") else "")
                     + (f" - {_one_line(one['detail'], 200)}" if one.get("detail") else "")
                     + (" - nothing of the code was read; tdc_driver_analyze runs it" if state == "not_run"
                        and key == "code" else ""))
        limits += [str(limit) for limit in (one.get("limits") or [])]
    if limits:
        lines.append("What the passes did not read:")
        lines += [f"  - {_one_line(limit, 400)}" for limit in limits[:_DRIVER_LIMITS_MAX]]
        if len(limits) > _DRIVER_LIMITS_MAX:
            lines.append(f"  … and {len(limits) - _DRIVER_LIMITS_MAX} more, not listed: the DRIVERS tab and "
                         "/api/drivers/<sha256> have them all")
    return lines


def _driver_analysis_line(analysis) -> str:
    """The last code analysis of the web UI process, from the `analysis` of /api/drivers."""
    if not isinstance(analysis, dict):
        return "Last code analysis: none in this web UI process"
    sha = str(analysis.get("sha256") or "?")
    when = analysis.get("finished_at") or analysis.get("started_at")
    return (f"Last code analysis: {sha[:16]}… {analysis.get('state') or '?'}"
            + (f" at {when}" if when else "")
            + (f" - {_one_line(analysis['detail'], 200)}" if analysis.get("detail") else ""))


def _driver_signature_facts(signature: dict) -> str | None:
    """The facts read out of the certificate table, or None where the record carries none."""
    certificates = signature.get("certificates")
    if not isinstance(certificates, list):
        return None
    word = {True: "yes", False: "no", None: "unknown"}

    def yes(key):
        return word.get(signature.get(key), "unknown")
    parts = [f"{len(certificates)} certificate{'' if len(certificates) == 1 else 's'}",
             f"valid at signing: {yes('valid_at_signing')}", f"expired now: {yes('expired_now')}",
             f"outer signature SHA-1 only: {yes('sha1_only')}"]
    if signature.get("revocation") == "not_checked":
        parts.append("revocation not checked (a file does not say)")
    if signature.get("facts_detail"):
        parts.append(_one_line(signature["facts_detail"], 200))
    parts.append(_one_line(signature.get("facts_scope") or "read from the file, not verified - any file can carry "
                           "any certificate", 300))
    return "Signature facts: " + ", ".join(parts)


@mcp.tool()
def tdc_drivers_list(state: Optional[str] = None, source: Optional[str] = None, limit: int = 20) -> str:
    """List the drivers of this box with the BYOVD answer about each, the loudest first (read-only).

    One line per file (they are merged over the SHA-256, so the same driver under two paths is one row):
    severity, the state of the deny rules, the name, the signer, where it was found, the SHA-256 that
    tdc_driver_report takes, whether the LOLDrivers catalog knows it, and "N static findings" - there only
    where a static pass measured the file (a 0 is then a real zero of what was read, not of the driver; no
    mark at all means not analysed). Records of this run and of the
    ones before it; the line under the head says what the last inventory run of the web UI answered, so a
    run that came up short is not read as a complete inventory, and the next one how the last code analysis
    (tdc_driver_analyze) ended - also one that outlived its request. Nothing here loads, unloads or installs a
    driver, and nothing starts an inventory run: that is a press in the DRIVERS tab.

    The states, which are not what their names suggest: `blocked` - a deny rule matched, and it is named.
    "no rule matched" (the API's `allowed`) - a comparison was made and nothing matched; it is not "proven
    not blocked", and about a driver the catalog knows it is the BYOVD finding itself. The API's `unknown`
    has three causes and they stay apart: "no deny rule", "nothing comparable" and "not in the catalog" -
    none of them is a clean bill of health. Two blind spots hold for every state: a page-hash rule of a
    policy is never compared here, and a signer deny rule narrowed to file attributes or to an OEM id is
    compared with nothing (one narrowed to a publisher alone is compared by root and publisher).
    The signer column says "not asked" where the signature run could not answer for a path, which is not the
    same as a file without a signature.

    Args:
        state: Only records in this blocklist state: blocked, allowed, unknown (default: all)
        source: Only records found there: dropped, uploaded, loaded, disk (default: all; held against every
            source of a record, not only the one it is shown under)
        limit: Most records to list, 1-20 (default 20); the rest are counted in the head
    """
    params = {}
    if state:
        params["blocklist"] = state
    if source:
        params["source"] = source
    r = _call("GET", "/api/drivers", params=params or None)
    if not isinstance(r, dict):
        return "Unexpected answer from /api/drivers"
    if r.get("error"):
        return f"Error: {r['error']}"
    rows = r.get("drivers") or []
    count = r.get("count", len(rows))
    known = sum(1 for row in rows if row.get("catalog"))
    tally = {key: sum(1 for row in rows if (row.get("blocklist") or {}).get("state") == key)
             for key in ("blocked", "allowed", "unknown")}
    shown = rows[:max(1, min(int(limit), _DRIVER_LIST_MAX))]
    asked = ", ".join(p for p in (f"blocklist={state}" if state else "", f"source={source}" if source else "") if p)
    head = f"Drivers: {count} records" + (f" ({asked})" if asked else "")
    head += (f" | {known} known-vulnerable | blocked {tally['blocked']}, no rule matched {tally['allowed']}, "
             f"nothing is known {tally['unknown']}")
    if len(shown) < len(rows):
        head += f" | the {len(shown)} loudest shown"
    lines = [head,
             'Reading it: "no rule matched" is the API\'s `allowed` and means a comparison found nothing, not '
             '"proven not blocked"; "no deny rule", "nothing comparable" and "not in the catalog" are the '
             'three causes of the API\'s `unknown`, and none of them is clean. Blind spots: '
             + "; ".join(_DRIVER_BLIND_SPOTS) + "."]
    run = r.get("run")
    if isinstance(run, dict):
        took = f", took {run['took']}s" if isinstance(run.get("took"), (int, float)) else ""
        sources = _driver_source_report(run)
        lines.append(f"Last inventory run: {run.get('state', '?')} at {run.get('analyzed_at') or '?'}{took}"
                     + (f" | {sources}" if sources else "")
                     + (f" | {_one_line(run['detail'], 200)}" if run.get("detail") else ""))
    else:
        lines.append("No inventory run in this web UI process: these are the stored records, each with its own "
                     "analyzed_at. INVENTORY in the DRIVERS tab builds them anew.")
    lines.append(_driver_analysis_line(r.get("analysis")))
    for row in shown:
        entry = row.get("catalog") or {}
        marks = []
        if entry:
            marks.append(f"known-vulnerable {entry.get('id') or '?'}")
        if row.get("loaded"):
            marks.append("loaded")
        if row.get("static") in ("imports", "code"):      # a zero is a measurement only where one was made
            count = row.get("flag_count") or 0
            marks.append(f"{count} static findings" + (f" ({_driver_tally_words(row.get('flag_severity'))})" if count else ""))
        if (row.get("state") or "ok") != "ok":
            marks.append(_one_line(f"{row['state']}: {row.get('detail') or 'no reason given'}", 120))
        status = row.get("signature_status")
        lines.append(f"{row.get('severity') or '?':<7}{_driver_word(row.get('blocklist')):<18} | "
                     f"{row.get('name') or '?'} | {_one_line(_driver_signer_word(row), 60)}"
                     + (f" ({status})" if status else "") + " | "
                     f"{','.join(row.get('sources') or []) or '?'} | "
                     + (row.get("sha256") or "no digest, so no dossier: " + str(row.get("id") or "?"))
                     + (" | " + ", ".join(marks) if marks else ""))
    if not rows:
        lines.append("No driver records" + (" for this filter." if asked else
                                            ": press INVENTORY in the DRIVERS tab to build them."))
    elif len(shown) < len(rows):
        lines.append(f"... {len(rows) - len(shown)} more records, not listed: narrow them with state or source.")
    return "\n".join(lines)


@mcp.tool()
def tdc_driver_report(sha256: str) -> str:
    """One driver record whole: what the file is, and what the deny rules of this box say about it (read-only).

    The dossier of the DRIVERS tab in text: the paths it was found under and the sources it was found in,
    every digest a deny rule could be held against, what the PE says it is, the signature, the LOLDrivers
    entry where there is one, the blocklist state with what the comparison rested on and what it could not
    compare, the loaded image, the static findings with their addresses (each import, string or code finding the
    two passes made, loudest first, and the limits of both: what they did not read), and the posture of the box
    the record was taken under - a BYOVD finding is only readable in the posture it was taken in. "not
    analysed" and "no static findings in what was read" are two different statements. Nothing here loads,
    unloads or installs a driver; tdc_driver_analyze runs the code pass.

    The state is reported in the API's own word and in the words that say what it means: `allowed` is "no
    rule matched" and never "proven not blocked", and the three causes of `unknown` (no deny rule, nothing
    comparable, not in the catalog) stay apart, because none of them is a clean bill of health. What could
    not be compared is two statements and they are two lines: `complete` is about this file (a digest that
    could not be computed, a subject that names no publisher this could read), and "Not compared" is about
    the policy - kinds of rule nothing of any record can answer, the same on every record of a run. One
    blind spot is in neither, because nothing in a policy marks it: a hash rule may be a page hash, which
    is never computed here.

    Args:
        sha256: The SHA-256 of the file, as tdc_drivers_list lists it (64 hex digits; a record whose bytes
            could not be read has no digest and is only in the list)
    """
    digest = (sha256 or "").strip().lower()
    r = _call("GET", f"/api/drivers/{digest}")
    if not isinstance(r, dict):
        return "Unexpected answer from /api/drivers/<sha256>"
    if r.get("error"):
        return f"Error: {r['error']}"
    record = r.get("driver")
    if not isinstance(record, dict):
        return f"No driver record for {digest}"
    blocklist = record.get("blocklist") or {}
    entry = record.get("catalog") or {}
    signature = record.get("signature") or {}
    loaded = record.get("loaded") or {}
    paths = record.get("paths") or []
    digests = [f"{_DRIVER_BASIS_WORDS.get(key, key)} {record[key]}"
               for key in ("sha1", "md5", "authenticode_sha256", "authenticode_sha1") if record.get(key)]
    basis = ", ".join(_DRIVER_BASIS_WORDS.get(key, str(key)) for key in (blocklist.get("basis") or []))
    lines = [f"{record.get('name') or '?'}: {_driver_word(blocklist)} (the API's `{blocklist.get('state') or '?'}`)"
             f" - {_driver_said(blocklist, entry)}"]
    if entry:
        tags = ", ".join(str(t) for t in (entry.get("tags") or [])[:8])
        lines.append(f"Known-vulnerable: LOLDrivers {entry.get('id') or '?'}"
                     + (f" ({entry.get('category')})" if entry.get("category") else "")
                     + (f" | tags: {tags}" if tags else "") + (f" | {entry['link']}" if entry.get("link") else ""))
    lines.append(f"SHA-256: {record.get('sha256') or 'none - the bytes could not be read'}")
    if digests:
        lines.append("Other digests: " + ", ".join(digests))
    lines.append(f"Paths: {', '.join(str(p) for p in paths[:_DRIVER_PATHS_MAX]) or '?'}"
                 + (f" (+{len(paths) - _DRIVER_PATHS_MAX} more)" if len(paths) > _DRIVER_PATHS_MAX else ""))
    lines.append(f"Found in: {','.join(record.get('sources') or []) or '?'} (shown under {record.get('source') or '?'})")
    lines.append("What it is: " + ", ".join(str(v) for v in (record.get("kind"), record.get("arch"),
                                                             record.get("subsystem")) if v)
                 + (f" | {_one_line(record['kind_detail'], 200)}" if record.get("kind_detail") else ""))
    lines.append(f"Signature: {_one_line(signature.get('signer') or _driver_signer_word(record), 120)} "
                 f"({signature.get('status') or 'not verified'})"
                 + (f" | {_one_line(signature['detail'], 200)}" if signature.get("detail") else ""))
    lines.append(f"Compared: {basis or 'nothing'}"
                 f" | policy: {blocklist.get('policy_source') or 'none on this box'}"
                 + ("" if blocklist.get("complete") else
                    " | not complete: a rule kind of the policy had nothing of this file to be held against"))
    uncompared = [_DRIVER_UNCOMPARED_WORDS.get(key, str(key))
                  for key in (blocklist.get("uncompared") or [])]
    if uncompared:
        # about the policy and not about this file, so it is said on its own line: the same
        # sentence on every record of a run, and a coverage gap every verdict here inherits
        lines.append("Not compared, whatever this file brought - the policy of this box carries "
                     + "; ".join(uncompared) + ".")
    lines.append("Blind spots: " + "; ".join(_DRIVER_BLIND_SPOTS) + ".")
    if loaded:
        lines.append("Loaded image: " + ", ".join(
            str(v) for v in (f"service {loaded['service']}" if loaded.get("service") else None,
                             f"base {loaded['base']}" if loaded.get("base") else None,
                             f"{loaded['size']} B" if loaded.get("size") else None,
                             f"device {loaded['device']}" if loaded.get("device") else None) if v))
    facts = _driver_signature_facts(signature)
    if facts:
        lines.append(facts)
    lines += _driver_static_lines(record)
    analysis = r.get("analysis")
    if isinstance(analysis, dict) and analysis.get("sha256") and analysis.get("sha256") == record.get("sha256"):
        lines.append(_driver_analysis_line(analysis))
    lines.append(f"Posture when taken: {_driver_posture(record.get('posture'))}")
    lines.append(f"Record: state {record.get('state') or '?'}"
                 + (f" ({_one_line(record['detail'], 200)})" if record.get("detail") else "")
                 + f", analyzed at {record.get('analyzed_at') or '?'}")
    return "\n".join(lines)


@mcp.tool()
def tdc_driver_analyze(sha256: str) -> str:
    """Read the code of one stored driver with rizin and list its static findings, the loudest first.

    The code pass of the DRIVERS tab: DriverEntry, the IRP_MJ_DEVICE_CONTROL handler it stores, and the IOCTL
    codes that handler compares (x64 and ARM64; another architecture gets a named limit). It runs on a copy of
    the file in a rizin session of its own, one driver at a time, and can take minutes. The answer is the
    driver's findings of both passes - each with severity, type, address and what was found, "needs
    corroboration" where a finding is a lead and not a verdict - and the limits of both passes, which are what
    the passes did not read. A finding is not a verdict about the driver: an import names what a driver can
    call, not whether a caller can reach it. The result is kept with the record: tdc_driver_report shows it
    afterwards. Nothing here loads or installs a driver.

    Args:
        sha256: The SHA-256 of a stored record, as tdc_drivers_list lists it (64 hex digits)
    """
    digest = (sha256 or "").strip().lower()
    r = _call("POST", "/api/drivers/analyze", json={"sha256": digest}, timeout=330.0)
    if not isinstance(r, dict):
        return "Unexpected answer from /api/drivers/analyze"
    if r.get("running"):
        return (f"The code analysis of {digest} is still running on the VM: the request gave up waiting, the pass "
                "goes on and stores its result. Read it with tdc_driver_report in a few minutes; "
                "tdc_drivers_list and tdc_driver_report show how the last analysis ended.")
    if r.get("busy"):
        return (f"Busy: a code analysis is already running for {r.get('sha256') or 'another driver'}; one runs at "
                "a time. Try again when it has ended.")
    if r.get("error"):
        return f"Error: {r['error']}"
    record = r.get("driver")
    if not isinstance(record, dict):
        return f"No driver record came back for {digest}"
    flags = [f for f in (record.get("flags") or []) if isinstance(f, dict)]
    return "\n".join([f"{record.get('name') or '?'} ({record.get('sha256') or digest}): code analysis answered, "
                      f"{len(flags)} static findings ({_driver_flag_tally(flags)})"]
                     + _driver_static_lines(record))


if __name__ == "__main__":
    mcp.run()
