"""MCP server (mcp/server.py): field names, formatting and coverage.

Regressions covered:
  * tdc_alerts printed "unknown" for every rule (read name/rule, not rule_name)
    and showed the oldest alerts first
  * tdc_detonation_results cut raw JSON at 4000 chars, before the verdict
  * tdc_process_detail's not-found branch never ran
  * tdc_process_graph mixed processes that reused a PID
  * BeaconEye/HSB findings printed as raw JSON
"""

import pytest

server = pytest.importorskip("server", reason="MCP server dependencies (mcp, httpx) not installed")


class FakeAPI:
    """Stands in for _get/_post/_call: path -> response."""

    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def __call__(self, *args, **kwargs):
        # _get(path, params=..) / _call(method, path, params=..)
        path = args[1] if len(args) > 1 and args[0] in ("GET", "POST", "DELETE") else args[0]
        self.calls.append((path, kwargs.get("params") or kwargs.get("data")))
        value = self.routes[path]
        return value(kwargs) if callable(value) else value


@pytest.fixture
def api(monkeypatch):
    def install(routes):
        fake = FakeAPI(routes)
        for name in ("_get", "_post", "_call"):
            monkeypatch.setattr(server, name, fake)
        return fake
    return install


def test_alerts_show_rule_names_newest_first(api):
    fake = api({"/api/alerts": [
        {"timestamp": "2026-10-20T10:00:00Z", "severity": "high", "rule_name": "LSASS access",
         "engine": "fibratus", "pid": 6788, "process_name": "x.exe", "id": "fib_1"},
    ]})
    out = server.tdc_alerts(max_alerts=5, since="2026-10-20T00:00:00Z")
    assert "LSASS access" in out and "unknown" not in out and "id=fib_1" in out
    assert fake.calls[0][1] == {"limit": 5, "since": "2026-10-20T00:00:00Z"}


def test_detonation_results_lead_with_the_verdict(api):
    api({"/api/detonation/results": {
        "verdict": {"label": "MALICIOUS", "score": 4, "reasons": ["PE header in private memory"]},
        "memory_evidence": {"label": "MALICIOUS", "score": 6.54},
        "agent": {"execution": {"agent_logs": "x" * 50000, "stdout": "hello"}},
        "fibratus_alert_count": 0, "ready": {"memory": False},
    }})
    out = server.tdc_detonation_results(pid=4072)
    assert out.startswith("VERDICT: MALICIOUS (score 4)")
    assert "Memory evidence: MALICIOUS (6.54)" in out
    assert "Still pending: memory" in out
    assert len(out) < 5000                                # agent log not dumped


def test_process_detail_not_found(api):
    api({"/api/processes/999": {"error": "Process not found"}})
    assert server.tdc_process_detail("999") == "Process 999: Process not found"


def test_process_graph_follows_instance_keys(api):
    api({"/api/process-graph": {"root_pid": "4072@100", "processes": {
        "2964@100": {"key": "2964@100", "pid": "2964", "name": "DetonatorAgent.exe", "children": ["4072@100"],
                     "depth": -1},
        "4072@100": {"key": "4072@100", "pid": "4072", "name": "injectsim.exe", "parent_pid": "2964",
                     "parent_key": "2964@100", "children": [], "is_root": True, "depth": 0},
        "4072": {"key": "4072", "pid": "4072", "name": "wevtutil.exe", "children": [], "depth": 0},
    }, "network": [{"key": "4072@100", "pid": "4072", "dst_ip": "10.0.0.1", "dst_port": "443"},
                   {"key": "4072", "pid": "4072", "dst_ip": "9.9.9.9", "dst_port": "53"}]}})
    out = server.tdc_process_graph("4072", at="2026-10-20T08:00:00Z")
    lines = out.splitlines()
    sample = next(i for i, l in enumerate(lines) if "injectsim.exe" in l)
    assert "DetonatorAgent.exe" in lines[sample - 1]
    assert "10.0.0.1:443" in lines[sample + 1] and "9.9.9.9" not in lines[sample + 1]


def test_beacon_scanners_are_formatted(api):
    api({"/api/scan/beaconeye": {"beacons_found": 1, "findings": [
        {"summary": "Cobalt Strike beacon config in r.exe (4242)", "config": {"C2Server": "evil.example", "c2": "evil.example"}}],
        "output": "[+] Scanned 140 processes in 00:00:00.4"}})
    out = server.tdc_scan_beaconeye(4242)
    assert "C2Server: evil.example" in out and "{" not in out
    assert out.splitlines()[-1] == "[+] Scanned 140 processes in 00:00:00.4"


def test_pipes_tool_formats_families(api):
    fake = api({"/api/pipes": {"since": "2026-11-04T10:00:00+01:00", "truncated": False, "events": [
        {"type": "PipeCreated", "pipe": "\\MSSE-1234-server", "image": "C:\\x\\r.exe", "pid": 4072,
         "user": "LAB\\a", "timestamp": "2026-11-04T10:00:01.123+01:00", "family": "Cobalt Strike"},
        {"type": "PipeConnected", "pipe": "\\lsass", "image": "C:\\x\\r.exe", "pid": 4072,
         "timestamp": "2026-11-04T10:00:02+01:00", "family": None},
    ]}})
    out = server.tdc_pipes(pid="4072", name="msse", max_events=10)
    assert fake.calls[0][1] == {"max": 10, "pid": "4072", "name": "msse"}
    assert out.splitlines()[0].startswith("2 pipe event(s)")
    assert "PipeCreated" in out and "\\MSSE-1234-server" in out and "[Cobalt Strike]" in out
    assert "r.exe" in out and "C:\\x" not in out
    assert "Families: Cobalt Strike" in out

    fake = api({"/api/pipes": {"events": [], "available": False, "reason": "Sysmon not running"}})
    assert "Sysmon not running" in server.tdc_pipes(pid="4072@1700000000.5")
    assert fake.calls[0][1] == {"max": 100, "key": "4072@1700000000.5"}

    api({"/api/pipes": {"error": "invalid since: x"}})
    assert server.tdc_pipes(since="x") == "Error: invalid since: x"


def test_pipe_sessions_tool_reads_messages(api):
    import base64
    session = {"id": "s1", "pattern": "\\msagent_42", "match": "exact", "how": "attach",
               "mode": "observe", "squat": False, "state": "active", "connections": 1,
               "message_count": 2, "held_count": 0, "recording_truncated": False,
               "last_error": None, "self_connect_retries": 0}
    payload = b"MZ\x90\x00hello" + bytes(range(100))
    fake = api({
        "/api/pipes/intercept": {"sessions": [session]},
        "/api/pipes/intercept/s1": session,
        "/api/pipes/intercept/s1/messages": {"messages": [
            {"seq": 1, "conn": 1, "dir": "client_to_server", "ts": 1762246800.0, "size": len(payload),
             "data_b64": base64.b64encode(payload).decode(), "state": "passed", "truncated": False},
            {"seq": 2, "conn": 1, "dir": "server_to_client", "ts": 1762246801.0, "size": 3,
             "data_b64": base64.b64encode(b"abc").decode(), "state": "edited", "truncated": False,
             "original_b64": base64.b64encode(b"xyz").decode()},
        ]},
        "/api/pipes/intercept/nope": {"error": "Interception session nope not found"},
    })
    listing = server.tdc_pipe_sessions()
    assert "s1" in listing and "\\msagent_42" in listing and "active" in listing

    out = server.tdc_pipe_sessions("s1", max_messages=5)
    assert ("/api/pipes/intercept/s1/messages", {"after": 0, "limit": 5}) in fake.calls
    assert "\n2 message(s):" in out
    assert "4d 5a 90 00 68 65 6c 6c 6f" in out and "MZ..hello" in out
    assert out.count("00 01 02") == 1 and "..." in out          # first 64 bytes only
    assert "edited" in out and "78 79 7a" in out                # original shown
    assert server.tdc_pipe_sessions("nope") == "Error: Interception session nope not found"

    fake.routes["/api/pipes/intercept/s1"] = dict(session, message_count=7, state=None)
    out = server.tdc_pipe_sessions("s1", max_messages=2)
    assert "Session s1: ? -" in out
    assert "First 2 of 7 message(s); next page: after=2:" in out
    out = server.tdc_pipe_sessions("s1", max_messages=2, after=2)
    assert ("/api/pipes/intercept/s1/messages", {"after": 2, "limit": 2}) in fake.calls
    assert "2 of 7 message(s) after #2; next page: after=2:" in out

    fake.routes["/api/pipes/intercept"] = {"sessions": [dict(session, state=None)]}
    assert "s1  ?" in server.tdc_pipe_sessions()


def test_detonation_results_mentions_pipes(api):
    base = {"verdict": {"label": "SUSPICIOUS", "score": 2, "reasons": []}, "ready": {}}
    api({"/api/detonation/results": dict(base, named_pipes={"available": True, "pipes": [
        {"pipe": "\\MSSE-1-server", "family": "Cobalt Strike", "created_by": ["4072?"],
         "connected_by": ["812@1700000000.0"], "flags": ["c2_default", "cross_process"]},
        {"pipe": "\\MSSE-2-server", "family": "Cobalt Strike", "created_by": ["4072?"], "connected_by": [],
         "flags": ["c2_default"]},
        {"pipe": "\\abc", "family": None, "created_by": ["4072@1"], "connected_by": [], "flags": []},
        {"pipe": "\\spoolss", "family": None, "created_by": ["700@5.0"],
         "connected_by": ["4072@1", "4072@2"], "flags": ["sensitive_system"]},
    ], "evidence_findings": []})})
    out = server.tdc_detonation_results(pid=4072)
    assert "Named pipes: 4 (families Cobalt Strike)" in out and "[truncated]" not in out
    lines = out.splitlines()
    assert ("  \\MSSE-1-server [Cobalt Strike] c2_default, cross_process"
            " - created by 4072 (sample), connected by 812") in lines
    assert "  \\MSSE-2-server [Cobalt Strike] c2_default - created by 4072 (sample)" in lines
    # two instances of PID 4072 among the pipes: keep the keys apart
    assert "  \\spoolss sensitive_system - created by 700, connected by 4072@1, 4072@2" in lines
    assert not any(l.startswith("  \\abc") for l in lines)       # unflagged: count only

    # flagged pipes are picked before the 10-line cap
    plain = [{"pipe": f"\\p{i}", "family": None, "flags": []} for i in range(12)]
    api({"/api/detonation/results": dict(base, named_pipes={"available": True, "truncated": True,
        "pipes": plain + [{"pipe": "\\late", "family": None, "flags": ["random_name"]}],
        "evidence_findings": []})})
    out = server.tdc_detonation_results(pid=4072)
    assert "Named pipes: 13 [truncated]" in out and "  \\late random_name" in out

    api({"/api/detonation/results": dict(base, named_pipes={"available": True, "pipes": [
        {"pipe": "\\abc", "family": None, "flags": []}], "evidence_findings": []})})
    out = server.tdc_detonation_results(pid=4072)
    assert "Named pipes: 1" in out and "families" not in out

    api({"/api/detonation/results": dict(base, named_pipes={
        "available": False, "reason": "Sysmon not running", "pipes": [], "evidence_findings": []})})
    assert "Named pipes: unavailable (Sysmon not running)" in server.tdc_detonation_results(pid=4072)


def test_updates_status_lists_tools_and_progress(api):
    api({"/api/updates": {
        "mode": "updating", "checked_at": "2026-11-13T10:00:00Z", "progress": {"done": 1, "total": 3, "current": "LitterBox"},
        "tools": [{"id": "capa", "status": "update_available", "installed": "9.0.0", "available": "9.1.0"},
                  {"id": "rustinel", "status": "pinned_update", "installed": "1.1.1", "available": "1.2.0",
                   "pinned": "1.1.1", "detail": "Pinned"}]}})
    out = server.tdc_updates_status()
    assert "Mode: updating" in out and "Updating 1/3: LitterBox" in out
    assert "capa: update_available (9.0.0 -> 9.1.0)" in out
    assert "[pinned 1.1.1]" in out


def test_updates_apply_sends_a_list_of_ids(monkeypatch):
    sent = {}

    def fake_call(method, path, **kwargs):
        sent.update(method=method, path=path, **kwargs)
        return {"started": True, "tools": ["capa", "litterbox"]}

    monkeypatch.setattr(server, "_call", fake_call)
    out = server.tdc_updates_apply(tools="capa, litterbox", include_pinned=True)
    assert sent["method"] == "POST" and sent["path"] == "/api/updates/apply"
    assert sent["json"] == {"tools": ["capa", "litterbox"], "include_pinned": True}
    assert "capa, litterbox" in out
    server.tdc_updates_apply()
    assert sent["json"] == {"tools": "all", "include_pinned": False}


def test_updates_apply_passes_a_mixed_list_on_for_the_server_to_refuse(monkeypatch):
    sent = {}

    def fake_call(method, path, **kwargs):
        sent.update(kwargs)
        return {"error": 'Use "all" alone or a list of tool ids'}

    monkeypatch.setattr(server, "_call", fake_call)
    out = server.tdc_updates_apply(tools="all,capa")
    assert sent["json"]["tools"] == ["all", "capa"]
    assert out == 'Error: Use "all" alone or a list of tool ids'


def test_updates_apply_reports_the_refusal(monkeypatch):
    monkeypatch.setattr(server, "_call", lambda *a, **k: {"error": "A detonation is running. Wait until it finishes."})
    assert server.tdc_updates_apply().startswith("Error: A detonation is running")


def test_every_tool_has_a_docstring_with_its_arguments():
    import inspect
    tools = [getattr(server, n) for n in dir(server) if n.startswith("tdc_")]
    assert len(tools) >= 46
    for tool in tools:
        doc = inspect.getdoc(tool) or ""
        assert doc, f"{tool.__name__} has no docstring"
        for param in inspect.signature(tool).parameters:
            assert param in doc, f"{tool.__name__}: argument '{param}' not documented"


class _FakeResponse:
    is_error = False
    status_code = 200
    text = "{}"

    def __init__(self, body):
        self._body = body

    def json(self):
        return self._body


def _record_httpx(monkeypatch, body):
    sent = []

    def fake(*args, **kwargs):
        sent.append({"args": args, **kwargs})
        return _FakeResponse(body)

    for name in ("get", "post", "request"):
        monkeypatch.setattr(server.httpx, name, fake)
    return sent


def test_requests_carry_the_mcp_headers_and_the_tool_name(monkeypatch):
    sent = _record_httpx(monkeypatch, {"sysmon": {"online": True}})
    server.tdc_status()
    assert sent[0]["headers"]["X-TDC-Client"] == "mcp"
    assert sent[0]["headers"]["X-TDC-MCP-Tool"] == "tdc_status"


def test_post_and_call_helpers_carry_the_headers_too(monkeypatch):
    sent = _record_httpx(monkeypatch, {"ok": True})
    server.tdc_service_launch("sysmon")                    # _post
    server.tdc_updates_check()                             # _call
    assert [s["headers"]["X-TDC-MCP-Tool"] for s in sent] == ["tdc_service_launch", "tdc_updates_check"]
    assert all(s["headers"]["X-TDC-Client"] == "mcp" for s in sent)


def test_every_registered_tool_sets_its_own_name():
    seen = {}

    def spy(*a, **k):
        seen["tool"] = server._current_tool.get()
        raise RuntimeError("stop")

    names = [n for n in dir(server) if n.startswith("tdc_")]
    assert len(names) >= 47
    original = server._get, server._post, server._call
    server._get = server._post = server._call = spy
    try:
        for name in names:
            fn = getattr(server, name)
            import inspect
            args = {p.name: "1" for p in inspect.signature(fn).parameters.values()
                    if p.default is inspect.Parameter.empty}
            seen.clear()
            try:
                fn(**args)
            except Exception:
                pass
            assert seen.get("tool") in (name, None), name
    finally:
        server._get, server._post, server._call = original
    assert server._current_tool.get() == ""


def test_logs_search_sends_the_query_and_the_headers(monkeypatch):
    sent = _record_httpx(monkeypatch, {
        "type": "events", "count": 2, "matched": 2, "truncated": False, "took_ms": 3,
        "events": [{"time": "2026-11-14T10:00:00Z", "source": "dns", "message": "evil.example -> 1.2.3.4"},
                   {"time": "2026-11-14T09:00:00Z", "source": "mcp", "message": "tdc_status \u2192 GET /api/status (200)"}]})
    out = server.tdc_logs_search(query="source=dns", earliest="-1h", limit=50)
    call = sent[0]
    assert call["args"][0] == "GET" and call["args"][1].endswith("/api/logs/search")
    assert call["params"] == {"q": "source=dns", "earliest": "-1h", "limit": 50}
    assert call["headers"]["X-TDC-MCP-Tool"] == "tdc_logs_search"
    assert "2 events" in out and "evil.example -> 1.2.3.4" in out and "dns" in out


def test_logs_search_formats_a_table_and_errors(monkeypatch):
    _record_httpx(monkeypatch, {"type": "table", "count": 2, "matched": 9, "truncated": False, "events": [],
                                "columns": ["source", "count"], "rows": [["dns", 5], ["mcp", 4]]})
    out = server.tdc_logs_search("* | stats count by source")
    assert "source" in out and "dns" in out and "5" in out and "2 rows" in out
    monkeypatch.setattr(server, "_call", lambda *a, **k: {"error": "Unknown command bogus", "pos": 9})
    out = server.tdc_logs_search("x | bogus")
    assert out.startswith("Search error: Unknown command bogus") and "9" in out


def test_firewall_connections_sends_the_filters_and_defangs(monkeypatch):
    sent = _record_httpx(monkeypatch, {
        "count": 7, "truncated": True, "isolated": True, "ask_mode": "detonation", "rules_error": None,
        "connections": [{"image": "C:\\Users\\a\\loader.exe", "pid": 4242, "protocol": "tcp", "dst_ip": "203.0.113.7",
                         "dst_port": 8443, "dst_hostname": "evil.example.com", "count": 12, "severity": "critical",
                         "state": "blocked", "rule_id": "TDC-FW-abc", "tags": ["beacon", "detonated"], "fw_dropped": 3,
                         "last_seen": "2026-11-16T10:05:00Z", "self": False,
                         "geo": {"scope": "public", "cc": "NL", "asn": 64500, "as_org": "EXAMPLE-AS"}}]})
    out = server.tdc_firewall_connections(since="-2h", tag="beacon", process="loader", limit=20)
    call = sent[0]
    assert call["args"][0] == "GET" and call["args"][1].endswith("/api/firewall/connections")
    assert call["params"]["max"] == 20 and call["params"]["tag"] == "beacon" and call["params"]["process"] == "loader"
    assert float(call["params"]["since"]) > 0               # the server takes epoch or ISO, not -2h
    assert call["headers"]["X-TDC-MCP-Tool"] == "tdc_firewall_connections"
    assert "7 connections, the 1 most severe shown" in out and "ISOLATED on" in out
    assert "loader.exe (PID 4242)" in out and "203.0.113.7:8443" in out and "TDC-FW-abc" in out
    assert "evil[.]example[.]com" in out and "evil.example.com" not in out
    assert "NL AS64500 EXAMPLE-AS" in out and "beacon,detonated" in out and "endpoint_dropped=3" in out


def test_firewall_connections_passes_iso_and_all_and_reports_errors(monkeypatch):
    sent = _record_httpx(monkeypatch, {"count": 0, "connections": []})
    server.tdc_firewall_connections(since="2026-11-16T00:00:00Z")
    server.tdc_firewall_connections(since="all")
    assert sent[0]["params"]["since"] == "2026-11-16T00:00:00Z" and "since" not in sent[1]["params"]
    monkeypatch.setattr(server, "_call", lambda *a, **k: {"error": "since must be an ISO-8601 time or epoch seconds"})
    assert server.tdc_firewall_connections(since="yesterday").startswith("Error: since must be")


def test_firewall_captures_lists_the_newest_with_a_defanged_url(api):
    fake = api({"/api/firewall/captures": {"captures": [
        {"fetched_at": "2026-11-16T10:06:00Z", "sha256": "ab" * 32, "size": 73802, "magic": "MZ",
         "url": "http://203.0.113.7:8443/stage2.exe", "dst_ip": "203.0.113.7", "dst_port": 8443,
         "image": "C:\\Users\\a\\loader.exe", "pid": 4242, "path": "C:\\tdc\\samples\\ab\\" + "ab" * 32},
        {"fetched_at": "2026-11-16T09:00:00Z", "sha256": "cd" * 32, "url": "https://x.example/a"}]}})
    # review m-1: the forms Task 7 m-4 fixed in the UI's fwDefang, a scheme with backslashes and no scheme at all
    assert server._defang("http:\\\\evil.example\\a.exe") == "hxxp:\\\\evil[.]example\\a.exe"
    assert server._defang("//evil.example/a") == "//evil[.]example/a"
    assert server._defang("javascript:alert(1).x") == "javascript[:]alert(1)[.]x"
    assert server._defang("evil.example:8080/x.exe") == "evil[.]example:8080/x.exe"
    out = server.tdc_firewall_captures(limit=1)
    assert fake.calls[0][0] == "/api/firewall/captures"
    assert "2 captures, the newest 1 shown" in out and "ab" * 32 in out and "cd" * 32 not in out
    assert "hxxp://203[.]0[.]113[.]7:8443/stage2.exe" in out and "http://" not in out
    assert "C:\\tdc\\samples\\ab\\" in out and "MZ" in out


def test_no_firewall_tool_changes_state():
    """The FIREWALL tools are read-only on purpose: a model must not take the chamber off the network, lift a block,
    answer a decision, kill a process or switch the firewall on by itself."""
    import inspect
    source = inspect.getsource(server)
    for route in ("/api/firewall/block", "/api/firewall/unblock", "/api/firewall/isolate", "/api/firewall/decide",
                  "/api/firewall/ask", "/api/firewall/enable", "/api/firewall/kill"):
        assert route not in source, route
    names = sorted(n for n in dir(server) if n.startswith("tdc_firewall"))
    assert names == ["tdc_firewall_captures", "tdc_firewall_connections"]


# --- Drivers (read-only: the BYOVD question, never a load) ---------------------------


def _driver_row(name, state, **kw):
    """One row of `/api/drivers`, as `_driver_row` of webui/app.py builds it."""
    row = {"sha256": "aa" * 32, "name": name, "paths": ["C:\\Windows\\System32\\drivers\\" + name],
           "source": "disk", "sources": ["disk"], "signer": "Contoso Ltd", "signature_status": "valid",
           "catalog": None, "kind": "driver", "arch": "x64", "state": "ok", "detail": None,
           "loaded": None, "flag_count": 0, "flag_severity": {"high": 0, "medium": 0, "low": 0}, "static": "none",
           "severity": "low", "analyzed_at": "2026-11-30T10:00:00+00:00",
           "blocklist": {"state": state, "rule_kind": None, "rule_id": None,
                         "policy_source": "C:\\tools\\loldrivers\\policy.xml",
                         "basis": ["sha256", "filename"], "complete": True, "uncompared": []}}
    row.update(kw)
    row.setdefault("id", row["sha256"])
    return row


_CATALOG_ENTRY = {"id": "e1c2b0de", "tags": ["byovd", "process-kill"], "category": "vulnerable driver",
                  "link": "https://www.loldrivers.io/drivers/e1c2b0de/", "commands": None}


def test_tdc_drivers_list_formats_text_and_caps_the_list(api):
    """Formatted text, and the list is capped: a box carries some 400 drivers and an MCP answer that printed
    every one of them would bury the loudest finding it put first."""
    rows = [_driver_row("d%02d.sys" % i, "unknown", sha256="%064x" % i,
                        blocklist={"state": "unknown", "rule_kind": None, "rule_id": None,
                                   "policy_source": None, "basis": [], "complete": False,
                                   "uncompared": []})
            for i in range(40)]
    fake = api({"/api/drivers": {"drivers": rows, "count": len(rows), "run": None}})
    out = server.tdc_drivers_list()
    assert out.splitlines()[0].startswith("Drivers:") and len(out.splitlines()) <= 25
    assert fake.calls[0][0] == "/api/drivers" and fake.calls[0][1] is None
    assert "40 records" in out and "d00.sys" in out and "d39.sys" not in out
    assert "{" not in out
    # an `unknown` carries the word of its cause, never the bare state - and the cause is
    # "no deny rule": `policy_source` is null both where there is no policy and where one
    # was read and denies nothing, so the word must not claim the first
    assert "no deny rule" in out
    # a run has not happened in this process: the records are the stored ones
    assert "no inventory run" in out.lower()


def test_tdc_driver_report_surfaces_the_blocklist_state(api):
    """The dossier of one record, and the state in the API's word and in the words that say what it means:
    `allowed` is "no rule matched", never "proven not blocked", and the two structural blind spots travel
    with every state. What the *policy* could not be asked is its own line, apart from what *this file*
    could not bring."""
    record = dict(_driver_row("vulndrv.sys", "allowed", catalog=_CATALOG_ENTRY,
                              source="dropped", sources=["dropped", "disk"], severity="high",
                              paths=["C:\\Users\\a\\AppData\\vulndrv.sys",
                                     "C:\\Windows\\System32\\drivers\\vulndrv.sys"]),
                  sha1="bb" * 20, md5="cc" * 16, authenticode_sha256="dd" * 32,
                  subsystem="native", signature={"status": "valid", "signer": "Contoso Ltd", "tbs": None},
                  flags=[], loaded={"service": "vulndrv", "base": "0xfffff80012340000", "size": 40960},
                  posture={"secure_boot": False, "hvci": False, "blocklist": False,
                           "testsigning": True, "kernel_debug": False, "makemeppl": False})
    record["blocklist"] = dict(record["blocklist"],
                               uncompared=["signer_narrowed", "filename_narrowed", "unenforced"])
    fake = api({"/api/drivers/" + "aa" * 32: {"driver": record}})
    out = server.tdc_driver_report("aa" * 32)
    assert "allowed" in out
    assert fake.calls[0][0] == "/api/drivers/" + "aa" * 32
    assert "no rule matched" in out and "proven not blocked" in out
    assert "Known-vulnerable" in out and "e1c2b0de" in out and "BYOVD case" in out
    # what the answer rests on, in the words the tab uses
    assert "the file's SHA-256" in out and "the file name" in out
    # the two blind spots, with every state
    assert "page hash" in out and "TBS hash" in out
    # and the three kinds of rule the policy carries that nothing could answer - on their
    # own line, because that is about the policy and not about this file
    assert "Not compared" in out and "window of file versions" in out
    # the `unenforced` line names both halves of it: a file rule no scenario references and
    # a signer only the user-mode scenario denies, which Code Integrity applies no more
    assert "signing scenario does not carry" in out and "user-mode scenario denies" in out
    assert "narrowed below their certificate root" in out
    # the posture the record was taken under, and that it is the workbench one
    assert "Test signing on" in out and "workbench" in out
    assert "dropped" in out and "vulndrv" in out and "{" not in out


def test_tdc_driver_report_tells_a_signature_nobody_asked_about_from_an_unsigned_file(api):
    """The signature check is one PowerShell run with one timeout for all ~400 paths of a box: a run that
    did not answer leaves every record with no signer and a `detail`, which is not the same statement as
    `NotSigned`. "not asked" is the word for the first."""
    def record(**signature):
        out = dict(_driver_row("vulndrv.sys", "allowed", signer=None), flags=[],
                   signature=dict({"signer": None, "tbs": None, "detail": None}, **signature))
        out["signature_status"] = out["signature"]["status"]
        return out

    not_asked = record(status="unknown", detail="cannot be verified: powershell did not answer")
    unsigned = record(status="NotSigned")
    api({"/api/drivers/" + "aa" * 32: {"driver": not_asked}})
    out = server.tdc_driver_report("aa" * 32)
    assert "not asked" in out and "no signer" not in out
    assert "powershell did not answer" in out
    api({"/api/drivers/" + "aa" * 32: {"driver": unsigned}})
    out = server.tdc_driver_report("aa" * 32)
    assert "no signer" in out and "not asked" not in out


def test_tdc_drivers_list_filters_by_state(api):
    """The route's own filter, not one of this tool's making, and a known-vulnerable driver that no rule
    stops is the BYOVD finding the list puts first."""
    fake = api({"/api/drivers": {"drivers": [_driver_row("vulndrv.sys", "allowed", catalog=_CATALOG_ENTRY,
                                                         severity="high")],
                                 "count": 1,
                                 "run": {"state": "done", "analyzed_at": "2026-11-30T10:00:00+00:00",
                                         "took": 12.4, "detail": None, "count": 1, "found": 2,
                                         "sources": {"kernel_modules": {"state": "ok", "count": 310,
                                                                        "skipped": 0, "detail": None},
                                                     "kernel_services": {"state": "partial", "count": 12,
                                                                         "skipped": 3,
                                                                         "detail": "a service key refused access"},
                                                     "driver_files": {"state": "ok", "count": 400,
                                                                      "skipped": 0, "detail": None}}}}})
    out = server.tdc_drivers_list(state="allowed")
    assert "vulndrv.sys" in out
    assert fake.calls[0][1] == {"blocklist": "allowed"}
    assert "no rule matched" in out and "known-vulnerable" in out
    # what the run said about itself: a source that came up short is not read as a complete inventory
    assert "partial" in out and "kernel_services" in out and "3 skipped" in out
    assert server.tdc_drivers_list(source="dropped") and fake.calls[1][1] == {"source": "dropped"}


def test_there_is_no_mcp_tool_for_loading_a_driver():
    """A design decision, not an omission: an agent does not load a driver into a kernel and does not drive a
    kernel debugger. The two tools of this tab read what it has; loading, unloading, a kd command and the
    inventory run (240 s, and an entry in the shared scan history) are the user's press, so the routes of
    them are in no tool here - the later plans' ones included."""
    import inspect
    names = {n for n in dir(server) if n.startswith("tdc_")}
    assert not {"tdc_driver_load", "tdc_driver_unload", "tdc_kd_command"} & names
    assert {"tdc_drivers_list", "tdc_driver_report", "tdc_driver_analyze"} <= names
    source = inspect.getsource(server)
    for route in ("/api/drivers/load", "/api/drivers/unload", "/api/drivers/inventory",
                  "/api/drivers/<sha256>/rizin-copy", "/api/kd/", "/api/ppl/"):
        assert route not in source, route
    assert sorted(n for n in names if "driver" in n) == ["tdc_driver_analyze", "tdc_driver_report", "tdc_drivers_list"]


# --- Drivers: the static findings -------------------------------------------------------


def _flag(type, severity, address, detail="found", **kw):
    flag = {"type": type, "severity": severity, "detail": detail, "address": address,
            "evidence": {"why": "because", "basis": kw.pop("basis", "import")}}
    flag.update(kw)
    return flag


_FLAGS = [_flag("model_primitive", "low", "0x140002000", "ZwOpenKey is imported"),
          _flag("memory_primitive", "high", "0x140001010", "MmMapIoSpace is imported"),
          _flag("no_access_check", "medium", "0x140001018", "no check is imported", needs_corroboration=True)]
_IMPORT_LIMIT = "Only the import table and the strings in the image's sections were read; no code was decoded."
_CODE_LIMIT = "the handler compares no constant this pass reads as an IOCTL code; a jump table is not read"


def _passes(imports="done", code="not_run", code_limits=()):
    return {"imports": {"state": imports, "detail": None, "limits": [_IMPORT_LIMIT] if imports == "done" else [],
                        "analyzed_at": "2026-12-02T10:00:00+00:00", "posture": None},
            "code": {"state": code, "detail": None, "limits": list(code_limits),
                     "analyzed_at": "2026-12-02T10:05:00+00:00" if code == "done" else None, "posture": None}}


def _report_record(**kw):
    record = dict(_driver_row("vulndrv.sys", "allowed"), flags=list(_FLAGS), static=_passes(), signature={
        "status": "valid", "signer": "Contoso Ltd", "tbs": None,
        "certificates": [{"role": "signer"}, {"role": "chain"}], "valid_at_signing": True, "expired_now": True,
        "sha1_only": False, "revocation": "not_checked"})
    record.update(kw)
    return record


def _report_for(api, **kw):
    api({"/api/drivers/" + "aa" * 32: {"driver": _report_record(**kw)}})
    return server.tdc_driver_report("aa" * 32)


def _list_for(api, **kw):
    api({"/api/drivers": {"drivers": [_driver_row("vulndrv.sys", "allowed", **kw)], "count": 1, "run": None}})
    return server.tdc_drivers_list()


def test_tdc_driver_report_lists_findings_with_addresses_and_limits(api):
    out = _report_for(api)
    assert "memory_primitive" in out and "0x140001010" in out and "needs corroboration" in out
    assert out.index("memory_primitive") < out.index("no_access_check") < out.index("model_primitive")
    assert _IMPORT_LIMIT in out and "Static findings: 3 (1 high, 1 medium, 1 low)" in out
    # the signature facts that were read, and the one that was not asked
    assert "2 certificates" in out and "valid at signing" in out and "expired now" in out
    assert "revocation not checked" in out


def test_tdc_driver_report_tells_unanalysed_from_nothing_found(api):
    assert "not analysed" in _report_for(api, flags=[], static=_passes(imports="not_run"))
    assert "not analysed" in _report_for(api, flags=[], static=None)
    out = _report_for(api, flags=[], static=_passes(imports="done"))
    assert "no static findings" in out and "not analysed" not in out
    assert _IMPORT_LIMIT in out and "not read" in out


def test_tdc_driver_report_says_skipped_with_its_reason_and_not_not_analysed(api):
    skipped = _passes(imports="skipped")
    skipped["imports"]["detail"] = "not a driver the pass can read: the file imports no kernel module"
    out = _report_for(api, flags=[], static=skipped)
    assert "skipped: not a driver the pass can read" in out and "not analysed" not in out
    failed = _passes(imports="failed")
    failed["imports"]["detail"] = "the imports and strings cannot be read: boom"
    out = _report_for(api, flags=[], static=failed)
    assert "failed: the imports and strings cannot be read: boom" in out and "not analysed" not in out


def test_tdc_driver_report_names_a_code_pass_that_has_not_run_and_the_limits_of_one_that_has(api):
    assert "Code pass: not run" in _report_for(api)
    out = _report_for(api, static=_passes(code="done", code_limits=[_CODE_LIMIT]))
    assert _CODE_LIMIT in out and "Code pass: not run" not in out


def test_tdc_driver_report_caps_the_findings(api):
    flags = [_flag("ioctl_code", "low", "0x1400%05x" % i) for i in range(60)]
    out = _report_for(api, flags=flags)
    assert "Static findings: 60" in out and "0x140000000" in out and "0x14000003b" not in out
    assert "more findings" in out and len(out.splitlines()) < 90


def test_tdc_drivers_list_marks_zero_only_when_measured(api):
    assert "0 static findings" in _list_for(api, static="imports")
    assert "static findings" not in _list_for(api, static="none")
    out = _list_for(api, static="code", flag_count=3, flag_severity={"high": 1, "medium": 0, "low": 2})
    assert "3 static findings" in out and "1 high" in out


def _recorded_call(monkeypatch, answer):
    posted = []

    def fake(method, path, **kwargs):
        posted.append((path, kwargs.get("json")))
        assert method == "POST" and "data" not in kwargs         # the route reads JSON, not a form
        return answer

    monkeypatch.setattr(server, "_call", fake)
    return posted


def _analysed_row(**kw):
    driver = dict(_report_record(static=_passes(code="done", code_limits=[_CODE_LIMIT])),
                  flags=list(_FLAGS) + [_flag("ioctl_code", "high", "0x140001500", "IOCTL 0x222003", basis="code")])
    return {"ok": True, "driver": driver, "row": _driver_row("vulndrv.sys", "allowed", **kw)}


def test_tdc_driver_analyze_posts_and_lists_the_loudest_first(monkeypatch):
    posted = _recorded_call(monkeypatch, _analysed_row())
    out = server.tdc_driver_analyze("AA" * 32)
    assert posted == [("/api/drivers/analyze", {"sha256": "aa" * 32})]
    assert out.index("ioctl_code") < out.index("no_access_check") < out.index("model_primitive")
    assert "0x140001500" in out and "2 high" in out.splitlines()[0]
    assert "needs corroboration" in out and _CODE_LIMIT in out and _IMPORT_LIMIT in out


def test_tdc_driver_analyze_says_a_504_is_still_running(monkeypatch):
    _recorded_call(monkeypatch, {"running": True, "error": "HTTP 504"})
    out = server.tdc_driver_analyze("aa" * 32)
    assert "still running" in out and "tdc_driver_report" in out


def test_tdc_driver_analyze_names_the_other_driver_of_a_409_and_passes_errors_on(monkeypatch):
    _recorded_call(monkeypatch, {"busy": True, "sha256": "bb" * 32, "error": "HTTP 409"})
    out = server.tdc_driver_analyze("aa" * 32)
    assert "bb" * 32 in out and "Busy" in out
    _recorded_call(monkeypatch, {"error": "rizin is not installed at C:\\tools\\rizin", "path": "C:\\tools\\rizin"})
    assert server.tdc_driver_analyze("aa" * 32).startswith("Error: rizin is not installed")
    _recorded_call(monkeypatch, {"error": "no driver record for " + "aa" * 32})
    assert server.tdc_driver_analyze("aa" * 32).startswith("Error: no driver record")


def test_tdc_driver_analyze_caps_the_findings(monkeypatch):
    flags = [_flag("ioctl_code", "low", "0x1400%05x" % i, basis="code") for i in range(60)]
    row = _analysed_row()
    row["driver"]["flags"] = flags
    _recorded_call(monkeypatch, row)
    out = server.tdc_driver_analyze("aa" * 32)
    assert "0x140000000" in out and "0x14000003b" not in out and "more findings" in out


_ANALYSIS = {"sha256": "aa" * 32, "state": "failed", "detail": "RizinDied: rizin exited",
             "started_at": "2026-12-02T10:00:00+00:00", "finished_at": "2026-12-02T10:01:00+00:00"}


def test_tdc_drivers_list_shows_the_last_code_analysis(api):
    api({"/api/drivers": {"drivers": [_driver_row("vulndrv.sys", "allowed")], "count": 1, "run": None,
                          "analysis": _ANALYSIS}})
    out = server.tdc_drivers_list()
    line = next(line for line in out.splitlines() if line.startswith("Last code analysis:"))
    assert ("aa" * 32)[:16] in line and "failed" in line and "RizinDied" in line
    api({"/api/drivers": {"drivers": [], "count": 0, "run": None, "analysis": None}})
    assert "Last code analysis: none in this web UI process" in server.tdc_drivers_list()


def test_tdc_driver_report_shows_the_last_code_analysis_of_its_own_driver_only(api):
    api({"/api/drivers/" + "aa" * 32: {"driver": _report_record(), "analysis": _ANALYSIS}})
    out = server.tdc_driver_report("aa" * 32)
    assert "Last code analysis:" in out and "RizinDied" in out
    api({"/api/drivers/" + "aa" * 32: {"driver": _report_record(), "analysis": dict(_ANALYSIS, sha256="bb" * 32)}})
    assert "Last code analysis:" not in server.tdc_driver_report("aa" * 32)


def test_the_limits_a_report_prints_are_capped(api):
    passes = _passes(code="done", code_limits=[f"limit number {n}" for n in range(40)])
    out = _report_for(api, static=passes)
    assert "limit number 0" in out and "limit number 39" not in out
    assert "… and 31 more" in out


def test_the_signature_facts_say_they_were_not_verified(api):
    record = _report_record()
    record["signature"]["facts_scope"] = "The certificates were read from the file's bytes and not verified."
    api({"/api/drivers/" + "aa" * 32: {"driver": record}})
    out = server.tdc_driver_report("aa" * 32)
    assert "not verified" in out and "outer signature SHA-1 only" in out


# --- Posture: the stance of the box, and a submission that has to be acknowledged -------------------------


def _posture_answer(stance, **switches):
    """What GET /api/posture answers: the six switches, `detail`, `read_at`, the stance and its lists."""
    values = {"secure_boot": True, "hvci": True, "blocklist": True,
              "testsigning": False, "kernel_debug": False, "makemeppl": False}
    values.update(switches)
    detail = {name: ("read from the registry" if value is not None else f"{name} could not be read: no answer")
              for name, value in values.items()}
    from driver_posture import SWITCHES
    visible = [n for n, s in SWITCHES.items() if s["group"] == "visible" and values[n] is s["workbench"]]
    capable = [n for n, s in SWITCHES.items() if s["group"] == "capable" and values[n] is s["workbench"]]
    unread = [n for n in SWITCHES if values[n] is None]
    return dict(values, detail=detail, read_at="2026-12-09T10:00:00Z", stance=stance,
                visible=visible, capable=capable, unread=unread)


def test_tdc_posture_names_the_stance_and_every_switch(api):
    fake = api({"/api/posture": _posture_answer("workbench", testsigning=True, secure_boot=False,
                                                kernel_debug=None)})
    out = server.tdc_posture()
    assert fake.calls[0][0] == "/api/posture"
    assert out.splitlines()[0].startswith("Stance: workbench")
    for name in ("secure_boot", "hvci", "blocklist", "testsigning", "kernel_debug", "makemeppl"):
        assert name in out, name
    line = {name: next(l for l in out.splitlines() if l.strip().startswith(name))
            for name in ("secure_boot", "hvci", "testsigning", "kernel_debug", "makemeppl")}
    assert "(visible)" in line["testsigning"] and "on" in line["testsigning"]
    assert "(capable)" in line["secure_boot"] and "off" in line["secure_boot"]
    # a switch standing on its workbench value says what it means; one that does not, says nothing of the kind
    assert server._POSTURE_MEANS["testsigning"] in line["testsigning"]
    assert server._POSTURE_MEANS["secure_boot"] in line["secure_boot"]
    assert server._POSTURE_MEANS["hvci"] not in line["hvci"]
    assert server._POSTURE_MEANS["makemeppl"] not in line["makemeppl"]
    # a switch nothing could read is never "off"
    assert "not read: kernel_debug could not be read: no answer" in line["kernel_debug"]
    assert "off" not in line["kernel_debug"]
    assert "Read at: 2026-12-09T10:00:00Z" in out


def test_tdc_posture_on_the_normal_box_says_capable_and_that_a_sample_sees_nothing(api):
    api({"/api/posture": _posture_answer("capable", secure_boot=False)})
    first = server.tdc_posture().splitlines()[0]
    assert first.startswith("Stance: capable")
    assert "sees nothing" in first
    api({"/api/posture": _posture_answer("detonation")})
    assert server.tdc_posture().splitlines()[0].startswith("Stance: detonation")
    api({"/api/posture": _posture_answer("unread", makemeppl=None)})
    unread = server.tdc_posture().splitlines()[0]
    assert unread.startswith("Stance: unread") and "not known" in unread


def test_the_posture_means_texts_are_the_ones_of_the_web_ui():
    """The MCP server cannot import the web UI, so it carries a copy of the texts: this is what keeps them one."""
    from driver_posture import SWITCHES
    assert set(server._POSTURE_MEANS) == set(SWITCHES)
    for name, switch in SWITCHES.items():
        assert server._POSTURE_MEANS[name] == switch["means"], name
    assert [name for name, *_ in server._POSTURE_ORDER] == list(SWITCHES)
    assert {name: group for name, group, *_ in server._POSTURE_ORDER} == {n: s["group"] for n, s in SWITCHES.items()}


class _Reply:
    def __init__(self, status, body):
        self.status_code, self._body = status, body
        self.is_error = status >= 400
        self.text = str(body)

    def json(self):
        return self._body


def _refused_body():
    return {"error": "This box stands in the workbench posture: ...", "posture_refused": True,
            "stance": "workbench", "visible": ["testsigning", "kernel_debug"],
            "posture": _posture_answer("workbench", testsigning=True, kernel_debug=True)}


def _submit_with(monkeypatch, tmp_path, status, body):
    sent = []

    def fake_post(url, **kwargs):
        sent.append({"url": url, **kwargs})
        return _Reply(status, body)

    monkeypatch.setattr(server.httpx, "post", fake_post)
    sample = tmp_path / "s.exe"
    sample.write_bytes(b"MZ")
    return sent, str(sample)


def test_a_refused_submission_is_text_naming_the_switches_not_an_exception(monkeypatch, tmp_path):
    sent, path = _submit_with(monkeypatch, tmp_path, 409, _refused_body())
    out = server.tdc_submit_file(path)
    assert "workbench" in out and "testsigning" in out and "kernel_debug" in out
    assert server._POSTURE_MEANS["testsigning"] in out and server._POSTURE_MEANS["kernel_debug"] in out
    assert "makemeppl" not in out                                  # only the switches the answer names
    assert "acknowledge_posture=True" in out and "posture" in out.split("acknowledge_posture=True", 1)[1]
    assert "nothing was detonated" in out
    assert "acknowledge_posture" not in (sent[0]["data"] or {})


def test_the_acknowledgement_is_sent_as_a_form_field(monkeypatch, tmp_path):
    sent, path = _submit_with(monkeypatch, tmp_path, 202, {"status": "submitted"})
    server.tdc_submit_file(path, acknowledge_posture=True)
    assert sent[0]["data"] == {"target": "both", "acknowledge_posture": "1"}
    assert sent[0]["url"].endswith("/api/submit")
    sent2, path2 = _submit_with(monkeypatch, tmp_path, 202, {"status": "submitted"})
    server.tdc_submit_file(path2, target="agent")
    assert sent2[0]["data"] == {"target": "agent"}                 # no acknowledgement unless it was asked for


def test_every_other_submit_error_is_still_an_exception(monkeypatch, tmp_path):
    _, path = _submit_with(monkeypatch, tmp_path, 409, {"error": "a network session is running", "busy": True,
                                                       "session": "abc"})
    with pytest.raises(RuntimeError, match="HTTP 409: a network session is running"):
        server.tdc_submit_file(path)
    _, path = _submit_with(monkeypatch, tmp_path, 400, {"error": "unknown netmode"})
    with pytest.raises(RuntimeError, match="HTTP 400: unknown netmode"):
        server.tdc_submit_file(path)


def test_there_is_still_no_mcp_tool_that_changes_the_posture():
    import inspect
    names = {n for n in dir(server) if n.startswith("tdc_")}
    assert "tdc_posture" in names
    assert not {"tdc_set_posture", "tdc_workbench"} & names
    source = inspect.getsource(server)
    for token in ("bcdedit", "set-workbench-mode", "makemeppl_load", "/api/posture/set"):
        assert token not in source, token
    tool = inspect.getsource(server.tdc_posture)
    assert "_get(" in tool and "_post(" not in tool and "_call(" not in tool


def test_tdc_posture_claims_no_capability_the_capable_box_does_not_have(api):
    """Final review, Important 4: `capable` says a switch only loosens what may load, never that the box can do
    workbench work; with Secure Boot read on it says the workbench posture cannot be switched on yet."""
    blocked = "Secure Boot is on, so the workbench posture cannot be switched on yet."
    api({"/api/posture": _posture_answer("capable", hvci=False)})
    first = server.tdc_posture().splitlines()[0]
    assert "only loosens what may load" in first and "workbench work" not in first
    assert first.endswith(blocked)
    api({"/api/posture": _posture_answer("capable", secure_boot=False)})
    assert blocked not in server.tdc_posture()
    api({"/api/posture": _posture_answer("capable", hvci=False, secure_boot=None)})
    assert blocked not in server.tdc_posture(), "an unread Secure Boot is not on"
