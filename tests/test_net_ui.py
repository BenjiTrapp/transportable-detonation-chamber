"""The NETWORK tab: the report of a pcap in the web UI (app.js, index.html, the style sheets).

Regressions covered:
  * a tab nobody can reach: the button between PIPES and SYSMON, the (i) text, the seven
    sub-tabs (no FINGERPRINT yet), the switch that loads it, the help entry and the routes
  * a value of a capture (name, URL, process, rule name, finding, indicator, file name, error)
    reaching the markup unescaped; a header read under its capitalised name (the masked report
    has lower-case keys); a file offered as a link
  * "could not decide" shown as "nothing found": a rule left undecided, a spent regex, hash or
    text budget, a capture past its event cap (events_capped), a cut capture and a failed step
    each need their own say in OVERVIEW; a capture without
    traffic is "not observed" with its note, never "nothing found"; a spent decoding budget
    (decoded_capped) and DNS answers cut by their budget (dns_answers_capped) too (follow-up F1)
  * a verdict built on a cut capture read "No malicious indicators detected": both verdict
    banners show INCOMPLETE and its reasons; a flow cut by the per-flow cap (flows_capped) is
    "could not decide", a report that only keeps part of the text (report_text_cut) says so
    without claiming the analysis missed it (follow-up F2)
  * a finding another finding absorbed (superseded_by) listed under "suppressed by the baseline",
    here and in the memory evidence block; baseline events and findings not marked
  * the evidence source `network` drawn as live memory (the verdict flow's default kind)
  * the panel for the Submit tab defined but never called by renderDetonationPanels
  * a data table that cannot be sorted, a chart card without CHART / TABLE, a colour written
    into the script, a colour variable that only one theme defines
  * the mode field of the Submit tab (Task 13): a submission that ran in another mode than the one chosen
    (a failed session start must fail the submission, a failed agent call must take the session back), a
    sample sent before the session stood, an unknown mode that ran something, a busy session that was ignored,
    the dead #submit-edr control
"""

import io
import json
import os
import re
import sys
from html.parser import HTMLParser

import pytest

import net_runner
import net_system
from test_frontend import ROOT, SOURCE, _function_source, _run_node, needs_node
from test_net_api import client, machine  # noqa: F401  (fixtures: the operator's client, the runner on a fake machine)

INDEX_HTML = os.path.join(ROOT, "webui", "templates", "index.html")
STYLE_CSS = os.path.join(ROOT, "webui", "static", "css", "style.css")
THEME_CSS = os.path.join(ROOT, "webui", "static", "css", "theme-cyberpunk.css")

REPORT_FNS = [
    "renderNetworkReport", "networkOverviewPane", "networkConnectionsPane", "networkDnsPane",
    "networkHttpPane", "networkTlsPane", "networkFilesPane", "networkIocsPane", "networkText",
    "networkTime", "networkHeader", "networkTypeChip", "networkFlags", "networkRowClass",
    "networkProcess", "networkDetail", "networkEmpty", "networkCut", "networkEventsOf", "networkEventCount",
    "networkUndecided", "networkStatusHtml", "networkFindingGroups", "networkFindingHtml",
    "networkFindingsHtml", "networkRuleHitsHtml", "networkEventTypesCard",
    "escapeHtml", "cssToken", "sortNumberValue", "severitySortValue", "formatSize",
    "evidenceClassLabel", "viewToggleHtml", "cardViewAttrs", "isTableView", "jsArg",
    "networkSessionOf", "networkOriginHtml", "networkAttributionHtml", "networkOriginHeads", "networkOriginCells",
    "networkList", "networkItemsHtml", "networkWho", "networkSessionBlockedHtml", "networkSessionTrafficHtml",
    "networkSessionNamesHtml", "networkSessionPortsHtml", "networkSessionCleanupHtml", "networkSessionHtml",
    "networkSessionClock", "networkSessionSeconds", "networkSessionSampleHtml",
    "networkRecordingOf", "networkRecordingHtml", "networkRecordingWindows", "networkRecordFileName",
]
RACE_FNS = ["networkOpenReport", "networkTabShown", "networkRefreshReports", "networkSelectReport",
            "networkRefreshBaseline", "networkFillSelect", "networkText", "networkJson", "networkShowReport",
            "networkFindingGroups"]
PANEL_FNS = REPORT_FNS + ["renderNetworkPanel", "networkReportOf", "networkEvidenceOf", "networkPanelBlockedHtml"]
CONSTS = ["NETWORK_SUBS", "NETWORK_ROWS_MAX", "NETWORK_ERRORS_SHOWN", "NETWORK_CONNECTION_TYPES",
          "networkState", "cardViewState", "ALERT_SEVERITIES", "NETWORK_ORIGIN_LABELS", "NETWORK_SESSION_LISTED"]


def _const(name):
    m = re.search(r"^const %s = .*?;\n" % re.escape(name), SOURCE, re.M | re.S)
    assert m, name
    return m.group(0)


PRELUDE = "\n".join(_const(c) for c in CONSTS)


def _index_html():
    with open(INDEX_HTML, encoding="utf-8") as fh:
        return fh.read()


def _tab_block(name):
    html = _index_html()
    start = html.index('id="tab-%s"' % name)
    end = html.index('<div class="tab-content"', start + 1)
    return html[start:end]


def _render(report, fns=REPORT_FNS):
    return _run_node(fns, "console.log(JSON.stringify(renderNetworkReport(%s)))" % json.dumps(report),
                     PRELUDE)


def _panel(results):
    return _run_node(PANEL_FNS, "console.log(JSON.stringify(renderNetworkPanel(%s)))" % json.dumps(results),
                     PRELUDE)


def _pane(html, name):
    m = re.search(r'<section class="net-pane" data-net-pane="%s"[^>]*>(.*?)</section>' % name, html, re.S)
    assert m, name
    return m.group(1)


def _empty_report(**over):
    base = {"events": [], "event_summary": {}, "iocs": [], "files": [], "rule_hits": [],
            "evidence_findings": [], "observed": True, "note": "", "truncated": False, "errors": [],
            "rule_unevaluated": [], "rule_budget_spent": False, "hash_budget_spent": False,
            "suppressed_count": 0}
    base.update(over)
    return base


def _details(html):
    """(summary, body) of every <details> block."""
    return [(m.group(1), m.group(2)) for m in
            re.finditer(r"<details[^>]*><summary>(.*?)</summary>(.*?)</details>", html, re.S)]


# --- the tab ------------------------------------------------------------------------------------

def test_the_tab_button_sits_between_pipes_and_sysmon():
    tabs = re.findall(r'data-tab="([a-z]+)"', _index_html())
    assert tabs[tabs.index("pipes") + 1] == "network"
    assert tabs[tabs.index("network") + 1] == "sysmon"


def test_the_tab_content_has_an_info_text():
    assert re.search(r'id="tab-network".*?<h2 data-info="[^"]{20,300}"', _index_html(), re.S)


def test_every_subtab_exists_and_fingerprint_does_not():
    block = _tab_block("network")
    subs = re.findall(r'data-net-sub="([a-z]+)"[^>]*>([^<]+)<', block)
    assert [label for _, label in subs] == ["OVERVIEW", "CONNECTIONS", "DNS", "HTTP", "TLS", "FILES", "IOCs"]
    assert "FINGERPRINT" not in block.upper()
    for name, _ in subs:
        assert "networkSetSub('%s')" % name in block


def test_switch_tab_loads_the_network_tab():
    assert "networkTabShown()" in _function_source("switchTab")


def test_the_help_has_the_tab_and_the_five_routes():
    html = _index_html()
    guide = html[html.index('id="help-usage"'):html.index('id="help-api"')]
    tabs = re.findall(r'data-tab="[^"]+">([^<]+)</button>', html)
    assert re.findall(r"<h4>([^<]+)</h4>", guide) == tabs
    api = html[html.index('id="help-api"'):]
    for route in ("import", "report", "reports", "baseline", "baseline/capture"):
        assert "<code>/api/network/%s</code>" % route in api, route


SESSION_ROUTES = [("POST", "/api/network/session"), ("GET", "/api/network/session"),
                  ("DELETE", "/api/network/session"), ("POST", "/api/network/session/extend")]


def test_the_help_lists_each_session_route_once_with_its_method():
    """G6 (S612-613): the four routes of a fake-internet session are in #help-api, each method once."""
    html = _index_html()
    api = html[html.index('id="help-api"'):]
    rows = re.findall(r'<tr><td class="api-(get|post|delete)">([A-Z]+)</td><td><code>([^<]+)</code></td><td>(.*?)</td></tr>',
                      api)
    listed = [(method, path) for cls, method, path, _ in rows if path.startswith("/api/network/session")]
    assert sorted(listed) == sorted(SESSION_ROUTES)
    assert all(cls == method.lower() for cls, method, path, _ in rows if path.startswith("/api/network/session"))
    text = {(m, p): d for _, m, p, d in rows}
    assert "isolated" in text[("POST", "/api/network/session")] and "409" in text[("POST", "/api/network/session")]
    assert "phase" in text[("GET", "/api/network/session")]
    assert "report_id" in text[("DELETE", "/api/network/session")]
    assert "seconds" in text[("POST", "/api/network/session/extend")]


def test_the_mode_field_says_passthrough_names_are_recorded_not_forwarded():
    """G7 (Rulings 113, 171): nothing goes out in this phase; the tooltip of the mode field said the names were let
    through."""
    tag = re.search(r'<select id="submit-netmode"[^>]*>', _submit_block()).group(0)
    info = re.search(r'data-info="([^"]*)"', tag).group(1)
    assert "lets the names you list through" not in info
    assert "recorded" in info and "not forwarded" in info and "this phase" in info
    group = _submit_block()
    label = group[group.index('id="submit-passthrough-group"'):]
    label = label[:label.index("</label>")]
    assert "Allow through" not in label
    field = re.search(r'<input type="text" id="submit-passthrough"[^>]*>', label).group(0)
    assert "not forwarded" in re.search(r'title="([^"]*)"', field).group(1)


def test_the_assets_carry_a_version_query():
    """Only that the four assets have a ?v= (a bump itself is not testable here: it is a diff)."""
    html = _index_html()
    assert len(re.findall(r'/static/(?:css|js)/[\w.-]+\?v=\d+"', html)) == 4


# --- rendering ----------------------------------------------------------------------------------

@needs_node
def test_a_report_renders_a_row_per_event():
    html = _render(_empty_report(
        events=[{"type": "http", "ts": 1, "dest": "evil.top", "method": "POST",
                 "path": "/gate.php", "url": "http://evil.top/gate.php", "process": "a.exe"},
                {"type": "dns", "ts": 2, "dest": "c2.example", "query_type": "A",
                 "answers": ["203.0.113.5"], "process": "a.exe"},
                {"type": "conn", "ts": 3, "dest": "203.0.113.5", "port": 443, "proto": "tcp",
                 "client_bytes": 10, "server_bytes": 2048, "duration": 1.5},
                {"type": "tls", "ts": 4, "dest": "c2.example", "sni": "c2.example", "port": 443,
                 "ja3_hash": "abc", "version": "TLS 1.2"}],
        event_summary={"http": 1, "dns": 1, "conn": 1, "tls": 1}))
    assert "evil.top" in _pane(html, "http") and "/gate.php" in _pane(html, "http")
    assert "203.0.113.5" in _pane(html, "dns") and "c2.example" in _pane(html, "dns")
    assert "203.0.113.5" in _pane(html, "connections") and "tcp" in _pane(html, "connections")
    assert "abc" in _pane(html, "tls")
    assert "evil.top" not in _pane(html, "dns")


@needs_node
def test_only_the_pane_of_the_chosen_sub_tab_is_shown():
    html = _render(_empty_report())
    shown = re.findall(r'data-net-pane="(\w+)"(?! hidden)[^>]*>', html)
    assert [s for s in shown if "hidden" not in re.search(r'data-net-pane="%s"[^>]*>' % s, html).group(0)] == ["overview"]
    assert html.count("<section") == 7


@needs_node
def test_event_fields_are_escaped():
    evil = "<img src=x onerror=alert(1)>"
    report = _empty_report(
        events=[{"type": "http", "ts": 1, "dest": evil, "process": evil, "url": evil, "method": evil,
                 "ua": evil, "headers": {"host": evil}, "resp_headers": {"location": evil}},
                {"type": "dns", "ts": 1, "dest": evil, "answers": [evil]},
                {"type": "tls", "ts": 1, "dest": evil, "sni": evil, "cert_subject": evil},
                {"type": "smtp", "ts": 1, "dest": evil, "mail_from": evil, "rcpt_to": [evil], "subject": evil}],
        event_summary={evil: 1},
        rule_hits=[{"rule_id": evil, "name": evil, "severity": evil, "process": evil, "count": 1,
                    "attack": [evil], "family": evil}],
        evidence_findings=[{"source": evil, "kind": evil, "label": evil, "detail": evil, "dest": evil,
                            "process": evil, "severity": evil, "evidence": evil}],
        iocs=[{"type": evil, "value": evil, "count": 1, "sources": [evil]}],
        files=[{"name": evil, "kind": evil, "dest": evil, "url": evil, "direction": evil}],
        errors=[evil], note=evil, filename=evil, rule_unevaluated=[{"rule_id": evil, "events": 1, "reasons": [evil]}])
    html = _render(report)
    assert "<img" not in html and "&lt;img" in html
    assert "onerror=alert(1)>" not in html.replace("&lt;img src=x onerror=alert(1)&gt;", "")


@needs_node
def test_headers_are_read_under_their_lower_case_keys():
    html = _render(_empty_report(
        events=[{"type": "http", "ts": 1, "dest": "203.0.113.5", "method": "GET", "url": "/",
                 "headers": {"host": "front.example", "Host": "WRONG"},
                 "resp_headers": {"location": "http://next.example/x", "Location": "WRONG"}, "hosts": []}],
        event_summary={"http": 1}))
    pane = _pane(html, "http")
    assert "front.example" in pane and "http://next.example/x" in pane and "WRONG" not in pane


@needs_node
def test_files_are_listed_by_name_and_never_offered():
    sha = "a" * 64
    html = _render(_empty_report(
        files=[{"name": sha + ".pe.bin", "sha256": sha, "kind": "pe", "size": 4096, "direction": "download",
                "dest": "evil.top", "path": "/a.exe", "hashed": "file", "count": 1}]))
    pane = _pane(html, "files")
    assert sha + ".pe.bin" in pane and "never written, opened or run" in pane
    assert "<a " not in pane and "href" not in pane and "download=" not in pane and "onclick" not in pane


@needs_node
def test_indicators_are_listed_with_what_they_are():
    html = _render(_empty_report(
        iocs=[{"type": "ip", "value": "203.0.113.5", "count": 2, "first_ts": 1, "sources": ["dns"], "public": True},
              {"type": "account", "value": "ftp://bob@evil.top", "count": 1, "sources": ["ftp"],
               "password_captured": True}], iocs_capped=True))
    pane = _pane(html, "iocs")
    assert "203.0.113.5" in pane and "public address" in pane and "password captured (masked)" in pane
    assert "capped" in pane


@needs_node
def test_an_event_the_baseline_knows_is_marked():
    html = _render(_empty_report(
        events=[{"type": "dns", "ts": 1, "dest": "ncsi.example", "baseline": "known"},
                {"type": "dns", "ts": 2, "dest": "other.example"}],
        event_summary={"dns": 2}, suppressed_count=1))
    pane = _pane(html, "dns")
    assert pane.count("BASELINE") == 1 and pane.count('class="net-known"') == 1
    assert "1 event(s)" in _pane(html, "overview")


@needs_node
def test_behaviour_events_are_connections():
    html = _render(_empty_report(
        events=[{"type": "beacon", "ts": 1, "dest": "evil.top", "interval": 60, "jitter": 0.02, "connections": 12},
                {"type": "retry", "ts": 2, "dest": "evil.top", "attempts": 9},
                {"type": "conn_failed", "ts": 3, "dest": "198.51.100.9", "attempts": 3, "refused": True}],
        event_summary={"beacon": 1, "retry": 1, "conn_failed": 1}))
    pane = _pane(html, "connections")
    assert "every 60s" in pane and "9 attempts" in pane and "refused" in pane


@needs_node
def test_a_long_table_is_cut_and_says_so():
    events = [{"type": "dns", "ts": i, "dest": "h%d.example" % i} for i in range(1200)]
    html = _render(_empty_report(events=events, event_summary={"dns": 1200}))
    pane = _pane(html, "dns")
    assert pane.count("<tr") == 1001 and "first 1000 of 1200" in pane


# --- what was not decided -----------------------------------------------------------------------

@needs_node
def test_an_empty_report_says_nothing_was_observed():
    html = _render(_empty_report(observed=False, note="no traffic"))
    overview = _pane(html, "overview")
    assert "no traffic" in overview and "NOT OBSERVED" in overview
    assert "NOTHING FOUND" not in overview
    assert "no traffic" in _pane(html, "dns")


@needs_node
def test_nothing_found_is_said_only_when_everything_was_decided():
    html = _render(_empty_report(events=[{"type": "dns", "ts": 1, "dest": "a.example"}],
                                 event_summary={"dns": 1}))
    overview = _pane(html, "overview")
    assert "NOTHING FOUND" in overview and "COULD NOT DECIDE" not in overview


UNDECIDED = {
    "unevaluated": ({"rule_unevaluated": [{"rule_id": "net.body_regex", "events": 3, "reasons": ["timeout", "cut"]}]},
                    ["net.body_regex", "3 event(s)", "timeout, cut"]),
    "regex budget": ({"rule_budget_spent": True}, ["regex time budget"]),
    "hash budget": ({"hash_budget_spent": True}, ["hash budget"]),
    "events capped": ({"events_capped": True, "max_events": 20000}, ["more than 20000 events", "report is cut"]),
    "text budget": ({"text_budget_spent": True}, ["text budget"]),
    "flows capped": ({"flows_capped": 3, "max_events_per_flow": 2000}, ["3 flow(s)", "more than 2000 events"]),
    "decoded capped": ({"decoded_capped": True, "max_decoded": 5000}, ["decoding budget", "5000 decoded values"]),
    "dns answers capped": ({"dns_answers_capped": True, "max_dns_answers": 10000}, ["DNS answers were not kept", "10000"]),
    "truncated": ({"truncated": True}, ["capture was cut"]),
    "errors": ({"errors": ["net_decode on a http event to a.example: ValueError"]}, ["net_decode on a http event"]),
    # A recording of the adapter (Task 6): what only the recording knows reaches the page through
    # report["recording"]["incomplete"], as memory_evidence.network_incomplete reads it server-side. Measured on
    # the VM: a recording whose events could not be attributed at all read "NOTHING FOUND" while its own report
    # said 307 events were set aside and the detonation results said CLEAN with incomplete: True.
    "recording of the whole adapter": (
        {"recording": {"id": "rec-ab12", "started": 1000.0, "stopped": 1300.0, "lead_s": 2.0, "submissions": [],
                       "incomplete": ["279 event(s) of this recording could not be attributed to any process and "
                                      "were not scored. Whose they are is not decided here either"]}},
        ["The recording this capture came out of is incomplete for 1 reason(s)", "RECORDING",
         "279 event(s) of this recording could not be attributed"]),
    "recording window of a submission": (
        {"sample_sha256": "ab" * 32,
         "recording": {"id": "rec-ab12", "started": 1000.0, "stopped": 1300.0, "lead_s": 2.0,
                       "submissions": [{"id": "sub-1", "sha256": "ab" * 32, "filename": "dropper.exe",
                                        "submitted_at": 1020.0, "at": 1018.0, "until": 1300.0,
                                        "file": "C:\\dumps\\network\\rec-1\\submission-sub-1-abab.pcap",
                                        "packets": 1045, "note": ""}],
                       "incomplete": ["133 event(s) could not be attributed to any process and were not scored: "
                                      "they may be the sample's"]}},
        ["The recording this capture came out of is incomplete for 1 reason(s)",
         "133 event(s) could not be attributed", "dropper.exe", "1045"]),
}


@needs_node
@pytest.mark.parametrize("case", sorted(UNDECIDED))
def test_each_undecided_condition_is_shown_and_is_not_nothing_found(case):
    over, texts = UNDECIDED[case]
    html = _render(_empty_report(events=[{"type": "dns", "ts": 1, "dest": "a.example"}],
                                 event_summary={"dns": 1}, **over))
    overview = _pane(html, "overview")
    assert "COULD NOT DECIDE" in overview
    assert "NOTHING FOUND" not in overview
    for text in texts:
        assert text in overview, text


@needs_node
def test_a_clean_looking_report_with_a_failed_step_still_lists_it_beside_findings():
    html = _render(_empty_report(
        events=[{"type": "dns", "ts": 1, "dest": "a.example"}], event_summary={"dns": 1},
        evidence_findings=[{"source": "network", "kind": "c2_checkin", "label": "Check-in", "dest": "evil.top"}],
        errors=["a step failed"]))
    overview = _pane(html, "overview")
    assert "Check-in" in overview and "COULD NOT DECIDE" in overview and "a step failed" in overview


@needs_node
def test_only_the_first_errors_are_listed():
    html = _render(_empty_report(errors=["error number %d" % i for i in range(25)],
                                 events=[{"type": "dns", "ts": 1, "dest": "a"}]))
    overview = _pane(html, "overview")
    assert "error number 9" in overview and "error number 10" not in overview and "15 more failed step" in overview


# --- superseded is not baseline -----------------------------------------------------------------

FINDINGS = [
    {"source": "network", "kind": "exfil_upload", "label": "ACTIVE-ONE", "dest": "a.example", "evidence": "structural"},
    {"source": "network", "kind": "c2_beaconing", "label": "ABSORBED-ONE", "dest": "b.example",
     "superseded_by": "c2_checkin", "baseline": "new"},
    {"source": "network", "kind": "dns_noise", "label": "BASELINE-ONE", "dest": "c.example", "baseline": "known"},
]


@needs_node
def test_superseded_findings_are_not_listed_as_suppressed_by_the_baseline():
    html = _render(_empty_report(events=[{"type": "dns", "ts": 1, "dest": "a"}], evidence_findings=FINDINGS))
    groups = _details(_pane(html, "overview"))
    assert len(groups) == 2
    by_summary = {s: b for s, b in groups}
    baseline = next(b for s, b in by_summary.items() if "suppressed by the baseline" in s)
    absorbed = next(b for s, b in by_summary.items() if "superseded by another finding" in s)
    assert "BASELINE-ONE" in baseline and "ABSORBED-ONE" not in baseline
    assert "ABSORBED-ONE" in absorbed and "BASELINE-ONE" not in absorbed
    assert "superseded by c2_checkin" in absorbed
    overview = _pane(html, "overview")
    assert overview.index("ACTIVE-ONE") < overview.index("<details")
    assert "1 finding(s) suppressed by the baseline" in overview


@needs_node
def test_a_superseded_finding_that_also_says_baseline_is_still_superseded():
    both = [{"source": "network", "kind": "c2_beaconing", "label": "BOTH", "superseded_by": "c2_checkin",
             "baseline": "known"}]
    groups = _details(_pane(_render(_empty_report(events=[{"type": "dns", "ts": 1, "dest": "a"}],
                                                  evidence_findings=both)), "overview"))
    assert [s for s, _ in groups if "baseline" in s] == []
    assert len(groups) == 1 and "superseded" in groups[0][0]


@needs_node
def test_the_memory_evidence_block_keeps_superseded_apart_from_the_baseline():
    ev = {"label": "SUSPICIOUS", "score": 3.0, "findings": [], "suppressed_count": 1, "superseded_count": 1,
          "suppressed": [{"label": "KNOWN-ONE", "source": "aether", "baseline": "known"},
                         {"label": "ABSORBED-ONE", "source": "sysmon-network", "superseded_by": "c2_checkin"}]}
    html = _run_node(["renderMemoryEvidence", "escapeHtml", "evidenceClassLabel", "confidenceClass"],
                     "console.log(JSON.stringify(renderMemoryEvidence(%s)))" % json.dumps(ev))
    groups = dict(_details(html))
    baseline = next(b for s, b in groups.items() if "suppressed by the host baseline" in s)
    absorbed = next(b for s, b in groups.items() if "superseded by another finding" in s)
    assert "KNOWN-ONE" in baseline and "ABSORBED-ONE" not in baseline
    assert "ABSORBED-ONE" in absorbed and "KNOWN-ONE" not in absorbed


# --- network is a source of its own -------------------------------------------------------------

@needs_node
def test_network_findings_carry_their_own_source_chip():
    html = _render(_empty_report(events=[{"type": "dns", "ts": 1, "dest": "a"}], evidence_findings=FINDINGS[:1]))
    assert '<span class="mem-chip">network</span>' in _pane(html, "overview")


@needs_node
def test_the_verdict_flow_draws_the_network_source_as_a_kind_of_its_own():
    r = _run_node(["_verdictFlowKind"], r"""
        console.log(JSON.stringify([_verdictFlowKind('network'), _verdictFlowKind('sysmon-network'),
                                    _verdictFlowKind('aether'), _verdictFlowKind(undefined)]));""",
                  _const("VERDICT_FLOW_SOURCES"))
    assert r == ["capture", "network", "memory", "memory"]
    kinds = re.search(r"const VERDICT_FLOW_KINDS = \[(.*?)\];", SOURCE, re.S).group(1)
    assert "key: 'capture'" in kinds and "network capture" in kinds


@needs_node
def test_the_panel_takes_the_scored_network_findings_of_the_memory_evidence():
    results = {"network": _empty_report(events=[{"type": "dns", "ts": 1, "dest": "a"}],
                                        evidence_findings=[{"source": "network", "label": "RAW-ONE"}]),
               "memory_evidence": {"findings": [{"source": "aether", "label": "MEMORY-ONE", "score": 1.0},
                                                {"source": "network", "label": "SCORED-ONE", "score": 2.5}],
                                   "suppressed": [{"source": "network", "label": "ABSORBED-ONE",
                                                   "superseded_by": "c2_checkin"},
                                                  {"source": "network", "label": "KNOWN-ONE", "baseline": "known"}]}}
    html = _panel(results)
    assert "SCORED-ONE" in html and "2.50" in html
    assert "MEMORY-ONE" not in html and "RAW-ONE" not in html
    groups = dict(_details(html))
    assert "ABSORBED-ONE" in next(b for s, b in groups.items() if "superseded" in s)
    assert "KNOWN-ONE" in next(b for s, b in groups.items() if "suppressed by the baseline" in s)


# --- the panel in the Submit tab ----------------------------------------------------------------

def test_the_submit_results_call_the_panel():
    src = _function_source("renderDetonationPanels")
    assert "renderNetworkPanel(" in src and "tabs.push" in src[src.index("renderNetworkPanel("):]
    assert "det-tab-network" in src
    assert src.index("renderNetworkPanel(") < src.index("det-tab-raw"), "the panel comes before Raw JSON"
    assert re.search(r"data\.network\s*\?\s*networkReportOf\(data\)", src), "results without a report call nothing"


@needs_node
def test_the_panel_is_empty_without_a_report_and_says_what_the_report_holds():
    assert _panel({}) == "" and _panel({"network": None}) == "" and _panel({"network": "x"}) == ""
    html = _panel({"network": _empty_report(
        id="f" * 32, events=[{"type": "dns", "ts": 1, "dest": "a"}], event_summary={"dns": 1},
        iocs=[{"type": "domain", "value": "evil.top", "count": 3}], rule_budget_spent=True)})
    assert "evil.top" in html and "COULD NOT DECIDE" in html
    assert "networkOpenReport(&quot;%s&quot;)" % ("f" * 32) in html


@needs_node
def test_the_panel_for_an_unobserved_capture_says_so():
    assert "NOT OBSERVED" in _panel({"network": _empty_report(observed=False, note="no traffic")})


# --- tables, charts, colours --------------------------------------------------------------------

FULL = _empty_report(
    events=[{"type": "http", "ts": 1, "dest": "a", "method": "GET"}, {"type": "dns", "ts": 2, "dest": "b"},
            {"type": "conn", "ts": 3, "dest": "c"}, {"type": "tls", "ts": 4, "dest": "d"}],
    event_summary={"http": 1, "dns": 1, "conn": 1, "tls": 1},
    rule_hits=[{"rule_id": "net.x", "name": "X", "severity": "high", "count": 1}],
    iocs=[{"type": "domain", "value": "a", "count": 1}],
    files=[{"name": "n.pe.bin", "kind": "pe", "size": 1, "direction": "download"}])


@needs_node
def test_the_tables_are_sortable():
    html = _render(FULL)
    tables = re.findall(r"<table\b[^>]*>", html)
    assert len(tables) >= 8
    ids = []
    for tag in tables:
        assert re.search(r"\sdata-sortable(?=[\s>])", tag), tag
        found = re.search(r'\sdata-sort-id="([a-z0-9-]+)"', tag)
        assert found, tag
        ids.append(found.group(1))
    assert len(set(ids)) == len(ids)


@needs_node
def test_the_event_chart_has_a_chart_and_a_table_view_and_the_switch():
    html = _render(FULL)
    overview = _pane(html, "overview")
    assert 'class="view-toggle"' in overview and 'data-view-toggle="network-events"' in overview
    assert 'data-view-of="network-events" data-view="chart"' in overview
    assert re.search(r'data-view-of="network-events" data-view="table" hidden', overview)
    bars = re.findall(r'class="net-bar-count">(\d+)<', overview)
    table = re.search(r'data-sort-id="net-event-types".*?</table>', overview, re.S).group(0)
    assert sorted(bars) == sorted(re.findall(r'data-sort-value="(\d+)"', table))


@needs_node
def test_an_empty_summary_draws_no_chart():
    assert "net-chart-card" not in _pane(_render(_empty_report()), "overview")


def _network_source():
    names = re.findall(r"^(?:async )?function (network\w+|renderNetwork\w+)\(", SOURCE, re.M)
    assert len(names) > 20
    return "\n".join(_function_source(n) for n in names)


def test_colours_come_from_theme_variables_only():
    src = _network_source() + "\n".join(_const(c) for c in CONSTS[:5])
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b|rgba?\(|hsl\(", src)
    assert "style=\"" not in re.sub(r'style="width:\$\{[^}]*\}%"', "", src), "an inline style beyond the bar width"


def test_the_helpers_of_the_render_functions_are_all_listed_for_the_node_tests():
    """Each helper the rendering calls must be in REPORT_FNS / PANEL_FNS: a missing one is a
    ReferenceError only in these tests, so the list is checked against the source."""
    defined = set(re.findall(r"^function (\w+)\(", SOURCE, re.M))
    seen, todo = set(), ["renderNetworkReport", "renderNetworkPanel"]
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        seen.add(name)
        # the name of an inline handler is no call of this script (its arguments are)
        body = re.sub(r'\bon[a-z]+="[A-Za-z_]\w*\(', 'onX="(', _function_source(name))
        todo += [c for c in re.findall(r"\b([A-Za-z_]\w*)\(", body) if c in defined and c != name]
    assert seen <= set(PANEL_FNS), sorted(seen - set(PANEL_FNS))


def test_the_event_colours_are_defined_in_both_themes():
    with open(STYLE_CSS, encoding="utf-8") as fh:
        style = fh.read()
    with open(THEME_CSS, encoding="utf-8") as fh:
        theme = fh.read()
    root = style[style.index(":root {"):style.index("\n}", style.index(":root {"))]
    used = set(re.findall(r"var\((--net-[\w-]+)\)", style))
    assert used
    for name in used:
        assert re.search(r"%s:\s*#[0-9a-fA-F]{6};" % re.escape(name), root), "%s in style.css :root" % name
        assert re.search(r"%s:\s*var\(--cp-[\w-]+\);" % re.escape(name), theme), "%s in theme-cyberpunk.css" % name


# --- the controls -------------------------------------------------------------------------------

@needs_node
def test_a_sub_tab_switches_the_panes_and_the_buttons():
    r = _run_node(["networkSetSub"], r"""
        const mk = (attr, value) => ({ attrs: { [attr]: value }, hidden: false,
            getAttribute(n) { return this.attrs[n]; }, setAttribute(n, v) { this.attrs[n] = v; } });
        const buttons = NETWORK_SUBS.map(n => mk('data-net-sub', n));
        const panes = NETWORK_SUBS.map(n => mk('data-net-pane', n));
        globalThis.document = { querySelectorAll: sel => sel.includes('data-net-sub') ? buttons : panes };
        networkSetSub('dns');
        networkSetSub('nonsense');
        console.log(JSON.stringify({ sub: networkState.sub,
            pressed: buttons.filter(b => b.attrs['aria-pressed'] === 'true').map(b => b.attrs['data-net-sub']),
            shown: panes.filter(p => !p.hidden).map(p => p.attrs['data-net-pane']) }));
    """, PRELUDE)
    assert r == {"sub": "dns", "pressed": ["dns"], "shown": ["dns"]}


@needs_node
def test_the_tab_loads_its_reports_each_time_and_the_baseline_once():
    r = _run_node(["networkTabShown"], r"""
        const calls = [];
        function networkRefreshBaseline() { calls.push('baseline'); }
        function networkRefreshReports() { calls.push('reports'); }
        networkTabShown(); networkTabShown();
        console.log(JSON.stringify(calls));
    """, PRELUDE)
    assert r == ["baseline", "reports", "reports"]


# --- stale answers, error bodies, counts --------------------------------------------------------

def _race(delays, action, reports=("NEWEST", "RUN"), fail=(), wait=250, html_error=()):
    """Runs `action` against a fetch whose answers arrive after delays[key] ms; the result is the
    state after everything arrived and the messages shown."""
    script = r"""
        const delays = %s, FAIL = %s, HTML = %s;
        globalThis.fetch = url => new Promise(resolve => {
            let key = url, body = {};
            if (url === '/api/network/reports') body = { reports: %s.map(id => ({ id })) };
            else if (url === '/api/network/baseline') body = { total: 0 };
            else { key = decodeURIComponent(url.split('id=')[1]); body = { id: key, events: [] }; }
            const bad = FAIL.includes(key), html = HTML.includes(key);
            setTimeout(() => resolve({ ok: !bad && !html, status: html ? 502 : (bad ? 404 : 200),
                json: async () => { if (html) throw new SyntaxError("Unexpected token '<'");
                                    return bad ? { error: 'no such report' } : body; } }), delays[key] || 1);
        });
        const messages = [];
        globalThis.document = { getElementById: () => null, querySelectorAll: () => [] };
        function networkMessage(text, isError) { messages.push([text, !!isError]); }
        function renderNetworkReport() { return ''; }
        function networkSetSub() {}
        function switchTab(name) { if (name === 'network') networkTabShown(); }
        %s
        setTimeout(() => console.log(JSON.stringify({ id: networkState.id, want: networkState.want,
            pending: networkState.pending, messages })), %d);
    """ % (json.dumps(delays), json.dumps(list(fail)), json.dumps(list(html_error)), json.dumps(list(reports)), action, wait)
    return _run_node(RACE_FNS, script, PRELUDE)


@needs_node
def test_opening_a_report_from_the_panel_is_not_overwritten_by_the_first_report_of_the_list():
    """The reproduction: the list arrives first (5 ms), the report asked for next (15 ms), the newest
    report the list would pick last (30 ms)."""
    r = _race({"/api/network/reports": 5, "RUN": 15, "NEWEST": 30}, "networkOpenReport('RUN');")
    assert r["id"] == "RUN" and r["want"] == "RUN" and r["pending"] is False


@needs_node
@pytest.mark.parametrize("list_delay", [1, 5, 25, 60])
def test_the_report_asked_for_wins_whatever_arrives_when(list_delay):
    r = _race({"/api/network/reports": list_delay, "RUN": 20, "NEWEST": 10}, "networkOpenReport('RUN');")
    assert r["id"] == "RUN"


@needs_node
def test_the_first_report_is_picked_when_none_was_asked_for():
    r = _race({"/api/network/reports": 5}, "networkTabShown();")
    assert r["id"] == "NEWEST"


@needs_node
@pytest.mark.parametrize("delays", [{"A": 40, "B": 5}, {"A": 5, "B": 40}, {"A": 5, "B": 5}])
def test_quick_changes_of_the_select_show_the_last_one(delays):
    r = _race(delays, "networkSelectReport('A'); networkSelectReport('B');", reports=("A", "B"))
    assert r["id"] == "B" and r["pending"] is False


@needs_node
def test_a_late_failure_of_an_older_request_neither_shows_nor_hides_the_newer_report():
    r = _race({"A": 40, "B": 5}, "networkSelectReport('A'); networkSelectReport('B');", reports=("A", "B"),
              fail=("A",))
    assert r["id"] == "B" and r["messages"] == [["", False]]


@needs_node
def test_a_failed_request_is_said_and_lets_the_list_pick_again():
    r = _race({}, "networkSelectReport('GONE');", fail=("GONE",))
    assert r["id"] == "" and r["pending"] is False
    assert r["messages"][-1] == ["The report could not be loaded: no such report", True]


@needs_node
def test_an_error_body_that_is_no_json_reads_as_its_status():
    r = _race({}, "networkSelectReport('PROXY');", html_error=("PROXY",))
    assert r["messages"][-1] == ["The report could not be loaded: HTTP 502", True]
    assert "Unexpected token" not in json.dumps(r)


@needs_node
def test_every_fetch_of_the_tab_reads_its_answer_through_networkjson():
    block = "\n".join(_function_source(n) for n in re.findall(r"^(?:async )?function (network\w+)\(", SOURCE, re.M)
                      if n != "networkJson")
    # the seventh is networkRecordCall, the one fetch of the red record button (Task 6)
    assert "resp.json()" not in block and block.count("networkJson(resp)") == 7


@needs_node
def test_events_with_lists_that_are_not_lists_do_not_say_undefined():
    html = _render(_empty_report(
        events=[{"type": "ftp", "ts": 1, "dest": "a", "commands": "USER", "files": None},
                {"type": "websocket", "ts": 2, "dest": "b", "messages": "abc"}],
        event_summary={"ftp": 1, "websocket": 1}))
    pane = _pane(html, "connections")
    assert "0 command(s)" in pane and "0 file(s)" in pane and "0 message(s)" in pane
    assert "undefined" not in pane and "NaN" not in pane


ALL_OUT = [{"source": "network", "kind": "exfil_upload", "label": "KNOWN-ONE", "baseline": "known"},
           {"source": "network", "kind": "c2_beaconing", "label": "ABSORBED-ONE", "superseded_by": "c2_checkin"}]


@needs_node
def test_the_overview_counts_only_active_findings_and_says_when_all_are_out():
    html = _render(_empty_report(events=[{"type": "dns", "ts": 1, "dest": "a"}], evidence_findings=ALL_OUT))
    overview = _pane(html, "overview")
    assert "NO ACTIVE FINDING" in overview and "All 2 finding(s) are suppressed by the baseline or superseded" in overview
    assert "NOTHING FOUND" not in overview
    assert '<span class="mem-chip-val">0</span>findings' in overview
    assert "FINDINGS (" not in overview


@needs_node
def test_all_findings_out_and_something_undecided_says_both():
    html = _render(_empty_report(events=[{"type": "dns", "ts": 1, "dest": "a"}], evidence_findings=ALL_OUT,
                                 rule_budget_spent=True))
    overview = _pane(html, "overview")
    assert "COULD NOT DECIDE" in overview and "none counts" in overview and "NOTHING FOUND" not in overview


@needs_node
def test_the_panel_banner_and_chips_use_the_same_findings():
    results = {"network": _empty_report(events=[{"type": "dns", "ts": 1, "dest": "a"}],
                                        evidence_findings=[{"source": "network", "label": "RAW-ONE"}]),
               "memory_evidence": {"findings": [], "suppressed": [dict(f, source="network") for f in ALL_OUT]}}
    html = _panel(results)
    assert '<span class="mem-chip-val">0</span>findings' in html
    assert '<span class="mem-chip-val">2</span>suppressed or superseded' in html
    assert "NO ACTIVE FINDING" in html and "NOTHING FOUND" not in html and "RAW-ONE" not in html
    clean = _panel({"network": _empty_report(events=[{"type": "dns", "ts": 1, "dest": "a"}])})
    assert "NOTHING FOUND" in clean and "suppressed or superseded" not in clean


# --- the Tracing sub-tabs (Task 16) -------------------------------------------------------------
#
# Regressions covered:
#   * HTTP REQUESTS was a guess from ports 80/443 even when a network report held the real requests;
#     CONNECTIONS and DNS REQUESTS showed no event of a report; there was no TLS sub-tab
#   * the capture's events shown as if the selected process had made them (a pcap knows no process)
#   * a failed connection listed like one that was made
#   * without a report the port guess and the agent's counts must still work
#   * a value of a capture reaching the Tracing markup unescaped; a header read under its capitalised name

RTRACE_FNS = [
    "renderRtraceDetailTabs", "renderRtraceEventTable", "rtraceNetworkEvents", "rtraceNetworkRows",
    "rtraceNetworkDetail", "rtraceNetworkSortValue", "networkText", "networkTime", "networkHeader",
    "networkDetail", "networkFlags", "networkEmpty", "networkCut", "formatSize", "sortNumberValue",
    "compareSortValues", "compareSortKeys", "sortKey", "sortItemsBy", "escapeHtml", "cssToken", "jsArg",
    "formatRelativeTime", "formatTime", "rtraceEventAction", "rtraceEventSortValue", "getActionBadgeClass",
    "getEventDetails", "severitySortValue", "sortTimeValue", "alertSeverity",
    "networkSessionOf", "rtraceNetworkPidSet", "rtraceNetworkMine",
]
RTRACE_CONSTS = ["RTRACE_DETAIL_TABS", "RTRACE_NETWORK_TYPES", "NETWORK_ROWS_MAX", "tableSortState",
                 "RTRACE_EVENT_SORT_ID", "SORT_COLLATOR", "ALERT_SEVERITIES"]


def _rtrace_prelude():
    return "\n".join(_const(c) for c in RTRACE_CONSTS)


def _tabs(state):
    return _run_node(RTRACE_FNS, "console.log(JSON.stringify(renderRtraceDetailTabs(%s)))"
                     % json.dumps(state), _rtrace_prelude())


def _rows(kind, state):
    return _run_node(RTRACE_FNS, "console.log(JSON.stringify(renderRtraceEventTable(%s, %s)))"
                     % (json.dumps(kind), json.dumps(state)), _rtrace_prelude())


def _tab_counts(html):
    return dict(re.findall(r'data-rtab="([a-z]+)"[^>]*>[^<]*<span class="rtrace-tab-count">([^<]*)<', html))


@needs_node
def test_the_http_subtab_counts_real_http_events():
    out = _tabs({"network": [{"type": "http", "path": "/a"}, {"type": "http", "path": "/b"}]})
    assert "HTTP REQUESTS" in out and ">2<" in out


@needs_node
def test_the_http_subtab_prefers_real_events_over_the_port_heuristic():
    out = _rows("http", {"network": [{"type": "http", "dest": "evil.top", "path": "/gate.php"}],
                         "events": [{"raw": {"dest_port": 443, "dest_ip": "203.0.113.9"}}]})
    assert "/gate.php" in out and "203.0.113.9" not in out


@needs_node
def test_without_a_report_the_old_heuristic_still_works():
    out = _rows("http", {"events": [{"raw": {"dest_port": 443, "dest_ip": "203.0.113.9"}}]})
    assert "203.0.113.9" in out


@needs_node
def test_a_tls_subtab_exists_and_counts_tls_events():
    assert "TLS" in _tabs({"network": [{"type": "tls", "sni": "a.top"}]})


NET_EVENTS = [
    {"type": "http", "ts": 3, "dest": "evil.top", "port": 80, "method": "POST", "path": "/gate.php", "status": 200},
    {"type": "conn", "ts": 1, "dest": "203.0.113.5", "port": 443, "proto": "tcp", "client_bytes": 10, "server_bytes": 20},
    {"type": "conn_failed", "ts": 2, "dest": "198.51.100.7", "port": 4444, "attempts": 3, "refused": True},
    {"type": "udp", "ts": 4, "dest": "198.51.100.8", "port": 1900, "answered": False},
    {"type": "dns", "ts": 0.5, "dest": "evil.top", "query_type": "A", "answers": ["203.0.113.5"]},
    {"type": "dns", "ts": 0.6, "dest": "gone.top", "query_type": "A", "nxdomain": True},
    {"type": "tls", "ts": 5, "dest": "203.0.113.5", "port": 443, "sni": "cdn.top", "version": "TLS 1.2",
     "ja3_hash": "e7d705a3286e19ea42f587b344ee6865"},
    {"type": "beacon", "ts": 6, "dest": "evil.top", "interval": 60},
]


@needs_node
def test_each_network_subtab_counts_its_own_event_types():
    """CONNECTIONS is conn, conn_failed and udp (a beacon or an http request is no connection row);
    DNS REQUESTS the dns events; the other sub-tabs keep the agent's counts."""
    html = _tabs({"network": NET_EVENTS, "activity": {"http": 9, "network": 9, "dns": 9, "file": 4, "registry": 2}})
    assert _tab_counts(html) == {"http": "1", "connections": "3", "dns": "2", "tls": "1", "files": "4",
                                 "registry": "2", "artifacts": "0", "modules": "0"}
    assert "1 failed" in html and "not attributed to a process" in html


@needs_node
def test_without_a_report_the_tabs_keep_the_agents_counts():
    html = _tabs({"activity": {"http": 5, "network": 7, "dns": 3}, "tab": "dns"})
    counts = _tab_counts(html)
    assert counts["http"] == "5" and counts["connections"] == "7" and counts["dns"] == "3" and counts["tls"] == "0"
    assert re.search(r'class="rtrace-tab active" data-rtab="dns"', html)
    assert "not attributed" not in html


@needs_node
def test_the_tab_bar_is_the_one_of_the_page():
    """The bar drawn with counts has the buttons, labels and order of index.html (TLS among them)."""
    drawn = re.findall(r'data-rtab="([a-z]+)"[^>]*>([A-Z ]+)', _tabs({}))
    html = _index_html()
    bar = html[html.index('id="rtrace-detail-tabs"'):]
    bar = bar[:bar.index("</div>")]
    static = re.findall(r'data-rtab="([a-z]+)"[^>]*>([A-Z ]+)', bar)
    assert [(k, v.strip()) for k, v in drawn] == [(k, v.strip()) for k, v in static]
    assert ("tls", "TLS") in [(k, v.strip()) for k, v in static]
    assert re.search(r'class="rtrace-tab active" data-rtab="live"', bar), "the page marks another tab than the state's"


@needs_node
def test_the_connection_rows_show_a_failed_connection_apart_and_say_they_are_capture_wide():
    out = _rows("connections", {"network": NET_EVENTS, "networkSource": "detonation",
                                "networkReport": {"filename": "run.pcap"}})
    rows = out.split('<div class="rtrace-event-row')[1:]
    assert len(rows) == 3
    assert "198.51.100.7:4444" in rows[1] and "rtrace-net-failed" in rows[1] and "conn failed" in rows[1]
    assert "rtrace-net-failed" not in rows[0] + rows[2]
    assert "refused" in rows[1] and "3 attempt(s)" in rows[1]
    assert "not attributed to a process" in out and "this detonation" in out and "run.pcap" in out
    assert all("not attributed" in r and "\u2014" in r for r in rows), "a pcap row given a process"
    assert "openAlertDetailById" not in out and "focusProcessGraph" not in out


@needs_node
def test_the_rows_name_the_network_tab_when_the_report_is_from_there():
    out = _rows("dns", {"network": NET_EVENTS, "networkSource": "network-tab"})
    assert "NETWORK tab" in out and "NXDOMAIN" in out and "203.0.113.5" in out
    assert out.index("evil.top") < out.index("gone.top"), "not in time order"


@needs_node
def test_the_tls_rows_show_the_server_name_and_fingerprint():
    out = _rows("tls", {"network": NET_EVENTS})
    assert "cdn.top" in out and "TLS 1.2" in out and "e7d705a3286e19ea42f587b344ee6865" in out


@needs_node
def test_a_report_without_events_of_a_kind_says_so_and_does_not_guess():
    alerts = [{"raw": {"dest_port": 443, "dest_ip": "203.0.113.9"}}]
    out = _rows("http", {"network": [{"type": "dns", "dest": "a"}], "networkReport": {}, "events": alerts})
    assert "No HTTP requests in this capture." in out and "203.0.113.9" not in out
    unobserved = _rows("dns", {"network": [], "networkReport": {"observed": False, "note": "no packets"},
                               "events": alerts})
    assert "Not observed: no packets" in unobserved


@needs_node
def test_tls_without_a_report_points_to_the_network_tab():
    out = _rows("tls", {"events": [{"raw": {"dest_port": 443, "dest_ip": "203.0.113.9"}}]})
    assert "NETWORK tab" in out and "203.0.113.9" not in out


@needs_node
def test_the_tracing_rows_escape_every_value_of_the_capture():
    evil = '<img src=x onerror="alert(1)">'
    events = [{"type": "http", "dest": evil, "method": evil, "path": evil, "status": evil,
               "headers": {"host": evil}},
              {"type": "tls", "sni": evil, "version": evil, "alpn": evil, "ja3_hash": evil},
              {"type": "dns", "dest": evil, "query_type": evil, "answers": [evil]},
              {"type": "conn_failed", "dest": evil, "port": evil, "attempts": evil, "pid": evil, "process": evil}]
    report = {"filename": evil}
    for kind in ("http", "tls", "dns", "connections"):
        out = _rows(kind, {"network": events, "networkReport": report})
        assert "<img" not in out and "&lt;img" in out, kind
    assert "<img" not in _tabs({"network": events})


@needs_node
def test_the_host_header_is_read_under_its_lower_case_key():
    out = _rows("http", {"network": [{"type": "http", "dest": "203.0.113.5", "path": "/", "headers": {"host": "fake.top"}},
                                     {"type": "http", "dest": "203.0.113.6", "path": "/",
                                      "headers": {"Host": "capital.top"}}]})
    assert "Host: fake.top" in out and "capital.top" not in out


def test_the_tracing_helpers_are_all_listed_for_the_node_tests():
    """A helper missing from RTRACE_FNS is a ReferenceError only in these tests."""
    defined = set(re.findall(r"^function (\w+)\(", SOURCE, re.M))
    seen, todo = set(), ["renderRtraceDetailTabs", "renderRtraceEventTable"]
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        seen.add(name)
        body = re.sub(r'\bon[a-z]+="[A-Za-z_]\w*\(', 'onX="(', _function_source(name))
        # a call after event.stopPropagation(); inside a handler is no call of this script either
        body = re.sub(r'event\.stopPropagation\(\); [A-Za-z_]\w*\(', '(', body)
        todo += [c for c in re.findall(r"\b([A-Za-z_]\w*)\(", body) if c in defined and c != name]
    assert seen <= set(RTRACE_FNS), sorted(seen - set(RTRACE_FNS))


def test_the_tracing_functions_take_colours_from_theme_variables_only():
    src = "\n".join(_function_source(n) for n in ("renderRtraceDetailTabs", "renderRtraceEventTable",
                                                  "rtraceNetworkRows", "rtraceNetworkDetail", "showRtraceEventTable"))
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b|rgba?\(|hsl\(", re.sub(r"&#\d+;", "", src))


STATE_FNS = ["rtraceState", "networkReportOf", "rtraceReportEvents", "rtraceFetchReportEvents", "networkJson",
             "networkSessionOf", "rtraceProcessPids"]


def _state_of(detonation, network_tab):
    return _run_node(STATE_FNS, r"""
        globalThis.state = { processes: { '7': { pid: 7, alerts: [{ id: 'a' }], children: ['8'], activity: { dns: 2 } },
                                          '8': { pid: 8, alerts: [{ id: 'b' }] } },
                             rtraceSelectedPid: 7, rtraceActiveDetailTab: 'dns', detonationNetwork: DET };
        networkState.report = TAB;
        const v = rtraceState();
        console.log(JSON.stringify({ events: v.events.map(e => e.id), tab: v.tab, activity: v.activity,
                                     network: v.network === undefined ? null : v.network.map(e => e.dest),
                                     source: v.networkSource || null }));
    """.replace("DET", json.dumps(detonation)).replace("TAB", json.dumps(network_tab)),
        _const("networkState"))


@needs_node
def test_the_detonations_report_wins_over_the_one_open_in_the_network_tab():
    det = {"events": [{"type": "dns", "dest": "det.top"}]}
    tab = {"events": [{"type": "dns", "dest": "tab.top"}]}
    both = _state_of(det, tab)
    assert both == {"events": ["a", "b"], "tab": "dns", "activity": {"dns": 2}, "network": ["det.top"],
                    "source": "detonation"}
    assert _state_of(None, tab)["network"] == ["tab.top"] and _state_of(None, tab)["source"] == "network-tab"
    assert _state_of(None, None)["network"] is None and _state_of({"nonsense": 1}, None)["network"] is None


def test_the_detonation_results_hand_their_report_to_tracing():
    for name in ("renderDetonationPanels", "viewDetonationResult"):
        assert re.search(r"state\.detonationNetwork = .*networkReportOf\(data\)", _function_source(name)), name



# --- the eventless report of the poll, the sample field (Rulings 66, 67) ------------------------
#
# Regressions covered:
#   * the detonation results carried every event of the report on every 5 s poll; they now send
#     event_count instead, and the Submit panel must count from it
#   * Tracing needs the events: fetched once per report id, not on every render or poll
#   * the import had no way to tie a capture to the detonated sample

@needs_node
def test_the_panel_works_from_the_eventless_copy_of_the_poll():
    html = _panel({"network": {"id": "a" * 32, "event_count": 7, "observed": True, "event_summary": {"dns": 7},
                               "evidence_findings": [], "rule_hits": [], "iocs": [], "files": []}})
    assert '<span class="mem-chip-val">7</span>events' in html
    assert "NOTHING FOUND" in html and "7 event(s) were evaluated" in html


@needs_node
def test_tracing_fetches_the_events_of_a_report_once_per_id():
    r = _run_node(STATE_FNS + ["renderRtraceDetailTabs", "renderRtraceEventTable", "rtraceNetworkEvents",
                               "rtraceNetworkRows", "escapeHtml", "networkText", "rtraceNetworkPidSet",
                               "rtraceNetworkMine"], r"""
        (async () => {
            const fetched = [];
            const answers = { ['a'.repeat(32)]: { events: [{ type: 'dns', dest: 'evil.top' }, { type: 'dns', dest: 'b.top' }] } };
            globalThis.fetch = url => {
                fetched.push(url);
                const id = new URL(url, 'http://x').searchParams.get('id');
                return Promise.resolve(answers[id]
                    ? { ok: true, status: 200, json: async () => answers[id] }
                    : { ok: false, status: 404, json: async () => ({ error: 'no such report' }) });
            };
            const redraws = [];
            globalThis.showRtraceDetailTabs = () => redraws.push('tabs');
            globalThis.showRtraceEventTable = () => redraws.push('rows');
            globalThis.networkEmpty = () => 'EMPTY';
            const det = id => ({ id, observed: true, event_summary: { dns: 2, http: 1 } });
            globalThis.state = { processes: { '7': { pid: 7, alerts: [] } }, rtraceSelectedPid: '7', activeTab: 'tracing',
                                 rtraceActiveDetailTab: 'dns', detonationNetwork: det('a'.repeat(32)) };
            const first = rtraceState();
            const r = { pending: first.networkPending, loadingRows: renderRtraceEventTable('dns', first),
                        pendingTabs: renderRtraceDetailTabs(first) };
            rtraceState(); rtraceState();
            await new Promise(res => setImmediate(res));
            const ready = rtraceState();
            r.ready = [ready.networkPending || null, ready.network.map(e => e.dest)];
            r.redraws = redraws.slice();
            state.detonationNetwork = det('b'.repeat(32));
            rtraceState();
            await new Promise(res => setImmediate(res));
            const failed = rtraceState(); rtraceState();
            r.failed = [failed.networkPending, renderRtraceEventTable('dns', failed)];
            state.detonationNetwork = det('a'.repeat(32));
            rtraceState();
            r.fetched = fetched;
            console.log(JSON.stringify(r));
        })();
    """, _const("networkState") + "\n" + "\n".join(_const(c) for c in (
        "rtraceNetworkFetched", "RTRACE_NETWORK_FETCHED_MAX", "RTRACE_NETWORK_RETRY_MS", "RTRACE_DETAIL_TABS",
        "RTRACE_NETWORK_TYPES"))
        + "\nconst NETWORK_ROWS_MAX = 1000;")
    assert r["pending"] == "loading" and "Loading the events" in r["loadingRows"]
    assert _tab_counts(r["pendingTabs"])["dns"] == "2" and _tab_counts(r["pendingTabs"])["http"] == "1", \
        "while the events load, the counts come from the event summary"
    assert r["ready"] == [None, ["evil.top", "b.top"]] and r["redraws"] == ["tabs", "rows"]
    assert r["failed"][0] == "failed" and "could not be loaded" in r["failed"][1]
    assert r["fetched"] == ["/api/network/report?id=" + "a" * 32, "/api/network/report?id=" + "b" * 32], \
        "a report's events were fetched more than once"


def test_the_import_form_has_the_optional_sample_field():
    bar = _tab_block("network")
    tag = re.search(r'<input type="text" id="net-sample"[^>]*>', bar).group(0)
    assert "maxlength" not in tag, "a pasted hash with spaces around it is cut (the script trims)"
    assert "Sample SHA256 (optional)" in bar


@needs_node
def test_the_import_sends_a_valid_sample_and_refuses_a_malformed_one():
    r = _run_node(["networkImport"], r"""
        (async () => {
            const els = { 'net-file': { files: [{ name: 'c.pcap' }], value: 'c.pcap' }, 'net-mode': { value: 'online' },
                          'net-sample': { value: '' }, 'net-import-btn': {} };
            globalThis.document = { getElementById: id => els[id] || null };
            globalThis.FormData = class { constructor() { this.fields = {}; } append(k, v) { this.fields[k] = v; } };
            const sent = [], messages = [];
            globalThis.fetch = (url, opts) => { sent.push(opts.body.fields); return Promise.resolve({}); };
            globalThis.networkJson = async () => ({ filename: 'c.pcap', events: [], sample_sha256: 'ab'.repeat(32) });
            globalThis.networkMessage = (text, error) => messages.push([text, !!error]);
            globalThis.networkShowReport = () => {};
            globalThis.networkRefreshReports = async () => {};
            els['net-sample'].value = 'not-a-hash';
            await networkImport();
            const refused = [sent.length, messages.pop()];
            els['net-sample'].value = '  ' + 'AB'.repeat(32) + ' ';
            await networkImport();
            const tied = [sent[0], messages.pop()[0]];
            els['net-sample'].value = '';
            await networkImport();
            console.log(JSON.stringify({ refused, tied, loose: sent[1] }));
        })();
    """, PRELUDE)
    assert r["refused"] == [0, ["The sample SHA256 must be 64 hex digits, or empty.", True]]
    assert r["tied"][0]["sha256"] == "ab" * 32 and "tied to the sample abababababab" in r["tied"][1]
    assert "sha256" not in r["loose"]


@needs_node
def test_a_failed_events_fetch_is_tried_again_after_a_while():
    """Regressions covered: one transient error left Tracing on "could not be
    loaded" for that report until it fell out of the cache. A failed fetch is
    tried again on a render once RTRACE_NETWORK_RETRY_MS have passed (not on
    every render before that, and never twice at once)."""
    r = _run_node(STATE_FNS, r"""
        (async () => {
            let now = 1000, fail = true;
            Date.now = () => now;
            const fetched = [];
            globalThis.fetch = url => {
                fetched.push(now);
                return Promise.resolve(fail ? { ok: false, status: 503, json: async () => ({ error: 'busy' }) }
                                            : { ok: true, status: 200, json: async () => ({ events: [{ type: 'dns', dest: 'a.top' }] }) });
            };
            globalThis.showRtraceDetailTabs = () => {};
            globalThis.showRtraceEventTable = () => {};
            globalThis.state = { processes: {}, rtraceSelectedPid: null, activeTab: 'tracing',
                                 detonationNetwork: { id: 'c'.repeat(32), observed: true } };
            const tick = () => new Promise(res => setImmediate(res));
            rtraceState(); await tick();
            const r = { failed: rtraceState().networkPending };
            now += RTRACE_NETWORK_RETRY_MS - 1; rtraceState(); rtraceState(); await tick();
            r.early = fetched.length;
            fail = false; now += 1;
            const retrying = rtraceState(); rtraceState();
            r.retrying = [retrying.networkPending, fetched.length];
            await tick();
            const done = rtraceState();
            r.done = [done.networkPending || null, done.network.map(e => e.dest), fetched.length];
            console.log(JSON.stringify(r));
        })();
    """, _const("networkState") + "\n" + "\n".join(_const(c) for c in (
        "rtraceNetworkFetched", "RTRACE_NETWORK_FETCHED_MAX", "RTRACE_NETWORK_RETRY_MS")))
    assert r["failed"] == "failed"
    assert r["early"] == 1, "tried again before the delay"
    assert r["retrying"] == ["loading", 2], "the retry was not made, or made twice"
    assert r["done"] == [None, ["a.top"], 2]


# --- a verdict of a cut capture (follow-up F2) ------------------------------------------------

VERDICT_FNS = ["verdictIncompleteHtml", "verdictReasonsText", "networkText", "escapeHtml"]


@needs_node
def test_an_incomplete_verdict_says_so_and_never_reads_nothing_found():
    out = _run_node(VERDICT_FNS, "console.log(JSON.stringify([%s]))" % ", ".join(
        "[verdictIncompleteHtml(%s), verdictReasonsText(%s)]" % (v, v) for v in (
            json.dumps({"label": "CLEAN", "reasons": [], "incomplete": True, "incomplete_reasons": ["a <cut>"]}),
            json.dumps({"label": "CLEAN", "reasons": ["Network capture only partly analysed"], "incomplete": True}),
            json.dumps({"label": "CLEAN", "reasons": []}))), PRELUDE)
    (badge, reasons), (badge2, reasons2), (none, clean) = out
    assert "INCOMPLETE" in badge and "a &lt;cut&gt;" in badge and "<cut>" not in badge
    assert "network analysis is incomplete" in badge and "Not everything the sample did" in badge   # M2
    assert "only partly analysed" not in badge
    assert "No malicious indicators detected" not in reasons and "incomplete" in reasons
    assert "INCOMPLETE" in badge2 and reasons2 == "Network capture only partly analysed"
    assert none == "" and clean == "No malicious indicators detected"


def test_both_verdict_banners_show_the_incomplete_badge():
    from test_frontend import SOURCE as src
    assert src.count("${verdictIncompleteHtml(verdict)}") == 1 and src.count("${verdictIncompleteHtml(v)}") == 1
    assert "'No malicious indicators detected'}</span>" not in src


@needs_node
def test_a_report_cut_only_in_its_text_says_so_without_could_not_decide():
    html = _render(_empty_report(events=[{"type": "dns", "ts": 1, "dest": "a.example"}],
                                 event_summary={"dns": 1}, report_text_cut=True, max_report_text=8388608))
    overview = _pane(html, "overview")
    assert "8388608 characters" in overview and "analysis read them whole" in overview
    assert "COULD NOT DECIDE" not in overview and "NOTHING FOUND" in overview


# --- the mode field of the Submit tab -------------------------------------------------------------

def _submit_block():
    html = _index_html()
    return html[html.index('id="tab-submit"'):html.index("</main>")]


def _select_options(html, element_id):
    m = re.search(r'<select id="%s"[^>]*>(.*?)</select>' % element_id, html, re.S)
    assert m, element_id
    return re.findall(r'<option value="([^"]*)"([^>]*)>', m.group(1))


def test_the_mode_field_offers_three_modes_with_online_selected():
    html = _index_html()
    options = _select_options(html, "submit-netmode")
    assert [value for value, _ in options] == ["online", "isolated", "isolated+passthrough"]
    assert [value for value, attrs in options if "selected" in attrs] == ["online"], "online is the default"
    block = _submit_block()
    assert block.index('id="submit-target"') < block.index('id="submit-netmode"') < block.index('id="submit-btn"')
    assert re.search(r'<span class="option-label">Network:</span>\s*<select id="submit-netmode"', block)


def test_the_passthrough_field_is_only_shown_for_the_passthrough_mode():
    block = _submit_block()
    assert re.search(r'<input type="text" id="submit-passthrough"', block), "the free text field"
    assert re.search(r'<label class="option-group" id="submit-passthrough-group" hidden>(?:(?!</label>).)*'
                     r'id="submit-passthrough"', block, re.S), "it starts hidden, with its label"
    assert 'onchange="submitNetmodeChanged()"' in block
    out = _run_node(["submitNetmodeChanged"], r"""
        const els = {
            'submit-netmode': { value: 'online' },
            'submit-passthrough': { hidden: true, value: 'a.example' },
            'submit-passthrough-group': { hidden: true },
        };
        globalThis.document = { getElementById: (id) => els[id] };
        const seen = [];
        for (const mode of ['online', 'isolated', 'isolated+passthrough', 'isolated', 'online']) {
            els['submit-netmode'].value = mode;
            submitNetmodeChanged();
            seen.push([mode, els['submit-passthrough-group'].hidden]);
        }
        console.log(JSON.stringify(seen));
    """)
    assert out == [["online", True], ["isolated", True], ["isolated+passthrough", False], ["isolated", True],
                   ["online", True]]


def test_the_hidden_passthrough_group_is_hidden_by_the_style_sheets_too():
    """`.option-group { display: flex }` beats the user agent's [hidden] rule, so the group needs its own."""
    css = {}
    for name in ("style.css", "theme-layout.css", "theme-cyberpunk.css"):
        with open(os.path.join(ROOT, "webui", "static", "css", name), encoding="utf-8") as fh:
            css[name] = fh.read()
    style = css["style.css"]
    assert re.search(r"\.option-group\[hidden\]\s*\{\s*display:\s*none;?\s*\}", style)
    assert style.index(".option-group {") < style.index(".option-group[hidden]"), "the hidden rule comes later"
    for name in ("theme-layout.css", "theme-cyberpunk.css"):
        for m in re.finditer(r"([^{}]*\.option-group[^{}]*)\{([^}]*)\}", css[name]):
            assert "display" not in m.group(2), "a theme sets display on .option-group: %s" % m.group(1)


@needs_node
def test_the_mode_is_synced_once_at_init_for_a_select_the_browser_restored():
    out = _run_node(["initUpload", "submitNetmodeChanged"], r"""
        function submitSample() {}
        function handleFileSelect() {}
        const listeners = [];
        const els = {
            'upload-zone': { addEventListener() {}, classList: { add() {}, remove() {} } },
            'file-input': { addEventListener() {} },
            'submit-btn': { addEventListener() {} },
            'submit-netmode': { value: 'isolated+passthrough' },   // restored by the browser on reload
            'submit-passthrough-group': { hidden: true },          // the markup's default
        };
        globalThis.document = { getElementById: (id) => els[id] };
        globalThis.window = { addEventListener: (name, fn) => listeners.push([name, fn]) };
        initUpload();
        const after = els['submit-passthrough-group'].hidden;
        els['submit-netmode'].value = 'online';
        const pageshow = listeners.filter(l => l[0] === 'pageshow');
        pageshow.forEach(l => l[1]());                             // a page back from the cache
        console.log(JSON.stringify([after, els['submit-passthrough-group'].hidden, pageshow.length]));
    """)
    assert out == [False, True, 1]


def test_the_dead_submit_edr_control_is_gone():
    assert "submit-edr" not in _index_html()
    assert "submit-edr" not in SOURCE
    block = _submit_block()
    assert "EDR Mode" not in block
    assert 'id="submit-target"' in block and 'id="submit-btn"' in block, "only the dead control left"


def test_asset_versions_are_bumped():
    """The four assets of the page are one above what they were before the mode field (style.css 98, theme-layout
    13, theme-cyberpunk 39, app.js 166); the session panel raised them to 101, 14, 41 and 169; a later change may only raise them."""
    html = _index_html()
    got = {name: int(v) for name, v in re.findall(r'/static/(?:css|js)/([\w.-]+)\?v=(\d+)"', html)}
    assert set(got) == {"style.css", "theme-layout.css", "theme-cyberpunk.css", "app.js"}
    floor = {"style.css": 101, "theme-layout.css": 14, "theme-cyberpunk.css": 41, "app.js": 169}
    assert {k: v >= floor[k] for k, v in got.items()} == {k: True for k in floor}, got


def test_the_script_sends_the_mode_and_splits_the_names_before_sending():
    src = _function_source("submitSample")
    assert "formData.append('netmode'" in src and "formData.append('passthrough'" in src
    assert "submit-passthrough" in src and "submitPassthroughNames(" in src


@needs_node
def test_the_names_are_split_at_commas_whitespace_and_new_lines():
    out = _run_node(["submitPassthroughNames"], r"""
        console.log(JSON.stringify([
            submitPassthroughNames('a.example, b.example\n203.0.113.5:443\t c.example,,  \r\n'),
            submitPassthroughNames(''), submitPassthroughNames('  \n , '), submitPassthroughNames('one')]));
    """)
    assert out == [["a.example", "b.example", "203.0.113.5:443", "c.example"], [], [], ["one"]]


@needs_node
def test_a_started_session_is_shown_in_the_results_with_its_deadline():
    src = _function_source("renderDetonationResults")
    assert "data.network_session" in src
    # nothing in it is drawn in a colour of its own: the stage cards carry the theme's classes
    assert not re.search(r"#[0-9a-fA-F]{3,6}\b", src[src.index("data.network_session"):][:900])


SAMPLE_BYTES = b"MZ" + b"\x90" * 30


class _Agent:
    ok, status_code, text = True, 200, ""

    def json(self):
        return {"pid": 4812, "file_path": "C:\\Users\\Public\\a.exe"}


@pytest.fixture
def submit_world(tdc, machine, monkeypatch):  # noqa: F811
    """The submission with everything outside the web UI stubbed; `order` records, in order, the session's start,
    the arming of the exit capture, the agent call, and what the session was at the agent call."""
    world = type("World", (), {})()
    world.order = []
    world.at_agent = []
    world.agent_calls = []
    world.agent_answer = lambda url, **kw: _Agent()
    world.iocs = []
    real_start = machine.run_start

    def start(*a, **kw):
        world.order.append("session")
        return real_start(*a, **kw)

    def post(url, **kw):
        world.order.append("agent")
        world.agent_calls.append((url, kw))
        status = machine.status()
        world.at_agent.append((status["phase"], status.get("mode"), status.get("passthrough"),
                               machine.ops_.rules.copy()))
        return world.agent_answer(url, **kw)

    monkeypatch.setattr(machine, "run_start", start)
    monkeypatch.setattr(tdc.requests, "post", post)
    monkeypatch.setattr(tdc, "_exit_capture_arm", lambda name: (world.order.append("arm"), (True, None))[1])
    monkeypatch.setattr(tdc, "_exit_capture_watch", lambda *a: world.order.append("watch"))
    monkeypatch.setattr(tdc, "_exit_capture_disarm", lambda name: world.order.append("disarm"))
    monkeypatch.setattr(tdc, "_add_hash_to_ioc", lambda *a, **kw: world.iocs.append(a) or {"status": "test"})
    monkeypatch.setattr(tdc, "_record_submission", lambda *a, **kw: world.order.append("record") or {})
    monkeypatch.setattr(tdc, "_run_memory_scans_async", lambda *a: None)
    world.machine = machine
    return world


def _submit(client, name="a.exe", **fields):
    data = dict({"target": "agent"}, **fields)
    data["file"] = (io.BytesIO(SAMPLE_BYTES), name)
    r = client.post("/api/submit", data=data, content_type="multipart/form-data")
    _settle()
    return r


def _settle():
    """Wait for the background work of an isolated submission or a session route (Ruling 187)."""
    assert sys.modules["app"]._net_jobs_wait(30)


def _submitted(client, **fields):
    """An isolated submission: its 202 at once, then (once its background work ended) GET's ``submission``."""
    r = _submit(client, **fields)
    assert r.status_code == 202, r.get_json()
    submission = client.get("/api/network/session").get_json()["submission"]
    assert submission["id"] == r.get_json()["submission"]["id"]
    return r, submission


def _session_started(client, **body):
    r = client.post("/api/network/session", json=dict({"mode": "isolated"}, **body))
    _settle()
    assert r.status_code == 202
    return client.get("/api/network/session").get_json()


def _nothing_ran(world):
    assert world.agent_calls == [] and world.iocs == []
    assert world.machine.status()["phase"] == "idle" and world.machine.ops_.calls == []


def test_submitting_with_online_starts_no_session(client, submit_world):
    for fields in ({}, {"netmode": "online"}):
        r = _submit(client, **fields)
        assert r.status_code == 200
        body = r.get_json()
        assert "network_session" not in body and body["agent"]["status"] == 200
        assert body["file_info"]["agent_pid"] == 4812
    assert submit_world.machine.status()["phase"] == "idle" and submit_world.machine.ops_.calls == []
    assert "session" not in submit_world.order and submit_world.order.count("agent") == 2


def test_submitting_with_isolated_answers_202_at_once_and_starts_the_session_before_the_agent_is_called(
        client, submit_world):
    """Ruling 187 (V1): the session's start would cut the answer off, so the answer is 202 with the submission's id,
    the session is starting, and nothing has run yet; the result is GET /api/network/session's ``submission``."""
    seen = []
    real = submit_world.machine.run_start

    def run_start():
        seen.append(list(submit_world.order))
        return real()

    submit_world.machine.run_start = run_start
    r, submission = _submitted(client, netmode="isolated")
    accepted = r.get_json()
    assert r.headers["Connection"] == "close" and seen == [[]], "nothing ran before the answer"
    assert accepted["submission"]["phase"] == "pending" and accepted["submission"]["id"]
    assert accepted["network_session"]["mode"] == "isolated" and accepted["network_session"]["id"]
    assert accepted["file_info"]["name"] == "a.exe" and "agent" not in accepted
    assert submission["phase"] == "done" and submission["status"] == 200 and submission["error"] is None
    body = submission["results"]
    assert submit_world.order[:3] == ["session", "arm", "agent"], submit_world.order
    assert "record" in submit_world.order, "a sample that ran is in the history"
    phase, mode, names, rules = submit_world.at_agent[0]
    assert (phase, mode, names) == ("running", "isolated", []) and rules, "the session stood, the firewall blocked"
    session = body["network_session"]
    status = submit_world.machine.status()
    assert session["id"] == status["id"] and session["mode"] == "isolated"
    assert session["deadline"] == pytest.approx(status["deadline"]) and session["remaining"] > 0
    assert session["hard_cap_at"] == pytest.approx(status["hard_cap_at"]) and session["passthrough"] == []
    assert status["sha256"] == body["file_info"]["sha256"] and status["process"] == "a.exe"
    assert body["agent"]["status"] == 200 and body["file_info"]["agent_pid"] == 4812
    assert status["running"] is True, "the session goes on after the submission answered"
    assert session["id"] == accepted["network_session"]["id"] == submission["session_id"]


def test_the_pid_the_agent_started_the_sample_as_is_ended_by_the_stop_before_the_take_back(client, submit_world):
    """Ruling 196: the session knows the agent's pid for the sample, and its stop ends it first."""
    _submitted(client, netmode="isolated")
    ops = submit_world.machine.ops_
    before = len(ops.calls)
    assert client.delete("/api/network/session").status_code == 202
    _settle()
    stopped = [c[0] for c in ops.calls[before:]]
    assert ops.calls[before][:3] == ("terminate_process", 4812, "a.exe")
    assert stopped.index("terminate_process") < stopped.index("remove_firewall_rules")
    with open(os.path.join(submit_world.machine.status()["last"]["dir"], "session.log"), encoding="utf-8") as f:
        assert "the agent started the sample as pid 4812 (a.exe)" in f.read()


def test_a_failed_isolated_submission_stops_its_session_even_when_its_error_cannot_be_printed(client, submit_world,
                                                                                            monkeypatch):
    """Final review M3: on the VM stdout has the codepage and strict errors; a print of a name it cannot encode
    raised and skipped the stop, and the VM stayed isolated for nothing until the reaper ended it."""
    def broken(*a, **kw):
        raise RuntimeError("\u540d\u524d \u2603 sample.exe")

    monkeypatch.setattr(sys.modules["app"], "_add_hash_to_ioc", broken)
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(io.BytesIO(), encoding="cp1252", errors="strict"))
    _r, submission = _submitted(client, netmode="isolated")
    assert submission["phase"] == "failed" and "network session was stopped" in submission["error"]
    assert submit_world.machine.status()["phase"] == "idle" and submit_world.machine.ops_.rules == {}


def test_the_passthrough_names_are_split_and_reach_the_session(client, submit_world):
    r, submission = _submitted(client, netmode="isolated+passthrough",
                               passthrough="ts.example.org, 203.0.113.5:443\nmore.example\t x.example")
    names = ["ts.example.org", "203.0.113.5:443", "more.example", "x.example"]
    assert r.get_json()["network_session"]["passthrough"] == names
    assert submission["results"]["network_session"]["passthrough"] == names
    assert submit_world.machine.status()["mode"] == "isolated+passthrough"
    assert submit_world.at_agent[0][2] == names


@pytest.mark.parametrize("fields", [
    {"netmode": "nonsense"}, {"netmode": ""}, {"netmode": "ISOLATED-ish"}, {"netmode": "isolated passthrough"},
    {"netmode": "online", "passthrough": "a.example"}, {"netmode": "isolated", "passthrough": "a.example"},
    {"netmode": "isolated+passthrough", "passthrough": "bad name!\x01"},
    {"netmode": "isolated", "target": "litterbox"},
])
def test_an_unknown_mode_or_bad_names_are_a_400_and_nothing_runs(client, submit_world, fields):
    r = _submit(client, **fields)
    assert r.status_code == 400 and r.get_json()["error"]
    _nothing_ran(submit_world)
    assert submit_world.order == []


@pytest.mark.parametrize("modes", [["online", "isolated"], ["isolated", "online"], ["isolated", "isolated"],
                                   ["online", "online"], ["isolated", "isolated+passthrough", "online"]])
def test_more_than_one_netmode_is_a_400_and_nothing_runs(client, submit_world, modes):
    data = {"target": "agent", "netmode": modes, "file": (io.BytesIO(SAMPLE_BYTES), "a.exe")}
    r = client.post("/api/submit", data=data, content_type="multipart/form-data")
    assert r.status_code == 400 and "netmode" in r.get_json()["error"]
    _nothing_ran(submit_world)
    assert submit_world.order == []


def test_a_busy_session_refuses_the_isolated_submission_with_409_and_runs_nothing(client, submit_world):
    first = _session_started(client, process="other.exe")
    calls = list(submit_world.machine.ops_.calls)
    r = _submit(client, netmode="isolated")
    assert r.status_code == 409
    got = r.get_json()
    assert got["busy"] is True and got["session"]["id"] == first["id"] and first["id"] in got["error"]
    assert submit_world.agent_calls == [] and submit_world.iocs == []
    assert submit_world.machine.ops_.calls == calls and submit_world.machine.status()["id"] == first["id"]
    assert "arm" not in submit_world.order and "record" not in submit_world.order


@pytest.mark.parametrize("target", ["agent", "both", "litterbox"])
@pytest.mark.parametrize("fields", [{}, {"netmode": "online"}])
def test_an_online_submission_while_a_session_runs_is_a_409_and_runs_nothing(client, submit_world, target, fields):
    """G3 (Ruling 180, in the spirit of Ruling 160): the sample of an online submission would run inside the isolated
    network of the session under way, a mode nobody chose for it; it is refused with the reason, whatever the target."""
    first = _session_started(client, process="other.exe")
    calls = list(submit_world.machine.ops_.calls)
    r = _submit(client, target=target, **fields)
    assert r.status_code == 409
    got = r.get_json()
    assert got["busy"] is True and got["session"]["id"] == first["id"] and got["session"]["phase"] == "running"
    assert first["id"] in got["error"] and "online" in got["error"] and "isolated" in got["error"]
    assert "Network tab" in got["error"]
    assert submit_world.agent_calls == [] and submit_world.iocs == []
    assert submit_world.machine.ops_.calls == calls and submit_world.machine.status()["id"] == first["id"]
    assert "arm" not in submit_world.order and "record" not in submit_world.order


@pytest.mark.parametrize("phase", ["starting", "stopping"])
def test_an_online_submission_while_a_session_starts_or_stops_is_a_409(client, submit_world, monkeypatch, phase):
    status = {"phase": phase, "running": False, "busy": True, "id": "s1", "mode": "isolated", "process": "o.exe",
              "sha256": "", "passthrough": [], "started": 5.0}
    monkeypatch.setattr(submit_world.machine, "status", lambda: dict(status))
    r = _submit(client)
    assert r.status_code == 409
    got = r.get_json()
    assert got["busy"] is True and got["session"]["phase"] == phase and phase in got["error"] and "s1" in got["error"]
    assert submit_world.agent_calls == [] and submit_world.iocs == []


def test_an_online_submission_while_the_recovery_runs_is_a_409_naming_it(client, submit_world):
    submit_world.machine.claim_recovery()
    try:
        r = _submit(client, netmode="online")
        assert r.status_code == 409
        got = r.get_json()
        assert got["busy"] is True and got["session"]["phase"] == "recovering" and "recovery" in got["error"]
        assert submit_world.agent_calls == [] and submit_world.iocs == []
    finally:
        submit_world.machine.recover_claimed()
    assert _submit(client).status_code == 200, "once the recovery is done, online runs again"


def test_an_online_submission_after_the_session_ended_runs_as_before(client, submit_world):
    _session_started(client, process="other.exe")
    assert client.delete("/api/network/session").status_code == 202
    _settle()
    r = _submit(client)
    assert r.status_code == 200 and "network_session" not in r.get_json()
    assert submit_world.order.count("agent") == 1


def test_an_online_submission_never_makes_the_runner(client, tdc, monkeypatch):
    """Online is unchanged: when no runner was ever made (no session, no recovery), asking whether one is busy makes
    none, so nothing reads the machine."""
    monkeypatch.setattr(tdc, "_net_runner", None)
    monkeypatch.setattr(tdc, "_net_new_runner", lambda: pytest.fail("an online submission made the runner"))
    monkeypatch.setattr(tdc.requests, "post", lambda url, **kw: _Agent())
    monkeypatch.setattr(tdc, "_exit_capture_arm", lambda name: (True, None))
    monkeypatch.setattr(tdc, "_exit_capture_watch", lambda *a: None)
    monkeypatch.setattr(tdc, "_add_hash_to_ioc", lambda *a, **kw: {"status": "test"})
    monkeypatch.setattr(tdc, "_record_submission", lambda *a, **kw: {})
    monkeypatch.setattr(tdc, "_run_memory_scans_async", lambda *a: None)
    assert _submit(client).status_code == 200
    assert tdc._net_runner is None


def test_a_failed_session_start_fails_the_submission_and_the_sample_never_runs(client, submit_world):
    submit_world.machine.ops_.fail["install_ca"] = net_system.SystemOpsError("a CA note of an earlier session is left")
    r, submission = _submitted(client, netmode="isolated")
    assert submission["phase"] == "failed" and submission["status"] == 500
    assert "a CA note of an earlier session is left" in submission["error"] and "not run" in submission["error"]
    assert submission["results"]["error"] == submission["error"]
    assert submit_world.agent_calls == [] and submit_world.iocs == []
    assert "arm" not in submit_world.order and "record" not in submit_world.order
    assert submit_world.machine.status()["phase"] == "idle" and not submit_world.machine.ops_.rules


def test_an_unexpected_failure_of_the_session_start_does_not_run_the_sample_either(client, submit_world):
    submit_world.machine.ops_.fail["read_addressing"] = KeyError("boom")
    r, submission = _submitted(client, netmode="isolated")
    assert submission["phase"] == "failed" and "KeyError" in submission["error"]
    assert submit_world.agent_calls == [] and submit_world.machine.status()["phase"] == "idle"


def test_a_failed_agent_call_stops_the_session_and_reports_the_error(client, submit_world):
    def down(url, **kw):
        raise ConnectionError("agent unreachable")
    submit_world.agent_answer = down
    r, submission = _submitted(client, netmode="isolated")
    assert submission["phase"] == "failed" and submission["status"] == 502
    got = submission["results"]
    assert "agent unreachable" in got["error"] and got["agent"]["status"] == 502
    assert submission["error"] == got["error"]
    assert got["network_session"]["stopped"] is True and got["network_session"]["report_id"]
    status = submit_world.machine.status()
    assert status["phase"] == "idle" and status["last"]["reason"]
    assert not submit_world.machine.ops_.rules and not submit_world.machine.ops_.cas, "everything taken back"
    assert "disarm" in submit_world.order and "record" not in submit_world.order


def test_an_agent_that_answers_with_an_error_status_stops_the_session_too(client, submit_world):
    class Refused:
        ok, status_code, text = False, 500, "no"

        def json(self):
            return {}
    submit_world.agent_answer = lambda url, **kw: Refused()
    r, submission = _submitted(client, netmode="isolated")
    assert submission["status"] == 502 and submission["results"]["agent"]["status"] == 500
    assert submit_world.machine.status()["phase"] == "idle" and not submit_world.machine.ops_.rules


def test_an_online_submission_with_a_failed_agent_call_keeps_its_old_answer(client, submit_world):
    def down(url, **kw):
        raise ConnectionError("agent unreachable")
    submit_world.agent_answer = down
    r = _submit(client)
    assert r.status_code == 200 and r.get_json()["agent"] == {"status": 502, "error": "agent unreachable"}
    assert submit_world.machine.status()["phase"] == "idle"


def test_without_the_session_packages_an_isolated_submission_is_a_503_and_runs_nothing(client, tdc, submit_world,
                                                                                         monkeypatch):
    monkeypatch.setattr(tdc, "net_runner", None)
    monkeypatch.setattr(tdc, "NET_SESSION_ERROR", "the session needs a package: pip install -r webui/requirements.txt")
    r = _submit(client, netmode="isolated")
    assert r.status_code == 503 and "pip install" in r.get_json()["error"]
    _nothing_ran(submit_world)
    assert _submit(client).status_code == 200, "online needs none of them"


def test_a_failure_of_the_submission_before_the_agent_was_called_stops_the_session(client, submit_world, tdc,
                                                                                  monkeypatch):
    """Ruling 160 in the background: what fails before the sample ran leaves nothing to observe, and the machine is
    given back; the submission says so."""
    def broken(*a, **kw):
        raise OSError("the IOC list is locked")

    monkeypatch.setattr(tdc, "_add_hash_to_ioc", broken)
    r, submission = _submitted(client, netmode="isolated")
    assert submission["phase"] == "failed" and "the IOC list is locked" in submission["error"]
    assert "network session was stopped" in submission["error"]
    assert submit_world.agent_calls == [] and submit_world.machine.status()["phase"] == "idle"
    assert not submit_world.machine.ops_.rules and not submit_world.machine.ops_.cas


def test_the_submission_in_the_status_is_the_newest_and_online_ones_never_touch_it(client, submit_world):
    first = _submitted(client, netmode="isolated")[1]
    assert client.delete("/api/network/session").status_code == 202
    _settle()
    assert _submit(client).status_code == 200                       # online: no submission of its own
    assert client.get("/api/network/session").get_json()["submission"]["id"] == first["id"]
    second = _submitted(client, netmode="isolated")[1]
    assert second["id"] != first["id"] and second["phase"] == "done"


def test_a_password_in_the_file_name_is_in_no_session_answer(client, submit_world):
    r, submission = _submitted(client, name="x.exe --password=hunter2zz", netmode="isolated")
    assert "hunter2zz" not in json.dumps(r.get_json()["network_session"])
    assert "hunter2zz" not in json.dumps(submission["results"]["network_session"])
    assert "hunter2zz" not in json.dumps(submit_world.machine.status())


# --- the session panel (Task 14) ------------------------------------------------------------------
#
# renderNetworkSession(state) draws the answer of GET /api/network/session. The polling lives in
# networkSessionPoll: one request at a time, the next one 2 s after the answer (a timeout chain, so
# two polls cannot overlap), only while the NETWORK tab is on screen and a session is under way.

SESSION_FNS = [
    "renderNetworkSession", "networkSessionLiveHtml", "networkSessionControlsHtml", "networkSessionClock",
    "networkSessionPick", "networkSessionDraw", "networkSessionPoll", "networkSessionSchedule",
    "networkSessionApply", "networkSessionExtend", "networkSessionStopSession", "networkSessionPause",
    "networkSessionShown", "networkSessionKick", "networkSessionExtendWords", "networkSessionStopWords",
    "networkSessionCall", "networkSessionSeconds", "networkSessionLastHtml", "networkJson", "networkText", "networkTime", "escapeHtml", "jsArg", "cssToken",
    "networkFetchTimed",
]
SESSION_CONSTS = ["NETWORK_SESSION_POLL_MS", "NETWORK_SESSION_READ_MS", "NETWORK_SESSION_EXTEND_CHOICES",
                  "networkSessionState"]
SESSION_PRELUDE = "\n".join(_const(c) for c in SESSION_CONSTS)

RUNNING = {
    "phase": "running", "running": True, "busy": True, "id": "20261127-101500-ab12", "mode": "isolated+passthrough",
    "process": "sample.exe", "sha256": "ab" * 32, "passthrough": ["updates.example"], "started": 1000.0,
    "remaining": 272.0, "deadline": 1272.0, "hard_cap_at": 2800.0, "events": 12, "incomplete": [],
    "ended": False, "end_reason": None, "last": None, "last_start_error": None,
    "log": [
        {"ts": 1020.5, "reason": "first contact", "seconds": 60.0, "deadline": 1320.0, "capped": False, "operator": False},
        {"ts": 1100.0, "reason": "interval 90 s", "seconds": 120.0, "deadline": 1440.0, "capped": False, "operator": False},
        {"ts": 1150.0, "reason": "operator", "seconds": 300.0, "deadline": 1740.0, "capped": False, "operator": True},
        {"ts": 1160.0, "reason": "operator", "seconds": 10.0, "deadline": 2800.0, "capped": True, "operator": True},
    ],
}
IDLE = {"phase": "idle", "running": False, "busy": False, "last": None, "last_start_error": None,
        "last_start_dir": None, "message": "no network session is running"}


def _tags_removed(html):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]*>", " ", html)).strip()


def _session(script, fns=SESSION_FNS):
    """Runs `script` against a fake page: two elements (the live part and the controls), a fetch that
    answers from `answers` and records its calls, and timers that only record, `fire()` runs the
    pending one. Prints what the script puts in `out`."""
    head = r"""
        class El { constructor() { this.html = ''; this.writes = 0; this.hidden = false; }
            get innerHTML() { return this.html; } set innerHTML(v) { this.html = v; this.writes++; } }
        const els = { 'net-session-live': new El(), 'net-session-controls': new El() };
        globalThis.document = { getElementById: id => els[id] || null, hidden: false };
        globalThis.state = { activeTab: 'network' };
        const calls = [], timers = [], extra = [];
        let answers = [], gate = null;
        globalThis.fetch = async (url, opts) => {
            calls.push({ url, method: (opts && opts.method) || 'GET', body: opts && opts.body });
            if (gate) await gate;
            const a = answers.length > 1 ? answers.shift() : answers[0];
            if (a.reject) throw new Error(a.reject);
            return { ok: a.status < 400, status: a.status, json: async () => { if (a.html) throw new SyntaxError('x'); return a.body; } };
        };
        globalThis.setTimeout = (fn, ms) => { const t = { fn, ms, live: true }; timers.push(t); return t; };
        globalThis.clearTimeout = t => { if (t) t.live = false; };
        const pending = () => timers.filter(t => t.live);
        const fire = async () => { const t = pending()[0]; t.live = false; await t.fn(); };
        function networkRefreshReports() { extra.push('reports'); }
        function networkOpenReport(id) { extra.push('open ' + id); }
        const live = () => els['net-session-live'].html, ctl = () => els['net-session-controls'].html;
        const ok = body => ({ status: 200, body }), say = (status, body) => ({ status, body });
    """
    body = head + "(async () => {\n" + script + "\n})().catch(e => { console.error(e.stack); process.exit(1); });"
    return _run_node(fns, body, SESSION_PRELUDE + "\n" + _const("networkState"))


@needs_node
def test_the_panel_names_the_mode_and_counts_down_the_remaining_time():
    out = _session(r"""
        const a = JSON.parse(%s), b = JSON.parse(%s);
        b.remaining = 270; b.events = 15;
        const html = renderNetworkSession(a);
        answers = [ok(a), ok(b)];
        await networkSessionPoll(); const first = live();
        await fire(); const second = live();
        console.log(JSON.stringify({ html, first, second }));
    """ % (json.dumps(json.dumps(RUNNING)), json.dumps(json.dumps(RUNNING))))
    text = _tags_removed(out["html"])
    assert "isolated+passthrough" in text and "sample.exe" in text and "updates.example" in text
    assert "4:32" in text and "12" in text
    assert "4:32" in _tags_removed(out["first"]) and "4:30" not in _tags_removed(out["first"])
    second = _tags_removed(out["second"])
    assert "4:30" in second and "4:32" not in second and "15" in second
    assert not re.search(r"undefined|NaN|null", text + second)


@needs_node
def test_the_event_count_and_the_time_to_go_have_their_own_labelled_places():
    html = _session(r"""console.log(JSON.stringify(renderNetworkSession(%s)));""" % json.dumps(RUNNING))
    assert re.search(r'data-net-session="remaining"[^>]*>4:32<', html)
    assert re.search(r'data-net-session="events"[^>]*>12<', html)
    assert re.search(r'data-net-session="mode"[^>]*>isolated\+passthrough<', html)


@needs_node
def test_every_extension_is_listed_with_its_reason():
    html = _session(r"""console.log(JSON.stringify(renderNetworkSession(%s)));""" % json.dumps(RUNNING))
    rows = re.findall(r'<li class="net-session-ext[^"]*"[^>]*>(.*?)</li>', html, re.S)
    assert len(rows) == 4
    texts = [_tags_removed(r) for r in rows]
    assert "first contact" in texts[0] and "+60 s" in texts[0]
    assert "interval 90 s" in texts[1] and "+120 s" in texts[1]
    assert "operator" in texts[2] and "+300 s" in texts[2]
    assert "capped" in texts[3] and "+10 s" in texts[3]
    operator = [bool(re.search(r"net-session-operator", r)) for r in rows]
    assert operator == [False, False, True, True], "operator extensions are marked, the others are not"
    assert [bool(re.search(r"net-session-capped", r)) for r in rows] == [False, False, False, True]


@needs_node
def test_a_session_without_an_extension_says_so_and_incomplete_reasons_are_listed():
    state = dict(RUNNING, log=[], incomplete=["isolation lost 40 s into the session: the rule was found missing",
                                              "the capture file failed: disk full"])
    html = _session(r"""console.log(JSON.stringify(renderNetworkSession(%s)));""" % json.dumps(state))
    assert "net-session-ext" not in html and "No extension" in html
    items = re.findall(r'<li class="net-session-incomplete">(.*?)</li>', html, re.S)
    assert [_tags_removed(i) for i in items] == state["incomplete"]
    assert "INCOMPLETE" in html
    clean = _session(r"""console.log(JSON.stringify(renderNetworkSession(%s)));""" % json.dumps(RUNNING))
    assert "INCOMPLETE" not in clean and "net-session-incomplete" not in clean


HOSTILE = '<img src=x onerror=alert(1)>'


class _Elements(HTMLParser):
    """The elements and attributes a browser would make of the markup."""

    def __init__(self):
        super().__init__()
        self.tags, self.handlers = [], {}

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        for name, value in attrs:
            self.handlers.setdefault(name, []).append(value)


@needs_node
def test_a_reason_a_process_name_and_an_incomplete_reason_render_as_text_never_as_markup():
    state = dict(RUNNING, process=HOSTILE + ".exe", passthrough=[HOSTILE],
                 log=[{"ts": 1.0, "reason": HOSTILE, "seconds": 5, "deadline": 9, "capped": False, "operator": False}],
                 incomplete=["lost: " + HOSTILE], mode=HOSTILE)
    idle = dict(IDLE, last={"id": HOSTILE, "report_id": HOSTILE, "reason": HOSTILE, "failed": [
        {"step": HOSTILE, "error": HOSTILE}]}, last_start_error=HOSTILE)
    out = _session(r"""
        const htmls = [renderNetworkSession(%s), renderNetworkSession(%s)];
        answers = [say(409, { error: %s, cap_remaining: 3 })];
        await networkSessionPoll();
        await networkSessionExtend();
        htmls.push(live());
        console.log(JSON.stringify(htmls));
    """ % (json.dumps(state), json.dumps(idle), json.dumps(HOSTILE)))
    assert len(out) == 3
    for html in out:
        seen = _Elements()
        seen.feed(html)
        assert "img" not in seen.tags and not seen.handlers.get("onerror"), html
        assert "&lt;img src=x onerror=alert(1)&gt;" in html
        assert "<img" not in html
    # the report link of the idle panel hands its id through jsArg, never raw into the handler
    assert "networkOpenReport(" in out[1] and "networkOpenReport(<" not in out[1]


@needs_node
def test_stop_and_extend_call_their_routes():
    out = _session(r"""
        answers = [ok(%s)];
        await networkSessionPoll();
        const before = ctl();
        networkSessionPick('600');
        answers = [ok({ granted: 600, requested: 600, capped: false, remaining: 800, deadline: 1800, hard_cap_at: 2800, cap_remaining: 1100 }), ok(%s)];
        await networkSessionExtend();
        const afterExtend = live();
        answers = [ok({ report_id: 'R-1', session_id: 's', reason: 'operator', dir: 'd', stored: true, incomplete: [], cleanup: {}, failed: [] }), ok(%s)];
        await networkSessionStopSession();
        console.log(JSON.stringify({ calls, before, afterExtend, afterStop: live(), extra, controls: ctl() }));
    """ % (json.dumps(RUNNING), json.dumps(RUNNING), json.dumps(IDLE)))
    methods = [(c["method"], c["url"]) for c in out["calls"]]
    assert methods == [("GET", "/api/network/session"),
                       ("POST", "/api/network/session/extend"), ("GET", "/api/network/session"),
                       ("DELETE", "/api/network/session"), ("GET", "/api/network/session")]
    assert json.loads(out["calls"][1]["body"]) == {"seconds": 600}
    assert "EXTEND" in out["before"] and "STOP" in out["before"]
    assert re.search(r'onclick="networkSessionExtend\(\)"', out["before"])
    assert re.search(r'onclick="networkSessionStopSession\(\)"', out["before"])
    assert "Extended by 600 s" in _tags_removed(out["afterExtend"])
    stop = _tags_removed(out["afterStop"])
    assert "R-1" in stop and "stopped" in stop.lower()
    assert re.search(r"networkOpenReport\(", out["afterStop"])
    assert out["controls"] == "", "no session left: no buttons"
    assert "reports" in out["extra"], "the new report is listed"


@needs_node
def test_extend_offers_fixed_choices_and_sends_the_chosen_one():
    out = _session(r"""
        answers = [ok(%s)];
        await networkSessionPoll();
        const options = ctl();
        networkSessionPick('abc'); networkSessionPick('99999'); networkSessionPick('60');
        answers = [ok({ granted: 60, requested: 60, capped: false, remaining: 500, cap_remaining: 900 }), ok(%s)];
        await networkSessionExtend();
        console.log(JSON.stringify({ options, body: calls[1].body, chosen: networkSessionState.seconds }));
    """ % (json.dumps(RUNNING), json.dumps(RUNNING)))
    values = re.findall(r'<option value="(\d+)"( selected)?', out["options"])
    assert [v for v, _ in values] == ["60", "300", "600"]
    assert [v for v, sel in values if sel] == ["300"], "5 minutes is the default"
    assert json.loads(out["body"]) == {"seconds": 60} and out["chosen"] == 60


@needs_node
@pytest.mark.parametrize("answer, expect", [
    ((200, {"granted": 300, "requested": 300, "capped": False, "remaining": 500, "cap_remaining": 900}),
     ["Extended by 300 s", "500 s remain"]),
    ((200, {"granted": 100, "requested": 300, "capped": True, "remaining": 400, "cap_remaining": 100}),
     ["Asked for 300 s", "100 s granted", "hard cap", "400 s remain"]),
    ((409, {"granted": 0, "requested": 300, "capped": True, "remaining": 30, "cap_remaining": 30,
            "error": "the session already runs to its hard cap, 30 s from now; nothing more can be granted"}),
     ["Nothing more can be granted", "hard cap", "30 s from now"]),
    ((409, {"error": "the session is being stopped: operator"}), ["the session is being stopped: operator"]),
    ((404, {"error": "no network session is running"}), ["no network session is running"]),
])
def test_the_answer_of_extend_is_shown_in_words(answer, expect):
    status, body = answer
    out = _session(r"""
        answers = [ok(%s)];
        await networkSessionPoll();
        answers = [say(%d, %s), ok(%s)];
        await networkSessionExtend();
        console.log(JSON.stringify(live()));
    """ % (json.dumps(RUNNING), status, json.dumps(body), json.dumps(RUNNING)))
    text = _tags_removed(out)
    for part in expect:
        assert part in text, (part, text)
    assert ("net-session-note-error" in out) == (status != 200)


@needs_node
def test_a_failed_stop_says_what_went_wrong_and_the_buttons_come_back():
    out = _session(r"""
        answers = [ok(%s)];
        await networkSessionPoll();
        answers = [say(500, { error: 'the session could not be stopped cleanly (OSError)' }), ok(%s)];
        await networkSessionStopSession();
        console.log(JSON.stringify({ live: live(), ctl: ctl(), busy: networkSessionState.busy }));
    """ % (json.dumps(RUNNING), json.dumps(RUNNING)))
    assert "could not be stopped cleanly" in out["live"] and out["busy"] is False
    assert "STOP" in out["ctl"] and "disabled" not in out["ctl"]


@needs_node
def test_a_stop_that_stored_no_report_or_left_a_step_undone_says_so():
    out = _session(r"""
        answers = [ok(%s)];
        await networkSessionPoll();
        answers = [ok({ report_id: 'R-2', stored: false, incomplete: ['the capture file failed: disk full'],
                        failed: [{ step: 'ca', error: 'access denied' }], cleanup: {} }), ok(%s)];
        await networkSessionStopSession();
        console.log(JSON.stringify(live()));
    """ % (json.dumps(RUNNING), json.dumps(IDLE)))
    text = _tags_removed(out)
    assert "could not be stored" in text and "ca" in text and "access denied" in text
    assert "the capture file failed: disk full" in text
    assert "networkOpenReport" not in out, "a report that was not stored cannot be opened"


@needs_node
def test_without_a_session_the_panel_says_so_and_does_not_poll():
    out = _session(r"""
        answers = [ok(%s)];
        await networkSessionPoll();
        // every timer ever set, but the read's own timeout (cleared when the answer came): no poll is scheduled
        console.log(JSON.stringify({ live: live(), ctl: ctl(), calls: calls.length,
                                     timers: timers.filter(t => t.ms !== NETWORK_SESSION_READ_MS).length,
                                     reads: timers.filter(t => t.ms === NETWORK_SESSION_READ_MS && t.live).length }));
    """ % json.dumps(IDLE))
    assert "No network session is running" in _tags_removed(out["live"])
    assert out["ctl"] == "" and out["timers"] == 0 and out["calls"] == 1 and out["reads"] == 0
    assert "STOP" not in out["live"] and "EXTEND" not in out["live"]


@needs_node
def test_the_idle_panel_names_the_last_session_and_a_failed_start():
    state = dict(IDLE, last={"id": "s9", "report_id": "R-9", "reason": "quiet", "failed": []},
                 last_start_error="CA install refused")
    text = _tags_removed(_session(r"""console.log(JSON.stringify(renderNetworkSession(%s)));""" % json.dumps(state)))
    assert "quiet" in text and "R-9" in text and "CA install refused" in text and "start failed" in text.lower()


@needs_node
def test_it_polls_every_two_seconds_while_a_session_runs():
    out = _session(r"""
        answers = [ok(%s)];
        await networkSessionPoll();
        const afterFirst = pending().map(t => t.ms);
        await fire(); await fire();
        console.log(JSON.stringify({ afterFirst, calls: calls.length, left: pending().map(t => t.ms) }));
    """ % json.dumps(RUNNING))
    assert out == {"afterFirst": [2000], "calls": 3, "left": [2000]}


@needs_node
def test_a_session_that_ends_by_itself_stops_the_polling_and_is_said_so():
    ended = dict(IDLE, last={"id": "s1", "report_id": "R-5", "reason": "quiet", "failed": []})
    out = _session(r"""
        answers = [ok(%s), ok(%s)];
        await networkSessionPoll();
        await fire();
        console.log(JSON.stringify({ pending: pending().length, live: live(), ctl: ctl(), extra }));
    """ % (json.dumps(RUNNING), json.dumps(ended)))
    assert out["pending"] == 0, "the reaper ended it: the next answer is idle, so nothing is scheduled"
    text = _tags_removed(out["live"])
    assert "quiet" in text and "R-5" in text and "ended" in text.lower()
    assert out["ctl"] == "" and out["extra"] == ["reports"], "the report the session stored is listed"


@needs_node
def test_polls_never_overlap():
    out = _session(r"""
        answers = [ok(%s)];
        let release; gate = new Promise(r => { release = r; });
        const one = networkSessionPoll(), two = networkSessionPoll(), three = networkSessionKick();
        const during = calls.length;
        release(); await Promise.all([one, two, three]);
        console.log(JSON.stringify({ during, after: calls.length, timers: pending().length }));
    """ % json.dumps(RUNNING))
    assert out == {"during": 1, "after": 2, "timers": 1}, "the kick is run after the ask on its way, never beside it"


@needs_node
def test_leaving_the_tab_stops_the_polling_and_coming_back_polls_at_once():
    out = _session(r"""
        answers = [ok(%s)];
        await networkSessionPoll();
        networkSessionPause();
        const stopped = pending().length;
        state.activeTab = 'submit';
        await networkSessionPoll();                 // an answer that was on its way when the tab was left
        const afterLate = pending().length;
        state.activeTab = 'network';
        await networkSessionShown();
        console.log(JSON.stringify({ stopped, afterLate, shown: calls.length, again: pending().length }));
    """ % json.dumps(RUNNING))
    assert out == {"stopped": 0, "afterLate": 0, "shown": 3, "again": 1}


@needs_node
def test_a_session_started_from_the_submit_tab_is_picked_up_without_a_reload():
    """The submission's own answer calls the kick: one poll, then the 2 s polling if the tab is on screen.
    A session that nobody looked at yet is also found by the poll the tab runs when it is shown."""
    out = _session(r"""
        state.activeTab = 'submit';
        answers = [ok(%s)];
        await networkSessionKick();
        const offscreen = { calls: calls.length, timers: pending().length, live: live() };
        state.activeTab = 'network';
        await networkSessionShown();
        console.log(JSON.stringify({ offscreen, calls: calls.length, timers: pending().length }));
    """ % json.dumps(RUNNING))
    assert out["offscreen"]["calls"] == 1 and out["offscreen"]["timers"] == 0 and "4:32" in out["offscreen"]["live"]
    assert out["calls"] == 2 and out["timers"] == 1


def test_the_submission_kicks_the_session_panel_and_the_tab_shows_and_hides_it():
    assert "networkSessionKick()" in _function_source("submitSample")
    src = _function_source("switchTab")
    assert "networkSessionShown()" in src and "networkSessionPause()" in src
    assert src.index("networkSessionPause()") < src.index("state.activeTab = tabName"), "the old tab is still known"


@needs_node
def test_a_failed_poll_is_said_and_a_running_session_is_polled_again():
    out = _session(r"""
        answers = [ok(%s), { reject: 'connection refused' }];
        await networkSessionPoll();
        await fire();
        const failing = { live: live(), timers: pending().length };
        answers = [ok(%s)];
        await fire();
        console.log(JSON.stringify({ failing, healed: live() }));
    """ % (json.dumps(RUNNING), json.dumps(RUNNING)))
    assert "connection refused" in out["failing"]["live"] and out["failing"]["timers"] == 1
    assert "4:32" in out["healed"] and "connection refused" not in out["healed"]


@needs_node
def test_a_missing_dependency_is_said_with_its_text_and_not_polled():
    text = "the network session needs packages: pip install -r webui/requirements.txt and restart the web UI"
    out = _session(r"""
        answers = [say(503, { error: %s })];
        await networkSessionPoll();
        console.log(JSON.stringify({ live: live(), timers: pending().length }));
    """ % json.dumps(text))
    assert text in out["live"] and out["timers"] == 0


@needs_node
def test_the_buttons_are_not_redrawn_by_a_poll_so_an_open_choice_survives():
    out = _session(r"""
        answers = [ok(%s)];
        await networkSessionPoll(); await fire(); await fire();
        console.log(JSON.stringify({ live: els['net-session-live'].writes, controls: els['net-session-controls'].writes }));
    """ % json.dumps(RUNNING))
    assert out == {"live": 3, "controls": 1}


@needs_node
def test_the_buttons_are_disabled_while_a_request_of_theirs_is_on_its_way():
    out = _session(r"""
        answers = [ok(%s)];
        await networkSessionPoll();
        let release; gate = new Promise(r => { release = r; });
        answers = [ok({ granted: 300, requested: 300, capped: false, remaining: 5, cap_remaining: 5 }), ok(%s)];
        const first = networkSessionExtend(), second = networkSessionExtend();
        const during = ctl(), n = calls.length;
        release(); await Promise.all([first, second]);
        console.log(JSON.stringify({ during, n, total: calls.length, after: ctl() }));
    """ % (json.dumps(RUNNING), json.dumps(RUNNING)))
    assert out["during"].count("disabled") == 3, "EXTEND, STOP and the choice"
    assert out["n"] == 2 and out["total"] == 3, "the first poll, the extension; the second click sent nothing; then the poll after the extension"
    assert "disabled" not in out["after"]


def test_the_session_panel_has_its_places_in_the_tab_before_the_import_bar():
    block = _tab_block("network")
    assert block.index('id="net-session-live"') < block.index('id="net-session-controls"') < block.index('class="net-bar"')
    assert re.search(r'id="net-session"[^>]*aria-label="[^"]+"', block)


def test_the_session_panel_draws_in_theme_variables_only():
    names = re.findall(r"^(?:async )?function (networkSession\w+|renderNetworkSession)\(", SOURCE, re.M)
    assert len(names) >= 12
    src = "\n".join(_function_source(n) for n in names) + "\n".join(_const(c) for c in SESSION_CONSTS)
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b|rgba?\(|hsl\(", src)
    assert 'style="' not in src


def test_every_helper_of_the_session_panel_is_listed_for_the_node_tests():
    defined = set(re.findall(r"^(?:async )?function (\w+)\(", SOURCE, re.M))
    # the two the node page replaces with its own: the list of the reports and the tab's opening of one
    stubbed = {"networkRefreshReports", "networkOpenReport"}
    seen, todo = set(), ["renderNetworkSession", "networkSessionPoll", "networkSessionExtend",
                         "networkSessionStopSession", "networkSessionPause", "networkSessionShown", "networkSessionKick"]
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        seen.add(name)
        if name in stubbed:
            continue
        body = re.sub(r'\bon[a-z]+="[A-Za-z_]\w*\(', 'onX="(', _function_source(name))
        todo += [c for c in re.findall(r"\b([A-Za-z_]\w*)\(", body) if c in defined and c != name]
    assert seen - stubbed <= set(SESSION_FNS), sorted(seen - stubbed - set(SESSION_FNS))


def test_the_imap_and_pop3_rows_raised_the_asset_version():
    """Task 18 changed app.js (the connection types and the summary of an imap or pop3 event)."""
    with open(INDEX_HTML, encoding="utf-8") as fh:
        html = fh.read()
    assert 'app.js?v=169"' not in html, "app.js changed, its version did not"


# --- the recovery at the start of the web UI (Task 19 fix, Ruling 176) ------------------------------------------------

RECOVERING = dict(IDLE, phase="recovering", busy=True, message=None,
                  recovery={"ran": False, "at": None, "taken_back": [], "failed": []})


@needs_node
def test_the_recovery_is_shown_as_what_it_is_and_not_as_a_session_card():
    html = _session(r"""console.log(JSON.stringify(renderNetworkSession(%s)));""" % json.dumps(RECOVERING))
    text = _tags_removed(html)
    assert "taking back what a killed session left" in text.lower()
    assert "REMAINING" not in text and "EXTENSIONS" not in text and "STOP" not in text
    assert not re.search(r"undefined|NaN|null", text)


@needs_node
def test_what_the_recovery_could_not_take_back_is_shown_in_the_idle_view_as_text():
    idle = dict(IDLE, recovery={"ran": True, "at": 5.0, "taken_back": [{"step": "rule", "what": "rule removed"}],
                                "failed": [{"step": "adapter", "error": "the note cannot be read"},
                                           {"step": HOSTILE, "error": HOSTILE}]})
    html = _session(r"""console.log(JSON.stringify(renderNetworkSession(%s)));""" % json.dumps(idle))
    text = _tags_removed(html)
    assert "adapter: the note cannot be read" in text
    seen = _Elements()
    seen.feed(html)
    assert "img" not in seen.tags and "&lt;img src=x onerror=alert(1)&gt;" in html
    clean = _session(r"""console.log(JSON.stringify(renderNetworkSession(%s)));""" % json.dumps(
        dict(IDLE, recovery={"ran": True, "at": 5.0, "taken_back": [], "failed": []})))
    assert "net-session-recovery" not in clean


def test_the_warning_of_a_member_left_running_raised_the_asset_version():
    """Ruling 198 changed app.js."""
    with open(INDEX_HTML, encoding="utf-8") as fh:
        html = fh.read()
    assert 'app.js?v=175"' not in html, "app.js changed, its version did not"


def test_the_sample_processes_and_the_verdict_wording_raised_the_asset_version():
    """Final review (I3, M2) changed app.js."""
    with open(INDEX_HTML, encoding="utf-8") as fh:
        html = fh.read()
    assert 'app.js?v=174"' not in html, "app.js changed, its version did not"


def test_the_recovery_view_raised_the_asset_version():
    """Task 19 fix changed app.js (the recovering phase and what the recovery could not take back)."""
    with open(INDEX_HTML, encoding="utf-8") as fh:
        html = fh.read()
    assert 'app.js?v=170"' not in html, "app.js changed, its version did not"


# --- what a session's report holds beyond the capture (Wave A: G2, G4, G5, G7) -----------------------------------------
#
# Regressions covered:
#   * report.session was never drawn: blocked attempts, gaps, passthrough names that were not forwarded, names without
#     an address of their own, ports held and bound on demand, the catch-all's profiles, the events set aside and why,
#     the clean-up, the extensions and the reasons the report is incomplete (G4)
#   * the event tables of a session's report did not say whose an event was (origin) or how its owner was found (G4)
#   * the blocked hard-coded addresses were neither indicators nor shown in the Submit panel (G2, S582)
#   * Tracing called a session's events capture-wide and not attributed, although the session knows their pids (G5)
#   * the panel of a running session named the passthrough names "let through" (G7)

SAMPLE_PID, CHILD_PID, OTHER_PID = 4242, 4300, 900


def _session_report(**over):
    events = [
        {"type": "http", "ts": 3, "dest": "c2.evil", "port": 80, "method": "POST", "path": "/gate.php", "pid": SAMPLE_PID,
         "process": "x.exe", "origin": "sample", "origin_reason": "pid 4242 is the sample's (sample)",
         "attribution": "observed", "attribution_reason": ""},
        {"type": "conn", "ts": 2, "dest": "198.18.1.1", "port": 80, "proto": "tcp", "pid": CHILD_PID,
         "process": "rundll32.exe", "origin": "sample", "origin_reason": "pid 4300 is the sample's (child)",
         "attribution": "correlated", "attribution_reason": "Sysmon EID 3 at the same four numbers"},
        {"type": "http", "ts": 4, "dest": "www.msftconnecttest.com", "port": 80, "method": "GET", "path": "/connecttest.txt",
         "pid": OTHER_PID, "process": "svchost.exe", "origin": "housekeeping",
         "origin_reason": "a housekeeping destination from svchost.exe (PID 900), outside the sample's tree",
         "attribution": "observed", "attribution_reason": ""},
        {"type": "dns", "ts": 1, "dest": "c2.evil", "query_type": "A", "answers": ["198.18.1.1"], "pid": None,
         "process": "", "origin": "sample", "origin_reason": "a lookup through the DNS Client service",
         "attribution": "none", "attribution_reason": "the DNS Client service asks for every process"},
        {"type": "tls", "ts": 5, "dest": "198.18.1.2", "port": 443, "sni": "cdn.evil", "pid": OTHER_PID,
         "process": "svchost.exe", "origin": "unattributed", "origin_reason": "svchost.exe (PID 900) is outside the sample's process tree",
         "attribution": "observed", "attribution_reason": ""},
    ]
    session = {
        "id": "s-20261128", "mode": "isolated+passthrough", "process": "x.exe", "sha256": "ab" * 32,
        "started": 1000.0, "stopped": 1095.0, "end_reason": "quiet",
        "incomplete": ["isolation lost 5 s into the session: rule missing"],
        "extensions": [{"ts": 1020.0, "reason": "first contact", "seconds": 60.0, "capped": False, "operator": False},
                       {"ts": 1050.0, "reason": "operator", "seconds": 300.0, "capped": True, "operator": True}],
        "passthrough": {"configured": ["ts.example.org", "203.0.113.50"], "declined": ["ts.example.org"],
                        "note": "A passthrough name is not forwarded in this phase: the DNS server gave it no answer",
                        "addresses": ["203.0.113.50"], "address_note": "This address was on the passthrough allowlist, but it is not forwarded in this phase"},
        "addressing": {"address": "192.168.64.4", "names": 3, "shared": "198.18.0.254",
                       "shared_names": ["late.evil"], "shared_reason": "the adapter refused another address",
                       "unaddressed": [{"name": "nowhere.evil", "reason": "nothing listens there"}]},
        "blocked": {"attempts": [
            {"dest": "203.0.113.9", "port": 4444, "pid": SAMPLE_PID, "process": "x.exe", "count": 3, "first": 1010.0,
             "last": 1030.0, "answered": False, "passthrough": False, "origin": "sample",
             "origin_reason": "pid 4242 is the sample's (sample)"},
            {"dest": "198.51.100.7", "port": 443, "pid": OTHER_PID, "process": "svchost.exe", "count": 1, "first": 1011.0,
             "last": 1011.0, "answered": False, "passthrough": False, "origin": "unattributed",
             "origin_reason": "svchost.exe (PID 900) is outside the sample's process tree"}],
            "overflow": 2, "note": "Seen through the TCP table's SYN-SENT rows.", "polls": 40, "poll_errors": 1},
        "gaps": ["IPv6 connection attempts are not seen", "UDP is seen only where something listens"],
        "isolation": {"rule": "TDC-NET-ISOLATION", "lost": True},
        "ports": {"prebound": [80, 443], "on_demand": [4444], "failed": [], "over_cap": 0, "cap": 64,
                  "log": [{"port": 4444, "at": 1012.0, "reason": "seen in SYN_SENT", "dest": "198.18.1.1", "pid": SAMPLE_PID,
                           "bound": True, "error": ""}]},
        "catchall": [{"port": 4444, "connections": 2, "tls": 0, "bytes_in": 2048, "bytes_out": 0,
                      "framing": {"in": "length-prefixed", "out": None}, "entropy": {"in": 7.9, "out": None},
                      "encrypted_looking": {"in": True, "out": None}, "heartbeat_s": {"in": 30.0, "out": None}}],
        "uploads": {"kept": 1, "kept_bytes": 10, "duplicates": 0, "too_large": 1, "over_budget": 0, "incomplete": 0,
                    "failed": 0, "error": "", "files": [{"name": "loot.zip"}], "files_more": 0},
        "traffic": {"scored": 3, "set_aside": {"own": 0, "housekeeping": 1, "unattributed": 1},
                    "unattributed": {"without_process": 0, "outside_tree": 1, "reasons": [],
                                     "processes": [{"pid": OTHER_PID, "process": "svchost.exe", "events": 1}]},
                    "tree": {"members": [{"pid": SAMPLE_PID, "process": "x.exe", "why": "sample"},
                                         {"pid": CHILD_PID, "process": "rundll32.exe", "why": "child"}],
                             "complete": True, "note": None, "error": None},
                    "note": "3 event(s) are the sample's and scored; 2 were set aside"},
        "cleanup": {"connections_closed": 2, "capture_closed": True, "addresses_left": 0, "firewall_removed": True,
                    "adapter_restored": False, "ca_removed": True, "note_cleaned": False,
                    "failed": [{"step": "adapter", "error": "netsh refused"}]},
        "sample_processes": {"terminated": [{"pid": SAMPLE_PID, "process": "x.exe", "why": "agent"}],
                             "not_running": [{"pid": CHILD_PID, "process": "rundll32.exe", "why": "child"}],
                             "not_the_samples": [], "failed": [],
                             "spared": [{"pid": OTHER_PID, "process": "svchost.exe", "why": "injected",
                                         "reason": "a process the sample injected into, not one it started"}],
                             "note": "1 process(es) of the sample ended before the isolation was taken back, 1 no "
                                     "longer running",
                             "may_still_run": ["900 svchost.exe (injected) may still run, now with the real network: "
                                               "a process the sample injected into, not one it started"]},
    }
    iocs = [{"type": "domain", "value": "c2.evil", "count": 2, "first_ts": 1, "sources": ["http"]},
            {"type": "ip", "value": "203.0.113.9", "count": 3, "first_ts": 1010.0, "sources": ["blocked"],
             "public": False, "source": "blocked", "port": 4444, "pid": SAMPLE_PID, "process": "x.exe",
             "passthrough": False, "origin_reason": "pid 4242 is the sample's (sample)"}]
    report = _empty_report(id="r" * 32, events=events, event_summary={"http": 2, "conn": 1, "dns": 1, "tls": 1},
                           mode="isolated", filename="capture.pcap", iocs=iocs, session=session,
                           incomplete=["isolation lost 5 s into the session: rule missing", "1 rule(s) could not be decided"])
    report.update(over)
    return report


def _overview_section(overview, label):
    start = overview.index('<div class="net-section-label">%s' % label)
    rest = overview[start + 1:]
    end = rest.find('<div class="net-section-label">')
    return overview[start:start + 1 + end] if end >= 0 else overview[start:]


@needs_node
def test_the_overview_names_the_sample_processes_the_stop_ended_and_says_loudly_which_it_could_not():
    """Ruling 196: what the stop did to the sample's processes before it gave the network back."""
    block = _tags_removed(_overview_section(_pane(_render(_session_report()), "overview"), "SAMPLE PROCESSES"))
    assert "ENDED 4242 x.exe" in block and "NO LONGER RUNNING 4300 rundll32.exe" in block
    assert "SPARED 900 svchost.exe (a process the sample injected into, not one it started)" in block
    assert "1 process(es) of the sample ended" in block
    # Ruling 198: a member left running (here an injected-into host) is a warning, not a quiet line
    warning = block[block.index("STILL RUNNING?"):]
    assert "900 svchost.exe (injected) may still run, now with the real network" in warning
    report = _session_report()
    report["session"]["sample_processes"]["may_still_run"] = []
    assert "STILL RUNNING?" not in _tags_removed(_overview_section(_pane(_render(report), "overview"),
                                                                   "SAMPLE PROCESSES"))
    report = _session_report()
    report["session"]["sample_processes"].update(
        failed=[{"pid": SAMPLE_PID, "process": "x.exe", "error": "TerminateProcess failed (5)"}],
        note="1 process(es) of the sample could not be ended before the isolation was taken back (4242 x.exe): if "
             "one still runs, it now has the real network")
    block = _tags_removed(_overview_section(_pane(_render(report), "overview"), "SAMPLE PROCESSES"))
    assert "STILL RUNNING?" in block and "COULD NOT BE ENDED 4242 x.exe: TerminateProcess failed (5)" in block
    report["session"]["sample_processes"] = None
    assert "SAMPLE PROCESSES" not in _pane(_render(report), "overview")


@needs_node
def test_the_overview_of_a_session_report_draws_what_the_session_holds_beyond_the_capture():
    overview = _pane(_render(_session_report()), "overview")
    text = _tags_removed(overview)
    assert "SESSION" in text and "s-20261128" in text and "isolated+passthrough" in text and "quiet" in text
    assert "1:35" in text, "how long it ran"
    assert text.count("isolation lost 5 s into the session: rule missing") == 1, "the session's and the report's"
    assert "1 rule(s) could not be decided" in text and "ISOLATION LOST" in text
    blocked = _tags_removed(_overview_section(overview, "BLOCKED"))
    assert "203.0.113.9" in blocked and "4444" in blocked and "x.exe (PID 4242)" in blocked and "SAMPLE" in blocked
    assert "198.51.100.7" in blocked and "svchost.exe (PID 900)" in blocked and "NOT ATTRIBUTED" in blocked
    assert "SYN-SENT" in blocked and "2 more attempt(s)" in blocked and "1 of 40 read(s)" in blocked
    gaps = _tags_removed(_overview_section(overview, "WHAT THIS SESSION CANNOT SEE"))
    assert "IPv6" in gaps and "UDP" in gaps
    passthrough = _tags_removed(_overview_section(overview, "PASSTHROUGH"))
    assert "not forwarded" in passthrough and "ts.example.org" in passthrough and "203.0.113.50" in passthrough
    names = _tags_removed(_overview_section(overview, "NAMES WITHOUT"))
    assert "late.evil" in names and "198.18.0.254" in names and "the adapter refused another address" in names
    assert "nowhere.evil: nothing listens there" in names
    ports = _tags_removed(_overview_section(overview, "PORTS"))
    assert "HELD 80, 443" in ports and "BOUND ON DEMAND 4444" in ports and "seen in SYN_SENT" in ports
    profiles = _tags_removed(_overview_section(overview, "CATCH-ALL"))
    assert "length-prefixed" in profiles and "7.9" in profiles and "30 s" in profiles
    assert "Uploads kept as files: 1" in text and "1 too large" in text
    traffic = _tags_removed(_overview_section(overview, "WHOSE"))
    assert "3 the sample's, scored" in traffic and "1 housekeeping, set aside" in traffic
    assert "1 not attributed, set aside" in traffic and "svchost.exe (PID 900): 1 event(s)" in traffic
    assert "rundll32.exe (PID 4300) child" in traffic
    extensions = _tags_removed(_overview_section(overview, "EXTENSIONS"))
    assert "first contact" in extensions and "(operator)" in extensions and "(capped)" in extensions
    cleanup = _tags_removed(_overview_section(overview, "CLEAN-UP"))
    assert "ADAPTER RESTORED NO" in cleanup and "FIREWALL RULE REMOVED yes" in cleanup
    assert "NOT TAKEN BACK" in cleanup and "adapter: netsh refused" in cleanup
    assert not re.search(r"undefined|NaN|\[object", text)
    assert "0 tdc" not in traffic, "a class with no event is not listed"


@needs_node
def test_an_incomplete_session_is_could_not_decide_and_never_nothing_found():
    for render in (lambda r: _pane(_render(r), "overview"), lambda r: _panel({"network": r})):
        html = render(_session_report())
        assert "COULD NOT DECIDE" in html and "NOTHING FOUND" not in html
        assert "The session is incomplete for 1 reason(s)" in html
        report = _session_report()
        report["session"]["incomplete"] = []
        assert "NOTHING FOUND" in render(report) and "The session is incomplete" not in render(report)


@needs_node
def test_an_imported_capture_has_no_session_block_and_no_origin_columns():
    html = _render(_empty_report(events=[{"type": "http", "ts": 1, "dest": "a.example", "method": "GET", "path": "/",
                                          "origin": "sample"}], event_summary={"http": 1}))
    assert "SESSION" not in _tags_removed(_pane(html, "overview"))
    for pane in ("http", "connections", "dns", "tls"):
        assert "Origin" not in _pane(html, pane) and "Owner found by" not in _pane(html, pane), pane


@needs_node
def test_a_session_reports_event_tables_say_whose_each_event_is_and_how_its_owner_was_found():
    html = _render(_session_report())
    http = _pane(html, "http")
    assert "<th>Origin</th><th>Owner found by</th>" in http
    rows = http.split("<tr")[2:]
    assert len(rows) == 2
    c2 = next(r for r in rows if "c2.evil" in r)
    ncsi = next(r for r in rows if "msftconnecttest" in r)
    assert "SAMPLE" in c2 and 'title="pid 4242 is the sample&#39;s (sample)"' in c2 and "observed" in c2
    assert "HOUSEKEEPING" in ncsi and "outside the sample&#39;s tree" in ncsi
    conn = _pane(html, "connections")
    assert "correlated" in conn and 'title="Sysmon EID 3 at the same four numbers"' in conn
    dns = _pane(html, "dns")
    assert "SAMPLE" in dns and "the DNS Client service asks for every process" in dns
    tls = _pane(html, "tls")
    assert "NOT ATTRIBUTED" in tls and "svchost.exe" in tls and "<th>Process</th>" in tls
    unclassified = _render(_session_report(events=[{"type": "dns", "ts": 1, "dest": "a.example"}]))
    assert "NOT CLASSIFIED" in _pane(unclassified, "dns") and "so it was scored" in _pane(unclassified, "dns")


@needs_node
def test_a_blocked_address_is_an_indicator_that_says_so_and_the_submit_panel_lists_it_as_not_answered():
    html = _render(_session_report())
    iocs = _tags_removed(_pane(html, "iocs"))
    assert "203.0.113.9" in iocs and "blocked" in iocs and "port 4444, x.exe (PID 4242)" in iocs
    assert "hard-coded address the isolation blocked" in iocs
    report = _session_report()
    report["iocs"][1]["passthrough"] = True
    panel = _panel({"network": report})
    blocked = _tags_removed(panel[panel.index("NOT ANSWERED"):])
    assert "NOT ANSWERED: HARD-CODED ADDRESSES (1)" in blocked
    assert "203.0.113.9" in blocked and "4444" in blocked and "x.exe (PID 4242)" in blocked and "PASSTHROUGH" in blocked
    assert "1 attempt(s) of other processes were blocked too" in blocked
    assert "on the passthrough allowlist, not forwarded" in _tags_removed(_pane(_render(report), "iocs"))


@needs_node
def test_the_submit_panel_of_a_session_without_a_blocked_attempt_says_none_seen_with_why():
    report = _session_report(iocs=[])
    report["session"]["blocked"] = {"attempts": [], "overflow": 0, "polls": 3, "poll_errors": 0,
                                    "note": "none seen. The source is the TCP table's SYN-SENT rows."}
    text = _tags_removed(_panel({"network": report}))
    assert "NOT ANSWERED: HARD-CODED ADDRESSES (0)" in text and "none seen. The source is" in text
    assert "NOT ANSWERED" not in _panel({"network": _empty_report(observed=True)}), "an import has no session"


@needs_node
def test_every_value_of_a_session_report_is_drawn_as_text():
    evil = HOSTILE
    report = _session_report()
    for e in report["events"]:
        e.update(origin=evil, origin_reason=evil, attribution=evil, attribution_reason=evil, process=evil)
    s = report["session"]
    s.update(id=evil, mode=evil, process=evil, end_reason=evil, incomplete=[evil], gaps=[evil],
             extensions=[{"ts": 1, "reason": evil, "seconds": evil, "operator": True, "capped": True}])
    s["passthrough"].update(configured=[evil], declined=[evil], note=evil, address_note=evil)
    s["addressing"].update(shared=evil, shared_names=[evil], shared_reason=evil, unaddressed=[{"name": evil, "reason": evil}])
    for a in s["blocked"]["attempts"]:
        a.update(dest=evil, port=evil, process=evil, origin=evil, origin_reason=evil, note=evil, passthrough=True)
    s["blocked"].update(note=evil, overflow=evil, poll_errors=evil, polls=evil)
    s["isolation"]["rule"] = evil
    s["ports"].update(prebound=[evil], on_demand=[evil], failed=[evil], over_cap=1, cap=evil,
                      log=[{"port": evil, "at": 1, "reason": evil, "dest": evil, "pid": evil, "bound": False, "error": evil}])
    s["catchall"][0].update(port=evil, framing={"in": evil}, entropy={"in": evil}, heartbeat_s={"in": evil})
    s["uploads"].update(error=evil)
    s["traffic"].update(note=evil, set_aside={evil: evil}, unattributed={
        "reasons": [{"reason": evil, "events": evil}], "processes": [{"pid": evil, "process": evil, "events": evil}]},
        tree={"members": [{"pid": evil, "process": evil, "why": evil}], "note": evil, "error": evil, "complete": False})
    s["cleanup"].update(failed=[{"step": evil, "error": evil}], addresses_left=evil)
    s["sample_processes"].update(note=evil, failed=[{"pid": evil, "process": evil, "error": evil}],
                                 spared=[{"pid": evil, "process": evil, "reason": evil}], may_still_run=[evil])
    report["iocs"][1].update(value=evil, port=evil, process=evil, pid=evil, passthrough=True)
    report["incomplete"] = [evil]
    for html in [_render(report), _panel({"network": report})]:
        seen = _Elements()
        seen.feed(html)
        assert "img" not in seen.tags and "onerror" not in seen.handlers
        assert "&lt;img src=x onerror=alert(1)&gt;" in html


SESSION_RTRACE = {"traffic": {"tree": {"members": [{"pid": SAMPLE_PID, "process": "x.exe", "why": "sample"},
                                                   {"pid": CHILD_PID, "process": "rundll32.exe", "why": "child"}]}}}


@needs_node
def test_tracing_shows_a_session_reports_events_of_the_selected_process_and_its_children_only():
    events = _session_report()["events"]
    view = {"network": events, "networkReport": {"session": SESSION_RTRACE, "filename": "capture.pcap"},
            "networkSource": "detonation", "networkPids": [str(SAMPLE_PID), str(CHILD_PID)]}
    tabs = _tabs(view)
    assert _tab_counts(tabs)["http"] == "1" and _tab_counts(tabs)["connections"] == "1"
    assert _tab_counts(tabs)["dns"] == "1" and _tab_counts(tabs)["tls"] == "0"
    assert "of this process and the processes it started" in tabs and "capture-wide" not in tabs
    http = _rows("http", view)
    assert "c2.evil" in http and "msftconnecttest" not in http
    assert "PID 4242, PID 4300" in http and "capture-wide" not in http.lower() and "SESSION" in http
    conn = _rows("connections", view)
    assert "198.18.1.1" in conn and "rundll32.exe" in conn
    dns = _rows("dns", view)
    assert "c2.evil" in dns and "the sample, no process known" in dns
    tls = _rows("tls", view)
    assert "cdn.evil" not in tls and "No TLS handshakes of this process" in tls


@needs_node
def test_tracing_shows_an_other_process_only_its_own_session_events_and_not_the_samples_lookups():
    view = {"network": _session_report()["events"], "networkReport": {"session": SESSION_RTRACE},
            "networkPids": [str(OTHER_PID)]}
    http = _rows("http", view)
    assert "msftconnecttest" in http and "c2.evil" not in http
    assert "c2.evil" not in _rows("dns", view), "the sample's pid-less lookup shown for a process outside its tree"
    assert "cdn.evil" in _rows("tls", view)


@needs_node
def test_tracing_keeps_the_capture_wide_note_for_an_imported_capture_even_with_pids_given():
    view = {"network": _session_report()["events"], "networkReport": {"filename": "run.pcap"},
            "networkPids": [str(SAMPLE_PID)]}
    http = _rows("http", view)
    assert "c2.evil" in http and "msftconnecttest" in http and "not attributed to a process" in http
    assert "capture-wide" in _tabs(view)


@needs_node
def test_the_tracing_state_gives_a_session_report_the_pids_of_the_selected_process_and_its_descendants():
    out = _run_node(STATE_FNS, r"""
        globalThis.state = { processes: { '7': { pid: 7, alerts: [], children: ['8'] }, '8': { pid: 8, children: [9] },
                                          '9': { pid: 9, children: ['7'] }, '10': { pid: 10 } },
                             rtraceSelectedPid: 7, rtraceActiveDetailTab: 'dns', detonationNetwork: DET };
        const a = rtraceState();
        state.detonationNetwork = PCAP;
        const b = rtraceState();
        console.log(JSON.stringify({ session: a.networkPids.sort(), pcap: b.networkPids === undefined }));
    """.replace("DET", json.dumps({"events": [], "session": {}})).replace("PCAP", json.dumps({"events": []})),
        _const("networkState"))
    assert out == {"session": ["7", "8", "9"], "pcap": True}


@needs_node
def test_the_tracing_rows_of_a_session_escape_every_value():
    evil = '<img src=x onerror="alert(1)">'
    events = [{"type": "http", "dest": evil, "method": evil, "path": evil, "pid": SAMPLE_PID, "process": evil,
               "origin": "sample"},
              {"type": "dns", "dest": evil, "answers": [evil], "origin": "sample"}]
    view = {"network": events, "networkReport": {"session": {"traffic": {"tree": {"members": [{"pid": SAMPLE_PID}]}}}},
            "networkPids": [evil, str(SAMPLE_PID)]}
    for kind in ("http", "dns"):
        out = _rows(kind, view)
        assert "<img" not in out and "&lt;img" in out, kind


@needs_node
def test_the_running_session_names_passthrough_names_as_not_forwarded():
    text = _tags_removed(_session(r"""console.log(JSON.stringify(renderNetworkSession(%s)));""" % json.dumps(RUNNING)))
    assert "PASSTHROUGH, NOT FORWARDED updates.example" in text and "LET THROUGH" not in text


def test_the_session_report_view_raised_the_asset_version():
    """Wave A changed app.js (the SESSION block, the origin columns, the blocked indicators, Tracing by pid)."""
    with open(INDEX_HTML, encoding="utf-8") as fh:
        html = fh.read()
    assert 'app.js?v=171"' not in html, "app.js changed, its version did not"


# --- the 202 of the start, the stop and an isolated submission (Ruling 187, V1) ------------------------------------

@needs_node
def test_a_stop_answered_202_says_it_is_stopping_and_the_idle_answer_brings_its_end():
    ended = dict(IDLE, last={"id": RUNNING["id"], "report_id": "R-7", "reason": "operator", "failed": [],
                             "stored": True, "incomplete": ["port 1337 by pid 6140 (7 address(es))"]})
    stopping = dict(RUNNING, phase="stopping", running=False, busy=True)
    out = _session(r"""
        answers = [ok(%s)];
        await networkSessionPoll();
        answers = [say(202, %s), ok(%s), ok(%s)];
        await networkSessionStopSession();
        const during = live();
        await fire();
        console.log(JSON.stringify({ during, after: live(), calls: calls.map(c => c.method), pending: pending().length,
                                     extra }));
    """ % (json.dumps(RUNNING), json.dumps(dict(stopping, session_id=RUNNING["id"])), json.dumps(stopping),
           json.dumps(ended)))
    assert "Stopping" in _tags_removed(out["during"]) and "R-7" not in out["during"]
    after = _tags_removed(out["after"])
    assert "Session stopped (operator)" in after and "R-7" in after and "port 1337" in after
    assert re.search(r"networkOpenReport\(", out["after"])
    assert out["calls"] == ["GET", "DELETE", "GET", "GET"] and out["pending"] == 0
    assert out["extra"] == ["reports"], "the stored report is listed"


@needs_node
def test_a_stop_that_fails_outright_on_the_web_ui_is_said_once_the_session_is_idle():
    failed = dict(IDLE, last=None, last_stop_error="KeyError: 'boom'")
    out = _session(r"""
        answers = [ok(%s)];
        await networkSessionPoll();
        answers = [say(202, { phase: 'stopping', session_id: %s }), ok(%s)];
        await networkSessionStopSession();
        console.log(JSON.stringify(live()));
    """ % (json.dumps(RUNNING), json.dumps(RUNNING["id"]), json.dumps(failed)))
    assert "could not be stopped cleanly" in out and "boom" in out and "net-session-note-error" in out


@needs_node
def test_the_blocked_attempts_say_which_source_saw_each():
    html = _run_node(REPORT_FNS, r"""
        console.log(JSON.stringify(networkSessionBlockedHtml({ note: 'n', attempts: [
            { dest: '203.0.113.7', port: 443, pid: 7, process: 'x.exe', count: 2, first: 1, sources: ['wfp-audit'], protocol: 'tcp' },
            { dest: '8.8.8.8', port: 53, pid: 7, process: 'x.exe', count: 1, first: 1, sources: ['syn-sent', 'wfp-audit'], protocol: 'udp' }] })));
    """, PRELUDE)
    text = _tags_removed(html)
    assert "seen by the WFP audit (5157)" in text and "seen by the SYN-SENT rows and the WFP audit (5157)" in text
    assert "protocol udp" in text and text.count("protocol") == 1


SUBMIT_FNS = ["submitSample", "submitFollow", "submitFollowHtml", "submitPassthroughNames", "networkText", "escapeHtml",
              "submitErrorText", "submitPostureRefused", "submitPostureAsk"]


def _submit_page(script, answers):
    """submitSample against a fake page: the file input, the fields, the result box, and a fetch that answers from
    `answers` in order (the last repeats); timers run at once. Prints what the script puts out."""
    head = r"""
        const els = {
            'file-input': { files: [{ name: 'a.exe' }] }, 'submit-target': { value: 'agent' },
            'submit-netmode': { value: 'isolated' }, 'submit-passthrough': { value: '' },
            'submit-btn': { disabled: false, textContent: 'Detonate' },
            'submit-result': { className: '', innerHTML: '', textContent: '' } };
        globalThis.document = { getElementById: id => els[id] };
        globalThis.FormData = class { constructor() { this.parts = []; } append(k, v) { this.parts.push([k, v]); } };
        globalThis.LoadingSpinner = { start() {}, stop() {} };
        const seen = { rendered: null, kicks: 0, refreshed: 0, html: [] };
        function renderDetonationResults(data, container) { seen.rendered = data; container.innerHTML = 'RESULTS'; }
        function networkSessionKick() { seen.kicks++; }
        function refreshSubmissions() { seen.refreshed++; }
        const calls = [];
        let answers = ANSWERS;
        globalThis.fetch = async (url, opts) => {
            calls.push([(opts && opts.method) || 'GET', url]);
            const a = answers.length > 1 ? answers.shift() : answers[0];
            if (a.reject) throw new Error(a.reject);
            return { ok: a.status < 400, status: a.status, json: async () => a.body };
        };
        globalThis.setTimeout = (fn, ms) => { seen.html.push(els['submit-result'].innerHTML); fn(); return 0; };
    """.replace("ANSWERS", json.dumps(answers))
    return _run_node(SUBMIT_FNS, head + "(async () => {\n" + script + "\n})().catch(e => { console.error(e.stack); process.exit(1); });",
                     "const SUBMIT_FOLLOW_MS = 2000; const SUBMIT_FOLLOW_MAX_MS = 1200000; const SUBMIT_READ_MS = 10000; let _submitInFlight = false;")


ACCEPTED = {"submission": {"id": "S1", "phase": "pending"}, "network_session": {"id": "N1", "mode": "isolated"},
            "file_info": {"name": "a.exe", "sha256": "ab" * 32, "size": 9}}


@needs_node
def test_an_isolated_submission_answered_202_follows_the_status_until_done_and_renders_its_results():
    results = {"network_session": {"id": "N1", "mode": "isolated"}, "agent": {"status": 200},
               "file_info": {"name": "a.exe", "agent_pid": 4812}}
    answers = [{"status": 202, "body": ACCEPTED},
               {"status": 200, "body": dict(IDLE, phase="starting", submission={"id": "S1", "phase": "pending"})},
               {"reject": "Failed to fetch"},                      # the adapter is being switched
               {"status": 200, "body": dict(RUNNING, submission={"id": "S1", "phase": "done", "results": results})}]
    out = _submit_page(r"""
        await submitSample();
        console.log(JSON.stringify({ seen, calls, cls: els['submit-result'].className, btn: els['submit-btn'] }));
    """, answers)
    assert out["calls"] == [["POST", "/api/submit"], ["GET", "/api/network/session"], ["GET", "/api/network/session"],
                            ["GET", "/api/network/session"]]
    assert out["seen"]["rendered"] == results and "success" in out["cls"]
    following = " ".join(out["seen"]["html"])
    assert "network session is starting" in following.lower() and "could not be read" in following
    assert out["seen"]["kicks"] >= 1 and out["btn"]["disabled"] is False


@needs_node
def test_an_isolated_submission_that_failed_in_the_background_shows_its_error():
    failed = {"id": "S1", "phase": "failed", "error": "the network session could not be started: CA refused",
              "results": {"error": "the network session could not be started: CA refused"}}
    out = _submit_page(r"""
        await submitSample();
        console.log(JSON.stringify({ seen, text: els['submit-result'].textContent, cls: els['submit-result'].className }));
    """, [{"status": 202, "body": ACCEPTED}, {"status": 200, "body": dict(IDLE, submission=failed)}])
    assert out["seen"]["rendered"] is None and "error" in out["cls"] and "CA refused" in out["text"]


@needs_node
def test_an_online_submission_is_rendered_from_its_own_answer_as_before():
    body = {"agent": {"status": 200}, "file_info": {"name": "a.exe", "agent_pid": 1}}
    out = _submit_page(r"""
        els['submit-netmode'].value = 'online';
        await submitSample();
        console.log(JSON.stringify({ seen, calls }));
    """, [{"status": 200, "body": body}])
    assert out["calls"] == [["POST", "/api/submit"]] and out["seen"]["rendered"] == body


def test_the_202_handling_raised_the_asset_version():
    """Wave V (Ruling 187, Ruling 188) changed app.js: the Submit tab follows a 202, the panel's STOP too."""
    with open(INDEX_HTML, encoding="utf-8") as fh:
        html = fh.read()
    assert 'app.js?v=172"' not in html, "app.js changed, its version did not"


# --- fix round 1: a read that hangs during the switch is given up and read again (Important 1, Minor 3) ---------

@needs_node
def test_a_status_read_that_hangs_is_given_up_after_its_timeout_and_the_panel_polls_again():
    """V1: a request open while the adapter is switched never gets an answer. The panel's GET gives up after
    NETWORK_SESSION_READ_MS (an abort is a failed read), so inFlight is released and the next poll is scheduled."""
    out = _session(r"""
        answers = [ok(%s)];
        await networkSessionPoll();
        const hang = (url, opts) => new Promise((resolve, reject) => {
            calls.push({ url, method: (opts && opts.method) || 'GET' });
            opts.signal.addEventListener('abort', () => reject(Object.assign(new Error('aborted'), { name: 'AbortError' })));
        });
        globalThis.fetch = hang;
        const poll = fire();                                  // the scheduled poll: it hangs
        await Promise.resolve();
        const readTimer = pending().find(t => t.ms === NETWORK_SESSION_READ_MS);
        const stuck = networkSessionState.inFlight;
        readTimer.live = false; readTimer.fn();               // the timeout
        await poll;
        console.log(JSON.stringify({ stuck, inFlight: networkSessionState.inFlight, live: live(),
                                     next: pending().map(t => t.ms), timeout: !!readTimer }));
    """ % json.dumps(RUNNING))
    assert out["timeout"] and out["stuck"] is True and out["inFlight"] is False
    assert "did not answer" in out["live"] and "4:32" in out["live"], "the last status stays, the failure is said"
    assert out["next"] == [2000], "a running session is polled again"


SUBMIT_FNS.append("networkFetchTimed")


@needs_node
def test_a_submission_follow_whose_read_hangs_gives_it_up_and_reads_again():
    results = {"agent": {"status": 200}, "file_info": {"name": "a.exe"}}
    out = _submit_page(r"""
        let n = 0;
        const answered = globalThis.fetch;
        globalThis.fetch = (url, opts) => {
            n++;
            if (n === 2) return new Promise((resolve, reject) => {     // the first status read hangs
                calls.push(['GET', url, 'hung']);
                opts.signal.addEventListener('abort', () => reject(Object.assign(new Error('aborted'), { name: 'AbortError' })));
            });
            return answered(url, opts);
        };
        globalThis.setTimeout = (fn, ms) => { seen.html.push(els['submit-result'].innerHTML); if (ms === SUBMIT_FOLLOW_MS) fn(); else Promise.resolve().then(fn); return 0; };
        await submitSample();
        console.log(JSON.stringify({ seen, calls }));
    """, [{"status": 202, "body": ACCEPTED},
          {"status": 200, "body": dict(RUNNING, submission={"id": "S1", "phase": "done", "results": results})}])
    assert ["GET", "/api/network/session", "hung"] in out["calls"]
    assert out["seen"]["rendered"] == results
    assert "did not answer" in " ".join(out["seen"]["html"])


@needs_node
def test_a_submission_the_status_no_longer_knows_ends_the_follow_with_the_restart_named():
    out = _submit_page(r"""
        await submitSample();
        console.log(JSON.stringify({ seen, text: els['submit-result'].textContent, calls: calls.length }));
    """, [{"status": 202, "body": ACCEPTED}, {"status": 200, "body": dict(IDLE, submission=None)}])
    assert out["seen"]["rendered"] is None and "web UI restarted" in out["text"] and "history" in out["text"]
    assert out["calls"] == 2


def test_a_failure_before_the_background_work_started_gives_the_claim_back(client, submit_world, tdc, monkeypatch):
    """Minor 1: the claim was taken, then the thread could not be started: the runner must not stay starting."""
    def no_thread(work):
        raise RuntimeError("can't start new thread")

    real = tdc._net_background
    monkeypatch.setattr(tdc, "_net_background", no_thread)
    r = client.post("/api/network/session", json={"mode": "isolated"})
    assert r.status_code == 500 and "can't start new thread" in r.get_json()["error"]
    assert submit_world.machine.status()["phase"] == "idle"
    r = _submit(client, netmode="isolated")
    assert r.status_code == 500 and submit_world.machine.status()["phase"] == "idle"
    assert client.get("/api/network/session").get_json()["submission"] is None
    assert submit_world.agent_calls == []
    monkeypatch.setattr(tdc, "_net_background", real)
    _session_started(client)
    monkeypatch.setattr(tdc, "_net_background", no_thread)
    r = client.delete("/api/network/session")
    assert r.status_code == 500 and submit_world.machine.status()["phase"] == "running"


def test_a_submission_whose_background_work_dies_is_marked_failed(client, submit_world, tdc, monkeypatch):
    """Minor 2: whatever ends the thread, the submission does not stay pending for good."""
    real = tdc._submit_finish

    def broken(submission_id, phase, *a, **kw):
        if phase == "done":
            raise RuntimeError("the history file is locked")
        return real(submission_id, phase, *a, **kw)

    monkeypatch.setattr(tdc, "_submit_finish", broken)
    r, submission = _submitted(client, netmode="isolated")
    assert submission["phase"] == "failed" and "ended without a result" in submission["error"]
    assert "the history file is locked" in submission["error"]


def test_an_online_submission_during_the_recovery_is_told_to_wait_for_it_and_not_to_stop_it(client, submit_world):
    submit_world.machine.claim_recovery()
    try:
        error = _submit(client, netmode="online").get_json()["error"]
    finally:
        submit_world.machine.recover_claimed()
    assert "wait until the recovery has ended" in error.lower() and "Network tab" not in error


def test_the_read_timeouts_raised_the_asset_version():
    """Wave V fix round 1 changed app.js (the reads give up, a restarted web UI ends the follow)."""
    with open(INDEX_HTML, encoding="utf-8") as fh:
        html = fh.read()
    assert 'app.js?v=173"' not in html, "app.js changed, its version did not"


def test_the_merge_with_main_raised_the_versions_of_the_assets_both_sides_changed():
    """main and this branch both changed style.css and app.js; the merge's versions are above both sides'."""
    with open(INDEX_HTML, encoding="utf-8") as fh:
        html = fh.read()
    for old in ('style.css?v=100"', 'style.css?v=101"', 'app.js?v=170"', 'app.js?v=176"'):
        assert old not in html, "%s is the version of one side of the merge" % old


# --- a session refused under the FIREWALL tab's ISOLATED or CUT (Ruling 205) -------------------------------------

@needs_node
def test_the_submit_tab_shows_the_reason_of_a_refusal_as_text():
    got = _run_node(["submitErrorText"], r"""
        console.log(JSON.stringify([
            submitErrorText({error: 'the FIREWALL tab holds ISOLATED <img src=x onerror=alert(1)>: switch it off first'}),
            submitErrorText({detail: 1}), submitErrorText(null), submitErrorText({error: 5})]));""")
    assert got[0] == "Error: the FIREWALL tab holds ISOLATED <img src=x onerror=alert(1)>: switch it off first"
    assert got[1] == 'Error: {"detail":1}' and got[2] == "Error: null" and got[3] == 'Error: {"error":5}'


def test_the_submit_tab_puts_the_reason_in_as_text_never_as_html():
    src = _function_source("submitSample")
    assert ": submitErrorText(data);" in src and "result.textContent = netmode === 'online'" in src
    assert "innerHTML = submitErrorText" not in src and "innerHTML = `Error" not in src


def test_the_firewall_tab_shows_the_reason_of_a_refused_press():
    src = _function_source("fwToggleIsolated")
    # showToast escapes its detail (escapeHtml), and the 409's error is what fwPost hands on as r.error
    assert re.search(r"if \(!r\.ok\) \{\s*showToast\('error', [^;]*, r\.error\);", src)
    assert "${escapeHtml(detail)}" in _function_source("showToast")


def test_the_refusal_under_isolated_raised_the_asset_version():
    """Ruling 205 changed app.js (the Submit tab shows the reason of a refused submission)."""
    with open(INDEX_HTML, encoding="utf-8") as fh:
        html = fh.read()
    assert 'app.js?v=177"' not in html, "app.js changed, its version did not"


@needs_node
def test_an_isolated_submission_refused_under_isolated_shows_the_reason():
    reason = "the FIREWALL tab holds ISOLATED (<b>x</b>): a network session does not start under it. Switch it off first"
    out = _submit_page(r"""
        await submitSample();
        console.log(JSON.stringify({ seen, text: els['submit-result'].textContent, html: els['submit-result'].innerHTML,
                                     cls: els['submit-result'].className }));
    """, [{"status": 409, "body": {"error": reason, "firewall": "isolated"}}])
    assert out["text"] == "Error: " + reason and "error" in out["cls"] and out["seen"]["rendered"] is None


# --- final review addendum, Minor 1: an online submission that fails shows the raw answer, as before Phase 2 ------

@needs_node
def test_an_online_submission_that_fails_shows_the_raw_answer_as_before():
    body = {"error": "agent <b>down</b>", "detail": 1}
    out = _submit_page(r"""
        els['submit-netmode'].value = 'online';
        await submitSample();
        console.log(JSON.stringify({ seen, text: els['submit-result'].textContent, html: els['submit-result'].innerHTML,
                                     cls: els['submit-result'].className }));
    """, [{"status": 500, "body": body}])
    assert out["text"] == "Error: " + json.dumps(body, separators=(",", ":"))
    assert "error" in out["cls"] and out["seen"]["rendered"] is None and "<b>" not in out["html"]


@needs_node
def test_an_isolated_submission_that_fails_shows_the_message_as_text():
    out = _submit_page(r"""
        await submitSample();
        console.log(JSON.stringify({ seen, text: els['submit-result'].textContent, html: els['submit-result'].innerHTML,
                                     cls: els['submit-result'].className }));
    """, [{"status": 500, "body": {"error": "agent <b>down</b>", "detail": 1}}])
    assert out["text"] == "Error: agent <b>down</b>" and "<b>" not in out["html"]
    assert "error" in out["cls"] and out["seen"]["rendered"] is None


def test_the_submit_tab_keeps_the_online_error_as_it_was_and_the_message_for_isolated():
    src = _function_source("submitSample")
    assert re.search(r"result\.textContent = netmode === 'online'\s*\?\s*`Error: \$\{JSON\.stringify\(data\)\}`"
                     r"\s*:\s*submitErrorText\(data\);", src)
    assert "innerHTML = submitErrorText" not in src and "innerHTML = `Error" not in src


def test_the_online_error_fix_raised_the_asset_version():
    """Minor 1 of the final review addendum changed app.js (an online error shows the raw answer again)."""
    with open(INDEX_HTML, encoding="utf-8") as fh:
        html = fh.read()
    assert 'app.js?v=178"' not in html, "app.js changed, its version did not"


# --- what a recording of the adapter's report holds beyond the capture (report.recording) -----------------------
#
# Found by the controller's browser check of Task 6, on the VM: the OVERVIEW banner of a real recording's report
# said NOTHING FOUND over a capture in which nothing could be attributed at all, while the same report's note
# said 307 events were set aside and /api/detonation/results said CLEAN with incomplete: True. networkUndecided
# had a branch for report.session's reasons and none for report.recording's - the same hole Task 4's fix round
# closed in memory_evidence.network_incomplete, on the client this time. The conditions themselves are in
# UNDECIDED above, where the house keeps everything that must never read as "nothing found".

def _recording_report(**over):
    recording = {"id": "rec-ab12", "started": 1000.0, "stopped": 1300.0, "lead_s": 2.0, "incomplete": [],
                 "submissions": [{"id": "sub-1", "sha256": "ab" * 32, "filename": "dropper.exe",
                                  "submitted_at": 1020.0, "at": 1018.0, "until": 1300.0,
                                  "file": "C:\\dumps\\network\\rec-ab12\\submission-sub-1-abababababababab.pcap",
                                  "packets": 1045, "note": ""}],
                 "traffic": {"scored": 0, "set_aside": {"unattributed": 307}, "note": "the session's own words",
                             "unattributed": {"without_process": 307, "reasons": [], "processes": []}}}
    recording.update(over)
    return _empty_report(events=[{"type": "dns", "ts": 1, "dest": "a.example"}], event_summary={"dns": 1},
                         recording=recording)


def _window_report(**over):
    """The report of one submission's window, as ``net_record._report_of`` makes it: ``recording["submissions"]``
    narrowed to that one row and ``report["sample_sha256"]`` set to its hash, where the whole adapter's report has
    none ("only a window belongs to a sample"). ``recording["incomplete"]`` is untouched by the narrowing: it is
    every reason the whole recording has, a reason of another window of it included (``_marks``)."""
    report = _recording_report(**over)
    report["sample_sha256"] = report["recording"]["submissions"][0]["sha256"]
    return report


@needs_node
def test_the_recording_block_lists_the_reasons_the_undecided_banner_points_at():
    report = _recording_report(incomplete=["the capture file reached its size limit of 512 MB",
                                           "279 event(s) could not be attributed to any process"])
    overview = _pane(_render(report), "overview")
    assert "COULD NOT DECIDE" in overview and "NOTHING FOUND" not in overview
    assert "the RECORDING block of OVERVIEW lists" in overview
    block = overview[overview.index('>RECORDING<'):]
    items = re.findall(r"<li>(.*?)</li>", block, re.S)
    assert [i for i in items if "size limit" in i] and [i for i in items if "could not be attributed" in i]
    assert "INCOMPLETE" in block


@needs_node
def test_the_recording_block_names_the_window_of_each_submission_with_its_lead():
    overview = _pane(_render(_recording_report()), "overview")
    block = overview[overview.index('>RECORDING<'):]
    assert "dropper.exe" in block and "abababababababab" in block
    assert "00:16:58.000" in block and "00:21:40.000" in block, "the window, from its lead to its end"
    assert "submission-sub-1-abababababababab.pcap" in block and "C:\\dumps" not in block, "the name, not the path"
    assert re.search(r"<b>PACKETS</b>\s*1045", block)
    assert "up to 2 s before its submission was sent" in block, "a window is not its submission's own span"
    assert "RECORDING</b> rec-ab12" in block and "RAN</b> 5:00" in block
    # nothing proves whose list this is: one row, and no sample_sha256 to say the report is a window's
    assert "WINDOWS IN THIS REPORT (1)" in block
    assert "WINDOWS OF THIS RECORDING" not in block and "THE WINDOW OF THIS REPORT" not in block


@needs_node
def test_a_window_report_claims_no_count_and_no_list_of_the_recordings_own_windows():
    """``_report_of`` narrows ``recording["submissions"]`` to the single row of a window's report while ``id``,
    ``started``, ``stopped`` and ``incomplete`` stay the recording's (``_marks``: "the windows it names - its own,
    or all of them"; ``tests/test_net_record.py`` holds the server to exactly that). So a count of those rows put
    beside RECORDING and RAN states a number the recording did not have on every window report of a recording
    with more than one submission, and the reason of *another* window that ``incomplete`` deliberately carries
    sits above a list of one.

    The sibling named here is the state ``test_two_submissions_in_the_same_instant_do_not_read_as_one_quiet_one``
    proves: submission ``bbb``'s window held no packet, so it kept no file (``_cut_submissions``) and got no
    report at all (``_reports`` takes only submissions with a file). The block may say nothing of it beyond its
    absence from this list, because this report holds not one reading of it."""
    report = _window_report(incomplete=[
        "the window of submission bbb (00:17:00.000 to 00:17:00.000) ends before the moment that submission was "
        "sent (00:17:02.000), so none of its own traffic can be in it"])
    block = _pane(_render(report), "overview")
    block = block[block.index('>RECORDING<'):]
    assert "RECORDING</b> rec-ab12" in block and "RAN</b> 5:00" in block, "both are the recording's own"
    assert not re.search(r"<b>WINDOWS</b>", block), "a count of these rows is no reading of the recording"
    assert "WINDOWS OF THIS RECORDING" not in block, "this list is this report's one window"
    assert "THE WINDOW OF THIS REPORT" in block
    assert "no other window of it is listed here" in block
    assert "a file and a report of its own" not in block, \
        "a sibling that kept no file has no report, and this report holds no reading of it either way"
    assert "submission bbb" in block and "A reason here can be another window" in block
    assert "Every reason the recording has is here" not in block, \
        "the list is capped at 50 and two kinds of reason can never reach it (_marks)"


@needs_node
def test_a_capped_reason_list_is_not_also_called_every_reason_the_recording_has():
    """networkItemsHtml shows the first NETWORK_SESSION_LISTED = 50 and says how many more are not listed, and one
    CUT_FAILED per submission on a full disk is net_record's own named case for a list that long. The block said
    "N more are not listed" and "Every reason the recording has is here" in the same breath; it now claims no
    completeness at all, so the cap contradicts nothing."""
    report = _window_report(incomplete=["reason number %d" % n for n in range(55)])
    block = _pane(_render(report), "overview")
    block = block[block.index('>RECORDING<'):]
    assert "5 more are not listed" in block, "50 shown of 55"
    assert "Every reason the recording has is here" not in block
    assert "reason number 49" in block and "reason number 50" not in block


@needs_node
def test_the_whole_adapters_report_names_the_windows_as_the_recordings_own():
    """More than one row can only be the whole recording's list - a window report carries exactly one - so that is
    the one case where "of this recording" is proven, and there the count stays. It stays in the list's own title,
    where the SESSION block puts EXTENSIONS (n), and not beside RECORDING and RAN."""
    two = _recording_report()
    first = two["recording"]["submissions"][0]
    two["recording"]["submissions"] = [dict(first), dict(first, id="sub-2", filename="second.dll",
                                                         sha256="cd" * 32, submitted_at=1100.0, at=1098.0,
                                                         file="C:\\dumps\\network\\rec-ab12\\"
                                                              "submission-sub-2-cdcdcdcdcdcdcdcd.pcap",
                                                         packets=7)]
    block = _pane(_render(two), "overview")
    block = block[block.index('>RECORDING<'):]
    assert "WINDOWS OF THIS RECORDING (2)" in block
    assert not re.search(r"<b>WINDOWS</b>", block), "not beside RECORDING and RAN, which are the recording's"
    assert "THE WINDOW OF THIS REPORT" not in block and "WINDOWS IN THIS REPORT" not in block
    assert "second.dll" in block and "dropper.exe" in block


@needs_node
def test_the_lead_of_a_window_is_a_bound_and_the_moment_it_is_taken_from_is_on_the_row():
    """``net_record`` clamps a window's start to the recording's own (``max(state["started"], at - LEAD_S)``), so a
    sample sent inside the first ``lead_s`` of a recording has less lead than that - here 1 s of 2 - and neither
    "begins 2 s before its submission" nor "the start of a connection made just before it is in the file" is true
    of such a window. Nothing corrects it afterwards: the clamp is no reason in ``incomplete``. So the sentence
    names the bound, and every row carries SENT (UTC) beside WINDOW (UTC), as the live panel's rows do, so the
    lead a window really had is read off the two and never believed from the sentence."""
    early = _recording_report(started=1019.0)
    early["recording"]["submissions"] = [dict(early["recording"]["submissions"][0],
                                              submitted_at=1020.0, at=1019.0)]
    block = _pane(_render(early), "overview")
    block = block[block.index('>RECORDING<'):]
    assert "up to 2 s before its submission was sent" in block
    assert "Never before the recording itself" in block
    sent = re.search(r'<span class="net-record-sub-sent"><b>SENT \(UTC\)</b> ([^<]*)</span>', block)
    window = re.search(r'<span class="net-record-window"><b>WINDOW \(UTC\)</b> ([^ ]*) ', block)
    assert sent and window, block
    assert (sent.group(1), window.group(1)) == ("00:17:00.000", "00:16:59.000"), "1 s of lead here, not 2"


@needs_node
def test_a_window_the_stop_could_not_close_or_cut_is_named_as_what_it_is():
    report = _recording_report(submissions=[{"id": "sub-1", "sha256": "", "filename": "late.exe",
                                             "submitted_at": 1020.0, "at": 1018.0, "until": None, "file": None,
                                             "packets": None, "note": "the step windows of the stop failed"}])
    block = _pane(_render(report), "overview")
    block = block[block.index('>RECORDING<'):]
    assert "not timed" in block and "none of its own" in block and "not cut" in block
    assert "not yet known" not in block, "a stored report is of a recording that is over"
    assert "the step windows of the stop failed" in block


@needs_node
def test_a_report_without_a_recording_draws_no_recording_block():
    """The shared path of every network report: a plain import and a session's report read as they did."""
    plain = _pane(_render(_empty_report(events=[{"type": "dns", "ts": 1, "dest": "a.example"}],
                                        event_summary={"dns": 1})), "overview")
    assert ">RECORDING<" not in plain and "NOTHING FOUND" in plain and "COULD NOT DECIDE" not in plain
    session = _pane(_render(_session_report()), "overview")
    assert ">RECORDING<" not in session


@needs_node
def test_a_recordings_report_does_not_borrow_the_sessions_words_for_whose_the_events_were():
    """net_record._traffic_words keeps the session's sentence out of the whole adapter's report on purpose (it
    speaks of "the sample's", and that report names no sample), and report.recording.traffic carries it all the
    same. The page must not put it back: what was scored and what was set aside is report["note"], in the words
    net_record chose."""
    overview = _pane(_render(_recording_report()), "overview")
    assert "the session's own words" not in overview
    assert "WHOSE THE EVENTS WERE" not in overview


@needs_node
def test_every_value_of_a_recordings_report_is_drawn_as_text():
    """A guard and no evidence of a fix: the block was already clean here, and this round added one more server
    value to its rows (``submitted_at``) and made its title and its notes turn on two more (``sample_sha256``,
    ``lead_s``). A lead that is no number falls back to the sentence that claims no bound."""
    evil = HOSTILE
    report = _window_report(id=evil, lead_s=evil, incomplete=[evil])
    report["recording"]["submissions"] = [{"id": evil, "sha256": evil, "filename": evil, "submitted_at": evil,
                                           "at": evil, "until": evil, "file": evil, "packets": evil,
                                           "note": evil}]
    html = _render(report)
    seen = _Elements()
    seen.feed(html)
    assert "img" not in seen.tags and "onerror" not in seen.handlers
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    block = _pane(html, "overview")
    block = block[block.index('>RECORDING<'):]
    assert "How much lead a window begins with was not said" in block, "no bound is claimed from a non-number"
    assert "up to" not in block and not re.search(r"undefined|NaN", block)
