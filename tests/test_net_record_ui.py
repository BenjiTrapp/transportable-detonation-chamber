"""The red record button of the NETWORK tab: the recording of every network card in the web UI.

The routes it consumes are held to their behaviour in ``tests/test_net_record_routes.py`` and the recorder itself in
``tests/test_net_record.py``; these tests are about what the operator sees and presses. Its sibling for the fake
internet's session panel is ``tests/test_net_ui.py`` (the session's half of this tab), whose idioms this file
follows: the markup is read out of ``index.html``, the rendering runs ``app.js`` under Node against a fake page.

What they hold it to:

  * **one control, its stage in its own label**, after the pattern of ``CUT THE NETWORK`` (``#firewall-cut``):
    idle says ``RECORD THE ADAPTER``, a running recording ``RECORDING``, a stop under way ``STOPPING…``, and the
    band beside it says what it cannot do - off Windows, while the recovery of the web UI's start runs, while a
    start or a stop is on its way
  * **a reading never looks more precise than it is**: a window begins ``lead_s`` before its submission was sent
    and the lead is named; the window's end, its file and its packets are *not yet known* until the stop, and
    after the stop a window that held no packet says that in its own words - never ``0`` for an unknown and never
    "not yet known" for a real nothing
  * **the recording's files and reports are offered, and no verdict of a sample is claimed**: one row per report
    the stop made, with the file name the download route takes and the report to open
  * **nothing the server says is rendered as markup**: the folder, a sample's file name, a note, a reason, a
    report's file and an orphan's row all go through ``escapeHtml``
  * **the polling is a chain**: one ask, the next 2 s after the answer, only while the tab is on screen and a
    recording is under way; an idle answer schedules nothing, and a 503 (no pktmon here) is asked no more
  * **the help names the routes**: a row per recording route in ``#help-api`` with its method's own class, and the
    NETWORK section of the tab guide says the button exists and what files it leaves
"""

import json
import os
import re

import pytest

from test_frontend import SOURCE, _function_source, _run_node, needs_node
from test_net_ui import INDEX_HTML, STYLE_CSS, _Elements, _index_html, _tab_block, _tags_removed, _const

RECORDING = "/api/network/recording"
FILE = "/api/network/recording/file"

RECORD_FNS = [
    "networkRecordHtml", "networkRecordButtonHtml", "networkRecordBandHtml", "networkRecordPanelHtml",
    "networkRecordStage", "networkRecordMetaHtml", "networkRecordSubmissionsHtml", "networkRecordWindowHtml",
    "networkRecordSubFileHtml", "networkRecordFilesHtml", "networkRecordIncompleteHtml", "networkRecordRecorderHtml",
    "networkRecordFileName", "networkRecordFileLink", "networkRecordClock", "networkRecordBusyPhase",
    "networkRecordEnded", "networkRecordDraw", "networkRecordSchedule", "networkRecordApply",
    "networkRecordFollowStop", "networkRecordCall",
    "networkRecordPoll", "networkRecordFollow", "networkRecordPress", "networkRecordStart", "networkRecordStop",
    "networkRecordPause", "networkRecordShown", "networkSessionClock", "networkFetchTimed", "networkJson",
    "networkText", "networkTime", "escapeHtml", "jsArg", "cssToken",
]
RECORD_CONSTS = ["NETWORK_RECORD_POLL_MS", "NETWORK_RECORD_READ_MS", "NETWORK_RECORD_BUSY",
                 "NETWORK_RECORD_STOP_POLLS", "NETWORK_RECORD_NOT_YET", "networkRecordState"]
RECORD_PRELUDE = "\n".join(_const(c) for c in RECORD_CONSTS)

DIR = "C:\\dumps\\network\\rec-20261201T101500Z"
SHA_ONE, SHA_TWO = "ab" * 32, "cd" * 32
CLEANUP = {"capture_was_running": None, "capture_stopped": False, "converted": False, "etl_measured": False,
           "etl_bytes": None, "etl_limit_bytes": 512 * 1024 * 1024, "cuts": 0, "failed": []}

IDLE = {"phase": "idle", "id": None, "dir": None, "started": None, "stopped": None, "elapsed": None,
        "remaining": None, "lead_s": 2.0, "cap_s": 3600.0, "reason": None, "submissions": [], "sessions": [],
        "reports": [], "incomplete": [], "cleanup": None, "last_start_error": None, "recovery": None,
        "orphans": [], "orphans_total": 0, "message": "no recording of the adapter is running"}

# 1018.0 is 00:16:58.000 UTC and 1020.0 is 00:17:00.000: the window begins the 2 s of lead before the submission
RUNNING = {
    "phase": "running", "id": "rec-ab12", "dir": DIR, "started": 1000.0, "stopped": None, "elapsed": 125.0,
    "remaining": 3475.0, "lead_s": 2.0, "cap_s": 3600.0, "reason": None,
    "submissions": [
        {"id": "sub-1", "sha256": SHA_ONE, "filename": "dropper.exe", "submitted_at": 1020.0, "at": 1018.0,
         "until": None, "file": None, "packets": None, "note": ""},
        {"id": "sub-2", "sha256": SHA_TWO, "filename": "second.dll", "submitted_at": 1100.0, "at": 1098.0,
         "until": None, "file": None, "packets": None, "note": ""},
    ],
    "sessions": [{"id": "sess-1", "mode": "isolated", "at": 1020.0}],
    "reports": [], "incomplete": [], "cleanup": dict(CLEANUP), "last_start_error": None, "recovery": None,
    "orphans": [], "orphans_total": 0,
}
STARTING = dict(IDLE, phase="starting", id="rec-ab12", dir=None, started=1000.0, elapsed=0.0, remaining=3600.0,
                cleanup=dict(CLEANUP), message=None)
# The stop's first instant: nothing of it has run, so its phase is stopping and nothing is stamped yet
STOPPING = dict(RUNNING, phase="stopping")
RECOVERING = dict(IDLE, phase="recovering", message=None,
                  recovery={"ran": False, "at": None, "taken_back": [], "failed": []})
# A sample sent inside the first `lead_s` of a recording: net_record clamps the window's start to the recording's
# own (`max(state["started"], at - LEAD_S)`), so this one begins at 1000.0 with 1 s of lead and not 2 - the case
# the lead reading must name as a bound rather than state as a measurement
EARLY = dict(RUNNING, submissions=[{"id": "sub-0", "sha256": SHA_ONE, "filename": "early.exe",
                                    "submitted_at": 1001.0, "at": 1000.0, "until": None, "file": None,
                                    "packets": None, "note": ""}])
ADAPTER_FILE = DIR + "\\adapter.pcapng"
WINDOW_FILE = DIR + "\\submission-sub-1-abababababababab.pcap"
# The stop in the middle of its work, which is most of the phase and what the operator polls into: net_record's
# `_end` stamps `stopped` as its first step and closes the windows (`until`) as its second, while `file` and
# `packets` are only filled nine steps later by the cut - and all of it on the live state a GET deep-copies, with
# the phase pinned at stopping. So a recording can answer "stopped at, window to, no file, no packets" and none
# of the three is a nothing: they are not known yet.
STOPPING_LATE = dict(
    RUNNING, phase="stopping", stopped=1300.0, elapsed=300.0, remaining=3300.0, reason="the operator stopped it",
    submissions=[dict(RUNNING["submissions"][0], until=1098.0),
                 dict(RUNNING["submissions"][1], until=1300.0)])
STOPPED = dict(
    RUNNING, phase="idle", stopped=1300.0, elapsed=300.0, remaining=3300.0, reason="the operator stopped it",
    submissions=[
        dict(RUNNING["submissions"][0], until=1098.0, file=WINDOW_FILE, packets=41),
        dict(RUNNING["submissions"][1], until=1300.0, file=None, packets=0,
             note="the window held no packet, so no file was written"),
    ],
    reports=[{"kind": "adapter", "id": "R-adapter", "file": ADAPTER_FILE, "sample_sha256": None, "submission": None},
             {"kind": "submission", "id": "R-sub-1", "file": WINDOW_FILE, "sample_sha256": SHA_ONE,
              "submission": "sub-1"}],
    cleanup=dict(CLEANUP, capture_was_running=True, capture_stopped=True, converted=True, etl_measured=True,
                 etl_bytes=40960, cuts=1),
)

HOSTILE = '<img src=x onerror=alert(1)>'


def _record(script, fns=RECORD_FNS):
    """Runs `script` against a fake page: the three hosts of the panel (the button's slot, the band beside it and
    the panel below), a fetch that answers from `answers` and records its calls, and timers that only record -
    `fire()` runs the pending one. Prints what the script puts in `out`. The shape of `_session` in
    tests/test_net_ui.py, which drives the session panel next door."""
    head = r"""
        class El { constructor() { this.html = ''; this.writes = 0; }
            get innerHTML() { return this.html; } set innerHTML(v) { this.html = v; this.writes++; } }
        const els = { 'net-record-slot': new El(), 'net-record-band': new El(), 'net-record-panel': new El() };
        globalThis.document = { getElementById: id => els[id] || null, hidden: false };
        globalThis.state = { activeTab: 'network' };
        const calls = [], timers = [], extra = [];
        let answers = [], gate = null, gateFor = null;
        globalThis.fetch = async (url, opts) => {
            const method = (opts && opts.method) || 'GET';
            calls.push({ url, method, body: opts && opts.body });
            // taken when the call is made and not when it lands, so a gated call keeps the answer of its turn
            const a = answers.length > 1 ? answers.shift() : answers[0];
            if (gate && (!gateFor || gateFor === method)) await gate;
            if (a.reject) throw new Error(a.reject);
            return { ok: a.status < 400, status: a.status, json: async () => a.body };
        };
        globalThis.setTimeout = (fn, ms) => { const t = { fn, ms, live: true }; timers.push(t); return t; };
        globalThis.clearTimeout = t => { if (t) t.live = false; };
        const pending = () => timers.filter(t => t.live);
        const fire = async () => { const t = pending()[0]; t.live = false; await t.fn(); };
        function networkRefreshReports() { extra.push('reports'); }
        function networkOpenReport(id) { extra.push('open ' + id); }
        const button = () => els['net-record-slot'].html, band = () => els['net-record-band'].html;
        const panel = () => els['net-record-panel'].html;
        const ok = body => ({ status: 200, body }), say = (status, body) => ({ status, body });
    """
    body = head + "(async () => {\n" + script + "\n})().catch(e => { console.error(e.stack); process.exit(1); });"
    return _run_node(fns, body, RECORD_PRELUDE)


def _html(status):
    """networkRecordHtml(status) for a status the server could have answered with."""
    return _record("console.log(JSON.stringify(networkRecordHtml(%s)));" % json.dumps(status))


PART = re.compile(r'data-net-record-part="(button|band|panel)"')


def _part(html, name):
    """One of the three parts of a rendered block: the markup from its marker to the next part's."""
    marks = [(m.group(1), m.start()) for m in PART.finditer(html)]
    assert [n for n, _ in marks] == ["button", "band", "panel"], html
    at = [n for n, _ in marks].index(name)
    end = marks[at + 1][1] if at + 1 < len(marks) else len(html)
    return html[marks[at][1]:end]


def _button(html):
    m = re.search(r'<button type="button" id="net-record"[^>]*>.*?</button>', html, re.S)
    assert m, html
    return m.group(0)


def _label(html):
    m = re.search(r'<span class="btn-skull-label">([^<]*)</span>', _button(html))
    assert m, html
    return m.group(1)


def _rows(html, kind="sub"):
    return re.findall(r'<li class="net-record-%s">(.*?)</li>' % kind, html, re.S)


def _style_css():
    with open(STYLE_CSS, encoding="utf-8") as fh:
        return fh.read()


def _rule(css, selector):
    """The declarations of the first rule whose selector list names `selector`."""
    css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)       # a comment in front of a rule is no part of its selector
    for m in re.finditer(r"([^{}]+)\{([^}]*)\}", css):
        if selector in [s.strip() for s in m.group(1).split(",")]:
            return m.group(2)
    raise AssertionError("no rule for %s" % selector)


# --- the markup ---------------------------------------------------------------------------------

def test_the_record_button_is_in_the_network_tab_above_the_session():
    tab = _tab_block("network")
    assert 'id="net-record"' in tab
    assert tab.index('id="net-record"') < tab.index('id="net-session"')


def test_the_markup_has_the_slot_the_band_and_the_panel_and_a_button_nobody_can_press_yet():
    tab = _tab_block("network")
    for name in ("net-record-slot", "net-record-band", "net-record-panel"):
        assert 'id="%s"' % name in tab, name
    band = re.search(r'<p class="net-record-band" id="net-record-band"([^>]*)>', tab)
    assert band and 'aria-live="polite"' in band.group(1)
    button = _button(tab)
    assert "disabled" in button and 'aria-pressed="false"' in button
    assert 'onclick="networkRecordPress()"' in button
    assert re.search(r'title="[^"]{20,}"', button), "the title says why it cannot be pressed"
    assert _label(tab) == "RECORD THE ADAPTER"
    assert re.search(r'<section class="net-record"[^>]*aria-label="[^"]+"', tab)


def test_the_section_says_what_it_is_for():
    tab = _tab_block("network")
    section = tab[tab.index('class="net-record"'):tab.index('id="net-session"')]
    info = re.search(r'<div class="net-section-label" data-info="([^"]{40,300})">RECORDING</div>', section)
    assert info, section                        # at most 300 characters: test_theme.py holds every (i) to that
    assert "pktmon" in info.group(1)


# --- the stages ---------------------------------------------------------------------------------

@needs_node
def test_the_button_says_its_stage_and_what_was_recorded():
    """The plan's sketch as assertions: idle says RECORD THE ADAPTER and can be pressed; running says RECORDING
    and the panel counts the elapsed time and the submissions; a stop under way says STOPPING and can be pressed
    by nobody; and the recording that ended offers the file and the report of every row it left."""
    out = _record("""
        console.log(JSON.stringify({ idle: networkRecordHtml(%s), starting: networkRecordHtml(%s),
            running: networkRecordHtml(%s), stopping: networkRecordHtml(%s), stopped: networkRecordHtml(%s) }));
    """ % tuple(json.dumps(s) for s in (IDLE, STARTING, RUNNING, STOPPING, STOPPED)))

    idle = _part(out["idle"], "button")
    assert _label(idle) == "RECORD THE ADAPTER"
    assert 'aria-pressed="false"' in idle and "disabled" not in idle
    assert "No recording of the adapter is running" in _tags_removed(_part(out["idle"], "panel"))

    assert _label(_part(out["starting"], "button")) == "STARTING\u2026"
    assert "disabled" in _part(out["starting"], "button")

    running, panel = _part(out["running"], "button"), _part(out["running"], "panel")
    assert _label(running) == "RECORDING"
    assert 'aria-pressed="true"' in running and "disabled" not in running
    assert re.search(r'data-net-record="stage"[^>]*>RECORDING<', panel)
    assert re.search(r'data-net-record="elapsed"[^>]*>2:05<', panel), "125 s recorded"
    assert re.search(r'data-net-record="remaining"[^>]*>57:55<', panel), "of the hour a recording may run"
    assert re.search(r'data-net-record="submissions"[^>]*>2<', panel)
    assert "dropper.exe" in panel and "second.dll" in panel
    assert DIR in _tags_removed(panel), "the folder the recording writes to"
    assert not re.search(r"undefined|NaN|\bnull\b", _tags_removed(panel))

    stopping = _part(out["stopping"], "button")
    assert _label(stopping) == "STOPPING\u2026"
    assert "disabled" in stopping and 'aria-pressed="true"' in stopping
    assert "no recording can be started" in _tags_removed(_part(out["stopping"], "band")).lower()

    stopped = _part(out["stopped"], "panel")
    assert _label(_part(out["stopped"], "button")) == "RECORD THE ADAPTER"
    assert re.search(r'data-net-record="stage"[^>]*>STOPPED<', stopped)
    assert "the operator stopped it" in _tags_removed(stopped)
    reports = _rows(stopped, "report")
    assert len(reports) == 2
    assert [re.search(r'<span class="net-record-kind">([^<]*)<', r).group(1) for r in reports] == \
        ["ADAPTER", "SUBMISSION"]
    for row, name, report in ((reports[0], "adapter.pcapng", "R-adapter"),
                              (reports[1], "submission-sub-1-abababababababab.pcap", "R-sub-1")):
        assert ">%s</a>" % name in row, row
        assert 'href="%s?id=rec-ab12&amp;name=%s"' % (FILE, name) in row, row
        assert 'onclick="networkOpenReport(&quot;%s&quot;)"' % report in row, row
    assert "of submission sub-1" in _tags_removed(reports[1])


@needs_node
@pytest.mark.parametrize("status, says", [
    (IDLE, ["Nothing is being recorded", "records every network card"]),
    (STARTING, ["being started", "stopped once it runs"]),
    (RUNNING, ["every network card of this machine is being recorded", "One press stops it"]),
    (STOPPING, ["being stopped", "no recording can be started"]),
    (RECOVERING, ["killed web UI left", "once this is done"]),
])
def test_the_band_beside_the_button_says_what_it_can_and_cannot_do(status, says):
    band = _tags_removed(_part(_html(status), "band")).lower()
    for part in says:
        assert part.lower() in band, (part, band)


@needs_node
def test_the_recovery_is_shown_as_what_it_is_and_the_button_cannot_be_pressed():
    html = _html(RECOVERING)
    assert "disabled" in _part(html, "button")
    text = _tags_removed(_part(html, "panel")).lower()
    assert "taking back what a recording of a killed web ui left" in text
    assert "elapsed" not in text and "submissions" not in text
    assert not re.search(r"undefined|NaN|\bnull\b", text)


# --- a reading that never looks more precise than it is -----------------------------------------

@needs_node
def test_a_window_names_the_lead_it_begins_with_and_the_clock_it_is_on():
    row = _rows(_part(_html(RUNNING), "panel"))[0]
    sent = re.search(r'<span class="net-record-sub-sent"><b>SENT \(UTC\)</b> ([^<]*)</span>', row)
    window = re.search(r'<span class="net-record-window"><b>WINDOW \(UTC\)</b> ([^ ]*) ', row)
    assert sent and window, "a time that does not say its clock is a reading nobody can place"
    assert sent.group(1) == "00:17:00.000" and window.group(1) == "00:16:58.000", \
        "the window begins the 2 s of lead before the submission was sent"
    lead = re.search(r'<span class="net-record-lead" title="([^"]*)">([^<]*)</span>', row)
    assert lead, row
    assert lead.group(2) == "up to 2 s of lead"
    assert "2" in lead.group(1) and "before" in lead.group(1)


@needs_node
def test_the_lead_a_window_begins_with_is_named_as_the_bound_it_is():
    """net_record clamps a window's start to the recording's own (``max(state["started"], at - LEAD_S)``), so a
    sample sent inside the first ``lead_s`` of a recording has less lead than that - 1 s of 2 here, and none at
    all for one sent at the press. Neither "begins 2 s before its submission was sent" nor "the SYN of a
    connection that began just before it is in the file" is true of such a window, and nothing corrects it: the
    clamp is no reason in ``incomplete``. So the pill and its title name the bound, and the row's own SENT (UTC)
    beside the window is what the lead really was."""
    row = _rows(_part(_html(EARLY), "panel"))[0]
    lead = re.search(r'<span class="net-record-lead" title="([^"]*)">([^<]*)</span>', row)
    assert lead, row
    assert lead.group(2) == "up to 2 s of lead"
    assert "up to 2 s before its submission was sent" in lead.group(1)
    assert "Never before the recording itself" in lead.group(1)
    sent = re.search(r'<span class="net-record-sub-sent"><b>SENT \(UTC\)</b> ([^<]*)</span>', row)
    window = re.search(r'<span class="net-record-window"><b>WINDOW \(UTC\)</b> ([^ ]*) ', row)
    assert sent and window, row
    assert (sent.group(1), window.group(1)) == ("00:16:41.000", "00:16:40.000"), "1 s of lead here, not 2"


@needs_node
def test_what_is_only_known_at_the_stop_reads_not_yet_known():
    row = _rows(_part(_html(RUNNING), "panel"))[0]
    text = _tags_removed(row)
    assert text.count("not yet known") == 3, "the window's end, the file and the packets: %s" % text
    assert "\u2014" not in row, "an em dash here reads as none"
    assert not re.search(r"\b0 packets?\b|PACKETS</b> 0", row)


@needs_node
def test_a_stop_in_the_middle_of_its_work_claims_no_nothing():
    """Fix 1 (review Important 1): net_record stamps `stopped` and the windows' ends as the first two steps of
    the stop and cuts the files nine steps later, so for most of the stopping phase a GET answers a stopped
    moment with no file and no packets. Those two are not known yet, and the panel must say so - "none of its
    own" there is the project's named prohibition in its strongest form."""
    html = _html(STOPPING_LATE)
    button, panel = _part(html, "button"), _part(html, "panel")
    assert _label(button) == "STOPPING\u2026"
    assert re.search(r'data-net-record="stage"[^>]*>STOPPING<', panel), \
        "the pill may not read STOPPED while the button reads STOPPING"
    assert re.search(r'data-net-record="elapsed"[^>]*>5:00<', panel)
    assert re.search(r'data-net-record="remaining"[^>]*>55:00<', panel), "the recording is not over: it has time left"
    assert "STOPPED</b>" not in panel and "the operator stopped it" not in _tags_removed(panel)
    for row in _rows(panel):
        text = _tags_removed(row)
        assert "none of its own" not in text and "not cut" not in text, text
        assert text.count("not yet known") == 2, "the file and the packets: %s" % text


@needs_node
def test_a_window_the_stop_could_not_close_is_not_said_to_be_still_coming():
    """Fix 4 (review Minor 4): the step that closes the windows can fail on its own (every later step still
    runs), so a finished recording can carry a window with no end. "not yet known" would be false of it."""
    status = dict(STOPPED, submissions=[dict(STOPPED["submissions"][0], until=None,
                                             note="the step windows of the stop failed: OSError")],
                  incomplete=["the step windows of the stop failed: OSError"])
    row = _tags_removed(_rows(_part(_html(status), "panel"))[0])
    assert "not yet known" not in row, "the stop is over: nothing of this window is still to come"
    assert "not timed" in row and "the step windows of the stop failed" in row


@needs_node
def test_a_clock_that_could_not_be_read_says_so_and_never_a_dash():
    """Fix 3 (review Important 3): status() answers elapsed and remaining as null when the clock could not be
    read, and that status still names its recording - so both readings reach the panel."""
    panel = _part(_html(dict(RUNNING, elapsed=None, remaining=None, cap_s=None)), "panel")
    assert re.search(r'data-net-record="elapsed"[^>]*>not known<', panel)
    assert re.search(r'data-net-record="remaining"[^>]*>not known<', panel)
    assert "\u2014" not in panel, "an em dash reads as none, and no clock is not no time"


@needs_node
def test_after_the_stop_a_window_has_its_file_and_one_that_held_nothing_says_so():
    rows = _rows(_part(_html(STOPPED), "panel"))
    assert len(rows) == 2
    assert "not yet known" not in rows[0]
    assert ">submission-sub-1-abababababababab.pcap</a>" in rows[0]
    assert re.search(r"<b>PACKETS</b>\s*41", rows[0])
    assert "01:18.000" in rows[0] or "00:18:18.000" in rows[0], "the window's end is known now"
    empty = _tags_removed(rows[1])
    assert "not yet known" not in empty, "the stop ran: nothing here is still to come"
    assert "none of its own" in empty and "PACKETS 0" in empty
    assert "the window held no packet" in empty, "the row's own note says why there is no file"


@needs_node
def test_a_recording_that_could_not_be_cut_says_so_and_claims_no_file():
    status = dict(STOPPED, submissions=[dict(STOPPED["submissions"][0], file=None, packets=None,
                                             note="there was nothing to cut from")],
                  reports=[], incomplete=["there is no converted capture (adapter.pcapng) of this recording"])
    panel = _part(_html(status), "panel")
    row = _tags_removed(_rows(panel)[0])
    assert "not yet known" not in row and "PACKETS 0" not in row
    assert "not cut" in row and "none of its own" in row
    assert "no converted capture" in _tags_removed(panel)
    assert "net-record-report" not in panel, "no report was made: none is offered"


@needs_node
def test_the_files_and_reports_are_offered_without_a_verdict_of_the_sample():
    panel = _part(_html(STOPPED), "panel")
    say = re.search(r'<div class="net-record-say">([^<]+)</div>', panel)
    assert say and "not this sample" in say.group(1).lower(), "the panel offers the files, not a verdict"
    assert not re.search(r'class="[^"]*\bsev-|net-verdict|net-banner-clear', panel), \
        "no verdict markup of a report is drawn here"


# --- what a recording could not do --------------------------------------------------------------

@needs_node
def test_every_reason_the_recording_is_not_complete_is_listed():
    status = dict(STOPPED, incomplete=["the capture file reached its size limit of 512 MB",
                                       "the converted capture ends in the middle of a record"],
                  cleanup=dict(STOPPED["cleanup"], failed=[{"step": "convert", "error": "exit code 1"}]))
    panel = _part(_html(status), "panel")
    items = re.findall(r'<li class="net-record-incomplete">(.*?)</li>', panel, re.S)
    assert [_tags_removed(i) for i in items] == status["incomplete"]
    assert "INCOMPLETE" in panel
    assert "convert: exit code 1" in _tags_removed(panel)
    clean = _part(_html(STOPPED), "panel")
    assert "INCOMPLETE" not in clean and "net-record-incomplete" not in clean


@needs_node
def test_a_failed_start_the_recovery_and_an_orphaned_submission_are_said_in_the_idle_panel():
    status = dict(IDLE, last_start_error="pktmon start failed: exit code 5",
                  recovery={"ran": True, "at": 5.0, "taken_back": [], "failed": [
                      {"step": "capture", "error": "access denied"}]},
                  orphans=[{"id": "sub-9", "sha256": SHA_ONE, "filename": "late.exe", "submitted_at": 1299.0,
                            "recording": "rec-ab12", "dir": DIR,
                            "reason": "submission sub-9 came in while recording rec-ab12 ran and reached this "
                                      "recorder only after that recording had stopped"}],
                  orphans_total=3)
    text = _tags_removed(_part(_html(status), "panel"))
    assert "pktmon start failed: exit code 5" in text
    assert "capture: access denied" in text
    assert "late.exe" in text and "only after that recording had stopped" in text
    assert "3 in all" in text, "the newest are named, and how many there have been"


# --- escaping ------------------------------------------------------------------------------------

@needs_node
def test_every_value_of_the_server_renders_as_text_never_as_markup():
    running = dict(RUNNING, id=HOSTILE, dir=HOSTILE, reason=HOSTILE,
                   submissions=[dict(RUNNING["submissions"][0], id=HOSTILE, filename=HOSTILE, sha256=HOSTILE,
                                     note=HOSTILE)],
                   sessions=[{"id": HOSTILE, "mode": HOSTILE, "at": 1020.0}],
                   incomplete=[HOSTILE], cleanup=dict(CLEANUP, failed=[{"step": HOSTILE, "error": HOSTILE}]))
    stopped = dict(STOPPED, id=HOSTILE, dir=HOSTILE, reason=HOSTILE,
                   submissions=[dict(STOPPED["submissions"][0], id=HOSTILE, filename=HOSTILE, note=HOSTILE,
                                     file="C:\\dumps\\network\\%s.pcap" % HOSTILE)],
                   reports=[{"kind": HOSTILE, "id": HOSTILE, "file": "C:\\dumps\\%s.pcapng" % HOSTILE,
                             "sample_sha256": HOSTILE, "submission": HOSTILE}])
    idle = dict(IDLE, last_start_error=HOSTILE, message=HOSTILE,
                recovery={"ran": True, "at": 1.0, "taken_back": [], "failed": [{"step": HOSTILE, "error": HOSTILE}]},
                orphans=[{"id": HOSTILE, "sha256": HOSTILE, "filename": HOSTILE, "submitted_at": 1.0,
                          "recording": HOSTILE, "dir": HOSTILE, "reason": HOSTILE}], orphans_total=1)
    out = _record("""
        const htmls = [networkRecordHtml(%s), networkRecordHtml(%s), networkRecordHtml(%s)];
        answers = [say(500, { error: %s })];
        await networkRecordPoll();
        htmls.push(panel(), band());
        console.log(JSON.stringify(htmls));
    """ % (json.dumps(running), json.dumps(stopped), json.dumps(idle), json.dumps(HOSTILE)))
    assert len(out) == 5
    for html in out:
        seen = _Elements()
        seen.feed(html)
        assert "img" not in seen.tags and not seen.handlers.get("onerror"), html
        assert "&lt;img src=x onerror=alert(1)&gt;" in html
        assert "<img" not in html
    # the report a row offers hands its id through jsArg, and the file name is a parameter and never a path
    assert "networkOpenReport(" in out[1] and "networkOpenReport(<" not in out[1]
    assert "name=%3Cimg" in out[1], "the file name is URL-encoded in the download"


# --- the two presses ----------------------------------------------------------------------------

@needs_node
def test_a_press_starts_the_recording_and_the_next_press_stops_it():
    """The 202 of the stop carries the status from *before* the work was handed to the background, so its phase
    still reads running: it is never drawn. Only the poll of GET shows stopping, and then what the stop left."""
    stop_answer = dict(RUNNING, id="never-drawn", recording_id="rec-ab12", accepted="stop")
    out = _record("""
        answers = [ok(%s)];
        await networkRecordPoll();
        const idle = button();
        answers = [ok(%s), ok(%s)];
        await networkRecordPress();
        const afterStart = { button: button(), panel: panel() };
        answers = [say(202, %s), ok(%s)];
        await networkRecordPress();
        console.log(JSON.stringify({ calls: calls.map(c => [c.method, c.url]), idle, afterStart,
                                     afterStop: { button: button(), band: band(), panel: panel() } }));
    """ % tuple(json.dumps(s) for s in (IDLE, STARTING, RUNNING, stop_answer, STOPPING)))
    assert out["calls"] == [["GET", RECORDING], ["POST", RECORDING], ["GET", RECORDING],
                            ["DELETE", RECORDING], ["GET", RECORDING]]
    assert _label(out["idle"]) == "RECORD THE ADAPTER"
    assert _label(out["afterStart"]["button"]) == "RECORDING"
    assert _label(out["afterStop"]["button"]) == "STOPPING\u2026"
    assert "never-drawn" not in out["afterStop"]["panel"], "the stop's own answer is not the phase"
    assert "the capture is converted" in _tags_removed(out["afterStop"]["band"])


@needs_node
def test_a_stop_that_was_accepted_holds_the_button_until_the_recorder_has_it():
    """Fix 2 (review Important 2): the route hands the stop to a thread behind its 202, so a GET can still answer
    `running` for a poll or two. Without the intent the button falls back to a pressable RECORDING whose band
    invites a press the recorder refuses - and that window reopens on every failed read. It does not stand for
    ever either: a stop whose background work died must not wedge the button at STOPPING."""
    stop_answer = dict(RUNNING, recording_id="rec-ab12", accepted="stop")
    out = _record("""
        answers = [ok(%s)];
        await networkRecordPoll();
        answers = [say(202, %s), ok(%s)];
        await networkRecordPress();
        const accepted = { button: button(), band: band(), calls: calls.length };
        await networkRecordPress();
        const pressedAgain = calls.length;
        answers = [{ reject: 'connection refused' }];
        await fire();
        const unread = button();
        answers = [ok(%s)];
        await fire();
        const held = button();
        answers = [ok(%s)];
        await fire(); await fire(); await fire(); await fire();
        console.log(JSON.stringify({ accepted, pressedAgain, unread, held,
                                     givenUp: { button: button(), band: band() } }));
    """ % tuple(json.dumps(s) for s in (RUNNING, stop_answer, RUNNING, STOPPING, RUNNING)))
    assert _label(out["accepted"]["button"]) == "STOPPING\u2026"
    assert "disabled" in out["accepted"]["button"] and 'aria-busy="true"' in out["accepted"]["button"]
    assert "one press stops it" not in _tags_removed(out["accepted"]["band"]).lower()
    assert out["pressedAgain"] == out["accepted"]["calls"], "a press while the stop runs sends no second DELETE"
    assert _label(out["unread"]) == "STOPPING\u2026", "a failed read does not reopen the window"
    assert _label(out["held"]) == "STOPPING\u2026"
    assert _label(out["givenUp"]["button"]) == "RECORDING", "a stop that never reached the recorder gives the " \
        "button back rather than wedging it"
    assert "stop was accepted" in _tags_removed(out["givenUp"]["band"]).lower()


@needs_node
def test_a_stop_the_hand_over_was_only_slow_about_is_not_called_lost():
    """Fix round 2, Important 1: the give-up sentence is a claim about the server, so it may not be reached by
    answers that say nothing about this stop, and it may not stand once the recorder says it has the stop. Both
    were wrong: the looks already on their way when the DELETE went out were counted (networkRecordFollow exists
    because such an answer is never the last word), and nothing retracted the sentence afterwards - so a
    hand-over that was merely slow was called lost, under a stage sentence saying the stop was running, beside a
    button too disabled to follow the "press again" it asked for."""
    stop_answer = dict(RUNNING, recording_id="rec-ab12", accepted="stop")
    out = _record("""
        answers = [ok(%s)];
        await networkRecordPoll();
        let release; gate = new Promise(r => { release = r; }); gateFor = 'GET';
        answers = [ok(%s), say(202, %s), ok(%s)];
        const stale = networkRecordPoll();                  // on its way before the press, and says `running`
        await networkRecordPress();
        release(); await stale;
        gate = null; gateFor = null;
        const afterStale = { waited: networkRecordState.stopWaited, id: networkRecordState.stopping,
                             button: button() };
        answers = [ok(%s)];
        await fire(); await fire(); await fire();
        const givenUp = { button: button(), band: band(), note: networkRecordState.note };
        answers = [ok(%s)];
        await fire();
        console.log(JSON.stringify({ afterStale, givenUp, slow: { button: button(), band: band(),
                                     note: networkRecordState.note } }));
    """ % tuple(json.dumps(s) for s in (RUNNING, RUNNING, stop_answer, RUNNING, RUNNING, STOPPING)))
    assert out["afterStale"]["id"] == "rec-ab12"
    assert out["afterStale"]["waited"] == 1, \
        "only a look taken after the stop was accepted counts, never the one already on its way"
    assert _label(out["afterStale"]["button"]) == "STOPPING\u2026"
    assert _label(out["givenUp"]["button"]) == "RECORDING"
    assert "did not reach the recorder" in _tags_removed(out["givenUp"]["band"])
    assert _label(out["slow"]["button"]) == "STOPPING\u2026", "the recorder has the stop after all"
    assert out["slow"]["note"] is None, "nothing was lost, so nothing says it was"
    band = _tags_removed(out["slow"]["band"])
    assert "did not reach the recorder" not in band and "Press again" not in band
    assert "the capture is converted" in band


@needs_node
def test_a_stop_that_was_refused_is_not_still_said_while_a_stop_runs():
    """Fix round 2, Important 1, the other half: a 409 or a 500 of the stop leaves a reading on screen, and it
    must not stand under a stage sentence saying the stop is running."""
    out = _record("""
        answers = [ok(%s)];
        await networkRecordPoll();
        answers = [say(409, { error: 'the recorder of the adapter is starting' }), ok(%s)];
        await networkRecordStop();
        const refused = band();
        answers = [ok(%s)];
        await fire();
        console.log(JSON.stringify({ refused, after: band(), note: networkRecordState.note }));
    """ % tuple(json.dumps(s) for s in (RUNNING, RUNNING, STOPPING)))
    assert "the recorder of the adapter is starting" in _tags_removed(out["refused"])
    assert out["note"] is None
    assert "the recorder of the adapter is starting" not in out["after"]
    assert "the capture is converted" in _tags_removed(out["after"])


@needs_node
def test_the_panel_is_no_live_region_and_a_refused_press_is_said_in_the_band():
    """Fix 7 (review Minor 7): the panel is rewritten on every answer (its elapsed time changes), so a role of
    status in it would be read out again every 2 s. The band is the one live host and is written only when it
    says something new, so that is where a refused press belongs."""
    full = dict(STOPPED, incomplete=["the capture file reached its size limit of 512 MB"],
                last_start_error="pktmon start failed", cleanup=dict(STOPPED["cleanup"],
                                                                     failed=[{"step": "convert", "error": "x"}]))
    out = _record("""
        answers = [ok(%s)];
        await networkRecordPoll();
        answers = [say(409, { error: 'busy: another recording is under way' }), ok(%s)];
        await networkRecordPress();
        const refused = { band: band(), panel: panel(), note: networkRecordState.note };
        answers = [ok(%s)];
        await networkRecordPoll();
        console.log(JSON.stringify({ refused, after: { band: band(), note: networkRecordState.note },
                                     full: networkRecordPanelHtml(%s, networkRecordState) }));
    """ % tuple(json.dumps(s) for s in (IDLE, IDLE, RUNNING, full)))
    assert "another recording is under way" in _tags_removed(out["refused"]["band"])
    assert "could not be started" in _tags_removed(out["refused"]["band"])
    assert out["refused"]["note"]["error"] is True
    for name, html in (("refused", out["refused"]["panel"]), ("full", out["full"])):
        assert 'role="status"' not in html and "aria-live" not in html, name
    assert out["after"]["note"] is None, "a start that failed is moot once a recording is under way"
    assert "another recording is under way" not in out["after"]["band"]


@needs_node
def test_a_reading_of_a_press_does_not_outlive_what_it_said():
    """A start that was taken on says nothing of its own: the band says the stage. A stop that was accepted says
    what the stop is doing while it does it, and the files the stop left stand in its place afterwards."""
    stop_answer = dict(RUNNING, recording_id="rec-ab12", accepted="stop")
    out = _record("""
        answers = [ok(%s)];
        await networkRecordPoll();
        answers = [ok(%s), ok(%s)];
        await networkRecordPress();
        const started = { panel: panel(), band: band(), note: networkRecordState.note };
        answers = [say(202, %s), ok(%s)];
        await networkRecordPress();
        const stopping = { band: band(), id: networkRecordState.stopping };
        answers = [ok(%s)];
        await fire();
        console.log(JSON.stringify({ started, stopping, stopped: { panel: panel(), band: band(),
                                     note: networkRecordState.note, id: networkRecordState.stopping } }));
    """ % tuple(json.dumps(s) for s in (IDLE, STARTING, RUNNING, stop_answer, STOPPING, STOPPED)))
    assert out["started"]["note"] is None
    assert "net-record-note" not in out["started"]["panel"]
    assert "being recorded" in _tags_removed(out["started"]["band"])
    assert out["stopping"]["id"] == "rec-ab12"
    assert "the capture is converted" in _tags_removed(out["stopping"]["band"])
    assert out["stopped"]["note"] is None and out["stopped"]["id"] == ""
    assert "the capture is converted" not in out["stopped"]["band"]
    assert "R-adapter" in out["stopped"]["panel"], "the files the stop left stand in its place"


@needs_node
def test_a_press_that_is_refused_says_why_and_the_button_comes_back():
    out = _record("""
        answers = [ok(%s)];
        await networkRecordPoll();
        answers = [say(503, { error: 'the network session needs packages: pip install -r webui/requirements.txt' }),
                   ok(%s)];
        await networkRecordPress();
        console.log(JSON.stringify({ band: band(), button: button(), sending: networkRecordState.sending }));
    """ % (json.dumps(IDLE), json.dumps(IDLE)))
    assert "pip install -r webui/requirements.txt" in _tags_removed(out["band"])
    assert "could not be started" in _tags_removed(out["band"])
    assert out["sending"] == "" and "disabled" not in _button(out["button"])


@needs_node
def test_a_stop_that_could_not_be_started_says_so_and_the_recording_runs_on():
    out = _record("""
        answers = [ok(%s)];
        await networkRecordPoll();
        answers = [say(500, { error: 'the background work of the stop could not be started' }), ok(%s)];
        await networkRecordStop();
        console.log(JSON.stringify({ band: band(), button: button(), stopping: networkRecordState.stopping }));
    """ % (json.dumps(RUNNING), json.dumps(RUNNING)))
    assert "could not be stopped" in _tags_removed(out["band"])
    assert "the background work of the stop could not be started" in _tags_removed(out["band"])
    assert _label(out["button"]) == "RECORDING", "nothing was taken on: the recording runs on and can be stopped"
    assert out["stopping"] == "" and "disabled" not in _button(out["button"])


@needs_node
def test_a_second_press_sends_nothing_while_the_first_is_on_its_way():
    out = _record("""
        answers = [ok(%s)];
        await networkRecordPoll();
        let release; gate = new Promise(r => { release = r; });
        answers = [ok(%s), ok(%s)];
        const first = networkRecordPress(), second = networkRecordPress();
        const during = { button: button(), calls: calls.length };
        release(); await Promise.all([first, second]);
        console.log(JSON.stringify({ during, total: calls.length, after: button() }));
    """ % (json.dumps(IDLE), json.dumps(STARTING), json.dumps(RUNNING)))
    assert out["during"]["calls"] == 2, "the first press sent its POST, the second sent nothing"
    assert "disabled" in out["during"]["button"] and _label(out["during"]["button"]) == "STARTING\u2026"
    assert out["total"] == 3 and _label(out["after"]) == "RECORDING"


# --- the polling --------------------------------------------------------------------------------

@needs_node
def test_it_polls_every_two_seconds_while_a_recording_is_under_way_and_stops_when_it_ends():
    out = _record("""
        answers = [ok(%s)];
        await networkRecordPoll();
        const afterFirst = pending().map(t => t.ms);
        await fire(); await fire();
        const running = { calls: calls.length, left: pending().map(t => t.ms) };
        answers = [ok(%s)];
        await fire();
        console.log(JSON.stringify({ afterFirst, running, ended: pending().length, extra, panel: panel() }));
    """ % (json.dumps(RUNNING), json.dumps(STOPPED)))
    assert out["afterFirst"] == [2000]
    assert out["running"] == {"calls": 3, "left": [2000]}
    assert out["ended"] == 0, "the recording ended: nothing is asked again"
    assert out["extra"] == ["reports"], "the reports the stop kept are listed in the tab"
    assert "R-adapter" in out["panel"]


@needs_node
def test_without_a_recording_nothing_is_scheduled():
    out = _record("""
        answers = [ok(%s)];
        await networkRecordPoll();
        console.log(JSON.stringify({ panel: panel(), calls: calls.length,
                                     timers: timers.filter(t => t.ms !== NETWORK_RECORD_READ_MS).length,
                                     reads: timers.filter(t => t.ms === NETWORK_RECORD_READ_MS && t.live).length }));
    """ % json.dumps(IDLE))
    assert "No recording of the adapter is running" in _tags_removed(out["panel"])
    assert out["calls"] == 1 and out["timers"] == 0 and out["reads"] == 0


@needs_node
def test_a_machine_without_pktmon_says_so_and_is_asked_no_more():
    text = ("the recording of the adapter is not available on this machine (RuntimeError: pktmon needs Windows): "
            "it records with the pktmon of the Windows this chamber runs on")
    out = _record("""
        answers = [say(503, { error: %s })];
        await networkRecordPoll();
        console.log(JSON.stringify({ button: button(), band: band(), panel: panel(),
                                     timers: pending().length }));
    """ % json.dumps(text))
    assert text in _tags_removed(out["band"])
    assert out["timers"] == 0
    assert "disabled" in out["button"] and _label(out["button"]) == "RECORD THE ADAPTER"
    assert "net-record-sub" not in out["panel"]


@needs_node
def test_a_failed_read_is_said_and_a_running_recording_is_asked_again():
    out = _record("""
        answers = [ok(%s), { reject: 'connection refused' }];
        await networkRecordPoll();
        await fire();
        const failing = { panel: panel(), band: band(), timers: pending().length };
        answers = [ok(%s)];
        await fire();
        console.log(JSON.stringify({ failing, healed: panel() }));
    """ % (json.dumps(RUNNING), json.dumps(RUNNING)))
    assert "connection refused" in _tags_removed(out["failing"]["panel"])
    assert "could not be read" in _tags_removed(out["failing"]["band"])
    assert out["failing"]["timers"] == 1, "a recording is running: it is asked again"
    assert "2:05" in out["healed"] and "connection refused" not in out["healed"]


@needs_node
def test_leaving_the_tab_stops_the_polling_and_coming_back_asks_at_once():
    out = _record("""
        answers = [ok(%s)];
        await networkRecordPoll();
        networkRecordPause();
        const stopped = pending().length;
        state.activeTab = 'submit';
        await networkRecordPoll();
        const afterLate = pending().length;
        state.activeTab = 'network';
        await networkRecordShown();
        console.log(JSON.stringify({ stopped, afterLate, shown: calls.length, again: pending().length }));
    """ % json.dumps(RUNNING))
    assert out == {"stopped": 0, "afterLate": 0, "shown": 3, "again": 1}


@needs_node
def test_the_button_and_the_band_are_written_only_when_they_change():
    """The focus may be on the button and the band is read out: a poll every 2 s must not take either away."""
    out = _record("""
        answers = [ok(%s)];
        await networkRecordPoll(); await fire(); await fire();
        console.log(JSON.stringify({ button: els['net-record-slot'].writes, band: els['net-record-band'].writes,
                                     panel: els['net-record-panel'].writes }));
    """ % json.dumps(RUNNING))
    assert out == {"button": 1, "band": 1, "panel": 3}


# --- the lists of the house ---------------------------------------------------------------------

def test_every_helper_of_the_record_panel_is_listed_for_the_node_tests():
    defined = set(re.findall(r"^(?:async )?function (\w+)\(", SOURCE, re.M))
    stubbed = {"networkRefreshReports", "networkOpenReport"}
    seen, todo = set(), ["networkRecordHtml", "networkRecordPoll", "networkRecordPress", "networkRecordStart",
                         "networkRecordStop", "networkRecordPause", "networkRecordShown", "networkRecordDraw"]
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        seen.add(name)
        if name in stubbed:
            continue
        body = re.sub(r'\bon[a-z]+="[A-Za-z_]\w*\(', 'onX="(', _function_source(name))
        todo += [c for c in re.findall(r"\b([A-Za-z_]\w*)\(", body) if c in defined and c != name]
    assert seen - stubbed <= set(RECORD_FNS), sorted(seen - stubbed - set(RECORD_FNS))


def test_the_record_panel_draws_in_theme_variables_only():
    names = re.findall(r"^(?:async )?function (networkRecord\w+)\(", SOURCE, re.M)
    assert len(names) >= 12
    src = "\n".join(_function_source(n) for n in names) + "\n".join(_const(c) for c in RECORD_CONSTS)
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b|rgba?\(|hsl\(", src)
    assert 'style="' not in src


def test_the_tab_shows_and_hides_the_record_panel():
    src = _function_source("switchTab")
    assert "networkRecordShown()" in src and "networkRecordPause()" in src
    assert src.index("networkRecordPause()") < src.index("state.activeTab = tabName"), "the old tab is still known"


def test_the_rules_that_bound_the_band_and_the_lists_are_in_the_style_sheet():
    """The declarations only. Whether the band stays inside its row at 1280 px and whether the panel leaves the
    SESSION section on the first screen is a browser's answer, and this test has not seen one: it holds the rules
    that were written for those two outcomes, so they cannot be dropped unnoticed."""
    css = _style_css()
    assert "flex-wrap: wrap" in _rule(css, ".net-record-row")
    band = _rule(css, ".net-record-band")
    assert "min-width: 0" in band and "overflow-wrap: anywhere" in band
    # every list this panel draws, and there are four: the submissions, the files and reports, the rows the
    # recorder keeps (up to MAX_ORPHANS = 16 sentences, under a running recording) and the INCOMPLETE reasons,
    # whose <ul> is the report pane's shared one and so is bounded inside this panel only
    for name in (".net-record-subs", ".net-record-reports", ".net-record-note ul",
                 ".net-record-panel .net-banner ul"):
        rule = _rule(css, name)
        assert "max-height" in rule and "overflow-y: auto" in rule, name


def test_the_pulse_of_the_dot_has_a_reduced_motion_rule():
    """The house guards every animation it adds (the skull on hover, the LIVE dot of the LOGS tab). Whether the
    pulse looks right is not this test's business and was not seen by it."""
    css = _style_css()
    guards = re.findall(r"@media \(prefers-reduced-motion: reduce\) \{(.*?)\n\}", css, re.S)
    assert any("net-record-dot" in g and "animation: none" in g for g in guards), guards


# --- the help -----------------------------------------------------------------------------------

RECORDING_ROUTES = [("POST", RECORDING), ("GET", RECORDING), ("DELETE", RECORDING), ("GET", FILE)]


def test_the_help_lists_each_recording_route_once_with_its_method():
    """The shape of its sibling for the session's four routes (test_net_ui.py). The whole suite passed Task 5 with
    the help silent about these routes, because both help tests key on fixed lists: this is that list."""
    html = _index_html()
    api = html[html.index('id="help-api"'):]
    rows = re.findall(r'<tr><td class="api-(get|post|delete)">([A-Z]+)</td><td><code>([^<]+)</code></td>'
                      r'<td>(.*?)</td></tr>', api)
    mine = [(cls, method, path, text) for cls, method, path, text in rows if path.startswith(RECORDING)]
    assert sorted((m, p) for _, m, p, _ in mine) == sorted(RECORDING_ROUTES)
    assert all(cls == method.lower() for cls, method, _, _ in mine)
    text = {(m, p): d for _, m, p, d in mine}
    post = text[("POST", RECORDING)]
    assert "202" in post and "409" in post and "503" in post and "pktmon" in post
    assert "phase" in text[("GET", RECORDING)] and "submissions" in text[("GET", RECORDING)]
    delete = text[("DELETE", RECORDING)]
    assert "202" in delete and "reports" in delete
    assert "name" in text[("GET", FILE)] and "404" in text[("GET", FILE)]


def test_the_tab_guide_says_the_button_exists_and_names_the_files_it_leaves():
    html = _index_html()
    guide = html[html.index('id="help-usage"'):html.index('id="help-api"')]
    start = guide.index("<h4>Network</h4>")
    section = guide[start:guide.index("<h4>", start + 1)]
    assert "pktmon" in section
    assert "adapter.pcapng" in section and "submission-" in section
    assert "record" in section.lower()


def test_the_record_button_raised_the_asset_versions():
    """A floor per asset, and what it holds is that the page names *at least* this task's versions - not that any
    particular round changed the file. Task 6 changed app.js (the panel), style.css (the button) and index.html
    (the markup and the help); fix round 1 raised neither query string, which was fix round 2's own finding
    against it, and every round since has raised both, style.css included in rounds 3, 4 and 5, which did not
    change it: the VM is serving these files to the browser check this task still depends on, and a browser that
    already has the page keeps whatever it cached under a version it has already seen. So the floor rises with
    each round, whether the asset changed or its version was raised to be sure the VM serves a fresh file, and a
    round that lowers one is the regression this catches."""
    with open(INDEX_HTML, encoding="utf-8") as fh:
        html = fh.read()
    got = {name: int(v) for name, v in re.findall(r'/static/(?:css|js)/([\w.-]+)\?v=(\d+)"', html)}
    assert got.get("app.js", 0) >= 184, got
    assert got.get("style.css", 0) >= 107, got
