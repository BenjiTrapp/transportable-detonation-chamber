"""The Submit tab and the posture of the box (app.js: submitPostureHtml, submitLoadPosture, submitSample,
lbRunAnalysis, the result views; index.html: #submit-posture).

A box in the workbench posture shows a sample what it would not see on a normal one, so a detonation there is not
silent. The tab warns before the click, the server refuses without an acknowledgement, and the page asks once.
What these tests are about:

  * a warning shown in the postures that do not need one, or a Submit tab that stays quiet in the one that does
  * a refusal that is asked twice, asked over and over, or never asked: the question is `window.confirm` with the
    server's sentence, a Yes resends exactly once with `acknowledge_posture=1`, a second refusal is an error
  * a No that says nothing, or one that sent the sample anyway
  * the busy 409 of an online submission (`busy`, no `posture_refused`) read as the posture
  * the LitterBox tab's dynamic run, which passes the same gate and is asked once with the query-string form
  * a result that does not say which posture it was detonated in, when that was the workbench
  * server text (a switch name, the sentence of the refusal) reaching the page as markup
  * an asset that changed and kept its `?v=`
"""

import json
import re

import pytest

from test_frontend import _function_source, _run_node as _run, needs_node
from test_theme import INDEX_HTML, STYLE_CSS, _const_source, _read

OUT = "const out = value => console.log(JSON.stringify(value));\n"

WORKBENCH_SENTENCE = ("This box stands in the workbench posture: test signing is on: Windows draws a watermark and a sample "
                      "can read the code-integrity options. A sample detonated now sees this and behaves differently. "
                      "Send acknowledge_posture to detonate anyway; the result will carry the posture.")

# The six switches in the postures the Submit tab tells apart
WORKBENCH = {"secure_boot": True, "hvci": True, "blocklist": True, "testsigning": True, "kernel_debug": False,
             "makemeppl": False}
DETONATION = {"secure_boot": True, "hvci": True, "blocklist": True, "testsigning": False, "kernel_debug": False,
              "makemeppl": False}
CAPABLE = dict(DETONATION, hvci=False)
UNREAD = dict(DETONATION, kernel_debug=None)

# The page's own line after the server's sentence in the confirm (final review, M7): what the two buttons do
CONFIRM_TAIL = "\n\nOK detonates anyway; Cancel sends nothing."
ASKED = WORKBENCH_SENTENCE + CONFIRM_TAIL

UNREAD_SENTENCE = "The posture of this box could not be read just now; Detonate will still ask if the box stands in the workbench posture."

REFUSED = {"error": WORKBENCH_SENTENCE, "posture_refused": True, "stance": "workbench", "visible": ["testsigning"],
           "posture": dict(WORKBENCH, stance="workbench")}
BUSY = {"error": "an online submission is already running", "busy": True, "session": "s1"}
OK_BODY = {"file_info": {"name": "x.exe"}}

FUNCTIONS = ["submitPostureHtml", "submitLoadPosture", "submitPostureRefused", "submitPostureAsk",
             "submitPostureLine", "submitSample", "submitErrorText", "submitPassthroughNames", "lbRunAnalysis",
             "driverPostureChips", "driverPostureStance", "escapeHtml", "cssToken"]

PRELUDE = r"""
let _submitPostureGen = 0;
let _submitInFlight = false;
const els = {};
const element = (id, extra) => els[id] = Object.assign({ id, innerHTML: '', textContent: '', value: '', hidden: false,
    className: '', disabled: false, files: [] }, extra || {});
element('submit-posture', { hidden: true });
element('file-input', { files: [{ name: 'x.exe' }] });
element('submit-target', { value: 'agent' });
element('submit-netmode', { value: 'online' });
element('submit-passthrough', { value: '' });
element('submit-btn', { textContent: 'Detonate' });
element('submit-result', { innerHTML: '<div>untouched</div>' });
globalThis.document = { getElementById: id => els[id] || null };
globalThis.FormData = class {
    constructor() { this.items = []; }
    append(k, v) { this.items.push([k, v]); }
    get(k) { const hit = this.items.find(item => item[0] === k); return hit ? hit[1] : null; }
    entries() { return this.items.slice(); }
};
globalThis.LoadingSpinner = { start() {}, stop() {} };
globalThis.networkSessionKick = () => {};
globalThis.refreshSubmissions = () => {};
const rendered = [];
globalThis.renderDetonationResults = (data, container) => { rendered.push(data); };
const toasts = [];
globalThis.showToast = (...args) => { toasts.push(args); };
globalThis.refreshLitterbox = () => {};
globalThis.setTimeout = () => 0;
const asked = [];
let yes = true;
globalThis.window = { confirm: question => { asked.push(question); return yes; } };
const posts = [];
let answers = [];
const answer = (status, body) => ({ ok: status < 400, status, json: async () => body,
    text: async () => typeof body === 'string' ? body : JSON.stringify(body) });
globalThis.fetch = async (url, options) => {
    const opts = options || {};
    const body = opts.body;
    posts.push({ url, method: opts.method || 'GET',
                 ack: body && typeof body.get === 'function' ? body.get('acknowledge_posture') : null,
                 fields: body && typeof body.entries === 'function' ? body.entries() : null });
    if (!answers.length) throw new Error('no answer left for ' + url);
    const next = answers.shift();
    return answer(next[0], next[1]);
};
"""


def run(script):
    consts = "\n".join([_const_source("DRIVER_POSTURE"), _const_source("SUBMIT_POSTURE_UNREAD_HTML")])
    return _run(FUNCTIONS, "(async () => {\n" + script + "\n})();", OUT + consts + "\n" + PRELUDE)


def run_submit(answers, confirm=True, netmode="online"):
    """Press Detonate with the server answering `answers` ([(status, body)]) one POST at a time, and the
    operator answering the confirm with `confirm`."""
    return run(f"""
        answers = {json.dumps(answers)};
        yes = {json.dumps(confirm)};
        els['submit-netmode'].value = {json.dumps(netmode)};
        await submitSample();
        const result = els['submit-result'], btn = els['submit-btn'];
        out({{ posts, asked, rendered, toasts, className: result.className, text: result.textContent,
               html: result.innerHTML, btnDisabled: btn.disabled, btnText: btn.textContent }});
    """)


# --- The warning in the tab ---------------------------------------------------

@needs_node
def test_the_submit_tab_warns_in_the_workbench_posture_and_is_quiet_otherwise():
    out = run(f"""
        const html = {{}};
        for (const [name, posture] of Object.entries({json.dumps({
            "workbench": WORKBENCH, "detonation": DETONATION, "capable": CAPABLE, "unread": UNREAD})})) {{
            html[name] = submitPostureHtml(posture);
        }}
        html.none = submitPostureHtml(null);
        out(html);
    """)
    assert out["detonation"] == out["capable"] == out["unread"] == out["none"] == ""
    warning = out["workbench"]
    assert "workbench posture" in warning
    # the visible switch is named by its `means`, the ones that are not visible are not
    assert "test signing is on: Windows draws a watermark" in warning
    assert "KdDebuggerEnabled" not in warning and "MakeMePPL" not in warning
    assert "switchTab(" in warning and "drivers" in warning
    # not the red of the DRIVERS banner
    assert "severity-critical" not in warning and "accent-red" not in warning


@needs_node
def test_the_tab_loads_the_posture_into_its_slot_and_hides_it_only_when_there_is_nothing_to_say():
    out = run(f"""
        const slot = els['submit-posture'];
        answers = [[200, {json.dumps(dict(WORKBENCH, stance="workbench"))}]];
        await submitLoadPosture();
        const shown = {{ hidden: slot.hidden, html: slot.innerHTML, url: posts[0].url }};
        answers = [[200, {json.dumps(dict(DETONATION, stance="detonation"))}]];
        await submitLoadPosture();
        const quiet = {{ hidden: slot.hidden, html: slot.innerHTML }};
        answers = [[500, {{ error: 'no' }}]];
        await submitLoadPosture();
        const failed = {{ hidden: slot.hidden, html: slot.innerHTML }};
        out({{ shown, quiet, failed }});
    """)
    assert out["shown"]["url"] == "/api/posture"
    assert out["shown"]["hidden"] is False and "workbench posture" in out["shown"]["html"]
    assert out["quiet"] == {"hidden": True, "html": ""}
    # a read that failed is said, in the muted tone and not in red
    assert out["failed"]["hidden"] is False
    assert UNREAD_SENTENCE in out["failed"]["html"]
    assert "submit-posture-unread" in out["failed"]["html"]
    assert "role=\"alert\"" not in out["failed"]["html"]


@needs_node
def test_a_workbench_read_followed_by_a_failed_read_says_it_could_not_read_and_does_not_go_quiet():
    out = run(f"""
        const slot = els['submit-posture'];
        answers = [[200, {json.dumps(dict(WORKBENCH, stance="workbench"))}]];
        await submitLoadPosture();
        const before = slot.innerHTML;
        answers = [[500, {{ error: 'no' }}]];
        await submitLoadPosture();
        const afterStatus = {{ hidden: slot.hidden, html: slot.innerHTML }};
        answers = [[200, {json.dumps(dict(WORKBENCH, stance="workbench"))}]];
        await submitLoadPosture();
        globalThis.fetch = async () => {{ throw new Error('offline'); }};
        await submitLoadPosture();
        const afterThrow = {{ hidden: slot.hidden, html: slot.innerHTML }};
        out({{ before, afterStatus, afterThrow }});
    """)
    assert "workbench posture" in out["before"]
    for after in (out["afterStatus"], out["afterThrow"]):
        assert after["hidden"] is False
        assert UNREAD_SENTENCE in after["html"]
        assert "workbench posture:" not in after["html"]


@needs_node
def test_a_slow_posture_read_does_not_overwrite_a_newer_one():
    out = run(f"""
        const slot = els['submit-posture'];
        let release;
        const gate = new Promise(resolve => {{ release = resolve; }});
        const first = answer(200, null);
        first.json = async () => {{ await gate; return {json.dumps(dict(WORKBENCH, stance="workbench"))}; }};
        const queue = [first, answer(200, {json.dumps(dict(DETONATION, stance="detonation"))})];
        globalThis.fetch = async () => queue.shift();
        const slow = submitLoadPosture();
        await submitLoadPosture();
        release();
        await slow;
        out({{ hidden: slot.hidden, html: slot.innerHTML }});
    """)
    assert out == {"hidden": True, "html": ""}


def test_the_tab_opens_by_reading_the_posture_and_the_slot_is_above_the_form():
    switch = _function_source("switchTab")
    submit = switch[switch.index("tabName === 'submit'"):]
    submit = submit[:submit.index("}")]
    assert "submitLoadPosture()" in submit
    html = _read(INDEX_HTML)
    assert html.count('id="submit-posture"') == 1
    assert html.index('id="submit-posture"') < html.index('class="submit-form"')


# --- The question, once ---------------------------------------------------------

@needs_node
def test_a_refused_submission_asks_once_and_resends_with_the_acknowledgement():
    out = run_submit([[409, REFUSED], [200, OK_BODY]], confirm=True)
    assert [p["ack"] for p in out["posts"]] == [None, "1"]
    assert [p["url"] for p in out["posts"]] == ["/api/submit", "/api/submit"]
    # the confirm carries the server's sentence as it came, and then what OK and Cancel do
    assert out["asked"] == [ASKED]
    assert out["rendered"] == [OK_BODY]
    assert out["className"] == "submit-result visible success"
    assert out["btnDisabled"] is False and out["btnText"] == "Detonate"


@needs_node
def test_a_second_refusal_after_the_acknowledgement_does_not_loop():
    out = run_submit([[409, REFUSED], [409, REFUSED], [409, REFUSED]], confirm=True)
    assert len(out["posts"]) == 2
    assert len(out["asked"]) == 1
    assert out["className"] == "submit-result visible error"
    assert out["text"].startswith("Error: ") and "workbench posture" in out["text"]
    assert out["rendered"] == []
    assert out["btnDisabled"] is False and out["btnText"] == "Detonate"


@needs_node
def test_declining_says_nothing_was_detonated():
    out = run_submit([[409, REFUSED], [200, OK_BODY]], confirm=False)
    assert [p["ack"] for p in out["posts"]] == [None]
    assert len(out["asked"]) == 1
    assert "Nothing was detonated" in out["text"]
    assert out["className"] == "submit-result visible warning"
    assert out["rendered"] == []
    assert out["btnDisabled"] is False and out["btnText"] == "Detonate"


@needs_node
def test_a_submission_that_is_not_refused_is_not_asked_about():
    out = run_submit([[200, OK_BODY]])
    assert out["asked"] == [] and len(out["posts"]) == 1 and out["posts"][0]["ack"] is None
    assert out["rendered"] == [OK_BODY]


@needs_node
@pytest.mark.parametrize("netmode", ["online", "isolated"])
def test_the_busy_409_is_not_mistaken_for_the_posture(netmode):
    out = run_submit([[409, BUSY], [200, OK_BODY]], confirm=True, netmode=netmode)
    assert out["asked"] == []
    assert len(out["posts"]) == 1
    assert out["className"] == "submit-result visible error"
    assert "already running" in out["text"]
    assert "Nothing was detonated" not in out["text"]


@needs_node
def test_a_refusal_shown_as_an_error_is_the_sentence_and_not_the_json_of_the_answer():
    out = run_submit([[409, REFUSED], [409, REFUSED]], confirm=True, netmode="online")
    assert out["text"] == "Error: " + WORKBENCH_SENTENCE


@needs_node
def test_hostile_text_in_the_refusal_is_escaped():
    hostile = "<img src=x onerror=alert(1)>"
    refused = dict(REFUSED, error=hostile)
    again = run_submit([[409, refused], [409, refused]], confirm=True)
    declined = run_submit([[409, refused]], confirm=False)
    for out in (again, declined):
        # the result box is written as text, never as markup
        assert "<img" not in out["html"]
    assert again["text"] == "Error: " + hostile
    assert hostile not in declined["text"]
    # and the confirm takes the sentence as the plain text it is
    assert again["asked"] == [hostile + CONFIRM_TAIL]

    page = run(f"""
        out({{ line: submitPostureLine({json.dumps({"stance": "workbench", "visible": [hostile]})}) }});
    """)
    assert "<img" not in page["line"] and "&lt;img" in page["line"]


@needs_node
def test_the_resent_request_carries_the_same_file_and_fields_plus_only_the_acknowledgement():
    out = run(f"""
        answers = [[409, {json.dumps(REFUSED)}], [200, {json.dumps(OK_BODY)}]];
        yes = true;
        els['submit-netmode'].value = 'isolated+passthrough';
        els['submit-passthrough'].value = 'a.example, b.example';
        els['submit-target'].value = 'both';
        await submitSample();
        out({{ posts }});
    """)
    first, second = out["posts"][0]["fields"], out["posts"][1]["fields"]
    assert first[0] == ["file", {"name": "x.exe"}]
    assert ["target", "both"] in first and ["netmode", "isolated+passthrough"] in first
    assert [["passthrough", "a.example"], ["passthrough", "b.example"]] == [f for f in first if f[0] == "passthrough"]
    assert "acknowledge_posture" not in [k for k, _ in first]
    assert second[:-1] == first
    assert second[-1] == ["acknowledge_posture", "1"]


@needs_node
def test_a_second_click_while_a_submission_is_in_flight_starts_no_second_request():
    out = run(f"""
        let release;
        const gate = new Promise(resolve => {{ release = resolve; }});
        const slow = answer(200, {json.dumps(OK_BODY)});
        slow.json = async () => {{ await gate; return {json.dumps(OK_BODY)}; }};
        let sent = 0;
        globalThis.fetch = async () => {{ sent++; return slow; }};
        const first = submitSample();
        const second = submitSample();
        const during = {{ sent, disabled: els['submit-btn'].disabled, text: els['submit-btn'].textContent }};
        release();
        await first; await second;
        // and when it is over the next click goes through
        await submitSample();
        out({{ during, sent, rendered: rendered.length, disabled: els['submit-btn'].disabled }});
    """)
    assert out["during"] == {"sent": 1, "disabled": True, "text": "Detonating..."}
    assert out["sent"] == 2 and out["rendered"] == 2 and out["disabled"] is False


@needs_node
def test_a_declined_confirm_frees_the_button_for_the_next_click():
    out = run(f"""
        answers = [[409, {json.dumps(REFUSED)}], [409, {json.dumps(REFUSED)}], [200, {json.dumps(OK_BODY)}]];
        yes = false;
        await submitSample();
        yes = true;
        await submitSample();
        out({{ posts: posts.map(p => p.ack), rendered: rendered.length }});
    """)
    assert out["posts"] == [None, None, "1"] and out["rendered"] == 1


# --- The LitterBox tab ----------------------------------------------------------

@needs_node
def test_the_litterbox_dynamic_run_asks_once_and_resends_with_the_query_string():
    out = run(f"""
        answers = [[409, {json.dumps(REFUSED)}], [200, {{ ok: true }}]];
        await lbRunAnalysis('dynamic', 'abc123');
        out({{ posts, asked, toasts: toasts.map(t => t[0]) }});
    """)
    assert [p["url"] for p in out["posts"]] == ["/api/litterbox/analyze/dynamic/abc123",
                                                "/api/litterbox/analyze/dynamic/abc123?acknowledge_posture=1"]
    assert [p["method"] for p in out["posts"]] == ["POST", "POST"]
    assert out["asked"] == [ASKED]
    assert out["toasts"][-1] == "success"


@needs_node
def test_the_litterbox_dynamic_run_does_not_loop_and_a_no_starts_nothing():
    again = run(f"""
        answers = [[409, {json.dumps(REFUSED)}], [409, {json.dumps(REFUSED)}], [409, {json.dumps(REFUSED)}]];
        await lbRunAnalysis('dynamic', 'abc123');
        out({{ posts, asked, toasts: toasts.map(t => t[0]) }});
    """)
    assert len(again["posts"]) == 2 and len(again["asked"]) == 1
    assert again["toasts"][-1] == "error"
    declined = run(f"""
        yes = false;
        answers = [[409, {json.dumps(REFUSED)}], [200, {{ ok: true }}]];
        await lbRunAnalysis('dynamic', 'abc123');
        out({{ posts, asked, toasts: toasts.map(t => t[0]) }});
    """)
    assert len(declined["posts"]) == 1 and len(declined["asked"]) == 1
    assert "success" not in declined["toasts"]


@needs_node
def test_the_litterbox_run_that_is_not_refused_is_not_asked_about():
    out = run("""
        answers = [[200, { ok: true }]];
        await lbRunAnalysis('static', 'abc123');
        out({ posts, asked });
    """)
    assert len(out["posts"]) == 1 and out["asked"] == []


# --- The result names its posture -------------------------------------------------

@needs_node
def test_the_result_names_the_workbench_posture_it_was_detonated_in():
    submission = {"stance": "workbench", "visible": ["testsigning", "kernel_debug"], "capable": [], "unread": [],
                  "read_at": "2026-12-03T10:00:00", "switches": dict(WORKBENCH, kernel_debug=True)}
    out = run(f"""
        out({{ workbench: submitPostureLine({json.dumps(submission)}),
               detonation: submitPostureLine({json.dumps(dict(submission, stance="detonation", visible=[]))}),
               capable: submitPostureLine({json.dumps(dict(submission, stance="capable", visible=[]))}),
               unread: submitPostureLine({json.dumps(dict(submission, stance="unread", visible=[]))}),
               none: submitPostureLine(null), missing: submitPostureLine(undefined) }});
    """)
    assert out["workbench"].count("Detonated in the workbench posture: ") == 1
    assert "test signing is on" in out["workbench"] and "KdDebuggerEnabled" in out["workbench"]
    assert out["detonation"] == out["capable"] == out["unread"] == out["none"] == out["missing"] == ""


def test_both_result_views_carry_the_line_of_the_posture():
    panels = _function_source("renderDetonationPanels")
    assert "submitPostureLine(data && data.submission_posture)" in panels
    view = _function_source("viewDetonationResult")
    assert "submitPostureLine(detData && detData.submission_posture)" in view


# --- Assets ---------------------------------------------------------------------

def test_the_assets_moved_on():
    html = _read(INDEX_HTML)
    for asset, minimum in (("style.css", 113), ("theme-cyberpunk.css", 44), ("app.js", 200)):
        version = int(re.search(rf"{re.escape(asset)}\?v=(\d+)", html).group(1))
        assert version >= minimum, f"{asset} was changed and kept its ?v="


def test_the_warning_is_not_red_and_uses_a_colour_both_themes_define():
    css = _read(STYLE_CSS)
    rules = re.findall(r"^\.submit-posture[^{]*\{[^}]*\}", css, re.M)
    assert rules, "no rule for the warning of the Submit tab"
    body = "\n".join(rules)
    assert "severity-medium" in body
    assert not re.search(r"critical|accent-red", body, re.I)
