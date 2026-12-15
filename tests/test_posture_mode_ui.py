"""The posture card of the DASHBOARD and its one warning (static/js/app.js, #dashboard-posture of index.html).

What these tests hold the card to:

  * a posture said without what it means for the work: next to the stance and the six switches the card says
    what works right now and what does not - PPL through kd (/api/ppl/status), the KERNEL views (the kd probe
    of /api/kd/status) and whether a submission needs acknowledge_posture.
  * a button that switches without saying what it does. A press opens exactly one warning, which names the
    switches that change relative to the current mode, what then stops and starts working, that the box restarts
    and open sessions end, and that Secure Boot and the TPM are the host's step and stay untouched.
  * a switch that runs before the warning was accepted, or while a detonation is under way: the button is
    disabled with its reason, and Cancel posts nothing.
  * a "restarting" that claims the new state before the box was gone: the card waits for another instance of
    the web UI (`instance` of /api/posture/mode) before it says what the box is now.
"""

import json
import re

from test_drivers_ui import _posture, _run_node
from test_frontend import _function_source, needs_node
from test_theme import INDEX_HTML, STYLE_CSS, _const_source, _read, _rules

WORKBENCH = dict(secure_boot=False, hvci=False, blocklist=False, testsigning=True, kernel_debug=True, makemeppl=False)
CAPABLE = dict(WORKBENCH, testsigning=False, kernel_debug=False, blocklist=True)
DETONATION = dict(secure_boot=True, hvci=True, blocklist=True, testsigning=False, kernel_debug=False, makemeppl=False)

PPL_READY = {"grant": {"via": "kd", "ready": True, "reason": None}}
PPL_CLOSED = {"grant": {"via": "kd", "ready": False, "reason": "kernel debugging is off <now>"}}
KD_REFUSED = {"probe": {"verdict": "refused", "reason": "the debugger 10.0.19041.685 is too old"}}
KD_WORKS = {"probe": {"verdict": "works", "reason": None}}

FUNCTIONS = ["dashboardPostureWorks", "dashboardPostureHtml", "postureModeWarning", "postureModeWord",
             "postureModeBlocked", "postureModeIsBack"]


def _plan(mode, changes, after, refused=None, busy=None, instance="one"):
    return {"target": mode, "mode": mode, "changes": changes, "after": after, "refused": refused, "busy": busy,
            "switching": None, "unavailable": None, "instance": instance}


OFF_CHANGES = [{"switch": "testsigning", "label": "Test signing", "now": True, "after": False},
               {"switch": "kernel_debug", "label": "Kernel debugging", "now": True, "after": False},
               {"switch": "blocklist", "label": "MS driver blocklist", "now": False, "after": True}]
ON_CHANGES = [{"switch": "testsigning", "label": "Test signing", "now": False, "after": True},
              {"switch": "kernel_debug", "label": "Kernel debugging", "now": False, "after": True},
              {"switch": "blocklist", "label": "MS driver blocklist", "now": True, "after": False}]
OFF = _plan("off", OFF_CHANGES, "capable")
ON = _plan("on", ON_CHANGES, "workbench")


def _view(posture, mode, ppl=PPL_READY, kd=KD_REFUSED, **extra):
    return dict({"posture": _posture(**posture), "ppl": ppl, "kd": kd, "mode": mode, "restarting": None,
                 "error": ""}, **extra)


CONSTS = "\n".join(_const_source(name) for name in ("POSTURE_MODE_POLL_MS", "POSTURE_MODE_ASK_MS", "POSTURE_MODE_SLOW_S"))


def _card(view):
    return _run_node(FUNCTIONS + ["postureModeClock"], "out(dashboardPostureHtml(%s));" % json.dumps(view), CONSTS)


def _warning(view):
    return _run_node(FUNCTIONS, "out(postureModeWarning(%s));" % json.dumps(view))


def _text(html):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html)).strip()


def _works(view):
    return {w["key"]: w for w in _run_node(FUNCTIONS, "out(dashboardPostureWorks(%s));" % json.dumps(view))}


# --- the card ------------------------------------------------------------------------------------------------------

def test_the_dashboard_has_a_slot_for_the_card_above_its_tiles():
    html = _read(INDEX_HTML)
    body = html[html.index('id="dashboard-body"'):]
    assert 0 <= body.index('id="dashboard-posture"') < body.index('id="dashboard-stats"')


def test_the_dashboard_refresh_reads_the_card():
    refresh = _function_source("refreshDashboard")
    # measured on the VM: right after a boot /api/status waits for services that are still starting, and a card
    # asked after it stood empty for half a minute
    assert 0 <= refresh.index("refreshDashboardPosture(") < refresh.index("fetch('/api/status')")
    reader = _function_source("refreshDashboardPosture")
    for route in ("/api/posture", "/api/ppl/status", "/api/kd/status", "/api/posture/mode"):
        assert "'%s'" % route in reader, route


@needs_node
def test_the_card_says_the_stance_and_carries_the_six_switches():
    html = _card(_view(WORKBENCH, OFF))
    assert re.search(r'<div class="dashboard-posture" data-stance="workbench"', html), html
    assert 'class="dashboard-posture-stance">workbench<' in html
    assert html.count('class="drivers-posture-chip"') == 6
    for label in ("Secure Boot", "HVCI", "MS driver blocklist", "Test signing", "Kernel debugging", "MakeMePPL"):
        assert label in html, label


@needs_node
def test_each_of_the_four_stances_is_said():
    assert 'data-stance="capable"' in _card(_view(CAPABLE, ON))
    assert 'data-stance="detonation"' in _card(_view(DETONATION, ON))
    unread = _card(_view(dict(CAPABLE, kernel_debug=None), ON))
    assert 'data-stance="unread"' in unread and 'class="dashboard-posture-stance">unread<' in unread


@needs_node
def test_what_works_names_ppl_the_kernel_views_and_the_acknowledgement():
    works = _works(_view(WORKBENCH, OFF))
    assert list(works) == ["ppl", "kernel", "drivers", "submit"]
    assert works["ppl"]["ok"] is True and "kd" in works["ppl"]["label"]
    assert works["kernel"]["ok"] is False and "too old" in works["kernel"]["said"]
    assert works["drivers"]["ok"] is True
    assert works["submit"]["ok"] is False and "acknowledge_posture" in works["submit"]["said"]
    capable = _works(_view(CAPABLE, ON, ppl=PPL_CLOSED, kd=KD_WORKS))
    assert capable["ppl"]["ok"] is False and "kernel debugging is off" in capable["ppl"]["said"]
    assert capable["kernel"]["ok"] is False, "a probe that worked once does not open kd with /debug off"
    assert capable["drivers"]["ok"] is False
    assert capable["submit"]["ok"] is True and "acknowledge_posture" in capable["submit"]["said"]
    assert _works(_view(WORKBENCH, OFF, kd=KD_WORKS))["kernel"]["ok"] is True


@needs_node
def test_the_card_shows_what_works_with_reasons_escaped():
    html = _card(_view(CAPABLE, ON, ppl=PPL_CLOSED))
    assert 'class="dashboard-posture-works"' in html
    assert html.count('<li data-ok="') == 4
    assert "&lt;now&gt;" in html and "<now>" not in html


@needs_node
def test_the_button_goes_to_the_other_mode():
    off = _card(_view(WORKBENCH, OFF))
    button = re.search(r'<button[^>]*id="dashboard-posture-switch"[^>]*>([^<]*)</button>', off)
    assert button, off
    assert "Leave the workbench posture" in button.group(1)
    assert "onclick=\"postureModeSwitch()\"" in button.group(0) and "disabled" not in button.group(0)
    on = _card(_view(CAPABLE, ON))
    assert "Switch to the workbench posture" in re.search(
        r'<button[^>]*id="dashboard-posture-switch"[^>]*>([^<]*)</button>', on).group(1)


@needs_node
def test_on_is_disabled_with_its_reason_while_secure_boot_is_on():
    reason = "Secure Boot is on <and> stays on until the TPM is switched off in UTM"
    html = _card(_view(DETONATION, _plan("on", ON_CHANGES, "workbench", refused=reason)))
    button = re.search(r'<button[^>]*id="dashboard-posture-switch"[^>]*>', html).group(0)
    assert " disabled" in button
    assert "Secure Boot is on &lt;and&gt;" in html
    assert re.search(r'class="dashboard-posture-reason"[^>]*>[^<]*Secure Boot is on', html)


@needs_node
def test_a_detonation_under_way_disables_the_button_with_its_reason():
    html = _card(_view(WORKBENCH, _plan("off", OFF_CHANGES, "capable",
                                        busy="The posture cannot be switched while a network session runs.")))
    assert " disabled" in re.search(r'<button[^>]*id="dashboard-posture-switch"[^>]*>', html).group(0)
    assert "while a network session runs" in _text(html)


@needs_node
def test_a_box_that_cannot_run_the_script_disables_the_button():
    plan = dict(OFF, unavailable="the script is not there")
    html = _card(_view(WORKBENCH, plan))
    assert " disabled" in re.search(r'<button[^>]*id="dashboard-posture-switch"[^>]*>', html).group(0)
    assert "the script is not there" in html


@needs_node
def test_restarting_says_so_and_names_no_state_yet():
    html = _card(_view(WORKBENCH, OFF, restarting={"mode": "off", "since": 0, "elapsed": 72, "instance": "one"}))
    assert 'data-stance="restarting"' in html
    text = _text(html)
    assert "Restarting" in text and "1:12" in text and "web UI is back" in text
    assert "dashboard-posture-stance" not in html and "drivers-posture-chip" not in html, "no state before it is read"
    assert 'id="dashboard-posture-switch"' not in html


@needs_node
def test_a_posture_that_could_not_be_read_is_said():
    html = _card(dict(_view(WORKBENCH, OFF), posture=None, error="Connection lost"))
    assert 'data-stance="unread"' in html and "Connection lost" in html


@needs_node
def test_the_web_ui_is_back_only_as_another_instance():
    r = _run_node(FUNCTIONS, """out([
        postureModeIsBack({instance: 'one'}, {instance: 'one'}),
        postureModeIsBack({instance: 'one'}, {instance: 'two'}),
        postureModeIsBack({instance: 'one'}, null),
        postureModeIsBack({instance: 'one'}, {})]);""")
    assert r == [False, True, False, False]


# --- the one warning -------------------------------------------------------------------------------------------

@needs_node
def test_the_off_warning_names_the_three_switches_from_now_to_after():
    w = _warning(_view(WORKBENCH, OFF))
    assert w["danger"] is True
    assert "Leave the workbench posture" in w["title"] and "restart" in w["title"].lower()
    assert [(i["name"], i["from"], i["to"]) for i in w["items"]] == [
        ("Test signing", "on", "off"), ("Kernel debugging", "on", "off"), ("MS driver blocklist", "off", "on")]


@needs_node
def test_the_on_warning_names_only_the_switches_that_change():
    plan = _plan("on", ON_CHANGES[:2], "workbench")
    w = _warning(_view(dict(CAPABLE, blocklist=False), plan))
    assert [i["name"] for i in w["items"]] == ["Test signing", "Kernel debugging"]
    assert "Switch to the workbench posture" in w["title"]


def _sections(w):
    return {s["title"]: " | ".join(s["lines"]) for s in w["sections"]}


@needs_node
def test_the_off_warning_says_what_stops_and_what_starts():
    s = _sections(_warning(_view(WORKBENCH, OFF, kd=KD_WORKS)))
    assert "PPL through kd" in s["Stops working"] and "KERNEL views" in s["Stops working"]
    assert "Test-signed drivers" in s["Stops working"]
    assert "acknowledge_posture" in s["Starts working"]


@needs_node
def test_a_capability_that_does_not_work_now_does_not_stop():
    s = _sections(_warning(_view(WORKBENCH, OFF, kd=KD_REFUSED)))
    assert "KERNEL views" not in s["Stops working"], "the probe refused kd: they do not work now"


@needs_node
def test_the_on_warning_says_what_starts_and_what_stops():
    s = _sections(_warning(_view(CAPABLE, ON, ppl=PPL_CLOSED, kd=KD_WORKS)))
    assert "PPL through kd" in s["Starts working"] and "KERNEL views" in s["Starts working"]
    assert "Test-signed drivers" in s["Starts working"]
    assert "acknowledge_posture" in s["Stops working"]


@needs_node
def test_the_warning_says_the_box_restarts_and_sessions_end():
    for view in (_view(WORKBENCH, OFF), _view(CAPABLE, ON)):
        message = _warning(view)["message"]
        assert "restarts" in message and "sessions end" in message


@needs_node
def test_off_says_secure_boot_stays_untouched_and_the_box_stays_capable_until_the_tpm():
    s = _sections(_warning(_view(WORKBENCH, OFF)))
    said = s["Secure Boot and TPM"]
    assert "host" in said and "untouched" in said
    assert "capable" in said and "TPM" in said and "UTM" in said


@needs_node
def test_on_says_secure_boot_stays_untouched_too():
    said = _sections(_warning(_view(CAPABLE, ON)))["Secure Boot and TPM"]
    assert "host" in said and "untouched" in said


# --- the press -------------------------------------------------------------------------------------------------

PRESS_PRELUDE = r"""
const posts = [];
const questions = [];
let confirmAnswer = %s;
let modeAnswer = %s;
let postAnswer = %s;
let waited = 0;
globalThis.tdcConfirm = async options => { questions.push(options); return confirmAnswer; };
globalThis.showToast = () => {};
globalThis.fetch = async (url, options) => {
    if (options && options.method === 'POST') {
        posts.push({ url, body: JSON.parse(options.body) });
        if (postAnswer === 'throw') throw new Error('the box went away');
        return { ok: postAnswer.status < 300, status: postAnswer.status, json: async () => postAnswer.body };
    }
    return { ok: true, status: 200, json: async () => modeAnswer };
};
let postureModeState = { posture: null, ppl: null, kd: null, mode: null, restarting: null, error: '' };
globalThis.renderDashboardPosture = () => {};
globalThis.refreshDashboardPosture = async () => {};
globalThis.postureModeWaitBack = () => { waited += 1; };
"""


def _press(confirm, mode=OFF, post=None, posture=WORKBENCH):
    post = post or {"status": 202, "body": {"restarting": True, "mode": "off"}}
    prelude = PRESS_PRELUDE % (json.dumps(confirm), json.dumps(mode), json.dumps(post))
    script = """(async () => {
        postureModeState.posture = %s; postureModeState.mode = modeAnswer;
        postureModeState.ppl = %s; postureModeState.kd = %s;
        await postureModeSwitch();
        out({ posts, questions: questions.length, waited, restarting: postureModeState.restarting });
    })();""" % (json.dumps(_posture(**posture)), json.dumps(PPL_READY), json.dumps(KD_REFUSED))
    return _run_node(FUNCTIONS + ["postureModeSwitch"], script, prelude)


@needs_node
def test_a_press_asks_exactly_once_and_cancel_posts_nothing():
    r = _press(False)
    assert r["questions"] == 1 and r["posts"] == [] and r["waited"] == 0 and r["restarting"] is None


@needs_node
def test_an_accepted_warning_posts_the_mode_and_waits_for_the_restart():
    r = _press(True)
    assert r["questions"] == 1
    assert r["posts"] == [{"url": "/api/posture/mode", "body": {"mode": "off", "accepted": True}}]
    assert r["waited"] == 1 and r["restarting"]["mode"] == "off" and r["restarting"]["instance"] == "one"


@needs_node
def test_a_refused_press_says_why_and_does_not_wait():
    r = _press(True, post={"status": 409, "body": {"error": "a network session runs", "busy": True}})
    assert r["waited"] == 0 and r["restarting"] is None


@needs_node
def test_an_answer_cut_off_by_the_restart_still_waits():
    r = _press(True, post="throw")
    assert r["waited"] == 1 and r["restarting"]["mode"] == "off"


@needs_node
def test_a_disabled_mode_asks_nothing_and_posts_nothing():
    r = _press(True, mode=_plan("on", ON_CHANGES, "workbench", refused="Secure Boot is on"), posture=DETONATION)
    assert r["questions"] == 0 and r["posts"] == []


def test_the_warning_goes_through_the_themed_dialog_once():
    source = _function_source("postureModeSwitch")
    assert source.count("tdcConfirm(") == 1 and "window.confirm" not in source and "confirm(" not in source.replace(
        "tdcConfirm(", "")


@needs_node
def test_the_dialog_draws_the_sections_of_the_warning():
    """tdcConfirm takes `sections` ({title, lines}) beside its items, each as text, never as markup."""
    prelude = r"""
    const made = [];
    const mk = tag => { const el = { tag, className: '', id: '', textContent: '', children: [], attrs: {},
        setAttribute(k, v) { this.attrs[k] = v; }, appendChild(c) { this.children.push(c); return c; },
        addEventListener() {}, remove() {}, focus() {}, set innerHTML(v) { this._html = v; } }; made.push(el); return el; };
    globalThis.document = { createElement: mk, activeElement: null, addEventListener() {}, removeEventListener() {},
        body: { appendChild() {} }, getElementById: () => null };
    let tdcConfirmClose = null;
    globalThis.skullButtonSvg = () => '';
    """
    script = """tdcConfirm({ title: 'T', message: 'M', items: [], sections: [
        { title: 'Stops working', lines: ['PPL <b>', 'KERNEL'] }] });
        out(made.map(el => ({ tag: el.tag, className: el.className, text: el.textContent })));"""
    made = _run_node(["tdcConfirm"], script, prelude)
    heads = [m for m in made if m["className"] == "tdc-confirm-section-title"]
    assert [h["text"] for h in heads] == ["Stops working"]
    lines = [m["text"] for m in made if m["className"] == "tdc-confirm-section-line"]
    assert lines == ["PPL <b>", "KERNEL"]


def test_the_card_takes_its_colours_from_the_posture_variables():
    rules = _rules(STYLE_CSS)
    assert '.dashboard-posture[data-stance="workbench"]' in rules
    assert "--severity-critical" in rules['.dashboard-posture[data-stance="workbench"]']
    assert "--drivers-posture-capable" in rules['.dashboard-posture[data-stance="capable"]']


def test_the_card_stands_in_the_same_margins_as_the_tiles_under_it():
    rules = _rules(STYLE_CSS)
    stats = re.search(r"padding:\s*16px 20px", rules[".dashboard-stats"])
    assert stats, rules[".dashboard-stats"]
    assert re.search(r"padding:\s*16px 20px 0", rules[".dashboard-posture-slot"])
    assert "margin-bottom" not in rules[".dashboard-posture"]


@needs_node
def test_the_clock_of_the_restart_runs_while_the_box_does_not_answer():
    """Measured on the VM: the card stood at 0:00 while the request to the box that was down hung. Each tick shows
    its time before it asks, and a question is given up after a few seconds."""
    prelude = r"""
    let now = 1000;
    Date.now = () => now;
    const ticks = [];
    globalThis.setTimeout = (fn, ms) => { ticks.push(fn); return ticks.length; };
    const asked = [];
    globalThis.fetch = (url, options) => { asked.push(options || {}); return new Promise(() => {}); };
    const shown = [];
    let postureModeState = { restarting: { mode: 'off', since: 1000, elapsed: 0, instance: 'one' } };
    globalThis.renderDashboardPosture = () => shown.push(postureModeState.restarting.elapsed);
    globalThis.refreshDashboardPosture = async () => {};
    globalThis.showToast = () => {};
    """
    script = """
    postureModeWaitBack();
    now = 1000 + 47000;
    ticks.shift()();
    setImmediate(() => out({ shown, signal: asked.length === 1 && !!asked[0].signal }));
    """
    r = _run_node(FUNCTIONS + ["postureModeWaitBack", "postureModeJson"], script, prelude + CONSTS)
    assert r["shown"] == [47], r
    assert r["signal"] is True
