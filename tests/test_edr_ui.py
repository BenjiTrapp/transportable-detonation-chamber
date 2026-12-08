"""The EDR HUNTING tab (block EDR HUNTING of static/js/app.js, #tab-edr of index.html).

The tab shows an EDR as a product: its parts with the rule that found each one, their
state and the verdict of their signature, what Sysmon recorded of its processes, what the
stored syscall measurements say it hooks, and the two views that are closed. Most of these
tests are about ways of saying one of those things wrongly:

  * `expected` ("the source was read and does not have it") and `unread` ("nobody could
    look", with the reason) worded alike. They are two different sentences, and one is a
    finding.
  * a signature nobody checked reading as a signature that matched, and the mismatch - a
    file under the right name signed by someone else - sitting among the quiet rows
    instead of on top.
  * `match` or `attested` painted in a success colour. A signature that matches says the
    file is what its name says, not that it is harmless.
  * the closed INSIDE and KERNEL views offering a button, or a hint that one works.
  * a banner of this tab that says something other than the banner of DRIVERS: it is the
    same function over the same /api/posture, and EDR HUNTING works out no posture of its own.
  * a name, path, signer or reason from the box (a service writes its own ImagePath, a
    process its own image) reaching the page as markup.
  * a script that reads an element the page does not have, an asset that changed and kept
    its `?v=`, a tab out of its place in the three lists that must agree.
"""

import json
import os
import re

from test_drivers_ui import (ELEMENT_IDS as DRIVERS_ELEMENT_IDS, POSTURE_FIELDS, SUCCESS_COLOURS, RED_COLOURS, _posture)
from test_frontend import SOURCE, _run_node as _run, needs_node
from test_theme import (INDEX_HTML, STYLE_CSS, THEME_CSS, _cyberpunk_palette, _contrast, _raw, _read,
                        _root_values, _rules, _same_value, _strip_comments, _tab_markup, _const_source)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
README = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()

OUT = "const out = value => console.log(JSON.stringify(value));\n"

EDR_FUNCTION_NAME = re.compile(r"^(?:async )?function (edr\w*)\(", re.M)
EDR_FUNCTIONS = list(dict.fromkeys(EDR_FUNCTION_NAME.findall(SOURCE)))
BLOCK_CONSTS = ["EDR_STATE_WORDS", "EDR_VERDICT_WORDS", "EDR_HOOK_WORDS", "EDR_DEFINITION_FIELDS",
                "EDR_BEHAVIOUR_MAX"]
DRIVERS_CONSTS = ["DRIVER_POSTURE", "DRIVER_POSTURE_SAID"]
# The state of the kernel debugger, which the KERNEL section reads
KERNEL_CONSTS = ["kdState", "KD_VERDICT_SAID", "KD_SAID_LOCAL", "KD_QUERY_ARGUMENT"]
# What every function of the block may call besides itself: the helpers of the page
HELPERS = ["escapeHtml", "jsArg", "cssToken", "formatAlertTime", "logsQuote", "driversPostureHtml",
           "driverPostureChips", "driverPostureStance",
           # The KERNEL section of this tab belongs to the KERNEL VIEWS block: it owns the
           # state, the questions and the answer, so this block hands the reasons over and
           # that block writes #edr-kernel. An element with two writers loses one of them.
           "kdRenderEdrPanel", "kdEdrReasonsHtml", "kdQueriesHtml", "kdQuery", "kdQueryLabel",
           "kdClosedHtml", "kdOutputHtml", "kdWorks", "kdStateHtml", "kdSwitchWord"]
# The functions of the page the block calls and the tests replace with a recorder
PAGE_CALLS = ["switchTab", "driverOpenDetail", "openProcessDetail", "openLogsTab", "showToast"]
BUILTIN_CALLS = ["String", "Number", "Boolean", "parseInt", "fetch", "encodeURIComponent", "confirm", "Promise",
                 "Set", "Map", "Date", "Error"]
# Arrow functions the block binds to a name inside one of its functions
LOCALS = ["list", "loud"]
KEYWORDS = ["if", "for", "while", "switch", "function", "catch", "return", "typeof", "await", "async", "new"]
ELEMENT_IDS = ["edr-posture", "edr-notice", "edr-rows", "edr-parts", "edr-behaviour", "edr-hooks", "edr-inside",
               "edr-kernel", "edr-definition", "edr-refresh", "edr-new", "edr-fold", "edr-list-head"]
FIELDS = ["processes", "drivers", "services", "minifilters", "paths", "signers", "modules"]


def _block():
    """The source of the EDR HUNTING block of app.js: from its banner to the end of the file."""
    banner = "// =============================================\n"
    head = banner + "// EDR HUNTING\n" + banner
    start = SOURCE.index(head)
    end = SOURCE.find(banner, start + len(head))
    return SOURCE[start:end if end != -1 else len(SOURCE)]


def _run_node(functions, script, prelude=""):
    consts = "\n".join(_const_source(c) for c in BLOCK_CONSTS + DRIVERS_CONSTS + KERNEL_CONSTS + ["edrState"])
    return _run(list(dict.fromkeys(HELPERS + list(functions))), script, OUT + consts + "\n" + prelude)


def _run_async(script, prelude=""):
    return _run_node(EDR_FUNCTIONS, "(async () => {\n" + script + "\n})();", prelude)


# Enough of the page for the functions that write into it, a recorder for the functions of the
# page the block calls, and a server that answers what the test says it answers.
PRELUDE = r"""
const classes = () => {
    const set = new Set();
    return { add: c => set.add(c), remove: c => set.delete(c),
             toggle: (c, on) => (on === undefined ? (set.has(c) ? set.delete(c) : set.add(c)) : on ? set.add(c) : set.delete(c)),
             contains: c => set.has(c) };
};
const els = {};
for (const id of %s) {
    els[id] = { id, innerHTML: '', textContent: '', value: '', hidden: false, title: '', disabled: false, open: false,
        dataset: {}, attrs: {}, classList: classes(), scrollTop: 0,
        setAttribute(k, v) { this.attrs[k] = String(v); },
        getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; } };
}
globalThis.document = { getElementById: id => els[id] || null, addEventListener() {} };
globalThis.state = { activeTab: 'edr', processes: {} };
const calls = [];
const jumps = [];
const toasts = [];
let answers = {};
globalThis.fetch = async (url, options) => {
    calls.push([url, options || null]);
    const answer = answers[(options && options.method || 'GET') + ' ' + url] || answers[url];
    if (!answer) return { ok: false, status: 404, json: async () => ({ error: 'no answer prepared for ' + url }) };
    if (answer.throws) throw new Error(answer.throws);
    return { ok: answer.status < 400, status: answer.status, json: async () => answer.data };
};
const answer = (url, status, data) => { answers[url] = { status, data }; };
globalThis.switchTab = name => { jumps.push(['switchTab', name]); };
globalThis.driverOpenDetail = id => { jumps.push(['driverOpenDetail', id]); return true; };
globalThis.openProcessDetail = pid => { jumps.push(['openProcessDetail', pid]); };
globalThis.showDetail = () => { jumps.push(['showDetail']); };
globalThis.openLogsTab = (...args) => { jumps.push(['openLogsTab', ...args]); return true; };
globalThis.showToast = (...args) => { toasts.push(args); };
globalThis.confirm = () => true;
""" % json.dumps(ELEMENT_IDS)


# --- The shapes of Task 3 --------------------------------------------------------------

DEFENDER = {"id": "defender", "name": "Microsoft Defender", "builtin": True,
            "processes": ["MsMpEng.exe", "NisSrv.exe"], "drivers": ["WdFilter.sys"], "services": ["WinDefend"],
            "minifilters": ["WdFilter"], "paths": [], "signers": ["Microsoft Corporation"],
            "modules": ["mpclient.dll"]}
OWN = {"id": "acme-edr", "name": "Acme EDR", "builtin": False, "processes": ["acme.exe"], "drivers": ["acme.sys"],
       "services": [], "minifilters": [], "paths": [r"C:\Acme\agent.exe"], "signers": ["Acme Inc"], "modules": []}


def _sig(verdict="match", subject="CN=Microsoft Windows Publisher, O=Microsoft Corporation",
         matched="Microsoft Corporation", detail=None):
    return {"verdict": verdict, "subject": subject, "matched": matched if verdict == "match" else None,
            "detail": detail}


def _part(**what):
    part = {"kind": "process", "name": "MsMpEng.exe", "state": "running",
            "basis": "named in the definition: process `MsMpEng.exe`",
            "path": r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe", "pid": 4242,
            "started": 1764700000.0, "protection": {"raw": "0x31", "type": "light", "signer": "antimalware",
                                                    "word": "PPL Antimalware"},
            "sha256": None, "service_state": None, "altitude": None, "frame": None, "instances": None,
            "unread_reason": None, "state_reason": None, "signature": _sig()}
    part.update(what)
    return part


def _dossier(*parts, **what):
    dossier = {"agent": DEFENDER, "parts": list(parts) or [_part()],
               "summary": {"found": 1, "expected": 0, "unread": 0,
                           "protection": {"raw": "0x31", "type": "light", "signer": "antimalware",
                                          "word": "PPL Antimalware"}, "loudest": "match"},
               "hooks": {"state": "no-measurement", "count": 0, "hits": [], "detail": "no syscall measurement is stored"},
               "closed": {"inside": ["The inside view needs PPL, which plan E grants through MakeMePPL."],
                          "kernel": ["The kernel view needs the local kernel debugger of plan D."]},
               "read_at": "2026-12-03T10:00:00+00:00",
               "sources": {"processes": None, "services": None, "minifilters": None, "drivers": None},
               "signature_error": None}
    dossier.update(what)
    return dossier


def _dossier_with(**what):
    return _dossier(_part(**what))


DOSSIER_WITH_MISMATCH_LAST = _dossier(
    _part(),
    _part(kind="driver", name="WdFilter.sys", state="loaded", path=r"C:\Windows\System32\drivers\wd\WdFilter.sys",
          pid=None, started=None, protection=None, basis="named in the definition: driver `WdFilter.sys`",
          signature=_sig("mismatch", subject="CN=Totally Other Ltd", detail="a file under this name signed by Totally Other Ltd")))
DOSSIER_EXPECTED_AND_UNREAD = _dossier(
    _part(kind="driver", name="WdBoot.sys", state="expected", path=None, pid=None, started=None, protection=None,
          basis="named in the definition: driver `WdBoot.sys`",
          signature=_sig("unread", detail="the part was not found, so there is no file to check")),
    _part(kind="minifilter", name="WdFilter", state="unread", path=None, pid=None, started=None, protection=None,
          basis="named in the definition: minifilter `WdFilter`", unread_reason="access denied",
          signature=_sig("unread", detail="access denied")))
DOSSIER_UNREAD_SIGNATURES = _dossier(
    _part(signature=_sig("unread", detail="the signature was not checked")),
    _part(kind="service", name="WinDefend", state="running", pid=None, started=None, protection=None,
          basis="named in the definition: service `WinDefend`",
          signature=_sig("unread", detail="the signature was not checked")))


def _texts(html):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html))


def _html(function, *arguments, state=""):
    """What `function(arguments)` returns, with `state` run first."""
    r = _run_node(EDR_FUNCTIONS, "%s\nout(%s(%s));" % (state, function, ", ".join(json.dumps(a) for a in arguments)),
                  PRELUDE)
    return r


def edr_parts_html(dossier):
    return _html("edrPartsHtml", dossier)


def edr_closed_html(closed, view=None):
    return _html("edrClosedHtml", closed, *([] if view is None else [view]))


def edr_definition_html(agent):
    return _html("edrDefinitionHtml", agent)


def edr_hooks_html(hooks, agent=None):
    return _html("edrHooksHtml", hooks, agent)


def edr_behaviour_html(dossier, pid="", events=None, error=""):
    return _html("edrBehaviourHtml", dossier, state="Object.assign(edrState, %s);" % json.dumps(
        {"behaviourPid": pid, "behaviour": events, "behaviourError": error}))


# --- Markup and wiring ----------------------------------------------------------------

def _nav_tabs(html):
    nav = re.search(r'<nav class="sidebar-tabs">(.*?)</nav>', html, re.S).group(1)
    return re.findall(r'data-tab="([^"]+)"', nav)


def test_the_tab_sits_right_after_drivers_and_is_called_edr_hunting():
    tabs = re.findall(r'data-tab="([^"]+)">([^<]+)</button>', _read(INDEX_HTML))
    i = [t for t, _ in tabs].index("drivers")
    assert tabs[i + 1] == ("edr", "EDR HUNTING")
    assert _nav_tabs(_read(INDEX_HTML)).index("edr") == _nav_tabs(_read(INDEX_HTML)).index("drivers") + 1


def test_the_tab_is_wired_into_switch_tab_after_drivers():
    body = SOURCE[SOURCE.index("function switchTab("):]
    body = body[:body.index("\n}\n")]
    drivers = body.index("if (tabName === 'drivers') driversTabShown();")
    assert re.search(r"if \(tabName === 'edr'\) edrTabShown\(\);", body[drivers:])


def test_the_tab_carries_the_kernel_workbench_eyebrow():
    markup = _tab_markup("edr")
    assert 'class="workbench-eyebrow">Kernel Workbench<' in markup
    header = markup[re.search(r'<div class="content-header[^"]*">', markup).start():]
    # the eyebrow stands over the title, and the two buttons are the ones the block reads
    assert header.index("workbench-eyebrow") < header.index("<h2")
    assert re.search(r'<h2 data-info="[^"]{20,300}">EDR hunting</h2>', markup)
    assert re.search(r'<button[^>]*id="edr-refresh"[^>]*onclick="edrRefresh\(\)"[^>]*>Refresh</button>', markup)
    assert re.search(r'<button[^>]*id="edr-new"[^>]*onclick="edrNew\(\)"[^>]*>NEW AGENT</button>', markup)


def test_the_banner_stands_over_the_work_area_and_announces_itself():
    markup = _tab_markup("edr")
    banner = re.search(r'<[^>]*id="edr-posture"[^>]*>', markup).group(0)
    assert 'role="status"' in banner
    assert markup.index('id="edr-posture"') < markup.index('id="edr-rows"')
    assert re.search(r'<[^>]*id="edr-notice"[^>]*role="status"', markup)


def test_the_work_area_has_the_agents_on_the_left_and_five_panels_on_the_right():
    markup = _tab_markup("edr")
    titles = re.findall(r'<section class="drivers-panel"[^>]*>\s*<div class="drivers-panel-head">\s*'
                        r'<h3 class="drivers-panel-title"[^>]*>([^<]+)</h3>', markup)
    assert titles == ["PARTS", "BEHAVIOUR", "HOOKS", "INSIDE", "KERNEL", "DEFINITION"], titles
    assert markup.index('id="edr-rows"') < markup.index('id="edr-parts"')
    places = [markup.index(f'id="{name}"') for name in
              ("edr-parts", "edr-behaviour", "edr-hooks", "edr-inside", "edr-kernel", "edr-definition")]
    assert places == sorted(places), "the five sections stand in the order of the design, the definition under them"
    # the definition folds, and the closed views do not carry a control
    assert re.search(r'<details[^>]*id="edr-fold"', markup)
    for closed in ("edr-inside", "edr-kernel"):
        body = re.search(r'<div[^>]*id="%s"[^>]*>(.*?)</div>' % closed, markup, re.S).group(1)
        assert "<button" not in body, closed
    # every panel title explains itself in one or two short sentences
    for text in re.findall(r'<h3 class="drivers-panel-title" data-info="([^"]+)"', markup):
        assert len(text) <= 300 and "<" not in text and "&" not in text and "${" not in text, text


def test_every_element_the_block_reads_is_in_the_page():
    markup = _tab_markup("edr")
    # the fields of the definition form are drawn by the block, not found in the page
    ids = set(re.findall(r"getElementById\('(edr-[\w-]+)'\)", _block())) - {"edr-def-name"}
    assert {"edr-rows", "edr-posture", "edr-parts", "edr-definition", "edr-notice"} <= ids
    page = set(re.findall(r'\bid="([^"]+)"', markup))
    assert not sorted(ids - page), sorted(ids - page)
    assert set(ELEMENT_IDS) <= page, sorted(set(ELEMENT_IDS) - page)
    handlers = set(re.findall(r'on\w+="(\w+)\(', markup))
    assert handlers and all(re.search(rf"^(async )?function {h}\(", SOURCE, re.M) for h in handlers), handlers
    for handler in re.findall(r'on\w+="[^"]*"', markup):
        assert "${" not in handler


def test_the_lists_of_the_tests_cover_the_whole_block():
    """Every function and constant of the block is reached by these tests: a function whose
    name the pattern does not match would be handed to node by none of them and called as
    undefined, or never called at all. And the block calls nothing but itself, the helpers
    the tests hand it and the builtins."""
    block = _block()
    functions = re.findall(r"^(?:async )?function (\w+)\(", block, re.M)
    assert sorted(functions) == sorted(EDR_FUNCTIONS), sorted(set(functions) ^ set(EDR_FUNCTIONS))
    consts = re.findall(r"^(?:const|let) (\w+) = ", block, re.M)
    assert sorted(consts) == sorted(BLOCK_CONSTS + ["edrState"]), sorted(set(consts) ^ set(BLOCK_CONSTS + ["edrState"]))
    code = re.sub(r"//[^\n]*", "", block)
    called = set(re.findall(r"(?<![\w.$])([A-Za-z_]\w*)\(", code))
    allowed = set(EDR_FUNCTIONS + HELPERS + PAGE_CALLS + BUILTIN_CALLS + KEYWORDS + LOCALS)
    assert not sorted(called - allowed), sorted(called - allowed)
    for name in HELPERS + PAGE_CALLS:
        assert re.search(rf"^(async )?function {name}\(", SOURCE, re.M), name


def test_the_block_follows_drivers_and_the_kernel_views_follow_it():
    """DRIVERS ends where this block begins, and this block takes nothing of DRIVERS but its helpers.

    KERNEL VIEWS is the block after this one (it fills the KERNEL panels of both tabs), so this
    one is no longer the last of the file - but nothing of it may stand after that banner.
    """
    banner = "// =============================================\n"
    head = banner + "// EDR HUNTING\n" + banner
    kernel = banner + "// KERNEL VIEWS\n" + banner
    assert SOURCE.index(head) > SOURCE.index("function driversTabShown(")
    assert SOURCE.count(head) == 1
    rest = SOURCE[SOURCE.index(head) + len(head):]
    assert rest.count(banner) == 2, "exactly one block follows: KERNEL VIEWS"
    assert SOURCE.index(kernel) > SOURCE.index(head)
    assert banner not in SOURCE[SOURCE.index(kernel) + len(kernel):], "KERNEL VIEWS is the last block"
    assert "edr-posture" not in DRIVERS_ELEMENT_IDS


def test_the_help_guide_carries_the_tab_and_the_readme_names_it():
    html = _read(INDEX_HTML)
    guide = html[html.index('id="help-usage"'):html.index('id="help-api"')]
    names = re.findall(r"<h4>([^<]+)</h4>", guide)
    assert names.index("EDR HUNTING") == names.index("DRIVERS") + 1, names
    entry = guide[guide.index("<h4>EDR HUNTING</h4>"):guide.index("<h4>LitterBox</h4>")]
    for part in ("expected", "not read", "signature", "INSIDE", "KERNEL"):
        assert part in entry, part
    assert "| **EDR HUNTING** |" in README and "<h4>EDR HUNTING</h4>" in html
    rows = re.findall(r"^\| \*\*([^*]+)\*\* \|", README[README.index("### Web UI Tabs"):], re.M)
    assert rows.index("EDR HUNTING") == rows.index("DRIVERS") + 1
    row = re.search(r"^\| \*\*EDR HUNTING\*\* \|.*$", README, re.M).group(0)
    assert "Nothing here loads, unloads or ends anything" in row


@needs_node
def test_the_assets_moved_on_with_their_versions():
    html = _read(INDEX_HTML)
    for asset, version in (("style.css", 113), ("theme-cyberpunk.css", 44), ("app.js", 192)):
        assert int(re.search(rf"{re.escape(asset)}\?v=(\d+)", html).group(1)) >= version, asset
    assert "theme-layout.css?v=14" in html


# --- The banner ------------------------------------------------------------------------

def _refresh(posture=None, posture_status=200, agents_answer=None, selected="", extra=""):
    script = """
      answer('/api/posture', %s, %s);
      answer('/api/edr/agents', 200, %s);
      answer('/api/edr/agents/defender', 200, { dossier: %s });
      edrState.selected = %s;
      %s
      await edrRefresh();
      out({ html: Object.fromEntries(Object.entries(els).map(([id, el]) => [id, el.innerHTML])),
            text: Object.fromEntries(Object.entries(els).map(([id, el]) => [id, el.textContent])),
            hidden: Object.fromEntries(Object.entries(els).map(([id, el]) => [id, el.hidden])),
            calls: calls.map(c => c[0]), state: { selected: edrState.selected, notice: edrState.notice,
                agentsError: edrState.agentsError } });
    """ % (posture_status, json.dumps(posture if posture is not None else _posture()),
           json.dumps(agents_answer if agents_answer is not None else _agents()), json.dumps(_dossier()),
           json.dumps(selected), extra)
    return _run_async(script, PRELUDE)


def _agents(*rows, **what):
    rows = rows or [{"id": "defender", "name": "Microsoft Defender", "builtin": True,
                     "summary": {"found": 5, "expected": 1, "unread": 0,
                                 "protection": {"raw": "0x31", "type": "light", "signer": "antimalware",
                                                "word": "PPL Antimalware"}, "loudest": "unread"}}]
    body = {"agents": list(rows), "read_at": "2026-12-03T10:00:00+00:00",
            "sources": {"processes": None, "services": None, "minifilters": None, "drivers": None}}
    body.update(what)
    return body


@needs_node
def test_the_banner_is_the_drivers_banner():
    """edrRefresh writes driversPostureHtml(posture) into #edr-posture, nothing of its own."""
    posture = _posture(testsigning=True)
    r = _refresh(posture=posture)
    expected = _run_node([], "out(driversPostureHtml(%s, ''));" % json.dumps(posture), PRELUDE)
    assert r["html"]["edr-posture"] == expected
    assert 'data-stance="workbench"' in expected, "the fixture is the workbench posture"
    for name in POSTURE_FIELDS:
        assert name in json.dumps(posture)


REAL_BOX = {"secure_boot": True, "hvci": False, "blocklist": True, "testsigning": False, "kernel_debug": False,
            "makemeppl": False}


@needs_node
def test_both_tabs_carry_the_same_eyebrow_and_the_same_banner():
    for tab in ("drivers", "edr"):
        markup = _tab_markup(tab)
        assert 'class="workbench-eyebrow">Kernel Workbench<' in markup, tab
        header = markup[re.search(r'<div class="content-header[^"]*">', markup).start():]
        assert header.index("workbench-eyebrow") < header.index("<h2"), tab
    posture = _posture(**REAL_BOX)
    r = _run_node(EDR_FUNCTIONS + ["driversRenderPosture"], """(async () => {
      globalThis.driversState = { posture: %s, postureError: '' };
      els['drivers-posture'] = { innerHTML: '' };
      answer('/api/posture', 200, %s);
      answer('/api/edr/agents', 200, %s);
      answer('/api/edr/agents/defender', 200, { dossier: %s });
      await edrRefresh();
      driversRenderPosture();
      out({ edr: els['edr-posture'].innerHTML, drivers: els['drivers-posture'].innerHTML });
    })();""" % (json.dumps(posture), json.dumps(posture), json.dumps(_agents()), json.dumps(_dossier())), PRELUDE)
    assert r["edr"] and r["edr"] == r["drivers"]
    # 6b adds the assertion that this banner carries data-stance="capable" (it needs C1)


@needs_node
def test_a_posture_that_could_not_be_read_goes_to_the_banner_as_its_error():
    r = _run_async("""
      answer('/api/posture', 500, { error: 'the posture is not readable' });
      answer('/api/edr/agents', 200, %s);
      await edrRefresh();
      out({ banner: els['edr-posture'].innerHTML, same: driversPostureHtml(null, 'the posture is not readable') });
    """ % json.dumps(_agents()), PRELUDE)
    assert r["banner"] == r["same"] and "the posture is not readable" in r["banner"]


# --- The words ----------------------------------------------------------------------------

@needs_node
def test_the_state_and_verdict_words_are_the_ones_of_the_design():
    r = _run_node([], "out({ states: EDR_STATE_WORDS, verdicts: EDR_VERDICT_WORDS, hooks: EDR_HOOK_WORDS });")
    assert r["states"] == {"running": "running", "loaded": "loaded", "present": "present, not running",
                           "expected": "expected, not found", "unread": "not read"}
    assert r["verdicts"] == {"match": "signed by {matched}", "attested": "Microsoft attestation only",
                             "mismatch": "signed by someone else", "unsigned": "unsigned",
                             "invalid": "signature invalid", "unread": "signature not checked", "n/a": "–"}
    assert r["hooks"] == {
        "no-measurement": "No syscall measurement is stored. A SCAN in SYSCALLS of a process this agent watches "
                          "is what would show its hooks.",
        "none-names-this-agent": "{count} stored measurements, none with a hook into a module of this agent.",
        "unread": "The scan history could not be read: {detail}"}


@needs_node
def test_a_found_part_whose_state_was_not_read_is_not_said_to_be_stopped():
    reason = "the state of this service was not read, so it is not known whether it runs"
    unknown = edr_parts_html(_dossier(_part(kind="service", name="WinDefend", state="present", pid=None,
                                            started=None, protection=None, state_reason=reason)))
    assert "present, state not read" in unknown and reason in unknown
    assert "present, not running" not in unknown
    known = edr_parts_html(_dossier(_part(kind="service", name="WinDefend", state="present", pid=None,
                                          started=None, protection=None, service_state="stopped")))
    assert "present, not running" in known and "state not read" not in known


@needs_node
def test_a_mismatch_is_the_loudest_line_of_the_dossier():
    html = edr_parts_html(DOSSIER_WITH_MISMATCH_LAST)
    assert html.index("signed by someone else") < html.index("signed by Microsoft Corporation")
    assert "edr-verdict-mismatch" in html
    # the order of the others is the order the dossier came in
    two = _dossier(_part(name="A.exe"), _part(name="B.exe", signature=_sig("mismatch", detail="x")), _part(name="C.exe"))
    names = re.findall(r'class="edr-part-name">([^<]+)<', edr_parts_html(two))
    assert names == ["B.exe", "A.exe", "C.exe"], names


@needs_node
def test_expected_and_unread_are_two_words():
    html = edr_parts_html(DOSSIER_EXPECTED_AND_UNREAD)
    assert "expected, not found" in html and "not read" in html and "access denied" in html
    one, two = re.findall(r'<li class="edr-part [^"]*".*?</li>', html, re.S)
    assert "expected, not found" in one and "not read" not in _texts(one)
    assert "not read" in _texts(two) and "expected, not found" not in two
    assert "edr-state-expected" in one and "edr-state-unread" in two
    # the reason belongs to the part that could not be looked at, and to no other
    assert "access denied" in two and "access denied" not in one


@needs_node
def test_an_unchecked_signature_never_reads_as_signed():
    html = edr_parts_html(DOSSIER_UNREAD_SIGNATURES)
    assert "signature not checked" in html
    assert "signed by" not in html
    assert "edr-verdict-unread" in html and "edr-verdict-match" not in html


@needs_node
def test_every_verdict_has_its_own_words_and_a_match_names_who_matched():
    words = {}
    for verdict in ("match", "attested", "mismatch", "unsigned", "invalid", "unread", "n/a"):
        part = _part(signature=_sig(verdict, detail="why"), kind="minifilter" if verdict == "n/a" else "process")
        words[verdict] = re.search(r'<span class="edr-verdict-word">([^<]*)</span>',
                                   edr_parts_html(_dossier(part))).group(1)
    assert words == {"match": "signed by Microsoft Corporation", "attested": "Microsoft attestation only",
                     "mismatch": "signed by someone else", "unsigned": "unsigned", "invalid": "signature invalid",
                     "unread": "signature not checked", "n/a": "–"}
    # the reason the server gives is on the page beside the word
    assert "why" in edr_parts_html(_dossier(_part(signature=_sig("invalid", detail="why"))))


@needs_node
def test_every_part_names_the_rule_that_found_it_and_its_state():
    parts = [_part(), _part(kind="service", name="WinDefend", state="present", pid=None, path=r"C:\x\svc.exe",
                            basis="named in the definition: service `WinDefend`", service_state="stopped"),
             _part(kind="minifilter", name="WdFilter", state="loaded", path=None, pid=None, protection=None,
                   basis="named in the definition: minifilter `WdFilter`", altitude="328010", frame="0", instances=6,
                   signature=_sig("n/a")),
             _part(kind="path", name="x.exe", state="present", pid=None, protection=None,
                   path=r"C:\Users\me\x.exe", basis="named by the user: `C:\\Users\\me\\x.exe`")]
    html = edr_parts_html(_dossier(*parts))
    for part in parts:
        assert part["basis"].replace("\\\\", "\\") in html.replace("&#39;", "'").replace("&quot;", '"') or \
            part["basis"] in html, part["basis"]
    assert "running" in html and "present, not running" in html and "loaded" in html
    # the facts of each kind
    for fact in ("4242", "PPL Antimalware", "0x31", "328010", "6", "stopped"):
        assert fact in html, fact
    # a protection nobody could read is "not read", never "none"
    unread = edr_parts_html(_dossier(_part(protection={"raw": None, "type": None, "signer": None, "word": "not read"})))
    assert "not read" in unread and ">none<" not in unread


@needs_node
def test_text_from_the_box_reaches_the_page_escaped():
    hostile = "<img src=x onerror=alert(1)>"
    part = _part(name=hostile + ".exe", basis="<b>", path="C:\\<script>.exe",
                 unread_reason=hostile, signature=_sig("mismatch", subject="O=<script>", detail="<script>alert(1)</script>"))
    html = edr_parts_html(_dossier(part, _part(state="unread", unread_reason=hostile,
                                               signature=_sig("unread", detail=hostile))))
    assert "<img" not in html and "<script>" not in html and "<b>" not in html and "&lt;img" in html
    # the part's own values never reach an inline handler unquoted either
    driver = _dossier_with(kind="driver", name=hostile, sha256="a" * 64, state="loaded")
    html = edr_parts_html(driver)
    assert "<img" not in html and "&lt;img" in html
    for handler in re.findall(r'on\w+="([^"]*)"', html):
        assert "<" not in handler and re.fullmatch(r"\w+\((&quot;[^&]*&quot;)?\)", handler), handler
    rows = _html("edrRowHtml", {"id": "x", "name": hostile, "builtin": False,
                                "summary": {"found": 0, "expected": 0, "unread": 0, "loudest": "unread",
                                            "protection": {"word": hostile}}}, False)
    assert "<img" not in rows and "&lt;img" in rows
    definition = edr_definition_html(dict(OWN, name=hostile, processes=[hostile]))
    assert "<img" not in definition and "&lt;img" in definition


@needs_node
def test_inside_and_kernel_offer_no_button():
    html = edr_closed_html({"inside": ["The inside view of plan E."], "kernel": ["The kernel view of plan D."]})
    assert "<button" not in html and "<a " not in html and "onclick" not in html
    assert "plan E" in html and "plan D" in html
    inside = edr_closed_html({"inside": ["The inside view of plan E."], "kernel": ["plan D"]}, "inside")
    assert "plan E" in inside and "plan D" not in inside
    assert not re.search(r"\b(coming|soon|will open|click|press)\b", inside, re.I), inside
    assert "closed" in inside.lower()


@needs_node
def test_a_driver_part_links_to_its_drivers_record():
    linked = edr_parts_html(_dossier_with(kind="driver", sha256="a" * 64, state="loaded"))
    assert "edrOpenDriver(" in linked and "a" * 64 in linked
    assert "not in the driver inventory yet" not in linked
    unlinked = edr_parts_html(_dossier_with(kind="driver", sha256=None, state="loaded"))
    assert "not in the driver inventory yet" in unlinked and "edrOpenDriver(" not in unlinked
    # a part that was not found has no record to link to, and no sentence about the inventory either
    gone = edr_parts_html(_dossier_with(kind="driver", sha256=None, state="expected", path=None))
    assert "edrOpenDriver(" not in gone and "not in the driver inventory yet" not in gone
    # and no other kind of part links anywhere
    assert "edrOpenDriver(" not in edr_parts_html(_dossier_with(kind="service", sha256="a" * 64))


@needs_node
def test_opening_a_drivers_record_switches_to_drivers_and_asks_for_that_record():
    r = _run_async("""
      const first = await edrOpenDriver(%s);
      out({ first, jumps });
    """ % json.dumps("a" * 64), PRELUDE)
    assert r["jumps"] == [["switchTab", "drivers"], ["driverOpenDetail", "a" * 64]]


# --- The definition ---------------------------------------------------------------------

@needs_node
def test_the_builtin_definition_is_read_only_and_an_own_one_editable():
    builtin, own = edr_definition_html(DEFENDER), edr_definition_html(OWN)
    assert "<input" not in builtin and "<textarea" not in builtin and "edrSave(" not in builtin
    assert "edrDelete(" not in builtin and "built-in" in builtin
    for value in ("MsMpEng.exe", "WdFilter.sys", "WinDefend", "Microsoft Corporation", "mpclient.dll"):
        assert value in builtin, value
    assert "edrSave(" in own and "edrDelete(" in own
    assert "<input" in own and own.count("<textarea") == len(FIELDS)
    for field in FIELDS:
        assert f'id="edr-def-{field}"' in own, field
    assert 'id="edr-def-name"' in own and "Acme EDR" in own and r"C:\Acme\agent.exe" in own
    # the delete names the agent it deletes
    assert re.search(r"edrDelete\(&quot;acme-edr&quot;\)", own)


@needs_node
def test_a_new_agent_has_an_empty_form_with_save_and_no_delete():
    blank = _html("edrDefinitionHtml", None)
    assert "edrSave(" in blank and "edrDelete(" not in blank
    assert blank.count("<textarea") == len(FIELDS) and 'id="edr-def-name"' in blank


@needs_node
def test_save_posts_the_definition_and_opens_the_agent_it_stored():
    r = _run_async("""
      els['edr-def-name'] = { value: ' Acme EDR ' };
      const values = %s;
      for (const [field, value] of Object.entries(values)) els['edr-def-' + field] = { value };
      edrState.editing = 'new';
      answer('POST /api/edr/agents', 200, { agent: %s });
      answer('/api/edr/agents', 200, %s);
      answer('/api/edr/agents/acme-edr', 200, { dossier: %s });
      answer('/api/posture', 200, %s);
      const ok = await edrSave();
      const post = calls.find(c => c[1] && c[1].method === 'POST');
      out({ ok, url: post[0], body: JSON.parse(post[1].body), headers: post[1].headers, editing: edrState.editing,
            selected: edrState.selected, notice: edrState.notice });
    """ % (json.dumps({"processes": " acme.exe\n\n AcmeSvc.exe \n", "drivers": "acme.sys", "services": "",
                       "minifilters": "", "paths": "", "signers": "Acme Inc\nAcme Ltd", "modules": "acme*.dll"}),
           json.dumps(OWN), json.dumps(_agents(*_agents()["agents"], {"id": "acme-edr", "name": "Acme EDR", "builtin": False,
                                                                     "summary": {"found": 0, "expected": 2, "unread": 0,
                                                                                 "protection": {"word": "no process running"},
                                                                                 "loudest": "unread"}})),
           json.dumps(_dossier(agent=OWN)), json.dumps(_posture())), PRELUDE)
    assert r["ok"] is True and r["url"] == "/api/edr/agents"
    assert r["body"] == {"name": "Acme EDR", "processes": ["acme.exe", "AcmeSvc.exe"], "drivers": ["acme.sys"],
                         "services": [], "minifilters": [], "paths": [], "signers": ["Acme Inc", "Acme Ltd"],
                         "modules": ["acme*.dll"]}, "a new agent names no id: the server derives it"
    assert r["headers"]["Content-Type"] == "application/json"
    assert r["editing"] == "" and r["selected"] == "acme-edr"


@needs_node
def test_saving_an_own_agent_keeps_its_id():
    r = _run_async("""
      els['edr-def-name'] = { value: 'Acme EDR' };
      for (const field of %s) els['edr-def-' + field] = { value: '' };
      els['edr-def-processes'] = { value: 'acme.exe' };
      edrState.selected = 'acme-edr';
      edrState.dossier = { agent: %s };
      answer('POST /api/edr/agents', 200, { agent: %s });
      await edrSave();
      out(JSON.parse(calls.find(c => c[1] && c[1].method === 'POST')[1].body));
    """ % (json.dumps(FIELDS), json.dumps(OWN), json.dumps(OWN)), PRELUDE)
    assert r["id"] == "acme-edr" and r["name"] == "Acme EDR"


@needs_node
def test_a_definition_the_server_refuses_says_why_and_keeps_what_was_typed():
    r = _run_async("""
      els['edr-def-name'] = { value: 'defender' };
      for (const field of %s) els['edr-def-' + field] = { value: 'x' };
      edrState.editing = 'new';
      els['edr-definition'].innerHTML = 'what was typed';
      answer('POST /api/edr/agents', 409, { error: 'the built-in agent cannot be replaced' });
      const ok = await edrSave();
      out({ ok, notice: els['edr-notice'].textContent, hidden: els['edr-notice'].hidden, editing: edrState.editing,
            form: els['edr-definition'].innerHTML, toast: toasts.map(t => t[0]) });
    """ % json.dumps(FIELDS), PRELUDE)
    assert r["ok"] is False and "the built-in agent cannot be replaced" in r["notice"] and r["hidden"] is False
    assert r["editing"] == "new" and r["form"] == "what was typed", "the form is not drawn again over the text"


@needs_node
def test_delete_asks_first_and_only_deletes_an_own_agent():
    r = _run_async("""
      edrState.selected = 'acme-edr';
      edrState.dossier = { agent: %s };
      answer('DELETE /api/edr/agents/acme-edr', 200, { deleted: 'acme-edr' });
      answer('/api/edr/agents', 200, %s);
      answer('/api/edr/agents/defender', 200, { dossier: %s });
      answer('/api/posture', 200, %s);
      let asked = 0;
      globalThis.confirm = question => { asked++; globalThis.said = question; return false; };
      const declined = await edrDelete('acme-edr');
      const callsAfterNo = calls.filter(c => c[1] && c[1].method === 'DELETE').length;
      globalThis.confirm = () => true;
      const ok = await edrDelete('acme-edr');
      out({ asked, said: globalThis.said, declined, callsAfterNo, ok, selected: edrState.selected,
            deletes: calls.filter(c => c[1] && c[1].method === 'DELETE').map(c => c[0]) });
    """ % (json.dumps(OWN), json.dumps(_agents()), json.dumps(_dossier()), json.dumps(_posture())), PRELUDE)
    assert r["asked"] == 1 and "Acme EDR" in r["said"] and r["declined"] is False and r["callsAfterNo"] == 0
    assert r["ok"] is True and r["deletes"] == ["/api/edr/agents/acme-edr"]
    assert r["selected"] != "acme-edr"


# --- The dossier: opening, sources and notices -------------------------------------------------

@needs_node
def test_opening_an_agent_asks_for_its_dossier_and_writes_the_five_sections():
    r = _run_async("""
      answer('/api/edr/agents/defender', 200, { dossier: %s });
      const ok = await edrOpen('defender');
      out({ ok, urls: calls.map(c => c[0]),
            parts: els['edr-parts'].innerHTML, behaviour: els['edr-behaviour'].innerHTML,
            hooks: els['edr-hooks'].innerHTML, inside: els['edr-inside'].innerHTML,
            kernel: els['edr-kernel'].innerHTML, definition: els['edr-definition'].innerHTML });
    """ % json.dumps(_dossier()), PRELUDE)
    assert r["ok"] is True and r["urls"] == ["/api/edr/agents/defender"]
    assert "MsMpEng.exe" in r["parts"] and "Choose a running process in PARTS" in r["behaviour"]
    assert "No syscall measurement is stored" in r["hooks"]
    assert "plan E" in r["inside"] and "plan D" in r["kernel"] and "plan D" not in r["inside"]
    assert "Microsoft Corporation" in r["definition"]


@needs_node
def test_the_dossier_that_cannot_be_read_says_so_and_not_that_there_are_no_parts():
    r = _run_async("""
      answer('/api/edr/agents/acme-edr', 404, { error: 'agent `acme-edr` could not be read: the store of own agents is broken',
                                              agents_error: '/x/agents.json is not JSON' });
      const ok = await edrOpen('acme-edr');
      out({ ok, parts: els['edr-parts'].innerHTML, notice: els['edr-notice'].textContent });
    """, PRELUDE)
    assert r["ok"] is False
    assert "could not be read" in r["parts"] and "the store of own agents is broken" in r["parts"]
    assert "No part" not in r["parts"] and "not found" not in r["parts"]
    assert "agents.json is not JSON" in r["notice"]


@needs_node
def test_a_broken_store_is_a_notice_and_defender_stays():
    store = "/x/agents.json is not JSON: Expecting value"
    r = _refresh(agents_answer=_agents(agents_error=store), selected="defender")
    assert store in r["text"]["edr-notice"] and r["hidden"]["edr-notice"] is False
    assert "Microsoft Defender" in r["html"]["edr-rows"] and "built-in" in r["html"]["edr-rows"]
    assert "MsMpEng.exe" in r["html"]["edr-parts"], "Defender's dossier is still drawn"
    # the dossier of Defender carries the same reason, and shows it as a notice as well
    r = _run_async("""
      answer('/api/edr/agents/defender', 200, { dossier: %s, agents_error: %s });
      await edrOpen('defender');
      out({ notice: els['edr-notice'].textContent, parts: els['edr-parts'].innerHTML });
    """ % (json.dumps(_dossier()), json.dumps(store)), PRELUDE)
    assert store in r["notice"] and "MsMpEng.exe" in r["parts"]


@needs_node
def test_a_notice_that_no_longer_holds_is_taken_away():
    r = _run_async("""
      edrState.agentsError = 'the store is broken';
      edrRenderNotice();
      const shown = [els['edr-notice'].hidden, els['edr-notice'].textContent];
      edrState.agentsError = '';
      edrRenderNotice();
      out({ shown, hidden: els['edr-notice'].hidden, text: els['edr-notice'].textContent });
    """, PRELUDE)
    assert r["shown"][0] is False and "the store is broken" in r["shown"][1]
    assert r["hidden"] is True and r["text"] == ""


@needs_node
def test_the_refresh_opens_defender_first_and_a_selection_stays():
    first = _refresh()
    assert first["state"]["selected"] == "defender"
    assert "/api/edr/agents/defender" in first["calls"] and "/api/posture" in first["calls"]
    assert "MsMpEng.exe" in first["html"]["edr-parts"]
    kept = _refresh(selected="defender")
    assert kept["state"]["selected"] == "defender"


@needs_node
def test_a_dossier_that_arrives_after_another_agent_was_chosen_is_dropped():
    r = _run_async("""
      let release;
      globalThis.fetch = (url) => new Promise(resolve => { if (url.endsWith('/slow')) release = () => resolve(
          { ok: true, status: 200, json: async () => ({ dossier: %s }) });
          else resolve({ ok: true, status: 200, json: async () => ({ dossier: %s }) }); });
      const slow = edrOpen('slow');
      await edrOpen('defender');
      release();
      await slow;
      out({ selected: edrState.selected, agent: edrState.dossier.agent.id });
    """ % (json.dumps(_dossier(agent=OWN)), json.dumps(_dossier())), PRELUDE)
    assert r == {"selected": "defender", "agent": "defender"}


@needs_node
def test_the_parts_panel_says_how_many_were_found_expected_and_not_read():
    html = edr_parts_html(_dossier(*DOSSIER_EXPECTED_AND_UNREAD["parts"],
                                   summary={"found": 4, "expected": 1, "unread": 1, "protection": {"word": "x"},
                                            "loudest": "unread"},
                                   sources={"processes": None, "services": "the service key could not be opened",
                                            "minifilters": None, "drivers": None},
                                   signature_error="the batch did not answer"))
    text = _texts(html)
    assert "4 found" in text and "1 expected, not found" in text and "1 not read" in text
    assert "the service key could not be opened" in text and "the batch did not answer" in text
    assert "10:00" in text or "2026" in text, "the time the box was read"


@needs_node
def test_the_agents_list_says_what_each_agent_is_made_of():
    rows = _agents({"id": "defender", "name": "Microsoft Defender", "builtin": True,
                    "summary": {"found": 5, "expected": 1, "unread": 2, "loudest": "unread",
                                "protection": {"raw": "0x31", "type": "light", "signer": "antimalware",
                                               "word": "PPL Antimalware"}}},
                   {"id": "acme", "name": "Acme", "builtin": False,
                    "summary": {"found": 0, "expected": 3, "unread": 0, "loudest": "mismatch",
                                "protection": {"raw": None, "type": None, "signer": None, "word": "no process running"}}})
    r = _run_async("""
      edrState.agents = %s.agents;
      edrState.loaded = true;
      edrState.selected = 'acme';
      edrRenderRows();
      out(els['edr-rows'].innerHTML);
    """ % json.dumps(rows), PRELUDE)
    defender, acme = re.findall(r'<button[^>]*class="edr-row[^"]*".*?</button>', r, re.S)
    for fact in ("Microsoft Defender", "built-in", "5 found", "1 expected, not found", "2 not read", "PPL Antimalware",
                 "signature not checked"):
        assert fact in _texts(defender), fact
    assert "built-in" not in acme and "no process running" in acme and "signed by someone else" in acme
    assert "selected" in acme and "selected" not in defender.split(">")[0]
    assert 'aria-pressed="true"' in acme and "edrOpen(&quot;acme&quot;)" in acme


@needs_node
def test_an_empty_list_says_what_it_is_and_the_list_that_cannot_be_read_says_why():
    r = _run_async("""
      edrRenderRows();
      const before = els['edr-rows'].innerHTML;
      edrState.error = 'The server answered with status 500.';
      edrRenderRows();
      out({ before, after: els['edr-rows'].innerHTML });
    """, PRELUDE)
    assert "No agent" in r["before"] or "Reading" in r["before"]
    assert "status 500" in r["after"] and "No agent" not in r["after"]


@needs_node
def test_a_failed_dossier_load_leaves_no_waiting_text_in_the_definition():
    r = _run_async("""
      answer('/api/edr/agents/acme-edr', 500, { error: 'the store exploded' });
      const ok = await edrOpen('acme-edr');
      out({ ok, definition: els['edr-definition'].innerHTML, parts: els['edr-parts'].innerHTML,
            hooks: els['edr-hooks'].innerHTML });
    """, PRELUDE)
    assert r["ok"] is False and "the store exploded" in r["parts"]
    for where in ("definition", "hooks"):
        assert "Reading the dossier" not in r[where], where
    assert "No dossier" in r["definition"]
    # and a dossier that arrives later still draws the form over the waiting text
    r = _run_async("""
      globalThis.fetch = async () => ({ ok: true, status: 200, json: async () => ({ dossier: %s }) });
      edrState.selected = 'acme-edr';
      edrRender();
      const waiting = els['edr-definition'].innerHTML;
      await edrOpen('acme-edr');
      out({ waiting, after: els['edr-definition'].innerHTML });
    """ % json.dumps(_dossier(agent=OWN)), PRELUDE)
    assert "Reading the dossier" in r["waiting"] and "edrSave(" in r["after"]


# --- BEHAVIOUR -------------------------------------------------------------------------------

@needs_node
def test_behaviour_without_a_chosen_process_says_how_to_choose_one():
    html = edr_behaviour_html(_dossier())
    assert "Choose a running process in PARTS to see what Sysmon recorded of it." in html
    assert "edrShowBehaviour(" not in html or "button" not in html.split("Choose")[0]


@needs_node
def test_behaviour_without_a_running_process_says_there_is_nothing_to_record():
    gone = _dossier(_part(state="expected", pid=None, path=None, protection=None,
                          signature=_sig("unread", detail="the part was not found, so there is no file to check")))
    html = edr_behaviour_html(gone)
    assert "No process of this agent is running, so there is nothing of it for Sysmon to have recorded." in html
    assert "Choose a running process" not in html


@needs_node
def test_behaviour_of_a_process_list_nobody_could_read_does_not_say_none_is_running():
    unread = _dossier(_part(state="unread", pid=None, path=None, protection=None, unread_reason="access denied",
                            signature=_sig("unread", detail="access denied")))
    html = edr_behaviour_html(unread)
    assert "No process of this agent is running" not in html
    assert "could not be read" in html and "access denied" in html


@needs_node
def test_a_running_process_part_offers_its_behaviour_and_nothing_else_does():
    html = edr_parts_html(_dossier(_part(), _part(name="NisSrv.exe", pid=77),
                                   _part(kind="service", name="WinDefend", pid=None),
                                   _part(state="expected", pid=None, path=None, protection=None)))
    assert html.count("edrShowBehaviour(") == 2
    assert "edrShowBehaviour(&quot;4242&quot;)" in html or "edrShowBehaviour(4242)" in html


EVENTS = [{"timestamp": "2026-12-03T10:00:03+00:00", "event_id": 3, "type": "Network connection", "pid": 4242,
           "image": r"C:\x\MsMpEng.exe", "dst_ip": "20.1.2.3"},
          {"timestamp": "2026-12-03T10:00:02+00:00", "event_id": 11, "type": "File create", "pid": 4242,
           "image": r"C:\x\MsMpEng.exe", "target": r"C:\Temp\<img src=x onerror=alert(1)>.tmp"},
          {"timestamp": "2026-12-03T10:00:01+00:00", "event_id": 11, "type": "File create", "pid": 4242,
           "image": r"C:\x\MsMpEng.exe", "target": r"C:\Temp\b.tmp"}]


@needs_node
def test_behaviour_counts_the_events_by_eid_and_lists_them_escaped():
    html = edr_behaviour_html(_dossier(), pid="4242", events=EVENTS)
    text = _texts(html)
    assert "EID 11" in text and "EID 3" in text and "File create" in text
    assert re.search(r"EID 11[^A-Za-z]*2\b", text) and re.search(r"EID 3[^A-Za-z]*1\b", text)
    assert "20.1.2.3" in text and "b.tmp" in text
    assert "<img" not in html and "&lt;img" in html
    # the two jumps, to the instance and to LOGS
    assert re.search(r"Open process", html) and "edrOpenProcess(" in html
    assert "in LOGS" in html and "edrOpenLogs(" in html
    assert text.index("EID 11") < text.index("EID 3"), "the commonest event first"


@needs_node
def test_behaviour_that_could_not_be_read_or_is_empty_says_which():
    waiting = edr_behaviour_html(_dossier(), pid="4242", events=None)
    assert "Reading" in waiting and "4242" in waiting
    empty = edr_behaviour_html(_dossier(), pid="4242", events=[])
    assert "No Sysmon event" in empty and "4242" in empty
    failed = edr_behaviour_html(_dossier(), pid="4242", events=[], error="Sysmon not available locally")
    assert "Sysmon not available locally" in failed and "No Sysmon event" not in failed


@needs_node
def test_choosing_a_process_asks_sysmon_for_its_pid_and_keeps_the_error_apart():
    r = _run_async("""
      edrState.dossier = %s;
      answer('/api/sysmon?pid=4242&max=50', 200, %s);
      const ok = await edrShowBehaviour('4242');
      const first = { ok, pid: edrState.behaviourPid, n: edrState.behaviour.length, error: edrState.behaviourError,
                      html: els['edr-behaviour'].innerHTML };
      answer('/api/sysmon?pid=77&max=50', 200, [{ error: 'Sysmon not available locally and VM unreachable.' }]);
      const second = await edrShowBehaviour('77');
      const secondError = edrState.behaviourError;
      answer('/api/sysmon?pid=88&max=50', 500, { error: 'boom' });
      const third = await edrShowBehaviour('88');
      out({ first, second, secondError, third, thirdError: edrState.behaviourError,
            urls: calls.map(c => c[0]) });
    """ % (json.dumps(_dossier()), json.dumps(EVENTS)), PRELUDE)
    assert r["first"]["ok"] is True and r["first"]["pid"] == "4242" and r["first"]["n"] == 3 and r["first"]["error"] == ""
    assert "EID 11" in r["first"]["html"]
    assert r["second"] is False and "Sysmon not available locally" in r["secondError"]
    assert r["third"] is False and "boom" in r["thirdError"]
    assert r["urls"] == ["/api/sysmon?pid=4242&max=50", "/api/sysmon?pid=77&max=50", "/api/sysmon?pid=88&max=50"]


@needs_node
def test_a_behaviour_that_arrives_after_another_process_was_chosen_is_dropped():
    r = _run_async("""
      edrState.dossier = %s;
      let release;
      globalThis.fetch = (url) => new Promise(resolve => {
          const done = () => resolve({ ok: true, status: 200, json: async () => %s });
          if (url.includes('pid=1&')) release = done; else done(); });
      const slow = edrShowBehaviour('1');
      await edrShowBehaviour('2');
      release();
      await slow;
      out({ pid: edrState.behaviourPid });
    """ % (json.dumps(_dossier()), json.dumps(EVENTS)), PRELUDE)
    assert r == {"pid": "2"}


@needs_node
def test_behaviour_opens_no_detail_drawer_and_hands_the_page_no_process_link():
    """Pressing BEHAVIOUR read Sysmon and drew events, and nothing else: no `showDetail`, no
    `openProcessDetail`. What a reader saw as the drawer opening was the page scrolling sideways
    (see the test of `.detail-clip`), but the block must not be able to open it either."""
    r = _run_async(r"""
      edrState.dossier = %s;
      answer('/api/sysmon?pid=4242&max=50', 200, %s);
      edrRender();
      await edrShowBehaviour('4242');
      const html = [els['edr-parts'].innerHTML, els['edr-behaviour'].innerHTML, els['edr-hooks'].innerHTML].join('');
      out({ jumps, handlers: [...html.matchAll(/ on\w+="([^"(]+)\(/g)].map(m => m[1]),
            attrs: [...html.matchAll(/ (data-[\w-]*pid[\w-]*|data-focus[\w-]*|data-sig[\w-]*)=/g)].map(m => m[1]) });
    """ % (json.dumps(_dossier()), json.dumps(EVENTS)), PRELUDE)
    assert r["jumps"] == [], r["jumps"]
    assert r["handlers"] and set(r["handlers"]) <= {"edrShowBehaviour", "edrOpenProcess", "edrOpenLogs", "edrOpenDriver"}
    assert r["attrs"] == [], "a data-pid on the page's own process links is what its generic handlers react to"
    block = re.sub(r"//[^\n]*", "", _block())
    assert "showDetail(" not in block and "closeDetail(" not in block
    assert block.count("openProcessDetail(") == 1, "only edrOpenProcess opens an instance dossier"


@needs_node
def test_open_process_still_opens_the_instance_dossier_of_a_known_pid():
    r = _run_async("""
      state.processes = { '4242': { pid: 4242 } };
      edrOpenProcess('4242');
      out(jumps);
    """, PRELUDE)
    assert r == [["openProcessDetail", "4242"]]


def test_the_closed_detail_panel_cannot_push_the_page_sideways():
    """The closed panel waits at translateX(100%), right of the window. In the page's own scrollable
    overflow that is a screen's width, and whatever scrolls an element into view (a click made by a
    script or a browser tool, a focus) moved the page left under the top bar and showed the empty
    panel, in every tab - DRIVERS' REFRESH as much as BEHAVIOUR. It sits in a fixed box that clips."""
    html = _read(INDEX_HTML)
    clip = html[html.index('<div class="detail-clip">'):]
    assert clip.index('id="detail-panel"') < clip.index("</div>\n    </div>"), "the panel is inside the clipping box"
    assert re.search(r'<div class="detail-clip">\s*<div id="detail-panel" class="detail-panel hidden">', html)
    rules = _rules(STYLE_CSS)
    body = rules[".detail-clip"]
    for declaration in ("position: fixed", "overflow: clip", "pointer-events: none"):
        assert declaration in body, declaration
    assert "pointer-events: auto" in rules[".detail-clip > .detail-panel:not(.hidden)"]
    assert "translateX(100%)" in rules[".detail-panel.hidden"], "the panel still slides in from the right"


@needs_node
def test_the_two_jumps_of_behaviour_go_where_they_say():
    r = _run_async("""
      edrState.dossier = %s;
      state.processes = { '4242': { pid: 4242 } };
      edrOpenProcess('4242');
      state.processes = {};
      edrOpenProcess('77');
      edrOpenLogs('4242');
      edrOpenLogs('5');
      out({ jumps, toasts: toasts.map(t => [t[0], t[2]]) });
    """ % json.dumps(_dossier()), PRELUDE)
    assert r["jumps"][0] == ["openProcessDetail", "4242"]
    assert len([j for j in r["jumps"] if j[0] == "openProcessDetail"]) == 1, "a PID TDC has no instance of is not opened"
    assert r["toasts"] and "77" in r["toasts"][0][1]
    logs = [j for j in r["jumps"] if j[0] == "openLogsTab"]
    assert logs[0][1] == 'image="C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18\\MsMpEng.exe" pid="4242"'
    assert len(logs) == 2 and logs[1][1] == 'pid="5"', "a process the dossier does not know is searched by its PID alone"


# --- HOOKS ------------------------------------------------------------------------------------

@needs_node
def test_hooks_say_what_each_state_rests_on():
    none = edr_hooks_html({"state": "no-measurement", "count": 0, "hits": [], "detail": "no syscall measurement is stored"})
    assert "No syscall measurement is stored. A SCAN in SYSCALLS of a process this agent watches is what would " \
           "show its hooks." in none
    names = edr_hooks_html({"state": "none-names-this-agent", "count": 0, "measurements": 3, "hits": [],
                            "detail": "3 measurements, none names this agent"}, DEFENDER)
    assert "3 stored measurements, none with a hook into a module of this agent." in names
    assert "names no hook module" not in names
    one = edr_hooks_html({"state": "none-names-this-agent", "count": 0, "measurements": 1, "hits": [],
                          "detail": "wording the page does not read"}, dict(DEFENDER, modules=[]))
    assert "1 stored measurement, none" in one and "1 stored measurements" not in one
    assert "the definition names no hook module" in one
    # the number is the server's `measurements`, never taken out of the sentence of `detail`
    assert "7 stored measurements" in edr_hooks_html({"state": "none-names-this-agent", "count": 0, "measurements": 7,
                                                      "hits": [], "detail": "3 measurements, none names this agent"})
    # one phrase once: the server's own sentence is not said twice, and a detail that adds something follows
    said = {"state": "unread", "count": 0, "measurements": 0, "hits": []}
    for detail in ("the scan history could not be read", "The scan history could not be read."):
        text = _texts(edr_hooks_html(dict(said, detail=detail)))
        assert text.lower().count("the scan history could not be read") == 1, text
    more = _texts(edr_hooks_html(dict(said, detail="disk gone <b>")))
    assert more.count("The scan history could not be read") == 1 and "disk gone" in more and "<b>" not in more
    # a quiet result is not worded as a gap and a gap is not worded as a result
    assert "No syscall measurement" not in names and "none with a hook" not in none


@needs_node
def test_hooks_that_were_found_name_measurement_process_syscall_and_pattern_escaped():
    hits = [{"measurement": "m1", "at": "2026-12-03T09:00:00+00:00", "process": "<img src=x>.exe", "pid": 12,
             "syscall": "NtOpenProcess", "target_owner": "mpclient.dll", "pattern": "jmp [rip+0]", "state": "hooked"}]
    html = edr_hooks_html({"state": "found", "count": 250, "hits": hits, "detail": "250 deviations in 4 measurements"})
    text = _texts(html)
    for part in ("m1", "NtOpenProcess", "mpclient.dll", "jmp [rip+0]", "12", "250 deviations in 4 measurements",
                 "hooked"):
        assert part in text, part
    assert "<img" not in html and "&lt;img" in html
    assert "1 of 250" in text or "first 1" in text, "the list says it is cut"


# --- The theme ---------------------------------------------------------------------------------

EDR_CLASSES = ["edr-state-expected", "edr-state-unread", "edr-verdict-mismatch", "edr-verdict-unread"]


def _edr_rules(sheet):
    return {selector: body for selector, body in _rules(sheet).items() if re.search(r"\.edr-[\w-]+", selector)}


def test_every_new_state_colour_is_in_both_stylesheets():
    classic, cyberpunk = _root_values(), _cyberpunk_palette()
    style, theme = _strip_comments(_raw(STYLE_CSS)), _strip_comments(_raw(THEME_CSS))
    assert "--edr-state-expected:" in style and "--edr-state-expected:" in theme
    for values, where in ((classic, "style.css :root"), (cyberpunk, "Cyberpunk")):
        assert "--edr-state-expected" in values and "--edr-state-expected-rgb" in values, where
    assert not _same_value(classic["--edr-state-expected"], cyberpunk["--edr-state-expected"])
    rules = _rules(STYLE_CSS)
    for selector in (".edr-state-expected", ".edr-state-unread", ".edr-verdict-mismatch", ".edr-verdict-unread"):
        assert selector in rules, selector
    assert "var(--edr-state-expected)" in rules[".edr-state-expected"]
    assert "var(--severity-medium)" in rules[".edr-state-unread"] and "var(--severity-medium)" in rules[".edr-verdict-unread"]
    assert "var(--severity-high)" in rules[".edr-verdict-mismatch"]
    for name, values in (("Classic", classic), ("Cyberpunk", cyberpunk)):
        assert _contrast(values["--edr-state-expected"], values["--bg-card"]) >= 3.0, name


def test_no_success_colour_for_match_attested_or_unread():
    for sheet in (STYLE_CSS, THEME_CSS):
        for selector, body in _edr_rules(sheet).items():
            assert not [c for c in SUCCESS_COLOURS if c in body], (sheet, selector, body)
            assert not [c for c in RED_COLOURS if c in body], "red is the banner's alone: " + selector
    rules = _rules(STYLE_CSS)
    for selector in (".edr-verdict-match", ".edr-verdict-attested"):
        body = rules.get(selector, "")
        assert "severity-" not in body and "accent-green" not in body, selector
    for name, values in (("Classic", _root_values()), ("Cyberpunk", _cyberpunk_palette())):
        expected = re.sub(r"\s+", "", values["--edr-state-expected"]).lower()
        greens = {re.sub(r"\s+", "", values[c]).lower() for c in SUCCESS_COLOURS if c in values}
        assert expected not in greens, name


def test_the_mismatch_is_a_warning_and_not_a_red():
    body = _rules(STYLE_CSS)[".edr-verdict-mismatch"]
    assert "--severity-high" in body and "--severity-critical" not in body and "--accent-red" not in body
    # and only the eyebrow is new outside the edr- names
    assert ".workbench-eyebrow" in _rules(STYLE_CSS)


def test_css_in_both_sheets_names_only_classes_the_markup_or_the_block_writes():
    written = set(re.findall(r'class="([^"]+)"', _tab_markup("edr")))
    written = {c for value in written for c in value.split()}
    written |= {c for value in re.findall(r'class="([^"$]*)', _block()) for c in value.split()}
    written |= set(re.findall(r"\bedr-[\w-]+", _block()))
    # a class built from a word of the data (`edr-state-${state}`) is written for every word of that data
    for prefix, words in (("edr-state-", ["running", "loaded", "present", "expected", "unread"]),
                          ("edr-verdict-", ["match", "attested", "mismatch", "unsigned", "invalid", "unread", "na"]),
                          ("edr-part-", ["running", "loaded", "present", "expected", "unread"])):
        assert f"{prefix}${{" in _block(), prefix
        written |= {prefix + word for word in words}
    used = set()
    for sheet in (STYLE_CSS, THEME_CSS):
        for selector in _rules(sheet):
            used |= set(re.findall(r"\.(edr-[\w-]+)", selector))
    assert not sorted(used - written), "styled and never written: " + ", ".join(sorted(used - written))


# --- the deferred minors of the reviews ------------------------------------------------------

@needs_node
def test_the_agent_row_names_the_signer_the_summary_carries():
    """EDR-16: the row said "signed by a listed signer" while the dossier named the signer.

    The row has only the summary, and the summary now carries the name where every matching
    part matched one and the same signer.
    """
    html = _html("edrRowHtml", {"id": "acme", "name": "Acme", "builtin": False,
                                "summary": {"found": 2, "expected": 0, "unread": 0,
                                            "protection": {"word": "none"}, "loudest": "match",
                                            "matched": "Acme Corp"}}, False)
    assert "signed by Acme Corp" in html
    assert "a listed signer" not in html


@needs_node
def test_the_agent_row_says_no_more_than_it_knows_where_two_signers_matched():
    html = _html("edrRowHtml", {"id": "acme", "name": "Acme", "builtin": False,
                                "summary": {"found": 2, "expected": 0, "unread": 0,
                                            "protection": {"word": "none"}, "loudest": "match",
                                            "matched": None}}, False)
    assert "signed by a listed signer" in html


@needs_node
def test_a_second_look_at_the_same_process_keeps_the_events_it_has():
    """EDR-17: every call blanked BEHAVIOUR to "Reading…", including a refresh of the same pid.

    A panel that empties itself and fills with the same rows is a flicker that reads as data
    changing. Another pid is a different question and does clear it.
    """
    out = _run_async("""
        answer('/api/sysmon?pid=4242&max=' + EDR_BEHAVIOUR_MAX, 200, [{"id": 1, "event": "ProcessCreate"}]);
        await edrShowBehaviour(4242);
        const first = edrState.behaviour.length;
        const seen = [];
        globalThis.edrRenderBehaviour = () => seen.push(edrState.behaviour === null ? null : edrState.behaviour.length);
        await edrShowBehaviour(4242);
        const other = [];
        globalThis.edrRenderBehaviour = () => other.push(edrState.behaviour === null ? null : edrState.behaviour.length);
        answer('/api/sysmon?pid=7&max=' + EDR_BEHAVIOUR_MAX, 200, []);
        await edrShowBehaviour(7);
        out({first, same: seen, other});
    """, PRELUDE)
    assert out["first"] == 1
    assert None not in out["same"], "the same pid blanked the panel while it re-read"
    assert out["other"][0] is None, "another pid is a different question: it does clear"


@needs_node
def test_a_hash_handed_to_drivers_is_in_the_case_drivers_compares():
    """EDR-18: the link took an uppercase sha256 and DRIVERS compares lower case, so the
    record was not found and the tab jumped to a dossier that stayed empty."""
    out = _run_async("""
        await edrOpenDriver('ABCDEF0123456789' + '0'.repeat(48));
        out(jumps);
    """, PRELUDE)
    handed = [j for j in out if j[0] == "driverOpenDetail"]
    assert handed and handed[0][1] == ("abcdef0123456789" + "0" * 48), handed


def test_the_eyebrow_gets_its_grid_row_without_needing_has_support():
    """EDR-19: the row came from `.content-header:has(> .workbench-eyebrow)`.

    Without `:has()` the header keeps its three named areas, the eyebrow matches none of them
    and falls to auto-placement - which puts it in the actions column, over the buttons. A
    class the markup carries says the same thing and needs nothing of the engine.
    """
    rules = _rules(STYLE_CSS)
    areas = [selector for selector, body in rules.items()
             if "grid-template-areas" in body and "eyebrow" in body]
    assert areas, "something gives the header its eyebrow row"
    for selector in areas:
        assert ":has(" not in selector, selector
    for tab in ("drivers", "edr"):
        markup = _tab_markup(tab)
        header = re.search(r'<div class="content-header[^"]*"', markup).group(0)
        assert "has-eyebrow" in header, (tab, header)
