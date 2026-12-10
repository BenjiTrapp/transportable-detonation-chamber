"""The DRIVERS tab (block DRIVERS of static/js/app.js, #tab-drivers of index.html).

The tab answers one question - "is this driver a known-vulnerable one, and is it
blocked here?" - and three ways of answering it wrongly are what most of these
tests are about:

  * `unknown` painted or worded as "clean". It is the normal state of almost every
    Windows driver and has three causes the API keeps apart (no policy was read,
    nothing could be compared, a file the catalog does not know); "nothing could be
    compared" shown as "the catalog does not know this file" is the same defect as
    showing either of them as "nothing is wrong".
  * `allowed` read as "proven not blocked". It is "no rule matched", and two blind
    spots are structural: a policy hash may be a page hash, which nothing here can
    compare, and a signer deny rule matches nothing while the verifier produces no
    TBS hash. `basis` and `complete` are the honest signal and belong on screen.
  * a finding shown without the posture it was taken in, a posture banner that is
    quiet while the box stands in the workbench posture, or `makemeppl` read as
    "registered" rather than "loaded".

Further regressions covered:
  * a driver name, path, signer, reason or catalog link from the box (a dropped
    `.sys` names itself) reaching the page as markup, or a `javascript:` catalog
    link rendered as a link
  * a filter that removes rows instead of dimming them, so positions move while a
    reader is walking down the list
  * a row whose bytes could not be read opening its dossier as
    `/api/drivers/path:c:\\temp\\x.sys`, which the route answers with 400 - exactly
    the rows a reader most wants to open
  * a state colour missing from a theme, `unknown` in the success colour, or red
    anywhere but the posture banner
  * the tab button out of its place after SYSCALLS, a tab without its (i), a script
    that reads an element the page does not have, an asset that changed and kept
    its `?v=`
  * the `drivers` series of EVENTS OVER TIME painted in a generic chart colour
    instead of the red of its chip
"""

import json
import os
import re

import pytest

import driver_posture

from test_frontend import SOURCE, _function_source, _run_node as _run, needs_node
from test_theme import (INDEX_HTML, STYLE_CSS, THEME_CSS, _const_source, _contrast, _css_blocks, _cyberpunk_palette,
                        _Elements, _raw, _read, _root_values, _rules, _same_value, _strip_comments, _tab_markup)

OUT = "const out = value => console.log(JSON.stringify(value));\n"

DRIVERS_FUNCTION_NAME = re.compile(r"^(?:async )?function ((?:drivers|driver|renderDrivers)\w*)\(", re.M)
DRIVERS_FUNCTIONS = list(dict.fromkeys(DRIVERS_FUNCTION_NAME.findall(SOURCE)))
BLOCK_CONSTS = ["DRIVER_STATES", "DRIVER_POSTURE", "DRIVER_SOURCES", "DRIVER_STATE_LABEL", "DRIVER_BASIS_WORDS",
                "DRIVER_UNCOMPARED_WORDS", "DRIVER_BLIND_SPOTS", "DRIVER_POSTURE_SAID", "DRIVER_ROWS_MAX",
                "DRIVER_MEASURED_WORDS", "DRIVER_FLAG_SEVERITIES", "DRIVER_EVIDENCE_LABELS"]
# What every function of the block may call: the helpers of the page, and the
# block's own small ones that say a word, a number or one field
HELPERS = ["escapeHtml", "jsArg", "cssToken", "formatAlertTime", "driversHasNumber", "driversNumber",
           "driversSourceWord", "driversLink", "driversFieldHtml", "driversTextField", "driverUnknownCause",
           "driverStateWord", "driverStateText", "driverBasisWords", "driverUncomparedWords",
           "driverSignerWord", "driverPostureChips", "driverPostureStance", "driversPostureTaken", "openInRizin", "rizinSeek",
           "driversMeasured", "driversFlagSeverity", "driversSortedFlags", "driversFlagLineHtml",
           "driversNoFindingsHtml", "driversTriWord", "driversSignatureFactsHtml", "driversRowFlagsWord",
           "driversPassHtml", "driversFlagHtml", "driversFlagEvidenceHtml", "driversEvidenceValueHtml",
           "driversAnalysisHtml", "driversCodeStamp", "driversNotice", "driversNoticeFor", "driversNoticeSettle"]
STATES = ("blocked", "allowed", "unknown")
# Every element of #tab-drivers the block writes into; the prelude builds them.
ELEMENT_IDS = ["drivers-subtitle", "drivers-posture", "drivers-run", "drivers-notice", "drivers-filter",
               "drivers-filter-state", "drivers-filter-source", "drivers-list-head", "drivers-rows",
               "drivers-identity-body", "drivers-static-body", "drivers-findings", "drivers-catalog", "drivers-inventory",
               "drivers-refresh", "drivers-lower", "drivers-lower-fold", "drivers-lower-note"]


def _block():
    """The source of the DRIVERS block of app.js, up to the banner of the next one."""
    banner = "// =============================================\n"
    head = banner + "// DRIVERS\n" + banner
    start = SOURCE.index(head)
    end = SOURCE.find(banner, start + len(head))
    return SOURCE[start:end if end != -1 else len(SOURCE)]


def _run_node(functions, script, prelude=""):
    consts = "\n".join(_const_source(c) for c in BLOCK_CONSTS if c not in prelude)
    return _run(list(dict.fromkeys(HELPERS + list(functions))), script, OUT + consts + "\n" + prelude)


def _run_async(functions, script, prelude=""):
    return _run_node(functions, "(async () => {\n" + script + "\n})();", prelude)


# Enough of the page for the functions that write into it, and a server that answers
# out of the rows the test put in driversState.
PRELUDE = r"""
let driversState = { rows: [], selected: '', query: '', stateFilter: '', sourceFilter: '', run: null,
    posture: null, postureError: '', catalog: null, catalogError: '', record: null, recordError: '',
    runNotice: '', error: '', loaded: false, busy: false, lowerFolded: false,
    analysis: null, analyzing: '', staticNotice: '' };
const classes = () => {
    const set = new Set();
    return { add: c => set.add(c), remove: c => set.delete(c),
             toggle: (c, on) => (on === undefined ? (set.has(c) ? set.delete(c) : set.add(c)) : on ? set.add(c) : set.delete(c)),
             contains: c => set.has(c) };
};
const els = {};
for (const id of %s) {
    els[id] = { id, innerHTML: '', textContent: '', value: '', hidden: false, title: '', disabled: false,
        dataset: {}, attrs: {}, classList: classes(), scrollTop: 0,
        setAttribute(k, v) { this.attrs[k] = String(v); },
        getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; } };
}
globalThis.document = { getElementById: id => els[id] || null, addEventListener() {} };
globalThis.state = { activeTab: 'drivers' };
const calls = [];
let answers = {};
globalThis.fetch = async (url, options) => {
    calls.push(url);
    if (url in answers) return answers[url];
    const one = url.startsWith('/api/drivers/') && url !== '/api/drivers/catalog' && url !== '/api/drivers/inventory';
    const body = one ? { driver: driversState.rows.find(r => r.id === url.slice('/api/drivers/'.length)) || null }
                     : { drivers: driversState.rows, count: driversState.rows.length, run: driversState.run };
    return { ok: true, status: 200, json: async () => body };
};
const toasts = [];
globalThis.showToast = (...args) => { toasts.push(args); };
""" % json.dumps(ELEMENT_IDS)


# A row of /api/drivers, and the blocklist states it can carry. The three shapes of
# `unknown` are spelled as driver_catalog.blocklist_state returns them: no policy
# (no source, no basis), nothing comparable (a source, no basis) and a file the
# catalog does not know (a source, a basis, no entry). `complete` is about the file
# and `uncompared` about the policy, so they are two keys and not one.
NO_POLICY = {"state": "unknown", "rule_kind": None, "rule_id": None, "policy_source": None,
             "basis": [], "complete": False, "uncompared": []}
NOTHING_COMPARABLE = {"state": "unknown", "rule_kind": None, "rule_id": None, "policy_source": "xml",
                      "basis": [], "complete": False, "uncompared": ["signer_narrowed"]}
NOT_IN_CATALOG = {"state": "unknown", "rule_kind": None, "rule_id": None, "policy_source": "xml",
                  "basis": ["sha256", "filename"], "complete": True, "uncompared": []}
ALLOWED = {"state": "allowed", "rule_kind": None, "rule_id": None, "policy_source": "xml",
           "basis": ["sha256", "filename"], "complete": False, "uncompared": []}
BLOCKED = {"state": "blocked", "rule_kind": "hash", "rule_id": "ID_DENY_A_0", "policy_source": "xml",
           "basis": ["sha256"], "complete": True, "uncompared": []}
CATALOG_ENTRY = {"id": "a1b2", "tags": ["rtcore"], "category": "vulnerable driver",
                 "link": "https://www.loldrivers.io/drivers/a1b2/", "commands": None}


def _row(**what):
    row = {"id": "a" * 64, "sha256": "a" * 64, "name": "rtcore64.sys",
           "paths": [r"C:\Windows\System32\drivers\rtcore64.sys"], "source": "loaded",
           "sources": ["loaded", "disk"], "signer": "MICRO-STAR INTERNATIONAL CO., LTD.",
           "signature_status": "Valid", "blocklist": dict(ALLOWED), "catalog": dict(CATALOG_ENTRY),
           "kind": "driver", "arch": "x64", "state": "ok", "detail": None,
           "loaded": {"service": "RTCore64", "base": 123, "size": 4096, "device": None, "started_at": None},
           "flag_count": 0, "flag_severity": {"high": 0, "medium": 0, "low": 0}, "static": "imports",
           "severity": "high", "analyzed_at": "2026-11-30T10:00:00+00:00"}
    row.update(what)
    return row


POSTURE_FIELDS = ("secure_boot", "hvci", "blocklist", "testsigning", "kernel_debug", "makemeppl")
DETONATION = {"secure_boot": True, "hvci": True, "blocklist": True, "testsigning": False,
              "kernel_debug": False, "makemeppl": False,
              "detail": {name: "read from the kernel" for name in POSTURE_FIELDS},
              "read_at": "2026-11-30T10:00:00+00:00"}


def _posture(**what):
    posture = json.loads(json.dumps(DETONATION))
    posture.update(what)
    return posture


# --- Markup and wiring ----------------------------------------------------------

def _nav_tabs(html):
    nav = re.search(r'<nav class="sidebar-tabs">(.*?)</nav>', html, re.S).group(1)
    return re.findall(r'data-tab="([^"]+)"', nav)


def test_the_tab_button_exists_and_sits_after_syscalls():
    html = _read(INDEX_HTML)
    tabs = _nav_tabs(html)
    assert tabs.index("drivers") == tabs.index("syscalls") + 1, tabs
    assert re.search(r'data-tab="drivers">DRIVERS</button>', html)
    tab = _Elements(html).by_id("tab-drivers")
    assert tab and "tab-content" in tab["attrs"]["class"].split()
    markup = _tab_markup("drivers")
    assert re.search(r'<h2 data-info="[^"]{20,300}">Drivers</h2>', markup), "no <h2> with an info text"
    assert 'id="drivers-subtitle"' in markup
    assert re.search(r"if \(tabName === 'drivers'\)[^\n]*driversTabShown\(\)", _function_source("switchTab"))


def test_the_posture_banner_is_in_the_markup_and_stands_over_the_work_area():
    markup = _tab_markup("drivers")
    assert 'id="drivers-posture"' in markup
    banner = re.search(r'<[^>]*id="drivers-posture"[^>]*>', markup).group(0)
    assert 'role="status"' in banner, "the banner changes under the reader: it has to announce itself"
    # every finding is read in the posture, so the banner stands over the list and the dossier
    assert markup.index('id="drivers-posture"') < markup.index('id="drivers-work"')


def test_the_dossier_has_the_four_sections_with_the_later_ones_disabled():
    markup = _tab_markup("drivers")
    names = ("identity", "static", "dynamic", "kernel")
    assert all(f'id="drivers-{name}"' in markup for name in names)
    sections = {name: re.search(r'<section[^>]*id="drivers-%s".*?</section>' % name, markup, re.S).group(0)
                for name in names}
    for name in ("identity", "static", "kernel"):
        assert "data-plan" not in sections[name], f"{name} is filled"
        assert "drivers-panel-later" not in sections[name], name
        assert 'id="drivers-%s-body"' % name in sections[name], name
    for name, plan in (("static", "B"), ("kernel", "D")):
        text = re.sub(r"<[^>]+>", " ", sections[name])
        assert not re.search(r"[Pp]lan %s\b" % plan, text), f"the placeholder sentence of {name} is gone"
    for name, plan in (("dynamic", "C2"),):
        assert 'data-plan="%s"' % plan in sections[name], (name, plan)
        text = re.sub(r"<[^>]+>", " ", sections[name])
        assert re.search(r"[Pp]lan %s\b" % plan, text), f"the {name} section does not name plan {plan}"
        assert re.search(r"\w[.!]", text), f"the {name} section has no sentence"
    places = [markup.index(f'id="drivers-{name}"') for name in names]
    assert places == sorted(places), "the four sections are in the order of the design"


def test_the_foldable_findings_and_catalog_panels_sit_under_the_work_area():
    markup = _tab_markup("drivers")
    for part in ("drivers-lower", "drivers-lower-fold", "drivers-lower-body", "drivers-findings", "drivers-catalog"):
        assert f'id="{part}"' in markup, part
    fold = re.search(r'<button[^>]*id="drivers-lower-fold"[^>]*>', markup).group(0)
    assert 'aria-expanded="true"' in fold and 'aria-controls="drivers-lower-body"' in fold
    assert "driversToggleLower()" in fold
    assert markup.index('id="drivers-rows"') < markup.index('id="drivers-lower"')


def test_every_element_the_block_reads_is_in_the_page():
    markup = _tab_markup("drivers")
    ids = set(re.findall(r"getElementById\('(drivers?-[\w-]+)'\)", _block()))
    assert {"drivers-rows", "drivers-posture", "drivers-identity-body", "drivers-catalog"} <= ids
    page = set(re.findall(r'\bid="([^"]+)"', markup))
    assert not sorted(ids - page), sorted(ids - page)
    assert set(ELEMENT_IDS) <= page, sorted(set(ELEMENT_IDS) - page)
    handlers = set(re.findall(r'on\w+="(\w+)\(', markup))
    assert handlers and all(re.search(rf"^(async )?function {h}\(", SOURCE, re.M) for h in handlers), handlers
    for handler in re.findall(r'on\w+="[^"]*"', markup):
        assert "${" not in handler


def test_the_help_guide_carries_the_tab_and_says_what_the_three_words_mean():
    html = _read(INDEX_HTML)
    guide = html[html.index('id="help-usage"'):html.index('id="help-api"')]
    names = re.findall(r"<h4>([^<]+)</h4>", guide)
    assert names.index("DRIVERS") == names.index("SYSCALLS") + 1, names
    entry = guide[guide.index("<h4>DRIVERS</h4>"):guide.index("<h4>LitterBox</h4>")]
    for part in ("unknown", "no rule matched", "page hash", "workbench", "static findings", "Open in Rizin"):
        assert part in entry, part
    assert "plan B" not in entry


def test_the_findings_panel_title_keeps_this_file_and_this_policy_apart():
    """The panel body says `complete` and `uncompared` in two voices; its title used to
    collapse them into one phrase ("what could not be compared"), which is the conflation
    the two fields exist to end - a reader of the title alone would take a policy-wide gap
    for something about the chosen file, or the other way round."""
    markup = _tab_markup("drivers")
    panel = re.search(r'<section class="drivers-panel" aria-label="Findings">.*?</section>',
                      markup, re.S).group(0)
    info = re.search(r'data-info="([^"]+)"', panel).group(1)
    assert "this file" in info and "this policy" in info, info
    # and the two are not one phrase: each is said with what it is about beside it
    assert info.index("this file") < info.index("this policy"), info
    assert "what could not be compared," not in info, info


def test_the_assets_moved_on():
    html = _read(INDEX_HTML)
    for asset, minimum in (("style.css", 117), ("theme-cyberpunk.css", 46), ("app.js", 200)):
        version = int(re.search(rf"{re.escape(asset)}\?v=(\d+)", html).group(1))
        assert version >= minimum, f"{asset} was changed and kept its ?v="
    # theme-layout.css is not this tab's: the narrow layout of #tab-drivers lives in
    # style.css, so bumping it would re-download a large sheet that did not change
    assert "theme-layout.css?v=14" in html, "theme-layout.css was bumped without changing"


def test_the_lists_of_the_tests_cover_the_whole_block():
    """Every function and constant of the block is reached by these tests: a
    function whose name the pattern does not match would be handed to node by
    none of them and called as undefined, or never called at all."""
    block = _block()
    functions = re.findall(r"^(?:async )?function (\w+)\(", block, re.M)
    assert sorted(functions) == sorted(DRIVERS_FUNCTIONS), \
        sorted(set(functions) ^ set(DRIVERS_FUNCTIONS))
    consts = re.findall(r"^(?:const|let) (\w+) = ", block, re.M)
    assert sorted(consts) == sorted(BLOCK_CONSTS + ["driversState"]), \
        sorted(set(consts) ^ set(BLOCK_CONSTS + ["driversState"]))


# --- The three state colours ----------------------------------------------------

def test_every_state_has_a_colour_in_both_stylesheets():
    classic, cyberpunk = _root_values(), _cyberpunk_palette()
    style, theme = _strip_comments(_raw(STYLE_CSS)), _strip_comments(_raw(THEME_CSS))
    for state in STATES:
        assert f"drivers-state-{state}" in style and f"drivers-state-{state}" in theme, state
        for values, where in ((classic, "style.css :root"), (cyberpunk, "Cyberpunk")):
            assert f"--drivers-state-{state}" in values, (state, where)
        rule = _rules(STYLE_CSS)[f".drivers-state-{state}"]
        assert f"var(--drivers-state-{state})" in rule, state
    for name, values in (("Classic", classic), ("Cyberpunk", cyberpunk)):
        tones = {re.sub(r"\s+", "", values[f"--drivers-state-{s}"]).lower() for s in STATES}
        assert len(tones) == 3, (name, tones)
    assert not [s for s in STATES
                if _same_value(classic[f"--drivers-state-{s}"], cyberpunk[f"--drivers-state-{s}"])]


# Every colour of the two palettes a reader reads as "clean".
SUCCESS_COLOURS = ("--success", "--accent-green", "--severity-low", "--cp-green", "--c-green-400",
                   "--assess-clean", "--net-session-live")


def test_unknown_is_not_rendered_with_the_success_colour():
    """Review Focus 1: `unknown` is the normal state of almost every driver and
    says nothing at all. In the success colour it would say "clean"."""
    for sheet in (STYLE_CSS, THEME_CSS):
        for selector, body in _rules(sheet).items():
            if "drivers-state-unknown" not in selector:
                continue
            assert not [c for c in SUCCESS_COLOURS if c in body], (sheet, selector, body)
    for name, values in (("Classic", _root_values()), ("Cyberpunk", _cyberpunk_palette())):
        unknown = re.sub(r"\s+", "", values["--drivers-state-unknown"]).lower()
        greens = {re.sub(r"\s+", "", values[c]).lower() for c in SUCCESS_COLOURS if c in values}
        assert unknown not in greens, (name, unknown)


def test_unknown_is_the_quietest_tone_and_allowed_the_loudest_of_the_three():
    """`blocked` is neutral, `allowed` warns - a known-vulnerable driver that no
    rule matched is the BYOVD case itself - and `unknown` is dimmed, because it is
    not a finding."""
    for name, values in (("Classic", _root_values()), ("Cyberpunk", _cyberpunk_palette())):
        surface = values["--bg-card"]
        contrast = {s: _contrast(values[f"--drivers-state-{s}"], surface) for s in STATES}
        assert contrast["allowed"] > contrast["blocked"] > contrast["unknown"], (name, contrast)
        assert contrast["allowed"] >= 4.5, (name, contrast["allowed"])
        assert contrast["unknown"] >= 1.3, f"{name}: the dimmed tone cannot be read: {contrast['unknown']}"


# What may be red in this tab, and nothing else: the banner of the posture.
RED_COLOURS = ("--accent-red", "--severity-critical", "--cp-red", "--c-red-400", "--c-red-600", "--skull-red")


def test_only_the_posture_banner_may_be_red():
    """Every finding of this tab is read in the posture of the box, and the box
    standing in the workbench posture is the loudest thing the tab can say. A red
    row or badge beside it would compete with it."""
    offenders = []
    for sheet in (STYLE_CSS, THEME_CSS):
        for selector, body in _rules(sheet).items():
            if not re.search(r"\.drivers-[\w-]+", selector) or "drivers-posture" in selector:
                continue
            offenders += [f"{os.path.basename(sheet)} {selector}: {c}" for c in RED_COLOURS if c in body]
    assert not offenders, "red outside the posture banner:\n" + "\n".join(offenders)


def test_the_capable_and_unread_posture_rules_use_no_red():
    offenders = []
    for sheet in (STYLE_CSS, THEME_CSS):
        for selector, body in _rules(sheet).items():
            if "drivers-posture" not in selector or not re.search(r'data-stance="(capable|unread)"', selector):
                continue
            offenders += [f"{os.path.basename(sheet)} {selector}: {c}" for c in RED_COLOURS if c in body]
    assert not offenders, offenders
    assert [s for s in _rules(STYLE_CSS) if 'data-stance="capable"' in s], "the capable rules are missing"


# --- The three causes of `unknown` ----------------------------------------------

@needs_node
def test_the_three_causes_of_unknown_are_told_apart():
    r = _run_node([], """
      const cases = { noPolicy: %s, nothingComparable: %s, notInCatalog: %s };
      out(Object.fromEntries(Object.entries(cases).map(([key, blocklist]) => [key, {
        cause: driverUnknownCause(blocklist).cause, word: driverStateWord(blocklist),
        text: driverStateText(blocklist, null) }])));
    """ % (json.dumps(NO_POLICY), json.dumps(NOTHING_COMPARABLE), json.dumps(NOT_IN_CATALOG)))
    assert len({case["cause"] for case in r.values()}) == 3, r
    assert len({case["word"] for case in r.values()}) == 3, "the three causes read alike in the list"
    assert len({case["text"] for case in r.values()}) == 3, r
    # "no deny rule" and not "no policy": `policy_source` is null both where there is no
    # policy and where one was read and denies nothing, and the row must not say the first
    # about a box that has one
    assert "deny rule" in r["noPolicy"]["word"] and "no policy" in r["noPolicy"]["text"]
    assert "denies nothing" in r["noPolicy"]["text"], r["noPolicy"]["text"]
    assert "compar" in r["nothingComparable"]["word"] and "compar" in r["nothingComparable"]["text"]
    assert "catalog" in r["notInCatalog"]["word"]
    # Review Focus 1 in its sharpest form: a policy that had nothing to compare is
    # not "the catalog does not know this file"
    assert "catalog" not in r["nothingComparable"]["word"], r["nothingComparable"]
    assert "catalog does not know" not in r["nothingComparable"]["text"], r["nothingComparable"]
    for case in r.values():
        assert not re.search(r"\b(clean|harmless|safe|not blocked)\b", case["text"], re.I), case


@needs_node
def test_a_row_says_which_cause_its_unknown_has():
    r = _run_node(["driverRowHtml"], """
      const row = %s;
      out([%s].map(blocklist => driverRowHtml({ ...row, blocklist, catalog: null, severity: 'low' }, false, false)));
    """ % (json.dumps(_row()), ", ".join(json.dumps(b) for b in (NO_POLICY, NOTHING_COMPARABLE, NOT_IN_CATALOG))))
    words = [re.search(r'class="drivers-row-state[^"]*"[^>]*>([^<]*)<', html).group(1) for html in r]
    assert len(set(words)) == 3, words
    assert all("drivers-state-unknown" in html for html in r)


# --- `allowed` is not a clean bill of health ------------------------------------

@needs_node
def test_allowed_never_reads_as_not_blocked():
    r = _run_node([], """
      out({ word: driverStateWord(%s), text: driverStateText(%s, %s) });
    """ % (json.dumps(ALLOWED), json.dumps(ALLOWED), json.dumps(CATALOG_ENTRY)))
    assert "no rule matched" in r["word"], r["word"]
    assert "not blocked" not in r["word"] and "clean" not in r["word"]
    assert not re.search(r"\b(clean|harmless|safe)\b", r["text"], re.I), r["text"]
    assert "vulnerable" in r["text"], r["text"]


@needs_node
def test_the_findings_panel_names_what_the_answer_rests_on_and_its_two_blind_spots():
    r = _run_node(["driversFindingsHtml"], """
      out({ allowed: driversFindingsHtml(%s), blocked: driversFindingsHtml(%s), none: driversFindingsHtml(null) });
    """ % (json.dumps(_row()), json.dumps(_row(blocklist=dict(BLOCKED), severity="low"))))
    allowed = r["allowed"]
    assert "SHA-256" in allowed and "file name" in allowed, allowed
    assert "not complete" in allowed, "the row's incomplete comparison is not said"
    assert "page hash" in allowed, "the page-hash blind spot is not named"
    assert "TBS" in allowed and "signer" in allowed, "the signer-rule limit is not named"
    assert "page hash" in r["blocked"], "a blocked row rests on the same comparison and carries the same limits"
    assert "<" in r["none"], "no driver chosen: the panel still says something"


@needs_node
def test_what_the_policy_could_not_be_asked_is_said_apart_from_what_this_file_could_not():
    """`complete` is about this file and `uncompared` about the policy (Ruling 21, as
    corrected). The panel says them in two places and in two voices: a value this file
    could not bring, and a kind of rule *no* record could answer - the narrowed signer
    rules, the file-name rules scoped to part of the version range, and the rules the
    driver's own signing scenario does not carry. A row is marked for the first only: an
    asterisk earned by a policy-wide gap would sit on all ~450 rows and say nothing about
    any one of them.
    """
    gaps = ["signer_narrowed", "filename_narrowed", "unenforced"]
    complete = dict(ALLOWED, complete=True, uncompared=list(gaps))
    r = _run_node(["driversFindingsHtml", "driverRowHtml"], """
      const complete = %s, incomplete = %s, clean = %s;
      out({ complete: driversFindingsHtml({ ...%s, blocklist: complete }),
            incomplete: driversFindingsHtml({ ...%s, blocklist: incomplete }),
            clean: driversFindingsHtml({ ...%s, blocklist: clean }),
            rowComplete: driverRowHtml({ ...%s, blocklist: complete }, false, false),
            rowIncomplete: driverRowHtml({ ...%s, blocklist: incomplete }, false, false) });
    """ % (json.dumps(complete), json.dumps(dict(complete, complete=False)),
           json.dumps(dict(ALLOWED, complete=True)), *(json.dumps(_row()) for _ in range(5))))
    # the three gaps of the policy are named, each with what would be needed to answer it
    for part in ("Not compared", "narrow their certificate root", "window of file versions",
                 "signing scenario does not carry", "user-mode scenario denies"):
        assert part in r["complete"], part
    # and a file that brought every value is not called incomplete for them
    assert "This comparison is not complete" not in r["complete"], r["complete"]
    assert "This comparison is not complete" in r["incomplete"]
    assert "Not compared" in r["incomplete"]
    # a policy without those rules says neither
    assert "Not compared" not in r["clean"] and "not complete" not in r["clean"]
    # the row carries the mark for the file's own gap only
    assert "drivers-row-partial" not in r["rowComplete"], r["rowComplete"]
    assert "the comparison is not complete" not in r["rowComplete"]
    assert "drivers-row-partial" in r["rowIncomplete"]


@needs_node
def test_a_signature_nobody_could_ask_about_is_not_a_driver_without_one():
    """The signature check is one PowerShell run with one timeout for all ~400 paths: when
    it does not answer, every record carries `signer: null`, `status: "unknown"` and a
    `detail`. That is a different statement from `NotSigned`, the data keeps the two apart,
    and the tab printed "no signer" for the whole box either way."""
    whole = dict(_row(), flags=[], posture=_posture())
    unsigned = dict(whole, signer=None, signature_status="NotSigned",
                    signature={"signer": None, "publisher": None, "tbs": None,
                               "status": "NotSigned", "signed_at": None, "detail": None})
    not_asked = dict(whole, signer=None, signature_status="unknown",
                     signature={"signer": None, "publisher": None, "tbs": None, "status": "unknown",
                                "signed_at": None,
                                "detail": "cannot be verified: Get-AuthenticodeSignature did not "
                                          "answer within 180s"})
    r = _run_node(["driversIdentityHtml", "driversWholeRecord", "driversDigestsHtml", "driversSignatureHtml",
                   "driversCatalogEntryHtml", "driversRecordPostureHtml", "driverRowHtml"], """
      const cases = %s;
      out(Object.fromEntries(Object.entries(cases).map(([key, record]) => [key, {
        dossier: driversSignatureHtml(record), row: driverRowHtml(record, false, false) }])));
    """ % json.dumps({"unsigned": unsigned, "notAsked": not_asked,
                      "signed": dict(whole, signature={"signer": "MSI", "publisher": "MSI", "tbs": None,
                                                       "status": "Valid", "signed_at": None,
                                                       "detail": None})}))
    for where in ("dossier", "row"):
        assert "not asked" in r["notAsked"][where], (where, r["notAsked"][where])
        assert "no signer" not in r["notAsked"][where], (where, r["notAsked"][where])
        assert "no signer" in r["unsigned"][where], (where, r["unsigned"][where])
        assert "not asked" not in r["unsigned"][where], (where, r["unsigned"][where])
    # and the reason the question could not be asked is in the dossier
    assert "did not answer within 180s" in r["notAsked"]["dossier"]
    # a file that is signed says neither
    assert "MICRO-STAR" in r["signed"]["row"] and "not asked" not in r["signed"]["row"]


@needs_node
def test_the_basis_keys_are_spelled_out():
    r = _run_node([], """
      out({ all: driverBasisWords(['sha256', 'sha1', 'md5', 'authenticode_sha256', 'authenticode_sha1',
                                   'signer_tbs', 'signer_publisher', 'filename']),
            unknownKey: driverBasisWords(['<img src=x>']), empty: driverBasisWords([]),
            uncompared: driverUncomparedWords(['signer_narrowed', 'filename_narrowed', 'unenforced']),
            uncomparedUnknown: driverUncomparedWords(['<img src=x>']) });""")
    assert len(r["all"]) == 8 and len(set(r["all"])) == 8, r["all"]
    assert any("Authenticode" in word for word in r["all"])
    # the publisher comparison has a word of its own: a rule it answered is not one the
    # root alone answered, and a reader has to be able to tell them apart
    assert any("publisher" in word for word in r["all"]), r["all"]
    assert r["empty"] == []
    # a key the policy grew that this does not know comes through as it came, not guessed
    # and not dropped; the panel that writes it is what escapes it
    assert r["unknownKey"] == ["<img src=x>"], r["unknownKey"]
    assert len(r["uncompared"]) == 3 and len(set(r["uncompared"])) == 3, r["uncompared"]
    assert r["uncomparedUnknown"] == ["<img src=x>"], r["uncomparedUnknown"]


# --- The posture banner ---------------------------------------------------------

VISIBLE = [("testsigning", True), ("kernel_debug", True), ("makemeppl", True)]
CAPABLE = [("secure_boot", False), ("hvci", False), ("blocklist", False)]
# The real box in its normal state (measured): HVCI is off and nothing a sample can read is switched
NORMAL = _posture(hvci=False)


def _banners(cases):
    return _run_node(["driversPostureHtml"], """
      const cases = %s;
      out(Object.fromEntries(Object.entries(cases).map(([key, posture]) => [key, {
        stance: driverPostureStance(posture), html: driversPostureHtml(posture, '') }])));
    """ % json.dumps(cases))


def _banner(posture):
    return _banners({"one": posture})["one"]["html"]


@needs_node
def test_the_js_table_and_the_python_table_agree():
    r = _run_node([], "out(DRIVER_POSTURE.map(s => [s.key, s.group, s.workbench, s.means, s.label]));")
    assert len(r) == len(driver_posture.SWITCHES)
    assert {key: (group, workbench) for key, group, workbench, _, _ in r} == \
        {k: (v["group"], v["workbench"]) for k, v in driver_posture.SWITCHES.items()}
    assert {key: means for key, _, _, means, _ in r} == {k: v["means"] for k, v in driver_posture.SWITCHES.items()}
    assert {key: label for key, _, _, _, label in r} == {k: v["label"] for k, v in driver_posture.SWITCHES.items()}


JUNK = ("False", 0, 1, "", [], {}, "on")


def _stance_cases():
    cases = {"detonation": _posture(), "normal": NORMAL, "empty": {}, "not an object": None}
    for name, value in VISIBLE + CAPABLE:
        cases[f"{name} on its workbench value"] = _posture(**{name: value})
        cases[f"{name} unread"] = _posture(**{name: None})
        cases[f"{name} missing"] = {k: v for k, v in _posture().items() if k != name}
        for n, junk in enumerate(JUNK):
            cases[f"{name} junk {n}"] = _posture(**{name: junk})
    cases["visible on, visible unread"] = _posture(testsigning=True, kernel_debug=None)
    cases["capable on, visible unread"] = _posture(hvci=False, kernel_debug=None)
    cases["capable unread"] = _posture(hvci=None, secure_boot=None, blocklist=None)
    cases["capable on, capable unread"] = _posture(hvci=False, secure_boot=None)
    cases["everything on its workbench value"] = _posture(**dict(VISIBLE + CAPABLE))
    return cases


@needs_node
def test_the_js_stance_is_the_python_stance_for_every_kind_of_posture():
    cases = _stance_cases()
    r = _run_node([], """
      const cases = %s;
      out(Object.fromEntries(Object.entries(cases).map(([key, posture]) => [key, driverPostureStance(posture)])));
    """ % json.dumps(cases))
    wrong = {k: (r[k], driver_posture.stance(p or {})["stance"]) for k, p in cases.items()
             if r[k] != driver_posture.stance(p or {})["stance"]}
    assert not wrong, wrong
    assert {"workbench", "unread", "capable", "detonation"} <= set(r.values())


@needs_node
def test_the_js_works_the_stance_out_itself_and_never_trusts_the_key_it_is_given():
    r = _run_node([], """
      out([driverPostureStance(%s), driverPostureStance(%s)]);
    """ % (json.dumps(dict(_posture(testsigning=True), stance="detonation")),
           json.dumps(dict(_posture(), stance="workbench"))))
    assert r == ["workbench", "detonation"], r


@needs_node
@pytest.mark.parametrize("name,value", VISIBLE)
def test_only_a_switch_a_sample_sees_turns_the_banner_red(name, value):
    html = _banner(_posture(**{name: value}))
    assert 'data-stance="workbench"' in html and "behaves differently" in html, html
    assert driver_posture.SWITCHES[name]["means"] in html
    # the banner names the switch a sample sees and none of the ones that only allow
    assert "stands away from a detonation chamber" not in html
    # and says what carries the posture without promising it for a passthrough's run (final review, Important 1)
    assert "a submission&#39;s result carries the posture" in html and "its result carries" not in html


@needs_node
@pytest.mark.parametrize("name,value", CAPABLE)
def test_a_switch_that_only_allows_is_capable_and_not_red(name, value):
    html = _banner(_posture(**{name: value}))
    assert 'data-stance="capable"' in html and "behaves differently" not in html, html
    assert 'data-stance="workbench"' not in html
    assert ("A switch that only loosens what may load stands away from a detonation chamber: "
            + driver_posture.SWITCHES[name]["means"] + ". A sample sees none of this.") in html
    # no capability is claimed the box does not have (final review, Important 4)
    assert "can do workbench work" not in html and "could do workbench work" not in html
    blocked = " Secure Boot is on, so the workbench posture cannot be switched on yet."
    assert (blocked in html) is (name != "secure_boot"), html


@needs_node
def test_a_capable_banner_says_secure_boot_blocks_the_workbench_only_when_it_was_read_on():
    blocked = "Secure Boot is on, so the workbench posture cannot be switched on yet."
    r = _banners({"on": _posture(hvci=False), "off": _posture(hvci=False, secure_boot=False),
                  "unread": _posture(hvci=False, secure_boot=None)})
    assert all(r[k]["stance"] == "capable" for k in r), r
    assert blocked in r["on"]["html"]
    assert blocked not in r["off"]["html"]
    # an unread Secure Boot is not "on" either
    assert blocked not in r["unread"]["html"] and "Secure Boot " + UNREAD_TAIL in r["unread"]["html"]


@needs_node
def test_the_real_box_is_not_red():
    html = _banner(NORMAL)
    assert 'data-stance="capable"' in html and 'data-stance="workbench"' not in html
    assert "behaves differently" not in html


@needs_node
def test_a_capable_switch_next_to_a_visible_one_is_named_by_the_visible_one_alone():
    html = _banner(_posture(testsigning=True, hvci=False))
    assert 'class="drivers-posture-box" data-stance="workbench"' in html
    said = html[html.index("drivers-posture-said"):html.index("drivers-posture-chips")]
    assert driver_posture.SWITCHES["testsigning"]["means"] in said
    assert driver_posture.SWITCHES["hvci"]["means"] not in said, said
    # its chip is there, and it is not the red one
    assert re.search(r'drivers-posture-chip" data-stance="capable"[^>]*><span class="drivers-posture-name">HVCI', html)
    assert re.search(r'drivers-posture-chip" data-stance="workbench"[^>]*><span class="drivers-posture-name">Test signing', html)


@needs_node
def test_an_unread_banner_says_what_could_not_be_read_and_is_neither_red_nor_capable():
    html = _banner(_posture(kernel_debug=None, hvci=False))
    assert 'class="drivers-posture-box" data-stance="unread"' in html, html
    assert "Whether a sample would see a difference is not known: " in html
    assert "Kernel debugging" in html and "could not be read, and a switch nothing read is not &quot;off&quot;." in html
    assert "behaves differently" not in html and "stands away from a detonation chamber" not in html


@needs_node
def test_the_detonation_banner_says_what_it_said_before():
    html = _banner(_posture())
    assert 'class="drivers-posture-box" data-stance="detonation"' in html
    assert "none of the six switches is away from it" in html
    assert "could not be read" not in html


UNREAD_TAIL = "could not be read, and a switch nothing read is not &quot;off&quot;."


@needs_node
def test_a_detonation_banner_with_a_switch_nothing_read_does_not_say_all_six_were_looked_at():
    html = _banner(_posture(hvci=None))
    assert 'class="drivers-posture-box" data-stance="detonation"' in html, html
    assert "none of the six" not in html
    assert "none of the switches that were read is away from it." in html
    assert "HVCI " + UNREAD_TAIL in html, html
    # and the chip says the same
    assert re.search(r'drivers-posture-chip" data-stance="unread"[^>]*><span class="drivers-posture-name">HVCI</span>'
                     r'<span class="drivers-posture-word">not read', html)


@needs_node
def test_a_capable_banner_with_a_switch_nothing_read_names_it():
    html = _banner(_posture(hvci=False, blocklist=None))
    said = html[html.index("drivers-posture-said"):html.index("drivers-posture-chips")]
    assert 'class="drivers-posture-box" data-stance="capable"' in html, html
    assert driver_posture.SWITCHES["hvci"]["means"] in said
    assert ("A sample sees none of this. Secure Boot is on, so the workbench posture cannot be switched on yet. "
            in said), said
    assert "MS driver blocklist " + UNREAD_TAIL in said, said
    assert "HVCI " + UNREAD_TAIL not in said, "an HVCI that was read is not an HVCI nothing read"


@needs_node
def test_no_banner_says_none_of_the_six_while_a_switch_is_unread():
    cases = {k: p for k, p in _stance_cases().items() if isinstance(p, dict)}
    r = _banners(cases)
    wrong = []
    for key, posture in cases.items():
        unread = [n for n in driver_posture.SWITCHES if not isinstance(posture.get(n), bool)]
        html = r[key]["html"]
        if unread and "none of the six" in html:
            wrong.append(key)
        # the workbench sentence is the brief's own and names what a sample sees; its chips name the rest
        if unread and r[key]["stance"] != "workbench":
            labels = [driver_posture.SWITCHES[n]["label"] for n in unread]
            said = html[html.index("drivers-posture-said"):html.index("drivers-posture-chips")]
            wrong += [f"{key}: {label} not named" for label in labels if label not in said]
    assert not wrong, wrong


@needs_node
def test_the_banner_is_red_only_when_a_sample_would_see_the_posture():
    cases = {"detonation": _posture(), "unread": _posture(kernel_debug=None), "capable": NORMAL}
    for name, value in VISIBLE + CAPABLE:
        cases[name] = _posture(**{name: value})
    r = _banners(cases)
    assert r["detonation"]["stance"] == "detonation"
    assert r["capable"]["stance"] == "capable"
    for name, _ in VISIBLE:
        assert r[name]["stance"] == "workbench", name
        assert 'class="drivers-posture-box" data-stance="workbench"' in r[name]["html"], name
    for name, _ in CAPABLE:
        assert r[name]["stance"] == "capable", name
        assert 'class="drivers-posture-box" data-stance="workbench"' not in r[name]["html"], name
    # a switch nothing could read is neither posture: the banner says so and is not red
    assert r["unread"]["stance"] == "unread"
    assert 'data-stance="workbench"' not in r["unread"]["html"]
    assert "not read" in r["unread"]["html"]
    # and the banner says what the posture costs, not only that it stands
    red = r["testsigning"]["html"]
    assert "workbench" in red.lower() and "differently" in red, red


@needs_node
def test_makemeppl_in_the_posture_means_loaded_and_not_registered():
    r = _run_node([], """
      out(driverPostureChips(%s).map(chip => [chip.key, chip.label, chip.word, chip.stance]));
    """ % json.dumps(_posture(makemeppl=True, hvci=False)))
    chips = {key: (label, word, stance) for key, label, word, stance in r}
    assert set(chips) == set(POSTURE_FIELDS)
    label, word, stance = chips["makemeppl"]
    assert "loaded" in (label + word).lower(), (label, word)
    assert "registered" not in (label + word).lower(), (label, word)
    assert stance == "workbench"
    assert chips["blocklist"][2] == "detonation", chips["blocklist"]
    assert chips["hvci"][2] == "capable", chips["hvci"]


def test_the_capable_colour_is_in_both_sheets_and_is_neither_red_nor_success():
    classic, cyberpunk = _root_values(), _cyberpunk_palette()
    style, theme = _strip_comments(_raw(STYLE_CSS)), _strip_comments(_raw(THEME_CSS))
    assert "--drivers-posture-capable" in style and "--drivers-posture-capable" in theme
    assert "--drivers-posture-capable-rgb" in style and "--drivers-posture-capable-rgb" in theme
    assert not _same_value(classic["--drivers-posture-capable"], cyberpunk["--drivers-posture-capable"])
    box = _rules(STYLE_CSS)['.drivers-posture-box[data-stance="capable"]']
    assert "var(--drivers-posture-capable)" in box
    chip = _rules(STYLE_CSS)['.drivers-posture-chip[data-stance="capable"]']
    assert "var(--drivers-posture-capable)" in chip
    for name, values in (("Classic", classic), ("Cyberpunk", cyberpunk)):
        capable = re.sub(r"\s+", "", values["--drivers-posture-capable"]).lower()
        others = {"red": RED_COLOURS, "success": SUCCESS_COLOURS,
                  "unread": ("--severity-medium",),
                  "state": tuple(f"--drivers-state-{s}" for s in STATES)}
        for kind, names in others.items():
            taken = {re.sub(r"\s+", "", values[n]).lower() for n in names if n in values}
            assert capable not in taken, (name, kind, capable)
        assert _contrast(values["--drivers-posture-capable"], values["--bg-card"]) >= 4.5, name


@needs_node
def test_the_dossier_names_only_the_switches_a_sample_sees_and_says_what_a_capable_box_is():
    postures = {"workbench": _posture(testsigning=True, hvci=False), "capable": NORMAL, "detonation": _posture(),
                "unread": _posture(kernel_debug=None, hvci=False)}
    r = _run_node(["driversRecordPostureHtml", "driversWholeRecord"], """
      const postures = %s;
      out(Object.fromEntries(Object.entries(postures).map(([key, posture]) => [key, {
        record: driversRecordPostureHtml({ sha256: 'a'.repeat(64), posture }),
        pass: driversPassHtml('Code', { state: 'done', limits: [], posture }) }])));
    """ % json.dumps(postures))
    for where in ("record", "pass"):
        assert "Taken in the workbench posture: Test signing on." in r["workbench"][where], r["workbench"][where]
        assert "HVCI" not in r["workbench"][where], r["workbench"][where]
        assert ("Taken on a box where a switch that only loosens what may load stood away from a detonation "
                "chamber: HVCI off." in r["capable"][where]), r["capable"][where]
        assert "could do workbench work" not in r["capable"][where]
        assert "workbench posture" not in r["capable"][where]
        assert "Taken in the detonation posture." in r["detonation"][where]
        assert "detonation posture" not in r["unread"][where], r["unread"][where]
        assert "not fully known" in r["unread"][where], r["unread"][where]
    assert "Kernel debugging could not be read when the record was made." in r["unread"]["record"]


@needs_node
def test_a_switch_that_could_not_be_read_names_its_reason_and_is_not_off():
    r = _run_node(["driversPostureHtml"], """
      const posture = %s;
      out({ chips: driverPostureChips(posture), html: driversPostureHtml(posture, ''),
            error: driversPostureHtml(null, 'Connection lost') });
    """ % json.dumps(_posture(hvci=None, detail=dict(DETONATION["detail"],
                                                     hvci="<img src=x> HVCI could not be read"))))
    hvci = next(chip for chip in r["chips"] if chip["key"] == "hvci")
    assert hvci["stance"] == "unread" and hvci["word"] != "off", hvci
    assert "<img" not in r["html"] and "&lt;img" in r["html"], "the reason is the box's own text"
    assert "Connection lost" in r["error"]


# --- The list -------------------------------------------------------------------

@needs_node
def test_the_list_dims_what_the_filter_does_not_match_and_keeps_every_row():
    rows = [_row(),
            _row(id="b" * 64, sha256="b" * 64, name="beep.sys", blocklist=dict(NOT_IN_CATALOG), catalog=None,
                 severity="low", source="disk", sources=["disk"], loaded=None),
            _row(id="c" * 64, sha256="c" * 64, name="dbutil_2_3.sys", blocklist=dict(BLOCKED), severity="low")]
    r = _run_node(["driversRenderList", "driversMatches", "driverRowHtml"], """
      driversState.rows = %s;
      const render = (query, stateFilter, sourceFilter) => {
          Object.assign(driversState, { query, stateFilter, sourceFilter });
          driversRenderList();
          const html = els['drivers-rows'].innerHTML;
          return { rows: [...html.matchAll(/data-id="(\\w)/g)].map(m => m[1]),
                   dim: [...html.matchAll(/class="drivers-row(?!-)([^"]*)"/g)].map(m => m[1].includes('drivers-row-dim')),
                   head: els['drivers-list-head'].textContent };
      };
      out({ all: render('', '', ''), name: render('beep', '', ''), state: render('', 'blocked', ''),
            source: render('', '', 'loaded'), none: render('zzz', '', '') });
    """ % json.dumps(rows), PRELUDE)
    assert r["all"]["rows"] == ["a", "b", "c"] and r["all"]["dim"] == [False, False, False]
    # the source filter is held against every source of a record, as /api/drivers does
    # it: the same file loaded and on disk passes both
    for key, dim in (("name", [True, False, True]), ("state", [True, True, False]),
                     ("source", [False, True, False]), ("none", [True, True, True])):
        assert r[key]["rows"] == ["a", "b", "c"], (key, r[key]["rows"])
        assert r[key]["dim"] == dim, (key, r[key]["dim"])
    assert "1 of 3" in r["name"]["head"], r["name"]["head"]
    assert "3" in r["all"]["head"]


@needs_node
def test_a_driver_name_signer_and_path_from_the_box_are_escaped():
    hostile = "<img src=x onerror=alert(1)>"
    r = _run_node(["driverRowHtml", "driversIdentityHtml", "driversWholeRecord", "driversDigestsHtml",
                   "driversSignatureHtml", "driversCatalogEntryHtml", "driversRecordPostureHtml"], """
      const row = { ...%s, name: %s, signer: %s, paths: [%s], detail: %s, state: 'missing' };
      out({ row: driverRowHtml(row, false, false), identity: driversIdentityHtml(row) });
    """ % (json.dumps(_row()), *(json.dumps(hostile) for _ in range(4))))
    for where, html in r.items():
        assert "<img" not in html and "&lt;img" in html, (where, html[:200])


@needs_node
def test_a_catalog_link_is_offered_only_when_it_is_http():
    r = _run_node([], """
      out(['https://www.loldrivers.io/drivers/x/', 'http://x/', 'javascript:alert(1)', 'JavaScript:alert(1)',
           'data:text/html,x', '/api/drivers', '', null].map(driversLink));""")
    assert r[:2] == ["https://www.loldrivers.io/drivers/x/", "http://x/"]
    assert r[2:] == [None] * 6, r


@needs_node
def test_the_identity_section_shows_everything_this_plan_knows_about_a_file():
    record = dict(_row(), sha1="b" * 40, md5="c" * 32, authenticode_sha256="d" * 64, authenticode_sha1="e" * 40,
                  subsystem="native", kind_detail=None, flags=[], posture=_posture(testsigning=True),
                  signature={"signer": "MICRO-STAR INTERNATIONAL CO., LTD.", "publisher": "MSI", "tbs": None,
                             "status": "Valid", "signed_at": "2019-01-01T00:00:00+00:00", "detail": None})
    r = _run_node(["driversIdentityHtml", "driversWholeRecord", "driversDigestsHtml", "driversSignatureHtml",
                   "driversCatalogEntryHtml", "driversRecordPostureHtml"], "out(driversIdentityHtml(%s));" % json.dumps(record))
    for part in ("rtcore64.sys", "a" * 64, "b" * 40, "c" * 32, "d" * 64, "Authenticode", "RTCore64",
                 r"C:\Windows\System32\drivers\rtcore64.sys", "MICRO-STAR", "a1b2", "x64", "loaded"):
        assert part in r, part
    assert "loldrivers.io" in r and "noopener" in r and "noreferrer" in r
    # every record carries the posture it was taken in, and the dossier shows it
    assert "test signing" in r.lower(), "the posture of the record is not in the dossier"


@needs_node
def test_a_row_shown_before_the_whole_record_arrives_claims_no_failed_digest():
    """A row of /api/drivers carries the SHA-256 and not the other four digests,
    and the dossier shows it until `GET /api/drivers/<sha256>` answers. A field
    the row does not carry is not a digest that could not be computed - and the
    posture is in the record, not in the row."""
    whole = dict(_row(), sha1="b" * 40, md5="c" * 32, flags=[], posture=_posture(),
                 signature={"signer": "MSI", "publisher": None, "tbs": None, "status": "Valid",
                            "signed_at": None, "detail": None})
    r = _run_node(["driversIdentityHtml", "driversWholeRecord", "driversDigestsHtml", "driversSignatureHtml",
                   "driversCatalogEntryHtml", "driversRecordPostureHtml"], """
      out({ row: driversIdentityHtml(%s), whole: driversIdentityHtml(%s) });
    """ % (json.dumps(_row()), json.dumps(whole)))
    assert "could not be computed" not in r["row"], r["row"]
    assert "carries no posture" not in r["row"], r["row"]
    assert "in the whole record and not in a row" in r["row"]
    # the whole record says both, because there the absence is the answer
    assert "Authenticode SHA-256 and Authenticode SHA-1 could not be computed" in r["whole"], r["whole"]
    assert "detonation posture" in r["whole"]


@needs_node
def test_a_record_without_a_digest_says_why_instead_of_showing_an_empty_hash():
    row = _row(id=r"path:c:\temp\x.sys", sha256=None, name="x.sys", paths=[r"C:\temp\x.sys"], source="dropped",
               sources=["dropped"], signer=None, signature_status="unknown",
               blocklist=dict(NOTHING_COMPARABLE), catalog=None, kind="unknown", arch=None, state="unreadable",
               detail="cannot be read: [Errno 13] Permission denied", loaded=None, severity="low")
    r = _run_node(["driversIdentityHtml", "driversWholeRecord", "driversDigestsHtml", "driversSignatureHtml",
                   "driversCatalogEntryHtml", "driversRecordPostureHtml"], "out(driversIdentityHtml(%s));" % json.dumps(row))
    assert "Permission denied" in r and "unreadable" in r
    assert not re.search(r"SHA-256[^<]*</[^>]+>\s*<[^>]*>\s*</", r), "an empty hash row instead of the reason"
    assert "no bytes" in r or "not read" in r, r


# --- Row to dossier -------------------------------------------------------------

@needs_node
def test_a_row_whose_bytes_could_not_be_read_opens_without_asking_for_a_400():
    """`GET /api/drivers/<sha256>` answers 400 for anything that is not 64 hex
    characters, and a record whose bytes could not be read is addressed
    `path:c:\\temp\\x.sys`. Its row is the one a reader most wants to open."""
    rows = [_row(), _row(id=r"path:c:\temp\x.sys", sha256=None, name="x.sys", paths=[r"C:\temp\x.sys"],
                         state="unreadable", detail="cannot be read", catalog=None, loaded=None,
                         blocklist=dict(NOTHING_COMPARABLE), severity="low")]
    r = _run_async(DRIVERS_FUNCTIONS, """
      driversState.rows = %s;
      await driverOpenDetail(%s);
      const first = { calls: [...calls], selected: driversState.selected,
                      identity: els['drivers-identity-body'].innerHTML };
      await driverOpenDetail(%s);
      out({ first, second: { calls: [...calls], selected: driversState.selected,
                             identity: els['drivers-identity-body'].innerHTML } });
    """ % (json.dumps(rows), json.dumps("a" * 64), json.dumps(r"path:c:\temp\x.sys")), PRELUDE)
    assert r["first"]["calls"] == ["/api/drivers/" + "a" * 64], r["first"]["calls"]
    assert r["second"]["calls"] == r["first"]["calls"], "the row without a digest was asked for over the API"
    assert r["second"]["selected"] == r"path:c:\temp\x.sys"
    assert "x.sys" in r["second"]["identity"] and "cannot be read" in r["second"]["identity"]


@needs_node
def test_pressing_inventory_says_why_it_did_not_finish_in_the_line_and_in_the_toast():
    """A 504 is the normal outcome on a box with 400 drivers: the route gives up
    after DRIVER_INVENTORY_TIMEOUT while the run goes on. The press is followed
    by a re-read of /api/drivers, which answers fine and used to clear the one
    slot the reason was in, so the line was empty and the toast had a title and
    no detail. The run's own message lives in a slot of its own."""
    rows = [_row()]
    answers = {
        "ok": {"status": 200, "data": {"ok": True, "count": 1}},
        "busy": {"status": 409, "data": {"error": "an inventory run is already going on"}},
        "late": {"status": 504, "data": {"error": "the driver inventory timed out (240s)"}},
        "windows": {"status": 501, "data": {"error": "the drivers of this machine can only be read on Windows"}},
    }
    r = _run_async(DRIVERS_FUNCTIONS, """
      driversState.rows = %s;
      const cases = %s;
      const out_ = {};
      for (const [key, answer] of Object.entries(cases)) {
          answers['/api/drivers/inventory'] = { ok: answer.status < 400, status: answer.status,
                                                json: async () => answer.data };
          toasts.length = 0;
          const ok = await driversRunInventory();
          out_[key] = { ok, notice: els['drivers-notice'].textContent, hidden: els['drivers-notice'].hidden,
                        toast: toasts.map(t => [t[0], t[2]]), disabled: els['drivers-inventory'].disabled,
                        busy: driversState.busy };
      }
      out(out_);
    """ % (json.dumps(rows), json.dumps(answers)), PRELUDE)
    # a run that finished says nothing and leaves no toast
    assert r["ok"] == {"ok": True, "notice": "", "hidden": True, "toast": [], "disabled": False, "busy": False}
    for key in ("busy", "late", "windows"):
        said = answers[key]["data"]["error"]
        assert said in r[key]["notice"], (key, r[key]["notice"])
        assert r[key]["hidden"] is False, key
        assert r[key]["toast"] and r[key]["toast"][0][0] == "error", key
        assert said in r[key]["toast"][0][1], (key, "the toast fired without its reason", r[key]["toast"])
        assert r[key]["ok"] is False and r[key]["busy"] is False and r[key]["disabled"] is False, key
    # and the 504, which is the normal one, says that the run goes on
    assert "The run goes on and stores what it builds" in r["late"]["notice"], r["late"]["notice"]
    assert "The run goes on and stores what it builds" in r["late"]["toast"][0][1]


@needs_node
def test_a_second_press_of_inventory_while_one_runs_is_no_request():
    r = _run_async(DRIVERS_FUNCTIONS, """
      driversState.busy = true;
      const ok = await driversRunInventory();
      out({ ok, calls: calls.filter(u => u === '/api/drivers/inventory').length });
    """, PRELUDE)
    assert r == {"ok": False, "calls": 0}


@needs_node
def test_a_row_announces_the_catalog_hit_that_makes_its_state_a_finding():
    """The aria-label of a <button> replaces everything inside it, so what is not
    in the label is not announced at all. A BYOVD row that reads only
    "rtcore64.sys, no rule matched" hands a screen reader the benign reading of
    the state this whole tab exists to qualify."""
    rows = {"byovd": _row(), "plain": _row(catalog=None, blocklist=dict(NOT_IN_CATALOG), severity="low",
                                           signer=None, loaded=None)}
    r = _run_node(["driverRowHtml"], """
      const rows = %s;
      out(Object.fromEntries(Object.entries(rows).map(([key, row]) =>
          [key, /aria-label="([^"]*)"/.exec(driverRowHtml(row, false, false))[1]])));
    """ % json.dumps(rows))
    byovd = r["byovd"]
    assert "rtcore64.sys" in byovd and "no rule matched" in byovd
    assert "known to the LOLDrivers catalog" in byovd, byovd
    assert "the comparison is not complete" in byovd, byovd
    assert "MICRO-STAR" in byovd and "loaded in the kernel" in byovd, byovd
    # and a row the catalog does not know says neither of the two loud things
    assert "known to the LOLDrivers catalog" not in r["plain"], r["plain"]
    assert "no signer" in r["plain"] and "not loaded" in r["plain"], r["plain"]


# --- The static panel: what reading the file itself found ---------------------------

SHA = "a" * 64
HOSTILE = '<img src=x onerror=alert(1)>'
ARM64_LIMIT = "no MajorFunction pattern for arm64 in this release; driver_entry is the entry point only"
X86_LIMIT = "no MajorFunction pattern for x86 in this release; driver_entry is the entry point only"


def _flag(**what):
    flag = {"type": "ioctl_dispatch", "severity": "medium",
            "detail": "IRP_MJ_DEVICE_CONTROL is handled at 0x140001200", "address": "0x140001200",
            "evidence": {"why": "the entry stores a handler into MajorFunction[14]", "basis": "code",
                         "store_at": "0x140001040",
                         "major_functions": [{"index": 14, "name": "IRP_MJ_DEVICE_CONTROL",
                                              "handler": "0x140001200", "store_at": "0x140001040"}]}}
    flag.update(what)
    return flag


def _pass(state="done", limits=(), **what):
    one = {"state": state, "detail": None, "limits": list(limits), "analyzed_at": "2026-12-02T10:00:00+00:00",
           "posture": _posture()}
    one.update(what)
    return one


NOT_RUN = {"state": "not_run", "detail": None, "limits": [], "analyzed_at": None, "posture": None}
FACTS = {"certificates": [
             {"role": "signer", "subject": "CN=MICRO-STAR INTERNATIONAL CO., LTD.", "issuer": "CN=DigiCert CA",
              "not_before": "2018-01-01T00:00:00Z", "not_after": "2020-01-01T00:00:00Z", "hash_algorithm": "sha1"},
             {"role": "timestamp", "subject": "CN=Timestamp", "issuer": "CN=Root", "not_before": "2017-01-01T00:00:00Z",
              "not_after": "2027-01-01T00:00:00Z", "hash_algorithm": "sha256"}],
         "valid_at_signing": True, "expired_now": True, "sha1_only": False, "revocation": "not_checked",
         "facts_detail": None}


def _whole(*flags, imports=None, code=None, **what):
    record = dict(_row(), sha1="b" * 40, md5="c" * 32, flags=list(flags), posture=_posture(),
                  static={"imports": imports or _pass(), "code": code or dict(NOT_RUN, limits=[])},
                  signature=dict({"signer": "MSI", "publisher": "MSI", "tbs": None, "status": "Valid",
                                  "signed_at": "2019-01-01T00:00:00+00:00", "detail": None}, **FACTS))
    record.update(what)
    return record


def _static(record, **state):
    """driversStaticHtml of a record, with a bit of the tab's state."""
    return _run_node(["driversStaticHtml"], """
      Object.assign(driversState, %s);
      out(driversStaticHtml(%s));
    """ % (json.dumps(state), json.dumps(record)), PRELUDE)


def _findings(record):
    return _run_node(["driversFindingsHtml"], "out(driversFindingsHtml(%s));" % json.dumps(record))


def _cell(html):
    return re.search(r'class="drivers-row-flags"[^>]*>([^<]*)<', html).group(1)


def _title(html):
    return re.search(r'class="drivers-row-flags" title="([^"]*)"', html).group(1)


@needs_node
def test_the_findings_column_tells_unmeasured_from_zero():
    rows = {"none": _row(static="none", flag_count=0), "zero": _row(static="imports", flag_count=0),
            "some": _row(static="code", flag_count=3, flag_severity={"high": 1, "medium": 1, "low": 1})}
    r = _run_node(["driverRowHtml"], """
      out(Object.fromEntries(Object.entries(%s).map(([key, row]) => [key, driverRowHtml(row, false, false)])));
    """ % json.dumps(rows))
    assert _cell(r["none"]) == "–" and _cell(r["zero"]) == "0" and _cell(r["some"]) == "3"
    assert "plan B" not in _title(r["none"]) and "not analysed" in _title(r["none"])
    assert "imports and strings" in _title(r["zero"]) and "code" not in _title(r["zero"])
    assert "imports, strings and code" in _title(r["some"])
    # the label of the button says it for a screen reader too, and a measured zero is not "no findings"
    label = lambda html: re.search(r'aria-label="([^"]*)"', html).group(1)
    assert "3 static findings" in label(r["some"])
    assert "no static findings in what was read" in label(r["zero"]) and "static findings" not in label(r["none"])
    assert "high 1" in _title(r["some"]), _title(r["some"])


@needs_node
def test_a_row_without_the_static_field_counts_nothing():
    r = _run_node(["driverRowHtml"], """
      const row = %s; delete row.static;
      out(driverRowHtml(row, false, false));""" % json.dumps(_row(flag_count=0)))
    assert _cell(r) == "–"


@needs_node
def test_every_flag_has_an_open_in_rizin_with_its_address():
    html = _static(_whole(_flag(address="0x140001010")))
    assert "driversOpenRizin(" in html and "0x140001010" in html and "Open in Rizin" in html
    assert SHA in html, "the button hands the SHA-256 of the record to the copy route"


@needs_node
def test_each_flag_says_severity_type_detail_address_and_needs_corroboration():
    html = _static(_whole(_flag(type="permissive_device", severity="high", detail="a device with an open SDDL",
                                address="0x140002000", needs_corroboration=True),
                          _flag(type="process_primitive", severity="low", detail="imports PsLookupProcessByProcessId",
                                address="0x140003000")))
    one, two = re.findall(r'<li class="drivers-flag [^"]*".*?</li>', html, re.S)[:2]
    for part in ("high", "permissive_device", "a device with an open SDDL", "0x140002000", "needs corroboration"):
        assert part in one, part
    assert "needs corroboration" not in two, "the word belongs to the flags that carry the key"
    assert "drivers-flag-high" in one and "drivers-flag-low" in two


@needs_node
def test_the_loudest_flag_is_first_whatever_order_the_server_sent():
    flags = [_flag(severity="low", type="a_low"), _flag(severity="high", type="a_high"),
             _flag(severity="medium", type="a_medium")]
    for html in (_static(_whole(*flags)), _findings(_whole(*flags))):
        places = [html.index(t) for t in ("a_high", "a_medium", "a_low")]
        assert places == sorted(places), html


@needs_node
def test_the_evidence_opens_with_why_and_names_what_it_read():
    html = _static(_whole(_flag(type="ioctl_code", severity="high", evidence={
        "why": "METHOD_NEITHER hands the handler raw pointers", "basis": "code", "code": "0x222003",
        "device_type": 34, "function": 2048, "method": "METHOD_NEITHER", "access": "FILE_ANY_ACCESS",
        "function_at": "0x140001200", "also_at": ["0x140001300", "0x140001340"]})))
    evidence = re.search(r'<details.*?</details>', html, re.S).group(0)
    assert evidence.index("METHOD_NEITHER hands") < evidence.index("0x222003") < evidence.index("0x140001200")
    for part in ("code", "METHOD_NEITHER", "FILE_ANY_ACCESS", "0x140001340", "2048", "34"):
        assert part in evidence, part
    major = _static(_whole(_flag()))
    assert "IRP_MJ_DEVICE_CONTROL" in major and "0x140001040" in major, "the stores of MajorFunction are shown"
    again = _static(_whole(_flag(type="no_access_check", evidence={
        "why": "no check imported", "basis": "import", "api": "ZwMapViewOfSection",
        "checks_looked_for": ["SeSinglePrivilegeCheck", "SeAccessCheck"]})))
    assert "SeSinglePrivilegeCheck" in again and "SeAccessCheck" in again, "what was looked for is said"


@needs_node
def test_static_shows_both_passes_with_their_state_time_and_every_limit_as_its_own_item():
    imports = _pass(limits=["Only the import table was read.", "2 imports are by ordinal."])
    code = _pass(limits=[ARM64_LIMIT, X86_LIMIT], level="entry")
    html = _static(_whole(imports=imports, code=code))
    for part in ("Only the import table was read.", "2 imports are by ordinal.", ARM64_LIMIT, X86_LIMIT,
                 "done", "2026-12-02", "Imports and strings", "Code"):
        assert part in html, part
    items = re.findall(r"<li>([^<]*)</li>", html)
    for limit in ("Only the import table was read.", "2 imports are by ordinal.", ARM64_LIMIT, X86_LIMIT):
        assert limit in items, ("each limit is an item of its own", limit)
    # a pass that did not run says so, and is not a pass without limits
    assert "not run" in _static(_whole())
    skipped = _static(_whole(code=_pass("skipped", detail="not a PE image")))
    assert "skipped" in skipped and "not a PE image" in skipped


@needs_node
def test_the_code_button_reads_analyse_until_the_code_pass_is_done():
    for state, word in (("not_run", "Analyse code"), ("failed", "Analyse code"), ("skipped", "Analyse code"),
                        ("done", "Analyse again")):
        code = _pass(state) if state != "not_run" else dict(NOT_RUN)
        html = _static(_whole(code=code))
        button = re.search(r'<button[^>]*driversAnalyzeCode\([^>]*>([^<]*)</button>', html)
        assert button and button.group(1) == word, (state, html)
        assert SHA in html
    busy = _static(_whole(), analyzing=SHA)
    assert re.search(r'<button[^>]*driversAnalyzeCode\([^>]*disabled', busy), "no second press while one runs"


@needs_node
def test_a_pass_that_ran_on_the_server_is_shown_while_it_runs_and_when_it_failed():
    running = {"sha256": SHA, "state": "running", "detail": None, "started_at": "2026-12-02T10:00:00+00:00",
               "finished_at": None}
    failed = dict(running, state="failed", detail="rizin died: signal 11", finished_at="2026-12-02T10:01:00+00:00")
    rows = [_row()]
    r = _static(_whole(), analysis=running, rows=rows)
    assert "running" in r and "rtcore64.sys" in r, r
    r = _static(_whole(), analysis=failed, rows=rows)
    assert "failed" in r and "rizin died: signal 11" in r, r
    done = _static(_whole(), analysis=dict(running, state="done"), rows=rows)
    assert "rizin died" not in done


@needs_node
def test_findings_no_longer_dumps_json():
    html = _findings(_whole(_flag(detail="a finding"), _flag(type="ioctl_code", detail="IOCTL 0x222003")))
    assert "{&quot;" not in html and "{&#" not in html and '{"' not in html
    assert "a finding" in html and "IOCTL 0x222003" in html and "0x140001200" in html
    assert "JSON.stringify" not in re.search(r"function driversFindingsHtml\(.*?\n}\n", SOURCE, re.S).group(0)
    assert "JSON.stringify" not in re.search(r"function driversFlagLineHtml\(.*?\n}\n", SOURCE, re.S).group(0)


@needs_node
def test_unanalysed_and_measured_nothing_are_two_sentences():
    none = _findings(dict(_whole(), static={"imports": dict(NOT_RUN), "code": dict(NOT_RUN)}))
    zero = _findings(_whole(imports=_pass(limits=["Only the import table was read."])))
    assert none != zero
    assert "not analysed" in none and "no static findings" not in none
    assert "no static findings in what was read" in zero and "not analysed" not in zero
    assert "Only the import table was read." in zero, "the limits stand beside a measured zero"
    # a row (static is the word) says the same two things
    assert "not analysed" in _findings(_row(static="none"))
    assert "no static findings in what was read" in _findings(_row(static="imports"))


@needs_node
def test_the_code_pass_limits_stand_with_a_measured_zero_of_the_code_too():
    html = _findings(_whole(imports=_pass(), code=_pass(limits=[ARM64_LIMIT])))
    assert ARM64_LIMIT in html and "no static findings in what was read" in html


@needs_node
def test_a_504_says_the_analysis_goes_on_and_a_later_open_shows_the_result():
    r = _run_async(DRIVERS_FUNCTIONS, """
      driversState.rows = [%s];
      driversState.selected = %s;
      driversState.record = %s;
      answers['/api/drivers/analyze'] = { ok: false, status: 504, json: async () => ({ running: true }) };
      const ok = await driversAnalyzeCode(%s);
      out({ ok, notice: els['drivers-static-body'].innerHTML, analyzing: driversState.analyzing,
            toasts: toasts.length });
    """ % (json.dumps(_row()), json.dumps(SHA), json.dumps(_whole()), json.dumps(SHA)), PRELUDE)
    assert r["ok"] is False and "still running" in r["notice"], r
    assert "the result is stored when it ends" in r["notice"]
    assert r["analyzing"] == "", "the press is over: the thread of the server is not this page's"


@needs_node
def test_every_failure_of_analyze_says_what_the_server_said():
    cases = {"busy": (409, {"busy": True, "sha256": "b" * 64}, "another driver"),
             "changed": (409, {"error": "the file changed or is gone"}, "the file changed or is gone"),
             "rizin": (503, {"error": "rizin is not installed", "path": "C:\\tools\\rizin.exe"}, "rizin is not installed"),
             "died": (502, {"error": "rizin died: signal 11"}, "rizin died: signal 11"),
             "not_pe": (422, {"error": "not a PE image"}, "not a PE image"),
             "windows": (501, {"error": "the drivers of this machine can only be read on Windows"},
                         "can only be read on Windows"),
             "gone": (404, {"error": "no driver record"}, "no driver record"),
             "nothing": (500, {}, "500")}
    r = _run_async(DRIVERS_FUNCTIONS, """
      driversState.rows = [%s, { ...%s, id: %s, sha256: %s, name: 'other.sys' }];
      driversState.selected = %s; driversState.record = %s;
      const out_ = {};
      for (const [key, [status, data]] of Object.entries(%s)) {
          answers['/api/drivers/analyze'] = { ok: false, status, json: async () => data };
          toasts.length = 0;
          const ok = await driversAnalyzeCode(%s);
          out_[key] = { ok, html: els['drivers-static-body'].innerHTML, toasts: toasts.length };
      }
      out(out_);
    """ % (json.dumps(_row()), json.dumps(_row()), json.dumps("b" * 64), json.dumps("b" * 64), json.dumps(SHA),
           json.dumps(_whole()), json.dumps({k: v[:2] for k, v in cases.items()}), json.dumps(SHA)), PRELUDE)
    for key, (_, data, said) in cases.items():
        assert said.lower() in r[key]["html"].lower(), (key, r[key]["html"][-400:])
        assert r[key]["ok"] is False and r[key]["toasts"] == 1, (key, "a failure is never silent")
    assert "other.sys" in r["busy"]["html"], "who is running"
    assert "C:\\tools\\rizin.exe" in r["rizin"]["html"]


@needs_node
def test_a_finished_analysis_updates_the_dossier_and_the_row_without_a_refresh():
    before = _row(static="imports", flag_count=0)
    after = _whole(_flag(), code=_pass(), flag_count=1, static="code",
                   flag_severity={"high": 0, "medium": 1, "low": 0})
    row_after = _row(static="code", flag_count=1, flag_severity={"high": 0, "medium": 1, "low": 0})
    r = _run_async(DRIVERS_FUNCTIONS, """
      driversState.rows = [%s]; driversState.selected = %s; driversState.record = %s;
      answers['/api/drivers/analyze'] = { ok: true, status: 200,
          json: async () => ({ ok: true, driver: %s, row: %s }) };
      const before = calls.length;
      const ok = await driversAnalyzeCode(%s);
      out({ ok, rows: driversState.rows.length, flags: driversState.record.flags.length,
            cell: els['drivers-rows'].innerHTML, statics: els['drivers-static-body'].innerHTML,
            findings: els['drivers-findings'].innerHTML, urls: calls.slice(before), analyzing: driversState.analyzing });
    """ % (json.dumps(before), json.dumps(SHA), json.dumps(_whole()), json.dumps(after), json.dumps(row_after),
           json.dumps(SHA)), PRELUDE)
    assert r["ok"] is True and r["rows"] == 1 and r["flags"] == 1 and r["analyzing"] == ""
    assert _cell(r["cell"]) == "1" and "Analyse again" in r["statics"] and "ioctl_dispatch" in r["findings"]
    assert r["urls"] == ["/api/drivers/analyze"], ("no full refresh after a good answer", r["urls"])


@needs_node
def test_analyze_posts_the_sha256_the_way_the_inventory_posts():
    r = _run_async(DRIVERS_FUNCTIONS, """
      driversState.rows = [%s]; driversState.selected = %s; driversState.record = %s;
      const seen = [];
      globalThis.fetch = async (url, options) => {
          seen.push({ url, method: (options || {}).method, body: (options || {}).body,
                      type: ((options || {}).headers || {})['Content-Type'] });
          return { ok: false, status: 504, json: async () => ({ running: true }) };
      };
      await driversAnalyzeCode(%s);
      await driversOpenRizin(%s, '0x140001010');
      out(seen);
    """ % (json.dumps(_row()), json.dumps(SHA), json.dumps(_whole()), json.dumps(SHA), json.dumps(SHA)), PRELUDE)
    assert r[0]["url"] == "/api/drivers/analyze" and r[0]["method"] == "POST"
    assert json.loads(r[0]["body"]) == {"sha256": SHA} and r[0]["type"] == "application/json"
    assert r[1]["url"] == f"/api/drivers/{SHA}/rizin-copy" and r[1]["method"] == "POST"
    block = _block()
    assert not re.search(r"fetch\(", re.sub(r"async function driversApi.*?\n}\n", "", block, flags=re.S)), \
        "every request of the block goes through driversApi"


@needs_node
def test_open_in_rizin_copies_opens_and_seeks():
    log = _run_async(DRIVERS_FUNCTIONS, """
      const log = [];
      globalThis.fetch = async (url, options) => {
          log.push((options.method || 'GET') + ' ' + url);
          return { ok: true, status: 200, json: async () => ({ path: 'C:\\\\up\\\\aaaa_x.sys' }) };
      };
      globalThis.openInRizin = async (path, options) => { log.push('openInRizin ' + path + ' ' + JSON.stringify(options)); return true; };
      globalThis.rizinSeek = async (addr, source) => { log.push('rizinSeek ' + addr + ' ' + source); return true; };
      const ok = await driversOpenRizin(%s, '0x140001010');
      out({ ok, log });
    """ % json.dumps(SHA), PRELUDE)
    assert log["ok"] is True
    assert log["log"] == ["POST /api/drivers/" + SHA + "/rizin-copy",
                          'openInRizin C:\\up\\aaaa_x.sys {"preset":false}', "rizinSeek 0x140001010 drivers"]


@needs_node
def test_a_failed_copy_is_shown_and_nothing_is_opened():
    r = _run_async(DRIVERS_FUNCTIONS, """
      driversState.rows = [%s]; driversState.selected = %s; driversState.record = %s;
      const log = [];
      globalThis.openInRizin = async () => { log.push('openInRizin'); return true; };
      globalThis.rizinSeek = async () => { log.push('rizinSeek'); return true; };
      answers['/api/drivers/%s/rizin-copy'] = { ok: false, status: 409,
          json: async () => ({ error: 'the file changed or is gone' }) };
      const ok = await driversOpenRizin(%s, '0x140001010');
      out({ ok, log, html: els['drivers-static-body'].innerHTML, toasts: toasts.length });
    """ % (json.dumps(_row()), json.dumps(SHA), json.dumps(_whole()), SHA, json.dumps(SHA)), PRELUDE)
    assert r["ok"] is False and r["log"] == []
    assert "the file changed or is gone" in r["html"] and r["toasts"] == 1


@needs_node
def test_a_copy_that_rizin_would_not_open_is_not_followed_by_a_seek():
    r = _run_async(DRIVERS_FUNCTIONS, """
      driversState.rows = [%s]; driversState.selected = %s; driversState.record = %s;
      const log = [];
      answers['/api/drivers/%s/rizin-copy'] = { ok: true, status: 200, json: async () => ({ path: 'C:\\\\x.sys' }) };
      globalThis.openInRizin = async () => false;
      globalThis.rizinSeek = async () => { log.push('rizinSeek'); return true; };
      const ok = await driversOpenRizin(%s, '0x140001010');
      out({ ok, log, html: els['drivers-static-body'].innerHTML });
    """ % (json.dumps(_row()), json.dumps(SHA), json.dumps(_whole()), SHA, json.dumps(SHA)), PRELUDE)
    assert r["ok"] is False and r["log"] == [] and "RIZIN tab" in r["html"], r


@needs_node
def test_hostile_text_in_a_flag_is_escaped():
    flag = _flag(type=HOSTILE, detail=HOSTILE, address=HOSTILE,
                 evidence={"why": HOSTILE, "basis": HOSTILE, "api": HOSTILE, "also_at": [HOSTILE],
                           "checks_looked_for": [HOSTILE],
                           "major_functions": [{"index": 1, "name": HOSTILE, "handler": HOSTILE, "store_at": HOSTILE}]})
    pass_ = _pass(limits=[HOSTILE], detail=HOSTILE)
    html = _static(_whole(flag, imports=pass_, code=pass_), analysis={"sha256": SHA, "state": "failed",
                                                                      "detail": HOSTILE}, staticNotice={"sha256": SHA, "text": HOSTILE, "code": ""})
    assert HOSTILE not in html and "&lt;img" in html
    assert HOSTILE not in _findings(_whole(flag, imports=pass_))


@needs_node
def test_identity_shows_the_chain_the_window_and_the_facts_with_not_known_for_none():
    r = _run_node(["driversIdentityHtml", "driversWholeRecord", "driversDigestsHtml", "driversSignatureHtml",
                   "driversCatalogEntryHtml", "driversRecordPostureHtml"], """
      out({ known: driversIdentityHtml(%s), unknown: driversIdentityHtml(%s), plain: driversIdentityHtml(%s) });
    """ % (json.dumps(_whole()), json.dumps(_whole(signature=dict(
        _whole()["signature"], valid_at_signing=None, expired_now=None, sha1_only=None,
        facts_detail="the signing time is not known"))),
           json.dumps(dict(_whole(), signature={"signer": "MSI", "publisher": None, "tbs": None, "status": "Valid",
                                                "signed_at": None, "detail": None}))))
    known, unknown = r["known"], r["unknown"]
    for part in ("signer", "timestamp", "CN=MICRO-STAR INTERNATIONAL CO., LTD.", "CN=DigiCert CA", "2018-01-01T00:00:00Z",
                 "2020-01-01T00:00:00Z", "sha1", "not checked"):
        assert part in known, part
    fact = lambda html, name: re.search(
        r'drivers-field-name">%s</span><span class="drivers-field-value"[^>]*>([^<]*)<' % re.escape(name), html).group(1)
    assert fact(known, "Valid at signing") == "yes" and fact(known, "Expired now") == "yes"
    assert fact(known, "Outer signature SHA-1 only") == "no"
    for name in ("Valid at signing", "Expired now", "Outer signature SHA-1 only"):
        assert fact(unknown, name) == "not known", name
    assert fact(unknown, "Revocation") == "not checked" and "the signing time is not known" in unknown
    assert "Revocation" not in r["plain"], "a record without the facts claims none"


@needs_node
def test_identity_says_the_certificates_are_read_from_the_file_and_not_verified():
    scope = ("The certificates were read from the file's bytes and not verified: any file can carry any "
             "certificate.")
    r = _run_node(["driversIdentityHtml", "driversWholeRecord", "driversDigestsHtml", "driversSignatureHtml",
                   "driversCatalogEntryHtml", "driversRecordPostureHtml"], """
      out({ scoped: driversIdentityHtml(%s), bare: driversIdentityHtml(%s) });""" % (
        json.dumps(_whole(signature=dict(_whole()["signature"], facts_scope=scope + " " + HOSTILE))),
        json.dumps(_whole())))
    for html in (r["scoped"], r["bare"]):
        assert "read from the file, not verified — any file can carry any certificate" in html
    assert "not verified: any file can carry any certificate." in r["scoped"] and HOSTILE not in r["scoped"]


@needs_node
def test_hostile_text_in_the_certificates_is_escaped():
    facts = dict(FACTS, certificates=[dict(FACTS["certificates"][0], subject=HOSTILE, issuer=HOSTILE,
                                           not_before=HOSTILE, hash_algorithm=HOSTILE)], facts_detail=HOSTILE)
    r = _run_node(["driversIdentityHtml", "driversWholeRecord", "driversDigestsHtml", "driversSignatureHtml",
                   "driversCatalogEntryHtml", "driversRecordPostureHtml"], """
      out(driversIdentityHtml(%s));""" % json.dumps(_whole(signature=dict(_whole()["signature"], **facts))))
    assert HOSTILE not in r and "&lt;img" in r


def test_flag_severities_have_classes_in_both_sheets_and_no_success_or_red_colour():
    for severity in ("high", "medium", "low"):
        for sheet in (STYLE_CSS, THEME_CSS):
            rules = {k: v for k, v in _rules(sheet).items() if f".drivers-flag-{severity}" in k}
            assert rules, (sheet, severity)
            body = " ".join(rules.values())
            assert not [c for c in SUCCESS_COLOURS + RED_COLOURS if c in body], (sheet, severity, body)
    assert "drivers-panel-later" not in _read(INDEX_HTML).split('id="drivers-static"')[1].split("</section>")[0]


def test_the_three_severities_are_three_tones_in_each_sheet():
    for sheet in (STYLE_CSS, THEME_CSS):
        rules = _rules(sheet)
        tones = {}
        for severity in ("high", "medium", "low"):
            body = " ".join(v for k, v in rules.items() if f".drivers-flag-{severity}" in k)
            tones[severity] = re.sub(r"\s+", "", body)
        assert len(set(tones.values())) == 3, (sheet, tones)


def test_the_narrow_layout_scrolls_instead_of_clipping_the_dossier():
    """Read from the sheet, not measured: below 1400 px the list, the dossier and
    the foldable row stack as three rows of a grid inside a tab of fixed height
    with `overflow: hidden`. The work area has to scroll there, or whatever does
    not fit is simply gone - and the three panels of the later plans have to
    give way before the one section that carries something."""
    css = _strip_comments(_raw(STYLE_CSS))
    # the narrow block of this tab, not the first one in the sheet (the SYSCALLS tab
    # has one at the same width)
    block = next((body for prelude, body in _css_blocks(css)
                  if prelude.startswith("@media") and "1399px" in prelude and body and ".drivers-work" in body), None)
    assert block, "no narrow media query for the DRIVERS work area in style.css"
    work = re.search(r"\.drivers-work \{([^}]*)\}", block)
    assert work and re.search(r"overflow-y:\s*auto", work.group(1)), \
        "the stacked work area does not scroll: what does not fit is clipped by .tab-content"
    later = _rules(STYLE_CSS)[".drivers-panel-later"]
    assert not re.search(r"flex:\s*0\s+0\b", later), \
        "the placeholders of the later plans cannot shrink, so Identity yields first"
    assert re.search(r"flex:\s*0\s+1\b", later), later


# --- The catalog panel ----------------------------------------------------------

@needs_node
def test_the_catalog_panel_tells_a_missing_file_from_one_that_denies_nothing():
    answer = {"catalog": {"state": "ok", "detail": None, "path": r"C:\tools\loldrivers\loldrivers.json",
                          "source": "loldrivers.io", "entries": 1374, "skipped": 3,
                          "fetched_at": "2026-11-29T08:00:00+00:00"},
              "policy": {"state": "ok", "detail": None, "path": r"C:\tools\loldrivers\policy.xml",
                         "version": "10.0.0.0", "rules": 0, "counts": {},
                         "note": "this policy denies nothing: it carries no deny rule and no denied signer"},
              "directory": r"C:\tools\loldrivers"}
    missing = {"catalog": {"state": "missing", "detail": r"C:\tools\loldrivers\loldrivers.json: No such file",
                           "path": r"C:\tools\loldrivers\loldrivers.json", "source": "loldrivers.io",
                           "entries": 0, "skipped": 0, "fetched_at": None},
               "policy": {"state": "unreadable", "detail": "not a policy: <img src=x>",
                          "path": r"C:\tools\loldrivers\policy.xml", "version": None, "rules": 0,
                          "counts": {}, "note": None},
               "directory": r"C:\tools\loldrivers"}
    r = _run_node(["driversCatalogHtml", "driversArtifactHtml"], """
      out({ ok: driversCatalogHtml(%s), missing: driversCatalogHtml(%s), none: driversCatalogHtml(null) });
    """ % (json.dumps(answer), json.dumps(missing)))
    assert "1,374" in r["ok"] and "3" in r["ok"]
    assert "denies nothing" in r["ok"], "an empty policy must not read as a clean machine"
    assert "missing" in r["missing"] and "No such file" in r["missing"]
    assert "unreadable" in r["missing"] and "&lt;img" in r["missing"] and "<img" not in r["missing"]
    # without either file every driver is `unknown`, and that must not read as an answer
    assert "nothing is known" in r["missing"], r["missing"]
    assert r["none"]


# --- The run ---------------------------------------------------------------------

@needs_node
def test_the_run_line_says_what_each_source_answered_even_while_it_still_runs():
    sources = {"kernel_modules": {"state": "ok", "count": 212, "skipped": 0, "detail": None},
               "kernel_services": {"state": "failed", "count": 0, "skipped": 0,
                                   "detail": "the registry key was refused"},
               "driver_files": {"state": "partial", "count": 390, "skipped": 4,
                                "detail": "4 files were not read"}}
    # One shape for every state of a run: a field it has not filled is null, and a
    # client that polls after a 504 reads those as "not known yet", never as zero.
    running = dict({key: None for key in
                    ("took", "detail", "count", "found", "known_vulnerable", "blocked", "allowed", "unknown",
                     "flag_count", "catalog", "policy", "posture", "signatures", "phase", "progress")},
                   state="running", analyzed_at="2026-11-30T10:00:00+00:00", sources=sources)
    done = dict(running, state="done", took=96.4, count=402, found=604, known_vulnerable=2, blocked=1,
                allowed=1, unknown=400, flag_count=0,
                signatures={"state": "failed", "asked": 402, "answered": 0,
                            "detail": "Get-AuthenticodeSignature did not answer within 180s"})
    r = _run_node(["driversRunHtml", "driversRunSignaturesHtml"], """
      out({ running: driversRunHtml(%s), done: driversRunHtml(%s), none: driversRunHtml(null) });
    """ % (json.dumps(running), json.dumps(done)))
    # what each source answered is there in both, which is what the line exists for
    for key in ("running", "done"):
        for part in ("kernel_services", "refused", "partial", "212", "390", "4"):
            assert part in r[key], (key, part)
    # A run that has not counted yet claims no count at all - not a zero, and not a dash
    for word in ("records", "known-vulnerable", "blocked", "nothing is known", " s"):
        assert word not in r["running"], word
    assert "–" not in r["running"], r["running"]
    assert "signatures" not in r["running"], "a batch that has not run yet is not a failed one"
    # and a run that is done says every one of them
    for part in ("402 records", "2 known-vulnerable", "96.4 s", "blocked 1", "no rule matched 1",
                 "nothing is known 400"):
        assert part in r["done"], part
    # the signature batch is the fourth source of a run: one PowerShell run with one
    # timeout answers for the whole box, so a batch that failed takes the signer half of
    # every record with it, and three sources reading `ok` beside it would read as a
    # complete inventory
    assert "signatures" in r["done"] and "0 of 402 answered" in r["done"], r["done"]
    assert 'data-state="failed"' in r["done"]
    assert "did not answer within 180s" in r["done"]
    assert r["none"] == "", "no run of this process: the line stays away"


# --- The carried findings of the LOGS tab ---------------------------------------

def test_every_log_source_has_a_series_colour_in_events_over_time():
    """LOGS_SOURCE_COLORS paints the stacked bars of EVENTS OVER TIME. A source
    without an entry there takes a generic chart colour, so the `drivers` series
    was red in its chip and another colour in the histogram."""
    import log_store                       # noqa: WPS433 - after conftest set sys.path
    block = re.search(r"const LOGS_SOURCE_COLORS = \{(.*?)\};", SOURCE, re.S).group(1)
    named = dict(re.findall(r"(\w+):\s*'var\((--[\w-]+)\)'", block))
    assert set(named) == set(log_store.SOURCES), set(log_store.SOURCES) ^ set(named)
    chip = re.search(r"\.logs-source-drivers[^{]*\{([^}]*)\}", _strip_comments(_raw(STYLE_CSS))).group(1)
    assert named["drivers"] == re.search(r"--logs-src:\s*var\((--[\w-]+)\)", chip).group(1)


@needs_node
def test_the_known_series_come_first_whatever_the_bins_hold():
    r = _run_node(["logsSourceKeys"], """
      out(logsSourceKeys([{ counts: { drivers: 1, zzz: 2, powershell: 3 } }, { counts: { dns: 1 } }]));""",
                  _const_source("LOGS_SOURCE_COLORS"))
    assert r == ["powershell", "dns", "drivers", "zzz"], r


OTHER = "b" * 64


def _after_504(then):
    """Press Analyse code on A (answered 504), then run `then` (JS); out() whatever it says."""
    return _run_async(DRIVERS_FUNCTIONS, """
      driversState.rows = [%s, { ...%s, id: %s, sha256: %s, name: 'other.sys' }];
      driversState.selected = %s; driversState.record = %s;
      answers['/api/drivers/analyze'] = { ok: false, status: 504, json: async () => ({ running: true }) };
      await driversAnalyzeCode(%s);
      const staticHtml = () => els['drivers-static-body'].innerHTML;
      const first = staticHtml();
      %s
    """ % (json.dumps(_row()), json.dumps(_row()), json.dumps(OTHER), json.dumps(OTHER), json.dumps(SHA),
           json.dumps(_whole()), json.dumps(SHA), then), PRELUDE)


@needs_node
def test_a_504_notice_goes_once_the_reopened_record_has_the_result():
    done = _whole(code=_pass())
    r = _after_504("""
      answers['/api/drivers/%s'] = { ok: true, status: 200, json: async () => ({ driver: %s }) };
      await driverOpenDetail(%s);
      out({ first, after: staticHtml() });
    """ % (SHA, json.dumps(done), json.dumps(SHA)))
    assert "still running" in r["first"]
    assert "still running" not in r["after"] and "Analyse again" in r["after"], r["after"]


@needs_node
def test_a_504_notice_stays_while_the_reopened_record_has_not_moved_on():
    r = _after_504("""
      answers['/api/drivers/%s'] = { ok: true, status: 200, json: async () => ({ driver: %s }) };
      await driverOpenDetail(%s);
      out({ after: staticHtml() });
    """ % (SHA, json.dumps(_whole()), json.dumps(SHA)))
    assert "still running" in r["after"], "the pass has not ended: the notice is still true"


@needs_node
def test_the_notice_of_one_driver_is_not_shown_over_another():
    r = _after_504("""
      const a = %s, b = { ...%s, sha256: %s, id: %s };
      out({ first, forA: driversStaticHtml(a), forB: driversStaticHtml(b) });
    """ % (json.dumps(_whole()), json.dumps(_whole()), json.dumps(OTHER), json.dumps(OTHER)))
    assert "still running" in r["forA"] and "still running" not in r["forB"], r["forB"]
    # and opening the other driver lets the notice go, so it is not back on a return
    r = _after_504("""
      answers['/api/drivers/%s'] = { ok: true, status: 200, json: async () => ({ driver: { ...%s, sha256: %s, id: %s } }) };
      await driverOpenDetail(%s);
      const onB = staticHtml();
      answers['/api/drivers/%s'] = { ok: true, status: 200, json: async () => ({ driver: %s }) };
      await driverOpenDetail(%s);
      out({ onB, onA: staticHtml() });
    """ % (OTHER, json.dumps(_whole()), json.dumps(OTHER), json.dumps(OTHER), json.dumps(OTHER), SHA,
           json.dumps(_whole()), json.dumps(SHA)))
    assert "still running" not in r["onB"] and "still running" not in r["onA"], r


@needs_node
def test_a_refresh_lets_the_notice_go():
    r = _after_504("""
      await driversRefresh();
      out({ after: staticHtml() });
    """)
    assert "still running" not in r["after"]


@needs_node
def test_the_analysis_of_the_server_is_visible_with_no_driver_chosen():
    running = {"sha256": SHA, "state": "running", "detail": None, "started_at": "2026-12-02T10:00:00+00:00",
               "finished_at": None}
    failed = dict(running, state="failed", detail="rizin died: signal 11")
    for analysis, word in ((running, "was running when the list was last read"), (failed, "rizin died: signal 11")):
        html = _static(None, analysis=analysis, rows=[_row()])
        assert word in html and "rtcore64.sys" in html, html
        assert "Choose a driver" in html
    nodigest = _static(_row(id=r"path:c:\x.sys", sha256=None), analysis=failed, rows=[_row()])
    assert "rizin died: signal 11" in nodigest


@needs_node
def test_an_answer_without_a_record_says_so_and_not_the_status():
    r = _run_async(DRIVERS_FUNCTIONS, """
      driversState.rows = [%s]; driversState.selected = %s; driversState.record = %s;
      answers['/api/drivers/analyze'] = { ok: true, status: 200, json: async () => ({ ok: true }) };
      const ok = await driversAnalyzeCode(%s);
      out({ ok, html: els['drivers-static-body'].innerHTML, toasts: toasts.length });
    """ % (json.dumps(_row()), json.dumps(SHA), json.dumps(_whole()), json.dumps(SHA)), PRELUDE)
    assert r["ok"] is False and "carried no record" in r["html"] and "status 200" not in r["html"], r
    assert r["toasts"] == 1
