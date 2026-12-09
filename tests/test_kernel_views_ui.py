"""KERNEL in both tabs, and the KD panel: what a local kernel debugger says, or why it cannot be asked.

The defects these tests exist against, all the same defect in different places:

  * a button that does nothing. A query that `/api/kd/status` says cannot be asked is shown
    as its reason, not as a control that answers nothing.
  * "does not work" where nobody measured. `unprobed` has its own sentence and names the
    script that measures.
  * a console that promises what a local session cannot do. The panel says out loud that
    there are no breakpoints, no registers, no stacks and no dump.
  * output from the kernel reaching the page as markup.
"""

import json
import os
import re

import pytest

from test_edr_ui import PRELUDE as EDR_PRELUDE
from test_frontend import SOURCE, _run_node as _run, needs_node
from test_theme import INDEX_HTML, STYLE_CSS, THEME_CSS, _const_source, _read, _rules, _tab_markup

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = "const out = value => console.log(JSON.stringify(value));\n"

KD_FUNCTION_NAME = re.compile(r"^(?:async )?function (kd\w*)\(", re.M)
KD_FUNCTIONS = list(dict.fromkeys(KD_FUNCTION_NAME.findall(SOURCE)))
BLOCK_CONSTS = ["KD_VERDICT_SAID", "KD_SAID_LOCAL", "KD_QUERY_ARGUMENT"]
HELPERS = ["escapeHtml", "jsArg", "cssToken", "formatAlertTime"]
ELEMENT_IDS = ["kd-state", "kd-queries", "kd-output", "kd-command", "kd-notice", "drivers-kernel-body"]

QUERIES = ("driver_object", "device_object", "minifilters", "process_callbacks", "thread_callbacks",
           "image_callbacks", "process_protection")


def _block():
    """The source of the KERNEL VIEWS block of app.js, up to the banner of the next one."""
    banner = "// =============================================\n"
    head = banner + "// KERNEL VIEWS\n" + banner
    start = SOURCE.index(head)
    end = SOURCE.find(banner, start + len(head))
    return SOURCE[start:end if end != -1 else len(SOURCE)]


def _run_node(script, prelude=""):
    consts = "\n".join(_const_source(c) for c in BLOCK_CONSTS + ["kdState"])
    return _run(list(dict.fromkeys(HELPERS + KD_FUNCTIONS)), script, OUT + consts + "\n" + prelude)


def status(verdict="works", reason="kd answered with a driver object", symbols="ok", queries=None, session=None,
           **extra):
    """A `/api/kd/status` answer, shaped as the route shapes it."""
    labels = {"driver_object": "Driver object and dispatch table",
              "device_object": "Device object and its security descriptor",
              "minifilters": "Minifilter stack",
              "process_callbacks": "Process-creation callbacks",
              "thread_callbacks": "Thread-creation callbacks",
              "image_callbacks": "Image-load callbacks",
              "process_protection": "Protection of a process, from the kernel"}
    arguments = {"driver_object": "name", "device_object": "address", "minifilters": None,
                 "process_callbacks": None, "thread_callbacks": None, "image_callbacks": None,
                 "process_protection": "address"}
    available = {name: {"label": labels[name], "argument": arguments[name],
                        "available": verdict == "works" and (symbols == "ok" or name in QUERIES[:3]),
                        "reason": None if verdict == "works" and (symbols == "ok" or name in QUERIES[:3])
                        else ("the symbol store is missing: run `make symbols` on the host"
                              if verdict == "works" else reason)}
                 for name in QUERIES}
    available.update(queries or {})
    out = {"arch": "arm64", "exe": r"C:\Program Files (x86)\Windows Kits\10\Debuggers\arm64\kd.exe",
           "posture": {"secure_boot": True, "kernel_debug": False},
           "probe": {"verdict": verdict, "reason": reason, "stale_build": False, "arch": "arm64",
                     "output": None, "command": None, "at": None, "build": None, "kd": None,
                     "secure_boot": True, "debug": False, "elevated": True},
           "symbols": {"state": symbols, "expected": {"guid": "A" * 32, "age": 1}, "found": None,
                       "reason": "the symbol store matches this kernel" if symbols == "ok"
                       else "no symbol store holds the kernel's PDB: run `make symbols` on the host"},
           "queries": available, "session": session}
    out.update(extra)
    return out


# --- the markup ----------------------------------------------------------------------------

def test_the_drivers_kernel_panel_is_no_longer_a_plan_placeholder():
    markup = _tab_markup("drivers")
    section = re.search(r'<section[^>]*id="drivers-kernel".*?</section>', markup, re.S).group(0)
    assert "data-plan" not in section, "this plan fills it"
    assert "drivers-panel-later" not in section
    assert 'id="drivers-kernel-body"' in section
    assert not re.search(r"[Pp]lan D\b", re.sub(r"<[^>]+>", " ", section)), "the placeholder sentence is gone"


def test_the_kd_panel_sits_under_the_work_area_of_drivers():
    markup = _tab_markup("drivers")
    for part in ELEMENT_IDS:
        if part.startswith("kd-"):
            assert 'id="%s"' % part in markup, part
    assert markup.index('id="drivers-work"') < markup.index('id="kd-state"')


def test_the_console_input_says_what_it_takes_and_starts_closed():
    """Nothing is known about the box until /api/kd/status answers, so it starts disabled.

    An enabled field in the markup is open for the moment before the first read - and on a
    box that refuses, for as long as the request takes.
    """
    markup = _tab_markup("drivers")
    field = re.search(r'<input[^>]*id="kd-command"[^>]*>', markup).group(0)
    assert "aria-label" in field or "placeholder" in field
    run = re.search(r'<button[^>]*id="kd-run"[^>]*>', markup).group(0)
    for control in (field, run):
        assert "disabled" in control, control
        assert "title=" in control, control


# --- the four verdicts ---------------------------------------------------------------------

@needs_node
def test_an_unprobed_box_says_so_and_names_the_script_and_offers_no_button():
    html = _run_node("out(kdClosedHtml(%s));" % json.dumps(
        status(verdict="unprobed", reason="nothing has measured local kernel debugging on this box yet: run "
                                          "scripts\\probe-local-kd.ps1 as administrator")))
    assert "probe-local-kd.ps1" in html
    assert "<button" not in html
    assert "does not work" not in html.lower() and "not supported" not in html.lower()


@needs_node
@pytest.mark.parametrize("verdict,word", [("refused", "refuses"), ("unavailable", "no kernel debugger"),
                                          ("error", "could not finish")])
def test_each_verdict_has_its_own_sentence(verdict, word):
    html = _run_node("out(kdClosedHtml(%s));" % json.dumps(status(verdict=verdict, reason="because of this")))
    assert word in html.lower(), (verdict, html)
    assert "because of this" in html, verdict
    assert "<button" not in html


@needs_node
def test_a_working_box_offers_every_query_it_can_actually_ask():
    """Every query is listed; the ones that need an argument this call has none for are not
    offered as controls. A button that would answer 400 is a button that does nothing."""
    html = _run_node("kdState.status = %s; out(kdQueriesHtml(kdState.status));"
                     % json.dumps(status(symbols="ok")))
    for name in QUERIES:
        assert 'data-query="%s"' % name in html, name
    offered = {"minifilters", "process_callbacks", "thread_callbacks", "image_callbacks"}
    assert html.count("<button") == len(offered)
    for name in offered:
        assert "kdRunQuery(&quot;%s&quot;" % name in html, name
    for name in ("driver_object", "device_object", "process_protection"):
        assert "kdRunQuery(&quot;%s&quot;" % name not in html, name


@needs_node
def test_a_query_that_needs_symbols_shows_its_reason_instead_of_a_button():
    html = _run_node("kdState.status = %s; out(kdQueriesHtml(kdState.status));"
                     % json.dumps(status(symbols="missing")))
    assert "make symbols" in html
    # jsArg escapes for an HTML attribute, so the argument appears as &quot;name&quot;
    assert "kdRunQuery(&quot;process_callbacks&quot;" not in html
    assert 'data-query="process_callbacks" data-available="false"' in html
    # the ones that need none are still offered
    assert "kdRunQuery(&quot;minifilters&quot;" in html
    assert 'data-query="minifilters" data-available="true"' in html


@needs_node
def test_the_panel_says_what_a_local_session_cannot_do():
    html = _run_node("out(kdOutputHtml(%s));" % json.dumps({"output": "", "session": None}))
    for missing in ("break", "register", "stack", "dump"):
        assert missing in html.lower(), missing


@needs_node
def test_output_from_the_kernel_reaches_the_page_escaped():
    html = _run_node("out(kdOutputHtml(%s));" % json.dumps(
        {"output": "<img src=x onerror=alert(1)>", "session": "s1"}))
    assert "<img" not in html and "&lt;img" in html


@needs_node
def test_a_symbol_state_that_is_not_ok_is_named_with_both_signatures():
    html = _run_node("out(kdStateHtml(%s));" % json.dumps(status(symbols="stale")))
    assert "stale" in html.lower() and "make symbols" in html


@needs_node
def test_the_state_names_the_debugger_and_the_two_posture_switches():
    html = _run_node("out(kdStateHtml(%s));" % json.dumps(status()))
    assert "kd.exe" in html
    assert "secure boot" in html.lower() and "kernel debug" in html.lower()


# --- the block is covered by these tests ---------------------------------------------------

def test_the_lists_of_the_tests_cover_the_whole_block():
    block = _block()
    assert set(KD_FUNCTION_NAME.findall(block)) == set(KD_FUNCTIONS)
    consts = set(re.findall(r"^(?:const|let) ([A-Za-z_][A-Za-z0-9_]*)", block, re.M))
    assert consts == set(BLOCK_CONSTS) | {"kdState"}, consts
    for element in re.findall(r"getElementById\('([^']+)'\)", block):
        assert element in ELEMENT_IDS or element.startswith("edr-"), element


def test_every_element_the_block_writes_into_is_on_the_page():
    html = _read(INDEX_HTML)
    for element in ELEMENT_IDS:
        assert 'id="%s"' % element in html, element


# --- colours --------------------------------------------------------------------------------

def test_the_kd_states_have_a_colour_in_both_sheets_and_none_of_them_is_red_or_success():
    for sheet in (STYLE_CSS, THEME_CSS):
        assert "--kd-state-unprobed" in _read(sheet), sheet
    for sheet in (STYLE_CSS, THEME_CSS):
        for selector, body in _rules(sheet).items():
            if "kd-" not in selector:
                continue
            assert "--severity-critical" not in body, selector
            assert "--accent-green" not in body, selector


def test_the_assets_moved_on_with_their_versions():
    html = _read(INDEX_HTML)
    for asset, version in (("style.css", 115), ("theme-cyberpunk.css", 45), ("app.js", 198)):
        assert int(re.search(rf"{re.escape(asset)}\?v=(\d+)", html).group(1)) >= version, asset
    assert "theme-layout.css?v=14" in html


# --- the EDR side -----------------------------------------------------------------------------

@needs_node
def test_the_edr_kernel_section_shows_the_same_named_state():
    """EDR HUNTING's KERNEL says what DRIVERS' does: one reader, one sentence."""
    from test_edr_ui import _run_node as edr_run
    html = edr_run(["edrClosedHtml"], "out(edrClosedHtml(%s, 'kernel'));" % json.dumps(
        {"kernel": ["The kernel view needs a local kernel debugger, which needs Secure Boot off."],
         "inside": ["needs PPL"]}))
    assert "kernel debugger" in html and "<button" not in html


# --- INSIDE: the artifact this box waits for ------------------------------------------------
#
# The panel exists so that "closed" has a reason a reader can act on: the architecture, the
# directory, and which of the three files are there. It never grows a control - on this box
# there is nothing an artifact could be installed from.

INSIDE_ARM64 = {
    "arch": "arm64", "dir": "prebuilt/makemeppl/arm64", "state": "unsupported_arch",
    "complete": False, "loaded": None, "build": "26220.5770", "build_supported": None,
    "files": [{"name": "MakeMePPL.sys", "present": False}, {"name": "PplCtl.exe", "present": False},
              {"name": "ppl_test.cer", "present": False}],
    "reason": ("MakeMePPL is x64-only upstream (its README requires a Windows x64 test VM) and ships no "
               "release, so there is no arm64 artifact to install; a kernel driver has no compatibility "
               "mode on arm64"),
}
INSIDE_INCOMPLETE = dict(INSIDE_ARM64, arch="x64", dir="prebuilt/makemeppl/x64", state="incomplete",
                         files=[{"name": "MakeMePPL.sys", "present": True},
                                {"name": "PplCtl.exe", "present": False},
                                {"name": "ppl_test.cer", "present": True}],
                         reason="PplCtl.exe is missing from prebuilt/makemeppl/x64")


def _inside(artifact, closed=("The inside view needs PPL, granted through a MakeMePPL artifact.",)):
    from test_edr_ui import _run_node as edr_run
    return edr_run(["edrInsideHtml"], "out(edrInsideHtml(%s, %s));" % (json.dumps(list(closed)),
                                                                      json.dumps(artifact)))


@needs_node
def test_inside_names_the_architecture_the_directory_and_the_three_files():
    html = _inside(INSIDE_ARM64)
    assert "prebuilt/makemeppl/arm64" in html
    for name in ("MakeMePPL.sys", "PplCtl.exe", "ppl_test.cer"):
        assert name in html, name
    assert "x64-only" in html


@needs_node
def test_inside_offers_no_button_at_all():
    assert "<button" not in _inside(INSIDE_ARM64)
    assert "<button" not in _inside(INSIDE_INCOMPLETE)


@needs_node
def test_inside_tells_a_file_that_is_there_from_one_that_is_not():
    html = _inside(INSIDE_INCOMPLETE)
    assert re.search(r"MakeMePPL\.sys.{0,80}there", html, re.S | re.I)
    assert re.search(r"PplCtl\.exe.{0,80}missing", html, re.S | re.I)


@needs_node
def test_inside_never_says_the_driver_is_not_loaded_when_nobody_read_it():
    html = _inside(INSIDE_ARM64)
    assert "not read" in html.lower()
    assert "not loaded" not in html.lower()


@needs_node
def test_inside_without_an_artifact_answer_still_shows_the_closed_reasons():
    html = _inside(None)
    assert "MakeMePPL artifact" in html and "<button" not in html


@needs_node
def test_text_from_the_artifact_answer_reaches_the_page_escaped():
    html = _inside(dict(INSIDE_ARM64, dir="<img src=x onerror=alert(1)>"))
    assert "<img" not in html and "&lt;img" in html


# --- a button that would answer 400 is not a button -----------------------------------------

@needs_node
def test_the_argument_table_of_the_block_is_the_server_s_own():
    """`KD_QUERY_ARGUMENT` mirrors `kd_session.QUERIES`; a drift here is a broken button."""
    import sys
    sys.path.insert(0, os.path.join(ROOT, "webui"))
    import kd_session
    table = _run_node("out(KD_QUERY_ARGUMENT);")
    assert table == {name: query["argument"] for name, query in kd_session.QUERIES.items()}


@needs_node
def test_a_query_that_takes_no_argument_is_offered_without_one():
    """The DRIVERS panel has a service name, and `minifilters` takes none: it must not be sent."""
    html = _run_node("kdState.status = %s;"
                     "out(kdQueriesHtml(kdState.status, ['driver_object', 'minifilters'], 'WdFilter'));"
                     % json.dumps(status()))
    assert "kdRunQuery(&quot;driver_object&quot;, &quot;WdFilter&quot;)" in html
    assert "kdRunQuery(&quot;minifilters&quot;, &quot;&quot;)" in html
    assert "kdRunQuery(&quot;minifilters&quot;, &quot;WdFilter&quot;)" not in html


@needs_node
def test_a_query_that_needs_an_argument_and_has_none_is_not_offered():
    html = _run_node("kdState.status = %s;"
                     "out(kdQueriesHtml(kdState.status, ['device_object'], null));" % json.dumps(status()))
    assert "kdRunQuery(" not in html
    assert "needs an address" in html


@needs_node
def test_the_label_is_the_server_s_and_not_the_key_with_the_underscores_out():
    html = _run_node("kdState.status = %s; out(kdQueriesHtml(kdState.status));" % json.dumps(status()))
    assert "Driver object and dispatch table" in html
    assert "driver object<" not in html.lower()


@needs_node
def test_the_edr_kernel_panel_shows_the_answer_where_it_can_be_asked():
    """Its buttons used to write into the DRIVERS tab, so a click looked like nothing at all."""
    html = _run_node(
        "kdState.status = %s; kdState.output = 'fffff800 WdFilter+0x5000';"
        "els['edr-kernel'] = { id: 'edr-kernel', innerHTML: '' };"
        "kdRenderEdrPanel({kernel: ['needs a local kernel debugger']});"
        "out(els['edr-kernel'].innerHTML);" % json.dumps(status()),
        prelude=EDR_PRELUDE)
    assert "WdFilter+0x5000" in html, "the answer has somewhere to land"
    assert "Closed." not in html, "it is not closed: it can be asked"
    assert "_EPROCESS" in html, "the one query this panel cannot supply says why"


@needs_node
def test_the_edr_kernel_panel_says_closed_only_while_it_is():
    html = _run_node(
        "kdState.status = %s;"
        "els['edr-kernel'] = { id: 'edr-kernel', innerHTML: '' };"
        "kdRenderEdrPanel({kernel: ['needs a local kernel debugger']});"
        "out(els['edr-kernel'].innerHTML);" % json.dumps(status(verdict="unprobed", reason="nothing measured")),
        prelude=EDR_PRELUDE)
    assert "needs a local kernel debugger" in html
    assert "<button" not in html


@needs_node
def test_a_box_that_cannot_be_asked_says_why_once_and_not_once_per_query():
    """Seven copies of one sentence is noise: the state box says it, the list stays out.

    Measured in the browser against the real box, where a `refused` verdict printed the same
    300 characters seven times under each other.
    """
    refused = status(verdict="refused", reason="Secure Boot is on (UEFISecureBootEnabled is 1)")
    html = _run_node("kdState.status = %s; out(kdQueriesHtml(kdState.status));" % json.dumps(refused))
    assert html == ""
    said = _run_node("out(kdStateHtml(%s));" % json.dumps(refused))
    assert said.count("UEFISecureBootEnabled") == 1, "the reason stands once, at the top"


@needs_node
def test_a_symbol_reason_still_stands_at_the_query_it_belongs_to():
    """Per-query reasons are kept where they differ: four need symbols, three do not."""
    html = _run_node("kdState.status = %s; out(kdQueriesHtml(kdState.status));"
                     % json.dumps(status(symbols="missing")))
    assert html.count("make symbols") == 4
    assert "kdRunQuery(&quot;minifilters&quot;" in html


# --- the console, on a box that cannot be asked ---------------------------------------------

def _console(status_answer):
    """`kdRender()` against a prepared status; the console's two controls afterwards."""
    return _run_node(
        "kdState.status = %s;"
        "for (const id of ['kd-state', 'kd-queries', 'kd-output', 'kd-notice', 'kd-command', 'kd-run'])"
        "  els[id] = { id, innerHTML: '', textContent: '', value: '', hidden: false, title: '', disabled: false };"
        "kdRender();"
        "out({command: els['kd-command'].disabled, run: els['kd-run'].disabled,"
        "     title: els['kd-run'].title, placeholder: els['kd-command'].placeholder || ''});"
        % json.dumps(status_answer),
        prelude=EDR_PRELUDE)


@needs_node
def test_the_console_is_closed_while_the_box_cannot_be_asked():
    """The seven query buttons went away for this; an enabled RUN beside them is the same defect.

    Measured in the browser against the real box: with `refused` in the state box above, the
    command field and RUN still stood there as if they worked.
    """
    for verdict in ("unprobed", "refused", "unavailable", "error"):
        out = _console(status(verdict=verdict, reason="Secure Boot is on"))
        assert out["command"] is True, verdict
        assert out["run"] is True, verdict
        assert "Secure Boot is on" in out["title"], (verdict, out["title"])


@needs_node
def test_the_console_is_open_where_a_session_can_be_opened():
    out = _console(status())
    assert out["command"] is False and out["run"] is False
    assert "Secure Boot" not in out["title"]
    assert out["title"], "the button still says what it does"


@needs_node
def test_inside_says_the_artifact_reason_once_even_though_two_places_carry_it():
    """`closed_sections` folds the artifact's reason into its sentence, and the facts carry it too.

    Measured in the browser against the real box: the same 240 characters stood twice in the
    INSIDE panel, once in the closed list and once under the three files.
    """
    reason = INSIDE_ARM64["reason"]
    html = _inside(INSIDE_ARM64, closed=("The inside view needs PPL, granted through a MakeMePPL artifact. " + reason,
                                         "Secure Boot is on, which refuses test signing."))
    assert html.count("x64-only upstream") == 1, "the reason stands once"
    assert "Secure Boot is on" in html, "the other closed reason is untouched"
    for name in ("MakeMePPL.sys", "PplCtl.exe", "ppl_test.cer"):
        assert name in html, name


@needs_node
def test_inside_still_says_the_reason_where_the_closed_list_does_not_carry_it():
    html = _inside(INSIDE_INCOMPLETE, closed=("The inside view needs PPL.",))
    assert "PplCtl.exe is missing from prebuilt/makemeppl/x64" in html


# --- the panel reads like the tab it sits in -------------------------------------------------

def test_the_kd_text_is_sized_like_the_tab_and_not_louder_than_a_finding():
    """A sentence that says nothing can be read is the quietest thing in the panel.

    Seen in a browser against the real box: the closed reason of the KERNEL panel stood in
    13.6px (`0.85rem` against a 16px root) where the tab writes 11.5-12px, and in
    `--text-secondary` where every other placeholder of the dossier uses `--text-muted`. It was
    the loudest text on a page whose findings were all quieter.
    """
    rules = _rules(STYLE_CSS)
    assert "--text-muted" in rules[".kd-muted"], "a reason nobody can act on reads like a placeholder"
    for selector, body in rules.items():
        if "kd-" not in selector or "--kd-" in selector:
            continue
        assert "rem" not in body, f"{selector} sizes in rem; this tab writes px"
    for selector in (".kd-muted", ".kd-fact-name"):
        assert "11.5px" in rules[selector], selector
