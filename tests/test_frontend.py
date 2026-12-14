"""Frontend (static/js/app.js): escaping, inline handlers, instance keys.

Regressions covered:
  * values from samples/events inserted into HTML unescaped (XSS)
  * onclick="fn(${proc.pid})" - unquoted values executed as code
  * class="sev-${severity}" - a value could leave the attribute
  * graph layouts linked children by PID, so reused PIDs mixed processes

The JavaScript checks run in Node; they are skipped where Node is missing.
"""

import json
import os
import re
import shutil
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP_JS = os.path.join(ROOT, "webui", "static", "js", "app.js")
with open(APP_JS, encoding="utf-8") as _app_js:
    SOURCE = _app_js.read()

NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node not installed")


def _function_source(name):
    """Source of a top-level `function name(...) {...}` (brace-matched)."""
    m = re.search(r"^(async )?function %s\(" % re.escape(name), SOURCE, re.M)
    assert m, f"{name} not found in app.js"
    # the body opens after the parameter list, which may hold a default such as `opts = {}`
    depth, i = 1, m.end()
    while depth:
        depth += {"(": 1, ")": -1}.get(SOURCE[i], 0)
        i += 1
    i = SOURCE.index("{", i)
    depth = 0
    for j in range(i, len(SOURCE)):
        if SOURCE[j] == "{":
            depth += 1
        elif SOURCE[j] == "}":
            depth -= 1
            if depth == 0:
                return SOURCE[m.start():j + 1]
    raise AssertionError(f"unbalanced braces in {name}")


def _run_node(functions, script, prelude=""):
    code = prelude + "\n" + "\n".join(_function_source(f) for f in functions) + "\n" + script
    # The code goes in on stdin: Linux takes no argument over 128 KiB, and the
    # chart tests run more than that. It runs as `node -e` would run it (a
    # script in the global scope), so a test can still replace a function.
    out = subprocess.run([NODE, "-e", _NODE_STDIN_SCRIPT], input=code, capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


_NODE_STDIN_SCRIPT = ("require('vm').runInThisContext(require('fs').readFileSync(0, 'utf8'), "
                      "{ filename: '[eval]' });")


@needs_node
def test_run_node_takes_code_longer_than_one_argument_may_be():
    """Linux caps a single command-line argument at 128 KiB (MAX_ARG_STRLEN),
    and the chart tests hand node scripts of more than that: the code goes to
    node another way than as an argument."""
    seen = []
    real_run = subprocess.run

    def spy(args, *a, **k):
        seen.append(max(len(str(arg)) for arg in args))
        return real_run(args, *a, **k)

    padding = "// " + "x" * 200_000 + "\n"
    subprocess.run = spy
    try:
        r = _run_node([], padding + "console.log(JSON.stringify({ ok: 1 }));")
    finally:
        subprocess.run = real_run
    assert r == {"ok": 1}
    assert seen and max(seen) < 131072, "the code went to node as one argument longer than Linux allows"


@needs_node
def test_escaping_helpers():
    r = _run_node(["escapeHtml", "jsArg", "jsInt", "cssToken"], r"""
        console.log(JSON.stringify({
          esc: escapeHtml(`<img src=x onerror="a('b')">&`),
          escNum: escapeHtml(0), escNull: escapeHtml(null),
          arg: jsArg(`a");alert(1)//`),
          intBad: jsInt("1);alert(1"), intWord: jsInt("x"), intOk: jsInt(4242),
          css: cssToken(`high" onmouseover="alert(1)`), cssCase: cssToken("Critical"),
        }));""")
    assert r["esc"] == "&lt;img src=x onerror=&quot;a(&#39;b&#39;)&quot;&gt;&amp;"
    assert r["escNum"] == "0" and r["escNull"] == ""
    assert "<" not in r["arg"] and '"' not in r["arg"]          # safe inside onclick="..."
    assert r["intBad"] == "1" and r["intWord"] == "null" and r["intOk"] == "4242"
    assert re.fullmatch(r"[a-z0-9_-]*", r["css"]) and r["cssCase"] == "critical"


# Values that may appear raw inside on*="..." handlers: loop indexes and
# numbers computed in the frontend, or strings already built with jsArg().
SAFE_HANDLER_EXPR = re.compile(
    r"^(jsArg|jsInt)\(|^(globalIdx|i|idx|secOffsetDec|elfSecOffsetDec|sec\.index|sec\.display_size|"
    r"sec\.raw_offset_dec|sysmonEvents\.indexOf\(ev\)|args|fullArgs|safe|esc)$|\.map\(jsArg\)")


def test_inline_handlers_only_interpolate_safe_values():
    offenders = []
    for m in re.finditer(r'\bon[a-z]+="([^"]*)"', SOURCE):
        for expr in re.findall(r"\$\{([^}]*)\}", m.group(1)):
            if not SAFE_HANDLER_EXPR.search(expr.strip()):
                line = SOURCE.count("\n", 0, m.start()) + 1
                offenders.append(f"app.js:{line}: ${{{expr}}}")
    assert not offenders, "unsafe values in inline handlers:\n" + "\n".join(offenders)


def test_event_derived_values_in_class_attributes_use_csstoken():
    risky = re.compile(r'class="[^"]*\$\{(sev|severity|maxSev|alert\.severity|f\.severity|risk\.risk_level)\}')
    hits = [SOURCE.count("\n", 0, m.start()) + 1 for m in risky.finditer(SOURCE)]
    assert not hits, f"severity values in class attributes without cssToken() at lines {hits}"


def test_no_dynamic_code_execution():
    assert not re.search(r"\beval\(|new Function\(|setTimeout\(\s*['\"`]|setInterval\(\s*['\"`]", SOURCE)


@needs_node
def test_isometric_layout_links_children_by_instance_key():
    prelude = """
        const graphState = { isoCollapsed: new Set() };
        const ISO = { COS: Math.cos(Math.PI / 6), SIN: Math.sin(Math.PI / 6), STEP_U: 118, STEP_V: 76, LIFT: 64, R: 13 };
    """
    r = _run_node(["isoProject", "applyIsometricLayout"], r"""
        // Two processes share PID 1112 (reused); each has its own child.
        const n = (key, pid, parent, children, seen) => ({ id: 'proc_' + key, key, pid, type: 'process',
            parentPid: parent, children, firstSeen: seen, threats: 0, depth: 0 });
        const nodes = [
            n('1112@100', '1112', null, ['836'], '2026-09-14'),
            n('836', '836', '1112@100', [], '2026-09-14'),
            n('1112', '1112', null, ['9000'], '2026-10-20'),
            n('9000', '9000', '1112', [], '2026-10-20'),
        ];
        const nodeMap = Object.fromEntries(nodes.map(x => [x.key, x]));
        applyIsometricLayout(nodes, [], nodeMap);
        console.log(JSON.stringify(Object.fromEntries(nodes.map(x => [x.key, (x.isoKids || []).map(k => k.key)]))));
    """, prelude)
    assert r == {"1112@100": ["836"], "836": [], "1112": ["9000"], "9000": []}


def test_the_graph_opens_in_the_isometric_layout():
    """The isometric view is the default: the layout picker selects it, and
    the state and the fallback of a missing picker agree."""
    html = open(os.path.join(ROOT, "webui", "templates", "index.html"), encoding="utf-8").read()
    picker = re.search(r'<select id="graph-layout"[^>]*>(.*?)</select>', html, re.S).group(1)
    assert re.findall(r'<option value="(\w+)" selected>', picker) == ["iso"]
    assert re.search(r"layoutMode: 'iso',", SOURCE)
    assert "document.getElementById('graph-layout')?.value || 'iso'" in SOURCE


def test_asset_versions_are_bumped_with_the_frontend():
    """index.html must reference app.js/style.css with a version query, so a
    deploy is not hidden behind the browser cache."""
    html = open(os.path.join(ROOT, "webui", "templates", "index.html"), encoding="utf-8").read()
    assert re.search(r'/static/js/app\.js\?v=\d+', html)
    assert re.search(r'/static/css/style\.css\?v=\d+', html)


# Fields that come from samples, events, alerts or scanner output. Inside an
# HTML template they must go through escapeHtml()/cssToken()/jsArg()/jsInt().
EVENT_FIELD = re.compile(
    r"\$\{\s*(alert|ev|proc|node|sym|e|target|child|risk|m|p|a|sub|f|d|exec)\."
    r"(pid|os_pid|timestamp|severity|ip|port|protocol|_type|bind|type|value|firstSeen|parent_pid|"
    r"parent_name|name|label|image|command_line|cmdline|commandline|rule_name|category|engine|"
    r"filename|sha256|md5|status|target|reason|query|result|dst_ip|dst_port|details|user)\b")


def _is_html_line(line):
    """A source line that builds markup (not a key, a title string or textContent)."""
    stripped = line.strip()
    if stripped.startswith("//") or "textContent" in line or "headerText" in line:
        return False
    return bool(re.search(r"</?[a-zA-Z]", line))


def test_event_fields_are_escaped_in_html():
    offenders = []
    for no, line in enumerate(SOURCE.splitlines(), 1):
        if not _is_html_line(line):
            continue
        for m in EVENT_FIELD.finditer(line):
            # ${x.field ? `...${escapeHtml(x.field)}...` : ''} only tests the value.
            if re.match(r"\s*\?", line[m.end():]) or line[m.end():].lstrip().startswith(("!=", "==", ">", "<", "&&", "||")):
                continue
            offenders.append(f"app.js:{no}: {line.strip()[:120]}")
    assert not offenders, "event-derived values inserted into HTML unescaped:\n" + "\n".join(offenders)


def test_pipes_ui_is_wired():
    html = open(os.path.join(ROOT, "webui", "templates", "index.html"), encoding="utf-8").read()
    assert 'data-tab="pipes"' in html and 'id="tab-pipes"' in html
    assert 'id="graph-show-pipes"' in html
    assert re.search(r"^function renderNamedPipesBlock\(", SOURCE, re.M)
    # Both detonation result views render the section.
    assert "renderNamedPipesBlock(np)" in _function_source("renderDetonationPanels")
    assert "renderNamedPipesBlock(detData.named_pipes)" in _function_source("viewDetonationResult")


@needs_node
def test_pipe_hex_edit_round_trips_binary_bytes():
    r = _run_node(["pipesHexToBytes", "pipesHexText", "pipesBytesB64", "pipesB64Bytes"], r"""
        const all = Uint8Array.from({ length: 256 }, (_, i) => i);
        const text = pipesHexText(all);
        const parsed = pipesHexToBytes(text);
        const b64 = pipesBytesB64(parsed);
        const back = pipesB64Bytes(b64);
        console.log(JSON.stringify({
          b64, expected: Buffer.from(all).toString('base64'),
          back: Array.from(back), messy: Array.from(pipesHexToBytes(' 00ff\n0A  7f ')),
          odd: pipesHexToBytes('abc'), bad: pipesHexToBytes('zz'), empty: Array.from(pipesHexToBytes('')),
        }));""")
    assert r["b64"] == r["expected"]
    assert r["back"] == list(range(256))
    assert r["messy"] == [0, 255, 10, 127]
    assert r["odd"] is None and r["bad"] is None and r["empty"] == []


@needs_node
def test_pipe_names_are_canonicalised_like_the_backend():
    r = _run_node(["pipesCanonical"], r"""
        console.log(JSON.stringify([`\\\\.\\pipe\\MSSE-1-server`, 'MSSE-1-server', `\\MSSE-1-server`,
            `\\\\HOST\\PIPE\\x`, `  \\\\x  `].map(pipesCanonical)));""")
    assert r == ["\\MSSE-1-server", "\\MSSE-1-server", "\\MSSE-1-server", "\\x", "\\x"]


_GRAPH_FOCUS_PRELUDE = """
    const state = { activeTab: 'graph' };
    const graphState = { focusPid: null, focusStack: [], focusRun: null, focusAt: '', isoCollapsed: new Set(),
                         initialized: true, nodes: [], edges: [] };
    const document = { getElementById: () => null };
    const refreshed = [];
    function hideGraphDetail() {}
    function switchTab() {}
    function graphRefresh() { refreshed.push(graphState.focusRun); }
"""


@needs_node
def test_focus_keeps_the_run_inside_the_tree_and_drops_it_from_outside():
    r = _run_node(["focusProcessGraph"], r"""
        const seen = [];
        const look = () => seen.push([graphState.focusPid, graphState.focusRun]);
        focusProcessGraph('4072', { reset: true, run: 'sub1' }); look();         // the sample card of a saved run
        focusProcessGraph('5000'); look();                                       // Focus this process, in the tree
        focusProcessGraph('4072', { push: false }); look();                      // the breadcrumb
        focusProcessGraph('900', { reset: true, at: '2026-12-14T08:00:00Z' }); look();   // an alert pivot
        focusProcessGraph('4072', { reset: true, run: 'sub1' });
        focusProcessGraph('4072', { reset: true, run: null }); look();           // a live sample card
        console.log(JSON.stringify({ seen, refreshed }));
    """, _GRAPH_FOCUS_PRELUDE)
    assert r["seen"] == [["4072", "sub1"], ["5000", "sub1"], ["4072", "sub1"], ["900", None], ["4072", None]]
    assert r["refreshed"] == ["sub1", "sub1", "sub1", None, "sub1", None]


@needs_node
def test_the_graph_and_its_sysmon_sections_ask_for_the_saved_run():
    prelude = _GRAPH_FOCUS_PRELUDE.replace("function graphRefresh() { refreshed.push(graphState.focusRun); }", "") + """
        const urls = [];
        const fetch = async (url) => { urls.push(url); return { ok: false, json: async () => ({ error: 'gone' }) }; };
        function initGraphCanvas() {} function hideGraphLanding() {} function showGraphLoading() {}
        function hideGraphLoading() {} function renderGraph() {} function renderBreadcrumb() {}
    """
    r = _run_node(["graphRefresh", "loadGraphSysmonSections"], r"""
        (async () => {
            graphState.focusPid = '4072'; graphState.focusRun = 'sub1';
            await graphRefresh();
            await loadGraphSysmonSections({ pid: '4072', key: '4072', started: '2026-12-14T08:00:00Z' });
            graphState.focusRun = null;
            await graphRefresh();
            await loadGraphSysmonSections({ pid: '4072', key: '4072' });
            console.log(JSON.stringify(urls));
        })();
    """, prelude)
    saved, live = r[:3], r[3:]
    assert "&run=sub1" in saved[0]
    assert all("run=sub1" in u and u.startswith("/api/sysmon?") for u in saved[1:])
    assert not any("run=" in u for u in live)


@needs_node
def test_a_saved_run_card_and_its_breadcrumb_say_saved_run():
    prelude = _GRAPH_FOCUS_PRELUDE.replace("const document = { getElementById: () => null };", """
        const landing = { classList: { add() {} }, innerHTML: '', querySelectorAll: () => [] };
        const document = { getElementById: (id) => (id === 'graph-landing' ? landing : null) };
        const _VERDICT_META = { unknown: { cls: 'history-unknown', text: 'unknown' } };
        function _histStatus() { return { cls: '', text: '' }; }
        function formatSize(n) { return String(n); }
        const samples = [
            { filename: 'old.exe', sha256: 'ab', verdict: 'unknown', executed: true, run: 'sub1', pid: '4072',
              os_pid: '4072', scans: [] },
            { filename: 'new.exe', sha256: 'cd', verdict: 'unknown', executed: true, run: null, pid: '5000',
              os_pid: '5000', scans: [] },
        ];
        const fetch = async (url) => ({ ok: true, json: async () => (url.includes('samples') ? { samples } : []) });
    """)
    r = _run_node(["escapeHtml", "cssToken", "renderGraphLanding", "graphSavedRunPill"], r"""
        (async () => {
            await renderGraphLanding();
            const [saved, live] = landing.innerHTML.split('graph-sample-card v-').slice(1);
            const pill = graphSavedRunPill({ run: 'sub1', saved_at: '2026-12-14T08:30:00+00:00', ended_reason: null });
            const ended = graphSavedRunPill({ run: 'sub1', saved_at: '2026-12-14T08:30:00+00:00', ended_reason: 'exited' });
            console.log(JSON.stringify({ saved, live, pill, ended }));
        })();
    """, prelude)
    assert '<span class="glc-badge exec">executed</span><span class="glc-badge saved">saved run</span>' in r["saved"]
    assert 'data-run="sub1"' in r["saved"] and "Open saved process tree (PID 4072)" in r["saved"]
    assert "saved run" not in r["live"] and 'data-run=""' in r["live"] and "Open process tree (PID 5000)" in r["live"]
    assert r["pill"].startswith('<span class="gbc-saved"') and "SAVED RUN · " in r["pill"]
    assert r["pill"].endswith(" · watching</span>") and r["ended"].endswith(" · exited</span>")


@needs_node
def test_the_breadcrumb_says_saved_run_only_for_a_saved_run_on_screen():
    prelude = _GRAPH_FOCUS_PRELUDE.replace("const document = { getElementById: () => null };", """
        const bc = { innerHTML: '', classList: { add() {}, remove() {} }, querySelector: () => null,
                     querySelectorAll: () => [] };
        const document = { getElementById: (id) => (id === 'graph-breadcrumb' ? bc : null) };
    """)
    r = _run_node(["escapeHtml", "graphShowsSavedRun", "graphSavedRunPill", "renderBreadcrumb"], r"""
        graphState.focusPid = '4072'; graphState.focusRun = 'sub1';
        const seen = {};
        const look = (name, data) => { graphState.data = data; renderBreadcrumb(); seen[name] = bc.innerHTML; };
        look('loading', { processes: {}, root_pid: '900' });                   // the live tree before it
        look('saved', { source: 'saved run', run: 'sub1', saved_at: '2026-12-14T08:30:00+00:00', ended_reason: 'exited' });
        look('not found', null);                                              // a 404 leaves no data
        look('another run', { source: 'saved run', run: 'sub0', saved_at: '2026-12-13T08:30:00+00:00' });
        console.log(JSON.stringify(seen));
    """, prelude)
    assert "SAVED RUN" in r["saved"]
    for name in ("loading", "not found", "another run"):
        assert "SAVED RUN" not in r[name], name


_GRAPH_DETAIL_PRELUDE = """
    const graphState = { focusRun: null, data: null, nodes: [], edges: [] };
    const panel = { classList: { add() {} } }, header = { textContent: '' };
    const body = { innerHTML: '', querySelector: () => null, querySelectorAll: () => [] };
    let memory = null;
    const document = { getElementById: (id) => ({ 'graph-detail-panel': panel, 'graph-detail-header': header,
                                                  'graph-detail-body': body, 'gd-memory': memory })[id] || null };
    const memoryLoads = [], opened = [];
    function graphActivityMixHtml() { return ''; }
    function renderGraphScans() { return ''; }
    function buildChildrenTree() { return ''; }
    function loadGraphSysmonSections() {}
    function viewDetonationResult(...args) { opened.push(args); }
    const RUN = { submission_id: 'sub1', submitted_at: '2026-12-14T09:00:00', filename: 'sample.exe',
                  sha256: 'ab', agent_pid: 4072 };
    const proc = (extra) => Object.assign({ type: 'process', id: 'proc_4072', key: '4072', pid: '4072',
                                            label: 'sample.exe', image: 'C:\\\\x\\\\sample.exe', exited: false }, extra);
"""


@needs_node
def test_a_process_of_a_saved_run_is_not_said_to_run():
    r = _run_node(["escapeHtml", "graphShowsSavedRun", "showGraphDetail"], r"""
        function loadGraphMemoryScans() {}
        const status = () => body.innerHTML.match(/Status<\/span><span class="gd-value">(.*?)<\/span><\/div>/)[1];
        const seen = {};
        showGraphDetail(proc()); seen.live = status();
        graphState.focusRun = 'sub1'; graphState.data = { source: 'saved run', run: 'sub1' };
        showGraphDetail(proc()); seen.saved = status();
        showGraphDetail(proc({ exited: true })); seen.exited = status();
        console.log(JSON.stringify(seen));
    """, _GRAPH_DETAIL_PRELUDE)
    assert ">Running<" in r["live"] and "saved run" not in r["live"]
    assert "Not running (saved run)" in r["saved"] and ">Running<" not in r["saved"]
    assert ">Exited<" in r["exited"] and "saved run" in r["exited"]


@needs_node
def test_the_detail_panel_lists_memory_scans_of_a_run():
    prelude = _GRAPH_DETAIL_PRELUDE + """
        const answers = [];
        const urls = [];
        const fetch = async (url) => { urls.push(url); const a = answers.shift(); return { ok: true, json: async () => a }; };
        let listener = null;
        const newTarget = () => ({ dataset: { run: 'sub1' }, innerHTML: '',
                                   querySelector: (sel) => (sel === '.gd-memory-full' ? { addEventListener: (ev, fn) => { listener = fn; } } : null) });
    """
    r = _run_node(["escapeHtml", "cssToken", "graphShowsSavedRun", "showGraphDetail", "loadGraphMemoryScans",
                   "renderGraphMemoryScans", "graphMemoryRows"], r"""
        (async () => {
            showGraphDetail(proc());
            const without = body.innerHTML;
            answers.push({ submission: 'sub1', aether: { evidence: { label: 'MALICIOUS', score: 72 } },
                           exit_capture_result: { captured: true, evidence: { label: 'CLEAN', score: 0 } } });
            memory = newTarget();
            showGraphDetail(proc({ run: RUN }));
            const placeholder = body.innerHTML;
            await new Promise(res => setImmediate(res));
            const full = memory.innerHTML;
            listener && listener();
            answers.push({ submission: 'sub1' });
            memory = newTarget();
            await loadGraphMemoryScans(proc({ run: RUN }));
            const empty = memory.innerHTML;
            answers.push({ submission: 'sub1', aether: { error: '<img src=x onerror=alert(1)>' } });
            memory = newTarget();
            await loadGraphMemoryScans(proc({ run: RUN }));
            console.log(JSON.stringify({ without, placeholder, full, empty, hostile: memory.innerHTML, urls, opened }));
        })();
    """, prelude)
    assert "gd-memory" not in r["without"]
    assert '<div id="gd-memory" data-run="sub1">' in r["placeholder"]
    assert r["placeholder"].index("Digital Signature") < r["placeholder"].index("gd-memory")
    assert r["urls"][0] == "/api/detonation/memory?submission=sub1"
    full = r["full"]
    assert "MEMORY SCANS" in full and "· run of " in full
    assert full.count('class="gd-mem-row') == 2
    assert '<div class="gd-mem-row tone-bad"><span class="gd-mem-tool">Aether</span>' in full and "score 72" in full
    assert '<div class="gd-mem-row tone-ok"><span class="gd-mem-tool">Exit Capture</span>' in full
    assert 'class="gd-memory-full">Full results &rarr;</button>' in full
    assert r["opened"] == [[None, "ab", 4072, "sample.exe", "sub1"]], "Full results open this run, not the newest"
    assert "No memory scans recorded for this run" in r["empty"] and "gd-mem-row" not in r["empty"]
    assert "<img" not in r["hostile"] and "&lt;img" in r["hostile"]


@needs_node
def test_the_results_view_asks_for_the_run_it_was_opened_for():
    r = _run_node(["viewDetonationResult"], r"""
        const urls = [];
        globalThis.fetch = async (url) => { urls.push(String(url)); throw new Error('stop'); };
        globalThis.pushDetailHistory = () => {}; globalThis.setDetailHeader = () => {};
        globalThis.setDetailBody = () => {}; globalThis.showDetail = () => {};
        (async () => {
            try { await viewDetonationResult('', 'ab', '4072', 'sample.exe', 'sub1'); } catch (e) {}
            try { await viewDetonationResult('', 'ab', '4072', 'sample.exe'); } catch (e) {}
            console.log(JSON.stringify(urls.filter(u => u.startsWith('/api/detonation/results'))));
        })();
    """)
    assert r[0] == "/api/detonation/results?sha256=ab&pid=4072&filename=sample.exe&submission=sub1"
    assert "submission=" not in r[1]
