"""INSIDE when a grant is ready: a button per running process of the agent, then the open session.

What these tests hold the card to:

  * a button while no grant is ready. Closed stays closed: the reasons and no control, as before.
  * an open session that does not say how it was granted or when it ends, or that keeps running when
    another agent is chosen.
  * a module path or a hook owner from the box reaching the page as markup.
"""

import json

from test_edr_ui import PRELUDE, _run_node, _run_async
from test_frontend import needs_node

READY = {"via": "kd", "ready": True, "reason": None}
DOSSIER = {"agent": {"id": "defender", "name": "Microsoft Defender"},
           "parts": [{"kind": "process", "name": "MsMpEng.exe", "pid": 4224, "state": "running"},
                     {"kind": "process", "name": "NisSrv.exe", "pid": 5120, "state": "running"},
                     {"kind": "driver", "name": "WdFilter.sys", "pid": None, "state": "loaded"}],
           "closed": {"inside": [], "kernel": ["needs kd"]}}
VIEW = {"modules": [{"name": "ntdll.dll", "base": 0x7ffe488a0000, "size": 0x1f0000,
                     "path": "C:\\Windows\\System32\\ntdll.dll"},
                    {"name": "<img src=x onerror=alert(1)>.dll", "base": 1, "size": 1, "path": "<b>x</b>"}],
        "measurement": {"deviations": [{"name": "NtOpenProcess", "state": "hooked", "target_owner": "<i>evil</i>.dll"}],
                        "partial": False}}


def _html(grant, inside=None, dossier=DOSSIER):
    return _run_node(["edrInsideOpenHtml", "edrInsideHtml"],
                     "out(edrInsideOpenHtml(%s, %s, %s));" % (json.dumps(grant), json.dumps(dossier),
                                                               json.dumps(inside)))


@needs_node
def test_a_ready_grant_offers_one_button_per_running_process():
    html = _html(READY)
    assert html.count("Open inside view") == 2
    assert "edrInsideOpen(4224)" in html.replace('"', "").replace("'", "") or "4224" in html
    assert "WdFilter" not in html, "a driver has no inside view"


@needs_node
def test_an_open_session_says_its_way_its_end_its_modules_and_its_hooks():
    inside = {"session": "s1", "via": "kd", "expires_at": 1797300000, "pid": 4224, "view": VIEW}
    html = _html(READY, inside)
    assert "granted through kd" in html and "session ends at" in html
    assert "ntdll.dll" in html and "0x7ffe488a0000" in html and "NtOpenProcess" in html and "hooked" in html
    assert "Dump" in html and "Close" in html
    for raw in ("<img", "<b>x", "<i>evil"):
        assert raw not in html, raw
    assert "&lt;img" in html


@needs_node
def test_an_error_of_the_session_is_said():
    html = _html(READY, {"session": None, "error": "the grant was refused: offset check failed"})
    assert "offset check failed" in html and html.count("Open inside view") == 2


@needs_node
def test_without_a_ready_grant_the_card_stays_closed():
    out = _run_async(r"""
        Object.assign(edrState, { selected: 'defender', dossier: %s, ppl: null,
                                  pplGrant: { via: 'kd', ready: false, reason: 'the spike said A' } });
        edrRenderDossier();
        out(els['edr-inside'].innerHTML);
    """ % json.dumps(DOSSIER), PRELUDE)
    assert "<button" not in out and "Closed." in out


@needs_node
def test_open_read_and_close_go_to_the_routes():
    out = _run_async(r"""
        Object.assign(edrState, { selected: 'defender', dossier: %s, pplGrant: { via: 'kd', ready: true } });
        answer('POST /api/ppl/inside', 200, { session: 's1', via: 'kd', expires_at: 1797300000 });
        answer('GET /api/ppl/inside/s1', 200, %s);
        answer('DELETE /api/ppl/inside/s1', 200, { cleared: true });
        await edrInsideOpen(4224);
        const opened = els['edr-inside'].innerHTML;
        await edrInsideClose();
        out({ calls: calls.map(c => [c[1] ? c[1].method || 'GET' : 'GET', c[0], c[1] && c[1].body ? JSON.parse(c[1].body) : null]),
              opened, closed: els['edr-inside'].innerHTML, inside: edrState.inside });
    """ % (json.dumps(DOSSIER), json.dumps(VIEW)), PRELUDE)
    assert out["calls"][0] == ["POST", "/api/ppl/inside", {"agent": "defender", "pid": 4224}]
    assert ["GET", "/api/ppl/inside/s1", None] in out["calls"] and ["DELETE", "/api/ppl/inside/s1", None] in out["calls"]
    assert "NtOpenProcess" in out["opened"] and out["inside"] is None and "Open inside view" in out["closed"]


@needs_node
def test_choosing_another_agent_closes_the_session():
    out = _run_async(r"""
        Object.assign(edrState, { selected: 'defender', dossier: %s, pplGrant: { via: 'kd', ready: true },
                                  inside: { session: 's1', via: 'kd', expires_at: 1, pid: 4224 } });
        answer('DELETE /api/ppl/inside/s1', 200, { cleared: true });
        answer('/api/edr/agents/acme', 200, { dossier: %s });
        await edrOpen('acme');
        out({ calls: calls.map(c => [(c[1] && c[1].method) || 'GET', c[0]]), inside: edrState.inside });
    """ % (json.dumps(DOSSIER), json.dumps(dict(DOSSIER, agent={"id": "acme"}))), PRELUDE)
    assert ["DELETE", "/api/ppl/inside/s1"] in out["calls"] and out["inside"] is None


@needs_node
def test_a_view_without_a_measurement_says_why():
    inside = {"session": "s1", "via": "kd", "expires_at": 1797300000, "pid": 4224,
              "view": {"modules": [], "measurement": None, "measurement_error": "no syscall baseline for <build>"}}
    html = _html(READY, inside)
    assert "No syscall measurement: no syscall baseline for &lt;build&gt;" in html


OPEN = {"session": "s9", "agent": "defender", "pid": 4224, "via": "kd", "expires_at": 1797300000}


@needs_node
def test_a_second_click_while_the_grant_runs_sends_nothing_and_says_it_opens():
    """Measured on the box: the grant through kd takes about 4 s, the button stayed as it was, and a second click
    sent a second open."""
    out = _run_async(r"""
        Object.assign(edrState, { selected: 'defender', dossier: %s, pplGrant: { via: 'kd', ready: true } });
        let release;
        const gate = new Promise(resolve => { release = resolve; });
        const posts = [];
        globalThis.fetch = async (url, options) => {
            if (options && options.method === 'POST') {
                posts.push(url);
                await gate;
                return { ok: true, status: 200, json: async () => ({ session: 's1', via: 'kd', expires_at: 1797300000 }) };
            }
            return { ok: true, status: 200, json: async () => (%s) };
        };
        const first = edrInsideOpen(4224);
        await Promise.resolve();
        const during = els['edr-inside'].innerHTML;
        const pending = edrInsideOpen(5120);
        release();
        const second = await pending;
        await first;
        out({ posts, during, second, inside: edrState.inside && edrState.inside.session });
    """ % (json.dumps(DOSSIER), json.dumps(VIEW)), PRELUDE)
    assert out["posts"] == ["/api/ppl/inside"], out["posts"]
    assert out["second"] is False and out["inside"] == "s1"
    assert "Opening" in out["during"] and " disabled" in out["during"]


@needs_node
def test_a_busy_answer_takes_up_the_session_the_server_holds():
    out = _run_async(r"""
        Object.assign(edrState, { selected: 'defender', dossier: %s, pplGrant: { via: 'kd', ready: true }, inside: null });
        answer('POST /api/ppl/inside', 409, { error: 'an inside session is open; close it first', busy: true, session: %s });
        answer('GET /api/ppl/inside/s9', 200, %s);
        await edrInsideOpen(5120);
        out({ inside: edrState.inside, html: els['edr-inside'].innerHTML });
    """ % (json.dumps(DOSSIER), json.dumps(OPEN), json.dumps(VIEW)), PRELUDE)
    assert out["inside"]["session"] == "s9" and out["inside"]["pid"] == 4224
    assert "Close" in out["html"] and "NtOpenProcess" in out["html"]


@needs_node
def test_a_session_of_another_agent_is_said_and_not_taken_up():
    other = dict(OPEN, agent="acme")
    out = _run_async(r"""
        Object.assign(edrState, { selected: 'defender', dossier: %s, pplGrant: { via: 'kd', ready: true }, inside: null });
        answer('POST /api/ppl/inside', 409, { error: 'an inside session is open; close it first', busy: true, session: %s });
        await edrInsideOpen(5120);
        out({ inside: edrState.inside, html: els['edr-inside'].innerHTML });
    """ % (json.dumps(DOSSIER), json.dumps(other)), PRELUDE)
    assert out["inside"]["session"] is None and "acme" in out["inside"]["error"]


@needs_node
def test_a_page_that_did_not_open_the_session_takes_it_up_from_the_status():
    """A reload, or another tab: /api/ppl/status names the open session, and the page shows it with Close."""
    out = _run_async(r"""
        Object.assign(edrState, { selected: 'defender', dossier: %s, inside: null });
        answer('/api/ppl/status', 200, { artifact: null, grant: { via: 'kd', ready: true }, session: %s });
        await edrLoadPpl();
        out({ inside: edrState.inside });
    """ % (json.dumps(DOSSIER), json.dumps(OPEN)), PRELUDE)
    assert out["inside"]["session"] == "s9" and out["inside"]["pid"] == 4224
