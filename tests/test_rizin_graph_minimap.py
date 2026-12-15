"""GRAPH's minimap: the whole control flow graph in small, over the top right corner of the graph.

What these tests hold the minimap to:

  * a minimap where it says nothing: shown while the whole graph is in sight (after FIT, a small function),
    or while MAP is off, or with no graph at all
  * a frame that is not the part in sight, or a mark on another block than the graph's
  * a click or a drag in it that does not move the view there, changes the zoom, starts a drag of the graph
    below or jumps to a block
  * a minimap inside the graph's view, where its blocks would count as the graph's
"""

import re

from test_frontend import needs_node
from test_rizin_ui import _declared, _rizin_prelude, _run, _scripted
from test_theme import INDEX_HTML, STYLE_CSS, THEME_CSS, _read, _rules, _tab_markup

LAYOUT = "const out = v => console.log(JSON.stringify(v)); const layout = { width: 1000, height: 500, boxes: [{ x: 0, y: 0, w: 10, h: 10, offset: 1 }], edges: [] };"


@needs_node
def test_out_of_sight_is_any_part_of_the_graph_beyond_the_view():
    r = _run(LAYOUT + r"""
        const fit = rizinGraphFitView(layout, 800, 600);
        out({ fit: rizinGraphOutOfSight(fit, layout, 800, 600),
              full: rizinGraphOutOfSight({ scale: 1, x: 0, y: 0 }, layout, 1000, 500),
              zoomed: rizinGraphOutOfSight({ scale: 2, x: 0, y: 0 }, layout, 800, 600),
              moved: rizinGraphOutOfSight({ scale: fit.scale, x: fit.x - 200, y: fit.y }, layout, 800, 600),
              below: rizinGraphOutOfSight({ scale: fit.scale, x: fit.x, y: 600 - 10 }, layout, 800, 600) });
    """, _rizin_prelude())
    assert r == {"fit": False, "full": False, "zoomed": True, "moved": True, "below": True}, r


@needs_node
def test_the_minimap_keeps_the_graphs_shape_and_stays_small():
    r = _run(LAYOUT + r"""
        const tall = { width: 200, height: 2000, boxes: [], edges: [] };
        const tiny = { width: 100, height: 50, boxes: [], edges: [] };
        out({ wide: rizinGraphMinimapSize(layout, 800, 600), tall: rizinGraphMinimapSize(tall, 800, 600),
              tiny: rizinGraphMinimapSize(tiny, 800, 600), narrowView: rizinGraphMinimapSize(layout, 400, 600),
              small: rizinGraphMinimapSize(layout, 200, 120), max: RIZIN_GRAPH_MAP });
    """, _rizin_prelude())
    m = r["max"]
    wide = r["wide"]
    assert wide["w"] <= m["maxW"] and wide["h"] <= m["maxH"], wide
    assert abs(wide["w"] / wide["h"] - 2) < 0.02, "the graph's shape"
    assert abs(wide["scale"] - wide["w"] / 1000) < 1e-9
    tall = r["tall"]
    assert tall["h"] <= m["maxH"] and abs(tall["h"] / (200 * tall["scale"]) - 10) < 1e-6, "the graph's shape"
    assert tall["w"] == m["minW"] and abs(tall["ox"] - (m["minW"] - 200 * tall["scale"]) / 2) < 1e-9, \
        "a narrow graph lies in the middle of a minimap wide enough to hit"
    assert wide["ox"] == 0 and wide["oy"] == 0
    assert r["tiny"]["scale"] <= 1, "a small graph is not drawn larger than it is"
    assert r["narrowView"]["w"] <= 400 * m["share"] + 1e-9, "the minimap covers only a share of the view"
    assert r["small"] is None, "no minimap in a view too small for one"


@needs_node
def test_the_frame_is_the_part_in_sight_and_a_point_of_it_moves_the_view_there():
    r = _run(LAYOUT + r"""
        const map = rizinGraphMinimapSize(layout, 800, 600);
        const view = { scale: 2, x: -400, y: -200 };     // graph px 200..600 × 100..400 in sight
        const frame = rizinGraphMinimapFrame(view, layout, 800, 600, map);
        const edge = rizinGraphMinimapFrame({ scale: 2, x: 300, y: 0 }, layout, 800, 600, map);
        const moved = rizinGraphMinimapView(view, layout, 800, 600, map, 700 * map.scale, 250 * map.scale);
        const seen = rizinGraphVisible(moved, 800, 600);
        out({ map, frame, edge, moved, centre: [seen.x + seen.w / 2, seen.y + seen.h / 2] });
    """, _rizin_prelude())
    s = r["map"]["scale"]
    f = r["frame"]
    for got, want in ((f["x"], 200 * s), (f["y"], 100 * s), (f["w"], 400 * s), (f["h"], 300 * s)):
        assert abs(got - want) < 1e-6, (f, s)
    e = r["edge"]
    assert e["x"] == 0 and e["y"] == 0, "a frame beyond the graph is cut at the minimap's edge"
    assert abs(e["w"] - 250 * s) < 1e-6 and abs(e["h"] - 300 * s) < 1e-6, e
    assert r["moved"]["scale"] == 2, "the zoom stays"
    assert abs(r["centre"][0] - 700) < 1e-6 and abs(r["centre"][1] - 250) < 1e-6, r["centre"]


@needs_node
def test_frame_and_point_count_from_where_a_narrow_graph_lies_in_the_minimap():
    r = _run(r"""
        const out = v => console.log(JSON.stringify(v));
        const tall = { width: 200, height: 2000, boxes: [], edges: [] };
        const map = rizinGraphMinimapSize(tall, 800, 600);
        const view = { scale: 1, x: 300, y: 0 };          // graph px -300..500 × 0..600 in sight
        const frame = rizinGraphMinimapFrame(view, tall, 800, 600, map);
        const moved = rizinGraphMinimapView({ scale: 1, x: 300, y: 0 }, tall, 800, 600, map, map.ox + 100 * map.scale, 1000 * map.scale);
        const seen = rizinGraphVisible(moved, 800, 600);
        out({ map, frame, centreY: seen.y + seen.h / 2 });
    """, _rizin_prelude())
    m, f = r["map"], r["frame"]
    assert m["ox"] > 0 and abs(f["x"] - (m["ox"] - 300 * m["scale"])) < 1e-9, "the frame counts from the graph's place"
    assert abs(f["w"] - 800 * m["scale"]) < 1e-9, "beside a narrow graph the frame is cut at the minimap's edges only"
    assert f["y"] == 0 and m["oy"] == 0 and abs(f["h"] - 600 * m["scale"]) < 1e-9, f
    assert abs(r["centreY"] - 1000) < 1e-6


SETUP = r"""
    globalThis.innerWidth = 1920;
    rizinApplyCenterLayout();
    const pane = $('rizin-graph'), map = $('rizin-graph-minimap');
    Object.defineProperties(pane, { clientWidth: { value: 800 }, clientHeight: { value: 600 } });
    pane.rect = { left: 0, top: 0, right: 800, bottom: 600, width: 800, height: 600 };
    const S = { analysis: 'done', done: ['aaa'] };
    serve('S1', S);
    opens['C:\\x\\s.exe'] = S;
    const addrs = (el, sel) => el.querySelectorAll(sel).map(b => b.getAttribute('data-addr'));
    const zoomIn = () => { rizinState.graphView = { scale: 3, x: 0, y: 0 }; rizinGraphApplyView(); };
    await openInRizin('C:\\x\\s.exe');
    await until(() => rizinState.landed, 'landed'); await quiet();
"""


@needs_node
def test_the_minimap_shows_only_while_part_of_the_graph_is_out_of_sight():
    r = _scripted(SETUP + r"""
        r.fits = [map.hidden, rizinGraphOutOfSight(rizinState.graphView, rizinState.graph.layout, 800, 600)];
        zoomIn();
        const size = rizinGraphMinimapSize(rizinState.graph.layout, 800, 600);
        const frame = map.querySelector('.rizin-graph-minimap-frame');
        const want = rizinGraphMinimapFrame(rizinState.graphView, rizinState.graph.layout, 800, 600, size);
        r.zoomed = [map.hidden, addrs(map, '.rizin-block'), addrs(map, '.rizin-block.current'),
                    map.style.width === `${Math.round(size.w)}px`, map.style.height === `${Math.round(size.h)}px`,
                    frame.style.left === `${want.x}px`, frame.style.width === `${want.w}px`,
                    addrs(pane, '.rizin-block'), !!map.querySelector('svg.rizin-graph-overview')];
        // a jump moves the mark in the minimap too
        click(pane.querySelector('.rizin-block[data-addr="0x140001521"] text'));
        await until(() => rizinState.seek === '0x140001521', 'block click'); await quiet();
        r.marked = addrs(map, '.rizin-block.current');
        click($('rizin-graph-fit'));
        r.fit = map.hidden;
        // no function: no minimap
        zoomIn();
        $('rizin-seek').value = '0x140009000';
        click($('rizin-go'));
        await until(() => rizinState.seek === '0x140009000', 'GO outside'); await quiet();
        r.outside = map.hidden;
    """)
    assert "error" not in r, r.get("error")
    assert r["fits"] == [True, False], "a graph in sight as a whole has no minimap"
    main = ["0x1400014b7", "0x1400014be", "0x140001521"]
    assert r["zoomed"] == [False, main, ["0x1400014b7"], True, True, True, True, main, True], r["zoomed"]
    assert r["marked"] == ["0x140001521"]
    assert r["fit"] is True, "FIT shows the whole graph: the minimap goes"
    assert r["outside"] is True


@needs_node
def test_map_switches_the_minimap_off_and_on():
    r = _scripted(SETUP + r"""
        const button = $('rizin-graph-map');
        r.start = button.getAttribute('aria-pressed');
        zoomIn();
        click(button);
        r.off = [button.getAttribute('aria-pressed'), map.hidden];
        rizinState.graphView = { scale: 2.5, x: -10, y: 0 }; rizinGraphApplyView();
        r.stillOff = map.hidden;
        click(button);
        r.on = [button.getAttribute('aria-pressed'), map.hidden];
    """)
    assert "error" not in r, r.get("error")
    assert r["start"] == "true"
    assert r["off"] == ["false", True] and r["stillOff"] is True
    assert r["on"] == ["true", False]


@needs_node
def test_a_press_and_a_drag_in_the_minimap_move_the_view():
    r = _scripted(SETUP + r"""
        zoomIn();
        const layout = rizinState.graph.layout;
        const size = rizinGraphMinimapSize(layout, 800, 600);
        map.rect = { left: 1000, top: 100, right: 1000 + size.w, bottom: 100 + size.h, width: size.w, height: size.h };
        const centre = () => { const s = rizinGraphVisible(rizinState.graphView, 800, 600); return [s.x + s.w / 2, s.y + s.h / 2]; };
        // outside the frame: the view goes there, the zoom stays
        const mx = size.w * 0.5, my = size.h * 0.95;
        const down = dispatch('pointerdown', map, { clientX: 1000 + mx, clientY: 100 + my, button: 0, pointerId: 7 });
        r.press = [centre().map(v => Math.round(v)), [Math.round(mx / size.scale), Math.round(my / size.scale)],
                   rizinState.graphView.scale, down.stopped, rizinState.graphDrag];
        // a drag follows the pointer
        dispatch('pointermove', map, { clientX: 1000 + mx - 10, clientY: 100 + my, buttons: 1, pointerId: 7 });
        r.drag = Math.round((centre()[0] - mx / size.scale) * size.scale);
        dispatch('pointerup', map, { clientX: 1000 + mx - 10, clientY: 100 + my, pointerId: 7 });
        dispatch('pointermove', map, { clientX: 1000, clientY: 100, buttons: 0, pointerId: 7 });
        r.after = [Math.round((centre()[0] - mx / size.scale) * size.scale), rizinState.graphMapDrag];
        // inside the frame: grabbed where it was pressed, nothing jumps
        const frame = rizinGraphMinimapFrame(rizinState.graphView, layout, 800, 600, size);
        const before = JSON.stringify(rizinState.graphView);
        dispatch('pointerdown', map, { clientX: 1000 + frame.x + 2, clientY: 100 + frame.y + 2, button: 0, pointerId: 8 });
        r.grab = JSON.stringify(rizinState.graphView) === before;
        dispatch('pointerup', map, { pointerId: 8 });
        // a click in the minimap jumps nowhere
        const seek = rizinState.seek;
        click(map.querySelector('.rizin-block[data-addr="0x140001521"]'));
        await quiet();
        r.click = rizinState.seek === seek;
    """)
    assert "error" not in r, r.get("error")
    got, want, scale, stopped, drag = r["press"]
    assert abs(got[0] - want[0]) <= 1 and abs(got[1] - want[1]) <= 1, (got, want)
    assert scale == 3 and stopped is True and drag is None, "the zoom stays and the graph below does not drag"
    assert r["drag"] == -10, r["drag"]
    assert r["after"] == [-10, None], "the drag ends with the button"
    assert r["grab"] is True, "a press in the frame moved the view"
    assert r["click"] is True, "a block of the minimap is no jump"


def test_the_minimap_lies_over_the_graph_beside_its_view():
    tab = _tab_markup("rizin")
    stage = re.search(r'<div class="rizin-graph-stage">\s*<div class="rizin-view rizin-graph-view" id="rizin-graph"[^>]*></div>'
                      r'\s*<div class="rizin-graph-minimap" id="rizin-graph-minimap"[^>]*hidden[^>]*></div>\s*</div>', tab)
    assert stage, "the minimap is not beside the graph's view in one stage"
    head = tab[tab.index('id="rizin-graph-half"'):tab.index('id="rizin-graph"')]
    assert re.search(r'id="rizin-graph-map"[^>]*aria-pressed="true"[^>]*onclick="rizinToggleGraphMinimap\(\)"[^>]*>MAP<', head)
    classic = _rules(STYLE_CSS)
    stage_rule, minimap = classic.get(".rizin-graph-stage", ""), classic.get(".rizin-graph-minimap", "")
    assert _declared(stage_rule, "position") == "relative"
    assert _declared(minimap, "position") == "absolute"
    assert _declared(minimap, "top") and _declared(minimap, "right"), "top right of the graph"
    assert _declared(classic.get(".rizin-graph-minimap[hidden]"), "display") == "none"
    narrow = ".rizin-center.rizin-narrow > .rizin-graph > .rizin-graph-stage"
    assert _declared(classic.get(narrow), "grid-row") == "2", "below 1400 px the stage is the graph's view"
    cyberpunk = _rules(THEME_CSS)
    for part in (".rizin-graph-minimap", ".rizin-graph-minimap-frame"):
        assert part in classic and '[data-theme="cyberpunk"] ' + part in cyberpunk, part
    html = _read(INDEX_HTML)
    assert "app.js?v=204" not in html and "style.css?v=119" not in html and "theme-layout.css?v=14" not in html
