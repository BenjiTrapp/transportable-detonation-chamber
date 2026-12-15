"""The posture banner: a chip for PPL, and a legend for its colours.

What these tests hold the banner to:

  * "MakeMePPL not loaded" read as "PPL does not work". Where the grant goes through the local kernel
    debugger, the banner says so in a chip of its own, from /api/posture's `ppl`.
  * colours nobody can read. The legend names what red, violet and grey mean - a switch a sample sees, one
    that only lets the box load more, one as in a detonation chamber - and only where a colour is shown.
  * a success colour for "on". Red stays red: test signing on is what makes a sample behave differently.
"""

import json
import re

from test_drivers_ui import _posture, _run_node, SUCCESS_COLOURS
from test_frontend import needs_node
from test_theme import STYLE_CSS, THEME_CSS, _rules

WORKBENCH = dict(secure_boot=False, hvci=False, blocklist=False, testsigning=True, kernel_debug=True, makemeppl=False)


def _banner(posture):
    return _run_node(["driversPostureHtml"], "out(driversPostureHtml(%s, ''));" % json.dumps(posture))


@needs_node
def test_a_ready_grant_through_kd_has_a_chip_of_its_own():
    html = _banner(dict(_posture(**WORKBENCH), ppl={"via": "kd", "ready": True, "reason": None}))
    chip = re.search(r'<span class="drivers-posture-chip" data-stance="(\w+)" data-kind="ppl"[^>]*>(.*?)</span></span>', html)
    assert chip, html
    assert chip.group(1) == "capable", "a grant lets the box do more; a sample does not see it"
    text = re.sub(r"<[^>]+>", " ", chip.group(2))
    assert "PPL" in text and "through kd" in text and "ready" in text
    assert "MakeMePPL" in html and "not loaded" in html, "the MakeMePPL chip stays as it is"


@needs_node
def test_a_grant_that_is_not_ready_says_so_with_its_reason():
    html = _banner(dict(_posture(**WORKBENCH), ppl={"via": "kd", "ready": False, "reason": "the spike said <A>"}))
    chip = re.search(r'<span class="drivers-posture-chip" data-stance="(\w+)" data-kind="ppl" title="([^"]*)"', html)
    assert chip and chip.group(1) == "detonation" and "&lt;A&gt;" in chip.group(2)
    assert "not ready" in html


@needs_node
def test_without_ppl_in_the_answer_there_is_no_chip():
    assert 'data-kind="ppl"' not in _banner(_posture(**WORKBENCH))


@needs_node
def test_the_legend_names_the_three_colours_where_colours_are_shown():
    html = _banner(_posture(**WORKBENCH))
    legend = re.search(r'<div class="drivers-posture-legend">(.*?)</div>', html)
    assert legend, html
    text = re.sub(r"<[^>]+>", "", legend.group(1))
    assert "red" in text and "a sample sees" in text
    assert "violet" in text and "load more" in text
    assert "grey" in text and "detonation chamber" in text
    detonation = _banner(_posture(secure_boot=True, hvci=True, blocklist=True, testsigning=False, kernel_debug=False,
                                  makemeppl=False))
    assert "drivers-posture-legend" not in detonation, "a banner without colour needs no legend"


def test_the_legend_uses_the_chip_colours_and_no_success_colour():
    for sheet in (STYLE_CSS, THEME_CSS):
        rules = _rules(sheet)
        for selector, body in rules.items():
            if "drivers-posture-legend" in selector:
                assert not [c for c in SUCCESS_COLOURS if c in body], (selector, body)
    rules = _rules(STYLE_CSS)
    assert "--severity-critical" in rules[".drivers-posture-legend-red"]
    assert "--drivers-posture-capable" in rules[".drivers-posture-legend-violet"]


@needs_node
def test_a_capable_banner_names_only_the_colours_it_shows():
    html = _banner(_posture(hvci=False))
    legend = re.search(r'<div class="drivers-posture-legend">(.*?)</div>', html).group(1)
    assert "violet" in legend and "red" not in legend
