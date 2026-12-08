"""Every script and every make target a user-facing text names has to exist.

The defect this exists against: `scripts/probe-local-kd.ps1` refused with "run
scripts\\set-workbench-mode.ps1 (make workbench-prep prepares it)", `docs/kernel-views.md`
repeated it, and `install-debuggers.ps1` and `make.ps1` named it too - while that script and
that target existed in no branch of this repository. A reader who follows an instruction to a
file that is not there learns that the instructions are not to be trusted, which costs every
other sentence in the tab.

Design and plan documents under `docs/superpowers/` are not checked: they describe what is
meant to be built, and naming something not yet written is their job. Everything a user reads
while using the software is checked.
"""

import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# What a user reads while using this: the scripts themselves, the documentation pages, the two
# make front ends, and the modules whose strings reach the web UI.
USER_FACING = (
    [os.path.join("scripts", name) for name in sorted(os.listdir(os.path.join(ROOT, "scripts")))
     if name.endswith((".ps1", ".sh", ".py"))]
    + [os.path.join("docs", name) for name in sorted(os.listdir(os.path.join(ROOT, "docs")))
       if name.endswith(".md")]
    + ["Makefile", "make.ps1", "README.md"]
    + [os.path.join("webui", name) for name in sorted(os.listdir(os.path.join(ROOT, "webui")))
       if name.endswith(".py")]
)

SCRIPT_NAME = re.compile(r"(?:scripts[\\/])([A-Za-z0-9_.-]+\.(?:ps1|sh|py))")
MAKE_TARGET = re.compile(r"(?:\bmake|\.\\make\.ps1)\s+([a-z][a-z0-9-]{2,})\b")

# `make` is also an ordinary verb ("make sure", "make it pass", "make safe"), and this repo
# writes a lot of prose. A candidate is only taken seriously when it carries a hyphen, which
# every multi-word target of this Makefile does (`unit-test`, `site-serve`, `mcp-setup`,
# `clean-all`, `workbench-prep`) - a single-word target that exists is in `_targets()` and
# passes anyway. The limit, said plainly: a *made-up* single-word target would slip through
# this check.
NOT_A_TARGET = {"non-interactive", "read-only", "well-known", "end-to-end", "x86-64"}


def _read(relative):
    with open(os.path.join(ROOT, relative), encoding="utf-8") as handle:
        return handle.read()


def _targets():
    """Every target the Makefile declares, plus every one make.ps1 answers to."""
    makefile = _read("Makefile")
    out = set(re.findall(r"^([a-z][a-z0-9-]*):", makefile, re.M))
    out |= set(re.findall(r"^\.PHONY:\s*([a-z][a-z0-9-]*)", makefile, re.M))
    ps = _read("make.ps1")
    valid = re.search(r"ValidateSet\(([^)]*)\)", ps, re.S)
    if valid:
        out |= set(re.findall(r"'([a-z][a-z0-9-]*)'", valid.group(1)))
    return out


def test_every_script_a_user_facing_text_names_is_in_the_repository():
    missing = {}
    for relative in USER_FACING:
        for name in set(SCRIPT_NAME.findall(_read(relative))):
            if not os.path.exists(os.path.join(ROOT, "scripts", name)):
                missing.setdefault(name, []).append(relative)
    assert not missing, "named but not there: " + "; ".join(
        f"{name} (in {', '.join(sorted(set(where)))})" for name, where in sorted(missing.items()))


def test_every_make_target_a_user_facing_text_names_is_in_the_makefile():
    known = _targets()
    missing = {}
    for relative in USER_FACING:
        for target in set(MAKE_TARGET.findall(_read(relative))):
            if "-" not in target or target in NOT_A_TARGET or target in known:
                continue
            missing.setdefault(target, []).append(relative)
    assert not missing, "named but not a target: " + "; ".join(
        f"make {target} (in {', '.join(sorted(set(where)))})" for target, where in sorted(missing.items()))


def test_this_check_can_fail():
    """A guard that cannot fail is not a guard: the lists it reads have to be non-empty."""
    assert len(USER_FACING) > 20
    assert "Makefile" in USER_FACING and any(p.endswith("kernel-views.md") for p in USER_FACING)
    assert SCRIPT_NAME.findall("see scripts/probe-local-kd.ps1 for it") == ["probe-local-kd.ps1"]
    assert MAKE_TARGET.findall("run make workbench-prep first") == ["workbench-prep"]
    assert "symbols" in _targets() and "unit-test" in _targets()
