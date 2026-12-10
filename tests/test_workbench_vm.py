"""`make workbench-vm`: the emulated x64 workbench VM, and the honesty about what it costs.

This is the only way to the *upstream* MakeMePPL on an Apple Silicon host: x86_64 under full
emulation, because that architecture cannot be virtualised there. The script creates the VM
and nothing else - it installs no Windows, and it says, every time, that the result is a
workbench and not a detonation chamber: a box an order of magnitude slower distorts the
timing a sample can measure.
"""

import os
import re
import shutil
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "create-workbench-vm-macos.sh")


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as handle:
        return handle.read()


def _script():
    return read("scripts", "create-workbench-vm-macos.sh")


def test_the_script_emulates_and_never_virtualises():
    text = _script()
    assert "tcg" in text.lower(), "x86_64 on Apple Silicon has no hardware virtualisation"
    assert not re.search(r"accel=hvf|-accel\s+hvf", text), "hvf cannot run an x86_64 guest here"
    assert "qemu-system-x86_64" in text


def _code():
    """The script without comment lines: a comment cannot satisfy a check about what it runs."""
    return "\n".join(line for line in _script().splitlines() if not line.strip().startswith("#"))


def test_the_firmware_has_no_secure_boot_and_the_vm_no_tpm():
    """The design's two hard requirements for this VM, checked against what it runs.

    The first version of this test looked for the token `secboot`, which is not even in
    Homebrew QEMU's secure-firmware file name, and satisfied the TPM half with a regex that
    the prose comment "No TPM device either" already matched. Both could have been switched on
    without a test noticing.
    """
    code = _code()
    firmware = re.findall(r"edk2-[\w.-]+\.fd", code)
    assert firmware, "the script names its firmware"
    for name in firmware:
        assert "secure" not in name and "secboot" not in name, name
    for forbidden in ("-tpmdev", "tpm-tis", "tpm-crb", "swtpm"):
        assert forbidden not in code, forbidden


def test_the_disk_and_the_network_are_what_windows_setup_can_see():
    """Windows Setup ships no virtio driver: a virtio system disk ends the install at
    "no drives were found", and a virtio NIC leaves step 3 (WinRM) without a network."""
    code = _code()
    assert "virtio" not in code, "Windows Setup cannot see a virtio device"
    assert "ide-hd" in code and "e1000" in code


def test_the_script_names_the_windows_11_refusal_and_the_deploy_port():
    """A route whose first steps are known-blocked is a route nobody can walk."""
    text = _script()
    assert "BypassTPMCheck" in text, "Windows 11 Setup refuses a box with no TPM and no Secure Boot"
    assert "5986" in text and "deploy-utm.py" in text, "WinRM is forwarded, so the deploy needs the port"


def test_the_script_installs_no_windows():
    code = "\n".join(line for line in _script().splitlines() if not line.strip().startswith("#"))
    for forbidden in ("autounattend", "unattend.xml", "DISM", "dism"):
        assert forbidden not in code, forbidden


def test_the_script_says_the_cost_and_that_it_is_no_chamber():
    text = _script().lower()
    assert "not a detonation chamber" in text
    assert re.search(r"order of magnitude|10\u201320|slower", text)


def test_the_script_has_a_dry_run_that_creates_nothing(tmp_path):
    """The property under test is that nothing is written, and it holds on any machine.

    The first version asserted `returncode == 0`, which needs qemu on the machine running the
    test - so it passed on the author's Mac (brew) and failed on `ubuntu-latest`, which has
    none. A missing qemu is part of what a dry run has to say, and refusing with exit 2 is
    right; what must never differ is whether the directory gets created.
    """
    iso = tmp_path / "windows.iso"
    iso.write_bytes(b"\0" * 16)
    out = tmp_path / "vm"
    done = subprocess.run(["bash", SCRIPT, "--iso", str(iso), "--dir", str(out), "--dry-run"],
                          capture_output=True, text=True, timeout=120)
    said = (done.stdout + done.stderr).lower()
    assert not out.exists(), "a dry run writes nothing"
    assert "not a detonation chamber" in said, said
    if shutil.which("qemu-system-x86_64") and shutil.which("qemu-img"):
        assert done.returncode == 0, done.stderr
        assert "dry run: nothing was created" in said, said
    else:
        # It says which tool is missing rather than describing a VM it could not create
        assert done.returncode == 2, done.stderr
        assert "qemu" in said and "brew install qemu" in said, said


def test_an_iso_that_is_not_there_is_refused_with_its_path(tmp_path):
    done = subprocess.run(["bash", SCRIPT, "--iso", str(tmp_path / "nope.iso"), "--dry-run"],
                          capture_output=True, text=True, timeout=120)
    assert done.returncode != 0
    assert "nope.iso" in done.stdout + done.stderr


def test_without_an_iso_it_says_what_it_needs():
    done = subprocess.run(["bash", SCRIPT, "--dry-run"], capture_output=True, text=True, timeout=120)
    assert done.returncode != 0 and "--iso" in done.stdout + done.stderr


def test_the_script_names_the_next_steps_by_name(tmp_path):
    text = _script()
    for step in ("make deploy", "install-debuggers.ps1", "install-makemeppl.ps1", "Secure Boot"):
        assert step in text, step


@pytest.mark.skipif(not shutil.which("bash"), reason="bash is needed to check the script")
def test_the_script_parses():
    done = subprocess.run(["bash", "-n", SCRIPT], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr


def test_the_make_targets_are_there_and_documented():
    assert "\nworkbench-vm:" in read("Makefile") and ".PHONY: workbench-vm" in read("Makefile")
    assert "create-workbench-vm-macos.sh" in read("Makefile")
    assert "'workbench-vm'" in read("make.ps1")
    assert "workbench-vm" in read("docs", "installation.md")


def test_the_page_is_reachable_and_says_what_was_not_tested():
    page = read("docs", "kernel-views.md")
    assert page.startswith("# ")
    lines = [line for line in page.splitlines() if line.strip()]
    assert lines[-1].startswith("**Next:**")
    assert re.search(r"(?i)not been (tested|tried)|untested|nobody has installed", page)
    assert "kernel-views.md" in read("docs", "README.md")
    # the three parts of the design all have their section
    for topic in ("probe-local-kd.ps1", "make symbols", "MakeMePPL", "workbench-vm"):
        assert topic in page, topic


def test_the_page_promises_neither_view_will_open():
    page = read("docs", "kernel-views.md")
    for forbidden in ("plan D", "plan E"):
        assert forbidden not in page, forbidden
    assert "will open" not in page.lower()


def _workbench_vm_block():
    text = read("make.ps1")
    start = text.index("'workbench-vm' {")
    return text[start:text.index("\n    }\n", start)]


def _x64_steps(name):
    """The x64 workbench's steps as each place names them."""
    if name == "script":
        return _script()
    if name == "make.ps1":
        return _workbench_vm_block()
    if name == "kernel-views.md":
        text = read("docs", "kernel-views.md")
        start = text.index("## The third way")
        return text[start:text.index("\n## ", start + 1)]
    text = read("docs", "superpowers", "specs", "2026-12-04-kernel-views-design.md")
    start = text.index("Nachtrag 2026-12-09")
    return text[text.index("\n", start):]       # the corrected order, after the note's own heading line


@pytest.mark.parametrize("where", ["script", "make.ps1", "kernel-views.md", "spec"])
def test_test_signing_comes_before_makemeppl_in_every_list_of_steps(where):
    """Final review, Important 2: install-makemeppl.ps1 rolls back without test signing, so the reboot into the
    workbench mode comes first, then MakeMePPL, then the probe."""
    text = _x64_steps(where)
    order = ["install-debuggers.ps1", "set-workbench-mode.ps1 -On -Reboot", "install-makemeppl.ps1",
             "probe-local-kd.ps1"]
    where_at = [text.find(step) for step in order]
    assert -1 not in where_at, dict(zip(order, where_at))
    assert where_at == sorted(where_at), dict(zip(order, where_at))


def test_the_spec_keeps_its_old_order_and_says_why_it_was_corrected():
    text = read("docs", "superpowers", "specs", "2026-12-04-kernel-views-design.md")
    assert "Nachtrag 2026-12-09: Reihenfolge korrigiert, weil install-makemeppl.ps1 ohne Test-Signing zurückrollt" \
        in text
