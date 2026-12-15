"""scripts/set-workbench-mode.ps1: the one place in the guest that changes the posture of the box.

Nothing in the web UI writes bcdedit, the registry or the firmware itself; this script is how the box is put into the
workbench posture (test signing, kernel debugging, the driver blocklist off) and taken out of it again - by hand, or
by the posture button of the DASHBOARD, whose route runs it with -On or -Off and -Reboot after the warning was
accepted and refuses while a detonation runs (tests/test_posture_mode.py). No MCP tool reaches it. What is
testable off Windows is tested: where the writing commands stand, that Secure Boot is refused before the first of
them, that no bcdedit output is parsed, that the script reaches the VM, and, through pwsh with stub commands, what a
run does and does not call.
"""

import os
import plistlib
import re
import shutil
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join("scripts", "set-workbench-mode.ps1")

# Every command that changes the box, or the machine, in the form the script would write it: bcdedit with anything but
# /enum (in its - and / forms), reg's writers, the registry and file cmdlets and their short names, and the ways to
# restart or stop the machine
WRITERS = re.compile(
    r"\bbcdedit(?:\.exe)?\s+[/-](?!enum\b)\w+"
    r"|\breg(?:\.exe)?\s+(?:add|delete|import|copy|save|restore|load|unload)\b"
    r"|\b(?:Set-ItemProperty|New-ItemProperty|Remove-ItemProperty|Rename-ItemProperty|Clear-ItemProperty|Set-Item|"
    r"New-Item|Remove-Item|Set-Content|Add-Content|Out-File|Restart-Computer|Stop-Computer)\b"
    r"|\bshutdown(?:\.exe)?\b"
    r"|(?<![\w-])(?:sp|ni|rp|rni|ri|sc|ac)(?=\s+-)",
    re.I)


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


def _script():
    return _read(SCRIPT)


def _code(text):
    """The script without its comment lines and the trailing comments of its lines (none of ours holds a '#' in a string)."""
    out = []
    for line in text.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        out.append(re.sub(r"\s#\s.*$", "", line))
    return "\n".join(out)


def _function_span(code, name):
    match = re.search(r"(?m)^function %s\b[^\n]*\{\n(.*?)^\}" % re.escape(name), code, re.S)
    assert match, f"no function {name}"
    return match.start(), match.end(), match.group(1)


def _without_functions(code, names):
    for name in names:
        start, end, _ = _function_span(code, name)
        code = code[:start] + code[end:]
    return code


def test_without_on_or_off_nothing_is_written():
    code = _code(_script())
    rest = _without_functions(code, ("Enable-Workbench", "Disable-Workbench"))
    assert [m.group(0) for m in WRITERS.finditer(rest)] == []
    # the writing commands do exist, in both branches
    for name in ("Enable-Workbench", "Disable-Workbench"):
        assert WRITERS.search(_function_span(code, name)[2]), name


def test_the_branches_are_the_only_callers_of_the_writing_functions():
    code = _code(_script())
    rest = _without_functions(code, ("Enable-Workbench", "Disable-Workbench"))
    assert len(re.findall(r"\bEnable-Workbench\b", rest)) == 1
    assert len(re.findall(r"\bDisable-Workbench\b", rest)) == 1
    assert re.search(r"(?m)^if \(\$On\) \{\s*\n\s*Enable-Workbench\s*\n\s*\}", rest)
    assert re.search(r"(?m)^\} elseif \(\$Off\) \{\s*\n\s*Disable-Workbench\s*\n\s*\}", rest)
    # the other branch, and so the default, is the status
    assert re.search(r"(?m)^\} else \{\s*\n\s*Show-Status\s*\n\s*\}", rest)
    # a function is not a writer by being called from elsewhere
    for name in ("Show-Status", "Get-SecureBootState"):
        assert not WRITERS.search(_function_span(code, name)[2]), name


def test_on_and_off_together_is_refused_before_anything_else():
    code = _code(_script())
    match = re.search(r"if \(\$On -and \$Off\) \{[^}]*exit 1[^}]*\}", code)
    assert match, "-On with -Off is not refused with exit 1"
    assert match.start() < re.search(r"(?m)^if \(\$On\) \{", code).start()
    status = re.search(r"if \(\$Status -and \(\$On -or \$Off\)\) \{[^}]*exit 1[^}]*\}", code)
    assert status, "-Status with -On or -Off is not refused with exit 1"
    assert status.start() < re.search(r"(?m)^if \(\$On\) \{", code).start()


def test_on_refuses_before_any_write_when_secure_boot_is_on():
    code = _code(_script())
    body = _function_span(code, "Enable-Workbench")[2]
    first_write = WRITERS.search(body)
    assert first_write
    refusal = re.search(r"workbench-prep[^\n]*\n(?:[^\n]*\n)*?\s*exit 1", body)
    assert refusal, "no refusal naming `make workbench-prep` with exit 1"
    assert refusal.end() <= first_write.start()
    # a Secure Boot that could not be read is refused too: unread is never off
    unread = re.search(r"\$null -eq \$(?:secureBoot|sb)\.Enabled[^\n]*\{(?:[^\n]*\n)*?\s*exit 1", body)
    assert unread, "an unreadable Secure Boot is not refused"
    assert unread.end() <= first_write.start()
    # the read of Secure Boot is the very first thing the branch does
    assert body.index("Get-SecureBootState") < first_write.start()


def test_every_bcdedit_call_is_checked_and_stops_the_run():
    code = _code(_script())
    for name in ("Enable-Workbench", "Disable-Workbench"):
        body = _function_span(code, name)[2]
        calls = list(re.finditer(r"(?m)^\s*bcdedit\b[^\n]*$", body))
        assert len(calls) >= (3 if name == "Enable-Workbench" else 2), name
        for call in calls:
            after = body[call.end():].lstrip("\n")
            assert after.lstrip().startswith("if ($LASTEXITCODE -ne 0)"), (name, call.group(0))
        assert body.count("exit 1") >= len(calls)


def test_the_script_never_parses_bcdedit_output():
    code = _code(_script())
    operators = re.compile(r"-match\b|-notmatch\b|-like\b|-notlike\b|-cmatch\b|-clike\b|\bSelect-String\b|\[regex\]", re.I)
    for line in code.splitlines():
        if re.search(r"\bbcdedit\b", line, re.I):
            assert not operators.search(line), line
            # the only pipe a bcdedit line may have is the one to the screen
            if "|" in line:
                assert re.search(r"\|\s*Out-Host\s*$", line), line
    # nor is the output kept in a variable to be looked into later
    for m in re.finditer(r"(?m)^\s*(\$\w+)\s*=[^\n]*\bbcdedit\b", code, re.I):
        pytest.fail("the output of bcdedit is put in a variable: " + m.group(0))
    assert not re.search(r"\bbcdedit\b[^\n]*\$\(", code, re.I)


def test_the_script_names_what_it_does_and_refuses():
    text = _script()
    header = text.split("param(")[0]
    for word in ("Secure Boot", "-On", "-Off", "-Status", "-Reboot", "testsigning", "VulnerableDriverBlocklistEnable",
                 "Administrator", "workbench-prep"):
        assert word in header, word
    assert "tdc-release.txt" not in text
    assert "PROCESSOR_ARCHITECTURE" not in text
    assert "[switch]$On" in text and "[switch]$Off" in text and "[switch]$Status" in text and "[switch]$Reboot" in text


def test_the_script_reaches_the_vm_by_name():
    utm = _read("scripts", "deploy-utm.py")
    makefile = _read("Makefile")
    hyperv = _read("make.ps1")
    assert 'os.path.join(REPO, "scripts", "set-workbench-mode.ps1")' in utm
    assert re.search(r"(?m)^[^#\n]*SCRIPT_FILES = \{.*?set-workbench-mode\.ps1", utm, re.S)
    assert re.search(r"(?m)^[^#\n]*for f in [^\n]*scripts/set-workbench-mode\.ps1[^\n]*; do", makefile)
    assert re.search(r"(?m)^[^#\n]*foreach \(\$installScript in [^\n]*scripts\\set-workbench-mode\.ps1", hyperv)


def _pwsh():
    pwsh = shutil.which("pwsh")
    if not pwsh:
        pytest.skip("pwsh is not installed")
    return pwsh


def test_the_script_parses():
    path = os.path.join(ROOT, SCRIPT)
    command = ("$e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile("
               f"'{path}', [ref]$null, [ref]$e); if ($e) {{ $e | ForEach-Object {{ $_.Message }}; exit 1 }}")
    proc = subprocess.run([_pwsh(), "-NoProfile", "-Command", command], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr


def _run(tmp_path, args, secure_boot="0", bcdedit_fail_on=None, blocklist="1", services="0", firmware="UEFI",
         sb_variable="defined"):
    """Run the script in pwsh with stand-ins for every command that touches the box.

    Functions win over cmdlets and programs, so these stand in for the real ones. Each writer appends its call to
    calls.log; the registry and CIM answers are the test's own. `secure_boot` is "0", "1", "missing" (no key) or
    "unreadable" (denied); `blocklist` is "0", "1" or "missing"; `services` is the SecurityServicesRunning ids, joined
    by commas, or "" for none. `firmware` is what $env:firmware_type says ("UEFI", "Legacy", "" for unset);
    `sb_variable` what Confirm-SecureBootUEFI does: "defined" (answers), "undefined" (the firmware has no SecureBoot
    variable, 0xC0000100) or "denied"."""
    log = tmp_path / "calls.log"
    log.write_text("", encoding="utf-8")
    fail = bcdedit_fail_on or ""
    stubs = f"""
$ErrorActionPreference = 'Stop'
$global:LogFile = '{log}'
function Log([string]$Line) {{ Add-Content -Path $global:LogFile -Value $Line }}
function Get-ItemProperty {{
    [CmdletBinding()]
    param([string]$Path, [string]$Name)
    if ($Path -like '*SecureBoot*') {{
        if ('{secure_boot}' -eq 'missing') {{ throw [System.Management.Automation.ItemNotFoundException]::new('Cannot find path because it does not exist.') }}
        if ('{secure_boot}' -eq 'unreadable') {{ throw [System.UnauthorizedAccessException]::new('Access to the path is denied.') }}
        return [pscustomobject]@{{ UEFISecureBootEnabled = [int]'{secure_boot}' }}
    }}
    if ($Path -like '*CI\\Config*') {{
        if ('{blocklist}' -eq 'missing') {{ throw [System.Management.Automation.ItemNotFoundException]::new('Cannot find path because it does not exist.') }}
        return [pscustomobject]@{{ VulnerableDriverBlocklistEnable = [int]'{blocklist}' }}
    }}
    throw "unexpected read of $Path"
}}
$env:firmware_type = '{firmware}'
function Confirm-SecureBootUEFI {{
    if ('{sb_variable}' -eq 'undefined') {{ throw [System.InvalidOperationException]::new('Variable is currently undefined: 0xC0000100') }}
    if ('{sb_variable}' -eq 'denied') {{ throw [System.UnauthorizedAccessException]::new('Access was denied: 0xC0000022') }}
    return $false
}}
function Get-CimInstance {{ [pscustomobject]@{{ SecurityServicesRunning = @('{services}' -split ',' | Where-Object {{ $_ -ne '' }} | ForEach-Object {{ [int]$_ }}) }} }}
function bcdedit {{
    Log ('bcdedit ' + ($args -join ' '))
    if ($args[0] -eq '/enum') {{ 'testsigning             Yes'; 'debug                   Yes'; 'description             Windows'; $global:LASTEXITCODE = 0; return }}
    if ('{fail}' -ne '' -and ($args -join ' ') -eq '{fail}') {{ $global:LASTEXITCODE = 5; return }}
    $global:LASTEXITCODE = 0
}}
function Set-ItemProperty {{ Log ('Set-ItemProperty ' + ($args -join ' ')) }}
function New-ItemProperty {{ Log ('New-ItemProperty ' + ($args -join ' ')) }}
function New-Item {{ Log ('New-Item ' + ($args -join ' ')) }}
function Test-Path {{ $false }}
function Restart-Computer {{ Log ('Restart-Computer ' + ($args -join ' ')) }}
& '{os.path.join(ROOT, SCRIPT)}' {args}
exit $LASTEXITCODE
"""
    proc = subprocess.run([_pwsh(), "-NoProfile", "-Command", stubs], capture_output=True, text=True, timeout=60)
    return proc, [line for line in log.read_text(encoding="utf-8").splitlines() if line]


def _writes(calls):
    return [c for c in calls if not c.startswith("bcdedit /enum")]


@pytest.mark.skipif(not shutil.which("pwsh"), reason="pwsh is not installed")
@pytest.mark.parametrize("args", ["-Status", ""])
def test_status_runs_with_stubbed_commands_and_calls_no_writer(tmp_path, args):
    proc, calls = _run(tmp_path, args)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert _writes(calls) == []
    assert calls == ["bcdedit /enum {current}"]
    # the posture is said, and the bcdedit text is shown as it came
    assert "Secure Boot" in proc.stdout and "testsigning             Yes" in proc.stdout


@pytest.mark.skipif(not shutil.which("pwsh"), reason="pwsh is not installed")
def test_status_says_unread_when_secure_boot_cannot_be_read(tmp_path):
    proc, calls = _run(tmp_path, "-Status", secure_boot="unreadable")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "unread" in proc.stdout and _writes(calls) == []


@pytest.mark.skipif(not shutil.which("pwsh"), reason="pwsh is not installed")
@pytest.mark.parametrize("secure_boot,blocklist,expected_sb,expected_bl", [
    ("1", "1", "on", "on"),
    ("1", "0", "on", "off"),
    ("0", "1", "off", "on"),
    ("0", "0", "off", "off"),
])
def test_status_says_on_for_a_switch_that_is_on_and_off_for_one_that_is_off(tmp_path, secure_boot, blocklist,
                                                                           expected_sb, expected_bl):
    proc, calls = _run(tmp_path, "-Status", secure_boot=secure_boot, blocklist=blocklist)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    sb = [l for l in proc.stdout.splitlines() if l.startswith("Secure Boot (UEFISecureBootEnabled):")]
    bl = [l for l in proc.stdout.splitlines() if l.startswith("Driver blocklist (VulnerableDriverBlocklistEnable):")]
    assert len(sb) == 1 and len(bl) == 1, proc.stdout
    assert sb[0].split("):", 1)[1].strip() == expected_sb, sb[0]
    assert bl[0].split("):", 1)[1].strip() == expected_bl, bl[0]
    assert "False" not in proc.stdout and "True" not in proc.stdout


@pytest.mark.skipif(not shutil.which("pwsh"), reason="pwsh is not installed")
def test_status_says_unread_for_a_blocklist_value_that_is_not_there(tmp_path):
    proc, calls = _run(tmp_path, "-Status", blocklist="missing")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    line = [l for l in proc.stdout.splitlines() if l.startswith("Driver blocklist")][0]
    assert "unread" in line and line.split("):", 1)[1].strip() != "off"


@pytest.mark.skipif(not shutil.which("pwsh"), reason="pwsh is not installed")
@pytest.mark.parametrize("services,expected", [("0", "not running"), ("1,2", "running"), ("", "not read")])
def test_status_says_hvci_only_for_what_it_read(tmp_path, services, expected):
    proc, calls = _run(tmp_path, "-Status", services=services)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    line = [l for l in proc.stdout.splitlines() if l.startswith("HVCI")][0]
    assert line.split("):", 1)[1].strip().startswith(expected) and (expected != "running" or "not" not in line.split("):", 1)[1]), line


@pytest.mark.skipif(not shutil.which("pwsh"), reason="pwsh is not installed")
def test_reboot_alone_does_not_reboot(tmp_path):
    proc, calls = _run(tmp_path, "-Reboot")
    assert _writes(calls) == [] and "Restart-Computer" not in " ".join(calls)


@pytest.mark.skipif(not shutil.which("pwsh"), reason="pwsh is not installed")
@pytest.mark.parametrize("args", ["-On -Off", "-Status -On", "-Status -Off", "-Status -On -Reboot"])
def test_two_of_on_off_and_status_together_is_an_error_and_does_nothing(tmp_path, args):
    proc, calls = _run(tmp_path, args)
    assert proc.returncode == 1 and calls == []


@pytest.mark.skipif(not shutil.which("pwsh"), reason="pwsh is not installed")
@pytest.mark.parametrize("state", ["1", "unreadable"])
def test_on_refuses_while_secure_boot_is_on_or_unread_and_writes_nothing(tmp_path, state):
    proc, calls = _run(tmp_path, "-On -Reboot", secure_boot=state)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert calls == []
    assert "make workbench-prep" in proc.stdout + proc.stderr
    if state == "unreadable":
        assert "Access to the path is denied" in proc.stdout + proc.stderr
        assert "no UEFI Secure Boot state" not in proc.stdout


@pytest.mark.skipif(not shutil.which("pwsh"), reason="pwsh is not installed")
def test_on_says_so_when_the_box_has_no_secure_boot_state_at_all(tmp_path):
    proc, calls = _run(tmp_path, "-On", secure_boot="missing")
    assert proc.returncode == 1 and calls == []
    assert "no UEFI Secure Boot state" in proc.stdout and "make workbench-prep" in proc.stdout


@pytest.mark.skipif(not shutil.which("pwsh"), reason="pwsh is not installed")
def test_on_makes_the_four_changes_and_waits_for_the_reboot(tmp_path):
    proc, calls = _run(tmp_path, "-On")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert calls[:3] == ["bcdedit /set testsigning on", "bcdedit /debug on", "bcdedit /dbgsettings local"]
    assert any(c.startswith("Set-ItemProperty") and "VulnerableDriverBlocklistEnable" in c and "0" in c.split()
               for c in calls[3:])
    assert not any(c.startswith("Restart-Computer") for c in calls)
    assert "reboot is needed" in proc.stdout


@pytest.mark.skipif(not shutil.which("pwsh"), reason="pwsh is not installed")
def test_on_with_reboot_restarts_at_the_end(tmp_path):
    proc, calls = _run(tmp_path, "-On -Reboot")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert calls[-1].startswith("Restart-Computer") and "-Force" in calls[-1]


@pytest.mark.skipif(not shutil.which("pwsh"), reason="pwsh is not installed")
def test_on_stops_at_the_first_failure_and_names_off_as_the_way_back(tmp_path):
    proc, calls = _run(tmp_path, "-On -Reboot", bcdedit_fail_on="/debug on")
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert calls == ["bcdedit /set testsigning on", "bcdedit /debug on"]
    assert "-Off" in proc.stdout


@pytest.mark.skipif(not shutil.which("pwsh"), reason="pwsh is not installed")
def test_on_that_fails_before_anything_changed_does_not_claim_a_way_back_is_needed(tmp_path):
    proc, calls = _run(tmp_path, "-On", bcdedit_fail_on="/set testsigning on")
    assert proc.returncode == 1 and calls == ["bcdedit /set testsigning on"]
    assert "nothing was changed" in proc.stdout


def test_every_partial_failure_of_on_names_off():
    body = _function_span(_code(_script()), "Enable-Workbench")[2]
    stops = [m.group(0) for m in re.finditer(r"(?m)^\s*Write-Host \"\[!\][^\n]*already[^\n]*$", body)]
    assert len(stops) == 3
    for line in stops:
        assert "-Off" in line, line


def test_the_writer_list_catches_what_it_is_meant_to():
    for line in ("bcdedit /set testsigning on", "bcdedit -set testsigning on", "bcdedit.exe /debug on", "bcdedit /dbgsettings local",
                 "bcdedit /bootdebug on", "bcdedit /deletevalue x", "reg add HKLM\\X", "Remove-ItemProperty -Path x", "Set-Content a b",
                 "Stop-Computer", "shutdown /r", "sp -Path x", "Set-ItemProperty -Path x", "Restart-Computer -Force"):
        assert WRITERS.search(line), line
    for line in ("bcdedit /enum '{current}' | Out-Host", "bcdedit -enum", "Get-ItemProperty -Path x", "Write-Host spoon -ForegroundColor Red"):
        assert not WRITERS.search(line), line


@pytest.mark.skipif(not shutil.which("pwsh"), reason="pwsh is not installed")
def test_off_undoes_the_changes_even_with_secure_boot_on(tmp_path):
    proc, calls = _run(tmp_path, "-Off", secure_boot="1")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert calls[:2] == ["bcdedit /set testsigning off", "bcdedit /debug off"]
    assert any(c.startswith("Set-ItemProperty") and "VulnerableDriverBlocklistEnable" in c and "1" in c.split()
               for c in calls)
    assert "reboot is needed" in proc.stdout


# --- make workbench-prep on the host --------------------------------------------------------------------------------

PREP = os.path.join(ROOT, "scripts", "workbench-prep-utm.py")
DISK = "0A1B2C3D-4E5F-6789-ABCD-0123456789AB.qcow2"


def write_plist(tmp_path, TPMDevice=True, drives=None, as_bundle=False, **qemu):
    """A UTM 4 bundle shaped like the real one: QEMU/TPMDevice, QEMU/UEFIBoot, System/Architecture, a Drive array."""
    bundle = tmp_path / "Transportable Detonation Chamber.utm"
    (bundle / "Data").mkdir(parents=True)
    config = {
        "ConfigurationVersion": 4,
        "Backend": "QEMU",
        "Information": {"Name": "Transportable Detonation Chamber"},
        "System": {"Architecture": "aarch64", "Target": "virt"},
        "QEMU": {"UEFIBoot": True},
        "Drive": [
            {"ImageType": "CD", "Interface": "USB", "ImageName": "windows.iso", "Identifier": "A"},
            {"ImageType": "Disk", "Interface": "NVMe", "ImageName": DISK, "Identifier": "B"},
        ] if drives is None else drives,
    }
    if TPMDevice is not None:
        config["QEMU"]["TPMDevice"] = TPMDevice
    config["QEMU"].update(qemu)
    path = bundle / "config.plist"
    with open(path, "wb") as f:
        plistlib.dump(config, f, fmt=plistlib.FMT_BINARY)
    return str(path)


def run_prep(*args):
    proc = subprocess.run([sys.executable, PREP, *args], capture_output=True, text=True, timeout=30)
    return proc.stdout + proc.stderr, proc.returncode


def test_a_bundle_with_a_tpm_needs_a_step_by_hand(tmp_path):
    plist = write_plist(tmp_path, TPMDevice=True)
    out, code = run_prep("--bundle", plist)
    assert code == 2, out
    assert "TPM" in out and "manage-bde -status C:" in out and "qemu-img snapshot -c tdc-before-workbench" in out
    # the path of the disk comes from the bundle
    assert os.path.join(os.path.dirname(plist), "Data", DISK) in out
    assert "windows.iso" not in out
    # the five steps are there; manage-bde needs the guest running, so the BitLocker check comes before the
    # shutdown and the snapshot (final review, M4)
    order = ["manage-bde", "shut the VM down", "qemu-img snapshot", "TPM 2.0 Device", "set-workbench-mode.ps1 -Status",
             "set-workbench-mode.ps1 -On"]
    at = [out.index(marker) for marker in order[:-1]] + [out.rindex(order[-1])]
    assert at == sorted(at), at
    assert re.search(r"(?m)^\s*[1-5]\.", out)
    # what is not measured is said so, and the firmware is named for aarch64 with UEFI boot
    assert "per UTM's behaviour; not measured here" in out and "edk2-aarch64-secure-code.fd" in out
    assert "require a BitLocker recovery" in out and "recovery key" not in out


def test_the_firmware_is_not_named_where_the_bundle_does_not_say_it_is_aarch64_with_uefi(tmp_path):
    for sub, uefi, arch in (("x86", True, "x86_64"), ("nouefi", False, "aarch64")):
        (tmp_path / sub).mkdir()
        plist = write_plist(tmp_path / sub, TPMDevice=True, UEFIBoot=uefi)
        with open(plist, "rb") as f:
            config = plistlib.load(f)
        config["System"]["Architecture"] = arch
        with open(plist, "wb") as f:
            plistlib.dump(config, f)
        out, code = run_prep("--bundle", plist)
        assert code == 2, out
        assert "edk2" not in out and "per UTM's behaviour; not measured here" in out, (sub, out)


def test_an_empty_drive_array_prints_the_placeholder_and_no_none(tmp_path):
    out, code = run_prep("--bundle", write_plist(tmp_path, TPMDevice=True, drives=[]))
    assert code == 2, out
    assert "none is listed in config.plist" in out and "None" not in out


def test_a_bundle_without_a_tpm_has_nothing_to_do(tmp_path):
    out, code = run_prep("--bundle", write_plist(tmp_path, TPMDevice=False))
    assert code == 0, out
    assert "does not use the TPM" in out and "set-workbench-mode.ps1 -On" in out
    assert "qemu-img" not in out


def test_a_tpm_setting_that_is_not_there_is_not_taken_for_off(tmp_path):
    out, code = run_prep("--bundle", write_plist(tmp_path, TPMDevice=None))
    assert code == 2, out
    assert "is not set or is not a yes/no value" in out and "qemu-img snapshot" in out


def test_no_bundle_names_where_it_looked(tmp_path):
    missing = str(tmp_path / "Nowhere.utm" / "config.plist")
    out, code = run_prep("--bundle", missing)
    assert code == 1 and missing in out
    # without --bundle the path is the VM's name under UTM's documents folder
    out, code = run_prep("--vm-name", "No Such VM %s" % os.getpid())
    assert code == 1 and "No Such VM %s.utm" % os.getpid() in out and "com.utmapp.UTM" in out


def test_a_bundle_directory_is_taken_for_its_config_plist(tmp_path):
    plist = write_plist(tmp_path, TPMDevice=True)
    out, code = run_prep("--bundle", os.path.dirname(plist))
    assert code == 2, out


def test_a_plist_that_cannot_be_read_exits_1_with_the_reason(tmp_path):
    bad = tmp_path / "config.plist"
    bad.write_text("this is not a plist")
    out, code = run_prep("--bundle", str(bad))
    assert code == 1 and str(bad) in out and "Could not read" in out


def test_the_prep_never_writes_the_bundle(tmp_path):
    for tpm in (True, False, None):
        sub = tmp_path / str(tpm)
        sub.mkdir()
        plist = write_plist(sub, TPMDevice=tpm)
        os.utime(plist, (1_000_000_000, 1_000_000_000))
        before_bytes = open(plist, "rb").read()
        before = os.stat(plist)
        before_tree = sorted(os.listdir(os.path.dirname(plist)))
        run_prep("--bundle", plist)
        after = os.stat(plist)
        assert open(plist, "rb").read() == before_bytes
        assert after.st_mtime_ns == before.st_mtime_ns
        assert sorted(os.listdir(os.path.dirname(plist))) == before_tree
    # and the code has no way to write: no open for writing, no plist dump, no subprocess
    code = _code(_read("scripts", "workbench-prep-utm.py"))
    assert not re.search(r"""open\([^)]*['"][wax+]""", code)
    assert not re.search(r"plistlib\.dump|subprocess|os\.system|\.write\(|shutil|os\.(remove|rename|replace)", code)


def test_the_prep_reads_the_disk_wherever_the_drive_entry_sits(tmp_path):
    drives = [{"Nested": [{"ImageName": "deep.qcow2"}]}, {"ImageName": "second.QCOW2"}]
    out, code = run_prep("--bundle", write_plist(tmp_path, True, drives=drives))
    assert code == 2 and "deep.qcow2" in out and "second.QCOW2" in out


def test_workbench_prep_is_a_target_of_both_makes_and_in_the_table():
    make = _read("Makefile")
    assert re.search(r"(?m)^\.PHONY:\s*workbench-prep\s*$", make)
    assert re.search(r"(?m)^workbench-prep:[^\n]*##", make), "the target has no ## help line"
    assert re.search(r"(?m)^UTM_VM\s*\?=\s*Transportable Detonation Chamber\s*$", make)
    rule = re.search(r"(?m)^workbench-prep:[^\n]*\n((?:\t[^\n]*\n|\n(?=\t))*)", make).group(1)
    assert 'python3 scripts/workbench-prep-utm.py --vm-name "$(UTM_VM)"' in rule
    assert "Darwin" in rule and "make.ps1 workbench-prep" in rule
    ps1 = _read("make.ps1")
    start = ps1.index("[ValidateSet(")
    assert "'workbench-prep'" in ps1[start:ps1.index(")]", start)]
    table = _read("docs", "installation.md")
    assert re.search(r"(?m)^\| `workbench-prep` \|", table)


def test_the_hyper_v_prep_stops_switches_and_starts_in_that_order():
    ps1 = _read("make.ps1")
    case = re.search(r"(?ms)^    'workbench-prep' \{\n(.*?)^    \}\n", ps1)
    assert case, "make.ps1 has no 'workbench-prep' case"
    body = _code(case.group(1))
    stop = body.index("Stop-VM -Name $VMName -Force")
    firmware = body.index("Set-VMFirmware -VMName $VMName -EnableSecureBoot Off")
    start = body.index("Start-VM -Name $VMName")
    assert stop < firmware < start
    after = case.group(1)[case.group(1).index("Start-VM"):]
    assert "C:\\tdc\\scripts\\set-workbench-mode.ps1 -On" in after and re.search(r"reboot|restart", after, re.I)
    # the name is the one the Vagrantfile gives the Hyper-V VM
    assert 'hv.vmname = "DetonationChamber"' in _read("Vagrantfile")


# --- which VM workbench-prep acts on (final review, Important 3; M3) ----------------------------------------------

def _prep_case():
    return re.search(r"(?ms)^    'workbench-prep' \{\n(.*?)^    \}\n", _read("make.ps1")).group(1)


def test_the_hyper_v_prep_takes_the_vm_name_and_defaults_to_the_chamber():
    ps1 = _read("make.ps1")
    params = ps1[ps1.index("param("):ps1.index("# --- Configuration ---")]
    assert re.search(r"\[Parameter\(\)\]\s*\[string\]\$VMName = 'DetonationChamber'", params), params
    case = _prep_case()
    assert "DetonationChamber" not in _code(case), "the name is the parameter's, not the case's"
    # it says which VM it acts on before it stops it
    said = re.search(r'Write-Host "\[workbench-prep\] Acting on the Hyper-V VM \$VMName[^"]*"', case)
    assert said and said.start() < case.index("Stop-VM"), case
    assert "-VMName" in ps1.split("param(")[0], "the synopsis does not show the parameter"


def test_the_utm_prep_says_which_bundle_it_reads():
    make = _read("Makefile")
    rule = re.search(r"(?m)^workbench-prep:[^\n]*\n((?:\t[^\n]*\n|\n(?=\t))*)", make).group(1)
    assert "reads the UTM bundle of $(UTM_VM)" in rule, rule
    assert rule.index("reads the UTM bundle") < rule.index("workbench-prep-utm.py")


def test_the_utm_prep_maps_a_step_by_hand_to_success_and_keeps_a_failure(tmp_path):
    """Exit 2 (a step by hand is needed) is a successful read: make must not print Error 2 after it. 1 stays."""
    make = _read("Makefile")
    rule = re.search(r"(?m)^workbench-prep:[^\n]*\n((?:\t[^\n]*\n|\n(?=\t))*)", make).group(1)
    darwin = rule[rule.index("Darwin"):rule.index("elif")]
    script = re.sub(r"\\\n\s*", " ", darwin[darwin.index("python3"):])
    # run the recipe's mapping against a stand-in for the script that exits with each code
    for code, expected in ((0, 0), (2, 0), (1, 1)):
        stub = tmp_path / "prep.py"
        stub.write_text("import sys; sys.exit(%d)" % code)
        line = script.replace("scripts/workbench-prep-utm.py", str(stub)).replace("$(UTM_VM)", "x")
        line = re.sub(r"\$\$", "$", line).strip().rstrip(";")
        proc = subprocess.run(["sh", "-c", line], capture_output=True, text=True, timeout=30)
        assert proc.returncode == expected, (code, line, proc.stdout, proc.stderr)
    assert "exit 2" in _read("docs", "installation.md") or "exits 2" in _read("docs", "installation.md")


GUIDANCE = ("for the detonation chamber: make workbench-prep on the host; for another VM: turn Secure Boot off in "
            "that VM's firmware (Hyper-V: Set-VMFirmware -VMName <name> -EnableSecureBoot Off)")


@pytest.mark.parametrize("name", ["probe-local-kd.ps1", "install-makemeppl.ps1", "install-debuggers.ps1",
                                  "set-workbench-mode.ps1"])
def test_every_script_says_workbench_prep_is_the_chambers_and_names_the_way_for_another_vm(name):
    code = _code(_read("scripts", name))
    assert GUIDANCE in code, name
    # no printed line names make workbench-prep without the chamber beside it
    for line in code.splitlines():
        if "make workbench-prep" in line and re.search(r"Write-Host|Finish ", line):
            assert GUIDANCE in line, line


def test_the_drivers_page_checks_bitlocker_while_the_guest_runs_before_the_snapshot():
    text = _read("docs", "drivers.md")
    utm = text[text.index("### On UTM"):text.index("### On Hyper-V")]
    steps = utm[utm.index("\n1. "):]
    at = [steps.index(marker) for marker in ("manage-bde -status C:", "Shut the VM down", "qemu-img snapshot",
                                             "TPM 2.0 Device", "-Status", "-On")]
    assert at == sorted(at), at
    assert "while the guest" in steps[:steps.index("Shut the VM down")].lower()


def test_the_tpm_to_secure_boot_link_is_hedged_as_utms_behaviour():
    """Final review, M5: that a TPM 2.0 device brings the Secure Boot firmware is UTM's behaviour, not measured."""
    doc = _read("scripts", "workbench-prep-utm.py").split('"""')[1]
    head = " ".join(doc.split("\n\n")[1].split())
    assert "per UTM's behaviour" in head, head
    setup = _read("docs", "setup.md")
    row = next(line for line in setup.splitlines() if line.startswith("| Switching the posture"))
    assert "per UTM's behaviour" in row, row


# --- make workbench-prep on a VirtualBox host ---------------------------------------------------------------------

VBOX_PREP = os.path.join(ROOT, "scripts", "workbench-prep-vbox.sh")

# A VBoxManage that answers from files and logs every call: --version, showvminfo (firmware, VMState),
# controlvm acpipowerbutton (the guest goes off unless `nostop` exists), modifynvram, startvm.
VBOX_STUB = r"""#!/bin/bash
d="$(dirname "$0")"
echo "$*" >> "$d/calls"
case "$1" in
  --version) cat "$d/version" ;;
  showvminfo)
    [ "$2" = "$(cat "$d/name")" ] || { echo "VBoxManage: error: Could not find a registered machine named '$2'" >&2; exit 1; }
    echo "name=\"$2\""; echo "firmware=\"$(cat "$d/firmware")\""; echo "VMState=\"$(cat "$d/state")\"" ;;
  controlvm) [ -e "$d/nostop" ] || echo poweroff > "$d/state" ;;
  modifynvram) [ -e "$d/nvramfails" ] && { echo "VBoxManage: error: no UEFI variable store" >&2; exit 1; }; exit 0 ;;
  startvm) echo running > "$d/state" ;;
esac
"""


def run_vbox_prep(tmp_path, version="7.2.22r170012", firmware="EFI", state="running", name="DetonationChamber",
                  *args, nostop=False, nvramfails=False, timeout="2"):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    stub = bin_dir / "VBoxManage"
    stub.write_text(VBOX_STUB)
    stub.chmod(0o755)
    for key, value in (("version", version), ("firmware", firmware), ("state", state), ("name", name)):
        (bin_dir / key).write_text(value + "\n")
    if nostop:
        (bin_dir / "nostop").touch()
    if nvramfails:
        (bin_dir / "nvramfails").touch()
    env = dict(os.environ, PATH="%s:%s" % (bin_dir, os.environ["PATH"]),
               TDC_VBOX_STOP_TIMEOUT=timeout, TDC_VBOX_POLL="1")
    proc = subprocess.run(["bash", VBOX_PREP] + list(args), capture_output=True, text=True, timeout=60, env=env)
    calls = (bin_dir / "calls").read_text().splitlines() if (bin_dir / "calls").exists() else []
    return proc.stdout + proc.stderr, proc.returncode, calls


def _writes(calls):
    return [c for c in calls if c.split()[0] in ("controlvm", "modifynvram", "startvm")]


def test_the_vbox_prep_stops_switches_and_starts_in_that_order(tmp_path):
    out, code, calls = run_vbox_prep(tmp_path)
    assert code == 0, out
    assert _writes(calls) == ["controlvm DetonationChamber acpipowerbutton",
                              "modifynvram DetonationChamber secureboot --disable",
                              "startvm DetonationChamber --type headless"], calls
    assert "Acting on the VirtualBox VM DetonationChamber" in out
    assert "C:\\tdc\\scripts\\set-workbench-mode.ps1 -On" in out


def test_the_vbox_prep_takes_another_vm_name(tmp_path):
    out, code, calls = run_vbox_prep(tmp_path, "7.2.22", "EFI", "running", "other", "--vm-name", "other")
    assert code == 0, out
    assert "modifynvram other secureboot --disable" in calls


def test_a_vm_that_was_off_stays_off(tmp_path):
    out, code, calls = run_vbox_prep(tmp_path, state="poweroff")
    assert code == 0, out
    assert _writes(calls) == ["modifynvram DetonationChamber secureboot --disable"], calls
    assert "stays off" in out


def test_bios_firmware_has_no_secure_boot_and_nothing_is_written(tmp_path):
    out, code, calls = run_vbox_prep(tmp_path, firmware="BIOS")
    assert code == 0 and _writes(calls) == [], (out, calls)
    assert "no Secure Boot" in out


@pytest.mark.parametrize("version", ["7.0.26r168464", "6.1.50", "garbage"])
def test_a_virtualbox_without_the_nvram_switch_gets_the_step_by_hand_and_nothing_is_written(tmp_path, version):
    """`modifynvram ... secureboot` is in VBoxManageModifyNvram.cpp from v7.1.0 on, not in v7.0.0-v7.0.26."""
    out, code, calls = run_vbox_prep(tmp_path, version=version)
    assert code == 2 and _writes(calls) == [], (out, calls)
    assert "Enable Secure Boot" in out and "7.1" in out


def test_an_unknown_vm_is_a_failure(tmp_path):
    out, code, calls = run_vbox_prep(tmp_path, name="SomethingElse")
    assert code == 1 and _writes(calls) == [], (out, calls)
    assert "no VM named DetonationChamber" in out


def test_a_guest_that_does_not_shut_down_is_never_powered_off_hard(tmp_path):
    out, code, calls = run_vbox_prep(tmp_path, nostop=True)
    assert code == 1, out
    assert _writes(calls) == ["controlvm DetonationChamber acpipowerbutton"], calls
    assert not any("poweroff" in c for c in calls)
    assert "Secure Boot was not touched" in out


def test_a_refused_switch_is_a_failure_and_the_vm_comes_back(tmp_path):
    out, code, calls = run_vbox_prep(tmp_path, nvramfails=True)
    assert code == 1, out
    assert calls[-1] == "startvm DetonationChamber --type headless"
    assert "set-workbench-mode.ps1 -On" not in out


def test_a_saved_state_is_not_switched_under(tmp_path):
    out, code, calls = run_vbox_prep(tmp_path, state="saved")
    assert code == 1 and _writes(calls) == [], (out, calls)


def test_the_makefile_runs_the_vbox_prep_on_linux_and_maps_a_step_by_hand_to_success(tmp_path):
    make = _read("Makefile")
    assert re.search(r"(?m)^VBOX_VM\s*\?=\s*DetonationChamber\s*$", make)
    rule = re.search(r"(?m)^workbench-prep:[^\n]*\n((?:\t[^\n]*\n|\n(?=\t))*)", make).group(1)
    assert 'bash scripts/workbench-prep-vbox.sh --vm-name "$(VBOX_VM)"' in rule
    branch = rule[rule.index('elif [ "$(PROVIDER)" = "virtualbox" ]'):]
    script = re.sub(r"\\\n\s*", " ", branch[branch.index("bash scripts"):branch.index("else")])
    for code, expected in ((0, 0), (2, 0), (1, 1)):
        stub = tmp_path / "prep.sh"
        stub.write_text("exit %d\n" % code)
        line = script.replace("scripts/workbench-prep-vbox.sh", str(stub)).replace("$(VBOX_VM)", "x")
        line = re.sub(r"\$\$", "$", line).strip().rstrip(";")
        proc = subprocess.run(["sh", "-c", line], capture_output=True, text=True, timeout=30)
        assert proc.returncode == expected, (code, line, proc.stdout, proc.stderr)


def test_make_ps1_takes_the_virtualbox_way_before_any_hyper_v_cmdlet():
    case = _prep_case()
    body = _code(case)
    vbox = body.index("$Provider -eq 'virtualbox'")
    assert vbox < body.index("Stop-VM"), body
    branch = body[vbox:body.index("Stop-VM")]
    for needle in ("acpipowerbutton", "modifynvram $VMName secureboot --disable", "startvm $VMName --type headless"):
        assert needle in branch, needle
    assert "poweroff" not in branch.replace("'poweroff'", "").replace('"poweroff"', ""), "never a hard power-off"


def test_the_docs_name_the_virtualbox_prep():
    row = next(line for line in _read("docs", "installation.md").splitlines() if line.startswith("| `workbench-prep` |"))
    assert "VirtualBox" in row and "secureboot --disable" in row and "7.1" in row
    assert "### On VirtualBox" in _read("docs", "drivers.md")


@pytest.mark.parametrize("version,state,expected", [
    ("7.2.22r170012", "running", ["controlvm DetonationChamber acpipowerbutton",
                                  "modifynvram DetonationChamber secureboot --disable",
                                  "startvm DetonationChamber --type headless"]),
    ("7.2.22r170012", "poweroff", ["modifynvram DetonationChamber secureboot --disable"]),
    ("7.0.26r168464", "running", []),
])
def test_make_ps1_runs_the_virtualbox_prep_through_vboxmanage(tmp_path, version, state, expected):
    pwsh = shutil.which("pwsh") or ("/opt/homebrew/bin/pwsh" if os.path.exists("/opt/homebrew/bin/pwsh") else None)
    if not pwsh:
        pytest.skip("pwsh not installed")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "VBoxManage").write_text(VBOX_STUB)
    (bin_dir / "VBoxManage").chmod(0o755)
    for key, value in (("version", version), ("firmware", "EFI"), ("state", state), ("name", "DetonationChamber")):
        (bin_dir / key).write_text(value + "\n")
    env = dict(os.environ, PATH="%s:%s" % (bin_dir, os.environ["PATH"]))
    proc = subprocess.run([pwsh, "-NoProfile", "-File", os.path.join(ROOT, "make.ps1"), "workbench-prep",
                           "-Provider", "virtualbox"], capture_output=True, text=True, timeout=120, env=env)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, out
    calls = (bin_dir / "calls").read_text().splitlines()
    assert _writes(calls) == expected, calls
    assert "Acting on the VirtualBox VM DetonationChamber" in out
    if not expected:
        assert "Enable Secure Boot" in out


@pytest.mark.skipif(not shutil.which("pwsh"), reason="pwsh is not installed")
def test_a_firmware_without_secure_boot_is_off(tmp_path):
    """Measured on the UTM box on 2026-12-15 with the TPM off: UTM boots edk2-aarch64-code.fd, Windows writes no
    SecureBoot\\State key, and Confirm-SecureBootUEFI answers 0xC0000100 (the variable is not defined). That is not
    an unread switch but a firmware that has no Secure Boot: off, and -On goes ahead."""
    proc, calls = _run(tmp_path, "-Status", secure_boot="missing", sb_variable="undefined")
    line = [l for l in proc.stdout.splitlines() if l.startswith("Secure Boot (UEFISecureBootEnabled):")][0]
    assert line.split("):", 1)[1].strip().startswith("off"), line
    assert "no Secure Boot" in line
    proc, calls = _run(tmp_path, "-On", secure_boot="missing", sb_variable="undefined")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert calls[:3] == ["bcdedit /set testsigning on", "bcdedit /debug on", "bcdedit /dbgsettings local"]


@pytest.mark.skipif(not shutil.which("pwsh"), reason="pwsh is not installed")
@pytest.mark.parametrize("firmware,sb_variable", [("UEFI", "defined"), ("UEFI", "denied"), ("Legacy", "undefined"),
                                                  ("", "undefined")])
def test_a_missing_key_is_off_only_on_uefi_without_the_variable(tmp_path, firmware, sb_variable):
    proc, calls = _run(tmp_path, "-On", secure_boot="missing", firmware=firmware, sb_variable=sb_variable)
    assert proc.returncode == 1 and calls == [], proc.stdout
    assert "no UEFI Secure Boot state" in proc.stdout


@pytest.mark.skipif(not shutil.which("pwsh"), reason="pwsh is not installed")
def test_an_unreadable_key_stays_unread_whatever_the_firmware_says(tmp_path):
    proc, calls = _run(tmp_path, "-On", secure_boot="unreadable", sb_variable="undefined")
    assert proc.returncode == 1 and calls == []
