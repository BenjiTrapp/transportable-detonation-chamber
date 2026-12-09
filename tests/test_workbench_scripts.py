"""scripts/set-workbench-mode.ps1: the one place in the guest that changes the posture of the box.

Nothing in the web UI writes bcdedit, the registry or the firmware; this script is how the box is put into the
workbench posture (test signing, kernel debugging, the driver blocklist off) and taken out of it again. What is
testable off Windows is tested: where the writing commands stand, that Secure Boot is refused before the first of
them, that no bcdedit output is parsed, that the script reaches the VM, and, through pwsh with stub commands, what a
run does and does not call.
"""

import os
import re
import shutil
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join("scripts", "set-workbench-mode.ps1")

# Every command that changes the box, in the form the script would write it
WRITERS = re.compile(
    r"bcdedit(?:\.exe)?\s+/(?:set|debug|dbgsettings)\b"
    r"|\b(?:Set-ItemProperty|New-ItemProperty|New-Item|Restart-Computer)\b",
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


def _run(tmp_path, args, secure_boot="0", bcdedit_fail_on=None):
    """Run the script in pwsh with stand-ins for every command that touches the box.

    Functions win over cmdlets and programs, so these stand in for the real ones. Each writer appends its call to
    calls.log; the registry and CIM answers are the test's own. `secure_boot` is "0", "1" or "unreadable"."""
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
        if ('{secure_boot}' -eq 'unreadable') {{ throw 'Cannot find path because it does not exist.' }}
        return [pscustomobject]@{{ UEFISecureBootEnabled = [int]'{secure_boot}' }}
    }}
    if ($Path -like '*CI\\Config*') {{ return [pscustomobject]@{{ VulnerableDriverBlocklistEnable = 1 }} }}
    throw "unexpected read of $Path"
}}
function Get-CimInstance {{ [pscustomobject]@{{ SecurityServicesRunning = @(0) }} }}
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
def test_reboot_alone_does_not_reboot(tmp_path):
    proc, calls = _run(tmp_path, "-Reboot")
    assert _writes(calls) == [] and "Restart-Computer" not in " ".join(calls)


@pytest.mark.skipif(not shutil.which("pwsh"), reason="pwsh is not installed")
def test_on_together_with_off_is_an_error_and_writes_nothing(tmp_path):
    proc, calls = _run(tmp_path, "-On -Off")
    assert proc.returncode == 1 and calls == []


@pytest.mark.skipif(not shutil.which("pwsh"), reason="pwsh is not installed")
@pytest.mark.parametrize("state", ["1", "unreadable"])
def test_on_refuses_while_secure_boot_is_on_or_unread_and_writes_nothing(tmp_path, state):
    proc, calls = _run(tmp_path, "-On -Reboot", secure_boot=state)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert calls == []
    assert "make workbench-prep" in proc.stdout + proc.stderr or state == "unreadable"
    if state == "unreadable":
        assert "Cannot find path" in proc.stdout + proc.stderr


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
def test_on_stops_at_the_first_failure(tmp_path):
    proc, calls = _run(tmp_path, "-On -Reboot", bcdedit_fail_on="/debug on")
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert calls == ["bcdedit /set testsigning on", "bcdedit /debug on"]


@pytest.mark.skipif(not shutil.which("pwsh"), reason="pwsh is not installed")
def test_off_undoes_the_changes_even_with_secure_boot_on(tmp_path):
    proc, calls = _run(tmp_path, "-Off", secure_boot="1")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert calls[:2] == ["bcdedit /set testsigning off", "bcdedit /debug off"]
    assert any(c.startswith("Set-ItemProperty") and "VulnerableDriverBlocklistEnable" in c and "1" in c.split()
               for c in calls)
    assert "reboot is needed" in proc.stdout
