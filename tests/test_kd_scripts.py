"""The probe that measures, on the box, whether local kernel debugging works there.

`scripts/probe-local-kd.ps1` writes `C:\\tools\\kd\\probe.json`; nothing else in the project may guess its verdict.
Off Windows only the script's shape can be tested: what it reads, in which order it decides, what it never does,
and that it reaches the VM. What it measures is measured on the box.
"""

import glob
import os
import re
import shutil
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAME = "probe-local-kd.ps1"
REGISTRY_ARCH = r"HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment"


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def _script():
    return read("scripts", NAME)


def _code(text=None):
    """The script without comment lines, so a comment cannot satisfy a check."""
    return "\n".join(line for line in (text or _script()).splitlines() if not line.strip().startswith("#"))


def test_the_probe_changes_nothing():
    """None of these is **run**. The refusal names `bcdedit /debug on` as the operator's step,
    so that one is checked where it belongs - in test_the_probe_only_enumerates_bcdedit, which
    reads what is invoked instead of what the text contains."""
    code = _code()
    for forbidden in ("bcdedit /set", "Set-ItemProperty", "New-ItemProperty", "Remove-ItemProperty",
                      "sc.exe create", "New-Service", "Set-Service", "Start-Service", "reg add", "reg.exe add",
                      "Set-NetFirewall", "Set-MpPreference", "Restart-Computer", "shutdown"):
        assert forbidden not in code, forbidden
    for line in code.splitlines():
        if "bcdedit /debug" not in line:
            continue
        before = line[:line.index("bcdedit /debug")]
        assert before.count("'") % 2 == 1 or before.count('"') % 2 == 1, f"not inside a sentence: {line}"


def test_the_probe_only_enumerates_bcdedit():
    """Every `bcdedit` the script **runs** is an enumeration.

    The refusal now names `bcdedit /debug on` as the step the operator takes, so the check
    reads what is invoked rather than what the text contains - the same correction the
    firmware/TPM test needed: prose that names a command is not a call to it.
    """
    code = _code()
    invoked = re.findall(r"(?:^|[&|;(\s])(?:&\s*)?(bcdedit[^\"\'\n]*)", code)
    runs = [one for one in invoked if not _inside_a_string(code, one)]
    assert runs, "the raw bcdedit output belongs in the marker"
    for one in runs:
        assert one.lower().startswith("bcdedit /enum"), one


def _inside_a_string(code, fragment):
    """Whether every occurrence of `fragment` in `code` sits inside a quoted string."""
    for line in code.splitlines():
        if fragment not in line:
            continue
        before = line[:line.index(fragment)]
        if before.count('"') % 2 == 0 and before.count("'") % 2 == 0:
            return False
    return True


def test_the_probe_does_not_call_or_duplicate_the_posture_script():
    text = _script()
    # The two steps, named, and the script and target that take them now that both exist
    # (plan C1; tests/test_named_things_exist.py holds that they do). Named, never called.
    assert "firmware settings" in text and "bcdedit /debug on" in text
    assert "set-workbench-mode.ps1" in _code(text) and "make workbench-prep" in _code(text)
    assert "not written yet" not in text
    for line in _code(text).splitlines():
        if "set-workbench-mode" in line:
            assert not re.match(r"\s*(&|\.\s|Invoke-|Start-Process|powershell)", line), line
    for line in text.splitlines():
        if "bcdedit /debug on" in line and not line.strip().startswith("#"):
            # named inside the sentence of the verdict, never a command
            assert not re.match(r"\s*(&|\.\s|Invoke-|Start-Process|powershell)", line), line
            assert "reason" in line.lower() or '"' in line or "'" in line, line


def test_the_probe_satisfies_the_house_rules():
    script = _script()
    head = script[:script.index("param(")]
    # header comment: purpose, source and licence; every line of it is a comment
    assert head.startswith("# probe-local-kd.ps1")
    assert all(line.startswith("#") or not line.strip() for line in head.splitlines())
    assert re.search(r"(?im)^#\s*Source", head) and re.search(r"(?im)^#.*licen[cs]e", head)
    assert re.search(r"(?im)^#\s*Run as Administrator", head)
    # a param block with -Force
    params = re.search(r"^param\s*\((.*?)^\)", script, re.S | re.M | re.I)
    assert params, "no param( block"
    assert re.search(r"\[switch\]\s*\$Force\b", params.group(1))
    assert re.search(r"^\$ErrorActionPreference\s*=\s*\"(Stop|Continue)\"", script, re.M)
    # exit codes documented in the header, and every exit in the code is one of them
    documented = re.search(r"(?is)exit codes?:(.*?)(?:\n#\s*\n|\n[^#])", head)
    assert documented, "the exit codes are not documented"
    codes = set(re.findall(r"^#\s+(\d+)\b", documented.group(1), re.M))
    assert "0" in codes, codes
    # Every exit the code takes is documented - and this script takes only 0, because it runs
    # as a provisioner on every boot (see test_the_probe_is_provisioned_without_failing_the_provision).
    used = set(re.findall(r"\bexit\s+(\d+)", _code(script)))
    assert used and used <= codes, (used, codes)


def test_the_probe_reads_the_architecture_from_the_registry():
    script = _script()
    assert re.search(REGISTRY_ARCH, script, re.I)
    assert "PROCESSOR_ARCHITEW6432" in script
    assert re.search(r"\$isArm64\s*=\s*\(\$osArch\s+-eq\s+\"ARM64\"\)", script)
    assert not re.search(r'\$env:PROCESSOR_ARCHITECTURE\s+-eq\s+"ARM64"', script, re.I)


def test_the_probe_decides_in_this_order():
    text = _script()
    order = [text.index(k) for k in ("IsInRole", "Debuggers", "UEFISecureBootEnabled", "KernelDebugger", "-kl")]
    assert order == sorted(order)
    assert len(set(order)) == 5


def test_the_probe_ends_at_the_first_negative_with_the_right_verdict():
    code = _code()
    # one marker writer (Finish), called once per verdict, in the order of the checks
    calls = [(m.start(), m.group(1)) for m in re.finditer(r"Finish\s+['\"](\w+)['\"]", code)]
    verdicts = [v for _, v in calls]
    assert set(verdicts) == {"works", "refused", "unavailable", "error"}
    assert verdicts[0] == "error", "the elevation check is the first"
    assert verdicts.index("unavailable") < verdicts.index("refused") < verdicts.index("works")
    # the elevation check, then the debugger directory, then Secure Boot, then the kernel's own answer, then kd
    assert (code.index("IsInRole") < code.index("Finish 'unavailable'") < code.index("UEFISecureBootEnabled")
            < code.index("Finish 'refused'") < code.index("NtQuerySystemInformation") < code.index("-kl")
            < code.index("Finish 'works'"))


def test_the_probe_judges_the_debugger_state_from_the_kernel_not_from_words():
    code = _code()
    assert "ntdll.dll" in code and "NtQuerySystemInformation" in code
    assert re.search(r"\b35\b", code), "SystemKernelDebuggerInformation is class 35"
    assert "Add-Type" in code
    # the box answers in German: bcdedit output is evidence for the reader, never input of a decision
    assert "bcdedit" in code
    for line in code.splitlines():
        if re.search(r"bcdedit", line, re.I):
            assert not re.search(r"-match|-like|-contains|Select-String|findstr|-eq\s*['\"]", line, re.I), line
    assert not re.search(r"\$bcd\w*\s+-(match|like|contains|eq)\b", code, re.I)
    assert not re.search(r"\$\w*bcd\w*\s*\|\s*(Select-String|Where-Object)", code, re.I)


def test_the_probe_never_parses_bcdedit_words():
    text = _script()
    assert "bcdedit" in text and not re.search(r'bcdedit[^\n]*-match', text)
    assert not re.search(r"\bsysteminfo(\.exe)?\b", _code(), re.I)


def test_the_probe_runs_one_read_command_with_a_timeout_and_a_cap():
    code = _code()
    assert code.count("-kl") == 1
    assert '-c "!drvobj Null 1;q"' in code
    assert re.search(r"\$KdTimeoutMs\s*=\s*60000\b", code) and "WaitForExit($KdTimeoutMs)" in code
    assert re.search(r"\b8192\b|8\s*\*\s*1024", code)
    assert "Kill()" in code
    # never through a shell
    assert not re.search(r"\bInvoke-Expression\b|\biex\b|cmd(\.exe)?\s+/c", code, re.I)


def test_the_probe_names_its_verdicts_and_its_fields():
    script = _script()
    for field in ("at", "build", "arch", "kd", "secure_boot", "debug", "elevated", "verdict", "reason", "command",
                  "output"):
        assert re.search(r"(?m)^\s*%s\s*=" % field, _code(script)), field
    for verdict in ("works", "refused", "unavailable", "error"):
        assert "'%s'" % verdict in script, verdict
    assert "probe.json" in script and r"C:\tools\kd" in script


def test_the_probe_names_the_expected_kd_for_the_os_architecture():
    script = _script()
    assert r"C:\Program Files (x86)\Windows Kits\10\Debuggers" in script
    assert "kd.exe" in script and "install-debuggers.ps1" in script
    assert re.search(r"\$isArm64", script) and "arm64" in script and "x64" in script


def test_the_probe_refuses_with_secure_boot_on_and_says_which_script_and_target():
    script = _script()
    assert "firmware settings" in script and "bcdedit /debug on" in script
    # a value that is absent is not a measurement of "off"
    assert re.search(r"secure_boot\s*=\s*\$secureBoot", script)
    assert "$null" in script


def test_the_probe_writes_its_marker_atomically_and_only_with_force_over_an_old_one():
    code = _code()
    assert "probe.json" in code
    assert re.search(r"New-Item\s+-ItemType\s+Directory", code) and "-Force" in code
    assert re.search(r"Move-Item\s+-LiteralPath\s+\$tmp\b[^\n]*-Force", code) or "[IO.File]::Replace" in code
    assert "$tmp" in code and "Split-Path" in code, "the temporary file lies next to the marker"
    assert re.search(r"^\s*if\s*\(.*Test-Path[^\n]*\$Marker[^\n]*-not\s+\$Force\b.*\)\s*\{", code, re.M)
    assert "UTF8Encoding" in code and "$false" in code, "no byte order mark: Python reads it with plain utf-8"
    assert re.search(r"ConvertTo-Json\s+-Depth", code)


def test_the_probe_reaches_the_vm():
    # the scripts directory goes up whole; the three provisioner paths name the probe once each, last, after the
    # webui, so that a guided setup measures the box it has just finished
    for where, marker in (("Vagrantfile", "scripts/" + NAME), ("Vagrantfile.utm", "scripts/" + NAME),
                          ("scripts/setup-macos-utm.sh", '"%s"' % NAME)):
        text = read(*where.split("/"))
        assert text.count(marker) == 1, where
        webui = "scripts/install-webui.ps1" if where.startswith("Vagrantfile") else '"install-webui.ps1"'
        assert text.index(webui) < text.index(marker), where
    utm = read("scripts", "deploy-utm.py")
    assert 'os.path.join(REPO, "scripts", "%s")' % NAME in utm


def test_the_probe_is_provisioned_without_failing_the_provision():
    """It runs on every boot, so no path of it may exit non-zero.

    The first version of this test only checked that `privileged: true` and `-Force` were in
    the block, and the script exited 1 when the marker could not be written - which would
    have failed `vagrant up` for good on such a box.
    """
    for name in ("Vagrantfile", "Vagrantfile.utm"):
        text = read(name)
        start = text.index('path: "scripts/%s"' % NAME)
        block = text[text.rindex("config.vm.provision", 0, start):start + 200]
        assert "privileged: true" in block, name
        assert '"-Force"' in block, name
    code = _code()
    assert not re.search(r"\bexit\s+[1-9]", code), "a provisioner that runs always may not fail"
    assert re.search(r"\bexit\s+0", code)


@pytest.mark.skipif(not (shutil.which("pwsh") or os.path.exists("/opt/homebrew/bin/pwsh")), reason="pwsh not installed")
def test_the_probe_parses():
    pwsh = shutil.which("pwsh") or "/opt/homebrew/bin/pwsh"
    path = os.path.join(ROOT, "scripts", NAME)
    cmd = ("$e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile("
           f"'{path}', [ref]$null, [ref]$e); if ($e) {{ $e | ForEach-Object {{ $_.Message }}; exit 1 }}")
    proc = subprocess.run([pwsh, "-NoProfile", "-Command", cmd], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr


# --- install-debuggers.ps1 ----------------------------------------------------------------
#
# The Debugging Tools for Windows out of the Windows SDK. `kd -kl` does not run under WOW64,
# so on arm64 the native arm64 build is the one that counts - the single exception to TDC's
# "x64 under emulation" rule, and the reason this script reads the architecture like the
# others do.

INSTALLER = "install-debuggers.ps1"


def _installer():
    return read("scripts", INSTALLER)


def test_the_installer_installs_only_the_debuggers_feature():
    text = _installer()
    assert "winsdksetup.exe" in text
    assert "OptionId.WindowsDesktopDebuggers" in text
    assert "/quiet" in text and "/norestart" in text
    # nothing else of the SDK, and no Visual Studio
    for forbidden in ("OptionId.DesktopCPPx64", "OptionId.WindowsSoftwareLogoToolkit", "vs_buildtools",
                      "Install-WindowsFeature"):
        assert forbidden not in text, forbidden


def test_the_installer_names_the_native_debugger_of_the_architecture():
    text = _installer()
    assert re.search(REGISTRY_ARCH, text, re.I)
    assert "PROCESSOR_ARCHITEW6432" in text
    assert re.search(r"\$isArm64\s*=\s*\(\$osArch\s+-eq\s+\"ARM64\"\)", text)
    assert not re.search(r'\$env:PROCESSOR_ARCHITECTURE\s+-eq\s+"ARM64"', text, re.I)
    assert "arm64" in text and "x64" in text and "kd.exe" in text
    assert r"Windows Kits\10\Debuggers" in text


def test_the_installer_follows_the_house_rules():
    text = _installer()
    params = re.search(r"^param\s*\((.*?)^\)", text, re.S | re.M | re.I)
    assert params and re.search(r"\[switch\]\s*\$Force\b", params.group(1))
    assert "tdc-release.txt" in text and "Set-Content" in text
    assert re.search(r"(?m)^\s*\}?\s*(?:if|elseif)\s*\(.*-not\s+\$Force\b.*\)\s*\{", text)
    # an optional tool that cannot be downloaded does not fail a provision, unless -Force
    assert "exit 0" in text and re.search(r"if\s*\(\s*\$Force\s*\)\s*\{\s*exit 1", text)


def test_the_installer_changes_no_posture():
    """It may *name* what else local kernel debugging needs; it may not set any of it.

    Naming it is the point - the script tells the reader that Secure Boot and
    `bcdedit /debug on` are still missing - so the check is on what the code runs, not on
    what the prose mentions.
    """
    code = _code(_installer())
    for forbidden in ("bcdedit /set", "dbgsettings", "Restart-Computer", "testsigning", "Set-ItemProperty"):
        assert forbidden not in code, forbidden
    for line in code.splitlines():
        assert not re.match(r"\s*(&\s*)?bcdedit\b", line), line
        assert not re.search(r"Start-Process[^\n]*bcdedit", line), line


def test_the_installer_reaches_the_vm():
    name = INSTALLER
    assert os.path.join(ROOT, "scripts", name) in glob.glob(os.path.join(ROOT, "scripts", "install-*.ps1"))
    for where, marker in (("Vagrantfile", "scripts/" + name), ("Vagrantfile.utm", "scripts/" + name),
                          ("scripts/setup-macos-utm.sh", '"%s"' % name)):
        text = read(*where.split("/"))
        assert text.count(marker) == 1, where
        webui = "scripts/install-webui.ps1" if where.startswith("Vagrantfile") else '"install-webui.ps1"'
        assert text.index(marker) < text.index(webui), where


def test_the_installer_checks_the_download_before_it_runs_it_elevated():
    """It came over a redirect and runs elevated; Microsoft signs it, so that is checked.

    And the temporary path is unique: as a provisioner this runs as SYSTEM, where $env:TEMP is
    C:\\Windows\\Temp - a directory a detonated sample can write, so a fixed name there is
    somebody else's file by the time it is run.
    """
    code = _code(_installer())
    assert "Get-AuthenticodeSignature" in code
    assert 'O=Microsoft Corporation' in code
    check = code.index("Get-AuthenticodeSignature")
    assert check < code.index("Start-Process"), "checked before it is run"
    assert "NewGuid" in code, "the download goes to a path of its own"
    assert 'Join-Path $env:TEMP "winsdksetup.exe"' not in code


def test_the_probe_and_the_web_ui_spell_the_build_the_same_way():
    """Both read the truth; in two spellings the honest comparison lies.

    The marker's build is compared against the running kernel's, and a "10.0." in front of
    one of them made every marker read as measured on another build - so the UI said
    `unprobed` on a box it had measured a second earlier. Measured on the real box.
    """
    probe = _code()
    assert re.search(r'\$build\s*=\s*"\$\(\$version\.CurrentBuildNumber\)\.\$\(\$version\.UBR\)"', probe)
    assert '"10.0.$(' not in probe
    app = read("webui", "app.py")
    server = re.search(r'return f"\{build\}\.\{revision\}"', app)
    assert server, "the web UI builds it from CurrentBuildNumber and UBR"
    for value in ("CurrentBuildNumber", "UBR"):
        assert value in probe and value in app, value
