"""Sysmon's ProcessCreate exclusion for the web UI's own log and service queries (scripts/install-sysmon.ps1)."""

import ast
import os
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET

import pytest

from conftest import ROOT

TOOLS = ("wevtutil", "sc", "tasklist")
WEB_UI_PARENT = "C:\\Python312\\python.exe"
WEB_UI_COMMAND_LINE = '"C:\\Python312\\python.exe" app.py '
NAME = "TDC web UI queries"


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def _function(script, name):
    at = script.index("function %s" % name)
    return script[at:script.index("\n}\n", at) + 3]


def _exclude_function():
    return _function(_read("scripts", "install-sysmon.ps1"), "Set-ProcessCreateExcludes")


def _prefixes():
    found = re.findall(r"@\{ Image = '([^']*)'; Prefix = '([^']*)' \}", _exclude_function())
    assert found, "Set-ProcessCreateExcludes lists no image/prefix pairs"
    return found


def _tool_commands():
    """Every list literal in app.py that starts with wevtutil, sc or tasklist: the direct `_run_cmd([...])` calls and
    the argument lists built first (`args = ["wevtutil", "qe", ...]`)."""
    commands = []
    for node in ast.walk(ast.parse(_read("webui", "app.py"))):
        if not (isinstance(node, ast.List) and node.elts and isinstance(node.elts[0], ast.Constant)):
            continue
        if node.elts[0].value not in TOOLS:
            continue
        assert len(node.elts) > 1 and isinstance(node.elts[1], ast.Constant) and isinstance(node.elts[1].value, str), \
            "app.py line %d runs %s without a literal sub-command" % (node.lineno, node.elts[0].value)
        commands.append((node.lineno, node.elts[0].value, node.elts[1].value))
    return commands


def test_every_command_the_web_ui_runs_by_name_is_excluded():
    prefixes = _prefixes()
    commands = _tool_commands()
    assert {tool for _, tool, _ in commands} == set(TOOLS)
    for lineno, tool, sub in commands:
        line = "%s %s " % (tool, sub)
        # Sysmon's `begin with` ignores case; app.py has both `tasklist /FI` and `tasklist /fi`
        matching = [image for image, prefix in prefixes if line.lower().startswith(prefix.lower())]
        assert matching, "app.py line %d runs `%s...`, which no exclusion covers" % (lineno, line)
        assert all(image == "C:\\Windows\\System32\\%s.exe" % tool for image in matching), (lineno, matching)


def test_the_exclude_never_hides_log_clearing_or_service_changes():
    body = _exclude_function()
    for _, prefix in _prefixes():
        assert prefix.endswith(" "), prefix
        for forbidden in ("wevtutil cl", "wevtutil clear-log", "sc stop", "sc delete", "sc config", "sc create"):
            assert not prefix.lower().startswith(forbidden), prefix
    assert "powershell" not in body.lower()
    assert "'%s'" % WEB_UI_PARENT in body and "'%s'" % WEB_UI_COMMAND_LINE in body
    for element in ("'ParentImage'", "'ParentCommandLine'", "'Image'", "'CommandLine'"):
        assert element in body, element


def _pwsh():
    pwsh = shutil.which("pwsh") or ("/opt/homebrew/bin/pwsh" if os.path.exists("/opt/homebrew/bin/pwsh") else None)
    if not pwsh:
        pytest.skip("pwsh not installed")
    return pwsh


UPSTREAM = """<Sysmon schemaversion="4.50">
  <EventFiltering>
    <RuleGroup name="" groupRelation="or">
      <ProcessCreate onmatch="exclude">
        <CommandLine condition="is">C:\\Windows\\system32\\wermgr.exe -upload</CommandLine>
      </ProcessCreate>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <NetworkConnect onmatch="include">
        <Image condition="image">curl.exe</Image>
      </NetworkConnect>
    </RuleGroup>
  </EventFiltering>
</Sysmon>
"""

MINIMAL = """<Sysmon schemaversion="4.90">
  <EventFiltering>
    <ProcessCreate onmatch="exclude" />
    <FileCreateTime onmatch="exclude" />
  </EventFiltering>
</Sysmon>
"""

INCLUDE_ONLY = """<Sysmon schemaversion="4.90">
  <EventFiltering>
    <RuleGroup name="" groupRelation="or">
      <ProcessCreate onmatch="include">
        <Image condition="end with">\\mshta.exe</Image>
      </ProcessCreate>
    </RuleGroup>
  </EventFiltering>
</Sysmon>
"""


def _apply_twice(tmp_path, name, config):
    path = tmp_path / name
    path.write_text(config, encoding="utf-8")
    runner = tmp_path / ("run-%s.ps1" % name)
    runner.write_text("$ErrorActionPreference = 'Stop'\nSet-StrictMode -Version Latest\n" + _exclude_function()
                      + "\nSet-ProcessCreateExcludes -Path '%s'\nSet-ProcessCreateExcludes -Path '%s'\n" % (path, path),
                      encoding="utf-8")
    proc = subprocess.run([_pwsh(), "-NoProfile", "-File", str(runner)], capture_output=True, text=True, timeout=120)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0 and "[!]" not in out and out.count("[+]") == 2, out
    assert proc.stdout.split().count("True") == 2, out
    return ET.parse(str(path)).getroot()


def test_a_config_it_cannot_rewrite_is_reported_as_failure(tmp_path):
    path = tmp_path / "broken.xml"
    path.write_text("<Sysmon><EventFiltering>", encoding="utf-8")
    runner = tmp_path / "run-broken.ps1"
    runner.write_text("Set-StrictMode -Version Latest\n" + _exclude_function()
                      + "\n$ok = Set-ProcessCreateExcludes -Path '%s'\nWrite-Output \"RESULT=$ok\"\n" % path,
                      encoding="utf-8")
    proc = subprocess.run([_pwsh(), "-NoProfile", "-File", str(runner)], capture_output=True, text=True, timeout=120)
    out = proc.stdout + proc.stderr
    assert "RESULT=False" in out and "[!]" in out, out


def test_config_only_fails_when_the_exclusion_or_sysmon_c_fails_and_shows_why():
    script = _read("scripts", "install-sysmon.ps1")
    branch = script[script.index("if ($ConfigOnly -or "):script.index("# Create directory")]
    assert "$excludesOk = Set-ProcessCreateExcludes -Path $configPath" in branch
    assert "if ($ConfigOnly -and -not $excludesOk) { $configExit = 1 }" in branch
    assert branch.index("$configExit = $LASTEXITCODE") < branch.index("if ($ConfigOnly -and -not $excludesOk)") \
        < branch.index("if ($ConfigOnly -and $configExit -ne 0) { exit 1 }")
    # a config sysmon -c rejects says why: its stderr is shown, not discarded
    apply = next(l for l in branch.splitlines() if "& $configExe -c $configPath" in l)
    assert "2>$null" not in apply and "2>&1" in apply


@pytest.mark.parametrize("name, config", [("upstream.xml", UPSTREAM), ("minimal.xml", MINIMAL),
                                          ("include-only.xml", INCLUDE_ONLY)])
def test_the_rules_land_in_the_one_process_create_exclude_and_need_all_four_conditions(tmp_path, name, config):
    """Sysmon loads one exclude filter per event type, so the rules join the config's own one (a second
    ProcessCreate exclude would be ignored); a config without one gets one. Run twice, the rules are there once."""
    root = _apply_twice(tmp_path, name, config)
    excludes = root.findall(".//ProcessCreate[@onmatch='exclude']")
    assert len(excludes) == 1
    rules = excludes[0].findall("Rule")
    assert len(rules) == len(_prefixes())
    if name == "upstream.xml":
        assert excludes[0].find("CommandLine").text == "C:\\Windows\\system32\\wermgr.exe -upload"
    if name == "include-only.xml":
        assert len(root.findall(".//ProcessCreate[@onmatch='include']/Image")) == 1
    got = set()
    for rule in rules:
        assert rule.get("name") == NAME and rule.get("groupRelation") == "and"
        fields = {child.tag: (child.get("condition"), child.text) for child in rule}
        assert len(fields) == len(list(rule)) == 4, fields
        assert fields["ParentImage"] == ("is", WEB_UI_PARENT)
        assert fields["ParentCommandLine"] == ("is", WEB_UI_COMMAND_LINE)
        assert fields["Image"][0] == "is" and fields["CommandLine"][0] == "begin with"
        got.add((fields["Image"][1], fields["CommandLine"][1]))
    assert got == set(_prefixes())


def test_both_install_paths_and_config_only_add_the_exclusion():
    script = _read("scripts", "install-sysmon.ps1")
    assert re.search(r"(?m)^\s*\[switch\]\$ConfigOnly", script)
    calls = [m.start() for m in re.finditer(r"Set-ProcessCreateExcludes -Path \$configPath", script)]
    assert len(calls) == 2
    assert script.index("-c $configPath") > calls[0] and script.rindex("-i $configPath") > calls[-1]
    # -ConfigOnly takes the config-refresh branch, never the install, and leaves the log size alone
    assert "if ($ConfigOnly -or " in script
    assert "if (-not $ConfigOnly) { Set-SysmonLogSize }" in script


def test_the_install_script_parses():
    path = os.path.join(ROOT, "scripts", "install-sysmon.ps1")
    cmd = ("$e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile("
           "'%s', [ref]$null, [ref]$e); if ($e) { $e | ForEach-Object { $_.Message }; exit 1 }" % path)
    proc = subprocess.run([_pwsh(), "-NoProfile", "-Command", cmd], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_sysmon_config_target_exists_in_both_front_ends():
    make = _read("Makefile")
    assert re.search(r"(?m)^\.PHONY: sysmon-config$", make)
    recipe = make[make.index("\nsysmon-config:"):]
    recipe = recipe[:recipe.index("\n\n")]
    assert "--action sysmon-config" in recipe
    assert "install-sysmon.ps1" in recipe and "-ConfigOnly" in recipe
    assert re.search(r'@echo "    make sysmon-config +\S', make)

    ps1 = _read("make.ps1")
    start = ps1.index("[ValidateSet(")
    assert "'sysmon-config'" in ps1[start:ps1.index(")]", start)]
    case = re.search(r"(?ms)^    'sysmon-config' \{\n(.*?)^    \}\n", ps1)
    assert case, "make.ps1 has no 'sysmon-config' case"
    assert "install-sysmon.ps1" in case.group(1) and "-ConfigOnly" in case.group(1)
    assert re.search(r'Write-Host "    \.\\make\.ps1 sysmon-config +\S', ps1)

    utm = _read("scripts", "deploy-utm.py")
    assert '"sysmon-config"' in utm and '"-ConfigOnly"' in utm


def test_the_vagrant_recipe_hands_powershell_the_exit_code():
    """The command sits in a "..." string /bin/sh expands: an unescaped $LASTEXITCODE reaches PowerShell as a bare
    `exit`, and a failed -ConfigOnly would end the target with success."""
    proc = subprocess.run(["make", "-n", "sysmon-config", "DEPLOY_MODE=vagrant"], cwd=ROOT, capture_output=True,
                          text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    line = next(l for l in proc.stdout.splitlines() if "-ConfigOnly" in l)
    winrm_cmd = re.search(r'vagrant winrm -c (".*?[^\\]")', line).group(1)
    as_sh_passes_it = subprocess.run(["sh", "-c", "printf '%s' " + winrm_cmd], capture_output=True, text=True).stdout
    assert as_sh_passes_it.endswith("-ConfigOnly; exit $LASTEXITCODE"), as_sh_passes_it


class _Result:
    def __init__(self, status_code, out=b"", err=b""):
        self.status_code, self.std_out, self.std_err = status_code, out, err


def _deploy_utm(monkeypatch, script_status):
    """scripts/deploy-utm.py as a module, with a stand-in for pywinrm whose run of the installer ends with
    `script_status`; every other command succeeds. Returns the module and the list of commands it ran."""
    import importlib.util
    import sys
    import types
    ran = []

    class _Session:
        def __init__(self, *args, **kwargs):
            pass

        def run_ps(self, ps):
            ran.append(ps)
            if "-ConfigOnly" in ps:
                return _Result(script_status, b"[!] sysmon -c failed (exit 1)" if script_status else b"[+] ok")
            return _Result(0, b"0")

    monkeypatch.setitem(sys.modules, "winrm", types.SimpleNamespace(Session=_Session))
    spec = importlib.util.spec_from_file_location("deploy_utm_under_test", os.path.join(ROOT, "scripts", "deploy-utm.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "serve", lambda: None)
    monkeypatch.setattr(module, "stop", lambda httpd: None)
    monkeypatch.setattr(sys, "argv", ["deploy-utm.py", "--action", "sysmon-config"])
    return module, ran


def test_the_utm_sysmon_config_action_fails_when_the_script_fails(monkeypatch, capsys):
    module, ran = _deploy_utm(monkeypatch, 1)
    with pytest.raises(SystemExit) as exc:
        module.main()
    assert exc.value.code not in (0, None)
    run = [ps for ps in ran if "-ConfigOnly" in ps]
    assert len(run) == 1 and "install-sysmon.ps1" in run[0] and run[0].rstrip().endswith("exit $LASTEXITCODE")
    assert not any("prebuilt" in ps for ps in ran)
    assert "[+] Done." not in capsys.readouterr().out


def test_the_utm_sysmon_config_action_succeeds_when_the_script_does(monkeypatch, capsys):
    module, _ = _deploy_utm(monkeypatch, 0)
    module.main()
    assert "[+] Done." in capsys.readouterr().out
