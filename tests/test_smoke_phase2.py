"""The host-side parts of the Phase 2 smoke test (scripts/smoke-phase2.py) that need no VM.

The script itself is run against the VM by hand (docs/troubleshooting.md, "How to run the Phase 2 smoke test"). What is
held here is what decides a PASS: the comparison of the guest's state before and after, the lease, the outages of the
monitor, the checks of a report, the parsing of what PowerShell 5.1 prints, and that the guest scripts are what the
brief asks for - the dead man's switch registers SYSTEM by SID and only ever puts an adapter back on DHCP that a
session left static with DNS 127.0.0.1. The probe is held to being harmless and is built for windows/arm64 when Go is
on this machine.
"""

import importlib.util
import json
import os
import re
import shutil
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "smoke-phase2.py")
PROBE = os.path.join(ROOT, "scripts", "smoke", "phase2-probe", "main.go")


def _load():
    spec = importlib.util.spec_from_file_location("smoke_phase2", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


smoke = _load()

NOW = 1795000000


def _raw(**over):
    raw = {"errors": [], "now": NOW, "index": 7,
           "route": {"index": 7, "alias": "Ethernet", "next_hop": "192.168.64.1", "metric": 25, "routes": 1},
           "dhcp": True,
           "addresses": {"address": "192.168.64.4", "prefix": 24, "skip_as_source": False, "origin": "Dhcp"},
           "dns": "192.168.64.1", "dns_static": [],
           "wmi": {"dhcp_enabled": True, "lease_obtained": NOW - 600, "lease_expires": NOW + 3000,
                   "dhcp_server": "192.168.64.1", "ip": ["192.168.64.4", "fe80::1"], "dns": "192.168.64.1"},
           "profile": "Private", "fake": None, "rules": None, "cas": None,
           "notes": {"exists": True, "files": None, "adapter_note": None}, "deadman": None, "webui_pids": 4242}
    raw.update(over)
    return raw


def _state(**over):
    return smoke.normalize_state(_raw(**over))


# --- PowerShell's JSON -------------------------------------------------------------------------------------------

def test_the_last_json_line_is_the_answer_whatever_comes_before_it():
    text = "\ufeffWARNUNG: irgendwas\r\n{\"broken\": \r\n" + json.dumps(_raw()) + "\r\n"
    assert smoke.parse_ps_json(text)["index"] == 7
    assert smoke.parse_ps_json(("\ufeff" + json.dumps({"a": 1})).encode("utf-8")) == {"a": 1}
    with pytest.raises(ValueError):
        smoke.parse_ps_json("Zugriff verweigert\r\n")
    with pytest.raises(ValueError):
        smoke.parse_ps_json("[1, 2]")


def test_one_element_and_null_are_lists_as_powershell_5_1_gives_them():
    state = _state()
    assert state["addresses"] == [{"address": "192.168.64.4", "prefix": 24, "skip_as_source": False,
                                   "origin": "Dhcp"}]
    assert state["dns"] == ["192.168.64.1"] and state["wmi"]["dns"] == ["192.168.64.1"]
    assert state["fake"] == [] and state["rules"] == [] and state["cas"] == []
    assert state["notes"]["files"] == [] and state["webui_pids"] == [4242]
    assert smoke.as_list(None) == [] and smoke.as_list({"a": 1}) == [{"a": 1}] and smoke.as_list([1]) == [1]


def test_the_own_address_comes_first_and_fake_and_link_local_ones_are_not_the_adapters():
    state = _state(addresses=[{"address": "198.18.0.5", "prefix": 32, "skip_as_source": True, "origin": "Manual"},
                              {"address": "169.254.3.4", "prefix": 16, "skip_as_source": False, "origin": "Link"},
                              {"address": "192.168.64.4", "prefix": 24, "skip_as_source": False, "origin": "Dhcp"}])
    assert state["addresses"][0]["address"] in ("169.254.3.4", "192.168.64.4")
    assert smoke.own_addresses(state) == [("192.168.64.4", 24)]


# --- before and after ---------------------------------------------------------------------------------------------

def _failed(checks):
    return [name for name, ok, _ in checks if not ok]


def test_an_unchanged_guest_passes_every_check():
    before = _state()
    after = _state(now=NOW + 300, wmi=dict(_raw()["wmi"], lease_obtained=NOW + 200, lease_expires=NOW + 3800))
    checks = smoke.compare_states(before, after, "AFTER")
    assert _failed(checks) == []
    assert len(checks) == 11 and all(name.startswith("AFTER: ") for name, _, _ in checks)


@pytest.mark.parametrize("over, failing", [
    ({"dhcp": False}, ["DHCP state", "lease"]),
    ({"dns": ["127.0.0.1"]}, ["DNS servers"]),
    ({"dns_static": ["127.0.0.1"]}, ["configured (static) DNS"]),
    ({"addresses": [{"address": "192.168.64.9", "prefix": 24, "skip_as_source": False, "origin": "Dhcp"}]},
     ["addresses", "lease"]),
    ({"fake": {"address": "198.18.0.2", "index": 7, "skip_as_source": True}}, ["198.18"]),
    ({"rules": {"name": "TDC-NET-ISOLATE", "enabled": "True", "action": "Block", "direction": "Outbound"}},
     ["firewall rule"]),
    ({"cas": {"subject": "CN=\"TDC fake internet, session CA 1a2b3c4d\", O=Detonation Chamber",
              "thumbprint": "AB" * 20}}, ["session CA"]),
    ({"index": 9, "route": {"index": 9, "next_hop": "10.0.0.1"}}, ["adapter is the one", "gateway"]),
    ({"errors": ["wmi: Ungueltige Klasse"]}, ["without errors"]),
])
def test_each_difference_fails_its_own_check(over, failing):
    checks = smoke.compare_states(_state(), _state(**over), "AFTER")
    failed = _failed(checks)
    assert failed, over
    for part in failing:
        assert any(part in name for name in failed), (part, failed)
    assert len(failed) == len(failing), failed


def test_the_lease_must_be_valid_after_a_dhcp_adapter():
    before = _state()
    ok, value = smoke.lease_check(before, _state(now=NOW + 10))
    assert ok and "s left" in value
    expired = _state(now=NOW + 4000)
    ok, value = smoke.lease_check(before, expired)
    assert not ok and "expired" in value
    no_lease = _state(wmi=dict(_raw()["wmi"], lease_expires=None, lease_obtained=None))
    ok, value = smoke.lease_check(before, no_lease)
    assert not ok and "no lease expiry" in value and "no lease obtained" in value
    apipa = _state(addresses=[{"address": "169.254.69.4", "prefix": 16, "skip_as_source": False, "origin": "Link"}],
                   wmi=dict(_raw()["wmi"], ip=["169.254.69.4"]))
    ok, value = smoke.lease_check(before, apipa)
    assert not ok and "169.254" in value and "own address" in value
    backwards = _state(wmi=dict(_raw()["wmi"], lease_obtained=NOW + 3000, lease_expires=NOW + 3000))
    assert not smoke.lease_check(before, backwards)[0]
    off = _state(dhcp=False, wmi=dict(_raw()["wmi"], dhcp_enabled=False))
    ok, value = smoke.lease_check(before, off)
    assert not ok and "DHCP is off" in value and "DHCPEnabled false" in value


def test_a_static_adapter_has_no_lease_to_keep():
    static = _state(dhcp=False, wmi=dict(_raw()["wmi"], dhcp_enabled=False, lease_obtained=None,
                                         lease_expires=None))
    ok, value = smoke.lease_check(static, static)
    assert ok and "static" in value


def test_leftovers_name_what_a_session_left():
    clean = smoke.leftovers(_state())
    assert clean == {"fake": [], "rules": [], "cas": [], "adapter_static_with_our_dns": False}
    dirty = smoke.leftovers(_state(dhcp=False, dns=["127.0.0.1"],
                                   fake=[{"address": "198.19.0.1"}], rules=[{"name": "TDC-NET-ISOLATE"}],
                                   cas=[{"thumbprint": "AB" * 20}]))
    assert dirty == {"fake": ["198.19.0.1"], "rules": ["TDC-NET-ISOLATE"], "cas": ["AB" * 20],
                     "adapter_static_with_our_dns": True}
    # static with another DNS is an adapter static by design, not one a session left
    assert not smoke.leftovers(_state(dhcp=False, dns=["10.0.0.1"]))["adapter_static_with_our_dns"]


# --- the monitor --------------------------------------------------------------------------------------------------

def _samples(port, pattern, t0=100.0):
    return [(t0 + i, port, c == "+") for i, c in enumerate(pattern)]


def test_an_outage_runs_from_the_first_failure_to_the_next_good_sample():
    found = smoke.outages(_samples(9000, "++---+--"), 9000)
    assert found == [{"start": 102.0, "failures": 3, "end": 105.0, "duration": 3.0, "open": False},
                     {"start": 106.0, "failures": 2, "end": 107.0, "duration": 1.0, "open": True}]
    assert smoke.outages(_samples(9000, "+++"), 9000) == []
    assert smoke.outages(_samples(5985, "---"), 9000) == []


def test_an_outage_over_three_seconds_fails_unless_the_run_took_the_port_down_itself():
    samples = sorted(_samples(9000, "+" + "-" * 5 + "+") + _samples(5985, "+" * 7), key=lambda s: s[0])
    ok, summary = smoke.judge_outages(samples, (9000, 5985))
    assert not ok and summary["9000"]["longest_unexpected_s"] == 5.0 and summary["5985"]["outages"] == []
    ok, summary = smoke.judge_outages(samples, (9000, 5985), expected={9000: [(100.5, 106.0)]})
    assert ok and summary["9000"]["outages"][0]["expected"] is True
    assert summary["9000"]["longest_unexpected_s"] == 0.0
    # the window is the web UI's only: WinRM down in it still fails
    samples = sorted(_samples(9000, "+" * 7) + _samples(5985, "+" + "-" * 5 + "+"), key=lambda s: s[0])
    assert not smoke.judge_outages(samples, (9000, 5985), expected={9000: [(100.5, 106.0)]})[0]
    # three seconds is allowed, and a run that sampled nothing has proved nothing
    assert smoke.judge_outages(_samples(9000, "+---+") + _samples(5985, "+"), (9000, 5985))[0]
    assert not smoke.judge_outages([], (9000, 5985))[0]


# --- the report ---------------------------------------------------------------------------------------------------

def _report(events=None, attempts=None, failed=None):
    events = events if events is not None else [
        {"type": "dns", "query": "updates.smoke-probe.example"},
        {"type": "http", "method": "GET", "path": "/smoke"},
        {"type": "tls", "sni": "updates.smoke-probe.example"},
        {"type": "http", "method": "GET", "path": "/tls-get"},
        {"type": "http", "method": "POST", "path": "/tls-post"},
    ] + [{"type": "http", "method": "GET", "path": "/beat"}] * 3
    return {"events": events, "errors": [],
            "session": {"blocked": {"attempts": attempts if attempts is not None else
                                    [{"dest": "203.0.113.7", "port": 443, "count": 2, "process": "p.exe"}],
                                    "note": "seen", "polls": 400, "poll_errors": 0},
                        "cleanup": {"failed": failed or []}}}


def _by_name(checks):
    return {name: (ok, value, mandatory) for name, ok, value, mandatory in checks}


def test_a_full_report_passes_and_each_missing_kind_fails_a_mandatory_check():
    checks = _by_name(smoke.report_checks(_report()))
    assert all(ok for ok, _, _ in checks.values()), checks
    for kind in ("dns", "http", "tls"):
        events = [e for e in _report()["events"] if e["type"] != kind]
        checks = _by_name(smoke.report_checks(_report(events=events)))
        ok, value, mandatory = checks["the report holds %s events" % kind]
        assert not ok and mandatory and value == "0"


def test_https_counts_only_when_it_was_decrypted():
    events = [e for e in _report()["events"] if not e.get("path", "").startswith("/tls-")]
    checks = _by_name(smoke.report_checks(_report(events=events)))
    ok, _, mandatory = next(v for k, v in checks.items() if k.startswith("HTTPS was decrypted"))
    assert not ok and mandatory


def test_no_blocked_attempt_is_said_as_none_seen_with_the_reason_and_is_not_mandatory():
    checks = _by_name(smoke.report_checks(_report(attempts=[])))
    ok, value, mandatory = checks["the hard-coded 203.0.113.7:443 is in the blocked attempts"]
    assert not ok and not mandatory and value.startswith("none seen") and "polls 400" in value


def test_a_failed_take_back_step_fails():
    checks = _by_name(smoke.report_checks(_report(failed=[{"step": "ca", "error": "x"}])))
    ok, _, mandatory = checks["the session's take-back had no failed step"]
    assert not ok and mandatory


def test_the_analysis_must_read_the_capture_without_errors():
    good = {"ran": True, "format": "pcap", "errors": [], "events": 9}
    assert all(ok for _, ok, _, _ in smoke.analysis_checks(good))
    assert not smoke.analysis_checks(dict(good, errors=["tcp: cut"]))[1][1]
    assert not smoke.analysis_checks(dict(good, format=None))[0][1]
    assert not any(ok for _, ok, _, _ in smoke.analysis_checks({"ran": False, "error": "no dpkt"}))


def test_analyze_capture_reads_a_capture_the_sessions_writer_made(tmp_path):
    import net_pcap
    path = str(tmp_path / "capture.pcap")
    writer = net_pcap.CaptureWriter(path, "192.168.64.4")
    writer.exchange(1795000000.0, "198.18.0.9", 80, 49300,
                    b"GET /smoke?x=1 HTTP/1.1\r\nHost: updates.smoke-probe.example\r\n\r\n",
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
    writer.close()
    result = smoke.analyze_capture(path)
    assert result["ran"] and result["format"] is not None and result["errors"] == []
    assert result["types"].get("http") == 1
    assert all(ok for _, ok, _, _ in smoke.analysis_checks(result))


def test_checks_pass_only_when_every_mandatory_one_did():
    checks = smoke.Checks(echo=False)
    assert not checks.all_mandatory_passed()          # nothing checked proves nothing
    checks.add("a", True, 1)
    checks.add("b", False, 2, mandatory=False)
    assert checks.all_mandatory_passed()
    checks.add("c", False, 3)
    assert not checks.all_mandatory_passed()
    assert [i["name"] for i in checks.items] == ["a", "b", "c"]


def test_the_probe_lines_are_found_in_the_agents_json_log():
    log = json.dumps({"output": "PROBE start pid=1\nPROBE https_get url=https://u/tls-get ok=true verified=true\n"})
    assert smoke.probe_lines(log) == ["PROBE start pid=1", "PROBE https_get url=https://u/tls-get ok=true verified=true"]


def test_every_vm_question_is_answered_or_says_why_not():
    before = _state()
    data = {"before": before, "after_session": _state(), "after_abort": _state(), "report": _report(),
            "monitor": {"9000": {"longest_unexpected_s": 0.0, "outages": []}}}
    answers = smoke.answer_questions(data)
    assert answers and all(a["status"] in ("ANSWERED", "NOT MEASURED") and a["value"] for a in answers)
    by = {a["question"]: a for a in answers}
    assert by["(a) a firewall-blocked connect appears as a SYN_SENT row"]["value"].startswith("yes")
    assert by["DHCP round trip through a session leaves the lease intact"]["value"].startswith("yes")
    empty = smoke.answer_questions({})
    assert all(a["status"] == "NOT MEASURED" for a in empty
               if a["question"].startswith(("DHCP round trip", "(a)", "web UI 9000")))


# --- the guest scripts ---------------------------------------------------------------------------------------------

def test_the_submission_is_the_submit_tabs():
    app_js = open(os.path.join(ROOT, "webui", "static", "js", "app.js"), encoding="utf-8").read()
    body = app_js[app_js.index("async function submitSample()"):]
    body = body[:body.index("LoadingSpinner.start()")]
    assert re.findall(r"formData\.append\('(\w+)'", body) == ["file", "target", "netmode", "passthrough"]
    assert smoke.submit_fields() == [("target", "agent"), ("netmode", "isolated")]


def test_the_dead_mans_switch_registers_system_by_its_sid():
    text = smoke.register_script()
    assert "-UserId 'S-1-5-18'" in text and "-RunLevel Highest" in text and "-StartWhenAvailable" in text
    assert "NT AUTHORITY" not in text and "AUTORIT" not in text
    assert ".AddMinutes(45)" in text and smoke.DEADMAN_SCRIPT in text
    folder = smoke.guest_dir_script()
    assert "*S-1-5-18:(OI)(CI)F" in folder and "*S-1-5-32-544:(OI)(CI)F" in folder and "/inheritance:r" in folder


def test_the_dead_mans_switch_touches_only_an_adapter_a_session_left_static_with_dns_127_0_0_1():
    text = smoke.deadman_script(7, True)
    assert "$index = 7" in text and "$beforeDhcp = $true" in text
    assert "$beforeDhcp = $false" in smoke.deadman_script(7, False)
    # every netsh and ipconfig call sits inside the one branch, and that branch needs all three conditions
    guard = "if ($beforeDhcp -and $static -and ($dns -contains '127.0.0.1')) {"
    assert text.count(guard) == 1
    branch = text[text.index(guard):]
    branch = branch[:branch.index("} else {")]
    outside = text.replace(branch, "")
    for call in ("source=dhcp", "ipconfig.exe", "netsh"):
        assert call in branch
    assert "source=dhcp" not in outside and "ipconfig.exe" not in outside and "& $netsh" not in outside
    assert "$static = ([string]$ipif.Dhcp -eq 'Disabled')" in text
    # only TDC's own: rules by -Name, addresses of 198.18.0.0/15 with SkipAsSource, CAs by CN and O
    assert "Get-NetFirewallRule -Name 'TDC-NET-ISOLATE*'" in text and "DisplayName" not in text
    assert "$_.SkipAsSource -and ([string]$_.IPAddress -match '^198\\.(18|19)\\.')" in text
    assert "session CA [0-9a-f]{8}" in text and "Detonation Chamber" in text
    # it unregisters itself last, and only runs while it is registered
    assert text.rstrip().splitlines()[-1].startswith("Unregister-ScheduledTask -TaskName 'TDC-Smoke-DeadMan'")
    assert "if (-not $task) { exit 0 }" in text


def test_the_guest_scripts_are_ascii_and_locale_independent():
    scripts = [smoke.STATE_PS, smoke.deadman_script(7, True), smoke.register_script(), smoke.guest_dir_script(),
               smoke.KILL_WEBUI_PS, smoke.ARCH_PS, smoke.render(smoke.LOOKUP_PS, NAME=smoke.ABORT_NAME),
               smoke.AGENT_LOG_PS]
    for text in scripts:
        text.encode("ascii")                          # PowerShell 5.1 reads a .ps1 without BOM as ANSI
        assert "@@" not in text
        # accounts by SID only: their names are translated on a German Windows
        for localized in ("NT AUTHORITY", "Administrators", "'SYSTEM'", "Jeder", "Everyone"):
            assert localized not in text, (localized, text[:80])
    assert "ToUnixTimeSeconds" in smoke.STATE_PS and "Win32_NetworkAdapterConfiguration" in smoke.STATE_PS
    with pytest.raises(ValueError):
        smoke.render("@@A@@ @@B@@", A=1)


@pytest.mark.skipif(not shutil.which("pwsh"), reason="pwsh is not on this machine")
def test_the_guest_scripts_parse(tmp_path):
    scripts = {"state.ps1": smoke.STATE_PS, "deadman.ps1": smoke.deadman_script(7, True),
               "register.ps1": smoke.register_script(), "dir.ps1": smoke.guest_dir_script(),
               "kill.ps1": smoke.KILL_WEBUI_PS, "lookup.ps1": smoke.render(smoke.LOOKUP_PS, NAME="a.example"),
               "log.ps1": smoke.AGENT_LOG_PS, "arch.ps1": smoke.ARCH_PS}
    for name, text in scripts.items():
        (tmp_path / name).write_text(text, encoding="ascii")
    probe = ("foreach ($f in Get-ChildItem -LiteralPath '%s' -Filter *.ps1) { $t = $null; $e = $null; "
             "[void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$t, [ref]$e); "
             "$f.Name + ' ' + $e.Count }" % tmp_path)
    out = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-Command", probe], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, timeout=120).stdout.decode()
    counts = dict(line.split() for line in out.splitlines() if line.strip())
    assert counts == {name: "0" for name in scripts}, out


def test_nothing_of_winrm_is_needed_to_import_the_script():
    # the test venv has no pywinrm; deploy-utm.py (which needs it) is loaded only when the run starts
    source = open(SCRIPT, encoding="utf-8").read()
    assert not re.search(r"^\s*import winrm|^\s*from winrm", source, re.M)
    assert "load_deploy_utm()" in source and "make_session(args)" in source


# --- the probe -----------------------------------------------------------------------------------------------------

def test_the_probe_writes_nothing_and_starts_nothing():
    source = open(PROBE, encoding="utf-8").read()
    assert smoke.probe_source_problems(source) == []
    imports = re.search(r"import \((.*?)\)", source, re.S).group(1)
    assert sorted(re.findall(r'"([\w/]+)"', imports)) == sorted(
        ["context", "crypto/rand", "encoding/hex", "fmt", "io", "net", "net/http", "os", "strings", "time"])
    assert "203.0.113.7:443" in source and "Proxy:               nil" in source
    assert "InsecureSkipVerify" not in source         # the default verification, so the session CA has to hold
    assert smoke.probe_source_problems('f, _ := os.Create("x")\nexec.Command("cmd")') == ["os.Create", "exec.Command"]


@pytest.mark.skipif(not shutil.which("go"), reason="go is not on this machine")
def test_the_probe_vets_and_builds_for_windows_arm64(tmp_path):
    exe = smoke.build_probe(str(tmp_path), "arm64")
    with open(exe, "rb") as f:
        assert f.read(2) == b"MZ"
