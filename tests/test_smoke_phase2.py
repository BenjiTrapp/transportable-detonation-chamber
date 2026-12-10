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
           "notes": {"exists": True, "files": None, "adapter_note": None}, "deadman": None, "webui_pids": 4242,
           "wfp_audit": 0}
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
    assert len(checks) == 13 and all(name.startswith("AFTER: ") for name, _, _ in checks)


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
    ({"wfp_audit": 2}, ["audit setting"]),                   # Ruling 188: the setting is put back as it was
    ({"proxy": [{"view": "64", "key": "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
                 "name": "ProxyServer", "type": "String", "data": "127.0.0.1:8899"}]}, ["system proxy"]),  # R178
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
    assert clean == {"fake": [], "rules": [], "cas": [], "adapter_static_with_our_dns": False, "proxy": False}
    dirty = smoke.leftovers(_state(dhcp=False, dns=["127.0.0.1"],
                                   fake=[{"address": "198.19.0.1"}], rules=[{"name": "TDC-NET-ISOLATE"}],
                                   cas=[{"thumbprint": "AB" * 20}]))
    assert dirty == {"fake": ["198.19.0.1"], "rules": ["TDC-NET-ISOLATE"], "cas": ["AB" * 20],
                     "adapter_static_with_our_dns": True, "proxy": False}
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

AUDIT_READ = {"original": 0, "changed": True, "enabled": True, "read": True, "events": 2, "kept": 2, "cut_at": None,
              "error": None}


def _report(events=None, attempts=None, failed=None, audit=AUDIT_READ):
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
                                    "note": "seen", "polls": 400, "poll_errors": 0, "audit": dict(audit)},
                        "proxy": {"set": True, "error": None,
                                  "listener": {"names": [smoke.PROXY_CHECK_WININET, smoke.PROXY_CHECK_WINHTTP],
                                               "requests": 2}},
                        "cleanup": {"failed": failed or [], "proxy_restored": True}}}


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
    # without the WFP audit (it could not be switched on) the SYN-SENT rows alone cannot make it mandatory
    checks = _by_name(smoke.report_checks(_report(attempts=[], audit={})))
    ok, value, mandatory = checks["the hard-coded 203.0.113.7:443 is in the blocked attempts"]
    assert not ok and not mandatory and value.startswith("none seen") and "polls 400" in value


def test_with_the_wfp_audit_read_the_hard_coded_address_must_be_among_the_blocked_attempts():
    """Ruling 188: the audit sees what the firewall blocks, so the probe's 203.0.113.7:443 missing is a failure."""
    report = _report(attempts=[])
    report["session"]["blocked"]["audit"] = {"read": True, "enabled": True, "events": 3, "kept": 0, "error": None}
    checks = _by_name(smoke.report_checks(report))
    ok, value, mandatory = checks["the hard-coded 203.0.113.7:443 is in the blocked attempts"]
    assert not ok and mandatory
    ok, value, mandatory = checks["the WFP audit (Security 5157) was switched on and read"]
    assert ok and not mandatory
    report = _report(attempts=[{"dest": "203.0.113.7", "port": 443, "count": 1, "process": "p.exe",
                                "sources": ["wfp-audit"]}])
    report["session"]["blocked"]["audit"] = {"read": False, "enabled": False, "error": "auditpol: denied"}
    checks = _by_name(smoke.report_checks(report))
    assert checks["the hard-coded 203.0.113.7:443 is in the blocked attempts"][0]
    ok, value, _ = checks["the WFP audit (Security 5157) was switched on and read"]
    assert not ok and "auditpol: denied" in str(value)


def test_the_blocked_question_says_which_source_saw_the_hard_coded_address():
    data = {"report": _report(attempts=[{"dest": "203.0.113.7", "port": 443, "count": 2, "process": "p.exe",
                                         "sources": ["wfp-audit"]}])}
    by = {a["question"]: a for a in smoke.answer_questions(data)}
    value = by["(a) a firewall-blocked connect appears as a SYN_SENT row"]["value"]
    assert value.startswith("no") and "WFP audit" in value
    data["report"]["session"]["blocked"]["attempts"][0]["sources"] = ["syn-sent", "wfp-audit"]
    value = {a["question"]: a for a in smoke.answer_questions(data)}[
        "(a) a firewall-blocked connect appears as a SYN_SENT row"]["value"]
    assert value.startswith("yes")


def test_the_sysmon_answers_say_why_it_was_not_read():
    """V5: the EID 3 questions need the read; when the session did not need it, the answer says why."""
    data = _full_data()
    data["report"]["session"]["attribution"]["sysmon"].update(read=False, span=None, records=0,
                                                              not_read="not needed: the TCP table named every owner")
    by = {a["question"]: a for a in smoke.answer_questions(data)}
    assert "not needed: the TCP table named every owner" in by["Sysmon EID 3 is logged for the local 198.18 connections"]["value"]
    write_delay = by["Sysmon's write delay of EID 3 against the read at the stop"]
    assert write_delay["status"] == "NOT MEASURED" and "not needed" in write_delay["value"]


def test_the_state_script_reads_the_wfp_audit_by_guid_and_number():
    text = smoke.STATE_PS
    assert "{0CCE9226-69AE-11D9-BED3-505054503030}" in text and "/backup" in text
    assert "ConvertFrom-Csv -Header" in text and "$o.wfp_audit" in text
    assert smoke.normalize_state(_raw(wfp_audit=3))["wfp_audit"] == 3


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
               smoke.AGENT_LOG_PS, smoke.questions_script(), smoke.remove_dir_script(),
               smoke.oneshot_task_script(smoke.QUESTIONS_TASK, smoke.QUESTIONS_SCRIPT), smoke.PROXY_CHECK_PS,
               smoke.deadman_script(7, True, before_proxy=[{"view": "64", "key": "K", "name": "N", "type": None,
                                                             "data": None}])]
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
               "log.ps1": smoke.AGENT_LOG_PS, "arch.ps1": smoke.ARCH_PS, "questions.ps1": smoke.questions_script(),
               "remove.ps1": smoke.remove_dir_script(),
               "oneshot.ps1": smoke.oneshot_task_script(smoke.QUESTIONS_TASK, smoke.QUESTIONS_SCRIPT),
               "proxy.ps1": smoke.PROXY_CHECK_PS}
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


# --- fix round 1 ----------------------------------------------------------------------------------------------------

# Every VM question of tests/samples/phase2-vm-questions.md (a checked-in copy of the ledger's list, held in sync with
# .superpowers/sdd/2026-11-27-fake-internet/vm-questions.md where that is present), in the order the run answers them,
# each with the passages of the list it answers. A passage of the list that no question names fails
# test_every_item_of_the_vm_question_list_has_a_question; a question dropped from answer_questions fails
# test_the_questions_are_the_catalogue_whatever_was_measured. Questions without a passage come from the brief and the
# spec.
SOURCED = [
    ("DHCP round trip through a session leaves the lease intact",
     ["DHCP round trip (read_addressing/restore_addressing via a session) leaves the lease intact",
      "read_addressing/restore_addressing als Rundreise darf eine DHCP-Lease nicht anfassen"]),
    ("after a session: no 198.18 address, no TDC-NET-ISOLATE rule, no session CA",
     ["after a session AND after a forced abort"]),
    ("after a forced abort and the recovery: no 198.18 address, no TDC-NET-ISOLATE rule, no session CA",
     ["after a session AND after a forced abort"]),
    ("web UI 9000 and WinRM 5985 reachable throughout", ["web UI :9000 and WinRM :5985 reachable throughout"]),
    ("an isolated session yields http, https (tls) and dns events and a readable capture.pcap",
     ["an isolated session yields a report with HTTP, HTTPS and DNS events"]),
    ("(a) a firewall-blocked connect appears as a SYN_SENT row",
     ["(a) erscheint ein geblockter connect als SYN_SENT", "The SYN-SENT visibility questions of Ruling 141"]),
    ("(b) how long Windows retries a refused SYN to a local 198.18 address",
     ["(b) wie lange wiederholt Windows einen abgewiesenen SYN"]),
    ("the default-route read worked and the session kept the adapter's own address", []),
    ("Get-NetConnectionProfile while the adapter is static",
     ["Get-NetConnectionProfile laeuft direkt nachdem der Adapter statisch gesetzt wurde"]),
    ("the rule query's answer when the rule is missing (found at start)",
     ["Rueckgabe der Regelabfrage bei fehlender Regel"]),
    ("the isolation rule holds (effective, profiles off, lost)", ["The isolation-rule check uses"]),
    ("listening on 0.0.0.0 receives connections to the skipassource 198.18 addresses (getsockname)",
     ["0.0.0.0 und skipassource-Adressen (getsockname)",
      "Listening on 0.0.0.0 receives connections to the secondary 198.18 addresses"]),
    ("which UDP ports were bindable (W32Time/NetBT/IKEEXT/SSDP hold some)",
     ["welche UDP-Ports W32Time/NetBT/IKEEXT/SSDP halten"]),
    ("port 53 on 127.0.0.1 bindable next to the DNS Client",
     ["127.0.0.1:53 bindbar", "Port 53 on 127.0.0.1 next to the DNS Client service"]),
    ("the DNS server answered on the loopback", []),
    ("back-to-back sessions: the prebound ports bind again in the second session", ["Socket options."]),
    ("the source address of UDP to the guest's own 198.18 address",
     ["Quelladresse von UDP an die eigene 198.18-Adresse", "UDP local address."]),
    ("a rebind after a client that never reads", ["Rebind nach nie lesendem Klienten"]),
    ("an active FTP dial under the rule", ["aktiver FTP-Dial unter der Regel", "Active FTP dial."]),
    ("FTP passive ports 50000-50999 lie inside the dynamic port range",
     ["FTP passive ports 50000-50999 lie inside Windows' dynamic range"]),
    ("Sysmon EID 3 is logged for the local 198.18 connections",
     ["Sysmon EID 3 fuer lokale 198.18-Verbindungen", "That Sysmon logs EID 3 for this local traffic at all"]),
    ("Sysmon EID 3 for UDP to the local DNS", ["fuer UDP an den lokalen DNS"]),
    ("Sysmon's write delay of EID 3 against the read at the stop",
     ["Schreibverzoegerung von EID 3 gegen die Lesung beim Stop"]),
    ("Sysmon fields Initiated, SourcePort and DestinationIp of the sample's record",
     ["Initiated/SourcePort/DestinationIp der Sample-Zeile"]),
    ("Sysmon UtcTime against the capture's timestamps (within 5 s)",
     ["Sysmon's `UtcTime` vs the capture's timestamps"]),
    ("wevtutil qe with no match exits 0", ["wevtutil qe ohne Treffer \u2192 Exit 0?"]),
    ("wevtutil /rd:false with a time filter", ["/rd:false mit Zeitfilter"]),
    ("a BOM in wevtutil's UTF-16 stderr", ["BOM in UTF-16-stderr"]),
    ("GetExtendedTcpTable names the sample's connections", ["shows up in `GetExtendedTcpTable` as a row"]),
    ("two table rows per local connection during the accept",
     ["zwei Tabellenzeilen je lokaler Verbindung waehrend des accept", "two rows expected per Task 1 / Ruling 88"]),
    ("OpenProcess/QueryFullProcessImageNameW names the sample's process",
     ["`OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `QueryFullProcessImageNameW`"]),
    ("the LISTEN rows of 9000, 8000, 8080, 1337 and 8888 name their services' pids",
     ["The LISTEN rows of 9000, 8000, 8080, 1337 and 8888"]),
    ("NCSI, Windows Update and Defender connections are attributed (set aside, not unattributed)",
     ["That NCSI, Windows Update and Defender connections are attributed"]),
    ("Go's default TLS verification (Windows root store) trusts the session CA", []),
    ("how long a stop takes (the 90 s ipconfig /renew bound)",
     ["best-effort ipconfig /renew laeuft durch den 90-s-Timeout"]),
    ("what a killed web UI leaves (before the recovery)", []),
    ("the recovery at the start of the web UI takes back a killed session", []),
    ("restore_addressing from the note right after a start gets the lease back",
     ["That `restore_addressing` with the note's DHCP state right after boot"]),
    ("firewall_rule_state on a fresh boot before the adapter has a connection profile",
     ["`firewall_rule_state` on a fresh boot"]),
    ("the recovery thread has the rights a session has", ["That the background thread at web UI start runs while"]),
    ("x64 behaves as ARM64", []),
    ("the isolation rule's spec (ports without a protocol) is accepted by New-NetFirewallRule",
     ["_rule_spec akzeptiert remote_port/local_port ohne protocol tcp/udp"]),
    ("net_system's PowerShell operations (profile, firewall, certutil) ran on Windows",
     ["Die Windows-Seite von net_system.py ist NIE gelaufen"]),
    ("the network baseline is re-recorded on the VM (key schema 3)", ["Netzwerk-Baseline auf der VM neu aufnehmen"]),
    ("the eight network weights are calibrated on real runs",
     ["Die acht Netzwerk-Gewichte an echten Laeufen kalibrieren"]),
    ("non-DNS UDP to the shared address keeps its name (Ruling 156, WSARecvMsg)",
     ["Nicht-DNS-UDP mit der geteilten Adresse als Ziel"]),
    ("the machine's own ports (WinRM, SMB/RPC, RDP, the web UI) are never bound by a session",
     ["Ports the machine serves are never bound"]),
    ("Sysmon's EID 8 carries source_pid, target_pid and a timestamp",
     ["Sysmon's EID 8 carries `source_pid`, `target_pid` and a timestamp"]),
    ("the sample's ProcessCreate Hashes contains SHA256=<HEX>", ["ProcessCreate `Hashes` contains `SHA256=<HEX>`"]),
]
CATALOGUE = [question for question, _ in SOURCED]
QUESTION_LIST = os.path.join(ROOT, "tests", "samples", "phase2-vm-questions.md")
QUESTION_SOURCE = os.path.join(ROOT, ".superpowers", "sdd", "2026-11-27-fake-internet", "vm-questions.md")


def _norm(text):
    return " ".join(text.split())


def _question_units(text):
    """The items of the VM question list, each as one normalized string: the bullets of "Goal minimum"; in the ledger
    excerpts the numbered items, the paragraphs of a ruling or a task's minor that name the VM, and each item of a
    "VM-LISTE ERGAENZT" paragraph (split at commas and semicolons); in each "Windows facts" section its top-level
    items with what is indented under them, up to the next "---" or heading."""
    units, section, current = [], None, None
    lines = text.splitlines()

    def close():
        nonlocal current
        if current is not None:
            kind, body = current
            body = _norm(" ".join(body))
            if kind == "list":
                units.extend(part.strip().rstrip(".") for part in re.split(r"[;,]", body.split(":", 1)[1])
                             if part.strip())
            elif kind == "paragraph":
                if "VM" in body:
                    units.append(body)
            else:
                units.append(body)
        current = None

    for line in lines:
        if line.startswith("## Goal minimum"):
            close()
            section = "goal"
            continue
        if line.startswith("## Ledger excerpts"):
            close()
            section = "ledger"
            continue
        if line.startswith("## Windows facts"):
            close()
            section = "facts"
            continue
        if line.startswith("---") or line.startswith("#"):
            close()
            if section == "facts":
                section = None
            continue
        if not line.strip():
            close()
            continue
        if section == "goal" and line.startswith("- "):
            close()
            current = ("item", [line[2:]])
        elif section == "ledger" and re.match(r"^\s+\d+\. ", line):
            close()
            current = ("item", [line])
        elif section == "ledger" and line.startswith("VM-LISTE ERGAENZT"):
            close()
            current = ("list", [line])
        elif section == "ledger" and re.match(r"^(Ruling \d+|Task \w+: minor)", line):
            close()
            current = ("paragraph", [line])
        elif section == "facts" and re.match(r"^(- |\d+\. )", line):
            close()
            current = ("item", [line])
        elif current is not None and line.startswith(" "):
            current[1].append(line)
        else:
            close()
    close()
    return units


def test_every_item_of_the_vm_question_list_has_a_question():
    text = open(QUESTION_LIST, encoding="utf-8").read()
    units = _question_units(text)
    assert len(units) >= 44, len(units)
    sources = [s for _, passages in SOURCED for s in passages]
    whole = _norm(text)
    missing_source = [s for s in sources if s not in whole]
    assert missing_source == [], missing_source
    uncovered = [u for u in units if not any(s in u for s in sources)]
    assert uncovered == [], uncovered


def test_the_vm_question_list_is_the_ledgers():
    if not os.path.isfile(QUESTION_SOURCE):
        pytest.skip("the ledger's vm-questions.md is not in this checkout (.superpowers is git-ignored)")
    assert open(QUESTION_SOURCE, encoding="utf-8").read() == open(QUESTION_LIST, encoding="utf-8").read(), \
        "tests/samples/phase2-vm-questions.md is out of date: copy the ledger's vm-questions.md over it"


def test_the_catalogue_is_the_scripts_list():
    assert list(smoke.QUESTIONS) == CATALOGUE


def _full_report():
    report = _report(events=_report()["events"] + [
        {"type": "http", "method": "GET", "path": "/smoke", "dest": "198.18.0.5", "pid": 77,
         "process": r"C:\Users\Public\Downloads\tdc-smoke-probe.exe"}])
    report["session"].update({
        "addressing": {"address": "192.168.64.4"},
        "isolation": {"found_at_start": 0, "found_at_stop": 1, "effective": True, "profiles_off": [], "lost": False},
        "network": {"listening": [{"protocol": "udp", "port": 53}, {"protocol": "udp", "port": 123}],
                    "failed": [{"protocol": "udp", "port": 137, "error": "in use"}],
                    "connections": {"accepted": 9, "served": 9}},
        "dns": {"queries": 4, "answered": 4},
        "stopped": 1795000300.0,
        "attribution": {"table": {"asked": 9, "observed": 8, "no_row": 1, "own_pid": 0, "failed": 0},
                        "sysmon": {"reader": True, "read": True, "span": [1794999940.0, 1795000360.0],
                                   "records": 5, "skipped": 0, "error": None, "window_s": 60.0, "cut_at": None,
                                   "complete_until": None},
                        "connections": {"observed": 8, "correlated": 1, "ambiguous": 0, "none": 0}},
        "traffic": {"set_aside": {"housekeeping": 3, "own": 2}, "unattributed": {"without_process": 0,
                                                                                  "outside_tree": 0},
                    "own": {"services": [{"port": 9000, "pid": 4242}], "error": None}},
    })
    return report


def _full_data():
    return {"before": _state(), "after_session": _state(), "after_abort": _state(), "report": _full_report(),
            "analysis": {"format": "pcap", "errors": [], "events": 9},
            "monitor": {"9000": {"longest_unexpected_s": 0.0, "outages": []}},
            "during": _state(dhcp=False, dns=["127.0.0.1"]),
            "abort": {"status_network": {"failed": [], "listening": [1]}, "killed_state": _state(),
                      "recovery": {"ran": True, "failed": [], "taken_back": [{"step": "rule", "what": "x"}]},
                      "recovery_seconds": 12.0},
            "guest_questions": {
                "wevtutil_empty": {"exit": 0, "stdout_bytes": 0, "stderr_bytes": 0, "stderr_head": ""},
                "wevtutil_rd_false": {"exit": 0, "stdout_bytes": 2048, "stderr_bytes": 0, "stdout_head": "fffe3c00"},
                "wevtutil_error": {"exit": 15007, "stderr_bytes": 80, "stderr_head": "fffe4500"},
                "dynamic_ports": [{"setting": "Internet", "start": 49152, "count": 16384}],
                "listen": [{"port": 9000, "pid": 4242, "process": "python"}],
                "eid1": {"image": r"C:\Users\Public\Downloads\tdc-smoke-probe.exe", "pid": "77",
                         "hashes": "SHA1=AA,MD5=BB,SHA256=" + "AB" * 32 + ",IMPHASH=CC", "utc": "2026-11-28 01:00:00.000"},
                "eid8": None, "errors": []},
            "probe": {"sha256": "ab" * 32}}


def test_the_questions_are_the_catalogue_whatever_was_measured():
    for data in (_full_data(), {}):
        answers = smoke.answer_questions(data)
        assert [a["question"] for a in answers] == CATALOGUE
        assert all(a["status"] in ("ANSWERED", "NOT MEASURED") and a["value"] for a in answers), answers


def _answer(data, question):
    return next(a for a in smoke.answer_questions(data) if a["question"] == question)


def test_the_questions_are_answered_from_the_report_and_the_guest_reads():
    data = _full_data()
    getsockname = _answer(data, CATALOGUE[11])
    assert getsockname["status"] == "ANSWERED" and getsockname["value"].startswith("yes")
    ftp = _answer(data, CATALOGUE[19])
    assert ftp["status"] == "ANSWERED" and ftp["value"].startswith("yes") and "49152" in ftp["value"]
    assert _answer(data, CATALOGUE[25])["value"].startswith("yes")
    assert _answer(data, CATALOGUE[26])["status"] == "ANSWERED"
    assert "fffe" in _answer(data, CATALOGUE[27])["value"]
    assert "4242" in str(_answer(data, CATALOGUE[31])["value"])
    assert "tdc-smoke-probe.exe" in str(_answer(data, CATALOGUE[30])["value"])
    assert _answer(data, CATALOGUE[9])["value"].startswith("yes")
    assert _answer(data, CATALOGUE[37])["status"] == "ANSWERED"
    assert _answer(data, CATALOGUE[38])["status"] == "NOT MEASURED"
    # outside the range, and a range that could not be read
    data["guest_questions"]["dynamic_ports"] = [{"setting": "Internet", "start": 52000, "count": 1000}]
    assert _answer(data, CATALOGUE[19])["value"].startswith("no")
    data["guest_questions"] = {}
    assert _answer(data, CATALOGUE[19])["status"] == "NOT MEASURED"
    assert _answer(data, CATALOGUE[25])["status"] == "NOT MEASURED"


def test_the_default_route_answer_compares_the_sessions_address_with_before():
    data = _full_data()
    assert _answer(data, CATALOGUE[7])["value"].startswith("yes")
    data["report"]["session"]["addressing"]["address"] = "192.168.64.77"
    value = _answer(data, CATALOGUE[7])["value"]
    assert value.startswith("NO") and "192.168.64.77" in value and "192.168.64.4" in value


def test_the_report_must_hold_the_probes_own_requests():
    checks = _by_name(smoke.report_checks(_report()))
    assert checks["the probe's GET /smoke is an http event"][0]
    assert checks["the probe's lookup of updates.smoke-probe.example is a dns event"][0]
    events = [e for e in _report()["events"] if e.get("path") != "/smoke" and e["type"] != "dns"] + \
        [{"type": "dns", "query": "other.example"}]
    checks = _by_name(smoke.report_checks(_report(events=events)))
    ok, _, mandatory = checks["the probe's GET /smoke is an http event"]
    assert not ok and mandatory
    ok, _, mandatory = checks["the probe's lookup of updates.smoke-probe.example is a dns event"]
    assert not ok and mandatory


def test_icacls_must_have_exited_0():
    assert smoke.guest_dir_result("ok 0 True") == (True, True)
    assert smoke.guest_dir_result("ok 0 False") == (True, False)
    assert smoke.guest_dir_result("ok 5 True") == (False, True)
    assert smoke.guest_dir_result("") == (False, False)


def test_powershell_value_count_wrappers_are_unwrapped():
    assert smoke.as_list({"value": [1, 2], "Count": 2}) == [1, 2]
    assert smoke.as_list({"value": {"a": 1}, "Count": 1}) == [{"a": 1}]
    assert smoke.as_list({"value": 1, "other": 2}) == [{"value": 1, "other": 2}]


def test_the_dead_mans_switch_tries_each_item_on_its_own():
    text = smoke.deadman_script(7, True)
    for loop in ("foreach ($r in $rules) {", "foreach ($a in $fake) {", "foreach ($c in $cas) {"):
        body = text[text.index(loop) + len(loop):]
        assert body.lstrip().startswith("try {"), loop


class _FakeGuest:
    def __init__(self, switch_present=False):
        self.calls = []
        self.switch_present = switch_present

    def ps(self, script):
        self.calls.append(script)
        if "Remove-Item" in script:
            return 0, "kept" if self.switch_present else "removed", ""
        if "Get-ScheduledTask" in script:
            return 0, "present" if self.switch_present else "gone", ""
        return 0, "", ""


def _run_with(guest, created):
    class Args:
        vm_ip, vm_user, vm_pass, out = "192.0.2.1", "u", "p", None
        goarch, session_bound, deadman_minutes, skip_abort, no_repair, dry_run = None, 240, 45, False, False, False
    import tempfile
    Args.out = tempfile.mkdtemp(prefix="tdc-smoke-test-")
    run = smoke.SmokeRun(Args())
    run.checks.echo = False
    run.guest = guest
    run.created_dir = created
    return run


def test_the_folder_goes_only_when_this_run_made_it_and_no_switch_is_registered():
    guest = _FakeGuest()
    _run_with(guest, created=False).remove_guest_dir()
    assert not any("Remove-Item" in c for c in guest.calls)          # an earlier run's folder is left alone
    guest = _FakeGuest()
    assert _run_with(guest, created=True).remove_guest_dir() is True
    remove = next(c for c in guest.calls if "Remove-Item" in c)
    assert "Get-ScheduledTask -TaskName 'TDC-Smoke-DeadMan'" in remove   # checked in the same command
    assert remove.index("Get-ScheduledTask") < remove.index("Remove-Item")
    guest = _FakeGuest(switch_present=True)
    assert _run_with(guest, created=True).remove_guest_dir() is False


def test_the_clean_end_removes_the_folder_only_after_the_switch_is_gone(monkeypatch):
    guest = _FakeGuest(switch_present=True)
    run = _run_with(guest, created=True)
    run.changed = True
    monkeypatch.setattr(run, "state", lambda name: _state())
    run.finish()
    assert not any("Remove-Item" in c for c in guest.calls)
    assert any(i["name"].startswith("the dead man's switch is unregistered") and not i["ok"] for i in run.checks.items)
    guest = _FakeGuest()
    run = _run_with(guest, created=True)
    run.changed = True
    monkeypatch.setattr(run, "state", lambda name: _state())
    run.finish()
    assert any("Remove-Item" in c for c in guest.calls)


def test_an_exception_before_the_switch_is_armed_cleans_the_folder(monkeypatch):
    guest = _FakeGuest()
    run = _run_with(guest, created=True)

    def preflight():
        run.guest = guest
        run.created_dir = True
        raise RuntimeError("the state read failed")
    monkeypatch.setattr(run, "preflight", preflight)
    assert run.run() is False
    assert any("Remove-Item" in c for c in guest.calls)


def test_the_guest_question_reads_parse_and_are_locale_independent():
    text = smoke.QUESTIONS_PS
    text.encode("ascii")
    assert "/rd:false" in text and "2099-01-01T00:00:00.000Z" in text and "TDC-No-Such-Log" in text
    assert "DynamicPortRangeStartPort" in text and "Get-NetTCPConnection -State Listen" in text
    assert "netsh" not in text                     # its output is translated
    assert "InvariantCulture" in text


# --- fix round 2 ----------------------------------------------------------------------------------------------------

def test_the_write_delay_answer_uses_the_span_of_the_read():
    data = _full_data()
    value = _answer(data, "Sysmon's write delay of EID 3 against the read at the stop")["value"]
    assert "1795000360" in value and "covered" in value and "NOT covered" not in value and "whole" in value
    data["report"]["session"]["attribution"]["sysmon"]["span"] = [1794999940.0, 1795000200.0]
    assert "NOT covered" in _answer(data, "Sysmon's write delay of EID 3 against the read at the stop")["value"]
    data["report"]["session"]["attribution"]["sysmon"].update(cut_at=2000, complete_until=1795000100.0)
    value = _answer(data, "Sysmon's write delay of EID 3 against the read at the stop")["value"]
    assert "cut at 2000" in value and "1795000100" in value
    data["report"]["session"]["attribution"]["sysmon"]["span"] = None
    assert _answer(data, "Sysmon's write delay of EID 3 against the read at the stop")["status"] == "NOT MEASURED"


@pytest.mark.parametrize("result, start", [
    ({"exit": 0, "stdout_bytes": 0}, "yes"),
    ({"exit": 15007, "stdout_bytes": 0}, "not answered"),
    ({"exit": 87, "stdout_bytes": 0}, "NO"),
    ({"exit": None, "timed_out": True}, "not answered"),
])
def test_the_wevtutil_answers_say_what_the_exit_code_means(result, start):
    data = _full_data()
    data["guest_questions"]["wevtutil_empty"] = result
    value = _answer(data, "wevtutil qe with no match exits 0")["value"]
    assert value.startswith(start), value
    if result.get("exit") == 15007:
        assert "channel" in value
    if result.get("timed_out"):
        assert "60 s" in value


def test_the_hashes_and_eid8_questions_are_answered_from_the_guest_reads():
    data = _full_data()
    value = _answer(data, "the sample's ProcessCreate Hashes contains SHA256=<HEX>")["value"]
    assert value.startswith("yes") and "AB" * 32 in value
    data["guest_questions"]["eid1"]["hashes"] = "SHA1=AA,MD5=BB"
    assert _answer(data, "the sample's ProcessCreate Hashes contains SHA256=<HEX>")["value"].startswith("NO")
    data["guest_questions"]["eid1"] = None
    assert _answer(data, "the sample's ProcessCreate Hashes contains SHA256=<HEX>")["status"] == "NOT MEASURED"
    eid8 = "Sysmon's EID 8 carries source_pid, target_pid and a timestamp"
    assert _answer(data, eid8)["status"] == "NOT MEASURED"
    data["guest_questions"]["eid8"] = {"source_pid": "12", "target_pid": "34", "utc": "2026-11-28 01:00:00.000"}
    assert _answer(data, eid8)["value"].startswith("yes")
    data["guest_questions"]["eid8"] = {"source_pid": "12", "target_pid": "", "utc": ""}
    assert _answer(data, eid8)["value"].startswith("NO")


def test_the_new_ledger_questions_are_answered_from_the_report():
    data = _full_data()
    own = "the machine's own ports (WinRM, SMB/RPC, RDP, the web UI) are never bound by a session"
    assert _answer(data, own)["value"].startswith("yes")
    data["report"]["session"]["network"]["listening"].append({"protocol": "tcp", "port": 5985})
    assert _answer(data, own)["value"].startswith("NO")


def test_the_wevtutil_read_is_bounded_and_runs_as_a_scheduled_task():
    text = smoke.questions_script()
    assert "WaitForExit(60000)" in text and ".Kill()" in text and "timed_out" in text
    assert "-Wait" not in text
    assert "Id = 1" in text and "Id = 8" in text and "Hashes" in text and smoke.PROBE_NAME in text
    assert "WriteAllText" in text and smoke.QUESTIONS_OUT in text
    task = smoke.oneshot_task_script(smoke.QUESTIONS_TASK, smoke.QUESTIONS_SCRIPT)
    assert "-UserId 'S-1-5-18'" in task and "Start-ScheduledTask -TaskName 'TDC-Smoke-Questions'" in task


def test_run_json_is_saved_even_when_the_answers_fail(monkeypatch):
    guest = _FakeGuest()
    run = _run_with(guest, created=False)
    monkeypatch.setattr(run, "preflight", lambda: False)

    def broken(data):
        raise KeyError("boom")
    monkeypatch.setattr(smoke, "answer_questions", broken)
    assert run.run() is False
    saved = json.load(open(os.path.join(run.out, "run.json"), encoding="utf-8"))
    assert saved["vm_questions"] == [] and any("boom" in e for e in saved["errors"])


# --- minors before the VM run ---------------------------------------------------------------------------------------

def test_the_dead_mans_switch_also_stops_and_unregisters_the_questions_task():
    text = smoke.deadman_script(7, True)
    stop = "Stop-ScheduledTask -TaskName 'TDC-Smoke-Questions'"
    unregister = "Unregister-ScheduledTask -TaskName 'TDC-Smoke-Questions'"
    assert stop in text and unregister in text and text.index(stop) < text.index(unregister)
    assert text.index(unregister) < text.index("Unregister-ScheduledTask -TaskName 'TDC-Smoke-DeadMan'")


def test_the_folder_is_kept_while_either_task_is_registered():
    text = smoke.remove_dir_script()
    condition = text[:text.index("{ 'kept' }")]
    assert "TDC-Smoke-DeadMan" in condition and "TDC-Smoke-Questions" in condition and "-or" in condition


class _QuestionsGuest:
    def __init__(self, answer, task_left=False):
        self.calls, self.answer, self.task_left = [], answer, task_left

    def push(self, path, text):
        self.calls.append("push " + path)

    def ps_ok(self, script, what):
        self.calls.append(script)
        return "started"

    def ps(self, script):
        self.calls.append(script)
        if "Get-Content" in script:
            return 0, self.answer, ""
        if script.startswith("if (Get-ScheduledTask"):
            return 0, "present" if self.task_left else "gone", ""
        return 0, "", ""


def test_the_questions_task_is_stopped_unregistered_and_checked_gone(monkeypatch):
    monkeypatch.setattr(smoke.time, "sleep", lambda s: None)
    guest = _QuestionsGuest(json.dumps({"errors": [], "eid1": None}))
    run = _run_with(guest, created=True)
    run.read_guest_questions()
    stop = next(i for i, c in enumerate(guest.calls) if c.startswith("Stop-ScheduledTask -TaskName 'TDC-Smoke-Questions'"))
    unregister = next(i for i, c in enumerate(guest.calls) if "Unregister-ScheduledTask -TaskName 'TDC-Smoke-Questions'" in c)
    check = next(i for i, c in enumerate(guest.calls) if c.startswith("if (Get-ScheduledTask -TaskName 'TDC-Smoke-Questions'"))
    assert stop < unregister < check
    assert run.data["questions_task"] == "gone" and run.data["guest_questions"]["eid1"] is None
    assert any(i["name"].startswith("the guest-reads task is unregistered") and i["ok"] for i in run.checks.items)
    # only the final name is read, never the .tmp the task writes first
    reads = [c for c in guest.calls if "Get-Content" in c]
    assert reads and all(".tmp" not in c and smoke.QUESTIONS_OUT in c for c in reads)
    guest = _QuestionsGuest(json.dumps({"errors": []}), task_left=True)
    run = _run_with(guest, created=True)
    run.read_guest_questions()
    assert run.data["questions_task"] == "present"
    assert any(i["name"].startswith("the guest-reads task is unregistered") and not i["ok"] for i in run.checks.items)


def test_wevtutil_runs_through_process_start_with_file_redirects():
    text = smoke.questions_script()
    assert "[System.Diagnostics.Process]::Start($psi)" in text and "UseShellExecute = $false" in text
    assert "cmd.exe" in text and "1>" in text and "2>" in text and "WaitForExit(60000)" in text
    assert "Start-Process" not in text and "$p.Handle" not in text
    assert "ParentProcessId" in text                # a timeout kills wevtutil too, not only cmd


def test_questions_json_is_written_through_a_tmp_and_renamed():
    text = smoke.questions_script()
    tmp = smoke.QUESTIONS_OUT + ".tmp"
    assert "WriteAllText('%s'" % tmp in text and "[IO.File]::Move('%s', '%s')" % (tmp, smoke.QUESTIONS_OUT) in text
    assert "WriteAllText('%s'" % smoke.QUESTIONS_OUT not in text


def test_a_missing_sysmon_channel_is_an_error_not_no_record():
    text = smoke.questions_script()
    assert text.count("-ErrorVariable") >= 2 and "NoMatchingEventsFound" in text and "FullyQualifiedErrorId" in text


def test_the_probes_process_create_is_found_by_an_xpath_on_image():
    text = smoke.questions_script(images=[r"C:\Users\Public\Downloads\tdc-smoke-probe.exe", r"D:\x\tdc-smoke-probe.exe"])
    assert "-FilterXPath" in text and "Data[@Name='Image']" in text
    assert r"'C:\Users\Public\Downloads\tdc-smoke-probe.exe'" in text and r"'D:\x\tdc-smoke-probe.exe'" in text
    assert "found_by" in text
    assert smoke.probe_images({"agent": {"data": {"file_path": r"C:\tmp\tdc-smoke-probe.exe"}}}) == [
        r"C:\tmp\tdc-smoke-probe.exe", r"C:\Users\Public\Downloads\tdc-smoke-probe.exe"]
    # a path that would leave the XPath literal is not used
    assert smoke.probe_images({"agent": {"data": {"file_path": "C:\\a'b\\tdc-smoke-probe.exe"}}}) == [
        r"C:\Users\Public\Downloads\tdc-smoke-probe.exe"]


def test_the_ports_without_protocol_case_is_not_measured():
    data = _full_data()
    data["report"]["session"]["isolation"]["written"] = True
    answer = _answer(data, "the isolation rule's spec (ports without a protocol) is accepted by New-NetFirewallRule")
    assert answer["status"] == "NOT MEASURED" and "not exercised" in answer["value"]


# --- the 202 of the session routes and of an isolated submission (Ruling 187, V1) ---------------------------------

class _Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def test_a_submission_is_followed_through_the_status_until_it_is_no_longer_pending():
    clock = _Clock()
    answers = [OSError("connection reset"), {"phase": "starting", "submission": {"id": "S1", "phase": "pending"}},
               {"phase": "running", "submission": {"id": "S1", "phase": "done", "results": {"agent": {"status": 200}}}}]

    def status():
        a = answers.pop(0)
        if isinstance(a, Exception):
            raise a
        return a

    submission, polls, errors = smoke.follow_submission(status, "S1", bound=60, sleep=clock.sleep, clock=clock)
    assert submission["phase"] == "done" and polls == 3 and len(errors) == 1 and "connection reset" in errors[0]


def test_a_submission_that_never_ends_or_was_replaced_is_none():
    clock = _Clock()
    pending = {"phase": "running", "submission": {"id": "S1", "phase": "pending"}}
    assert smoke.follow_submission(lambda: pending, "S1", bound=10, sleep=clock.sleep, clock=clock)[0] is None
    other = {"phase": "running", "submission": {"id": "S2", "phase": "done"}}
    assert smoke.follow_submission(lambda: other, "S1", bound=10, sleep=clock.sleep, clock=clock)[0] is None


def test_the_wait_for_a_phase_ends_at_the_first_status_that_has_it_or_at_the_bound():
    clock = _Clock()
    answers = [{"phase": "starting"}, RuntimeError("GET answered 502"), {"phase": "running", "id": "N1"}]
    got = smoke.wait_status(lambda: (lambda a: (_ for _ in ()).throw(a) if isinstance(a, Exception) else a)(
        answers.pop(0)), lambda s: s.get("phase") != "starting", bound=60, sleep=clock.sleep, clock=clock)
    assert got == {"phase": "running", "id": "N1"}
    assert smoke.wait_status(lambda: {"phase": "starting"}, lambda s: False, bound=10, sleep=clock.sleep,
                             clock=clock) is None


def test_a_winrm_call_is_tried_once_more_after_a_connection_error_and_only_then():
    clock = _Clock()
    calls = []

    def flaky():
        calls.append(1)
        if len(calls) == 1:
            raise ConnectionResetError("reset by peer")
        return "ok"

    assert smoke.with_retry(flaky, sleep=clock.sleep) == "ok" and len(calls) == 2

    class WinRMTransportError(Exception):
        pass

    def transport():
        calls.append(2)
        raise WinRMTransportError("bad HTTP response")

    with pytest.raises(WinRMTransportError):
        smoke.with_retry(transport, sleep=clock.sleep)
    assert calls.count(2) == 2

    def refused():
        calls.append(3)
        raise RuntimeError("the script failed")

    with pytest.raises(RuntimeError):
        smoke.with_retry(refused, sleep=clock.sleep)
    assert calls.count(3) == 1, "only a connection error is tried again"


def test_an_artifact_fetch_that_fails_is_tried_once_more_and_every_fetch_goes_through_it():
    """Final review M8: the WinRM profile error of VM run 3 came back as an exception of `pull`, which `with_retry`
    does not take (it is no connection error)."""
    clock = _Clock()
    calls = []

    def pull(remote, local):
        calls.append((remote, local))
        if len(calls) == 1:
            raise RuntimeError("Registrierungsschluessel ... unzulaessiger Vorgang")
        return "winrm"

    assert smoke.pull_retried(pull, "C:\\x", "/tmp/x", sleep=clock.sleep) == "winrm" and len(calls) == 2

    def broken(remote, local):
        calls.append(remote)
        raise RuntimeError("still")

    with pytest.raises(RuntimeError):
        smoke.pull_retried(broken, "C:\\y", "/tmp/y", sleep=clock.sleep)
    assert calls.count("C:\\y") == 2, "once more, and only once"
    source = _script_source()
    run = source[source.index("class SmokeRun"):]
    assert "self.guest.pull(" not in run and run.count("pull_retried(self.guest.pull") >= 2


def test_without_a_python_that_has_dpkt_the_analysis_says_which_it_needs(tmp_path, monkeypatch):
    monkeypatch.setitem(__import__("sys").modules, "net_analyze", None)     # this interpreter without the packages
    result = smoke.analyze_capture(str(tmp_path / "c.pcap"), python=str(tmp_path / "no-python"))
    assert result["ran"] is False
    assert "dpkt" in result["error"] and "webui/.venv" in result["error"] and "requirements.txt" in result["error"]


def _script_source():
    with open(SCRIPT, encoding="utf-8") as f:
        return f.read()


def test_the_guest_calls_go_through_the_retry():
    source = _script_source()
    guest = source[source.index("class Guest:"):source.index("def utmctl_pull")]
    assert guest.count("with_retry(") >= 2 and "run_ps" in guest and "run_cmd" in guest


def test_the_run_expects_202_and_follows_the_submission_and_the_starts_and_stops():
    source = _script_source()
    run = source[source.index("    def isolated_run(self):"):source.index("    def fetch_report(self, last):")]
    assert "code == 202" in run and "follow_submission(" in run and '"done"' in run
    abort = source[source.index("    def forced_abort(self):"):source.index("    # the end")]
    assert "code == 202" in abort and "wait_status(" in abort
    emergency = source[source.index("    def emergency(self, why):"):source.index("    def remove_guest_dir(self):")]
    assert "wait_status(" in emergency


# --- the system proxy (Ruling 178, G1) ----------------------------------------------------------------------------

INTERNET = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"


def test_the_state_script_reads_the_proxy_values_by_name_from_both_registry_views():
    text = smoke.STATE_PS
    assert "[Microsoft.Win32.RegistryView]::Registry64" in text and "[Microsoft.Win32.RegistryView]::Registry32" in text
    for name in ("ProxySettingsPerUser", "ProxyEnable", "ProxyServer", "ProxyOverride", "DefaultConnectionSettings",
                 "SavedLegacySettings", "WinHttpSettings"):
        assert "'%s'" % name in text
    assert "$o.proxy" in text and "netsh" not in text           # values, never netsh winhttp show proxy's words
    entries = [{"view": "64", "key": INTERNET, "name": "ProxyServer", "type": "String", "data": "corp:3128"},
               {"view": "32", "key": INTERNET, "name": "ProxyEnable", "type": None, "data": None}]
    assert smoke.normalize_state(_raw(proxy=list(reversed(entries))))["proxy"] == \
        smoke.normalize_state(_raw(proxy=entries))["proxy"]
    assert smoke.normalize_state(_raw())["proxy"] == []


def test_the_proxy_is_seen_pointing_at_the_fake_internet_only_by_the_64_bit_proxyserver_value():
    ours = _state(proxy=[{"view": "64", "key": INTERNET, "name": "ProxyServer", "type": "String",
                          "data": "127.0.0.1:8899"}])
    assert smoke.proxy_is_ours(ours) and not smoke.proxy_is_ours(_state())
    assert smoke.leftovers(ours)["proxy"] is True and smoke.leftovers(_state())["proxy"] is False


def test_the_report_must_show_both_requests_through_the_system_proxy():
    checks = _by_name(smoke.report_checks(_report()))
    for name in ("WinINet", "WinHTTP"):
        [(ok, _value, mandatory)] = [v for k, v in checks.items() if "system proxy" in k and name in k]
        assert ok and mandatory
    report = _report()
    report["session"]["proxy"]["listener"]["names"] = [smoke.PROXY_CHECK_WINHTTP]
    checks = _by_name(smoke.report_checks(report))
    [(ok, _value, mandatory)] = [v for k, v in checks.items() if "system proxy" in k and "WinINet" in k]
    assert not ok and mandatory
    report["session"]["proxy"] = {"set": False, "error": "netsh failed", "listener": {"names": []}}
    report["session"]["cleanup"]["proxy_restored"] = False
    checks = _by_name(smoke.report_checks(report))
    failed = [k for k, (ok, _v, mandatory) in checks.items() if not ok and mandatory]
    assert any("was set" in k for k in failed) and any("given back" in k for k in failed)


def test_the_proxy_check_asks_once_through_wininet_and_once_through_winhttp():
    text = smoke.PROXY_CHECK_PS
    text.encode("ascii")
    assert "Invoke-WebRequest -UseBasicParsing" in text and "http://%s/" % smoke.PROXY_CHECK_WININET in text
    assert "WinHttp.WinHttpRequest.5.1" in text and "http://%s/" % smoke.PROXY_CHECK_WINHTTP in text
    assert smoke.PROXY_CHECK_WININET == "proxy-check.smoke-probe.example"
    assert "-Proxy" not in text                    # the system's proxy, not one given here


def test_the_run_asks_through_the_proxy_while_the_session_runs():
    source = _script_source()
    run = source[source.index("    def isolated_run(self):"):source.index("    def fetch_report(self, last):")]
    during = run[run.index('self.data["during"] = self.state("during-session")'):]
    assert "self.proxy_check()" in during.split("if time.time() > deadline")[0]


def test_the_dead_mans_switch_gives_the_proxy_back_only_when_it_still_points_at_the_fake_internet():
    import base64
    before = [{"view": "64", "key": INTERNET, "name": "ProxyServer", "type": None, "data": None},
              {"view": "32", "key": INTERNET + "\\Connections", "name": "WinHttpSettings", "type": "Binary",
               "data": "1800000000000000010000000000000000000000"}]
    text = smoke.deadman_script(7, True, before_proxy=before)
    text.encode("ascii")
    encoded = re.search(r"\$bp = '([A-Za-z0-9+/=]*)'", text).group(1)
    assert json.loads(base64.b64decode(encoded).decode("utf-8")) == before
    guard = "if ($now -eq '127.0.0.1:8899') {"
    assert text.count(guard) == 1
    branch = text[text.index(guard):]
    branch = branch[:branch.index("} else { Say ('system proxy left as it is")]
    outside = text.replace(branch, "")
    for call in (".SetValue(", ".DeleteValue("):
        assert call in branch and call not in outside
    assert "$bp = ''" in smoke.deadman_script(7, True)        # no BEFORE read: the proxy is left alone


def test_a_posture_refusal_of_the_submission_is_a_skip_with_its_reason_and_not_a_failure(monkeypatch):
    """Final review, M2: a box in the workbench posture refuses the probe's submission. That is the box's rule, not a
    broken pipeline: the run reports a skip with the server's sentence and does not acknowledge it by itself."""
    run = _run_with(_FakeGuest(), created=False)
    run.goarch = "arm64"
    monkeypatch.setattr(smoke, "build_probe", lambda out, goarch: __file__)
    sent = []
    refusal = {"error": "This box stands in the workbench posture: test signing is on.", "posture_refused": True,
               "stance": "workbench", "visible": ["testsigning"], "posture": {}}

    def submit(name, content, fields, timeout=180):
        sent.append(fields)
        return 409, refusal

    monkeypatch.setattr(run.web, "submit", submit)
    run.isolated_run()
    assert len(sent) == 1 and not any(name == "acknowledge_posture" for name, _ in sent[0])
    assert not [i for i in run.checks.items if not i["ok"] and i["mandatory"]], run.checks.items
    assert run.checks.skipped == [{"name": "the isolated run (POST /api/submit)", "reason": refusal["error"]}]
    assert run.data["skipped"] == run.checks.skipped
    assert run.session_live is False


def test_a_skip_is_printed_with_its_reason(capsys):
    checks = smoke.Checks()
    checks.skip("the isolated run", "the box stands in the workbench posture")
    assert "SKIP  the isolated run: the box stands in the workbench posture" in capsys.readouterr().out
    assert checks.items == []


def test_another_409_is_still_a_failure(monkeypatch):
    run = _run_with(_FakeGuest(), created=False)
    run.goarch = "arm64"
    monkeypatch.setattr(smoke, "build_probe", lambda out, goarch: __file__)
    monkeypatch.setattr(run.web, "submit", lambda *a, **kw: (409, {"error": "busy", "busy": True}))
    run.isolated_run()
    assert [i for i in run.checks.items if not i["ok"] and i["mandatory"]]
    assert run.checks.skipped == []
