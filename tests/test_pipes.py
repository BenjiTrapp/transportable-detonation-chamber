"""Named pipe signature catalog and name normalization."""

import json

import pipe_analysis
from pipe_analysis import (canonical_name, load_signatures, looks_random,
                           match_signature, normalize_for_key)


def test_canonical_name():
    for name in (r"\\.\pipe\msagent_12", "msagent_12", r"\msagent_12"):
        assert canonical_name(name) == r"\msagent_12"
    assert canonical_name(r"\\.\PIPE\MSSE-1-server") == r"\MSSE-1-server"


def test_normalize_for_key():
    assert normalize_for_key("status_4a3f9c") == r"\status_*"
    assert normalize_for_key("MSSE-1234-server") == r"\msse-*-server"
    assert normalize_for_key("{3F2504E0-4F89-11D3-9A0C-0305E82C3301}") == r"\*"


def _family(name, sigs):
    hit = match_signature(name, sigs)
    return hit["family"] if hit else None


def test_signature_catalog_matches_defaults():
    sigs = load_signatures(None)
    for name in (r"\msagent_5b", r"\postex_ab12", r"\status_33",
                 r"\MSSE-4242-server", r"\postex_ssh_1a"):
        assert _family(name, sigs) == "Cobalt Strike", name
    assert _family(r"\PSEXESVC", sigs) == "PsExec"
    msf = match_signature(r"\msf-pipe", sigs)
    assert msf["family"] == "Metasploit" and msf["match"] == "exact" and msf["weight"] == 3.0
    assert "reverse_named_pipe" in msf["note"]
    assert match_signature(r"\msf-pipe2", sigs) is None
    for name in (r"\paexec_x", r"\RemCom_communicaton", r"\csexecsvc"):
        assert _family(name, sigs) == "PAExec/RemCom/CSExec", name
    assert match_signature(r"\lsass", sigs) is None
    assert match_signature(r"\mojo.123.456", sigs) is None


def test_catalog_entries_are_well_formed_and_skip_svcctl():
    sigs = load_signatures(None)
    assert sigs
    for sig in sigs:
        assert set(sig) >= {"family", "pattern", "match", "weight", "note"}
        assert sig["match"] in ("prefix", "exact", "contains", "regex")
        assert sig["family"] and sig["note"]
    assert match_signature(r"\svcctl", sigs) is None


def test_invalid_regex_entry_is_skipped(tmp_path):
    path = tmp_path / "sigs.json"
    path.write_text(json.dumps([
        {"family": "Broken", "pattern": "(", "match": "regex", "weight": 1.0, "note": "bad"},
        {"family": "Good", "pattern": r"\good_", "match": "prefix", "weight": 2.0, "note": "ok"},
    ]))
    sigs = load_signatures(str(path))
    assert [s["family"] for s in sigs] == ["Good"]
    assert _family(r"\GOOD_1", sigs) == "Good"


def test_looks_random():
    assert looks_random(r"\a8f3c2e9b7d1f4e6") is True
    assert looks_random(r"\docker_engine") is False
    assert looks_random(r"\{3F2504E0-4F89-11D3-9A0C-0305E82C3301}") is True


BENIGN_PIPES = (
    r"\Winsock2\CatalogChangeListener-3e0-0",
    r"\dotnet-diagnostic-1234-5678-socket",
    r"\PIPE_EVENTROOT\CIMV2SCM EVENT PROVIDER",
    r"\chrome.sync.1234.5678.9a8b7c6d5e4f3a2b",
    r"\LOCAL\mojo.6084.10168.2399218213542766592",
)


def test_common_benign_pipes_are_not_random():
    for name in BENIGN_PIPES:
        assert looks_random(name) is False, name
    for name in (r"\5f2a9c1e7b3d48a6", r"\msagent_3fcef7", r"\Xk9qZ2mVb7Lw4Tn",
                 r"\jaccdpqnvbrrxlaf", r"\pipe-{3F2504E0-4F89-11D3-9A0C-0305E82C3301}",
                 r"\3F2504E0-4F89-11D3-9A0C-0305E82C3301"):
        assert looks_random(name) is True, name
    # Tokens, not the whole component: short hex and digit runs are counters/PIDs.
    for name in (r"\appsvc_4a3f", r"\InitShutdown", r"\AppContainerNamedObjects",
                 r"\svc-1234-567890123"):
        assert looks_random(name) is False, name


def test_benign_pipes_carry_no_family_and_can_be_baselined():
    for name in BENIGN_PIPES:
        assert pipe_analysis.is_benign_name(name), name
        res = pipe_analysis.analyze([_pipe_ev("create", 4072, name)], {"4072"}, _resolve, self_pid=1)
        assert res["pipes"][0]["flags"] == [] and res["pipes"][0]["family"] is None, name
        assert pipe_analysis.baseline_findings([_pipe_ev("create", 700, name)], self_pid=1), name
    assert not pipe_analysis.is_benign_name(r"\msagent_3fcef7")


def test_module_has_default_catalog_path():
    assert pipe_analysis.DEFAULT_SIGNATURES_PATH.endswith("pipe_signatures.json")


def test_signatures_are_json_serializable():
    sigs = load_signatures(None)
    json.dumps(sigs)
    json.dumps(match_signature(r"\MSSE-1-server", sigs))


def test_prefix_pattern_without_backslash_is_canonicalized(tmp_path):
    path = tmp_path / "sigs.json"
    path.write_text(json.dumps([
        {"family": "CS", "pattern": "postex_", "match": "prefix", "weight": 4.0, "note": "n"},
    ]))
    sigs = load_signatures(str(path))
    assert _family(r"\postex_1", sigs) == "CS"
    assert _family(r"\\.\pipe\POSTEX_1", sigs) == "CS"


def test_bad_weight_and_non_dict_entries_are_skipped(tmp_path, capsys):
    path = tmp_path / "sigs.json"
    path.write_text(json.dumps([
        "not a dict",
        {"family": "Bad", "pattern": r"\bad", "match": "exact", "weight": "high", "note": "n"},
        {"family": "Good", "pattern": r"\good", "match": "exact", "weight": "2.5", "note": "n"},
    ]))
    sigs = load_signatures(str(path))
    assert [s["family"] for s in sigs] == ["Good"]
    assert sigs[0]["weight"] == 2.5
    out = capsys.readouterr().out
    assert out.count("[pipe_analysis]") >= 2


def test_normalize_keeps_english_hex_words():
    for word in (r"\feedback", r"\dbaccess", r"\cafe"):
        assert normalize_for_key(word) == word
    assert normalize_for_key("status_4a3f9c") == r"\status_*"
    assert normalize_for_key("MSSE-1234-server") == r"\msse-*-server"
    assert normalize_for_key("{3F2504E0-4F89-11D3-9A0C-0305E82C3301}") == r"\*"


def test_sysmon_installer_switches_pipeevent_to_exclude():
    import os
    import re

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, "scripts", "install-sysmon.ps1"), encoding="utf-8") as fh:
        script = fh.read()

    # Existing PipeEvent elements (the include-mode block) are removed.
    assert re.search(r"SelectNodes\([^)]*PipeEvent", script)
    assert "RemoveChild" in script
    assert 'onmatch="exclude"' in script and "<PipeEvent" in script
    assert 'onmatch="include"' not in script.split("<PipeEvent", 1)[1].split("</PipeEvent>", 1)[0]

    block = script.split('<PipeEvent onmatch="exclude">', 1)[1].split("</PipeEvent>", 1)[0]
    rules = re.findall(r'<Rule groupRelation="and">(.*?)</Rule>', block, re.S)
    assert rules
    for rule in rules:
        assert "<Image" in rule
        assert "<PipeName" in rule
    pairs = {(re.findall(r"<Image[^>]*>([^<]+)</Image>", r)[-1].rsplit("\\", 1)[-1],
              re.search(r"<PipeName[^>]*>([^<]+)</PipeName>", r).group(1)) for r in rules}
    for image in ("chrome.exe", "msedge.exe"):
        assert (image, r"\mojo.") in pairs
        assert (image, r"\crashpad_") in pairs
    for pipe in (r"\srvsvc", r"\wkssvc"):
        assert ("svchost.exe", pipe) in pairs
    # Each pipe is anchored to the image that really creates it.
    assert ("lsass.exe", r"\lsass") in pairs and ("svchost.exe", r"\lsass") not in pairs
    assert ("services.exe", r"\ntsvcs") in pairs and ("svchost.exe", r"\ntsvcs") not in pairs
    for image, pipe in (("lsass.exe", r"\lsass"), ("services.exe", r"\ntsvcs")):
        assert f'<Image condition="is">C:\\Windows\\System32\\{image}</Image>' \
            f'<PipeName condition="begin with">{pipe}</PipeName>' in block
    assert any(img == "MsMpEng.exe" for img, _ in pairs)
    # No rule may exclude by pipe name alone.
    assert not re.search(r"<PipeEvent onmatch=\"exclude\">\s*<PipeName", script)

    # Post-processing applies to both install paths: before -c and before -i.
    calls = [m.start() for m in re.finditer(r"Set-PipeEventExclude\b", script)]
    assert len(calls) >= 3  # definition + two call sites
    assert script.index("-c $configPath") > calls[1]
    assert script.rindex("-i $configPath") > calls[-1]

    m = re.search(r"wevtutil sl Microsoft-Windows-Sysmon/Operational /ms:(\d+)", script)
    assert m and int(m.group(1)) >= 536870912


DEFENDER_PLATFORM = "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\"


def _sysmon_pipe_rules():
    import os
    import re
    import xml.etree.ElementTree as ET

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, "scripts", "install-sysmon.ps1"), encoding="utf-8") as fh:
        script = fh.read()
    m = re.search(r"\$pipeGroup = @'\r?\n(.*?)\r?\n'@", script, re.S)
    assert m, "pipe rule here-string not found"
    group = ET.fromstring(m.group(1))
    pipe_event = group.find("PipeEvent")
    assert pipe_event is not None and pipe_event.get("onmatch") == "exclude"
    return pipe_event.findall("Rule")


def test_sysmon_pipe_rules_are_anchored_to_image_paths():
    rules = _sysmon_pipe_rules()
    assert rules
    for rule in rules:
        assert rule.get("groupRelation") == "and"
        assert len(rule.findall("PipeName")) == 1
        images = rule.findall("Image")
        assert images
        for image in images:
            assert image.text.startswith("\\") or image.text[1:3] == ":\\", image.text
            if image.get("condition") == "end with":
                assert image.text.startswith("\\"), image.text

    def images_of(rule):
        return [(i.get("condition"), i.text) for i in rule.findall("Image")]

    msmpeng = [r for r in rules
               if any(t.lower().endswith("\\msmpeng.exe") for _, t in images_of(r))]
    assert msmpeng
    for rule in msmpeng:
        assert ("begin with", DEFENDER_PLATFORM) in images_of(rule)


# --- Sysmon EID 17/18 parsing and attribution --------------------------------

PIPE_XML = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
<System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>17</EventID>
<TimeCreated SystemTime='2026-11-04T10:00:01.1234567Z'/></System>
<EventData><Data Name='RuleName'>-</Data><Data Name='EventType'>CreatePipe</Data>
<Data Name='UtcTime'>2026-11-04 10:00:01.123</Data>
<Data Name='ProcessGuid'>{11111111-2222-3333-4444-555555555555}</Data>
<Data Name='ProcessId'>4072</Data><Data Name='PipeName'>\\msagent_5b</Data>
<Data Name='Image'>C:\\Users\\Public\\beacon.exe</Data><Data Name='User'>LAB\\analyst</Data>
</EventData></Event>"""


class _Proc:
    stdout, stderr, returncode = b"x", b"", 0


def test_parse_pipe_events(tdc, monkeypatch):
    seen = {}

    def fake_query(log, query=None, count=None, newest_first=True, timeout=30):
        seen["query"] = query
        return PIPE_XML, _Proc()

    monkeypatch.setattr(tdc, "_wevtutil_query", fake_query)
    events = tdc._read_sysmon_events(event_ids=[17, 18], max_events=10)
    assert "EventID=17" in seen["query"] and "EventID=18" in seen["query"]
    assert len(events) == 1
    ev = events[0]
    assert ev["type"] == "PipeCreated"
    assert ev["pipe"] == r"\msagent_5b"
    assert ev["event_type"] == "CreatePipe"
    assert ev["pid"] == "4072"
    assert ev["image"] == r"C:\Users\Public\beacon.exe"
    assert ev["user"] == r"LAB\analyst"
    assert ev["timestamp"]


def _pipe_ev(kind, pid, pipe, ts="2026-11-04T10:00:00+00:00", image="x.exe"):
    return {"type": "PipeCreated" if kind == "create" else "PipeConnected",
            "event_type": "CreatePipe" if kind == "create" else "ConnectPipe",
            "pid": str(pid), "pipe": pipe, "timestamp": ts, "image": image, "user": ""}


def _resolve(pid, ts):
    return str(pid)


def test_analyze_flags():
    events = [
        _pipe_ev("create", 4072, r"\msagent_5b", "2026-11-04T10:00:00+00:00", "beacon.exe"),
        _pipe_ev("connect", 5000, r"\msagent_5b", "2026-11-04T10:00:05+00:00", "rundll32.exe"),
    ]
    res = pipe_analysis.analyze(events, {"4072"}, _resolve, self_pid=1)
    assert {f["kind"] for f in res["evidence_findings"]} == {"pipe_c2_default", "pipe_cross_process"}
    assert len(res["pipes"]) == 1
    p = res["pipes"][0]
    assert p["pipe"] == r"\msagent_5b"
    assert p["family"] == "Cobalt Strike"
    assert p["note"]
    assert {"c2_default", "cross_process"} <= set(p["flags"])
    assert p["created_by"] == ["4072"]
    assert p["connected_by"] == ["5000"]
    assert p["first_seen"] == "2026-11-04T10:00:00+00:00"
    assert p["last_seen"] == "2026-11-04T10:00:05+00:00"


def test_analyze_sensitive_system_pipe():
    events = [_pipe_ev("connect", 4072, r"\svcctl")]
    res = pipe_analysis.analyze(events, {"4072"}, _resolve, self_pid=1)
    p = res["pipes"][0]
    assert "sensitive_system" in p["flags"]
    assert "c2_default" not in p["flags"]
    assert p["family"] is None


def test_analyze_ignores_own_proxy_and_pshost():
    events = [
        _pipe_ev("create", 4072, r"\PSHost.1.2.powershell"),
        _pipe_ev("create", 999, r"\msagent_aa"),
        _pipe_ev("connect", 999, r"\svcctl"),
        _pipe_ev("connect", 4072, r"\msagent_bb"),
        _pipe_ev("create", 999, r"\msagent_bb"),
    ]
    res = pipe_analysis.analyze(events, {"4072"}, _resolve, self_pid=999)
    names = [p["pipe"] for p in res["pipes"]]
    assert names == [r"\msagent_bb"]
    p = res["pipes"][0]
    assert p["created_by"] == [] and p["connected_by"] == ["4072"]
    assert "cross_process" not in p["flags"]


def test_anonymous_pipes_are_ignored():
    ev = _pipe_ev("create", 4072, "<Anonymous Pipe>")
    assert pipe_analysis.is_ignored(ev, self_pid=None)
    assert not pipe_analysis.is_ignored(_pipe_ev("create", 4072, r"\anonymous"), None)
    # A real pipe named like the placeholder arrives with a backslash and stays visible.
    assert not pipe_analysis.is_ignored(_pipe_ev("create", 4072, r"\<Anonymous Pipe>"), None)
    assert pipe_analysis.sysmon_pipe_name("<Anonymous Pipe>") == "<Anonymous Pipe>"
    assert pipe_analysis.sysmon_pipe_name(r"\<Anonymous Pipe>") == r"\<Anonymous Pipe>"
    assert pipe_analysis.sysmon_pipe_name(r"\\.\pipe\x") == r"\x"
    res = pipe_analysis.analyze([ev], {"4072"}, _resolve, self_pid=None)
    assert res["pipes"] == []


def test_unrelated_processes_are_not_attributed():
    events = [
        _pipe_ev("create", 4072, r"\status_12"),
        _pipe_ev("create", 6000, r"\msagent_99"),
        _pipe_ev("connect", 6001, r"\msagent_99"),
        _pipe_ev("connect", 6001, r"\svcctl"),
    ]
    res = pipe_analysis.analyze(events, {"4072"}, _resolve, self_pid=1)
    assert [p["pipe"] for p in res["pipes"]] == [r"\status_12"]
    p = res["pipes"][0]
    assert p["created_by"] == ["4072"] and "cross_process" not in p["flags"]


def test_analyze_random_name_and_case_insensitive_grouping():
    events = [
        _pipe_ev("create", 4072, r"\Xk9qZ2mVb7Lw4Tn"),
        _pipe_ev("connect", 4072, r"\xk9qz2mvb7lw4tn"),
    ]
    res = pipe_analysis.analyze(events, {"4072"}, _resolve, self_pid=1)
    assert len(res["pipes"]) == 1
    assert "random_name" in res["pipes"][0]["flags"]


def _local(h, m=0, s=0):
    import datetime
    return datetime.datetime(2026, 11, 4, h, m, s).astimezone().isoformat()


def test_pipe_activity_for_scopes_to_sample_subtree(tdc, monkeypatch):
    from conftest import make_sysmon_create

    procs = [
        make_sysmon_create(4072, _local(10, 0, 0), r"C:\Users\Public\sample.exe", 2964,
                       r"C:\DetonatorAgent\DetonatorAgent.exe"),
        make_sysmon_create(4100, _local(10, 0, 3), r"C:\Windows\System32\rundll32.exe", 4072),
        make_sysmon_create(6000, _local(9, 0, 0), r"C:\Windows\System32\svchost.exe", 1),
    ]
    pipes = [
        _pipe_ev("create", 4100, r"\msagent_5b", _local(10, 0, 4)),
        _pipe_ev("connect", 6000, r"\msagent_5b", _local(10, 0, 6)),
        _pipe_ev("create", 6000, r"\other", _local(10, 0, 7)),
        _pipe_ev("create", tdc.os.getpid(), r"\proxy_pipe", _local(10, 0, 8)),
    ]
    calls = []

    def fake_read(**kw):
        calls.append(kw)
        return list(pipes) if kw.get("event_ids") == [17, 18] else list(procs)

    monkeypatch.setattr(tdc, "_is_sysmon_running", lambda: True)
    monkeypatch.setattr(tdc, "_read_sysmon_events", fake_read)
    monkeypatch.setattr(tdc, "_load_submissions", lambda: [
        {"agent_pid": 4072, "timestamp": "2026-11-04T09:59:59", "sha256": "ab" * 32,
         "filename": "sample.exe"}])
    tdc._pipe_cache.clear()

    res = tdc._pipe_activity_for(4072, sha256="ab" * 32)
    assert res["available"] is True
    assert {f["kind"] for f in res["evidence_findings"]} == {"pipe_c2_default", "pipe_cross_process"}
    assert {f["process"] for f in res["evidence_findings"]} == {"x.exe"}
    assert [p["pipe"] for p in res["pipes"]] == [r"\msagent_5b"]
    p = res["pipes"][0]
    assert p["created_by"] == ["4100"] and p["connected_by"] == ["6000"]
    assert "cross_process" in p["flags"]
    q = [c for c in calls if c.get("event_ids") == [17, 18]][0]
    assert q["max_events"] == 2000
    assert tdc._to_epoch(q["until"]) - tdc._to_epoch(q["since"]) == 60 + tdc._AGENT_PID_WINDOW


def _filtering_read(tdc, procs, pipes, calls):
    """A `_read_sysmon_events` stand-in that honours the pid, pipe_names,
    since/until and max_events filters (newest first, like wevtutil /rd:true)."""

    def fake_read(**kw):
        calls.append(kw)
        if kw.get("event_ids") != [17, 18]:
            return list(procs)
        out = list(pipes)
        pids = kw.get("pid")
        if pids is not None:
            pids = {str(p) for p in (pids if isinstance(pids, (list, tuple, set)) else [pids])}
            out = [e for e in out if str(e["pid"]) in pids]
        if kw.get("pipe_names") is not None:
            out = [e for e in out if e["pipe"] in kw["pipe_names"]]
        lo, hi = tdc._to_epoch(kw.get("since")), tdc._to_epoch(kw.get("until"))
        out = [e for e in out if (lo is None or tdc._to_epoch(e["timestamp"]) >= lo)
               and (hi is None or tdc._to_epoch(e["timestamp"]) < hi)]
        out.sort(key=lambda e: tdc._to_epoch(e["timestamp"]), reverse=True)
        return out[:kw.get("max_events", 100)]
    return fake_read


def _scoped_setup(tdc, monkeypatch, procs, pipes):
    calls = []
    monkeypatch.setattr(tdc, "_is_sysmon_running", lambda: True)
    monkeypatch.setattr(tdc, "_read_sysmon_events", _filtering_read(tdc, procs, pipes, calls))
    monkeypatch.setattr(tdc, "_load_submissions", lambda: [
        {"agent_pid": 4072, "timestamp": "2026-11-04T09:59:59", "sha256": "ab" * 32,
         "filename": "sample.exe"}])
    tdc._pipe_cache.clear()
    tdc._process_map_cache["at"] = None
    return calls


def test_pipe_activity_queries_subtree_first_despite_unrelated_noise(tdc, monkeypatch):
    from conftest import make_sysmon_create

    procs = [
        make_sysmon_create(4072, _local(10, 0, 0), r"C:\Users\Public\sample.exe", 2964),
        make_sysmon_create(4100, _local(10, 0, 3), r"C:\Windows\System32\rundll32.exe", 4072),
        make_sysmon_create(6000, _local(9, 0, 0), r"C:\Windows\System32\svchost.exe", 1),
    ]
    noise = [_pipe_ev("create", 7000 + i % 50, rf"\noise{i}", _local(10, 1 + i // 100, i % 60))
             for i in range(2500)]
    pipes = [
        _pipe_ev("create", 4100, r"\msagent_5b", _local(10, 0, 4)),     # the oldest event
        _pipe_ev("connect", 6000, r"\msagent_5b", _local(10, 0, 6)),
        _pipe_ev("create", 4072, "\\it's", _local(10, 0, 7)),
    ] + noise
    calls = _scoped_setup(tdc, monkeypatch, procs, pipes)
    res = tdc._pipe_activity_for(4072, sha256="ab" * 32)
    assert res["available"] is True
    by = {p["pipe"]: p for p in res["pipes"]}
    assert set(by) == {r"\msagent_5b", "\\it's"}
    assert by[r"\msagent_5b"]["created_by"] == ["4100"]
    assert by[r"\msagent_5b"]["connected_by"] == ["6000"]           # found by name
    assert "cross_process" in by[r"\msagent_5b"]["flags"]
    pq = [c for c in calls if c.get("event_ids") == [17, 18]]
    by_pid = [c for c in pq if c.get("pid") is not None]
    by_name = [c for c in pq if c.get("pipe_names") is not None]
    assert by_pid and all(set(map(str, c["pid"])) <= {"4072", "4100"} for c in by_pid)
    # Quotes would break the XPath literal: such names are never queried.
    assert by_name and [n for c in by_name for n in c["pipe_names"]] == [r"\msagent_5b"]
    assert all(c.get("pid") is not None or c.get("pipe_names") is not None for c in pq)
    assert res["truncated"] is True                  # \it's peers could not be looked up


def test_pipe_activity_name_query_is_capped(tdc, monkeypatch):
    from conftest import make_sysmon_create

    procs = [make_sysmon_create(4072, _local(10, 0, 0), r"C:\Users\Public\sample.exe", 2964)]
    pipes = [_pipe_ev("create", 4072, rf"\p{i:02d}", _local(10, 0, i)) for i in range(30)]
    calls = _scoped_setup(tdc, monkeypatch, procs, pipes)
    res = tdc._pipe_activity_for(4072)
    assert len(res["pipes"]) == 30 and res["truncated"] is True
    names = [n for c in calls if c.get("pipe_names") for n in c["pipe_names"]]
    assert len(names) == tdc._PIPE_NAME_QUERY_MAX == 20
    assert names == [rf"\p{i:02d}" for i in range(20)]              # oldest first


def test_pipe_activity_until_is_bounded_by_subtree_exit(tdc, monkeypatch):
    from conftest import make_sysmon_create

    procs = [
        make_sysmon_create(4072, _local(10, 0, 0), r"C:\Users\Public\sample.exe", 2964),
        make_sysmon_create(4100, _local(10, 0, 3), r"C:\Windows\System32\rundll32.exe", 4072),
        {"event_id": 5, "pid": "4072", "timestamp": _local(10, 2, 0)},
        {"event_id": 5, "pid": "4100", "timestamp": _local(10, 5, 0)},
    ]
    pipes = [_pipe_ev("create", 4100, r"\msagent_5b", _local(10, 0, 4))]
    calls = _scoped_setup(tdc, monkeypatch, procs, pipes)
    res = tdc._pipe_activity_for(4072)
    assert [p["pipe"] for p in res["pipes"]] == [r"\msagent_5b"]
    pq = [c for c in calls if c.get("event_ids") == [17, 18]]
    assert pq and all(tdc._to_epoch(c["until"]) == tdc._to_epoch(_local(10, 5, 0)) + 60
                      for c in pq)

    # A process still running keeps the submission window.
    calls = _scoped_setup(tdc, monkeypatch, procs[:3], pipes)
    tdc._pipe_activity_for(4072)
    q = [c for c in calls if c.get("event_ids") == [17, 18]][0]
    assert tdc._to_epoch(q["until"]) - tdc._to_epoch(q["since"]) == 60 + tdc._AGENT_PID_WINDOW


def test_sysmon_xpath_pipe_names(tdc):
    q = tdc._sysmon_xpath([17, 18], pipe_names=[r"\a", r"\b c"])
    assert "EventData[Data[@Name='PipeName']='\\a' or Data[@Name='PipeName']='\\b c']" in q
    import pytest
    with pytest.raises(ValueError):
        tdc._sysmon_xpath([17], pipe_names=["\\x' or '1'='1"])


def test_pipe_activity_unavailable_without_sysmon(tdc):
    tdc._pipe_cache.clear()
    res = tdc._pipe_activity_for(4072)
    assert res["available"] is False
    assert res["pipes"] == [] and res["evidence_findings"] == []


def _pipe_activity_setup(tdc, monkeypatch, procs, pipes, sub_ts="2026-11-04T09:59:59"):
    calls = []

    def fake_read(**kw):
        calls.append(kw)
        return list(pipes) if kw.get("event_ids") == [17, 18] else list(procs)

    monkeypatch.setattr(tdc, "_is_sysmon_running", lambda: True)
    monkeypatch.setattr(tdc, "_read_sysmon_events", fake_read)
    monkeypatch.setattr(tdc, "_load_submissions", lambda: [
        {"agent_pid": 4072, "timestamp": sub_ts, "sha256": "ab" * 32, "filename": "sample.exe"}])
    tdc._pipe_cache.clear()
    return calls


def test_pid_reuse_main_path_excludes_later_holder(tdc, monkeypatch):
    from conftest import make_sysmon_create

    procs = [
        make_sysmon_create(4072, _local(10, 0, 0), r"C:\Users\Public\sample.exe", 2964),
        make_sysmon_create(4072, _local(11, 0, 0), r"C:\Windows\System32\notepad.exe", 700),
    ]
    pipes = [
        _pipe_ev("create", 4072, r"\msagent_aa", _local(10, 0, 5)),
        _pipe_ev("create", 4072, r"\msagent_bb", _local(11, 0, 5)),
    ]
    _pipe_activity_setup(tdc, monkeypatch, procs, pipes)
    res = tdc._pipe_activity_for(4072)
    assert [p["pipe"] for p in res["pipes"]] == [r"\msagent_aa"]
    assert res["pipes"][0]["created_by"][0].startswith("4072@")


def test_pid_reuse_fallback_excludes_later_holder(tdc, monkeypatch):
    from conftest import make_sysmon_create

    # The sample's ProcessCreate fell out of the map; a later holder of the PID is in it.
    procs = [make_sysmon_create(4072, _local(11, 0, 0), r"C:\Windows\System32\notepad.exe", 700)]
    pipes = [
        _pipe_ev("create", 4072, r"\msagent_aa", _local(10, 0, 5)),
        _pipe_ev("create", 4072, r"\msagent_bb", _local(11, 0, 5)),
    ]
    _pipe_activity_setup(tdc, monkeypatch, procs, pipes)
    res = tdc._pipe_activity_for(4072)
    assert [p["pipe"] for p in res["pipes"]] == [r"\msagent_aa"]


def test_fallback_rejects_older_holder_and_its_subtree(tdc, monkeypatch):
    from conftest import make_sysmon_create

    # Only an older holder of the PID (and its child) is in the map.
    procs = [
        make_sysmon_create(4072, _local(8, 0, 0), r"C:\Windows\System32\svchost.exe", 600),
        make_sysmon_create(4500, _local(8, 0, 1), r"C:\Windows\System32\conhost.exe", 4072),
    ]
    pipes = [
        _pipe_ev("create", 4500, r"\msagent_old", _local(10, 0, 2)),
        _pipe_ev("create", 4072, r"\msagent_aa", _local(10, 0, 5)),
    ]
    _pipe_activity_setup(tdc, monkeypatch, procs, pipes)
    res = tdc._pipe_activity_for(4072)
    assert [p["pipe"] for p in res["pipes"]] == [r"\msagent_aa"]


def test_cache_distinguishes_submissions_and_reports_truncation(tdc, monkeypatch):
    from conftest import make_sysmon_create

    procs = [make_sysmon_create(4072, _local(10, 0, 0), r"C:\Users\Public\sample.exe", 2964),
             make_sysmon_create(4072, _local(12, 0, 0), r"C:\Users\Public\other.exe", 2964)]
    pipes = [_pipe_ev("create", 4072, r"\msagent_aa", _local(10, 0, 5))] + \
        [_pipe_ev("create", 4072, r"\msagent_bb", _local(12, 0, 5))] * 1999
    _pipe_activity_setup(tdc, monkeypatch, procs, pipes)
    first = tdc._pipe_activity_for(4072)
    assert first["truncated"] is True
    assert [p["pipe"] for p in first["pipes"]] == [r"\msagent_aa"]
    monkeypatch.setattr(tdc, "_load_submissions", lambda: [
        {"agent_pid": 4072, "timestamp": "2026-11-04T11:59:59", "sha256": "ab" * 32}])
    second = tdc._pipe_activity_for(4072)
    assert [p["pipe"] for p in second["pipes"]] == [r"\msagent_bb"]


# --- Task 4: evidence, baseline and verdict -------------------------------

SAMPLE_IMG = r"C:\Users\Public\sample.exe"


def _pipe_finding(kind, pipe, process=SAMPLE_IMG, weight=None):
    from memory_evidence import MemoryFinding
    return MemoryFinding(source="sysmon-pipes", kind=kind, process=process, detail=pipe,
                         identity=(pipe_analysis.normalize_for_key(pipe),), weight=weight)


def test_analyze_emits_evidence_from_flags():
    events = [
        _pipe_ev("create", 4072, r"\msagent_5b", "2026-11-04T10:00:00+00:00", SAMPLE_IMG),
        _pipe_ev("connect", 5000, r"\msagent_5b", "2026-11-04T10:00:05+00:00", "rundll32.exe"),
    ]
    res = pipe_analysis.analyze(events, {"4072"}, _resolve, self_pid=1)
    kinds = {f["kind"]: f for f in res["evidence_findings"]}
    assert set(kinds) == {"pipe_c2_default", "pipe_cross_process"}
    c2 = kinds["pipe_c2_default"]
    assert c2["source"] == "sysmon-pipes"
    assert c2["base_weight"] == 4.0
    assert c2["process"] == "sample.exe" and c2["image_path"] == SAMPLE_IMG
    assert c2["key"] == _pipe_finding("pipe_c2_default", r"\msagent_5b")["key"]


def test_c2_pipe_alone_is_suspicious(tdc):
    ev = tdc.memory_evidence.score([_pipe_finding("pipe_c2_default", r"\msagent_5b", weight=4.0)])
    assert ev["label"] == "SUSPICIOUS"
    assert ev["score"] == 4.0


def test_c2_pipe_not_suppressed_by_baseline(tdc):
    f = _pipe_finding("pipe_c2_default", r"\msagent_5b", weight=4.0)
    tdc._memory_baseline.add([f])
    ev = tdc.memory_evidence.score([f], baseline=tdc._memory_baseline)
    assert ev["suppressed_count"] == 0
    assert ev["label"] == "SUSPICIOUS"


def test_baseline_suppresses_known_cross_process_pipe(tdc):
    base = pipe_analysis.baseline_findings(
        [_pipe_ev("create", 700, r"\appsvc_4a3f", image=SAMPLE_IMG)], self_pid=1)
    assert any(f["kind"] == "pipe_cross_process" for f in base)
    assert not any(f["kind"] == "pipe_c2_default" for f in base)
    tdc._memory_baseline.add(base)
    f = _pipe_finding("pipe_cross_process", r"\appsvc_9c21")
    ev = tdc.memory_evidence.score([f], baseline=tdc._memory_baseline)
    assert ev["suppressed_count"] == 1


def test_random_or_wildcard_baseline_pipes_never_suppress(tdc):
    base = pipe_analysis.baseline_findings([
        _pipe_ev("create", 700, r"\{1b2c3d4e-0000-1111-2222-333344445555}", image=SAMPLE_IMG),
        _pipe_ev("create", 700, r"\Xk9qZ2mVb7Lw4Tn", image=SAMPLE_IMG),
        _pipe_ev("create", 700, r"\1234", image=SAMPLE_IMG),
        _pipe_ev("create", 1, r"\appsvc_4a3f", image=SAMPLE_IMG),       # own process
        _pipe_ev("create", 700, r"\PSHost.1.2.powershell", image=SAMPLE_IMG),
    ], self_pid=1)
    assert base == []
    # Even a baseline that somehow holds the key does not hide a random name.
    f = _pipe_finding("pipe_random_name", r"\{9b2c3d4e-0000-1111-2222-333344445555}")
    tdc._memory_baseline.add([f])
    ev = tdc.memory_evidence.score([f], baseline=tdc._memory_baseline)
    assert ev["suppressed_count"] == 0


def test_pipe_corroborates_memory(tdc):
    from memory_evidence import MemoryFinding
    mem = MemoryFinding(source="aether", kind="memory_signature", process="sample.exe",
                        detail="x", identity=("c", "p"), weight=1.0)
    ev = tdc.memory_evidence.score([_pipe_finding("pipe_cross_process", r"\appsvc_4a3f"), mem])
    sig = [f for f in ev["findings"] if f["kind"] == "memory_signature"][0]
    assert "sysmon-pipes" in sig["corroborated_by"]


def test_collect_reads_named_pipes(tdc):
    f = _pipe_finding("pipe_c2_default", r"\msagent_5b", weight=4.0)
    assert tdc.memory_evidence.collect({"named_pipes": {"evidence_findings": [f]}}) == [f]


def test_detonation_results_include_named_pipes(tdc, client, monkeypatch):
    sub = {"agent_pid": 4242, "timestamp": "2026-10-20T10:00:00", "filename": "sample.exe",
           "file_path": SAMPLE_IMG, "sha256": "ab" * 32}
    monkeypatch.setattr(tdc, "_load_submissions", lambda: [sub])
    monkeypatch.setattr(tdc, "_fetch_many", lambda specs: {})
    monkeypatch.setattr(tdc, "_litterbox_online", lambda: False)
    monkeypatch.setattr(tdc, "_is_fibratus_running", lambda: False)
    monkeypatch.setattr(tdc, "_is_rustinel_running", lambda: False)
    monkeypatch.setattr(tdc, "_network_beaconing_for_pid", lambda pid: {"available": False})
    seen = {}

    def fake_pipes(pid, sha256=None, at=None):
        seen["args"] = (pid, sha256)
        return {"available": True, "truncated": False,
                "pipes": [{"pipe": r"\msagent_5b", "family": "Cobalt Strike", "note": "",
                           "created_by": ["4242"], "connected_by": [], "first_seen": "",
                           "last_seen": "", "flags": ["c2_default"]}],
                "evidence_findings": [_pipe_finding("pipe_c2_default", r"\msagent_5b", weight=4.0)]}

    monkeypatch.setattr(tdc, "_pipe_activity_for", fake_pipes)
    d = client.get(f"/api/detonation/results?pid=4242&sha256={'ab' * 32}").get_json()
    assert d["named_pipes"]["pipes"][0]["pipe"] == r"\msagent_5b"
    assert str(seen["args"][0]) == "4242" and seen["args"][1] == "ab" * 32
    assert any("sysmon-pipes" in r for r in d["verdict"]["reasons"])
    assert "named_pipes" in d["memory_evidence"]["sources_present"]


def test_sweep_baseline_adds_pipe_keys(tdc, monkeypatch):
    calls = []

    def fake_read(**kw):
        calls.append(kw)
        return [_pipe_ev("create", 700, r"\appsvc_4a3f", image=SAMPLE_IMG),
                _pipe_ev("connect", 701, r"\svcctl", image=r"C:\Windows\System32\services.exe"),
                _pipe_ev("create", 702, r"\msagent_5b", image=SAMPLE_IMG)]

    monkeypatch.setattr(tdc, "_read_sysmon_events", fake_read)
    monkeypatch.setattr(tdc, "_is_sysmon_running", lambda: True)
    monkeypatch.setattr(tdc, "_running_process_names", lambda: {})
    res = tdc._run_sweep(use_aether=False, use_processdump=False, capture_baseline=True)
    assert res["pipe_keys_added"] == 3      # appsvc_*, svcctl x2 kinds; msagent_5b none
    q = calls[0]
    assert q["event_ids"] == [17, 18]
    assert abs(tdc._to_epoch(q["since"]) - (tdc.time.time() - 1800)) < 60
    f = _pipe_finding("pipe_cross_process", r"\appsvc_9c21")
    assert tdc._memory_baseline.knows(f["key"])
    # The C2 pipe left no key, so a later detonation on it is fully scored.
    assert not tdc._memory_baseline.knows(_pipe_finding("pipe_cross_process", r"\msagent_5b")["key"])
    det = pipe_analysis.analyze([
        _pipe_ev("create", 4072, r"\msagent_5b", "2026-11-04T10:00:00+00:00", SAMPLE_IMG),
        _pipe_ev("connect", 5000, r"\msagent_5b", "2026-11-04T10:00:05+00:00", "rundll32.exe"),
    ], {"4072"}, _resolve, self_pid=1)
    ev = tdc.memory_evidence.score(det["evidence_findings"], baseline=tdc._memory_baseline)
    assert ev["suppressed_count"] == 0
    assert {f["kind"] for f in ev["findings"]} == {"pipe_c2_default", "pipe_cross_process"}
    scan = tdc._run_sweep(use_aether=False, use_processdump=False, capture_baseline=False)
    assert scan["pipe_keys_added"] is None


def test_c2_pipe_counts_once_across_sample_images(tdc):
    child = r"C:\Windows\System32\rundll32.exe"
    events = [
        _pipe_ev("connect", 4100, r"\msagent_5b", "2026-11-04T10:00:05+00:00", child),
        _pipe_ev("create", 4072, r"\msagent_5b", "2026-11-04T10:00:00+00:00", SAMPLE_IMG),
        _pipe_ev("connect", 6000, r"\msagent_5b", "2026-11-04T10:00:06+00:00", "svchost.exe"),
    ]
    res = pipe_analysis.analyze(events, {"4072", "4100"}, _resolve, self_pid=1)
    c2 = [f for f in res["evidence_findings"] if f["kind"] == "pipe_c2_default"]
    assert len(c2) == 1 and c2[0]["image_path"] == SAMPLE_IMG    # the creator
    cross = [f for f in res["evidence_findings"] if f["kind"] == "pipe_cross_process"]
    assert {f["process"] for f in cross} == {"sample.exe", "rundll32.exe"}
    ev = tdc.memory_evidence.score(res["evidence_findings"])
    assert ev["label"] == "SUSPICIOUS"


def test_c2_finding_falls_back_to_first_connecting_image():
    events = [
        _pipe_ev("connect", 4100, r"\msagent_5b", "2026-11-04T10:00:09+00:00", "late.exe"),
        _pipe_ev("connect", 4072, r"\msagent_5b", "2026-11-04T10:00:01+00:00", "early.exe"),
        _pipe_ev("create", 6000, r"\msagent_5b", "2026-11-04T10:00:00+00:00", "outside.exe"),
    ]
    res = pipe_analysis.analyze(events, {"4072", "4100"}, _resolve, self_pid=1)
    c2 = [f for f in res["evidence_findings"] if f["kind"] == "pipe_c2_default"]
    assert [f["process"] for f in c2] == ["early.exe"]


def test_catalog_weights_are_honoured_and_clamped(tmp_path, capsys):
    path = tmp_path / "sigs.json"
    path.write_text(json.dumps([
        {"family": "Zero", "pattern": r"\zero", "match": "exact", "weight": 0, "note": "n"},
        {"family": "None", "pattern": r"\none", "match": "exact", "note": "n"},
        {"family": "Huge", "pattern": r"\huge", "match": "exact", "weight": 9.0, "note": "n"},
        {"family": "Neg", "pattern": r"\neg", "match": "exact", "weight": -1, "note": "n"},
    ]))
    sigs = load_signatures(str(path))
    by = {s["family"]: s["weight"] for s in sigs}
    assert by["Zero"] == 0.0 and by["None"] is None and by["Neg"] == 0.0
    assert by["Huge"] == pipe_analysis.MAX_SIGNATURE_WEIGHT < pipe_analysis.VERDICT_MALICIOUS
    assert capsys.readouterr().out.count("clamped") == 2

    def c2_weight(pipe):
        res = pipe_analysis.analyze([_pipe_ev("create", 1, pipe)], {"1"}, _resolve,
                                    self_pid=0, signatures=sigs)
        return [f["base_weight"] for f in res["evidence_findings"]
                if f["kind"] == "pipe_c2_default"][0]

    assert c2_weight(r"\zero") == 0.0
    assert c2_weight(r"\none") == 4.0
    assert c2_weight(r"\huge") == pipe_analysis.MAX_SIGNATURE_WEIGHT


def _pipes_api_setup(tdc, monkeypatch, procs, pipes):
    calls = []

    def fake_read(**kw):
        calls.append(kw)
        return list(pipes) if kw.get("event_ids") == [17, 18] else list(procs)

    monkeypatch.setattr(tdc, "_is_sysmon_running", lambda: True)
    monkeypatch.setattr(tdc, "_read_sysmon_events", fake_read)
    return calls


def test_api_pipes_default_window(tdc, client, monkeypatch):
    import time
    calls = _pipes_api_setup(tdc, monkeypatch, [], [
        _pipe_ev("create", 4072, r"\msagent_5b", _local(10, 0, 1)),
        _pipe_ev("create", tdc.os.getpid(), r"\proxy_pipe", _local(10, 0, 2)),
        _pipe_ev("connect", 4072, r"\PSHost.1.2.powershell", _local(10, 0, 3)),
    ])
    body = client.get("/api/pipes").get_json()
    assert abs(tdc._to_epoch(body["since"]) - (time.time() - 3600)) < 30
    q = [c for c in calls if c.get("event_ids") == [17, 18]][0]
    assert q["since"] == body["since"]
    assert [e["pipe"] for e in body["events"]] == [r"\msagent_5b"]
    assert body["events"][0]["family"] == "Cobalt Strike"

    since = _local(9, 0, 0)
    body = client.get("/api/pipes", query_string={"since": since, "pid": "4072", "max": "7"}).get_json()
    assert body["since"] == since
    q = [c for c in calls if c.get("event_ids") == [17, 18]][-1]
    assert q["pid"] == 4072 and q["max_events"] == 7


def test_api_pipes_name_filter(tdc, client, monkeypatch):
    _pipes_api_setup(tdc, monkeypatch, [], [
        _pipe_ev("create", 4072, r"\msagent_5b", _local(10, 0, 1)),
        _pipe_ev("create", 4072, r"\MSSE-1-server", _local(10, 0, 2)),
        _pipe_ev("connect", 4072, r"\lsarpc", _local(10, 0, 3)),
    ])
    names = lambda q: [e["pipe"] for e in client.get("/api/pipes", query_string={"name": q}).get_json()["events"]]
    assert names("AGENT") == [r"\msagent_5b"]
    assert names("msse") == [r"\MSSE-1-server"]
    assert names(r"\\.\pipe\lsa") == [r"\lsarpc"]
    assert names(r"\agent") == []


def test_api_pipes_key_scopes_to_instance(tdc, client, monkeypatch):
    from conftest import make_sysmon_create

    procs = [
        make_sysmon_create(4072, _local(10, 0, 0), r"C:\Users\Public\sample.exe", 2964),
        make_sysmon_create(4072, _local(11, 0, 0), r"C:\Windows\System32\notepad.exe", 700),
    ]
    _pipes_api_setup(tdc, monkeypatch, procs, [
        _pipe_ev("create", 4072, r"\msagent_aa", _local(10, 0, 5)),
        _pipe_ev("create", 4072, r"\msagent_bb", _local(11, 0, 5)),
    ])
    old = next(k for k in tdc._build_full_process_map()[0] if k.startswith("4072@"))
    body = client.get("/api/pipes", query_string={"key": old, "since": _local(9)}).get_json()
    assert [(e["pipe"], e["key"]) for e in body["events"]] == [(r"\msagent_aa", old)]
    assert client.get("/api/pipes?key=999").status_code == 404


def test_graph_includes_pipes_of_subtree_only(tdc, client, monkeypatch):
    from conftest import make_sysmon_create

    procs = [
        make_sysmon_create(4072, _local(10, 0, 0), r"C:\Users\Public\sample.exe", 2964),
        make_sysmon_create(4100, _local(10, 0, 3), r"C:\Windows\System32\rundll32.exe", 4072),
        make_sysmon_create(6000, _local(9, 0, 0), r"C:\Windows\System32\svchost.exe", 1),
        # An earlier holder of the sample's PID.
        make_sysmon_create(4072, _local(8, 0, 0), r"C:\Windows\System32\conhost.exe", 1),
    ]
    pipes = [
        _pipe_ev("create", 4100, r"\msagent_5b", _local(10, 0, 4)),
        _pipe_ev("connect", 4072, r"\msagent_5b", _local(10, 0, 5)),
        _pipe_ev("connect", 6000, r"\msagent_5b", _local(10, 0, 6)),
        _pipe_ev("create", 4072, r"\old_holder", _local(8, 0, 5)),
        _pipe_ev("create", tdc.os.getpid(), r"\proxy_pipe", _local(10, 0, 8)),
    ]
    calls = _pipes_api_setup(tdc, monkeypatch, procs, pipes)
    body = client.get("/api/process-graph?pid=4072").get_json()
    assert body["root_pid"] == "4072"
    got = sorted((p["key"], p["pid"], p["pipe"], p["action"], p["family"]) for p in body["pipes"])
    assert got == [("4072", "4072", r"\msagent_5b", "connected", "Cobalt Strike"),
                   ("4100", "4100", r"\msagent_5b", "created", "Cobalt Strike")]
    assert all(p["timestamp"] for p in body["pipes"])
    pq = [c for c in calls if c.get("event_ids") == [17, 18]]
    assert pq and all(set(c["pid"]) <= {"4072", "4100"} for c in pq)
    assert tdc._to_epoch(pq[0]["since"]) == tdc._to_epoch(_local(10, 0, 0)) - 60


def test_graph_pipes_empty_without_sysmon(tdc, client):
    tdc.events_store["processes"] = {}
    from conftest import make_alert
    with tdc.store_lock:
        tdc.events_store["alerts"] = [make_alert(1, 4072, "2026-11-04T10:00:00Z", r"C:\x\a.exe")]
    body = client.get("/api/process-graph?pid=4072").get_json()
    assert body.get("pipes") == []


def test_sysmon_xpath_accepts_pid_list(tdc):
    q = tdc._sysmon_xpath([17, 18], pid=["4072", 4100])
    assert "Data[@Name='ProcessId']='4072' or Data[@Name='ProcessId']='4100'" in q
    assert tdc._sysmon_xpath([17], pid=4072).endswith("EventData[Data[@Name='ProcessId']='4072']]")


def test_graph_queries_ancestors_apart_with_their_own_window(tdc, client, monkeypatch):
    from conftest import make_sysmon_create

    me = tdc.os.getpid()
    procs = [
        make_sysmon_create(me, _local(5, 0, 0), r"C:\Python\python.exe", 1),
        make_sysmon_create(3000, _local(6, 0, 0), r"C:\Windows\explorer.exe", me),
        make_sysmon_create(4072, _local(10, 0, 0), r"C:\Users\Public\sample.exe", 3000,
                       r"C:\Windows\explorer.exe"),
        make_sysmon_create(4100, _local(10, 0, 3), r"C:\Windows\System32\rundll32.exe", 4072),
    ]
    pipes = [
        _pipe_ev("create", 3000, r"\explorer_pipe", _local(9, 0, 0)),
        _pipe_ev("create", 4100, r"\msagent_5b", _local(10, 0, 4)),
    ]
    calls = _pipes_api_setup(tdc, monkeypatch, procs, pipes)
    body = client.get("/api/process-graph?pid=4072").get_json()
    pq = [c for c in calls if c.get("event_ids") == [17, 18]]
    assert [sorted(c["pid"]) for c in pq] == [["4072", "4100"], ["3000"]]
    assert tdc._to_epoch(pq[0]["since"]) == tdc._to_epoch(_local(10, 0, 0)) - 60
    assert tdc._to_epoch(pq[1]["since"]) == tdc._to_epoch(_local(6, 0, 0)) - 60
    assert sorted(p["pipe"] for p in body["pipes"]) == [r"\explorer_pipe", r"\msagent_5b"]
    assert body["pipes_truncated"] is False and "pipes_error" not in body


def test_graph_pipes_truncated_and_error(tdc, client, monkeypatch):
    from conftest import make_sysmon_create

    procs = [
        make_sysmon_create(4072, _local(10, 0, 0), r"C:\Users\Public\sample.exe", 2964),
        make_sysmon_create(4100, _local(10, 0, 3), r"C:\Windows\System32\rundll32.exe", 4072),
    ]
    _pipes_api_setup(tdc, monkeypatch, procs, [{"error": "query failed"}])
    body = client.get("/api/process-graph?pid=4072").get_json()
    assert body["pipes"] == [] and body["pipes_error"] == "query failed"

    monkeypatch.setattr(tdc, "_GRAPH_PIPE_MAX_PIDS", 1)
    _pipes_api_setup(tdc, monkeypatch, procs, [])
    assert client.get("/api/process-graph?pid=4072").get_json()["pipes_truncated"] is True

    monkeypatch.setattr(tdc, "_GRAPH_PIPE_MAX_PIDS", 50)
    many = [_pipe_ev("create", 4072, rf"\p{i}", _local(10, 0, 5)) for i in range(2000)]
    _pipes_api_setup(tdc, monkeypatch, procs, many)
    assert client.get("/api/process-graph?pid=4072").get_json()["pipes_truncated"] is True


def test_api_pipes_rejects_invalid_input(tdc, client, monkeypatch):
    _pipes_api_setup(tdc, monkeypatch, [], [])
    assert client.get("/api/pipes?pid=abc").status_code == 400
    assert client.get("/api/pipes?since=yesterday").status_code == 400
    assert client.get("/api/pipes?until=nope").status_code == 400
    assert client.get("/api/pipes?pid=4072").status_code == 200


def test_api_pipes_key_defaults_to_instance_lifetime(tdc, client, monkeypatch):
    from conftest import make_sysmon_create

    procs = [
        make_sysmon_create(4072, _local(10, 0, 0), r"C:\Users\Public\sample.exe", 2964),
        make_sysmon_create(4072, _local(11, 0, 0), r"C:\Windows\System32\notepad.exe", 700),
    ]
    calls = _pipes_api_setup(tdc, monkeypatch, procs, [])
    old = next(k for k in tdc._build_full_process_map()[0] if k.startswith("4072@"))
    body = client.get("/api/pipes", query_string={"key": old}).get_json()
    q = [c for c in calls if c.get("event_ids") == [17, 18]][-1]
    assert tdc._to_epoch(body["since"]) == tdc._to_epoch(q["since"]) == tdc._to_epoch(_local(10)) - 60
    assert tdc._to_epoch(q["until"]) == tdc._to_epoch(_local(11)) + 60
    client.get("/api/pipes", query_string={"key": "4072"})
    q = [c for c in calls if c.get("event_ids") == [17, 18]][-1]
    assert tdc._to_epoch(q["since"]) == tdc._to_epoch(_local(11)) - 60 and q["until"] is None
