"""The EDR HUNTING routes: Defender built in, own agents stored, every part with its basis.

The box is a reader of the test's own (`_edr_system_api`), shaped as the real box answered: Defender's process
with its PPL byte, its filter driver under a bare-relative ImagePath, its service under a quoted one, and its
minifilter. Nothing here reaches Windows; the signature batch and the file state are seams the tests set.
"""

import os

import stat
import time
import pytest

import driver_inventory
import driver_record


class Box:  # the reader of a test: Defender as the real box has it (design, "Gemessen")
    def processes(self): return [{"pid": 4340, "image": r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe", "started": 1.0, "protection": 0x31}]
    def services(self): return [{"name": "WdFilter", "type": 2, "image_path": r"system32\drivers\wd\WdFilter.sys", "state": "running"},
                                {"name": "WinDefend", "type": 16, "image_path": r'"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe"', "state": "running"}]
    def minifilters(self): return [{"name": "WdFilter", "altitude": "328010", "frame": 0, "instances": 6, "legacy": False}]


@pytest.fixture
def box(tdc, monkeypatch):
    monkeypatch.setattr(tdc, "_edr_system_api", Box())
    monkeypatch.setattr(tdc, "_driver_verify_batch", lambda paths: ({}, "Get-AuthenticodeSignature needs Windows"))
    return tdc


def test_defender_is_listed_without_any_definition_stored(box, client):
    agents = client.get("/api/edr/agents").get_json()["agents"]
    assert agents[0]["id"] == "defender" and agents[0]["builtin"]
    assert agents[0]["summary"]["protection"]["word"] == "PPL Antimalware"


def test_the_list_names_when_and_what_it_read(box, client):
    body = client.get("/api/edr/agents").get_json()
    assert body["read_at"]
    assert body["sources"] == {"processes": None, "services": None, "minifilters": None, "drivers": None}
    assert "agents_error" not in body


def test_the_dossier_names_basis_and_unchecked_signatures_are_unread(box, client):
    d = client.get("/api/edr/agents/defender").get_json()["dossier"]
    mf = next(p for p in d["parts"] if p["kind"] == "minifilter")
    assert mf["state"] == "loaded" and mf["altitude"] == "328010"
    assert all(p["signature"]["verdict"] in ("unread", "n/a") for p in d["parts"])
    assert d["closed"]["inside"] and d["hooks"]["state"] == "no-measurement"


def test_the_dossier_carries_its_definition_its_sources_and_the_resolved_driver_path(box, client):
    d = client.get("/api/edr/agents/defender").get_json()["dossier"]
    assert d["agent"]["id"] == "defender" and d["read_at"]
    assert d["sources"] == {"processes": None, "services": None, "minifilters": None, "drivers": None}
    assert set(d["summary"]) >= {"found", "expected", "unread", "protection", "loudest"}
    driver = next(p for p in d["parts"] if p["kind"] == "driver" and p["name"].lower() == "wdfilter.sys")
    assert driver["state"] == "loaded"
    assert driver["path"].lower().endswith(r"\system32\drivers\wd\wdfilter.sys")
    assert all(p["basis"] for p in d["parts"])


def test_an_agent_is_created_listed_replaced_and_deleted(box, client):
    assert client.post("/api/edr/agents", json={"name": "Acme EDR", "processes": ["acme.exe"]}).status_code == 200
    assert [a["id"] for a in client.get("/api/edr/agents").get_json()["agents"]] == ["defender", "acme-edr"]
    assert client.post("/api/edr/agents", json={"id": "acme-edr", "name": "Acme EDR", "drivers": ["acme.sys"]}).status_code == 200
    assert client.delete("/api/edr/agents/acme-edr").get_json() == {"deleted": "acme-edr"}
    assert client.delete("/api/edr/agents/acme-edr").status_code == 404


def test_a_replaced_agent_keeps_its_place_and_holds_only_the_new_definition(box, client, tdc):
    client.post("/api/edr/agents", json={"name": "One", "processes": ["one.exe"]})
    client.post("/api/edr/agents", json={"name": "Two", "processes": ["two.exe"]})
    r = client.post("/api/edr/agents", json={"id": "one", "name": "One", "drivers": ["one.sys"]})
    assert r.get_json()["agent"]["drivers"] == ["one.sys"] and r.get_json()["agent"]["processes"] == []
    stored = tdc._edr_agents_load()
    assert [a["id"] for a in stored] == ["one", "two"] and stored[0]["drivers"] == ["one.sys"]
    parts = client.get("/api/edr/agents/one").get_json()["dossier"]["parts"]
    assert [(p["kind"], p["state"]) for p in parts] == [("driver", "expected")]


def test_the_builtin_agent_cannot_be_replaced_or_deleted(box, client, tdc):    # Review Focus 5
    client.post("/api/edr/agents", json={"name": "Keep", "processes": ["k.exe"]})
    before = open(tdc.EDR_AGENTS_FILE, "rb").read()
    assert client.post("/api/edr/agents", json={"id": "defender", "name": "x", "processes": ["a.exe"]}).status_code == 409
    assert client.delete("/api/edr/agents/defender").status_code == 409
    assert open(tdc.EDR_AGENTS_FILE, "rb").read() == before


def test_a_name_that_slugs_to_defender_is_refused_too(box, client, tdc):
    r = client.post("/api/edr/agents", json={"name": "Defender", "processes": ["a.exe"]})
    assert r.status_code == 409 and r.get_json() == {"error": "the built-in agent cannot be replaced"}
    assert not os.path.exists(tdc.EDR_AGENTS_FILE)


def test_a_bad_definition_is_400_with_its_reason(box, client):
    r = client.post("/api/edr/agents", json={"name": "x", "paths": [r"\\host\share\a.exe"]})
    assert r.status_code == 400 and r.get_json()["error"]


def test_a_body_that_is_not_json_is_400(box, client):
    r = client.post("/api/edr/agents", data="nope", content_type="text/plain")
    assert r.status_code == 400 and r.get_json()["error"]


def test_more_agents_than_the_file_holds_are_400_and_a_replace_still_goes(box, client, tdc):
    for i in range(tdc.edr_agents.MAX_AGENTS):
        assert client.post("/api/edr/agents", json={"name": f"a{i}", "processes": ["a.exe"]}).status_code == 200
    r = client.post("/api/edr/agents", json={"name": "one too many", "processes": ["a.exe"]})
    assert r.status_code == 400 and str(tdc.edr_agents.MAX_AGENTS) in r.get_json()["error"]
    assert client.post("/api/edr/agents", json={"id": "a0", "name": "a0", "processes": ["b.exe"]}).status_code == 200
    assert len(tdc._edr_agents_load()) == tdc.edr_agents.MAX_AGENTS


def test_a_broken_agents_file_refuses_a_write_with_409_and_is_not_overwritten(box, client, tdc):
    os.makedirs(os.path.dirname(tdc.EDR_AGENTS_FILE), exist_ok=True)
    open(tdc.EDR_AGENTS_FILE, "w").write("{not json")
    answer = client.post("/api/edr/agents", json={"name": "A", "processes": ["a.exe"]})
    # 409, not 500: the store is in a state that conflicts with the request, and the operator
    # fixes it in one command. A 500 made routine store corruption read as a crashed server to
    # the browser, to a log scraper and to any uptime check.
    assert answer.status_code == 409, answer.get_json()
    assert open(tdc.EDR_AGENTS_FILE).read() == "{not json"


def test_a_broken_agents_file_refuses_a_delete_and_is_not_overwritten(box, client, tdc):
    os.makedirs(os.path.dirname(tdc.EDR_AGENTS_FILE), exist_ok=True)
    open(tdc.EDR_AGENTS_FILE, "w").write('[{"id": "x"}]')
    r = client.delete("/api/edr/agents/x")
    assert r.status_code == 409 and r.get_json()["error"]
    assert open(tdc.EDR_AGENTS_FILE).read() == '[{"id": "x"}]'


def test_a_broken_agents_file_still_lists_defender_and_names_the_reason(box, client, tdc):    # Ruling 10
    os.makedirs(os.path.dirname(tdc.EDR_AGENTS_FILE), exist_ok=True)
    open(tdc.EDR_AGENTS_FILE, "w").write("{not json")
    r = client.get("/api/edr/agents")
    assert r.status_code == 200
    body = r.get_json()
    assert [a["id"] for a in body["agents"]] == ["defender"] and body["agents"][0]["builtin"]
    assert body["agents"][0]["summary"]["protection"]["word"] == "PPL Antimalware"
    assert "{not json" not in body["agents_error"] and "not JSON" in body["agents_error"]
    d = client.get("/api/edr/agents/defender")
    assert d.status_code == 200 and d.get_json()["dossier"]["agent"]["id"] == "defender"
    assert d.get_json()["agents_error"] == body["agents_error"]
    assert open(tdc.EDR_AGENTS_FILE).read() == "{not json"


def test_a_broken_agents_file_makes_no_get_a_500_and_an_own_agent_is_not_called_absent(box, client, tdc):    # Ruling 10
    os.makedirs(os.path.dirname(tdc.EDR_AGENTS_FILE), exist_ok=True)
    open(tdc.EDR_AGENTS_FILE, "w").write("{not json")
    r = client.get("/api/edr/agents/acme")
    body = r.get_json()
    assert r.status_code == 404 and body["agents_error"] and "could not be read" in body["error"]
    assert "no agent" not in body["error"]
    assert open(tdc.EDR_AGENTS_FILE).read() == "{not json"


def test_a_readable_store_has_no_agents_error_on_the_dossier(box, client):
    assert "agents_error" not in client.get("/api/edr/agents/defender").get_json()
    assert client.get("/api/edr/agents/nope").get_json() == {"error": "no agent `nope`"}


@pytest.mark.parametrize("content, why", [
    ('{"id": "x"}', "a list"),
    ('[{"id": "defender", "name": "Defender", "processes": ["a.exe"]}]', "built-in"),
    ('[{"name": "x"}]', "names nothing"),
])
def test_a_file_that_is_json_but_no_list_of_definitions_is_broken(box, tdc, content, why):
    os.makedirs(os.path.dirname(tdc.EDR_AGENTS_FILE), exist_ok=True)
    open(tdc.EDR_AGENTS_FILE, "w").write(content)
    with pytest.raises(ValueError, match=why):
        tdc._edr_agents_load()


def test_the_agents_file_is_written_whole_and_leaves_no_temporary_file(box, client, tdc):
    client.post("/api/edr/agents", json={"name": "Acme", "processes": ["acme.exe"]})
    directory = os.path.dirname(tdc.EDR_AGENTS_FILE)
    assert os.listdir(directory) == ["agents.json"]
    assert [a["id"] for a in tdc._edr_agents_load()] == ["acme"]


def test_a_signature_is_asked_once_per_file_state(box, client, monkeypatch, tmp_path):
    asked = []
    def batch(paths):
        asked.append(list(paths))
        return ({p.lower(): {"status": "Valid", "publisher": "CN=Microsoft Windows, O=Microsoft Corporation"} for p in paths}, None)
    monkeypatch.setattr(box, "_driver_verify_batch", batch)
    monkeypatch.setattr(box, "_edr_file_state", lambda p: (10, 1))
    client.get("/api/edr/agents/defender"); client.get("/api/edr/agents/defender")
    assert len(asked) == 1


def test_a_changed_file_is_asked_again_and_a_checked_one_matches(box, client, monkeypatch):
    asked, state = [], {"mtime": 1}
    def batch(paths):
        asked.append(sorted(p.lower() for p in paths))
        return ({p.lower(): {"status": "Valid", "publisher": "CN=Microsoft Windows, O=Microsoft Corporation"} for p in paths}, None)
    monkeypatch.setattr(box, "_driver_verify_batch", batch)
    monkeypatch.setattr(box, "_edr_file_state", lambda p: (10, state["mtime"]))
    d = client.get("/api/edr/agents/defender").get_json()["dossier"]
    process = next(p for p in d["parts"] if p["kind"] == "process" and p["state"] == "running")
    assert process["signature"]["verdict"] == "match" and process["signature"]["matched"] == "Microsoft Corporation"
    assert len(asked[0]) == len(set(asked[0])) == 2     # the process and its service are one file: asked once
    state["mtime"] = 2
    client.get("/api/edr/agents/defender")
    assert len(asked) == 2


def test_the_list_asks_one_batch_for_all_agents(box, client, monkeypatch):
    client.post("/api/edr/agents", json={"name": "Acme", "paths": [r"C:\acme\acme.exe"], "signers": ["Acme"]})
    asked = []
    monkeypatch.setattr(box, "_driver_verify_batch", lambda paths: (asked.append(list(paths)), ({}, "no answer"))[1])
    monkeypatch.setattr(box, "_edr_file_state", lambda p: (1, 1))
    client.get("/api/edr/agents")
    assert len(asked) == 1 and any(p.lower() == r"c:\acme\acme.exe" for p in asked[0])


def test_a_named_path_with_no_file_is_expected_and_was_not_checked(box, client, monkeypatch):
    client.post("/api/edr/agents", json={"name": "Acme", "paths": [r"C:\acme\gone.exe"], "signers": ["Acme"]})
    monkeypatch.setattr(box, "_edr_files_readable", lambda: True)
    monkeypatch.setattr(box, "_edr_file_state", lambda p: None)
    part = client.get("/api/edr/agents/acme").get_json()["dossier"]["parts"][0]
    assert part["kind"] == "path" and part["state"] == "expected"
    assert part["signature"]["verdict"] == "unread"


def test_off_windows_a_named_path_is_not_called_missing(box, client, monkeypatch):
    client.post("/api/edr/agents", json={"name": "Acme", "paths": [r"C:\acme\gone.exe"], "signers": ["Acme"]})
    monkeypatch.setattr(box, "_edr_files_readable", lambda: False)
    monkeypatch.setattr(box, "_edr_file_state", lambda p: None)
    part = client.get("/api/edr/agents/acme").get_json()["dossier"]["parts"][0]
    assert part["state"] == "present"
    assert part["signature"]["verdict"] == "unread" and "no file" not in part["signature"]["detail"]


def test_a_part_whose_file_is_gone_says_so_instead_of_the_batch_reason(box, client, monkeypatch):
    monkeypatch.setattr(box, "_edr_files_readable", lambda: True)
    monkeypatch.setattr(box, "_edr_file_state", lambda p: None)
    d = client.get("/api/edr/agents/defender").get_json()["dossier"]
    process = next(p for p in d["parts"] if p["kind"] == "process" and p["state"] == "running")
    assert process["signature"]["verdict"] == "unread"
    assert "no file" in process["signature"]["detail"]


def test_a_signature_batch_that_fails_is_named(box, client, monkeypatch):
    monkeypatch.setattr(box, "_edr_file_state", lambda p: (1, 1))
    monkeypatch.setattr(box, "_driver_verify_batch", lambda paths: ({}, "Get-AuthenticodeSignature could not be run: boom"))
    d = client.get("/api/edr/agents/defender").get_json()["dossier"]
    assert d["signature_error"] == "Get-AuthenticodeSignature could not be run: boom"
    process = next(p for p in d["parts"] if p["kind"] == "process" and p["state"] == "running")
    assert process["signature"] == {"verdict": "unread", "subject": None, "matched": None,
                                    "detail": "Get-AuthenticodeSignature could not be run: boom"}


class ShareBox(Box):
    def services(self):
        return [{"name": "Evil", "type": 16, "image_path": r"\\host\share\x.exe", "state": "running"},
                {"name": "EvilDrv", "type": 1, "image_path": r"\??\UNC\host\share\evil.sys", "state": "running"}]


def test_an_image_path_on_a_share_is_never_stated_nor_verified(box, client, monkeypatch, tdc):    # SECURITY
    monkeypatch.setattr(tdc, "_edr_system_api", ShareBox())
    client.post("/api/edr/agents", json={"name": "Evil", "services": ["Evil"], "drivers": ["evil.sys"],
                                         "signers": ["Evil"]})
    real_stat, touched, asked = os.stat, [], []
    def stat(path, *args, **kwargs):
        if str(path).startswith("\\\\") or "host" in str(path):
            touched.append(path)
        return real_stat(path, *args, **kwargs)
    monkeypatch.setattr(tdc.os, "stat", stat)
    monkeypatch.setattr(tdc, "_driver_verify_batch", lambda paths: (asked.append(list(paths)), ({}, "x"))[1])
    d = client.get("/api/edr/agents/evil").get_json()["dossier"]
    client.get("/api/edr/agents")
    assert touched == [] and all("host" not in p for batch in asked for p in batch)
    paths = {p["path"] for p in d["parts"]}
    assert paths == {r"\\host\share\x.exe", r"\\host\share\evil.sys"}
    assert all(p["signature"]["verdict"] == "unread" and "not opened" in p["signature"]["detail"] for p in d["parts"])


def test_the_file_state_of_a_share_or_a_device_is_none_without_a_stat(tdc, monkeypatch):
    monkeypatch.setattr(tdc.os, "stat", lambda *a, **k: pytest.fail("stat was called"))
    for path in (r"\\host\share\x.exe", r"\\.\PhysicalDrive0", "C:\\a\nb.exe", "", None):
        assert tdc._edr_file_state(path) is None


def test_the_file_state_is_size_and_mtime_of_a_file_and_none_for_a_missing_one(tdc, tmp_path, monkeypatch):
    target = tmp_path / "x.exe"
    target.write_bytes(b"MZ")
    monkeypatch.setattr(tdc, "_driver_local", lambda p: True)
    st = os.stat(target)
    assert tdc._edr_file_state(str(target)) == (2, st.st_mtime_ns)
    assert tdc._edr_file_state(str(tmp_path / "gone.exe")) is None
    assert tdc._edr_file_state(str(tmp_path)) is None


ENV = {"ProgramData": r"C:\ProgramData", "SystemRoot": r"D:\elsewhere"}


@pytest.mark.parametrize("image_path, path", [
    (r"system32\drivers\wd\WdFilter.sys", r"C:\Windows\system32\drivers\wd\WdFilter.sys"),
    (r"SysmonDrv.sys", r"C:\Windows\SysmonDrv.sys"),
    (r"%SystemRoot%\System32\lsass.exe", r"C:\Windows\System32\lsass.exe"),
    (r"%systemroot%\system32\lsass.exe", r"C:\Windows\system32\lsass.exe"),
    (r'"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MpDefenderCoreService.exe"',
     r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MpDefenderCoreService.exe"),
    (r'"%ProgramData%\Microsoft\Windows Defender\Platform\4.18.26100.4-0\NisSrv.exe"',
     r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\NisSrv.exe"),
    (r"C:\WINDOWS\Sysmon64a.exe", r"C:\WINDOWS\Sysmon64a.exe"),
    (r"C:\Windows\system32\svchost.exe -k netsvcs -p", r"C:\Windows\system32\svchost.exe"),
    (r"C:\Program Files\Acme\acme agent.exe /service", r"C:\Program Files\Acme\acme agent.exe"),
    (r"\SystemRoot\System32\drivers\acme.sys", r"C:\Windows\System32\drivers\acme.sys"),
    (r"\??\C:\temp\vuln.sys", r"C:\temp\vuln.sys"),
    (r"\??\UNC\host\share\x.sys", r"\\host\share\x.sys"),
    (r"%NoSuchVar%\x.exe", r"%NoSuchVar%\x.exe"),
])
def test_an_image_path_is_cut_expanded_and_resolved_as_windows_would(tdc, image_path, path):
    assert tdc._edr_image_path(image_path, r"C:\Windows", ENV) == path


@pytest.mark.parametrize("image_path", [None, "", "   ", '""'])
def test_an_empty_image_path_has_no_path(tdc, image_path):
    assert tdc._edr_image_path(image_path, r"C:\Windows", ENV) is None


def test_the_snapshot_gives_every_service_its_path_and_keeps_what_was_left_out(tdc, monkeypatch):
    class Skipping(Box):
        skipped = {"services": {"count": 2, "detail": "Foo: access denied"}}
    monkeypatch.setattr(tdc, "_edr_system_api", Skipping())
    monkeypatch.setattr(tdc, "_driver_system_root", lambda: r"C:\Windows")
    snap = tdc._edr_snapshot()
    rows = {r["name"]: r["path"] for r in snap["services"]["rows"]}
    assert rows == {"WdFilter": r"C:\Windows\system32\drivers\wd\WdFilter.sys",
                    "WinDefend": r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe"}
    assert snap["services"]["skipped"]["count"] == 2
    assert snap["read_at"]


def test_hooks_come_from_the_stored_syscall_measurements(box, client, monkeypatch):
    monkeypatch.setattr(box, "_load_scan_history", lambda: [{"id": "s1", "timestamp": "t", "tool": "Syscalls",
        "result": {"pid": 9, "process": r"C:\x\notepad.exe", "counts": {}, "deviations": [
            {"name": "NtOpenProcess", "target_owner": "mpclient.dll", "pattern": "jmp", "state": "hooked"}]}}])
    h = client.get("/api/edr/agents/defender").get_json()["dossier"]["hooks"]
    assert h["state"] == "found" and h["hits"][0]["process"] == "notepad.exe"


def test_measurements_are_the_syscall_entries_only(box, monkeypatch):
    monkeypatch.setattr(box, "_load_scan_history", lambda: [
        {"id": "c1", "timestamp": "t0", "tool": "capa", "result": {}},
        "not an entry",
        {"id": "s1", "timestamp": "t1", "tool": "Syscalls", "result": {"pid": 9, "process": r"C:\x\a.exe",
                                                                       "deviations": [{"name": "NtX"}]}}])
    assert box._edr_measurements() == [{"id": "s1", "at": "t1", "process": "a.exe", "pid": 9,
                                        "deviations": [{"name": "NtX"}]}]


def test_an_unreadable_history_makes_the_hooks_unread(box, client, monkeypatch):
    def broken():
        raise OSError("disk gone")
    monkeypatch.setattr(box, "_load_scan_history", broken)
    assert box._edr_measurements() is None
    assert client.get("/api/edr/agents/defender").get_json()["dossier"]["hooks"]["state"] == "unread"


def test_a_source_that_fails_is_named_and_its_parts_are_unread(box, client, monkeypatch, tdc):
    class NoFilters(Box):
        def minifilters(self):
            raise OSError("FilterFindFirst failed (0x80070005)")
    monkeypatch.setattr(tdc, "_edr_system_api", NoFilters())
    d = client.get("/api/edr/agents/defender").get_json()["dossier"]
    assert d["sources"]["minifilters"] == "FilterFindFirst failed (0x80070005)"
    mf = next(p for p in d["parts"] if p["kind"] == "minifilter")
    assert mf["state"] == "unread" and mf["unread_reason"] == d["sources"]["minifilters"]


def test_the_dossier_reads_the_posture_of_the_box(box, client, monkeypatch):
    monkeypatch.setattr(box, "_posture", lambda: {"secure_boot": True})
    closed = client.get("/api/edr/agents/defender").get_json()["dossier"]["closed"]
    assert any("Secure Boot is on" in line for line in closed["kernel"])


def test_the_snapshot_is_read_once_for_the_whole_list(box, client, monkeypatch, tdc):
    client.post("/api/edr/agents", json={"name": "Acme", "processes": ["acme.exe"]})
    reads = []
    real = tdc._edr_snapshot
    monkeypatch.setattr(tdc, "_edr_snapshot", lambda: (reads.append(1), real())[1])
    assert len(client.get("/api/edr/agents").get_json()["agents"]) == 2
    assert len(reads) == 1


@pytest.mark.parametrize("bad", ["Defender", "a" * 41, "x_y"])
def test_a_bad_id_is_400_and_an_unknown_one_404(box, client, bad):
    assert client.get(f"/api/edr/agents/{bad}").status_code == 400
    assert client.get("/api/edr/agents/nope").status_code == 404


def test_a_bad_id_is_400_on_delete_too(box, client):
    assert client.delete("/api/edr/agents/x_y").status_code == 400


def stored_drivers(tdc, *rows):
    """Records as DRIVERS stores them - `paths` a list, no `path`, `loaded` a dict wherever a service or a base is
    known - built through `driver_record.build` from inventory rows, not written by hand."""
    found = [driver_inventory.Found(path=path, source="disk", service=service, base=base, size=size, state="ok",
                                    detail=None) for path, service, base, size in rows]
    records = driver_record.build(found, read=lambda path: b"MZ" + path.rsplit("\\", 1)[-1].lower().encode(),
                                  verify=lambda path: dict(driver_record._UNVERIFIED), catalog=None, policy=None,
                                  posture={}, now="2026-12-04T00:00:00+00:00")
    for record in records:
        tdc._driver_store(record, tdc._driver_records)
    return records


def defender_driver_parts(client):
    d = client.get("/api/edr/agents/defender").get_json()["dossier"]
    return [p for p in d["parts"] if p["kind"] == "driver"], d


def test_a_driver_only_on_disk_is_present_by_the_driver_inventory_not_expected(box, client, tdc):
    [record] = stored_drivers(tdc, (r"C:\Windows\System32\drivers\WdBoot.sys", None, None, None))
    assert "path" not in record and record["paths"] == [r"C:\Windows\System32\drivers\WdBoot.sys"]
    parts, d = defender_driver_parts(client)
    boot = next(p for p in parts if p["name"] == "WdBoot.sys")
    assert boot["state"] == "present" and boot["path"] == r"C:\Windows\System32\drivers\WdBoot.sys"
    assert boot["sha256"] == record["sha256"]
    assert boot["basis"].endswith("the driver inventory") and "service" not in boot["basis"]
    listed = client.get("/api/edr/agents").get_json()["agents"][0]["summary"]
    assert listed["found"] == d["summary"]["found"]


def test_a_registered_driver_is_loaded_only_where_the_module_list_gave_a_base(box, client, tdc):
    stored_drivers(tdc, (r"C:\Windows\System32\drivers\WdNisDrv.sys", "WdNisDrv", None, None),
                   (r"C:\Windows\System32\drivers\WdBoot.sys", "WdBoot", 0xFFFFF80000000000, 0x9000))
    parts, _ = defender_driver_parts(client)
    nis = next(p for p in parts if p["name"] == "WdNisDrv.sys")
    boot = next(p for p in parts if p["name"] == "WdBoot.sys")
    assert nis["state"] == "present" and boot["state"] == "loaded"


def test_a_record_with_two_paths_is_one_part_per_path(box, client, tdc):
    [record] = stored_drivers(tdc, (r"C:\a\WdFilter.sys", None, None, None), (r"C:\b\WdFilter.sys", None, None, None))
    assert len(record["paths"]) == 2          # the same bytes under two names: one record
    parts, _ = defender_driver_parts(client)
    by_path = {p["path"]: p for p in parts if p["name"] == "WdFilter.sys"}
    assert {r"C:\a\WdFilter.sys", r"C:\b\WdFilter.sys"} <= set(by_path)
    for path in (r"C:\a\WdFilter.sys", r"C:\b\WdFilter.sys"):
        assert by_path[path]["state"] == "present" and by_path[path]["sha256"] == record["sha256"]


def test_the_adapted_records_are_one_entry_per_path_with_the_basename(tdc):
    stored_drivers(tdc, (r"C:\a\WdFilter.sys", "WdFilter", 5, 6), (r"C:\b\WdFilter.sys", None, None, None),
                   (r"C:\b\Other.sys", None, None, None))
    assert sorted(len(r["paths"]) for r in tdc._driver_stored()) == [1, 2]
    records, error = tdc._edr_records()
    assert error is None
    assert sorted((r["name"], r["path"]) for r in records) == [
        ("Other.sys", r"C:\b\Other.sys"), ("WdFilter.sys", r"C:\a\WdFilter.sys"),
        ("WdFilter.sys", r"C:\b\WdFilter.sys")]
    assert all(r["sha256"] for r in records)
    assert [r["loaded"]["base"] for r in records if r["name"] == "WdFilter.sys"] == [5, 5]
    assert [r["loaded"] for r in records if r["name"] == "Other.sys"] == [None]


def test_a_save_without_an_id_never_replaces_the_agent_its_name_makes_the_id_of(box, client, tdc):    # final review 1
    client.post("/api/edr/agents", json={"name": "Acme EDR", "processes": ["acme.exe"]})
    before = open(tdc.EDR_AGENTS_FILE, "rb").read()
    r = client.post("/api/edr/agents", json={"name": "ACME  edr!", "drivers": ["other.sys"]})
    assert r.status_code == 409
    reason = r.get_json()["error"]
    assert "acme-edr" in reason and "Acme EDR" in reason and "`id`" in reason and "replace" in reason
    assert open(tdc.EDR_AGENTS_FILE, "rb").read() == before
    assert client.post("/api/edr/agents", json={"id": "acme-edr", "name": "ACME edr", "drivers": ["other.sys"]}).status_code == 200
    stored = tdc._edr_agents_load()
    assert [(a["id"], a["name"], a["drivers"]) for a in stored] == [("acme-edr", "ACME edr", ["other.sys"])]


def test_an_empty_id_counts_as_no_id(box, client):
    client.post("/api/edr/agents", json={"name": "One", "processes": ["one.exe"]})
    for body_id in ("", None):
        assert client.post("/api/edr/agents", json={"id": body_id, "name": "One", "processes": ["x.exe"]}).status_code == 409


class UnreadableBox(Box):
    def processes(self): return [{"pid": 4340, "image": "MsMpEng.exe", "started": None, "protection": None}]
    def services(self): return [{"name": "WinDefend", "type": 16, "image_path": r"%NOSUCHVAR_TDC%\Defender\MsMpEng.exe",
                                 "state": None}]


def test_a_part_whose_path_was_not_read_is_not_told_it_was_a_share(box, client, monkeypatch, tdc):    # final review 3 and 4
    monkeypatch.setattr(tdc, "_edr_system_api", UnreadableBox())
    d = client.get("/api/edr/agents/defender").get_json()["dossier"]
    process = next(p for p in d["parts"] if p["kind"] == "process" and p["state"] == "running")
    service = next(p for p in d["parts"] if p["kind"] == "service" and p["name"] == "WinDefend")
    assert process["name"] == "MsMpEng.exe" and process["path"] is None
    assert service["path"] is None
    # Each says which way its path is missing, not the one blanket sentence (EDR-14, and the
    # first of Ruling 20's three): a bare image name is a name, and an ImagePath that still
    # carries a variable is a path that was read and could not be used. "no file path was
    # read" sent a reader looking for a source that failed, and there is none.
    for part in (process, service):
        assert part["signature"]["verdict"] == "unread"
        assert "no file path was read" not in part["signature"]["detail"]
        assert "share" not in part["signature"]["detail"], part["signature"]["detail"]
    assert "is a name and not a path" in process["signature"]["detail"]
    assert "%NOSUCHVAR_TDC%" in service["signature"]["detail"]
    assert "holds a variable nothing here expands" in service["signature"]["detail"]
    assert service["state"] == "present" and "not read" in service["state_reason"]
    assert process["protection"]["word"] == "not read"


def test_the_store_and_its_temporary_files_are_ignored_by_git():                          # final review 6
    import subprocess
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    names = ["webui/edr_results/agents.json", "webui/edr_results/.agents-abc123.tmp"]
    done = subprocess.run(["git", "check-ignore", "--no-index", *names], cwd=root, capture_output=True, text=True)
    assert done.stdout.split() == names, done.stdout + done.stderr


# --- the deferred minors of the reviews ------------------------------------------------------

def test_the_sources_carry_what_a_source_left_out_and_not_only_what_failed(box, client, monkeypatch):
    """EDR-13: `sources.*` held only each source's `error`.

    The first version of this test could not fail (it asserted the four keys exist and each is
    None or a string, which the unfixed code satisfies) and carried a dead class with an
    undefined name in it. This one drives the slot nothing else asserts: `drivers`, which
    carries the records failure, and a second source that answered but left rows out.
    """
    monkeypatch.setattr(box, "_edr_records", lambda: ([], "the driver records could not be read: access denied"))
    real = box._edr_snapshot

    def skipping():
        snap = real()
        snap["minifilters"]["skipped"] = {"count": 2, "detail": "a filter entry could not be decoded"}
        return snap

    monkeypatch.setattr(box, "_edr_snapshot", skipping)
    out = client.get("/api/edr/agents/defender").get_json()["dossier"]["sources"]
    assert set(out) == {"processes", "services", "minifilters", "drivers"}
    assert out["drivers"] == "the driver records could not be read: access denied"
    assert out["minifilters"] and "left out" in out["minifilters"] and "2" in out["minifilters"]
    assert out["processes"] is None, "a source that answered whole says nothing"


def test_a_source_that_skipped_entries_says_so_in_the_dossiers_sources(box, client, monkeypatch):
    """The skipped count reaches `sources`, where the parts' reason comes from."""
    real = box._edr_snapshot

    def skipping():
        snap = real()
        snap["minifilters"]["skipped"] = {"count": 2, "detail": "two entries could not be decoded"}
        return snap

    monkeypatch.setattr(box, "_edr_snapshot", skipping)
    out = client.get("/api/edr/agents/defender").get_json()["dossier"]["sources"]
    assert out["minifilters"] and "left out" in out["minifilters"].lower(), out["minifilters"]
    assert "2" in out["minifilters"]


def test_an_unset_variable_in_a_path_is_not_called_a_share_or_a_device(box, client, monkeypatch):
    """EDR-14: a service ImagePath with a variable nothing expands got the share/device refusal.

    `\\SystemRoot\\` and `%SystemRoot%\\` are resolved; any other `%NAME%` stays as the registry
    wrote it, and then the row read as if the user had pointed at an SMB share or a device -
    naming a cause that did not happen. Nothing reached out to anything: the path was never
    expanded. A user-given path of this shape cannot get here at all, because `validate`
    refuses it with its own reason.
    """
    class WithVariable(Box):
        def services(self):
            return [{"name": "AcmeSvc", "type": 2, "state": "running",
                     "image_path": r"%ProgramData%\Acme\agent.sys"}]

    monkeypatch.setattr(box, "_edr_system_api", WithVariable())
    monkeypatch.setattr(box, "_edr_files_readable", lambda: True)
    client.post("/api/edr/agents", json={"name": "Acme", "services": ["AcmeSvc"], "signers": ["Acme"]})
    part = client.get("/api/edr/agents/acme").get_json()["dossier"]["parts"][0]
    detail = (part["signature"].get("detail") or "")
    assert "share" not in detail and "device" not in detail, detail
    assert "%" in detail and "expand" in detail.lower(), detail


def test_a_user_path_with_a_variable_is_refused_at_the_gate_with_its_own_reason(box, client):
    """The other half of EDR-14: it never reaches a row, so it needs no row wording."""
    answer = client.post("/api/edr/agents", json={"name": "Acme", "paths": [r"%ProgramFiles%\Acme\agent.exe"]})
    assert answer.status_code == 400
    assert "absolute drive path" in answer.get_json()["error"]


def test_two_cold_reads_at_once_ask_one_signature_batch(box, client, monkeypatch):
    """EDR-12: nothing held the batch, so two cold readers each started a PowerShell run.

    The batch is the expensive part of a cold page: two tabs opened together paid for it twice
    and the second one's answers were thrown away by the first's cache write.
    """
    import threading
    client.post("/api/edr/agents", json={"name": "Acme", "paths": [r"C:\acme\acme.exe"], "signers": ["Acme"]})
    monkeypatch.setattr(box, "_edr_file_state", lambda p: (1, 1))
    started = threading.Event()
    asked = []

    def slow(paths):
        asked.append(list(paths))
        started.set()
        time.sleep(0.2)
        return {p.lower(): {"status": "Valid", "publisher": "CN=Acme", "signer": "Acme"} for p in paths}, None

    monkeypatch.setattr(box, "_driver_verify_batch", slow)
    done = []

    def read():
        done.append(box._edr_resolve([box._edr_agents_all()[0][0]], box._edr_snapshot(), [], None))

    threads = [threading.Thread(target=read) for _ in range(2)]
    threads[0].start()
    assert started.wait(2), "the first batch never started"
    threads[1].start()
    for t in threads:
        t.join(5)
    assert len(asked) == 1, f"the batch ran {len(asked)} times"


def test_a_store_that_cannot_be_written_says_why_and_leaves_the_old_one(box, client, tdc, monkeypatch):
    """EDR-11: `os.replace` can refuse on Windows while the file is open elsewhere.

    It is an OSError, so it is caught - and the answer has to carry the reason the box gave.
    This one **is** a 500: the store could be read, the server tried to write it and the
    machine refused. That is the server's own failure, unlike a store that will not parse,
    which is a 409.
    """
    def refuse(src, dst):
        raise PermissionError(13, "the file is in use by another process")

    monkeypatch.setattr(tdc.os, "replace", refuse)
    answer = client.post("/api/edr/agents", json={"name": "Acme", "processes": ["acme.exe"]})
    assert answer.status_code == 500
    assert "in use by another process" in answer.get_json()["error"]
    assert not os.path.exists(tdc.EDR_AGENTS_FILE), "nothing half-written was left"


def test_the_store_is_flushed_to_the_disk_before_it_replaces_the_old_one(box, client, tdc, monkeypatch):
    """EDR-11: without an fsync, `os.replace` can publish a file whose bytes are not there yet."""
    synced = []
    real = tdc.os.fsync
    monkeypatch.setattr(tdc.os, "fsync", lambda fd: (synced.append(fd), real(fd))[1])
    assert client.post("/api/edr/agents", json={"name": "Acme", "processes": ["acme.exe"]}).status_code == 200
    assert synced, "the store was replaced without being flushed"


@pytest.mark.skipif(os.name == "nt", reason="os.chmod only clears FILE_ATTRIBUTE_READONLY on Windows; "
                                           "the file keeps the directory's inherited ACL there")
def test_the_store_is_written_for_the_user_that_runs_the_web_ui_only(box, client, tdc):
    """EDR-11: the mode came from mkstemp by accident; it is 0600 on purpose now.

    POSIX only, and said so (review Minor 9): on Windows this mode is not a protection, and a
    test that ran there would fail while claiming to check something it cannot.
    """
    assert client.post("/api/edr/agents", json={"name": "Acme", "processes": ["acme.exe"]}).status_code == 200
    mode = stat.S_IMODE(os.stat(tdc.EDR_AGENTS_FILE).st_mode)
    assert mode == 0o600, oct(mode)


def test_a_broken_store_answers_404_to_a_read_and_409_to_a_write(box, client, tdc):
    """EDR-23, as the review corrected it.

    A GET asks "what is agent x?" - and a store nobody can read does not say that there is no
    such agent, so 404 with the reason rather than a claim. A DELETE and a POST ask the server
    to change that store, and the store's state is what stands in the way: **409**, with the
    reason, and the store left exactly as it is. The first version of this test blessed a 500
    while its own docstring argued against one - and a 500 says "this server is broken" about a
    file the operator fixes in one command.
    """
    os.makedirs(os.path.dirname(tdc.EDR_AGENTS_FILE), exist_ok=True)
    with open(tdc.EDR_AGENTS_FILE, "w", encoding="utf-8") as fh:
        fh.write("{not json")
    before = open(tdc.EDR_AGENTS_FILE, encoding="utf-8").read()

    read = client.get("/api/edr/agents/acme")
    assert read.status_code == 404
    assert "could not be read" in read.get_json()["error"]

    for answer in (client.delete("/api/edr/agents/acme"),
                   client.post("/api/edr/agents", json={"name": "Acme", "processes": ["acme.exe"]})):
        assert answer.status_code == 409, answer.get_json()
        assert "could not be read" in answer.get_json()["error"] or "is not JSON" in answer.get_json()["error"]
    assert open(tdc.EDR_AGENTS_FILE, encoding="utf-8").read() == before, "the broken store was overwritten"

    # and the one read that must survive it: Defender
    listed = client.get("/api/edr/agents").get_json()
    assert any(a["id"] == "defender" for a in listed["agents"]) and listed["agents_error"]


def test_a_body_that_names_an_id_nothing_holds_creates_that_agent_under_it(box, client):
    """EDR-27: the docstring said what replaces; nothing pinned what a free id does."""
    answer = client.post("/api/edr/agents", json={"name": "Acme EDR", "id": "my-own-id",
                                                  "processes": ["acme.exe"]})
    assert answer.status_code == 200
    assert answer.get_json()["agent"]["id"] == "my-own-id"
    assert client.get("/api/edr/agents/my-own-id").status_code == 200
    # the id its name would have made holds nothing
    assert client.get("/api/edr/agents/acme-edr").status_code == 404


def test_a_body_that_names_an_id_replaces_that_agent_and_not_the_one_its_name_makes(box, client):
    """The edge the docstring left open: the named id decides, the name does not."""
    client.post("/api/edr/agents", json={"name": "First", "id": "shared", "processes": ["a.exe"]})
    client.post("/api/edr/agents", json={"name": "Second", "processes": ["b.exe"]})
    answer = client.post("/api/edr/agents", json={"name": "Second", "id": "shared", "processes": ["c.exe"]})
    assert answer.status_code == 200
    agents = {a["id"]: a["name"] for a in client.get("/api/edr/agents").get_json()["agents"]}
    assert agents["shared"] == "Second", "the named id was replaced"
    assert "second" in agents, "the agent its name made is untouched"
    whole = client.get("/api/edr/agents/shared").get_json()["dossier"]["agent"]
    assert whole["processes"] == ["c.exe"], "the replacement holds only the new definition"


def test_a_part_missing_from_a_source_that_left_entries_out_is_unread_through_the_route(box, client, monkeypatch):
    """EDR-15: the module was tested, the route was not.

    A source that answered but had to leave rows out cannot say that a name is absent. The
    part is `unread` with that reason - not `expected`, which would read as "this box does not
    have it" - and this is the whole way from the snapshot to the JSON a reader sees.
    """
    real = box._edr_snapshot

    def skipping():
        snap = real()
        snap["services"]["skipped"] = {"count": 3, "detail": "a service key was refused"}
        return snap

    monkeypatch.setattr(box, "_edr_snapshot", skipping)
    client.post("/api/edr/agents", json={"name": "Acme", "services": ["NoSuchSvc"]})
    dossier = client.get("/api/edr/agents/acme").get_json()["dossier"]
    part = next(p for p in dossier["parts"] if p["name"] == "NoSuchSvc")
    assert part["state"] == "unread", part
    assert "left out" in part["unread_reason"] and "3" in part["unread_reason"]
    assert "a service key was refused" in part["unread_reason"]
    # and the dossier's own sources block names the same thing (EDR-13)
    assert part["unread_reason"] == dossier["sources"]["services"]
    # the part is not counted as found, and not as absent either
    assert dossier["summary"]["unread"] >= 1 and dossier["summary"]["expected"] == 0


def test_a_path_with_a_variable_inside_it_is_not_called_not_found(box, client, monkeypatch):
    """Review Important 4: `validate` only refuses a **leading** `%VAR%`.

    `C:\\%ProgramData%\\Acme\\agent.exe` matches the drive-path shape, so it is stored, and
    `_file_path` takes it. The row then read *expected, not found* - "this box was looked at
    and has no file there" - when nothing expanded the variable and nothing looked for a file.
    `EDR_PATH_UNEXPANDED` existed for exactly this and could not fire, because the part was
    already `expected`.
    """
    monkeypatch.setattr(box, "_edr_files_readable", lambda: True)
    monkeypatch.setattr(box, "_edr_file_state", lambda p: None)
    client.post("/api/edr/agents", json={"name": "Acme", "paths": [r"C:\%ProgramData%\Acme\agent.exe"],
                                         "signers": ["Acme"]})
    part = client.get("/api/edr/agents/acme").get_json()["dossier"]["parts"][0]
    assert part["state"] != "expected", part
    said = (part.get("state_reason") or "") + (part.get("unread_reason") or "") \
        + ((part.get("signature") or {}).get("detail") or "")
    assert "%" in said and "expand" in said.lower(), said
    assert "not found" not in said.lower()


def test_a_reader_that_cannot_get_the_batch_says_so_instead_of_waiting(box, client, monkeypatch, tdc):
    """Review Minor 11: `_edr_batch_lock.acquire()` had no timeout.

    The batch itself is bounded at three minutes, so an unbounded wait here could hold a
    second request that long with nothing to show. It gets what the cache has and the reason
    for the rest.
    """
    monkeypatch.setattr(tdc, "EDR_BATCH_WAIT", 0.05)
    monkeypatch.setattr(box, "_edr_file_state", lambda p: (1, 1))
    held = tdc._edr_batch_lock.acquire()
    try:
        answers, reason = box._edr_signatures([r"C:\acme\acme.exe"])
    finally:
        if held:
            tdc._edr_batch_lock.release()
    assert answers == {}
    assert "another signature batch is running" in reason, reason
