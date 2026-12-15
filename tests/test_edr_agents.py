"""The EDR HUNTING agent logic (webui/edr_agents.py).

Pure logic: a definition, a snapshot of the box, the driver records and the signer
answers go in, and the parts of an agent, their verdicts and the closed sections come
out. Nothing here needs Windows or Flask. The tests hold the doctrine of the design:
`expected` (the source does not have it) and `unread` (the source could not be read)
are never mixed, and a signature nobody checked is never a match.
"""

import os

import pytest

from edr_agents import (DEFENDER, MAX_ENTRY, DefinitionError, agent_id, validate, decode_protection,
                        signature_verdict, find_parts, with_signatures, hooks, summary, closed_sections,
                        path_reason)


def snap(processes=(), services=(), minifilters=(), errors=None):
    errors = errors or {}
    return {"processes": {"rows": list(processes), "error": errors.get("processes")},
            "services": {"rows": list(services), "error": errors.get("services")},
            "minifilters": {"rows": list(minifilters), "error": errors.get("minifilters")}, "read_at": "t"}


MSMPENG = {"pid": 4340, "image": r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe",
           "started": 1.0, "protection": 0x31}
WDFILTER_SVC = {"name": "WdFilter", "type": 2, "state": "running", "path": r"C:\Windows\System32\drivers\wd\WdFilter.sys"}


def test_protection_0x31_is_ppl_antimalware():
    assert decode_protection(0x31) == {"raw": "0x31", "type": "light", "signer": "antimalware", "word": "PPL Antimalware"}
    assert decode_protection(None)["word"] == "not read" and decode_protection(0)["word"] == "none"
    assert decode_protection(0x62)["word"] == "PP WinTcb"


def test_microsoft_signs_defender_and_the_subject_names_the_match():
    v = signature_verdict({"status": "Valid", "publisher": "CN=Microsoft Windows, O=Microsoft Corporation, C=US"},
                          ["Microsoft Corporation"], None)
    assert v["verdict"] == "match" and v["matched"] == "Microsoft Corporation"


def test_attestation_says_nothing_about_the_vendor():
    v = signature_verdict({"status": "Valid", "publisher": "CN=Microsoft Windows Hardware Compatibility Publisher, "
                           "O=Microsoft Corporation"}, ["CrowdStrike, Inc."], None)
    assert v["verdict"] == "attested" and "not who made it" in v["detail"]


def test_a_foreign_signer_is_mismatch_and_the_loudest():                       # Review Focus 3
    parts = with_signatures(find_parts(DEFENDER, snap(services=[WDFILTER_SVC]), []),
                            {WDFILTER_SVC["path"].lower(): {"status": "Valid", "publisher": "CN=Evil Ltd, O=Evil Ltd"}},
                            None, DEFENDER["signers"])
    assert any(p["signature"]["verdict"] == "mismatch" for p in parts)
    assert summary(parts)["loudest"] == "mismatch"


def test_a_signature_nobody_checked_is_unread_and_never_match():
    v = signature_verdict(None, ["Microsoft Corporation"], "Get-AuthenticodeSignature did not answer within 180s")
    assert v["verdict"] == "unread" and "180s" in v["detail"]
    assert signature_verdict({"status": "Valid", "publisher": "O=X"}, [], None)["verdict"] == "unread"


def test_a_missing_part_is_expected_with_its_basis():
    parts = find_parts(DEFENDER, snap(), [])
    p = next(p for p in parts if p["kind"] == "process" and p["name"] == "MsMpEng.exe")
    assert p["state"] == "expected" and "named in the definition" in p["basis"]


def test_an_unreadable_source_makes_its_parts_unread_not_expected():          # Review Focus 1
    parts = find_parts(DEFENDER, snap(errors={"minifilters": "FilterFindFirst: access denied"}), [])
    mf = [p for p in parts if p["kind"] == "minifilter"]
    assert mf and all(p["state"] == "unread" and "access denied" in p["unread_reason"] for p in mf)
    assert summary(parts)["unread"] >= 1 and all(p["state"] != "expected" for p in mf)


def test_a_part_missing_from_a_source_that_left_entries_out_is_unread_not_expected():
    snapshot = snap(services=[WDFILTER_SVC])
    snapshot["services"]["skipped"] = {"count": 2, "detail": "WdNisSvc: access denied"}
    snapshot["processes"]["skipped"] = {"count": 1, "detail": None}
    parts = find_parts(DEFENDER, snapshot, [])
    missing = [p for p in parts if p["kind"] == "service" and p["name"] != "WdFilter"]
    assert missing and all(p["state"] == "unread" for p in missing)
    assert all(p["unread_reason"] == "services left out 2 entries: WdNisSvc: access denied" for p in missing)
    process = next(p for p in parts if p["kind"] == "process")
    assert process["state"] == "unread" and process["unread_reason"] == "processes left out 1 entry"
    assert next(p for p in parts if p["name"] == "WdFilter" and p["kind"] == "service")["state"] == "running"
    assert summary(parts)["unread"] >= len(missing)


def test_a_service_only_driver_is_unread_when_the_services_left_entries_out():
    snapshot = snap()
    snapshot["services"]["skipped"] = {"count": 1, "detail": "x: denied"}
    drivers = [p for p in find_parts(DEFENDER, snapshot, []) if p["kind"] == "driver"]
    assert drivers and all(p["state"] == "unread" and "left out 1 entry: x: denied" in p["unread_reason"]
                           for p in drivers)


def test_a_source_that_left_nothing_out_still_makes_a_missing_part_expected():
    snapshot = snap()
    snapshot["services"]["skipped"] = {"count": 0, "detail": None}
    assert all(p["state"] == "expected" for p in find_parts(DEFENDER, snapshot, []) if p["kind"] == "service")


def test_every_instance_and_every_record_is_its_own_part():                    # Review Focus 2
    two = [dict(MSMPENG), dict(MSMPENG, pid=5000)]
    records = [{"sha256": "a" * 64, "path": r"C:\Windows\System32\drivers\wd\WdFilter.sys", "name": "WdFilter.sys", "loaded": {"service": "WdFilter"}},
               {"sha256": "b" * 64, "path": r"C:\Windows\System32\drivers\WdFilter.sys", "name": "WdFilter.sys", "loaded": None}]
    parts = find_parts(DEFENDER, snap(processes=two), records)
    assert sorted(p["pid"] for p in parts if p["name"] == "MsMpEng.exe") == [4340, 5000]
    assert {p["sha256"] for p in parts if p["kind"] == "driver" and p["name"] == "WdFilter.sys"} >= {"a" * 64, "b" * 64}


def test_a_path_named_by_the_user_is_a_part_with_that_basis():
    d = validate({"name": "Acme EDR", "paths": [r"C:\Program Files\Acme\agent.exe"]})
    p = find_parts(d, snap(), [])[0]
    assert p["kind"] == "path" and p["basis"].startswith("named by the user")


def test_hooks_tell_no_measurement_from_none_naming_this_agent():
    assert hooks(DEFENDER, [])["state"] == "no-measurement"
    m = [{"id": "s1", "at": "t", "process": "notepad.exe", "pid": 1,
          "deviations": [{"name": "NtOpenProcess", "target_owner": "acmehook.dll", "pattern": "jmp", "state": "hooked"}]}]
    assert hooks(DEFENDER, m)["state"] == "none-names-this-agent"
    acme = validate({"name": "Acme", "processes": ["a.exe"], "modules": ["acme*.dll"]})
    assert hooks(acme, m)["state"] == "found" and hooks(acme, m)["hits"][0]["syscall"] == "NtOpenProcess"
    assert hooks(DEFENDER, None)["state"] == "unread"


def test_hooks_say_how_many_measurements_were_looked_at_apart_from_how_many_hits():
    one = {"id": "s1", "at": "t", "process": "notepad.exe", "pid": 1,
           "deviations": [{"name": "NtOpenProcess", "target_owner": "acmehook.dll", "pattern": "jmp", "state": "hooked"}]}
    two = dict(one, id="s2")
    quiet = hooks(DEFENDER, [one, two])
    assert (quiet["state"], quiet["count"], quiet["measurements"]) == ("none-names-this-agent", 0, 2)
    acme = validate({"name": "Acme", "processes": ["a.exe"], "modules": ["acme*.dll"]})
    found = hooks(acme, [one, two])
    assert (found["state"], found["count"], found["measurements"]) == ("found", 2, 2)
    assert (hooks(DEFENDER, [])["measurements"], hooks(DEFENDER, None)["measurements"]) == (0, 0)


def _hook_owners(pattern, *owners):
    agent = validate({"name": "Acme", "processes": ["a.exe"], "modules": [pattern]})
    measurement = {"id": "s1", "at": "t", "process": "notepad.exe", "pid": 1,
                   "deviations": [{"name": "NtOpenProcess", "target_owner": o, "pattern": "jmp", "state": "hooked"}
                                  for o in owners]}
    return [h["target_owner"] for h in hooks(agent, [measurement])["hits"]]


def test_only_star_is_a_wildcard_in_modules():
    assert _hook_owners("acme*.dll", "acmehook.dll", "ACMEx.DLL", "other.dll") == ["acmehook.dll", "ACMEx.DLL"]
    assert _hook_owners("acme?.dll", "acmex.dll", "acme?.dll") == ["acme?.dll"]
    assert _hook_owners("acme[1].dll", "acme1.dll", "acme[1].dll") == ["acme[1].dll"]
    assert _hook_owners("a.b*.dll", "aXb1.dll", "a.b1.dll") == ["a.b1.dll"]


@pytest.mark.parametrize("body", [
    {}, {"name": ""}, {"name": "x"}, {"name": "x", "drivers": [r"..\evil.sys"]},
    {"name": "x", "paths": [r"\\host\share\a.exe"]}, {"name": "x", "paths": ["relative.exe"]},
    {"name": "x\u0007", "processes": ["a.exe"]}, {"name": "x", "processes": [f"p{i}.exe" for i in range(33)]},
    {"name": "x", "processes": ["a*.exe"]}, {"name": "x", "id": "Bad Id", "processes": ["a.exe"]}])
def test_a_definition_is_refused_with_a_reason(body):                          # Review Focus 4
    with pytest.raises(DefinitionError) as exc:
        validate(body)
    assert str(exc.value)


def test_agent_id_is_a_slug():
    assert agent_id("CrowdStrike Falcon!") == "crowdstrike-falcon"


def test_closed_sections_name_their_reasons():
    c = closed_sections({"secure_boot": True})
    assert "MakeMePPL artifact" in c["inside"][0] and "local kernel debugger" in c["kernel"][0]
    assert any("Secure Boot is on" in r for r in c["inside"]) and any("Secure Boot is on" in r for r in c["kernel"])
    assert any("could not be read" in r for r in closed_sections(None)["inside"])


def test_agent_id_collapses_runs_and_strips_the_ends():
    assert agent_id("  --Acme   EDR (v2)-- ") == "acme-edr-v2"
    with pytest.raises(DefinitionError):
        agent_id("!!!")


def test_a_service_and_a_record_at_the_same_path_are_one_part_with_both_bases():
    path = WDFILTER_SVC["path"]
    records = [{"sha256": "a" * 64, "path": path.upper(), "name": "WdFilter.sys", "loaded": None}]
    parts = [p for p in find_parts(DEFENDER, snap(services=[WDFILTER_SVC]), records)
             if p["kind"] == "driver" and p["name"] == "WdFilter.sys"]
    assert len(parts) == 1
    assert parts[0]["state"] == "loaded" and parts[0]["sha256"] == "a" * 64
    assert "ImagePath of service `WdFilter`" in parts[0]["basis"] and "driver inventory" in parts[0]["basis"]


def test_a_driver_is_unread_when_services_failed_but_found_when_a_record_names_it():
    errors = {"services": "registry: access denied"}
    parts = find_parts(DEFENDER, snap(errors=errors), [])
    drivers = [p for p in parts if p["kind"] == "driver"]
    assert drivers and all(p["state"] == "unread" and "access denied" in p["unread_reason"] for p in drivers)
    record = {"sha256": "c" * 64, "path": r"C:\x\WdFilter.sys", "name": "WdFilter.sys", "loaded": None}
    found = [p for p in find_parts(DEFENDER, snap(errors=errors), [record]) if p["name"] == "WdFilter.sys"]
    assert [p["state"] for p in found] == ["present"]


def test_a_quoted_subject_with_a_comma_still_matches_its_signer():
    v = signature_verdict({"status": "Valid", "publisher": 'CN="Acme, Inc.", O="Acme, Inc."'}, ["acme, inc."], None)
    assert v["verdict"] == "match"


def test_unsigned_and_broken_signatures_are_named_with_their_status():
    assert signature_verdict({"status": "NotSigned", "publisher": None}, ["X"], None)["verdict"] == "unsigned"
    v = signature_verdict({"status": "HashMismatch", "publisher": "O=X"}, ["X"], None)
    assert v["verdict"] == "invalid" and "HashMismatch" in v["detail"]


def test_a_part_without_a_file_is_not_applicable_and_a_missing_one_is_unread():
    parts = with_signatures(find_parts(DEFENDER, snap(minifilters=[{"name": "WdFilter", "altitude": "328010",
                                                                    "frame": 0, "instances": 6, "legacy": False}]), []),
                            {}, None, DEFENDER["signers"])
    verdicts = {(p["kind"], p["state"]): p["signature"]["verdict"] for p in parts}
    assert verdicts[("minifilter", "loaded")] == "n/a" and verdicts[("process", "expected")] == "unread"


def test_a_path_with_a_running_image_is_running():
    d = validate({"name": "Acme", "paths": [r"C:\Acme\agent.exe"]})
    row = {"pid": 7, "image": r"c:\acme\AGENT.exe", "started": 2.0, "protection": 0}
    p = find_parts(d, snap(processes=[row]), [])[0]
    assert p["kind"] == "path" and p["state"] == "running" and p["pid"] == 7


def test_an_unreadable_process_list_is_not_no_process_running():
    unread = summary(find_parts(DEFENDER, snap(errors={"processes": "Toolhelp32: access denied"}), []))["protection"]
    assert unread["word"].startswith("not read:") and "access denied" in unread["word"]
    assert summary(find_parts(DEFENDER, snap(), []))["protection"]["word"] == "no process running"
    assert summary(find_parts(DEFENDER, snap(processes=[MSMPENG]), []))["protection"]["word"] == "PPL Antimalware"


def test_a_part_whose_path_was_not_read_is_unread_and_only_a_minifilter_is_not_applicable():
    svc = {"name": "WinDefend", "type": 16, "state": "running", "path": None}
    mf = {"name": "WdFilter", "altitude": "328010", "frame": 0, "instances": 6, "legacy": False}
    parts = with_signatures(find_parts(DEFENDER, snap(services=[svc], minifilters=[mf]), []), {}, None, DEFENDER["signers"])
    service = next(p for p in parts if p["kind"] == "service" and p["state"] == "running")
    minifilter = next(p for p in parts if p["kind"] == "minifilter")
    assert service["signature"]["verdict"] == "unread" and service["signature"]["detail"] == "no file path was read for this part"
    assert minifilter["signature"]["verdict"] == "n/a"


@pytest.mark.parametrize("status", ["UnknownError", "unknown", "UNKNOWNERROR", "Unknown", None, ""])
def test_a_status_that_says_nothing_was_checked_is_unread_not_invalid(status):          # final review 2
    v = signature_verdict({"status": status, "publisher": None}, ["Microsoft Corporation"], None)
    assert v["verdict"] == "unread"
    assert "not read" in v["detail"] and (status or "no status") in v["detail"]


@pytest.mark.parametrize("status", ["HashMismatch", "NotTrusted", "NotSupportedFileFormat", "Incompatible"])
def test_a_real_signature_failure_stays_invalid(status):
    v = signature_verdict({"status": status, "publisher": "O=X"}, ["X"], None)
    assert v["verdict"] == "invalid" and status in v["detail"]


@pytest.mark.parametrize("answer", [{"status": "Valid"}, {"status": "Valid", "publisher": None, "signer": None},
                                    {"status": "Valid", "publisher": "", "signer": ""}])
def test_a_valid_signature_that_names_no_subject_is_unread_not_a_mismatch(answer):      # final review 5
    v = signature_verdict(answer, ["Microsoft Corporation"], None)
    assert v["verdict"] == "unread" and "no subject" in v["detail"] and "valid" in v["detail"]
    assert v["subject"] is None and "None" not in v["detail"]


def test_a_process_image_that_is_a_bare_name_is_a_name_and_no_path():                   # final review 3
    bare = {"pid": 4340, "image": "MsMpEng.exe", "started": None, "protection": None}
    parts = with_signatures(find_parts(DEFENDER, snap(processes=[bare]), []), {}, None, DEFENDER["signers"])
    part = next(p for p in parts if p["kind"] == "process" and p["state"] == "running")
    assert part["name"] == "MsMpEng.exe" and part["path"] is None
    # The detail says which of the ways a path can be missing this is (EDR-14, and the first of
    # Ruling 20's three): "no file path was read" sent a reader looking for a source that failed.
    assert part["signature"]["verdict"] == "unread"
    assert part["signature"]["subject"] is None and part["signature"]["matched"] is None
    assert part["signature"]["detail"] == ("this names `MsMpEng.exe`, which is a name and not a path: "
                                           "no file was looked for")
    assert part["path_reason"] == part["signature"]["detail"]


def test_a_process_image_on_a_share_keeps_its_path():
    unc = {"pid": 9, "image": r"\\host\share\MsMpEng.exe", "started": 1.0, "protection": 0}
    part = next(p for p in find_parts(DEFENDER, snap(processes=[unc]), []) if p["state"] == "running")
    assert part["path"] == r"\\host\share\MsMpEng.exe"


def test_a_service_path_left_with_an_unset_variable_is_no_path():
    svc = {"name": "WinDefend", "type": 16, "state": "running", "path": r"%NOSUCHVAR%\Defender\MsMpEng.exe"}
    part = next(p for p in find_parts(DEFENDER, snap(services=[svc]), []) if p["kind"] == "service" and p["state"] == "running")
    assert part["path"] is None
    drv = {"name": "WdFilter", "type": 2, "state": "running", "path": r"%NOSUCHVAR%\wd\WdFilter.sys"}
    driver = next(p for p in find_parts(DEFENDER, snap(services=[drv]), []) if p["kind"] == "driver" and p["state"] != "expected")
    assert driver["name"] == "WdFilter.sys" and driver["path"] is None


def test_a_service_whose_state_was_not_read_is_not_present_not_running():                # final review 4
    svc = {"name": "WinDefend", "type": 16, "state": None, "path": r"C:\x\MsMpEng.exe"}
    stopped = {"name": "WdNisSvc", "type": 16, "state": "stopped", "path": r"C:\x\NisSrv.exe"}
    parts = {p["name"]: p for p in find_parts(DEFENDER, snap(services=[svc, stopped]), []) if p["kind"] == "service"}
    unknown, known = parts["WinDefend"], parts["WdNisSvc"]
    assert unknown["state"] == "present" and "not read" in unknown["state_reason"]
    assert known["state"] == "present" and known["state_reason"] is None
    assert unknown["service_state"] is None


def test_a_driver_whose_service_state_was_not_read_says_so_unless_the_kernel_shows_it_loaded():
    svc = {"name": "WdFilter", "type": 2, "state": None, "path": r"C:\Windows\System32\drivers\wd\WdFilter.sys"}
    driver = next(p for p in find_parts(DEFENDER, snap(services=[svc]), []) if p["kind"] == "driver" and p["state"] != "expected")
    assert driver["state"] == "present" and "not read" in driver["state_reason"]
    record = {"sha256": "a" * 64, "path": svc["path"], "name": "WdFilter.sys", "loaded": {"base": 1}}
    loaded = next(p for p in find_parts(DEFENDER, snap(services=[svc]), [record]) if p["kind"] == "driver" and p["state"] != "expected")
    assert loaded["state"] == "loaded" and loaded["state_reason"] is None
    stopped = dict(svc, state="stopped")
    quiet = next(p for p in find_parts(DEFENDER, snap(services=[stopped]), []) if p["kind"] == "driver" and p["state"] != "expected")
    assert quiet["state"] == "present" and quiet["state_reason"] is None


def test_a_named_path_is_present_only_where_the_process_list_was_read():
    """The name of this test was right and its assertions were not (EDR-7).

    It pinned `present` on a source that failed - which is what let the finding stand: a path
    is `present` only where the process list **was** read and holds no such process. Where it
    could not be read, neither half is known (nothing here opens the file), and the answer is
    `unread` with the reason.
    """
    d = validate({"name": "Acme", "paths": [r"C:\Acme\agent.exe"]})
    read = find_parts(d, snap(), [])[0]
    assert read["state"] == "present" and read["state_reason"] is None
    failed = find_parts(d, snap(errors={"processes": "Toolhelp32: access denied"}), [])[0]
    assert failed["state"] == "unread" and "access denied" in failed["unread_reason"]
    left = snap()
    left["processes"]["skipped"] = {"count": 1, "detail": None}
    out = find_parts(d, left, [])[0]
    assert out["state"] == "unread" and "left out" in out["unread_reason"]


# --- the deferred minors of the reviews, each with the line it closes -----------------------
#
# Written before the code was looked at, so that a test which passes at once says the finding
# was already closed and a test which fails says it was not.

def test_a_valid_signature_that_names_no_subject_is_unread_and_never_signed_by_none():
    """EDR-1: a Valid answer without publisher or signer read as `mismatch` "signed by None".

    There is nothing to hold against the signers, which is `unread` - and "signed by None" is
    a sentence about a subject that was never read.
    """
    out = signature_verdict({"status": "Valid", "publisher": None, "signer": None}, ["Microsoft"], None)
    assert out["verdict"] == "unread"
    assert "None" not in (out.get("detail") or ""), out
    assert out.get("subject") is None


def test_the_summary_hands_out_its_own_protection_and_not_the_parts():
    """EDR-5: `summary` returned the part's protection dict, so a caller could edit the part."""
    d = validate({"name": "Acme", "processes": ["MsMpEng.exe"]})
    parts = find_parts(d, snap(processes=[MSMPENG]), [])
    out = summary(parts)
    assert out["protection"]["word"] == parts[0]["protection"]["word"]
    out["protection"]["word"] = "edited by the caller"
    assert parts[0]["protection"]["word"] != "edited by the caller", "the part was reachable through the summary"


def test_a_user_path_is_unread_when_the_process_list_could_not_be_read():
    """EDR-7: it read `present` - which `summary` counts as found - on no evidence at all.

    Nothing opened the file (this module does not), and the process list that would have said
    whether it runs errored. Both halves unknown is `unread`, with the reason.
    """
    d = validate({"name": "Acme", "paths": [r"C:\Program Files\Acme\agent.exe"]})
    part = find_parts(d, snap(errors={"processes": "access denied"}), [])[0]
    assert part["state"] == "unread", part
    assert "access denied" in (part["unread_reason"] or "")
    assert summary([part])["found"] == 0, "nothing was found, so nothing is counted as found"


def test_a_user_path_without_a_running_process_is_still_present_where_the_list_was_read():
    """The other half of EDR-7: a read list that simply holds no such process is evidence."""
    d = validate({"name": "Acme", "paths": [r"C:\Program Files\Acme\agent.exe"]})
    part = find_parts(d, snap(processes=[MSMPENG]), [])[0]
    assert part["state"] == "present" and part["unread_reason"] is None


def test_a_found_service_whose_run_state_was_not_read_says_so_beside_present():
    """EDR-24: `present` alone would claim it does not run; the reason has to travel with it."""
    row = {"name": "WinDefend", "type": 16, "state": None, "path": None}
    d = validate({"name": "Acme", "services": ["WinDefend"]})
    part = find_parts(d, snap(services=[row]), [])[0]
    assert part["state"] == "present"
    assert part["service_state"] is None
    assert "not known whether it runs" in (part["state_reason"] or ""), part


def test_a_hook_whose_owner_is_a_full_path_still_matches_the_module_it_names():
    """EDR-3: the brief says `target_owner.lower()`, the code takes its base name.

    The base name stays, and this is the case that decides it: a syscall measurement writes
    `target_owner` as a lower-case base name already (`owner_from_region`), so the call is a
    no-op for real data - and where a stored measurement carries a path, the deviation still
    points at that module, so refusing to match it would lose a hit for nothing.
    """
    d = validate({"name": "Acme", "processes": ["MsMpEng.exe"], "modules": ["umppc*.dll"]})
    for owner in ("umppc16000.dll", r"C:\Windows\System32\umppc16000.dll", "/usr/lib/umppc16000.dll"):
        out = hooks(d, [{"id": "m1", "deviations": [{"target_owner": owner, "name": "NtOpenProcess"}]}])
        assert out["state"] == "found", owner
        assert out["hits"][0]["target_owner"] == owner, "the hit carries what was measured, not the base name"


def test_a_hook_owner_of_another_module_is_not_a_hit():
    d = validate({"name": "Acme", "processes": ["MsMpEng.exe"], "modules": ["umppc*.dll"]})
    out = hooks(d, [{"id": "m1", "deviations": [{"target_owner": "amsi.dll"}]}])
    assert out["state"] == "none-names-this-agent" and out["hits"] == []


@pytest.mark.parametrize("field", ["processes", "services", "drivers", "minifilters", "modules"])
def test_an_entry_longer_than_the_cap_is_refused_with_its_field(field):
    """EDR-4: `MAX_ITEMS` capped how many entries a field holds, nothing capped one entry.

    A definition is user-written JSON that is stored and then rendered into a page; a single
    entry of a megabyte bloats both and nothing refused it.
    """
    with pytest.raises(DefinitionError) as exc:
        validate({"name": "Acme", field: ["a" * (MAX_ENTRY + 1)]})
    assert field in str(exc.value)
    assert str(MAX_ENTRY) in str(exc.value), "the refusal says what the most is"


def test_a_path_longer_than_the_cap_is_refused_for_its_length_and_not_its_shape():
    """A path is checked for its shape too, so the length has to be refused first."""
    path = "C:\\" + "a" * MAX_ENTRY + "\\x.exe"
    with pytest.raises(DefinitionError) as exc:
        validate({"name": "Acme", "paths": [path]})
    assert str(MAX_ENTRY) in str(exc.value) and "characters" in str(exc.value), str(exc.value)[:120]


def test_an_entry_exactly_at_the_cap_is_taken():
    name = "a" * MAX_ENTRY
    assert validate({"name": "Acme", "processes": [name]})["processes"] == [name]
    # a path still has to look like a path, so this one is a real one of exactly that length
    path = "C:\\" + "a" * (MAX_ENTRY - len("C:\\") - len("\\x.exe")) + "\\x.exe"
    assert len(path) == MAX_ENTRY
    assert validate({"name": "Acme", "paths": [path]})["paths"] == [path]


def test_the_cap_is_long_enough_for_a_real_windows_path():
    assert MAX_ENTRY >= 260, "MAX_PATH; a cap that refused a real path would be a bug, not a guard"


def test_the_summary_names_the_signer_every_matching_part_matched():
    """EDR-16: the list row said "signed by a listed signer" where the dossier named it.

    The row has the summary and nothing else, and the summary carried only the verdict. Where
    every part that matched matched the same signer, the row can say which.
    """
    d = validate({"name": "Acme", "processes": ["a.exe", "b.exe"], "signers": ["Acme Corp"]})
    rows = [{"pid": 1, "image": r"C:\a\a.exe", "started": 1.0, "protection": 0},
            {"pid": 2, "image": r"C:\a\b.exe", "started": 1.0, "protection": 0}]
    answers = {r"c:\a\a.exe": {"status": "Valid", "publisher": "O=Acme Corp", "signer": "Acme"},
               r"c:\a\b.exe": {"status": "Valid", "publisher": "O=Acme Corp", "signer": "Acme"}}
    parts = with_signatures(find_parts(d, snap(processes=rows), []), answers, None, d["signers"])
    out = summary(parts)
    assert out["loudest"] == "match"
    assert out["matched"] == "Acme Corp"


def test_the_summary_names_no_signer_where_two_parts_matched_two_different_ones():
    """Two names is not one name: the row then says what it did before, and no more."""
    d = validate({"name": "Acme", "processes": ["a.exe", "b.exe"], "signers": ["Acme Corp", "Other Ltd"]})
    rows = [{"pid": 1, "image": r"C:\a\a.exe", "started": 1.0, "protection": 0},
            {"pid": 2, "image": r"C:\a\b.exe", "started": 1.0, "protection": 0}]
    answers = {r"c:\a\a.exe": {"status": "Valid", "publisher": "O=Acme Corp", "signer": "Acme"},
               r"c:\a\b.exe": {"status": "Valid", "publisher": "O=Other Ltd", "signer": "Other"}}
    parts = with_signatures(find_parts(d, snap(processes=rows), []), answers, None, d["signers"])
    out = summary(parts)
    assert out["loudest"] == "match" and out["matched"] is None


def test_the_summary_names_no_signer_where_the_loudest_is_not_a_match():
    d = validate({"name": "Acme", "processes": ["a.exe"], "signers": ["Acme Corp"]})
    rows = [{"pid": 1, "image": r"C:\a\a.exe", "started": 1.0, "protection": 0}]
    answers = {r"c:\a\a.exe": {"status": "Valid", "publisher": "O=Someone Else", "signer": "Someone"}}
    parts = with_signatures(find_parts(d, snap(processes=rows), []), answers, None, d["signers"])
    out = summary(parts)
    assert out["loudest"] == "mismatch" and out["matched"] is None


# --- the four tests the review named as missing (EDR-6) --------------------------------------

def test_the_hits_are_cut_at_the_cap_and_the_count_is_the_whole_number():
    """EDR-6: nothing drove the cap, so a reader could have been told 200 was all there was.

    `count` is every deviation that matched; `hits` is what the page can show. The two have to
    differ, visibly, or a cut list reads as a complete one.
    """
    from edr_agents import _HOOK_CAP
    d = validate({"name": "Acme", "processes": ["a.exe"], "modules": ["umppc*.dll"]})
    many = [{"id": "m1", "at": "t", "process": "p", "pid": 1,
             "deviations": [{"target_owner": "umppc16000.dll", "name": f"Nt{i}"} for i in range(_HOOK_CAP + 50)]}]
    out = hooks(d, many)
    assert out["state"] == "found"
    assert out["count"] == _HOOK_CAP + 50, "the count is every hit, not the shown ones"
    assert len(out["hits"]) == _HOOK_CAP
    assert str(_HOOK_CAP + 50) in out["detail"], out["detail"]
    assert out["measurements"] == 1


def test_found_counts_the_three_states_that_were_actually_found():
    """EDR-6: `summary.found` is the number the agent list row shows, and nothing drove it."""
    d = validate({"name": "Acme", "processes": ["a.exe", "gone.exe"], "services": ["s1"],
                  "minifilters": ["f1"], "drivers": ["d1.sys"]})
    out = summary(find_parts(d, snap(processes=[{"pid": 1, "image": r"C:\a\a.exe", "started": 1.0,
                                                 "protection": None}],
                                     services=[{"name": "s1", "type": 16, "state": "stopped", "path": None}],
                                     minifilters=[{"name": "f1", "altitude": "1", "frame": 0, "instances": 1}]),
                             []))
    # running (the process) + present (the stopped service) + loaded (the minifilter) = 3
    assert out["found"] == 3
    # gone.exe and d1.sys were looked for in sources that answered: both expected
    assert out["expected"] == 2
    assert out["unread"] == 0


@pytest.mark.parametrize("given,kept", [
    (["  MsMpEng.exe  ", "MsMpEng.exe"], ["MsMpEng.exe"]),
    (["a.exe", "A.EXE", "b.exe"], ["a.exe", "b.exe"]),
    (["a.exe", "", "   ", "b.exe"], ["a.exe", "b.exe"]),
])
def test_validate_trims_and_drops_repeats_without_regard_to_case(given, kept):
    """EDR-6: the page promises it ("Empty entries and repeats ... are dropped") and nothing
    held the promise. The first spelling is the one kept."""
    assert validate({"name": "Acme", "processes": given})["processes"] == kept


def test_an_attestation_signature_is_not_attested_for_an_agent_that_names_microsoft():
    """EDR-6: `attested` says "Microsoft signed it, not who made it", which is a finding about
    a third-party driver. For an agent whose signers name Microsoft, that is the answer the
    definition asked for - so the verdict is the match, not the warning.
    """
    answer = {"status": "Valid", "signer": "Microsoft Windows Hardware Compatibility Publisher",
              "publisher": "CN=Microsoft Windows Hardware Compatibility Publisher, O=Microsoft Corporation"}
    # the agent that names Microsoft gets the match
    out = signature_verdict(answer, ["Microsoft Corporation"], None)
    assert out["verdict"] == "match" and out["matched"] == "Microsoft Corporation"
    # an agent that names its own vendor gets the attestation finding
    other = signature_verdict(answer, ["Acme Corp"], None)
    assert other["verdict"] == "attested"
    assert "not who made it" in other["detail"]


def test_a_service_state_this_build_has_no_word_for_is_not_called_not_running():
    """Review Important 3: the EDR-9 fix knocked out EDR-24's caveat.

    `_service_word` began answering a sentence instead of None for an unmapped
    `dwCurrentState`, and `find_parts` keys its caveat off `state is None` - so the caveat
    stopped firing, the part stayed `present`, and the row word for `present` is
    "present, not running". The box answered a number nobody mapped; the headline then claimed
    the service does not run, with the fact row beside it saying the opposite.
    """
    row = {"name": "AcmeSvc", "type": 16, "state": None, "state_said": 8, "path": None}
    d = validate({"name": "Acme", "services": ["AcmeSvc"]})
    part = find_parts(d, snap(services=[row]), [])[0]
    assert part["state"] == "present", "it was found; that much is measured"
    assert part["state_reason"], "and whether it runs is not known, which has to be said"
    assert "8" in part["state_reason"], part["state_reason"]
    assert "not known whether it runs" in part["state_reason"]
    assert part["service_state"] is None, "a word this build does not have is not a state"


def test_a_service_whose_state_was_never_queried_still_says_that():
    """The other half: nothing answered at all, which is a different sentence."""
    row = {"name": "AcmeSvc", "type": 16, "state": None, "path": None}
    d = validate({"name": "Acme", "services": ["AcmeSvc"]})
    part = find_parts(d, snap(services=[row]), [])[0]
    assert part["state"] == "present" and part["service_state"] is None
    assert "was not read" in part["state_reason"], part["state_reason"]
    assert "no word for" not in part["state_reason"]


def test_the_summary_takes_the_protection_of_any_running_process_part():
    """Review Important 5: the loop filtered `kind == "process"`.

    A path the user named that matches a running process becomes `kind="path"` and keeps its
    pid and its protection byte. The row then said "no process running" beside `found: 1`, and
    threw away a measured PPL level - on the one line that is "the summary and nothing else".
    """
    d = validate({"name": "Acme", "paths": [r"C:\acme\agent.exe"]})
    rows = [{"pid": 9, "image": r"C:\acme\agent.exe", "started": 1.0, "protection": 0x31}]
    parts = find_parts(d, snap(processes=rows), [])
    assert parts[0]["kind"] == "path" and parts[0]["state"] == "running"
    out = summary(parts)
    assert out["found"] == 1
    assert out["protection"]["word"] == "PPL Antimalware", out["protection"]
    assert out["protection"]["raw"] == "0x31"


def test_the_summary_says_not_read_for_a_path_part_whose_process_list_failed():
    """The same widening on the other branch: an unread part of either kind is the reason."""
    d = validate({"name": "Acme", "paths": [r"C:\acme\agent.exe"]})
    parts = find_parts(d, snap(errors={"processes": "access denied"}), [])
    assert parts[0]["kind"] == "path" and parts[0]["state"] == "unread"
    out = summary(parts)
    assert out["found"] == 0
    assert "not read" in out["protection"]["word"] and "access denied" in out["protection"]["word"]


@pytest.mark.parametrize("value,says", [
    ("MsMpEng.exe", "a name and not a path"),
    (r"%ProgramData%\a.sys", "holds a variable nothing here expands"),
    (r"\Device\HarddiskVolume3\a.sys", "needs the drive letter map"),
    (r"\??\C:\temp\vuln.sys", "an NT object path"),
    (r"System32\drivers\a.sys", "relative to the system root"),
    (r"\SystemRoot\System32\a.sys", "relative to the system root"),
    ("C:/Program Files/a.exe", "forward slashes"),
])
def test_every_shape_a_source_can_name_gets_its_own_sentence(value, says):
    """Review Minor 10: the catch-all said "not an absolute path this box can open".

    False for four of these: Windows opens the forward-slash one, and `_driver_resolve_path`
    resolves the NT object path and both system-root shapes. A sentence that names the wrong
    reason teaches a reader to look in the wrong place.
    """
    out = path_reason(value)
    assert out and says in out, (value, out)
    assert "not an absolute path this box can open" not in out or says in out


def test_one_rule_says_what_an_unexpanded_variable_is():
    """Review Minor 12: two copies of the pattern, one file apart from the fix that named the
    problem (KV-3: two readers of one rule deciding a verdict)."""
    import sys as _sys
    _sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "webui"))
    import app as tdc_app
    import edr_agents as ea
    assert tdc_app._unexpanded_variable is ea.unexpanded_variable


def test_a_grant_through_kd_names_its_own_reason_and_opens_inside_when_ready():
    waiting = {"via": "kd", "ready": False, "reason": "the spike said A (C:\\tools\\kd\\ppl-spike.json)"}
    c = closed_sections({"secure_boot": False}, {"state": "unsupported_arch", "reason": "x64-only upstream"},
                        grant=waiting)
    assert any("local kernel debugger" in r and "said A" in r for r in c["inside"])
    assert not any("x64-only upstream" in r for r in c["inside"])
    ready = closed_sections({"secure_boot": False}, {"state": "unsupported_arch"},
                            grant={"via": "kd", "ready": True, "reason": None})
    assert ready["inside"] == [] and ready["kernel"], "INSIDE opens; KERNEL keeps its own reasons"
