"""The button that switches the posture: what a switch changes, and the route that runs it.

The rule these tests hold the web UI to: the posture changes by a press on the DASHBOARD, after its one warning
was accepted, and never while a detonation is under way. The route runs `set-workbench-mode.ps1 -On|-Off -Reboot`
in the guest and nothing else; Secure Boot and the TPM stay the host's step. No MCP tool reaches it
(tests/test_mcp.py::test_there_is_still_no_mcp_tool_that_changes_the_posture).
"""

import pytest

import driver_posture

WORKBENCH = dict(secure_boot=False, hvci=False, blocklist=False, testsigning=True, kernel_debug=True,
                 makemeppl=False)
CAPABLE = dict(WORKBENCH, testsigning=False, kernel_debug=False, blocklist=True)
DETONATION = dict(secure_boot=True, hvci=True, blocklist=True, testsigning=False, kernel_debug=False,
                  makemeppl=False)


# --- what a switch changes (driver_posture) --------------------------------------------------------------------

def test_the_target_is_off_in_the_workbench_posture_and_on_everywhere_else():
    assert driver_posture.mode_target(WORKBENCH) == "off"
    assert driver_posture.mode_target(CAPABLE) == "on"
    assert driver_posture.mode_target(DETONATION) == "on"
    assert driver_posture.mode_target(dict(CAPABLE, kernel_debug=None)) == "on"


def test_off_names_the_three_switches_the_script_writes_with_now_and_after():
    plan = driver_posture.mode_plan(WORKBENCH, "off")
    assert plan["mode"] == "off"
    assert [(c["switch"], c["now"], c["after"]) for c in plan["changes"]] == [
        ("testsigning", True, False), ("kernel_debug", True, False), ("blocklist", False, True)]
    assert [c["label"] for c in plan["changes"]] == ["Test signing", "Kernel debugging", "MS driver blocklist"]
    assert plan["refused"] is None


def test_off_leaves_secure_boot_alone_so_a_box_without_tpm_stays_capable():
    plan = driver_posture.mode_plan(WORKBENCH, "off")
    assert plan["after"] == "capable"
    assert "secure_boot" not in [c["switch"] for c in plan["changes"]]
    assert driver_posture.mode_plan(dict(WORKBENCH, secure_boot=True, hvci=True), "off")["after"] == "detonation"


def test_on_names_only_the_switches_that_are_not_there_yet():
    plan = driver_posture.mode_plan(dict(CAPABLE, blocklist=False), "on")
    assert [(c["switch"], c["now"], c["after"]) for c in plan["changes"]] == [
        ("testsigning", False, True), ("kernel_debug", False, True)]
    assert plan["after"] == "workbench" and plan["refused"] is None


def test_a_switch_nothing_read_is_a_change_from_unread():
    plan = driver_posture.mode_plan(dict(CAPABLE, kernel_debug=None), "on")
    assert ("kernel_debug", None, True) in [(c["switch"], c["now"], c["after"]) for c in plan["changes"]]


def test_on_is_refused_while_secure_boot_is_on_and_names_the_tpm_as_the_hosts_step():
    plan = driver_posture.mode_plan(DETONATION, "on")
    assert plan["refused"] and "Secure Boot is on" in plan["refused"]
    assert "TPM" in plan["refused"] and "UTM" in plan["refused"]


def test_on_is_refused_while_secure_boot_is_unread_because_unread_is_never_off():
    plan = driver_posture.mode_plan(dict(CAPABLE, secure_boot=None), "on")
    assert plan["refused"] and "could not be read" in plan["refused"]


def test_off_is_never_refused_for_secure_boot():
    assert driver_posture.mode_plan(dict(WORKBENCH, secure_boot=None), "off")["refused"] is None
    assert driver_posture.mode_plan(dict(WORKBENCH, secure_boot=True), "off")["refused"] is None


def test_a_mode_that_is_neither_on_nor_off_is_a_value_error():
    with pytest.raises(ValueError):
        driver_posture.mode_plan(WORKBENCH, "maybe")


def test_the_three_switches_are_the_ones_set_workbench_mode_writes():
    assert driver_posture.MODE_SWITCHES == {
        "on": {"testsigning": True, "kernel_debug": True, "blocklist": False},
        "off": {"testsigning": False, "kernel_debug": False, "blocklist": True},
    }


# --- the routes -------------------------------------------------------------------------------------------------

@pytest.fixture
def box(tdc, monkeypatch):
    """A box in `posture`, with the script's run recorded instead of made."""

    class Box:
        runs = []
        answer = (0, "[+] Workbench posture set.\n[i] Restarting now.\n")

        def posture(self, values):
            monkeypatch.setattr(tdc, "_read_posture", lambda: tdc._posture_answer(values, {}))
            monkeypatch.setattr(tdc, "_posture_cache", (0.0, None))

    b = Box()
    b.runs = []

    def run(mode):
        b.runs.append(mode)
        return b.answer

    monkeypatch.setattr(tdc, "_posture_mode_run", run)
    monkeypatch.setattr(tdc, "_posture_mode_unavailable", lambda: None)
    monkeypatch.setattr(tdc, "_posture_switching", None)
    b.posture(WORKBENCH)
    return b


def _press(client, mode, **extra):
    return client.post("/api/posture/mode", json=dict({"mode": mode, "accepted": True}, **extra))


def test_get_says_where_the_button_goes_and_what_it_changes(box, client):
    d = client.get("/api/posture/mode").get_json()
    assert d["target"] == "off" and d["mode"] == "off" and d["after"] == "capable"
    assert [c["switch"] for c in d["changes"]] == ["testsigning", "kernel_debug", "blocklist"]
    assert d["refused"] is None and d["busy"] is None and d["switching"] is None
    assert d["unavailable"] is None
    assert isinstance(d["instance"], str) and d["instance"]


def test_get_carries_the_refusal_of_on_while_secure_boot_is_on(box, client):
    box.posture(DETONATION)
    d = client.get("/api/posture/mode").get_json()
    assert d["target"] == "on" and "Secure Boot is on" in d["refused"]


def test_an_accepted_press_runs_the_script_once_and_answers_restarting(box, client):
    r = _press(client, "off")
    assert r.status_code == 202, r.get_json()
    d = r.get_json()
    assert d["restarting"] is True and d["mode"] == "off"
    assert "Restarting now" in d["output"]
    assert box.runs == ["off"]


def test_the_press_must_carry_the_accepted_warning(box, client):
    for body in ({"mode": "off"}, {"mode": "off", "accepted": False}, {"mode": "off", "accepted": "yes"}):
        r = client.post("/api/posture/mode", json=body)
        assert r.status_code == 400, body
        assert "warning" in r.get_json()["error"]
    assert box.runs == []


@pytest.mark.parametrize("body", [{"mode": "maybe", "accepted": True}, {"accepted": True}, ["off"], "off"])
def test_a_mode_that_is_neither_on_nor_off_is_400(box, client, body):
    r = client.post("/api/posture/mode", json=body)
    assert r.status_code == 400
    assert box.runs == []


def test_on_while_secure_boot_is_on_is_409_with_its_reason_and_runs_nothing(box, client):
    box.posture(DETONATION)
    r = _press(client, "on")
    assert r.status_code == 409
    assert "Secure Boot is on" in r.get_json()["error"]
    assert box.runs == []


def test_on_while_secure_boot_is_unread_is_409(box, client):
    box.posture(dict(CAPABLE, secure_boot=None))
    r = _press(client, "on")
    assert r.status_code == 409 and "could not be read" in r.get_json()["error"]
    assert box.runs == []


def test_a_running_submission_locks_the_switch(box, client, tdc, monkeypatch):
    monkeypatch.setattr(tdc, "_submits_running", lambda: 1)
    r = _press(client, "off")
    assert r.status_code == 409
    d = r.get_json()
    assert d["busy"] and "submission" in d["error"]
    assert box.runs == []
    assert "submission" in client.get("/api/posture/mode").get_json()["busy"]


def test_an_isolated_submission_under_way_locks_the_switch(box, client, tdc, monkeypatch):
    monkeypatch.setattr(tdc, "_net_submission", {"id": "x", "phase": "pending"})
    r = _press(client, "off")
    assert r.status_code == 409 and "submission" in r.get_json()["error"]
    monkeypatch.setattr(tdc, "_net_submission", {"id": "x", "phase": "done"})
    assert _press(client, "off").status_code == 202


def test_a_network_session_locks_the_switch(box, client, tdc, monkeypatch):
    monkeypatch.setattr(tdc, "_net_session_under_way", lambda: True)
    r = _press(client, "off")
    assert r.status_code == 409 and "network session" in r.get_json()["error"]
    assert box.runs == []


def test_an_inside_session_locks_the_switch(box, client, tdc, monkeypatch):
    monkeypatch.setattr(tdc, "_ppl_session", ("sid", object(), "kd", "defender"))
    r = _press(client, "off")
    assert r.status_code == 409 and "INSIDE" in r.get_json()["error"]
    assert box.runs == []


def test_a_submission_request_is_counted_while_it_runs(tdc, client, monkeypatch):
    seen = []

    def handler():
        seen.append(tdc._submits_running())
        return tdc.jsonify({}), 200

    monkeypatch.setitem(tdc.app.view_functions, "api_submit", handler)
    client.post("/api/submit", data={})
    assert seen == [1]
    assert tdc._submits_running() == 0


def test_a_second_press_while_the_first_one_restarts_the_box_is_409(box, client):
    assert _press(client, "off").status_code == 202
    r = _press(client, "off")
    assert r.status_code == 409 and "restart" in r.get_json()["error"]
    assert box.runs == ["off"]
    assert client.get("/api/posture/mode").get_json()["switching"]["mode"] == "off"


def test_a_script_that_fails_is_500_with_its_output_and_the_box_is_not_restarting(box, client):
    box.answer = (1, "[!] bcdedit /set testsigning off failed with exit code 5")
    r = _press(client, "off")
    assert r.status_code == 500
    d = r.get_json()
    assert "exit code 5" in d["output"] and "set-workbench-mode.ps1" in d["error"]
    assert client.get("/api/posture/mode").get_json()["switching"] is None


def test_a_box_that_cannot_run_the_script_is_501(box, client, tdc, monkeypatch):
    monkeypatch.setattr(tdc, "_posture_mode_unavailable", lambda: "the script is not there")
    r = _press(client, "off")
    assert r.status_code == 501 and "not there" in r.get_json()["error"]
    assert box.runs == []


def test_the_mcp_server_is_refused(box, client):
    r = client.post("/api/posture/mode", json={"mode": "off", "accepted": True}, headers={"X-TDC-Client": "mcp"})
    assert r.status_code == 403
    assert box.runs == []


def test_a_cross_site_press_is_refused_by_the_origin_rule(box, client):
    r = client.post("/api/posture/mode", json={"mode": "off", "accepted": True},
                    headers={"Origin": "http://evil.example"})
    assert r.status_code == 403 and box.runs == []


def test_a_foreign_host_is_refused_by_the_host_rule(box, client):
    r = client.post("/api/posture/mode", json={"mode": "off", "accepted": True},
                    headers={"Host": "evil.example"})
    assert r.status_code == 403 and box.runs == []
    assert client.get("/api/posture/mode", headers={"Host": "evil.example"}).status_code == 403


def test_a_same_origin_press_goes_through(box, client):
    r = client.post("/api/posture/mode", json={"mode": "off", "accepted": True},
                    headers={"Origin": "http://localhost"})
    assert r.status_code == 202


def test_the_script_is_run_with_the_mode_and_reboot(tdc, monkeypatch):
    calls = []

    class Done:
        returncode = 0
        stdout = "[i] Restarting now.\n"
        stderr = ""

    monkeypatch.setattr(tdc.subprocess, "run", lambda args, **kw: calls.append((args, kw)) or Done())
    assert tdc._posture_mode_run("on") == (0, "[i] Restarting now.\n")
    args, kw = calls[0]
    assert args[-3:] == [tdc.POSTURE_MODE_SCRIPT, "-On", "-Reboot"]
    assert "-File" in args and "powershell" in args[0].lower()
    assert kw.get("timeout")
    tdc._posture_mode_run("off")
    assert calls[1][0][-2:] == ["-Off", "-Reboot"]


def test_the_script_is_the_one_deploy_puts_in_the_guest():
    import app
    assert app.POSTURE_MODE_SCRIPT == r"C:\tdc\scripts\set-workbench-mode.ps1"


# --- the rule, as the docs and the script say it ------------------------------------------------------------------

def _read(*parts):
    import os
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, *parts), encoding="utf-8") as handle:
        return handle.read()


def _flat(text):
    import re
    return re.sub(r"\s+", " ", text)


def test_the_script_names_the_button_and_keeps_the_mcp_server_out():
    head = _flat(_read("scripts", "set-workbench-mode.ps1").split("param(")[0])
    assert "no button of the web UI, no route" not in head
    assert "DASHBOARD" in head and "POST /api/posture/mode" in head and "warning" in head
    assert "No MCP tool reaches it" in head


def test_the_drivers_guide_states_the_new_rule():
    text = _read("docs", "drivers.md")
    section = _flat(text[text.index("## Switching to the workbench posture"):])
    section = section[:section.index("### On UTM")]
    assert "No button, no route" not in section
    for said in ("DASHBOARD", "warning", "409", "submission", "network session", "INSIDE", "MCP",
                 "Secure Boot", "TPM", "capable", "restart"):
        assert said in section, said


def test_the_api_reference_has_the_two_rows_and_no_longer_says_no_route_switches():
    text = _read("docs", "api-drivers.md")
    assert "| GET | `/api/posture/mode`" in text and "| POST | `/api/posture/mode`" in text
    flat = _flat(text)
    assert "none that switches the posture" not in flat
    assert "a route only ever *reads* it" not in flat


def test_the_kernel_views_guide_names_the_button():
    flat = _flat(_read("docs", "kernel-views.md"))
    assert "Nothing here changes the posture of a box." not in flat
    assert "DASHBOARD" in flat


def test_the_drivers_tab_help_names_the_dashboard_button():
    flat = _flat(_read("webui", "templates", "index.html"))
    assert "(by a script, never from this tab)" not in flat
    assert "DASHBOARD" in flat
