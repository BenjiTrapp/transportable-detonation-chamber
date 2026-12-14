"""The posture of the box in its two groups and four stances (webui/driver_posture.py).

Three switches change what a sample can see (`visible`); three only allow a workbench
box to load what a normal one refuses (`capable`). A box in its normal state is therefore
not the workbench, and a switch nothing could read is never "off".
"""

import pytest

from driver_posture import SWITCHES, STANCES, compact, refusal, stance

NORMAL = {"secure_boot": True, "hvci": False, "blocklist": True, "testsigning": False,
          "kernel_debug": False, "makemeppl": False}


def test_the_real_box_in_its_normal_state_is_capable_not_workbench():     # Review Focus 1
    assert stance(NORMAL) == {"stance": "capable", "visible": [], "capable": ["hvci"], "unread": []}


@pytest.mark.parametrize("name", ["testsigning", "kernel_debug", "makemeppl"])
def test_a_switch_a_sample_sees_makes_it_workbench(name):
    assert stance(dict(NORMAL, **{name: True}))["stance"] == "workbench"


def test_an_unread_visible_switch_is_unread_and_never_off():               # Review Focus 2
    s = stance(dict(NORMAL, kernel_debug=None))
    assert s["stance"] == "unread" and s["unread"] == ["kernel_debug"]


def test_an_unread_capable_switch_is_listed_but_colours_nothing():
    s = stance(dict(NORMAL, hvci=None, secure_boot=True))
    assert s["stance"] == "detonation"
    assert s["unread"] == ["hvci"]


def test_workbench_wins_over_unread():
    assert stance(dict(NORMAL, testsigning=True, kernel_debug=None))["stance"] == "workbench"


def test_a_box_with_every_switch_on_its_ordinary_value_is_detonation():
    s = stance(dict(NORMAL, hvci=True))
    assert s == {"stance": "detonation", "visible": [], "capable": [], "unread": []}


def test_a_missing_key_is_unread_and_not_off():
    s = stance({})
    assert s["stance"] == "unread"
    assert s["unread"] == list(SWITCHES)


def test_the_lists_keep_the_order_of_the_switches():
    s = stance({"secure_boot": False, "hvci": False, "blocklist": False,
                "testsigning": True, "kernel_debug": True, "makemeppl": False})
    assert s["visible"] == ["testsigning", "kernel_debug"]
    assert s["capable"] == ["secure_boot", "hvci", "blocklist"]


def test_every_switch_is_in_exactly_one_group_and_the_route_has_them_all(tdc):
    assert set(SWITCHES) == set(tdc.POSTURE_FIELDS)
    assert {s["group"] for s in SWITCHES.values()} == {"visible", "capable"}
    assert [n for n, s in SWITCHES.items() if s["group"] == "visible"] == [
        "testsigning", "kernel_debug", "makemeppl"]
    assert [n for n, s in SWITCHES.items() if s["group"] == "capable"] == [
        "secure_boot", "hvci", "blocklist"]
    for spec in SWITCHES.values():
        assert isinstance(spec["workbench"], bool) and spec["label"] and spec["means"]


def test_the_stances_are_decided_in_this_order():
    assert STANCES == ("workbench", "unread", "capable", "detonation")


def test_the_refusal_names_what_each_switch_does_to_a_sample():
    text = refusal(dict(NORMAL, testsigning=True, kernel_debug=True))
    assert "watermark" in text and "KdDebuggerEnabled" in text


def test_the_refusal_names_only_the_visible_switches_that_are_on():
    text = refusal(dict(NORMAL, testsigning=True, hvci=False, secure_boot=False))
    assert "watermark" in text
    assert "HVCI" not in text and "Secure Boot" not in text and "MakeMePPL" not in text
    assert "acknowledge_posture" in text


def test_the_refusal_joins_the_switches_with_a_semicolon():
    text = refusal(dict(NORMAL, testsigning=True, kernel_debug=True))
    assert "; kernel debugging is on" in text
    assert text.startswith("This box stands in the workbench posture: test signing is on")


def test_compact_is_the_stance_plus_the_read_at_and_the_six_values():
    posture = dict(NORMAL, kernel_debug=None, read_at="2026-12-03T10:00:00Z",
                   detail={"kernel_debug": "x"})
    c = compact(posture)
    assert c["stance"] == "unread" and c["unread"] == ["kernel_debug"]
    assert c["read_at"] == "2026-12-03T10:00:00Z"
    assert c["switches"] == {name: posture[name] for name in SWITCHES}
    assert "detail" not in c


def test_posture_route_carries_the_stance(tdc, client, monkeypatch):
    monkeypatch.setattr(tdc, "_read_posture", lambda: tdc._posture_answer(NORMAL, {}))
    monkeypatch.setattr(tdc, "_posture_cache", (0.0, None))
    d = client.get("/api/posture").get_json()
    assert d["stance"] == "capable"
    assert d["visible"] == [] and d["capable"] == ["hvci"] and d["unread"] == []
    for name in SWITCHES:
        assert d[name] is NORMAL[name]
    assert d["detail"] and d["read_at"]


JUNK = [0, 1, "0", "1", "False", "True", "", {}, {"a": 1}, [], 0.0]


@pytest.mark.parametrize("junk", JUNK, ids=repr)
@pytest.mark.parametrize("name", list(SWITCHES))
def test_a_value_that_is_no_bool_is_unread(name, junk):
    s = stance(dict(NORMAL, **{name: junk}))
    assert s["unread"] == [name]
    assert name not in s["visible"] and name not in s["capable"]


@pytest.mark.parametrize("junk", JUNK, ids=repr)
def test_a_junk_visible_switch_makes_the_stance_unread(junk):
    assert stance(dict(NORMAL, kernel_debug=junk))["stance"] == "unread"


def test_zero_for_secure_boot_is_not_off_and_so_not_capable():
    s = stance(dict(NORMAL, secure_boot=0, hvci=True))
    assert s["stance"] == "detonation"
    assert s["capable"] == [] and s["unread"] == ["secure_boot"]


def test_compact_shows_a_value_that_is_no_bool_as_none():
    c = compact(dict(NORMAL, hvci="False", testsigning=1))
    assert c["switches"]["hvci"] is None and c["switches"]["testsigning"] is None
    assert c["unread"] == ["testsigning", "hvci"]


@pytest.mark.parametrize("posture", [NORMAL, dict(NORMAL, kernel_debug=None), {}, dict(NORMAL, hvci=False)])
def test_the_refusal_without_a_visible_switch_on_is_an_error(posture):
    with pytest.raises(ValueError, match="workbench"):
        refusal(posture)


# --- what the refusal promises (final review, Important 1) -------------------------------------

def test_the_submit_refusal_says_the_result_carries_the_posture():
    text = refusal(dict(NORMAL, testsigning=True))
    assert text.endswith("Send acknowledge_posture to detonate anyway; the result will carry the posture.")


def test_a_passthrough_refusal_promises_no_record_it_never_writes():
    text = refusal(dict(NORMAL, testsigning=True), passthrough=True)
    assert "the result will carry the posture" not in text
    assert text.endswith("Send acknowledge_posture to detonate anyway; the run's own result does not carry the "
                         "posture; this acknowledgement is noted in the LOGS source drivers, which keeps it only until the "
                         "ring ages it out or the web UI restarts.")
    assert text.startswith("This box stands in the workbench posture: test signing is on")


# --- Secure Boot on a firmware that has none (measured on the UTM box, 2026-12-15) ---------------

def _missing():
    raise FileNotFoundError(2, "Das System kann die angegebene Datei nicht finden")


def test_a_uefi_firmware_without_a_secure_boot_variable_is_off(tdc):
    value, detail = tdc._posture_secure_boot(read_registry=_missing, firmware=lambda: ("uefi", 203))
    assert value is False and "no Secure Boot" in detail and "203" in detail


@pytest.mark.parametrize("firmware", [lambda: ("uefi", None), lambda: ("uefi", 1314), lambda: ("bios", 203),
                                      lambda: (None, None)])
def test_a_missing_key_stays_unread_unless_the_firmware_has_no_variable(tdc, firmware):
    with pytest.raises(FileNotFoundError):
        tdc._posture_secure_boot(read_registry=_missing, firmware=firmware)


def test_the_registry_answer_wins_and_the_firmware_is_not_asked(tdc):
    asked = []
    value, _ = tdc._posture_secure_boot(read_registry=lambda: (True, "HKLM\\...\\UEFISecureBootEnabled is 1"),
                                        firmware=lambda: asked.append(1) or ("uefi", 203))
    assert value is True and asked == []


def test_an_unreadable_key_is_not_asked_of_the_firmware(tdc):
    def denied():
        raise PermissionError(5, "Zugriff verweigert")
    with pytest.raises(PermissionError):
        tdc._posture_secure_boot(read_registry=denied, firmware=lambda: ("uefi", 203))
