"""What the box measured about local kernel debugging, and whether its symbols are usable.

Two defects these tests exist against:

  * a verdict nobody measured being shown as one. No marker, an unreadable marker, or a
    marker from another Windows build must all read `unprobed` - never `works`, and never
    "does not work" either.
  * a question that cannot be asked being answered anyway. `dps nt!Psp...` without
    `ntoskrnl.pdb` prints addresses nobody can attribute, so such a query has to come back
    as unavailable with the symbol state as its reason.
"""

import pytest

import kd_session
from kd_probe import (PROBE_SCRIPT, VERDICTS, marker_build_matches, marker_posture_matches,
                      queries_available, read_marker, symbol_state)

WORKS = '{"verdict": "works", "reason": "kd answered with a driver object", "build": "26220.5770"}'
SIG = {"guid": "3A2B1C4D5E6F7A8B9C0D1E2F3A4B5C6D", "age": 1, "name": "ntkrnlmp.pdb"}
OTHER = {"guid": "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", "age": 1, "name": "ntkrnlmp.pdb"}


def test_no_marker_is_unprobed_and_names_the_script():
    out = read_marker(None)
    assert out["verdict"] == "unprobed"
    assert PROBE_SCRIPT in out["reason"] and "guess" in out["reason"]
    assert out["stale_build"] is False


@pytest.mark.parametrize("text", ["", "   ", "{not json", "[]", "null", "7", '"works"'])
def test_a_marker_that_is_not_an_object_is_unprobed(text):
    assert read_marker(text)["verdict"] == "unprobed"
    assert read_marker(text)["reason"]


@pytest.mark.parametrize("text", ['{}', '{"verdict": null}', '{"verdict": "fine"}', '{"verdict": "unprobed"}',
                                  '{"verdict": "WORKS"}', '{"verdict": 1}', '{"reason": "all good"}'])
def test_a_verdict_that_is_not_one_of_the_four_is_unprobed_never_works(text):
    out = read_marker(text)
    assert out["verdict"] == "unprobed" and out["reason"]


@pytest.mark.parametrize("verdict", ["works", "refused", "unavailable", "error"])
def test_each_measured_verdict_is_carried_with_its_reason(verdict):
    out = read_marker('{"verdict": "%s", "reason": "because", "build": "26220.5770", "arch": "arm64"}' % verdict)
    assert out["verdict"] == verdict and out["reason"] == "because"
    assert out["build"] == "26220.5770" and out["arch"] == "arm64"


def test_a_measured_verdict_without_a_reason_still_says_something():
    assert read_marker('{"verdict": "works"}')["reason"]


def test_the_evidence_fields_of_the_marker_travel():
    out = read_marker('{"verdict": "refused", "reason": "Secure Boot is on", "secure_boot": true, "debug": null,'
                      ' "elevated": true, "kd": "C:\\\\kd.exe", "command": "kd -kl", "output": "raw bcdedit"}')
    assert out["secure_boot"] is True and out["debug"] is None and out["elevated"] is True
    assert out["kd"].endswith("kd.exe") and out["command"] and out["output"] == "raw bcdedit"


def test_a_marker_measured_on_another_build_is_unprobed_again():
    marker = read_marker(WORKS)
    assert marker_build_matches(marker, "26220.5770") is True and marker["verdict"] == "works"
    marker = read_marker(WORKS)
    assert marker_build_matches(marker, "27000.1") is False
    assert marker["stale_build"] is True and marker["verdict"] == "unprobed"
    assert "26220.5770" in marker["reason"] and "27000.1" in marker["reason"]


@pytest.mark.parametrize("build", [None, "", "   ", 7])
def test_a_build_nobody_could_read_is_not_a_mismatch(build):
    marker = read_marker(WORKS)
    assert marker_build_matches(marker, build) is None
    assert marker["verdict"] == "works" and marker["stale_build"] is False


def test_a_marker_without_a_build_is_not_a_mismatch_either():
    marker = read_marker('{"verdict": "works", "reason": "ok"}')
    assert marker_build_matches(marker, "26220.5770") is None
    assert marker["verdict"] == "works"


@pytest.mark.parametrize("expected,found,state", [
    (SIG, None, "missing"),
    (SIG, OTHER, "stale"),
    (SIG, SIG, "ok"),
    (SIG, {"guid": SIG["guid"], "age": 2}, "stale"),
    (SIG, {"guid": SIG["guid"].lower(), "age": 1}, "ok"),
    (None, SIG, "unread"),
    ({}, SIG, "unread"),
    ({"guid": "A"}, SIG, "unread"),
    (SIG, {"age": 1}, "unread"),
])
def test_the_symbol_state_tells_ok_from_stale_from_missing_from_unread(expected, found, state):
    out = symbol_state(expected, found)
    assert out["state"] == state, out
    assert out["reason"], "every state says why"
    assert out["expected"] is expected and out["found"] is found


def test_a_missing_or_stale_store_names_make_symbols():
    assert "make symbols" in symbol_state(SIG, None)["reason"]
    assert "make symbols" in symbol_state(SIG, OTHER)["reason"]


def test_an_unread_signature_is_not_reported_as_a_missing_store():
    out = symbol_state(None, None)
    assert out["state"] == "unread" and "could not be read" in out["reason"]


def test_a_symbol_hungry_query_is_not_available_without_symbols():
    out = queries_available(read_marker(WORKS), symbol_state(SIG, None))
    assert out["minifilters"]["available"] and out["driver_object"]["available"]
    assert out["minifilters"]["reason"] is None
    for name in ("process_callbacks", "thread_callbacks", "image_callbacks", "process_protection"):
        assert not out[name]["available"], name
        assert "symbol" in out[name]["reason"].lower() and "make symbols" in out[name]["reason"]


def test_every_query_is_available_once_the_probe_works_and_the_store_matches():
    out = queries_available(read_marker(WORKS), symbol_state(SIG, SIG))
    assert set(out) == set(kd_session.QUERIES)
    assert all(entry["available"] for entry in out.values())


@pytest.mark.parametrize("marker_text", [None, '{"verdict": "refused", "reason": "Secure Boot is on"}',
                                         '{"verdict": "unavailable", "reason": "no kd.exe"}',
                                         '{"verdict": "error", "reason": "not elevated"}'])
def test_nothing_is_available_while_the_probe_did_not_say_works(marker_text):
    out = queries_available(read_marker(marker_text), symbol_state(SIG, SIG))
    assert not any(entry["available"] for entry in out.values())
    reasons = {entry["reason"] for entry in out.values()}
    assert len(reasons) == 1 and reasons.pop() == read_marker(marker_text)["reason"]


@pytest.mark.parametrize("marker,symbols", [(None, None), ({}, {}), ("works", "ok"), (7, 7)])
def test_queries_available_never_raises_on_rubbish(marker, symbols):
    out = queries_available(marker, symbols)
    assert set(out) == set(kd_session.QUERIES)
    assert not any(entry["available"] for entry in out.values())


def test_unprobed_is_a_verdict_of_its_own_and_not_one_of_the_probe_s():
    assert VERDICTS == ("works", "refused", "unavailable", "error", "unprobed")


# --- a measurement belongs to the posture it was made in ------------------------------------

WORKS_POSTURE = ('{"verdict": "works", "reason": "kd answered with a driver object", '
                 '"secure_boot": false, "debug": true}')


def test_a_posture_that_matches_the_measurement_leaves_it_alone():
    marker = read_marker(WORKS_POSTURE)
    assert marker_posture_matches(marker, {"secure_boot": False, "kernel_debug": True}) is True
    assert marker["verdict"] == "works"


@pytest.mark.parametrize("posture", [{"secure_boot": True, "kernel_debug": True},
                                     {"secure_boot": False, "kernel_debug": False},
                                     {"secure_boot": True, "kernel_debug": False}])
def test_a_posture_that_moved_makes_the_measurement_unprobed_again(posture):
    """Turn Secure Boot back on and `works` is no longer a measurement of this box.

    Without this the status says `works` beside a live `kernel_debug: false`, `open` starts kd
    anyway, and the user gets a 500 where a named state belonged.
    """
    marker = read_marker(WORKS_POSTURE)
    assert marker_posture_matches(marker, posture) is False
    assert marker["verdict"] == "unprobed"
    assert "posture" in marker["reason"] and PROBE_SCRIPT in marker["reason"]


@pytest.mark.parametrize("posture", [{}, {"secure_boot": None, "kernel_debug": None}, None, "on"])
def test_a_posture_nobody_read_is_not_a_mismatch(posture):
    marker = read_marker(WORKS_POSTURE)
    assert marker_posture_matches(marker, posture) is None
    assert marker["verdict"] == "works"


def test_a_marker_that_kept_no_posture_is_not_a_mismatch_either():
    marker = read_marker('{"verdict": "works", "reason": "ok"}')
    assert marker_posture_matches(marker, {"secure_boot": False, "kernel_debug": True}) is None
    assert marker["verdict"] == "works"


def test_a_marker_that_is_not_works_is_left_alone_by_the_posture_check():
    marker = read_marker('{"verdict": "refused", "reason": "Secure Boot is on", "secure_boot": true}')
    assert marker_posture_matches(marker, {"secure_boot": False, "kernel_debug": True}) is None
    assert marker["verdict"] == "refused", "a refusal is not re-judged by a later posture"


def test_every_query_answer_carries_its_label_and_what_it_needs_filled_in():
    """The browser renders the label and decides whether to send an argument, from this.

    Without it the panel took the underscores out of the key for a label, and sent the one
    argument it had to every query it rendered - which made `minifilters` answer 400 for ever.
    """
    out = queries_available(read_marker(WORKS), symbol_state(SIG, SIG))
    for name, entry in out.items():
        assert set(entry) == {"label", "argument", "available", "reason"}, name
        assert entry["label"] == kd_session.QUERIES[name]["label"]
        assert entry["argument"] == kd_session.QUERIES[name]["argument"]


def test_the_instruction_is_a_command_that_actually_runs():
    """The box's execution policy refuses a .ps1 called by name.

    Measured on the real box: `& C:\\tdc\\scripts\\probe-local-kd.ps1` answers with a
    PSSecurityException, so "run scripts\\probe-local-kd.ps1" was an instruction that did not
    work. Every reason that asks for a measurement names the command that does.
    """
    from kd_probe import PROBE_COMMAND
    assert "-ExecutionPolicy Bypass" in PROBE_COMMAND and "-File" in PROBE_COMMAND
    assert PROBE_COMMAND.endswith("-Force")
    reasons = [read_marker(None)["reason"],
               read_marker("{not json")["reason"],
               read_marker('{"verdict": "fine"}')["reason"]]
    marker = read_marker(WORKS)
    marker_build_matches(marker, "99999.1")
    reasons.append(marker["reason"])
    moved = read_marker(WORKS_POSTURE)
    marker_posture_matches(moved, {"secure_boot": True, "kernel_debug": True})
    reasons.append(moved["reason"])
    for reason in reasons:
        assert PROBE_COMMAND in reason, reason
