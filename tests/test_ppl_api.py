"""`/api/ppl/status`: what the inside view waits for, and why it waits on this box.

The route exists so that INSIDE can say what is missing instead of being a closed panel with
no reason. On an arm64 box it says the one thing that is true there: there is no artifact to
install, and why.
"""

import os

import pytest

import ppl_grant


@pytest.fixture
def pplbox(tdc, tmp_path, monkeypatch):
    monkeypatch.setattr(tdc, "MAKEMEPPL_DIR", str(tmp_path / "prebuilt" / "makemeppl"))

    class Box:
        def artifact(self, arch, names=()):
            directory = tmp_path / "prebuilt" / "makemeppl" / arch
            directory.mkdir(parents=True, exist_ok=True)
            for name in names:
                (directory / name).write_bytes(b"\0")

        def arch(self, value):
            monkeypatch.setattr(tdc.binary_graph, "host_arch", lambda: value)

    box = Box()
    box.arch("arm64")
    return box


def test_an_arm64_box_names_the_architecture_the_path_and_the_three_files(pplbox, client):
    out = client.get("/api/ppl/status").get_json()
    artifact = out["artifact"]
    assert artifact["state"] == "unsupported_arch"
    assert artifact["arch"] == "arm64" and artifact["dir"].endswith("arm64")
    assert [entry["name"] for entry in artifact["files"]] == list(ppl_grant.ARTIFACT_FILES)
    assert "x64" in artifact["reason"] and "compatibility mode" in artifact["reason"]


def test_the_closed_reasons_are_there_and_name_what_the_inside_view_needs(pplbox, client):
    out = client.get("/api/ppl/status").get_json()
    assert out["closed"], "INSIDE is closed, and the reason is the answer"
    assert any("PPL" in reason for reason in out["closed"])


def test_the_posture_travels_so_a_reader_sees_what_else_is_in_the_way(pplbox, client):
    out = client.get("/api/ppl/status").get_json()
    assert set(out["posture"]) == {"secure_boot", "testsigning", "hvci", "makemeppl"}


def test_an_x64_box_without_the_files_is_absent_and_names_the_directory(pplbox, client):
    pplbox.arch("x64")
    out = client.get("/api/ppl/status").get_json()["artifact"]
    assert out["state"] == "absent" and out["dir"] in out["reason"]


def test_an_x64_box_with_two_of_three_files_says_which_one_is_missing(pplbox, client):
    pplbox.arch("x64")
    pplbox.artifact("x64", ("MakeMePPL.sys", "ppl_test.cer"))
    out = client.get("/api/ppl/status").get_json()["artifact"]
    assert out["state"] == "incomplete" and "PplCtl.exe" in out["reason"]
    assert [entry["present"] for entry in out["files"]] == [True, False, True]


def test_an_x64_box_with_all_three_is_ready(pplbox, client):
    pplbox.arch("x64")
    pplbox.artifact("x64", ppl_grant.ARTIFACT_FILES)
    out = client.get("/api/ppl/status").get_json()["artifact"]
    assert out["state"] == "ready" and out["complete"] is True


def test_the_route_reads_no_other_architecture_s_directory(pplbox, client):
    pplbox.arch("arm64")
    pplbox.artifact("x64", ppl_grant.ARTIFACT_FILES)
    out = client.get("/api/ppl/status").get_json()["artifact"]
    assert out["state"] == "unsupported_arch", "an x64 artifact is not this box's"
    assert all(entry["present"] is False for entry in out["files"])


def test_the_status_says_how_a_grant_would_go_and_whether_it_is_ready(pplbox, tdc, client, monkeypatch, tmp_path):
    spike = tmp_path / "ppl-spike.json"
    monkeypatch.setattr(tdc, "PPL_SPIKE_FILE", str(spike))
    monkeypatch.setattr(tdc, "_posture", lambda: {"secure_boot": False, "testsigning": True, "blocklist": False,
                                                  "hvci": False, "makemeppl": False, "kernel_debug": True})
    out = client.get("/api/ppl/status").get_json()
    assert out["grant"]["via"] == "kd" and out["grant"]["ready"] is False and "make ppl-spike" in out["grant"]["reason"]
    spike.write_text('{"verdict": "B", "build": 26300, "steps": []}')
    out = client.get("/api/ppl/status").get_json()
    assert out["grant"] == {"via": "kd", "ready": True, "reason": None} and out["closed"] == []
    spike.write_text('{"verdict": null, "partial": true, "steps": []}')
    assert client.get("/api/ppl/status").get_json()["grant"]["ready"] is False
    spike.write_text("not json")
    assert client.get("/api/ppl/status").get_json()["grant"]["ready"] is False


def test_the_stance_is_worked_out_from_the_switches_as_api_posture_does(pplbox, tdc, client, monkeypatch, tmp_path):
    """Measured on the box on 2026-12-15: `_posture()` carries the switches only, the stance is driver_posture's.
    A grant route that read `stance` off `_posture()` saw None and called a workbench box the detonation posture."""
    spike = tmp_path / "ppl-spike.json"
    spike.write_text('{"verdict": "B", "build": 26300, "steps": []}')
    monkeypatch.setattr(tdc, "PPL_SPIKE_FILE", str(spike))
    monkeypatch.setattr(tdc, "_posture", lambda: {"secure_boot": False, "testsigning": True, "hvci": False,
                                                  "blocklist": False, "kernel_debug": True, "makemeppl": False,
                                                  "detail": {}, "read_at": "x"})
    assert client.get("/api/posture").get_json()["stance"] == "workbench"
    assert client.get("/api/ppl/status").get_json()["grant"] == {"via": "kd", "ready": True, "reason": None}


def test_the_posture_carries_how_ppl_would_be_granted(pplbox, tdc, client, monkeypatch):
    """The banner says "MakeMePPL not loaded", which on the arm64 box is no word about PPL: the grant goes through
    kd there. /api/posture carries the grant's way beside the switches, so the banner can say it."""
    monkeypatch.setattr(tdc, "_ppl_grant_route", lambda artifact=None, posture=None: {"via": "kd", "ready": True,
                                                                                    "reason": None})
    d = client.get("/api/posture").get_json()
    assert d["ppl"] == {"via": "kd", "ready": True, "reason": None}
