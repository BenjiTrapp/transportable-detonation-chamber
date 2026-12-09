"""The PPL contract: the artifact that is not there, and the grant that would use it.

There is no arm64 MakeMePPL to install, and that is the point of these tests: the state has
to say so with the reason, not with "not supported", and not by pretending a file is missing
that could never exist here.

  * **arm64 is a measured fact, not an opinion.** MakeMePPL's own README requires a Windows
    x64 test VM and ships no release; a kernel driver has no compatibility mode on arm64.
    So an arm64 box is `unsupported_arch` with that reason, even if three files happened to
    lie in the directory.
  * **`loaded` that nobody read is not `False`.** A driver nobody could ask about is None.
  * **The grant always clears.** Whatever happens between `set` and `resume`, the protection
    is taken off again.
  * **Only a confirmed `0x31` counts.** "Looks fine" is not a confirmation.
"""

import pytest

from ppl_grant import (ARTIFACT_FILES, PROTECTION_ANTIMALWARE, UPSTREAM_X64_ONLY, HelperReader, artifact_state,
                       grant_steps, verify_protection)

ALL_THERE = {name: True for name in ARTIFACT_FILES}
NONE_THERE = {name: False for name in ARTIFACT_FILES}


def test_arm64_is_unsupported_arch_with_the_upstream_reason():
    out = artifact_state("arm64", NONE_THERE, False, "26220.5770")
    assert out["state"] == "unsupported_arch"
    assert "x64" in out["reason"]
    assert "compatibility mode" in out["reason"]
    assert out["dir"].endswith("arm64")


def test_arm64_stays_unsupported_even_with_every_file_in_place():
    """A file in the directory does not make a driver loadable on an architecture it is not built for."""
    out = artifact_state("arm64", ALL_THERE, False, "26220.5770")
    assert out["state"] == "unsupported_arch" and not out["complete"]


def test_the_reason_is_the_one_sentence_the_module_publishes():
    assert UPSTREAM_X64_ONLY in artifact_state("arm64", NONE_THERE, None, None)["reason"]


def test_a_file_that_is_there_and_one_that_is_not_are_both_named():
    out = artifact_state("x64", {"MakeMePPL.sys": True, "PplCtl.exe": False, "ppl_test.cer": True},
                         False, "26100.1")
    assert out["state"] == "incomplete"
    assert [entry["present"] for entry in out["files"]] == [True, False, True]
    assert [entry["name"] for entry in out["files"]] == list(ARTIFACT_FILES)
    assert out["dir"].endswith("x64") and not out["complete"]
    assert "PplCtl.exe" in out["reason"]


def test_nothing_there_at_all_is_absent_and_names_the_directory():
    out = artifact_state("x64", NONE_THERE, False, "26100.1")
    assert out["state"] == "absent"
    assert out["dir"] in out["reason"]
    assert all(entry["present"] is False for entry in out["files"])


def test_everything_there_is_ready():
    out = artifact_state("x64", ALL_THERE, False, "26100.1")
    assert out["state"] == "ready" and out["complete"] is True
    assert out["loaded"] is False


def test_loaded_that_was_not_read_is_not_false():
    out = artifact_state("x64", ALL_THERE, None, "26100.1")
    assert out["loaded"] is None
    assert "not read" in out["reason"].lower() or "could not" in out["reason"].lower()


def test_a_build_the_driver_does_not_know_is_a_named_state_not_a_failure():
    out = artifact_state("x64", ALL_THERE, True, "99999.1", supported_builds=("26100.1",))
    assert out["build_supported"] is False
    assert "99999.1" in out["reason"]
    assert out["state"] == "ready", "the artifact is there; the build is a separate statement"


def test_a_build_nobody_read_leaves_the_question_open():
    out = artifact_state("x64", ALL_THERE, True, None, supported_builds=("26100.1",))
    assert out["build_supported"] is None


def test_an_architecture_nobody_read_is_not_silently_x64():
    out = artifact_state(None, NONE_THERE, None, None)
    assert out["state"] == "unsupported_arch"
    assert "architecture" in out["reason"].lower()


def test_the_grant_always_clears_even_when_the_check_fails():
    steps = grant_steps(4242)
    assert [step["step"] for step in steps] == ["set", "query", "resume", "clear"]
    assert steps[-1]["always"] is True
    assert not any(step["always"] for step in steps[:-1])
    assert "4242" in steps[0]["command"] and "4242" in steps[-1]["command"]
    assert steps[1]["expect"] == hex(PROTECTION_ANTIMALWARE)


def test_the_grant_sets_before_it_resumes():
    """CREATE_SUSPENDED, set, verify, only then resume: the name filter loses this race."""
    steps = grant_steps(7)
    assert steps[0]["step"] == "set" and steps[2]["step"] == "resume"
    assert steps[2]["command"] is None, "resuming is ours, not PplCtl's"
    assert "--name" not in " ".join(step["command"] or "" for step in steps)


@pytest.mark.parametrize("pid", [0, -1, None, "4", 1.5, True])
def test_a_pid_that_is_not_one_is_refused(pid):
    with pytest.raises(ValueError):
        grant_steps(pid)


@pytest.mark.parametrize("answer,ok", [
    ("Protection: 0x31", True),
    ("0x31", True),
    ("  protection 0X31 (PsProtectedSignerAntimalware-Light)  ", True),
    ("", False),
    ("Protection: 0x00", False),
    ("0x51", False),
    ("0x310", False),
    ("error: no such process", False),
    ("Protection: none", False),
    (None, False),
    (7, False),
])
def test_only_a_confirmed_antimalware_light_counts(answer, ok):
    assert verify_protection(answer) is ok


def test_the_helper_vouches_for_the_module_list_or_gives_none():
    assert HelperReader(run=lambda args: '{"modules": [], "complete": false}').modules_whole() is None
    assert HelperReader(run=lambda args: '{"modules": [], "complete": true}').modules_whole() == []
    assert HelperReader(run=lambda args: '{"modules": []}').modules_whole() is None


def test_the_helper_reads_what_the_measurement_needs():
    answer = ('{"view": "x64", "build": "26100.1", "modules": [{"name": "ntdll.dll", "base": 1, "size": 2,'
              ' "path": "C:\\\\ntdll.dll"}], "complete": true, "read": "41424344",'
              ' "region": {"base": 1, "size": 2, "state": 4096, "protect": 32, "type": "0x1000000",'
              ' "path": "C:\\\\ntdll.dll"}}')
    reader = HelperReader(run=lambda args: answer)
    assert reader.view() == "x64" and reader.build() == "26100.1"
    assert reader.modules()[0]["name"] == "ntdll.dll"
    assert reader.read(1, 4) == b"ABCD"
    assert reader.region(1).path.endswith("ntdll.dll")
    assert reader.region(1).state == 0x1000 and reader.region(1).type == 0x1000000


@pytest.mark.parametrize("answer", ["", "not json", "[]", "null", '{"modules": "no"}'])
def test_a_helper_that_says_nothing_usable_is_none_everywhere(answer):
    reader = HelperReader(run=lambda args: answer)
    assert reader.view() is None and reader.build() is None
    assert reader.modules() is None and reader.modules_whole() is None
    assert reader.read(1, 4) is None and reader.region(1) is None


def test_a_helper_that_cannot_be_run_is_none_not_an_exception():
    def refuse(args):
        raise OSError("the helper is not there")

    reader = HelperReader(run=refuse)
    assert reader.view() is None and reader.read(1, 4) is None and reader.region(1) is None


def test_a_short_read_is_none_because_the_caller_asked_for_exactly_that_many():
    reader = HelperReader(run=lambda args: '{"read": "4142"}')
    assert reader.read(1, 4) is None
    assert reader.read(1, 2) == b"AB"


def test_the_region_is_the_seam_s_own_shape_so_owner_of_can_read_it():
    """`owner_of` is inherited, and it reads `region().state` and `.type` as integers.

    A dict of words would raise on the first call. MEM_COMMIT|MEM_IMAGE with a path is a
    module, and its lower-case basename is the owner.
    """
    answer = ('{"region": {"state": 4096, "type": 16777216, "base": 1, "size": 2, "protect": 32,'
              ' "path": "\\\\Device\\\\HarddiskVolume3\\\\Windows\\\\System32\\\\ntdll.dll"}}')
    reader = HelperReader(run=lambda args: answer)
    assert reader.owner_of(1) == "ntdll.dll"


def test_a_region_whose_numbers_cannot_be_read_is_none_not_a_guess():
    for value in ('{"region": {"state": "commit", "type": "image"}}', '{"region": {"state": 4096}}',
                  '{"region": {}}', '{"region": null}'):
        assert HelperReader(run=lambda args, v=value: v).region(1) is None
        assert HelperReader(run=lambda args, v=value: v).owner_of(1) is None
