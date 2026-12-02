"""The LOLDrivers catalog and the verdict against the deny rules (webui/driver_catalog.py).

Pure logic: a catalog JSON and a policy XML out of tests/samples/drivers go in, a
catalog entry and a blocklist state come out. Nothing here reads a driver off a
disk or computes a digest - the digests are what a caller hands over.
"""

import json
import os

import pytest

from driver_catalog import CatalogError, blocklist_state, load_catalog, match
from driver_policy import parse_policy_xml

SAMPLES = os.path.join(os.path.dirname(__file__), "samples", "drivers")


def read(name):
    with open(os.path.join(SAMPLES, name), encoding="utf-8") as f:
        return f.read()


@pytest.fixture
def catalog():
    return load_catalog(read("loldrivers_small.json"))


@pytest.fixture
def entry(catalog):
    return match(catalog, digests={"sha256": "aa" * 32})


@pytest.fixture
def policy():
    return parse_policy_xml(read("policy_small.xml"))


def test_entries_without_samples_are_counted_and_skipped():
    c = load_catalog(read("loldrivers_small.json"))
    assert len(c.entries) == 2 and c.skipped == 1
    assert [e.id for e in c.entries] == ["entry-full", "entry-sha256-only"]


def test_a_sample_without_a_usable_hash_is_counted_and_skipped():
    # Review Focus 5: a deviating schema is skipped, never guessed at - an entry
    # whose only sample carries no hash of a length anything can be looked up by
    # would be a row that can never answer
    c = load_catalog(json.dumps([{"Id": "entry-no-hash", "KnownVulnerableSamples": [
        {"Filename": "nohash.sys", "MD5": "unknown", "SHA1": "", "SHA256": "aa"}]}]))
    assert c.entries == () and c.skipped == 1


def test_an_entry_is_read_with_its_name_link_publisher_and_imports(entry):
    # the sample is spelled `VulnDrv.sys` in the catalog: a file name is stored lower
    # case, as the rules are, and the tag stays as the catalog wrote it
    assert entry.name == "vulndrv.sys" and entry.tags == ("VulnDrv.sys",)
    assert entry.category == "vulnerable driver"
    assert entry.publishers == frozenset({"Example Driver Publisher"})
    assert entry.imports == ("ntoskrnl.exe", "hal.dll")
    assert entry.link == "https://www.loldrivers.io/drivers/entry-full/"
    assert entry.commands.startswith("sc.exe create vulndrv")


def test_a_catalog_names_its_source_and_when_it_was_fetched():
    c = load_catalog(read("loldrivers_small.json"), fetched_at="2026-11-30T12:00:00Z")
    assert c.source == "loldrivers" and c.fetched_at == "2026-11-30T12:00:00Z"
    assert load_catalog(read("loldrivers_small.json")).fetched_at is None


def test_match_prefers_sha256_then_sha1_then_md5():
    c = load_catalog(read("loldrivers_small.json"))
    assert match(c, digests={"sha256": "aa" * 32}).id == "entry-full"
    assert match(c, digests={"sha256": "00" * 32, "sha1": "bb" * 20}).id == "entry-full"
    assert match(c, digests={"sha256": "00" * 32, "sha1": "00" * 20, "md5": "cc" * 16}).id == "entry-full"
    assert match(c, digests={"sha256": "00" * 32}) is None
    # and the stronger digest decides where two of them point at different entries
    assert match(c, digests={"sha256": "dd" * 32, "sha1": "bb" * 20}).id == "entry-sha256-only"


def test_a_digest_is_matched_without_regard_to_case(catalog):
    assert match(catalog, digests={"sha256": "AA" * 32}).id == "entry-full"


def test_a_hash_deny_rule_makes_it_blocked_and_names_the_rule(entry, policy):
    s = blocklist_state(entry, policy, digests={"sha256": "aa" * 32}, name="vulndrv.sys", tbs=None)
    assert s["state"] == "blocked" and s["rule_kind"] == "hash" and s["rule_id"] == "ID_DENY_A"
    assert s["basis"] == ["sha256"]
    assert s["policy_source"] == "xml"


def test_an_authenticode_digest_is_compared_too(entry, policy):          # Ruling 5
    s = blocklist_state(entry, policy, digests={"sha256": "99" * 32,
                                                "authenticode_sha256": "aa" * 32},
                        name="other.sys", tbs=None)
    assert s["state"] == "blocked" and "authenticode_sha256" in s["basis"]


def test_a_missing_authenticode_digest_makes_the_answer_incomplete(entry, policy):   # Ruling 5
    s = blocklist_state(entry, policy, digests={"sha256": "99" * 32}, name="other.sys", tbs=None)
    assert s["state"] == "allowed" and s["complete"] is False


def test_a_signer_deny_rule_blocks_by_tbs(entry, policy):
    s = blocklist_state(entry, policy, digests={"sha256": "99" * 32}, name="other.sys", tbs="bb" * 20)
    assert s["state"] == "blocked" and s["rule_kind"] == "signer" and s["basis"] == ["signer_tbs"]


def test_every_tbs_hash_a_caller_brought_is_held_against_the_signer_rules(entry, policy):
    """A signature carries a chain and a rule may name any certificate of it, under any of
    the lengths a policy writes, so `tbs` takes one value or several and each of them is
    compared. The rule is still the evidence: the one that matched names its id, and the
    candidates that did not match are not in the answer."""
    s = blocklist_state(entry, policy, digests={"sha256": "99" * 32}, name="other.sys",
                        tbs=["77" * 20, "BB" * 20, "66" * 32])
    assert s["state"] == "blocked" and s["rule_kind"] == "signer" and s["rule_id"] == "ID_SIGNER_A"
    assert s["basis"] == ["signer_tbs"]
    # none of them denied is one comparison that was made and matched nothing, not several
    s = blocklist_state(entry, policy, digests={"sha256": "99" * 32}, name="other.sys",
                        tbs=["77" * 20, "66" * 32])
    assert s["state"] == "allowed" and s["basis"].count("signer_tbs") == 1
    # and a list with nothing comparable in it is nothing to compare, as None is
    for nothing in ([], ["", None, "not a digest"]):
        s = blocklist_state(entry, policy, digests={"sha256": "99" * 32}, name="other.sys",
                            tbs=nothing)
        assert s["state"] == "allowed" and "signer_tbs" not in s["basis"], nothing
        assert s["complete"] is False, nothing


def narrowed_signer_policy(tbs, *, file_rules=""):
    """A policy whose one denied signer narrows its root to a publisher - the shape 198 of
    the 217 signer rules of Microsoft's published list have."""
    return parse_policy_xml(
        f"<SiPolicy><FileRules>{file_rules}</FileRules>"
        '<Signers><Signer ID="ID_SIGNER_N" Name="Example Class 3 Code Signing CA">'
        f'<CertRoot Type="TBS" Value="{tbs.upper()}"/>'
        '<CertPublisher Value="Another Vendor Ltd"/></Signer></Signers>'
        '<SigningScenarios><SigningScenario><ProductSigners><DeniedSigners>'
        '<DeniedSigner SignerId="ID_SIGNER_N"/>'
        "</DeniedSigners></ProductSigners></SigningScenario></SigningScenarios></SiPolicy>")


def test_a_narrowed_signer_rule_is_compared_with_nothing_and_says_so(entry):
    """The round-1 ruling on task 10. A signer rule that narrows its root to a publisher,
    to file attributes or to an OEM id denies one vendor's files under that root, and a
    record carries no such attribute - so there is nothing to hold the rule against, and
    the honest answer is the one a page-hash rule gets: it matches nothing, and the answer
    is not complete. Matching such a rule by its root alone would read `blocked` for every
    other vendor under the same CA, which for the published list is most of them."""
    s = blocklist_state(entry, narrowed_signer_policy("bb" * 20),
                        digests={"sha256": "99" * 32}, name="other.sys", tbs="bb" * 20)
    # the driver is signed under exactly that root, and it is still not blocked
    assert s["state"] == "unknown" and s["rule_kind"] is None and s["rule_id"] is None
    assert s["basis"] == [] and s["complete"] is False
    assert s["policy_source"] == "xml"        # the policy was read; nothing of it was compared

    # with something else to compare, the row is the BYOVD finding it is - and incomplete
    s = blocklist_state(entry, narrowed_signer_policy(
        "bb" * 20, file_rules='<Deny ID="ID_DENY_OTHER" FileName="notthis.sys"/>'),
        digests={"sha256": "99" * 32}, name="other.sys", tbs="bb" * 20)
    assert s["state"] == "allowed" and s["basis"] == ["filename"]
    assert s["complete"] is False and "signer_tbs" not in s["basis"]


def test_a_root_a_rule_denies_outright_is_still_compared(entry):
    """The 19 rules of the published list that deny a root and narrow it to nothing are the
    other half of the ruling: they are compared, and they block."""
    policy = parse_policy_xml(
        '<SiPolicy><Signers><Signer ID="ID_SIGNER_P" Name="Example Vendor Code Signing">'
        f'<CertRoot Type="TBS" Value="{"BB" * 20}"/></Signer></Signers>'
        '<SigningScenarios><SigningScenario><ProductSigners><DeniedSigners>'
        '<DeniedSigner SignerId="ID_SIGNER_P"/>'
        "</DeniedSigners></ProductSigners></SigningScenario></SigningScenarios></SiPolicy>")
    s = blocklist_state(entry, policy, digests={"sha256": "99" * 32}, name="other.sys",
                        tbs="bb" * 20)
    assert s["state"] == "blocked" and s["rule_kind"] == "signer" and s["rule_id"] == "ID_SIGNER_P"
    assert s["basis"] == ["signer_tbs"] and s["complete"] is True


def test_a_filename_deny_rule_blocks_by_name(entry, policy):
    s = blocklist_state(entry, policy, digests={"sha256": "99" * 32, "authenticode_sha256": "88" * 32},
                        name="VulnDrv.sys", tbs="77" * 20)
    assert s["state"] == "blocked" and s["rule_kind"] == "filename" and s["rule_id"] == "ID_DENY_B"
    assert s["basis"] == ["filename"]


def test_a_catalog_entry_without_a_matching_rule_is_allowed(entry, policy):
    s = blocklist_state(entry, policy, digests={"sha256": "99" * 32}, name="other.sys", tbs=None)
    assert s["state"] == "allowed" and s["rule_kind"] is None and s["rule_id"] is None


def test_an_allowed_answer_names_every_comparison_it_rests_on(entry, policy):
    # allowed is "no rule matched", so what was matched against is the whole answer:
    # everything the policy carries a rule for was compared here, and nothing hit. The
    # md5 is not among them - a policy's hash rules are 20 or 32 bytes, never 16 - so it
    # is in neither the basis nor what completeness is measured over
    s = blocklist_state(entry, policy, digests={"sha256": "99" * 32, "authenticode_sha256": "88" * 32,
                                                "md5": "cc" * 16},
                        name="other.sys", tbs="77" * 20)
    assert s["state"] == "allowed" and s["complete"] is True
    assert s["basis"] == ["sha256", "authenticode_sha256", "signer_tbs", "filename"]


def test_no_policy_means_unknown_never_allowed(entry):        # Review Focus 1
    # the file every rule of policy_small.xml denies: without a policy there is
    # still no statement about it, and none of it was compared
    s = blocklist_state(entry, None, digests={"sha256": "aa" * 32}, name="vulndrv.sys", tbs="bb" * 20)
    assert s["state"] == "unknown"
    assert s["policy_source"] is None and s["basis"] == [] and s["complete"] is False


def test_an_empty_policy_means_unknown_never_allowed(entry):  # Review Focus 1
    s = blocklist_state(entry, parse_policy_xml(read("policy_empty.xml")),
                        digests={"sha256": "aa" * 32}, name="vulndrv.sys", tbs="bb" * 20)
    assert s["state"] == "unknown" and s["policy_source"] is None and s["complete"] is False


def test_a_policy_with_no_comparable_rule_means_unknown_never_allowed(entry):  # Review Focus 1
    # a hash rule of neither 20 nor 32 bytes has no algorithm, so it is in none of the
    # sets driver_policy hands out: this policy carries a deny rule and still leaves
    # nothing to compare, and a verdict out of no comparison is the inverse reading again
    policy = parse_policy_xml('<SiPolicy><FileRules><Deny ID="ID_DENY_ODD" Hash="AABB"/>'
                              "</FileRules></SiPolicy>")
    s = blocklist_state(entry, policy, digests={"sha256": "aa" * 32}, name="vulndrv.sys",
                        tbs="bb" * 20)
    assert s["state"] == "unknown" and s["basis"] == [] and s["complete"] is False
    # the policy was read and has rules, so it keeps its source; only a policy
    # without any deny rule reports none
    assert s["policy_source"] == "xml"


def test_a_rule_nothing_was_given_for_means_unknown_never_allowed(entry):      # Ruling 10
    # the same error class from the other side: this rule is comparable, but the caller
    # brought only an md5, which no policy carries a rule for, and the name and the TBS
    # it does bring meet no rule of their kinds. Nothing was compared, so nothing is said
    policy = parse_policy_xml('<SiPolicy><FileRules><Deny ID="ID_DENY_S1" Hash="%s"/>'
                              "</FileRules></SiPolicy>" % ("cc" * 20))
    s = blocklist_state(entry, policy, digests={"md5": "cc" * 16}, name="vulndrv.sys",
                        tbs="bb" * 20)
    assert s["state"] == "unknown" and s["basis"] == [] and s["complete"] is False
    assert s["policy_source"] == "xml"


def test_a_file_not_in_the_catalog_is_unknown_even_with_a_policy(policy):
    s = blocklist_state(None, policy, digests={"sha256": "99" * 32}, name="other.sys", tbs=None)
    assert s["state"] == "unknown"
    # the policy was read, and that it said nothing is what was compared
    assert s["policy_source"] == "xml" and s["basis"] == ["sha256", "filename"]


def test_a_file_the_policy_denies_is_blocked_without_a_catalog_entry_too(policy):
    # blocked is "a deny rule applies", which is a fact about the policy alone;
    # only allowed ("in the catalog, no rule applies") needs the catalog entry
    s = blocklist_state(None, policy, digests={"sha256": "aa" * 32}, name="other.sys", tbs=None)
    assert s["state"] == "blocked" and s["rule_id"] == "ID_DENY_A"


def test_a_truncated_catalog_raises_catalog_error():
    with pytest.raises(CatalogError):
        load_catalog("[{")


def test_a_json_that_is_no_catalog_raises_catalog_error_and_is_not_an_empty_catalog():
    # a feed that answered with an error document must not read as a catalog of
    # nothing, which would make every driver unknown and look like an answer
    with pytest.raises(CatalogError):
        load_catalog('{"message": "Not Found"}')
