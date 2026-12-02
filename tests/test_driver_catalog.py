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
    the rule matches nothing. Matching such a rule by its root alone would read `blocked`
    for every other vendor under the same CA, which for the published list is most of them.

    Where it is said is `uncompared` and **not** `complete` (Ruling 21, as corrected): the
    gap is in the policy and is the same on every record of a run, while `complete` is
    about the values *this* file could bring. Putting it in `complete` made the field False
    on every row the live list produces, which took its one meaning away.
    """
    s = blocklist_state(entry, narrowed_signer_policy("bb" * 20),
                        digests={"sha256": "99" * 32}, name="other.sys", tbs="bb" * 20)
    # the driver is signed under exactly that root, and it is still not blocked
    assert s["state"] == "unknown" and s["rule_kind"] is None and s["rule_id"] is None
    # nothing of this policy could be compared at all, so there is no basis either way
    assert s["basis"] == [] and s["complete"] is False
    assert s["uncompared"] == ["signer_narrowed"]
    assert s["policy_source"] == "xml"        # the policy was read; nothing of it was compared

    # with something else to compare, the row is the BYOVD finding it is - and the
    # comparison of *this file* is complete, because every value a compared rule kind
    # wanted was there; the narrowed rule is named in `uncompared`
    s = blocklist_state(entry, narrowed_signer_policy(
        "bb" * 20, file_rules='<Deny ID="ID_DENY_OTHER" FileName="notthis.sys"/>'),
        digests={"sha256": "99" * 32}, name="other.sys", tbs="bb" * 20)
    assert s["state"] == "allowed" and s["basis"] == ["filename"]
    assert s["complete"] is True and "signer_tbs" not in s["basis"]
    assert s["uncompared"] == ["signer_narrowed"]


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
    assert s["basis"] == ["signer_tbs"] and s["complete"] is True and s["uncompared"] == []


def test_a_cited_rule_id_is_always_a_rule_that_took_part_in_the_comparison(entry):
    """`rule_id` exists so that a `blocked` can be looked up in the policy. Where one value
    stands under two rules - here a root denied outright and the same root narrowed to
    another vendor - the lookup must name the rule that was actually compared, not whichever
    `<Signer>` stands first. Latent on the published list (no root appears in both), and the
    point of the field all the same.
    """
    policy = parse_policy_xml(
        '<SiPolicy><Signers>'
        '<Signer ID="ID_SIGNER_NARROW" Name="Example Class 3 Code Signing CA">'
        f'<CertRoot Type="TBS" Value="{"BB" * 20}"/>'
        '<CertPublisher Value="Another Vendor Ltd"/></Signer>'
        '<Signer ID="ID_SIGNER_OUTRIGHT" Name="Example Class 3 Code Signing CA">'
        f'<CertRoot Type="TBS" Value="{"BB" * 20}"/></Signer>'
        "</Signers><SigningScenarios><SigningScenario><ProductSigners><DeniedSigners>"
        '<DeniedSigner SignerId="ID_SIGNER_NARROW"/>'
        '<DeniedSigner SignerId="ID_SIGNER_OUTRIGHT"/>'
        "</DeniedSigners></ProductSigners></SigningScenario></SigningScenarios></SiPolicy>")
    s = blocklist_state(entry, policy, digests={"sha256": "99" * 32}, name="other.sys",
                        tbs="bb" * 20)
    assert s["state"] == "blocked" and s["rule_id"] == "ID_SIGNER_OUTRIGHT"


def test_a_rule_no_signing_scenario_enforces_blocks_nothing_and_is_named(entry):
    """Critical 1 through the matcher: 50 of the 1713 `<Deny>` rules of the published list
    are referenced from no signing scenario, so Code Integrity never applies them - and a
    `blocked` on one of them is a false `blocked` about a driver that loads. The policy
    carries the rule, `counts` keeps it, and `uncompared` says that it was left out."""
    policy = parse_policy_xml(
        "<SiPolicy><FileRules>"
        f'<Deny ID="ID_DENY_IOBITUNLOCKER_3" Hash="{"AA" * 32}"/>'
        f'<Deny ID="ID_DENY_LIVE" Hash="{"99" * 32}"/>'
        "</FileRules>"
        '<SigningScenarios><SigningScenario Value="131"><ProductSigners><FileRulesRef>'
        '<FileRuleRef RuleID="ID_DENY_LIVE"/>'
        "</FileRulesRef></ProductSigners></SigningScenario></SigningScenarios></SiPolicy>")
    s = blocklist_state(entry, policy, digests={"sha256": "aa" * 32}, name="vulndrv.sys",
                        tbs=None)
    assert s["state"] == "allowed" and s["rule_kind"] is None and s["rule_id"] is None
    assert s["basis"] == ["sha256"] and s["uncompared"] == ["unenforced"]
    # the rule the scenario does reference still blocks, and names itself
    s = blocklist_state(entry, policy, digests={"sha256": "99" * 32}, name="vulndrv.sys",
                        tbs=None)
    assert s["state"] == "blocked" and s["rule_id"] == "ID_DENY_LIVE"


def test_a_file_name_rule_scoped_to_a_version_window_blocks_nothing_and_is_named(entry):
    """Critical 2 through the matcher: `ID_DENY_KLMD` of the published list denies
    `klmd.sys` up to version 2.13.0.10, and Code Integrity reads that version off the
    file's own version resource. A record carries neither a file version nor an original
    file name, so a current Kaspersky `klmd.sys` used to read `blocked` by a rule that does
    not reach it. The rule is named in `uncompared` as a rule nothing could answer."""
    policy = parse_policy_xml(
        "<SiPolicy><FileRules>"
        '<Deny ID="ID_DENY_KLMD" FileName="klmd.sys" MinimumFileVersion="0.0.0.0"'
        ' MaximumFileVersion="2.13.0.10"/>'
        f'<Deny ID="ID_DENY_H" Hash="{"99" * 32}"/>'
        "</FileRules></SiPolicy>")
    s = blocklist_state(entry, policy, digests={"sha256": "88" * 32}, name="klmd.sys", tbs=None)
    assert s["state"] == "allowed" and s["rule_kind"] is None and s["rule_id"] is None
    assert s["basis"] == ["sha256"] and s["uncompared"] == ["filename_narrowed"]


# Each shape of version bounds a `<Deny FileName=...>` comes in, and the verdict it has to
# produce about a file of that name: whether the rule blocks, and whether the gap is named
# in `uncompared` where it does not. Which end of the range a bound names depends on which
# bounds the rule carries (Microsoft, *Understand App Control for Business policy rules and
# file rules*), so a lone `MinimumFileVersion` is the range's upper end - and both of the
# single-bound rows appear at both ends of the range, because the inverted reading is right
# about one of each pair and wrong about the other.
#
# `blocked` is the dangerous answer in one direction and `allowed` in the other: a rule
# that reaches every version must block (or a known-vulnerable driver reads "not blocked"),
# and a rule that reaches only part of the range must not (or the verdict manufactures a
# `blocked` with a rule id beside it and `uncompared: []`).
FILENAME_BOUND_VERDICTS = (
    ('MinimumFileVersion="0.0.0.0" MaximumFileVersion="65535.65535.65535.65535"',
     "blocked", [], "both bounds, the whole range - the shape all 11 live rules use"),
    ('MinimumFileVersion="0.0.0.0" MaximumFileVersion="2.13.0.10"',
     "allowed", ["filename_narrowed"], "both bounds, up to 2.13.0.10"),
    ('MinimumFileVersion="65535.65535.65535.65535"',
     "blocked", [], "a lone minimum at the ceiling denies every version, and Microsoft"
                    " writes that rule - reading it as a lower bound is a false `allowed`"),
    ('MinimumFileVersion="0.0.0.0"',
     "allowed", ["filename_narrowed"], "a lone minimum at the floor denies only 0.0.0.0,"
                                       " i.e. nothing - reading it as 'every version' is a"
                                       " false `blocked` with nothing named as uncompared"),
    ('MaximumFileVersion="0.0.0.0"',
     "blocked", [], "a lone maximum at the floor denies every version"),
    ('MaximumFileVersion="65535.65535.65535.65535"',
     "allowed", ["filename_narrowed"], "a lone maximum at the ceiling denies one version"),
    ("", "blocked", [], "no bound at all is every version"),
    ('MinimumFileVersion="not a version"',
     "allowed", ["filename_narrowed"], "a bound nobody could read counts as a bound"),
)


@pytest.mark.parametrize("bounds,state,uncompared,why", FILENAME_BOUND_VERDICTS)
def test_the_verdict_on_a_file_name_rule_follows_its_bound_shape(entry, bounds, state,
                                                                 uncompared, why):
    """The two answers together, for every shape: what the verdict says, and whether it
    names the gap when it says `allowed` for the rule's sake rather than the file's.

    A test that pinned only the safe direction is how the inverted reading got in: the one
    `Minimum`-only case the fixtures had was `MinimumFileVersion="2.0.0.0"`, which is
    scoped under both readings.

    The policy carries a hash rule the file does not match, so that `allowed` here is
    "a comparison was made and the name rule was left out of it" and not the `unknown` of
    a policy with nothing comparable in it at all.
    """
    policy = parse_policy_xml(
        "<SiPolicy><FileRules>"
        f'<Deny ID="ID_DENY_N" FileName="vulndrv.sys" {bounds}/>'
        f'<Deny ID="ID_DENY_OTHER_HASH" Hash="{"77" * 32}"/>'
        "</FileRules></SiPolicy>")
    s = blocklist_state(entry, policy, digests={"sha256": "99" * 32}, name="VulnDrv.sys",
                        tbs=None)
    assert s["state"] == state, why
    assert s["uncompared"] == uncompared, why
    # and a `blocked` always names the rule it rests on, an `allowed` never one
    assert s["rule_id"] == ("ID_DENY_N" if state == "blocked" else None), why
    assert s["basis"] == (["filename"] if state == "blocked" else ["sha256"]), why


def test_a_signer_only_the_user_mode_scenario_denies_blocks_nothing_and_is_named(entry):
    """The signer half of "a rule Code Integrity would not apply is no rule to be blocked
    by". A `<Signer>` the user-mode scenario denies does not stop a driver from loading, so
    it must not produce a `blocked` - and because the policy does deny it, the gap belongs
    in `uncompared` and the rule in `counts`.

    It used to be dropped before it became a rule at all, and then `rules` was empty,
    `counts` was `{}` and the policy's own `note` said "this policy denies nothing: it
    carries no deny rule and no denied signer" - a false sentence about a policy that
    denies a signer, and a gap no field named.
    """
    def policy(value):
        return parse_policy_xml(
            '<SiPolicy><Signers><Signer ID="ID_SIGNER_U" Name="Example Vendor CA">'
            f'<CertRoot Type="TBS" Value="{"bb" * 20}"/></Signer></Signers>'
            f'<SigningScenarios><SigningScenario Value="{value}"><ProductSigners>'
            '<DeniedSigners><DeniedSigner SignerId="ID_SIGNER_U"/></DeniedSigners>'
            "</ProductSigners></SigningScenario></SigningScenarios></SiPolicy>")
    driver_mode = policy("131")
    s = blocklist_state(entry, driver_mode, digests={"sha256": "99" * 32}, name="other.sys",
                        tbs="bb" * 20)
    assert s["state"] == "blocked" and s["rule_id"] == "ID_SIGNER_U"
    user_mode = policy("12")
    s = blocklist_state(entry, user_mode, digests={"sha256": "99" * 32}, name="other.sys",
                        tbs="bb" * 20)
    # the same signer, the same chain: not blocked, nothing compared, and the gap named
    assert s["state"] == "unknown" and s["rule_kind"] is None and s["rule_id"] is None
    assert s["basis"] == [] and s["uncompared"] == ["unenforced"]
    assert s["policy_source"] == "xml"       # the policy was read and does carry the rule
    assert user_mode.counts == {"signer": 1} and user_mode.note is None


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
    assert s["state"] == "allowed" and s["complete"] is True and s["uncompared"] == []
    assert s["basis"] == ["sha256", "authenticode_sha256", "signer_tbs", "filename"]


def test_a_fully_compared_file_is_complete_even_where_the_policy_has_blind_spots(entry):
    """Ruling 21, as corrected: `complete` is about this file and `uncompared` about the
    policy. This file brought every value every compared rule kind wanted, so its
    comparison **is** complete - while the policy carries all three kinds of rule nothing
    could answer. A `complete` that fell over them would be False on every one of the ~450
    rows of a real box, and a file whose Authenticode digest could not be computed could no
    longer be told from one that was fully compared.
    """
    policy = parse_policy_xml(
        "<SiPolicy><FileRules>"
        f'<Deny ID="ID_DENY_LIVE" Hash="{"99" * 32}"/>'
        f'<Deny ID="ID_DENY_UNREFERENCED" Hash="{"77" * 32}"/>'
        '<Deny ID="ID_DENY_SCOPED" FileName="klmd.sys" MaximumFileVersion="2.13.0.10"/>'
        '<Deny ID="ID_DENY_NAME" FileName="notthis.sys"/>'
        "</FileRules>"
        '<Signers><Signer ID="ID_SIGNER_N" Name="Example Class 3 Code Signing CA">'
        f'<CertRoot Type="TBS" Value="{"BB" * 20}"/>'
        '<CertPublisher Value="Another Vendor Ltd"/></Signer>'
        '<Signer ID="ID_SIGNER_P" Name="Example Vendor Code Signing">'
        f'<CertRoot Type="TBS" Value="{"CC" * 20}"/></Signer></Signers>'
        '<SigningScenarios><SigningScenario Value="131"><ProductSigners>'
        '<FileRulesRef><FileRuleRef RuleID="ID_DENY_LIVE"/>'
        '<FileRuleRef RuleID="ID_DENY_SCOPED"/><FileRuleRef RuleID="ID_DENY_NAME"/>'
        "</FileRulesRef><DeniedSigners>"
        '<DeniedSigner SignerId="ID_SIGNER_N"/><DeniedSigner SignerId="ID_SIGNER_P"/>'
        "</DeniedSigners></ProductSigners></SigningScenario></SigningScenarios></SiPolicy>")
    s = blocklist_state(entry, policy, digests={"sha256": "11" * 32, "authenticode_sha256": "22" * 32},
                        name="other.sys", tbs="33" * 20)
    assert s["state"] == "allowed" and s["complete"] is True
    assert s["basis"] == ["sha256", "authenticode_sha256", "signer_tbs", "filename"]
    # the three gaps of the policy, in one place and in one order
    assert s["uncompared"] == ["signer_narrowed", "filename_narrowed", "unenforced"]
    # and a value this file could not bring is what still makes it incomplete
    s = blocklist_state(entry, policy, digests={"sha256": "11" * 32}, name="other.sys",
                        tbs="33" * 20)
    assert s["complete"] is False and "authenticode_sha256" not in s["basis"]
    assert s["uncompared"] == ["signer_narrowed", "filename_narrowed", "unenforced"]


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
