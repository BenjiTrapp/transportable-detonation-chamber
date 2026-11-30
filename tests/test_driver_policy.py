"""Code Integrity policy XML read into deny rules (webui/driver_policy.py).

Pure parsing: the fixtures under tests/samples/drivers are policies, nothing
here matches a driver against them.
"""

import os

import pytest

from driver_policy import PolicyError, digests, filenames, parse_policy_xml, signers

SAMPLES = os.path.join(os.path.dirname(__file__), "samples", "drivers")


def read(name):
    with open(os.path.join(SAMPLES, name), encoding="utf-8") as f:
        return f.read()


def test_hash_rules_are_read_with_their_algorithm():
    p = parse_policy_xml(read("policy_small.xml"))
    assert ("sha256", 1) in [(r.algorithm, 1) for r in p.rules if r.kind == "hash"]
    assert digests(p)["sha256"] == frozenset({"aa" * 32})


def test_filename_rules_are_lowercased():
    assert filenames(parse_policy_xml(read("policy_small.xml"))) == frozenset({"vulndrv.sys"})


def test_signer_rules_carry_the_tbs_hash():
    assert signers(parse_policy_xml(read("policy_small.xml"))) == frozenset({"bb" * 20})


def test_an_empty_policy_has_no_rules_and_says_so():
    p = parse_policy_xml(read("policy_empty.xml"))
    assert p.rules == () and p.counts == {} and p.note


def test_allow_rules_are_ignored():
    # an <Allow> carrying the same hash must not become a DenyRule
    assert all(r.rule_id != "ID_ALLOW_A" for r in parse_policy_xml(read("policy_small.xml")).rules)


def test_malformed_xml_raises_policy_error_not_a_bare_exception():
    with pytest.raises(PolicyError):
        parse_policy_xml("<SiPolicy>")


def test_a_friendly_name_does_not_decide_which_digest_a_hash_rule_is():
    # Ruling 7: the value's length is all a policy says, so a rule named
    # "... Authenticode Sha256" is filed under the same key as any other - telling
    # a file hash from an Authenticode one is the matcher's job, not the parser's
    policy = parse_policy_xml(
        "<SiPolicy><FileRules>"
        f'<Deny ID="ID_DENY_S1" FriendlyName="vulndrv.sys Authenticode Hash Sha1" Hash="{"cc" * 20}"/>'
        f'<Deny ID="ID_DENY_S256" FriendlyName="vulndrv.sys Authenticode Hash Sha256" Hash="{"dd" * 32}"/>'
        "</FileRules></SiPolicy>")
    assert [rule.algorithm for rule in policy.rules] == ["sha1", "sha256"]
    assert digests(policy) == {"sha1": frozenset({"cc" * 20}), "sha256": frozenset({"dd" * 32})}


def test_a_wellknown_certificate_root_is_no_signer_rule():
    # Type="Wellknown" is an index into the roots Windows ships, not a hash any
    # certificate can be compared with
    policy = parse_policy_xml(
        '<SiPolicy><Signers><Signer ID="ID_SIGNER_W" Name="CA">'
        '<CertRoot Type="Wellknown" Value="05"/></Signer></Signers>'
        '<SigningScenarios><SigningScenario><ProductSigners><DeniedSigners>'
        '<DeniedSigner SignerId="ID_SIGNER_W"/>'
        "</DeniedSigners></ProductSigners></SigningScenario></SigningScenarios></SiPolicy>")
    assert policy.rules == () and policy.counts == {} and policy.note


def test_an_xml_that_is_no_policy_raises_policy_error_and_is_not_an_empty_policy():
    # a file that is not a policy at all must not read as one that denies nothing
    with pytest.raises(PolicyError):
        parse_policy_xml("<Rules><Rule><Option>Enabled:Audit Mode</Option></Rule></Rules>")
