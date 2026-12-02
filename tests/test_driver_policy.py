"""Code Integrity policy XML read into deny rules (webui/driver_policy.py).

Pure parsing: the fixtures under tests/samples/drivers are policies, nothing
here matches a driver against them.
"""

import os

import pytest

from driver_policy import (PolicyError, digests, filenames, narrowed_signers, parse_policy_xml,
                           signers)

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


def test_a_narrowed_signer_rule_denies_a_product_and_not_its_root():
    """A signer rule that names a publisher, file attributes or an OEM id denies that
    vendor's files under the root - not the root.

    Measured on the published list (DriverPolicy_Enforced.xml, 10.0.29545.0): 198 of its
    217 signer rules are narrowed that way (187 by a publisher or a file-attribute
    reference, 11 more by an OEM id alone) and only 19 deny a root outright; 56 of the 75
    distinct roots appear in narrowed rules only, among them
    `Microsoft Windows Third Party Component CA 2014` (14 rules), the CA every attested
    third-party driver chains to. Holding a driver against the root of such a rule would
    block every other vendor under the same CA, so `signers` keeps only the roots a rule
    denies outright and `narrowed_signers` names the rest - which nothing here can
    compare, and which the matcher therefore reports as an answer that is not complete.
    """
    policy = parse_policy_xml(
        "<SiPolicy><Signers>"
        f'<Signer ID="ID_SIGNER_PLAIN" Name="Example Vendor Code Signing">'
        f'<CertRoot Type="TBS" Value="{"AA" * 20}"/></Signer>'
        f'<Signer ID="ID_SIGNER_PUBLISHER" Name="Example Class 3 Code Signing CA">'
        f'<CertRoot Type="TBS" Value="{"BB" * 20}"/>'
        '<CertPublisher Value="Example Driver Publisher"/></Signer>'
        f'<Signer ID="ID_SIGNER_ATTRIB" Name="Example Class 3 Code Signing CA">'
        f'<CertRoot Type="TBS" Value="{"CC" * 32}"/>'
        '<FileAttribRef RuleID="ID_FILEATTRIB_VULNDRV"/></Signer>'
        f'<Signer ID="ID_SIGNER_OEM" Name="Example Component CA">'
        f'<CertRoot Type="TBS" Value="{"DD" * 20}"/>'
        '<CertOemID Value="Example OEM"/></Signer>'
        "</Signers><SigningScenarios><SigningScenario><ProductSigners><DeniedSigners>"
        + "".join(f'<DeniedSigner SignerId="{name}"/>' for name in
                  ("ID_SIGNER_PLAIN", "ID_SIGNER_PUBLISHER", "ID_SIGNER_ATTRIB", "ID_SIGNER_OEM"))
        + "</DeniedSigners></ProductSigners></SigningScenario></SigningScenarios></SiPolicy>")
    assert signers(policy) == frozenset({"aa" * 20})
    assert narrowed_signers(policy) == frozenset({"bb" * 20, "cc" * 32, "dd" * 20})
    # all four are rules of the policy: what is narrowed is read and counted, not dropped -
    # a policy that carries them denies something, and the verdict has to say so
    assert policy.counts == {"signer": 4}
    assert [rule.narrowed for rule in policy.rules] == [False, True, True, True]
    # and a narrowed rule is named after the vendor it denies, not after the CA it is under
    assert [rule.friendly_name for rule in policy.rules][:2] == ["Example Vendor Code Signing",
                                                                 "Example Driver Publisher"]


def test_an_xml_that_is_no_policy_raises_policy_error_and_is_not_an_empty_policy():
    # a file that is not a policy at all must not read as one that denies nothing
    with pytest.raises(PolicyError):
        parse_policy_xml("<Rules><Rule><Option>Enabled:Audit Mode</Option></Rule></Rules>")
