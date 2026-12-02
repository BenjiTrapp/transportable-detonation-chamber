"""Code Integrity policy XML read into deny rules (webui/driver_policy.py).

Pure parsing: the fixtures under tests/samples/drivers are policies, nothing
here matches a driver against them.
"""

import os

import pytest

from driver_policy import (PolicyError, comparable, comparable_publisher, digests, filenames,
                           narrowed_filenames, narrowed_signers, parse_policy_xml,
                           publisher_signers, signers, unenforced_rules)

SAMPLES = os.path.join(os.path.dirname(__file__), "samples", "drivers")


def read(name):
    with open(os.path.join(SAMPLES, name), encoding="utf-8") as f:
        return f.read()


def test_hash_rules_are_read_with_their_algorithm():
    p = parse_policy_xml(read("policy_small.xml"))
    assert ("sha256", 1) in [(r.algorithm, 1) for r in p.rules if r.kind == "hash"]
    assert digests(p)["sha256"] == frozenset({"aa" * 32})


def test_filename_rules_are_lowercased():
    # both file-name rules of the fixture reach every version of the file and are therefore
    # names a record may be held against: ID_DENY_B spells both ends of the range,
    # ID_DENY_C a MinimumFileVersion of 65535.65535.65535.65535 alone
    assert filenames(parse_policy_xml(read("policy_small.xml"))) == frozenset(
        {"vulndrv.sys", "everyversion.sys"})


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
    217 signer rules are narrowed that way (164 by a publisher, 167 by a file-attribute
    reference, 16 by an OEM id; 144 carry a publisher **and** a file-attribute reference)
    and only 19 deny a root outright. Holding a driver against the root of such a rule
    would block every other vendor under the same CA, so `signers` keeps only the roots a
    rule denies outright.

    Of the narrowings, the publisher is the one a record can answer - a signature names
    the publisher of its leaf certificate - so a rule narrowed to a publisher and to
    nothing else is published by `publisher_signers` and compared by root *and* publisher
    (the test below). The other three stay in `narrowed_signers`, which nothing here can
    compare and which the matcher therefore reports as a gap of the policy.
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
    # the root narrowed to a publisher is no bare root either: it is in neither set, and
    # `publisher_signers` carries it with the publisher that makes it answerable
    assert narrowed_signers(policy) == frozenset({"cc" * 32, "dd" * 20})
    assert "bb" * 20 not in signers(policy) | narrowed_signers(policy)
    # all four are rules of the policy: what is narrowed is read and counted, not dropped -
    # a policy that carries them denies something, and the verdict has to say so
    assert policy.counts == {"signer": 4}
    assert [rule.narrowed for rule in policy.rules] == [False, True, True, True]
    # and a narrowed rule is named after the vendor it denies, not after the CA it is under
    assert [rule.friendly_name for rule in policy.rules][:2] == ["Example Vendor Code Signing",
                                                                 "Example Driver Publisher"]


def test_a_signer_rule_narrowed_to_a_publisher_alone_carries_it_and_is_comparable():
    """The publisher is the one narrowing a record can answer, so such a rule leaves the
    "compared with nothing" set and is published as the pair it is.

    A `<CertPublisher>` names the publisher of the leaf certificate, which is what
    `_authenticode_verify` reads off a signature - so the rule has two conditions and a
    record can answer both: the root by a TBS hash of the chain, the publisher by the
    common name of the subject. It is still not a root a driver may be held against
    alone (`comparable` stays False, and `signers` leaves it out), because the root
    without the publisher is the false `blocked` for every other vendor under the CA.

    A rule narrowed by the publisher **and** by file attributes is a different thing: only
    one of its two conditions can be answered, and a `blocked` out of half a rule is a
    false one. 144 of the 164 publisher rules of the published list are that shape, and 20
    carry the publisher alone - among them the kernel driver of mimikatz, Cheat Engine and
    RWEverything, the drivers a detonation chamber sees.
    """
    policy = parse_policy_xml(
        "<SiPolicy><Signers>"
        '<Signer ID="ID_SIGNER_PUBLISHER" Name="Example Class 3 Code Signing CA">'
        f'<CertRoot Type="TBS" Value="{"BB" * 20}"/>'
        '<CertPublisher Value="Example Driver Publisher"/></Signer>'
        '<Signer ID="ID_SIGNER_BOTH" Name="Example Class 3 Code Signing CA">'
        f'<CertRoot Type="TBS" Value="{"CC" * 20}"/>'
        '<CertPublisher Value="Example Driver Publisher"/>'
        '<FileAttribRef RuleID="ID_FILEATTRIB_VULNDRV"/></Signer>'
        "</Signers><SigningScenarios><SigningScenario><ProductSigners><DeniedSigners>"
        '<DeniedSigner SignerId="ID_SIGNER_PUBLISHER"/>'
        '<DeniedSigner SignerId="ID_SIGNER_BOTH"/>'
        "</DeniedSigners></ProductSigners></SigningScenario></SigningScenarios></SiPolicy>")
    publisher, both = policy.rules
    assert (publisher.publisher, publisher.narrowings) == ("Example Driver Publisher",
                                                           ("CertPublisher",))
    assert both.narrowings == ("CertPublisher", "FileAttribRef")
    # the publisher is carried as the policy spells it, on both of them
    assert both.publisher == "Example Driver Publisher"
    # only the one narrowed by nothing else is comparable, and never by its root alone
    assert comparable_publisher(publisher) is True and comparable_publisher(both) is False
    assert comparable(publisher) is False and comparable(both) is False
    assert signers(policy) == frozenset()
    assert publisher_signers(policy) == frozenset({("bb" * 20, "Example Driver Publisher")})
    # the rule whose other half nothing can answer is still a gap, and names itself as one
    assert narrowed_signers(policy) == frozenset({"cc" * 20})


def test_a_signer_rule_that_names_two_publishers_is_answerable_by_neither():
    """`publisher` is the one publisher a rule denies, and None where there is no one of
    them: no `<CertPublisher>`, an empty value, or two of them.

    All 164 publisher rules of the published list carry exactly one (the schema allows no
    more), and a policy is a download: a merged or hand-written one may carry two, and
    answering such a rule by the first would read "this publisher's file is not denied"
    about a file the second one signed. So the rule stays a gap and is named as one.
    """
    policy = parse_policy_xml(
        "<SiPolicy><Signers>"
        '<Signer ID="ID_SIGNER_TWO" Name="Example Class 3 Code Signing CA">'
        f'<CertRoot Type="TBS" Value="{"BB" * 20}"/>'
        '<CertPublisher Value="Example Driver Publisher"/>'
        '<CertPublisher Value="Another Vendor Ltd"/></Signer>'
        '<Signer ID="ID_SIGNER_EMPTY" Name="Example Class 3 Code Signing CA">'
        f'<CertRoot Type="TBS" Value="{"CC" * 20}"/>'
        '<CertPublisher Value=""/></Signer>'
        "</Signers><SigningScenarios><SigningScenario><ProductSigners><DeniedSigners>"
        '<DeniedSigner SignerId="ID_SIGNER_TWO"/><DeniedSigner SignerId="ID_SIGNER_EMPTY"/>'
        "</DeniedSigners></ProductSigners></SigningScenario></SigningScenarios></SiPolicy>")
    assert [rule.publisher for rule in policy.rules] == [None, None]
    assert publisher_signers(policy) == frozenset()
    assert signers(policy) == frozenset()
    # both are narrowed rules nothing here can answer, and both say so
    assert narrowed_signers(policy) == frozenset({"bb" * 20, "cc" * 20})


def test_a_publisher_rule_only_the_user_mode_scenario_denies_is_no_rule_for_a_driver():
    """A signer the user-mode scenario denies does not stop a driver from loading, and that
    holds for the publisher half as much as for the root: `publisher_signers` leaves it
    out, so no driver is ever blocked by it, and `unenforced_rules` names it."""
    policy = parse_policy_xml(
        "<SiPolicy><Signers>"
        '<Signer ID="ID_SIGNER_USER" Name="Example Class 3 Code Signing CA">'
        f'<CertRoot Type="TBS" Value="{"BB" * 20}"/>'
        '<CertPublisher Value="Example Driver Publisher"/></Signer>'
        '</Signers><SigningScenarios><SigningScenario Value="12"><ProductSigners>'
        '<DeniedSigners><DeniedSigner SignerId="ID_SIGNER_USER"/></DeniedSigners>'
        "</ProductSigners></SigningScenario></SigningScenarios></SiPolicy>")
    rule, = policy.rules
    assert rule.publisher == "Example Driver Publisher" and rule.enforced is False
    assert publisher_signers(policy) == frozenset() and signers(policy) == frozenset()
    assert [r.rule_id for r in unenforced_rules(policy)] == ["ID_SIGNER_USER"]


def test_an_xml_that_is_no_policy_raises_policy_error_and_is_not_an_empty_policy():
    # a file that is not a policy at all must not read as one that denies nothing
    with pytest.raises(PolicyError):
        parse_policy_xml("<Rules><Rule><Option>Enabled:Audit Mode</Option></Rule></Rules>")


# --- what Code Integrity would not apply to a driver -----------------------------------


SCENARIO = ('<SigningScenarios><SigningScenario Value="131" ID="ID_SIGNINGSCENARIO_DRIVERS_1">'
            "<ProductSigners><FileRulesRef>%s</FileRulesRef></ProductSigners>"
            "</SigningScenario></SigningScenarios>")


def test_a_deny_rule_no_signing_scenario_references_is_no_rule_to_be_blocked_by():
    """Code Integrity applies a file rule only where a signing scenario references it by
    id, and 50 of the 1713 `<Deny>` rules of the published list (10.0.29545.0) are
    referenced from **nowhere**: the whole `ID_DENY_IOBITUNLOCKER_*` family, over
    `IObitUnlocker.sys`, which is a LOLDrivers entry (Cuba ransomware) and which loads.
    Such a rule used to answer `blocked` with `severity: low` - the quiet state - about a
    driver nothing stops.

    It is read, counted and published (`unenforced_rules`), because the policy does carry
    it; it is in none of the sets a driver is held against.
    """
    policy = parse_policy_xml(
        "<SiPolicy><FileRules>"
        f'<Deny ID="ID_DENY_LIVE" Hash="{"aa" * 32}"/>'
        f'<Deny ID="ID_DENY_IOBITUNLOCKER_3" Hash="{"bb" * 32}"/>'
        '<Deny ID="ID_DENY_DEAD_NAME" FileName="iobitunlocker.sys"/>'
        "</FileRules>" + SCENARIO % '<FileRuleRef RuleID="ID_DENY_LIVE"/>' + "</SiPolicy>")
    assert policy.counts == {"hash": 2, "filename": 1}      # all three are rules of the policy
    assert [rule.enforced for rule in policy.rules] == [True, False, False]
    # and only the referenced one is a value anything may be held against
    assert digests(policy) == {"sha256": frozenset({"aa" * 32})}
    assert filenames(policy) == frozenset()
    assert [rule.rule_id for rule in unenforced_rules(policy)] == ["ID_DENY_IOBITUNLOCKER_3",
                                                                   "ID_DENY_DEAD_NAME"]
    assert [comparable(rule) for rule in policy.rules] == [True, False, False]


def test_a_file_rule_only_the_user_mode_scenario_references_is_not_enforced_for_a_driver():
    """131 is kernel mode and 12 is user mode. A rule the user-mode scenario references
    does not stop a driver from loading, so it is no rule a driver may be held against -
    the same statement as a rule nothing references at all."""
    policy = parse_policy_xml(
        f'<SiPolicy><FileRules><Deny ID="ID_DENY_USER" Hash="{"cc" * 32}"/></FileRules>'
        '<SigningScenarios><SigningScenario Value="12" ID="ID_SIGNINGSCENARIO_WINDOWS">'
        '<ProductSigners><FileRulesRef><FileRuleRef RuleID="ID_DENY_USER"/>'
        "</FileRulesRef></ProductSigners></SigningScenario></SigningScenarios></SiPolicy>")
    assert policy.counts == {"hash": 1} and digests(policy) == {}
    assert [rule.rule_id for rule in unenforced_rules(policy)] == ["ID_DENY_USER"]


def test_a_policy_that_references_nothing_at_all_has_every_rule_enforced():
    """A hand-written policy or a fragment carries no `<FileRuleRef>` anywhere, and says
    nothing about enforcement - so a rule of it counts as enforced. The absence of a
    reference refutes nothing; only references that exist and leave a rule out do."""
    policy = parse_policy_xml(f'<SiPolicy><FileRules><Deny ID="ID_DENY_X" Hash="{"dd" * 32}"/>'
                              "</FileRules></SiPolicy>")
    assert digests(policy) == {"sha256": frozenset({"dd" * 32})} and unenforced_rules(policy) == ()


def test_a_file_name_rule_scoped_to_a_version_window_is_not_compared_by_the_name():
    """A `<Deny FileName=...>` carries `MinimumFileVersion` and `MaximumFileVersion`, and
    Code Integrity holds them against the file's **own** version resource. Measured on the
    published list: `klmd.sys` up to 2.13.0.10, `kprocesshacker.sys` up to 3.1.65535.65535,
    `amp.sys` up to 5.4.11.1; the other eight reach to 65535.65535.65535.65535 and
    therefore to every version of the file. All eleven spell both bounds.

    A record carries neither a file version nor an original file name, so a scoped rule is
    a rule nothing here can answer: a current Kaspersky `klmd.sys` used to read `blocked`
    by `ID_DENY_KLMD` while Code Integrity loads it. `narrowed_filenames` names them -
    the shape of `narrowed_signers`, so `counts` stays honest and the gap is named.
    """
    policy = parse_policy_xml(
        "<SiPolicy><FileRules>"
        '<Deny ID="ID_DENY_GDRV" FileName="gdrv.sys" MinimumFileVersion="0.0.0.0"'
        ' MaximumFileVersion="65535.65535.65535.65535"/>'
        '<Deny ID="ID_DENY_KLMD" FileName="klmd.sys" MinimumFileVersion="0.0.0.0"'
        ' MaximumFileVersion="2.13.0.10"/>'
        # a lone MinimumFileVersion is the range's *upper* end on a deny rule, so this one
        # reaches up to 2.0.0.0 and not from it: scoped either way, but not the same rule
        '<Deny ID="ID_DENY_UPTO" FileName="upto.sys" MinimumFileVersion="2.0.0.0"/>'
        '<Deny ID="ID_DENY_ODDWINDOW" FileName="odd.sys" MaximumFileVersion="not a version"/>'
        '<Deny ID="ID_DENY_BARE" FileName="bare.sys"/>'
        "</FileRules></SiPolicy>")
    assert policy.counts == {"filename": 5}          # all five are rules of the policy
    # unscoped: the range reaches across every version, or there is none at all
    assert filenames(policy) == frozenset({"gdrv.sys", "bare.sys"})
    # scoped at either end - and a bound nothing could read counts as a bound
    assert narrowed_filenames(policy) == frozenset({"klmd.sys", "upto.sys", "odd.sys"})
    assert [rule.narrowed for rule in policy.rules] == [False, True, True, True, False]


# Every shape a `<Deny>`'s version bounds come in, what Microsoft says each denies, and
# whether that reaches every version of the file (and so is a rule a record's name may be
# held against) or only part of the range (and so is a rule nothing here can answer).
# Microsoft, *Understand App Control for Business policy rules and file rules*, the note
# under the file rule levels:
#
#   both bounds  - "file with version greater than or equal to MinimumFileVersion and less
#                   than or equal to MaximumFileVersion are denied"
#   Minimum only - "For Deny rules, file with version **less than or equal** to the
#                   specified version are blocked" -> the minimum is the range's UPPER end
#   Maximum only - "For Deny rules, file with version **greater than or equal** to the
#                   specified version are blocked" -> the maximum is its LOWER end
#
# Both single-bound rows are here twice, once at each end of the range, because the reading
# that inverts them is right about one of the two and wrong about the other: a test that
# only pinned `MinimumFileVersion="2.0.0.0"` passed under the inverted reading as well.
VERSION_BOUND_SHAPES = (
    ('MinimumFileVersion="0.0.0.0" MaximumFileVersion="65535.65535.65535.65535"',
     True, "both bounds, the whole range - the shape all 11 live file-name rules use"),
    ('MinimumFileVersion="0.0.0.0" MaximumFileVersion="2.13.0.10"',
     False, "both bounds, up to 2.13.0.10 - ID_DENY_KLMD of the live list"),
    ('MinimumFileVersion="2.0.0.0" MaximumFileVersion="65535.65535.65535.65535"',
     False, "both bounds, from 2.0.0.0 up"),
    ('MinimumFileVersion="65535.65535.65535.65535"',
     True, "a lone minimum at the ceiling denies every version: <= 65535.65535.65535.65535."
           " Microsoft's own idiom - 37 of the 661 <Deny> rules of the recommended user-mode"
           " block rules are written this way - and reading the minimum as the lower end"
           " makes this rule reach nothing and answer a vulnerable driver `allowed`"),
    ('MinimumFileVersion="0.0.0.0"',
     False, "a lone minimum at the floor denies only 0.0.0.0, i.e. nothing - and reading it"
            " as the lower end makes it 'every version' and manufactures a false `blocked`"
            " with the rule cited and nothing named as uncompared"),
    ('MinimumFileVersion="2.13.0.10"',
     False, "a lone minimum denies up to 2.13.0.10"),
    ('MaximumFileVersion="0.0.0.0"',
     True, "a lone maximum at the floor denies every version: >= 0.0.0.0"),
    ('MaximumFileVersion="65535.65535.65535.65535"',
     False, "a lone maximum at the ceiling denies only that one version"),
    ('MaximumFileVersion="2.13.0.10"',
     False, "a lone maximum denies 2.13.0.10 and up"),
    ("", True, "no bound at all is every version"),
    ('MinimumFileVersion="not a version"',
     False, "a bound nobody could read counts as a bound: 'this may not apply' is the only"
            " honest reading of it"),
    ('MaximumFileVersion="2.13.0.10" MinimumFileVersion="also not a version"',
     False, "the same beside a bound that is a version"),
)


@pytest.mark.parametrize("bounds,every_version,why", VERSION_BOUND_SHAPES)
def test_which_versions_a_deny_rule_reaches_is_read_per_bound_shape(bounds, every_version, why):
    """Which end of the version range a bound names depends on which bounds are there, and
    a reading that takes `MinimumFileVersion` for the lower end whatever else the rule
    carries is wrong in **both** directions at once: it turns Microsoft's
    `MinimumFileVersion="65535.65535.65535.65535"` (deny every version) into a rule that
    reaches nothing, and a `MinimumFileVersion="0.0.0.0"` that denies nothing into a rule
    that reaches everything. The first is a false `allowed` about a known-vulnerable
    driver, the second a false `blocked` with a rule id beside it and no gap named.

    Both answers are asserted for every shape: whether the name may be compared at all
    (`filenames`) and whether the gap is named where it may not (`narrowed_filenames`),
    so that a shape cannot quietly fall out of both.
    """
    policy = parse_policy_xml(
        f'<SiPolicy><FileRules><Deny ID="ID_DENY_X" FileName="x.sys" {bounds}/>'
        "</FileRules></SiPolicy>")
    assert policy.counts == {"filename": 1}, "the policy carries the rule either way"
    assert [rule.narrowed for rule in policy.rules] == [not every_version], why
    assert filenames(policy) == (frozenset({"x.sys"}) if every_version else frozenset()), why
    assert narrowed_filenames(policy) == (frozenset() if every_version
                                          else frozenset({"x.sys"})), why


def test_the_fixture_keeps_a_minimum_only_rule_beside_the_published_shape():
    """Measured on `DriverPolicy_Enforced.xml` 10.0.29545.0: all 11 of its file-name rules
    spell both bounds, and none of its 1702 hash rules carries a bound at all. So the
    single-bound shapes above change nothing about the artifact this release ships - the
    live `filenames()` is the same 8 of 11 before and after - and they are pinned because
    the shape is Microsoft's and a merged or older policy writes it.

    What this asserts is the fixture: both shapes are in it, and the `Minimum`-only one
    cannot be dropped again without a failure here. It was dropped once, and that is how
    the inverted reading went in unnoticed.
    """
    policy = parse_policy_xml(read("policy_small.xml"))
    assert len(policy.rules) == 4 and policy.counts == {"hash": 1, "filename": 2, "signer": 1}
    assert [rule.rule_id for rule in policy.rules if rule.kind == "filename"] == ["ID_DENY_B",
                                                                                  "ID_DENY_C"]
    # ID_DENY_C carries MinimumFileVersion alone, ID_DENY_B both bounds, and both reach
    # every version of the file - so neither is a gap
    assert narrowed_filenames(policy) == frozenset()


def test_a_signer_the_user_mode_scenario_denies_is_carried_but_not_enforced():
    """`<DeniedSigner>` used to be read from every signing scenario. All 217 denied signers
    of the published list sit in the driver scenario, so this is latent there - but a
    merged or user-mode policy would deny a signer for user mode and this would have read
    `blocked` about a driver that loads.

    **A corrected assertion.** The first cut of this test asserted `rules == ()`,
    `counts == {}` and a `note` for the user-mode case - the signer rule was dropped rather
    than scoped. That made `note` say "this policy denies nothing: it carries no deny rule
    and no denied signer" about a policy that denies a signer, which is a false sentence of
    exactly the shape this wave exists to remove, and it left the gap out of `counts` and
    out of `uncompared`. The rule is carried now with `enforced=False`, the treatment a
    file rule only the user-mode scenario references already got: out of `signers`, in
    `counts`, named by `unenforced_rules`.
    """
    def policy(value):
        return parse_policy_xml(
            '<SiPolicy><Signers><Signer ID="ID_SIGNER_U" Name="Example CA">'
            f'<CertRoot Type="TBS" Value="{"ee" * 20}"/></Signer></Signers>'
            f'<SigningScenarios><SigningScenario Value="{value}"><ProductSigners>'
            '<DeniedSigners><DeniedSigner SignerId="ID_SIGNER_U"/></DeniedSigners>'
            "</ProductSigners></SigningScenario></SigningScenarios></SiPolicy>")
    assert signers(policy("131")) == frozenset({"ee" * 20})
    user_mode = policy("12")
    # nothing a driver may be held against, and nothing claimed about the policy either
    assert signers(user_mode) == frozenset() and not comparable(user_mode.rules[0])
    assert user_mode.counts == {"signer": 1} and user_mode.note is None
    assert [rule.rule_id for rule in unenforced_rules(user_mode)] == ["ID_SIGNER_U"]
    # a scenario that does not say which it is is not read as user mode: a hand-written
    # policy writes `<SigningScenario>` bare, and dropping its rules would lose them
    assert signers(policy("")) == frozenset({"ee" * 20})


def test_a_denied_signer_with_no_signing_scenario_at_all_is_enforced():
    """A hand-written policy or a fragment has no `<SigningScenario>` for its
    `<DeniedSigner>` to sit in, and then there is nothing that says the signer is user
    mode's - so the rule counts as enforced, the same way a file rule does where no
    `<FileRuleRef>` exists anywhere."""
    policy = parse_policy_xml(
        '<SiPolicy><Signers><Signer ID="ID_SIGNER_B" Name="Example CA">'
        f'<CertRoot Type="TBS" Value="{"ef" * 20}"/></Signer></Signers>'
        '<DeniedSigners><DeniedSigner SignerId="ID_SIGNER_B"/></DeniedSigners></SiPolicy>')
    assert signers(policy) == frozenset({"ef" * 20}) and unenforced_rules(policy) == ()
