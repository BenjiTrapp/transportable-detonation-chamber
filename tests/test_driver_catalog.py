"""The LOLDrivers catalog and the verdict against the deny rules (webui/driver_catalog.py).

Pure logic: a catalog JSON and a policy XML out of tests/samples/drivers go in, a
catalog entry and a blocklist state come out. Nothing here reads a driver off a
disk or computes a digest - the digests are what a caller hands over.
"""

import json
import os
from xml.sax import saxutils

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


def narrowed_signer_policy(tbs, *, file_rules="",
                           narrowing='<FileAttribRef RuleID="ID_FILEATTRIB_VULNDRV"/>'):
    """A policy whose one denied signer narrows its root below what the root alone answers.

    The default narrowing is a file-attribute reference - 167 of the 217 signer rules of
    Microsoft's published list carry one, and nothing a record holds can answer it. Pass
    `narrowing` to make it the publisher instead, which a record *can* answer.
    """
    return parse_policy_xml(
        f"<SiPolicy><FileRules>{file_rules}</FileRules>"
        '<Signers><Signer ID="ID_SIGNER_N" Name="Example Class 3 Code Signing CA">'
        f'<CertRoot Type="TBS" Value="{tbs.upper()}"/>'
        f"{narrowing}</Signer></Signers>"
        '<SigningScenarios><SigningScenario><ProductSigners><DeniedSigners>'
        '<DeniedSigner SignerId="ID_SIGNER_N"/>'
        "</DeniedSigners></ProductSigners></SigningScenario></SigningScenarios></SiPolicy>")


def publisher_signer_policy(tbs, publisher="Another Vendor Ltd", **changed):
    """A policy whose one denied signer narrows its root to `publisher` and to nothing
    else - the shape 20 of the 217 signer rules of the published list have, among them the
    rules over mimikatz' kernel driver, Cheat Engine and RWEverything."""
    value = saxutils.escape(publisher, {'"': "&quot;"})
    return narrowed_signer_policy(tbs, narrowing=f'<CertPublisher Value="{value}"/>', **changed)


def test_a_narrowed_signer_rule_is_compared_with_nothing_and_says_so(entry):
    """The round-1 ruling on task 10. A signer rule that narrows its root to file
    attributes or to an OEM id denies one vendor's files under that root, and a record
    carries no such attribute - so there is nothing to hold the rule against, and the rule
    matches nothing. Matching such a rule by its root alone would read `blocked` for every
    other vendor under the same CA, which for the published list is most of them.

    Where it is said is `uncompared` and **not** `complete` (Ruling 21, as corrected): the
    gap is in the policy and is the same on every record of a run, while `complete` is
    about the values *this* file could bring. Putting it in `complete` made the field False
    on every row the live list produces, which took its one meaning away.

    The publisher is the one narrowing that left this set: a rule narrowed to a publisher
    and to nothing else is answered by root and publisher together (below). A rule
    narrowed to a publisher **and** to file attributes is still here, because only one of
    its two conditions can be answered.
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

    # and a rule narrowed to a publisher *and* to file attributes is one of these: half a
    # rule answered is no rule answered, and a `blocked` out of it would be a false one
    both = narrowed_signer_policy("bb" * 20, narrowing='<CertPublisher Value="Acme Ltd"/>'
                                  '<FileAttribRef RuleID="ID_FILEATTRIB_VULNDRV"/>')
    s = blocklist_state(entry, both, digests={"sha256": "99" * 32}, name="other.sys",
                        tbs="bb" * 20, publisher="CN=Acme Ltd, O=Acme Ltd, C=DE")
    assert s["state"] == "unknown" and s["basis"] == []
    assert s["uncompared"] == ["signer_narrowed"]


def test_a_signer_rule_narrowed_to_a_publisher_blocks_the_publisher_it_names(entry):
    """The gap this closes: the rule has two conditions and a record can answer both.

    A `<CertPublisher>` names the publisher of the leaf certificate, which is what the
    signature already reports, so the rule blocks where the root matches **and** the
    publisher matches. `basis` names the comparison that took part by its own key
    (`signer_publisher` beside `signer_tbs`), and the evidence is the publisher rule
    itself - a rule_id that can be looked up in the policy and found to say what the
    verdict says.
    """
    s = blocklist_state(entry, publisher_signer_policy("bb" * 20, "Acme Driver Ltd"),
                        digests={"sha256": "99" * 32}, name="other.sys", tbs="bb" * 20,
                        publisher="CN=Acme Driver Ltd, O=Acme Driver Ltd, L=Bonn, C=DE")
    assert s["state"] == "blocked" and s["rule_kind"] == "signer"
    assert s["rule_id"] == "ID_SIGNER_N" and s["basis"] == ["signer_publisher"]
    assert s["complete"] is True
    # the rule was answered, so it is no longer a gap of the policy
    assert s["uncompared"] == []


def test_another_publisher_under_the_denied_root_is_a_comparison_that_was_made(entry):
    """The other half, and the one the root-only reading got wrong: a driver of another
    vendor under the same CA is **not** blocked, and now that is a comparison that was
    made rather than a rule nobody could ask.

    This is the common case of the live list by far: `VeriSign Class 3 Code Signing 2010
    CA` carries 21 of its signer rules and `GlobalSign CodeSigning CA - G2` 13, so a root
    held against a driver alone would have read `blocked` for every other vendor under
    them. 2211 of 2664 real rule/leaf pairs of the LOLDrivers corpus that share a root
    have a different publisher.
    """
    s = blocklist_state(entry, publisher_signer_policy("bb" * 20, "Acme Driver Ltd"),
                        digests={"sha256": "99" * 32}, name="other.sys", tbs="bb" * 20,
                        publisher="CN=Another Vendor Ltd, O=Another Vendor Ltd, C=DE")
    assert s["state"] == "allowed" and s["rule_kind"] is None and s["rule_id"] is None
    assert s["basis"] == ["signer_publisher"] and s["complete"] is True
    assert s["uncompared"] == []


def test_a_publisher_rule_a_file_brought_no_publisher_for_was_not_compared(entry):
    """The difference between "no" and "I could not ask", which this tab is built on.

    An unsigned driver, a signature that could not be read, a batch that timed out: there
    the rule is uncomparable **for this file** and not "does not match". So the comparison
    is not in `basis`, `complete` is False - the gap is in this record, not in the policy -
    and no `allowed` rests on it. The rule is not in `uncompared` either: another record
    could answer it.
    """
    policy = publisher_signer_policy("bb" * 20, "Acme Driver Ltd")
    for nothing in (None, "", "   ", "O=Acme Driver Ltd, C=DE", "not a distinguished name"):
        s = blocklist_state(entry, policy, digests={"sha256": "99" * 32}, name="other.sys",
                            tbs="bb" * 20, publisher=nothing)
        assert s["state"] == "unknown", nothing     # nothing was compared, so nothing is said
        assert s["basis"] == [] and s["complete"] is False, nothing
        assert s["uncompared"] == [], nothing
    # the same where the publisher is known and the root is not: both halves or neither
    s = blocklist_state(entry, policy, digests={"sha256": "99" * 32}, name="other.sys",
                        tbs=None, publisher="CN=Acme Driver Ltd, C=DE")
    assert s["state"] == "unknown" and s["basis"] == [] and s["complete"] is False


def test_the_publisher_is_read_out_of_the_subject_as_windows_spells_it(entry):
    """`publisher` is the subject as `Get-AuthenticodeSignature` reports it, and a
    `<CertPublisher>` is the common name of it.

    The subject comes out of `CertNameToStr` with `CERT_X500_NAME_STR`: the relative names
    separated by `, `, the most specific first, and a value **in double quotes** where it
    carries a comma, a plus, an equal sign, a quote or leading or trailing space, with an
    inner quote written twice. 41 of the 164 publishers of the published list carry a
    comma - `CAPCOM Co.,Ltd.` and `Open Source Developer, Benjamin Delpy` among the 20
    rules this can answer - so splitting the subject on commas would cut exactly those
    names in half and compare `CN="CAPCOM Co.` against nothing.
    """
    for publisher, subject in (
            ("CAPCOM Co.,Ltd.", 'CN="CAPCOM Co.,Ltd.", O="CAPCOM Co.,Ltd.", L=Osaka, C=JP'),
            ("Open Source Developer, Benjamin Delpy",
             'CN="Open Source Developer, Benjamin Delpy", O=Open Source Developer, C=FR'),
            ("Benjamin Delpy", "CN=Benjamin Delpy, O=Benjamin Delpy, C=FR"),
            # a subject whose common name is the whole of it
            ("Acme Ltd", "CN=Acme Ltd"),
            # a backslash is a character of the name and no escape: `CertNameToStr` quotes
            # what would need escaping and never writes one, so `PC\ Tools` is a publisher
            # whose name carries a backslash - and not the live rule publisher `PC Tools`
            (r"PC\ Tools", r"CN=PC\ Tools, O=Acme, C=US"),
            # a quote inside the name is written twice inside the quotes
            ('Acme "Drivers" Ltd', 'CN="Acme ""Drivers"" Ltd", C=US')):
        s = blocklist_state(entry, publisher_signer_policy("bb" * 20, publisher),
                            digests={"sha256": "99" * 32}, name="other.sys", tbs="bb" * 20,
                            publisher=subject)
        assert s["state"] == "blocked", subject
        assert s["basis"] == ["signer_publisher"] and s["rule_id"] == "ID_SIGNER_N", subject


def test_a_publisher_that_differs_from_the_rule_only_in_case_is_not_decided(entry):
    """A spelling this cannot decide is not a comparison, and never a "does not match".

    Whether Code Integrity compares a publisher case-insensitively is not something the
    data settles: Microsoft's own list spells `LENOVO` and `Lenovo`, `SOKNO S.R.L.` and
    `Sokno S.R.L.` as separate rules, and both spellings turn up as real leaf common names
    - so each is reached by its own rule and nothing here has to fold case to match them.
    Of 2664 real rule/leaf pairs of the LOLDrivers corpus sharing a root, 453 are equal
    and **none** differs only in case or in surrounding space.

    So the comparison is exact, and a pair that differs only in case is reported as a
    comparison that was not made: an exact match would be a `blocked` Code Integrity might
    not make, and a "differs" would be an `allowed` it might not give.
    """
    policy = publisher_signer_policy("bb" * 20, "Sokno S.R.L.")
    s = blocklist_state(entry, policy, digests={"sha256": "99" * 32}, name="other.sys",
                        tbs="bb" * 20, publisher="CN=SOKNO S.R.L., C=IT")
    assert s["state"] == "unknown" and s["basis"] == [] and s["complete"] is False
    assert s["rule_id"] is None
    # the spelling the rule carries is compared, and it blocks
    s = blocklist_state(entry, policy, digests={"sha256": "99" * 32}, name="other.sys",
                        tbs="bb" * 20, publisher="CN=Sokno S.R.L., C=IT")
    assert s["state"] == "blocked" and s["rule_id"] == "ID_SIGNER_N"
    # and where the policy carries both spellings, the file's own is matched exactly
    both = parse_policy_xml(
        "<SiPolicy><Signers>"
        '<Signer ID="ID_SIGNER_LOWER" Name="Example Class 3 Code Signing CA">'
        f'<CertRoot Type="TBS" Value="{"BB" * 20}"/><CertPublisher Value="Lenovo"/></Signer>'
        '<Signer ID="ID_SIGNER_UPPER" Name="Example Class 3 Code Signing CA">'
        f'<CertRoot Type="TBS" Value="{"BB" * 20}"/><CertPublisher Value="LENOVO"/></Signer>'
        "</Signers><SigningScenarios><SigningScenario><ProductSigners><DeniedSigners>"
        '<DeniedSigner SignerId="ID_SIGNER_LOWER"/><DeniedSigner SignerId="ID_SIGNER_UPPER"/>'
        "</DeniedSigners></ProductSigners></SigningScenario></SigningScenarios></SiPolicy>")
    s = blocklist_state(entry, both, digests={"sha256": "99" * 32}, name="other.sys",
                        tbs="bb" * 20, publisher="CN=LENOVO, C=CN")
    assert s["state"] == "blocked" and s["rule_id"] == "ID_SIGNER_UPPER"


def test_a_subject_this_cannot_read_is_not_a_publisher_it_guesses_at(entry):
    """A name read wrong is worse than a name not read: it is compared against a real rule
    and answers "the publisher differs", which is an `allowed` nothing verified.

    So a subject whose relative names do not come apart cleanly is one nothing is compared
    for. Windows quotes a value that carries a comma, so `CN=Acme, Inc., O=Acme` is not a
    subject `Get-AuthenticodeSignature` writes - but it is what a tool that does not quote
    writes, and read as it stands it yields the publisher `Acme`, which is a different
    vendor's name. What gives it away is the relative name `Inc., O` that falls out of it:
    no attribute type looks like that. The same for a subject in another format
    altogether (OpenSSL's slashes), and for one that names two different publishers.

    A backslash is in this list and not in the reading: `CertNameToStr` quotes a value that
    carries a comma and **never** escapes one, so reading `\\,` as a comma would be reading
    a producer that does not write this field - and it turned `CN=PC\\ Tools` into
    `PC Tools`, a live rule publisher, which is a `blocked` for a file Code Integrity
    loads. With the backslash left as the character it is, such a subject either reads as
    itself (above) or falls apart here. 0 of 2102 real leaf subjects of the LOLDrivers
    corpus carry one, so nothing measurable is given up.
    """
    policy = publisher_signer_policy("bb" * 20, "Acme")
    for subject in ("CN=Acme, Inc., O=Acme, C=US",          # a comma nobody quoted
                    "CN=Acme, Ltd",                         # the same, with nothing behind it
                    r"CN=Acme\, Inc., O=Acme, C=US",        # a comma somebody escaped
                    "/CN=Acme/O=Acme",                      # OpenSSL's format, not Windows'
                    "CN=Acme + Sons, O=Acme, C=US",         # a plus nobody quoted
                    'CN="Acme" Ltd, O=Acme',                # text behind what was quoted
                    "CN=Acme, CN=Another Vendor Ltd"):      # two publishers, neither decided
        s = blocklist_state(entry, policy, digests={"sha256": "99" * 32}, name="other.sys",
                            tbs="bb" * 20, publisher=subject)
        assert s["state"] == "unknown", subject         # nothing compared, so nothing said
        assert s["basis"] == [] and s["complete"] is False, subject
        assert s["rule_id"] is None, subject
    # and the one Windows really writes for that name is read, and blocks
    s = blocklist_state(entry, publisher_signer_policy("bb" * 20, "Acme, Inc."),
                        digests={"sha256": "99" * 32}, name="other.sys", tbs="bb" * 20,
                        publisher='CN="Acme, Inc.", O=Acme, C=US')
    assert s["state"] == "blocked" and s["rule_id"] == "ID_SIGNER_N"
    # a relative name that really carries two attributes is one Windows writes with a
    # plus, and its common name is read off it as off any other
    s = blocklist_state(entry, policy, digests={"sha256": "99" * 32}, name="other.sys",
                        tbs="bb" * 20, publisher="CN=Acme + O=Acme, C=US")
    assert s["state"] == "blocked" and s["rule_id"] == "ID_SIGNER_N"
    # the same subject twice over is one name and not two
    s = blocklist_state(entry, policy, digests={"sha256": "99" * 32}, name="other.sys",
                        tbs="bb" * 20, publisher="CN=Acme, CN=Acme, C=US")
    assert s["state"] == "blocked"


def test_a_quoted_publisher_keeps_the_space_it_was_quoted_for(entry):
    """Leading and trailing space is one of the things `CertNameToStr` puts quotation marks
    around, so a quoted value must come back exactly as it was quoted - stripping it is
    undoing the one thing the quotation marks were there for.

    ` Acme ` is therefore not `Acme`: the rule for `Acme` is compared and does not match,
    and the row says so rather than reading as a block. Only an unquoted value is stripped,
    which is where the space is the subject's own layout (`CN=Acme , O=X`) and no part of
    the name.
    """
    policy = publisher_signer_policy("bb" * 20, "Acme")
    s = blocklist_state(entry, policy, digests={"sha256": "99" * 32}, name="other.sys",
                        tbs="bb" * 20, publisher='CN=" Acme ", O=Acme, C=US')
    assert s["state"] == "allowed" and s["basis"] == ["signer_publisher"]
    assert s["rule_id"] is None and s["complete"] is True
    # the space of the subject's own layout is not part of a name, quoted or not
    for subject in ("CN=Acme , O=Acme, C=US", 'CN="Acme" , O=Acme, C=US'):
        s = blocklist_state(entry, policy, digests={"sha256": "99" * 32}, name="other.sys",
                            tbs="bb" * 20, publisher=subject)
        assert s["state"] == "blocked" and s["rule_id"] == "ID_SIGNER_N", subject


def test_a_cited_rule_id_of_a_publisher_hit_is_the_rule_that_took_part(entry):
    """`rule_id` is the evidence of a `blocked`, so it must be the rule the comparison
    answered. One root may stand under a rule that denies another publisher, under one
    narrowed by file attributes and under one that names this file's publisher, and only
    the last of them took part.
    """
    policy = parse_policy_xml(
        "<SiPolicy><Signers>"
        '<Signer ID="ID_SIGNER_OTHER" Name="Example Class 3 Code Signing CA">'
        f'<CertRoot Type="TBS" Value="{"BB" * 20}"/>'
        '<CertPublisher Value="Another Vendor Ltd"/></Signer>'
        '<Signer ID="ID_SIGNER_ATTRIB" Name="Example Class 3 Code Signing CA">'
        f'<CertRoot Type="TBS" Value="{"BB" * 20}"/>'
        '<CertPublisher Value="Acme Driver Ltd"/>'
        '<FileAttribRef RuleID="ID_FILEATTRIB_VULNDRV"/></Signer>'
        '<Signer ID="ID_SIGNER_THIS" Name="Example Class 3 Code Signing CA">'
        f'<CertRoot Type="TBS" Value="{"BB" * 20}"/>'
        '<CertPublisher Value="Acme Driver Ltd"/></Signer>'
        "</Signers><SigningScenarios><SigningScenario><ProductSigners><DeniedSigners>"
        + "".join(f'<DeniedSigner SignerId="{name}"/>' for name in
                  ("ID_SIGNER_OTHER", "ID_SIGNER_ATTRIB", "ID_SIGNER_THIS"))
        + "</DeniedSigners></ProductSigners></SigningScenario></SigningScenarios></SiPolicy>")
    s = blocklist_state(entry, policy, digests={"sha256": "99" * 32}, name="other.sys",
                        tbs="bb" * 20, publisher="CN=Acme Driver Ltd, C=DE")
    assert s["state"] == "blocked" and s["rule_id"] == "ID_SIGNER_THIS"
    # the rule nothing could answer is still named as a gap of the policy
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
        '<FileAttribRef RuleID="ID_FILEATTRIB_VULNDRV"/></Signer>'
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
