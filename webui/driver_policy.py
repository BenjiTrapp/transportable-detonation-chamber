"""Microsoft's Code Integrity policy XML read into deny rules.

The BYOVD question of the DRIVERS tab is "which known-vulnerable driver is not
blocked here?", and the first half of the answer is what the machine's policy
denies. Microsoft publishes that as a Code Integrity policy (the recommended
driver block rules, an `SiPolicy` XML): file rules that deny a hash or a file
name, and signers a signing scenario denies. This module reads that file and
nothing else; matching a driver against the rules is `driver_catalog`'s.

What the reading has to get right:

  * Only what denies, and only where it would be applied. A policy carries allow
    rules in the same `<FileRules>` (the `FileName="*"` of a base policy, and the
    same hash spelled once more as an `<Allow>`) and signers it allows beside the
    ones it denies. A reader that took every hash it saw would report a driver as
    blocked on the strength of a rule that allows it. So `<Deny>` elements become
    rules, and a `<Signer>` only where a `<DeniedSigner>` of the driver signing
    scenario names it.
  * The namespace is not fixed. The published file carries
    `xmlns="urn:schemas-microsoft-com:sipolicy"` and ElementTree puts that into
    every tag name; a policy somebody merged or converted may carry no
    namespace at all. Tags are compared by their local name, so both read the
    same.
  * Hex is hex. Values come uppercase out of Microsoft's file and lowercase out
    of other tools, so hashes and file names are stored lower case throughout
    and a later comparison is a comparison and not a case question.
  * An empty policy is not a clean machine. One with no deny rule yields no
    rules, no `counts` and a `note` that says so, so that whoever shows it
    cannot read "nothing denied" as "nothing vulnerable".
  * A broken file is a `PolicyError`. The input is a download; a truncated or
    mistyped one raises `PolicyError` with the reason, never an ElementTree
    error from inside the parser.

Three limits of this model, which whoever matches against it inherits:

  * `Hash` in a policy is a digest of the image, and the rule says only how long
    the value is: 20 bytes read as `sha1`, 32 as `sha256`. Which digest it is
    (the hash of the file's bytes, the Authenticode hash of the image, or the
    hash of its first page) a policy does not state, and this module does not
    guess: a `FriendlyName` is a label somebody typed, not a fact about the
    value. Whoever matches computes each of those digests for a driver and tries
    them against these length-keyed sets; that is where the distinction lives
    (Ruling 7).
  * A denied signer is denied by the TBS hash of its certificate root, which a
    `<CertPublisher>` may narrow to one publisher - and a `<FileAttribRef>`, a
    `<CertOemID>` or a `<CertEKU>` narrow in the same way. Such a rule has two
    conditions, and whether a driver may be held against it depends on whether a
    record can answer the second one. The publisher it can: a `<CertPublisher>`
    names the publisher of the leaf certificate, which is what an Authenticode
    check reads off a signature - so a rule narrowed to a publisher and to
    nothing else carries that publisher and is published by `publisher_signers`,
    as the `(root, publisher)` pair both halves of which can be compared. The
    other three it cannot: a record holds no file-attribute set, no OEM id and no
    EKU, so those rules are roots no driver may be held against and
    `narrowed_signers` names them instead. A rule narrowed by a publisher **and**
    by file attributes is one of those: only one of its two conditions could be
    answered, and half a rule answered is a `blocked` about a file that loads.
    `signers` keeps what it always kept - the roots denied outright, the only
    values a driver is held against by a root alone, because matching a narrowed
    rule by its root would read `blocked` for every other vendor under the same
    CA (the round-1 ruling on task 10).
    Measured on the published blocklist: of 217 signer rules 19 deny a root
    outright and 198 are narrowed - 164 by a publisher, 167 by a file-attribute
    reference, 16 by an OEM id, none by an EKU - and 144 carry a publisher *and* a
    file-attribute reference. So 20 rules are answerable by root and publisher,
    178 remain answerable by nothing, and of its 75 distinct roots 33 are now
    reached by a rule that is compared (19 outright, 14 under a publisher rule)
    while 42 are reached by none - where before this 19 were reached and 56 were
    not. `narrowed_signers` names 54 roots of the 75, which is not that figure:
    12 of them carry an unanswerable rule *and* a publisher rule that is
    compared. The 20 are not a random fifth of the list:
    Microsoft denies a one-off tool by its publisher alone and a vendor with a
    product line by file attributes, so they are the rules over the kernel driver
    of mimikatz, Cheat Engine, RWEverything, CAPCOM.sys, VirtualBox, SpeedFan and
    PC Tools - the drivers a detonation chamber sees.
    Only the driver signing scenario's denied signers are compared: a signer the
    *user-mode* scenario denies says nothing about a driver, so it is read and
    counted and is not `enforced` - `signers` leaves it out and
    `unenforced_rules` names it, which is the treatment a file rule of that
    scenario gets. All 217 denied signers of the published list sit in scenario
    131.
  * A `<Deny>` only counts where Code Integrity would apply it, and two things
    decide that. A file rule is enforced only where a signing scenario
    references it by id, and only the driver scenario's references say anything
    about a driver: of the 1713 `<Deny>` rules of the published blocklist
    (10.0.29545.0) 1663 are referenced from scenario 131 and **50 from
    nowhere** - the whole `ID_DENY_IOBITUNLOCKER_*` family, for a driver that
    loads. And a file rule may be scoped to a range of file versions, which
    applies only to a file whose own version resource falls in it; which end of
    that range `MinimumFileVersion` and `MaximumFileVersion` each name depends
    on which of them the rule carries, and `_version_range` is where that is
    read. 3 of the published list's 11 file-name rules are so scoped. Neither is
    a rule a driver may be held against:
    `digests` and `filenames` name only what would be enforced and is
    unscoped, `unenforced_rules` and `narrowed_filenames` name the rest, and
    `rules` and `counts` keep all of them - the policy does carry them.
    A rule keyed on `InternalName` or `ProductName` instead of `FileName` is
    not read.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from xml.etree import ElementTree

_HEX_RE = re.compile(r"(?:[0-9a-f]{2})+")
# The digest a hash rule carries, by the length of its value in bytes; a policy states
# nothing else about it. 20 and 32 are the only lengths Code Integrity writes.
_ALGORITHMS = {20: "sha1", 32: "sha256"}
# What narrows a signer rule below its certificate root: the publisher of the leaf, a
# reference to file attributes (name, version, product), an OEM id, an EKU the signature
# must carry. A rule with any of them denies those files under the root and not the root,
# so its root is no value a driver may be blocked by (see `narrowed_signers`).
_NARROWINGS = ("CertPublisher", "FileAttribRef", "CertOemID", "CertEKU")
# The one narrowing a record can answer, which makes a rule carrying it and nothing else a
# rule a driver may be held against - by its root **and** its publisher
# (`comparable_publisher`). A signature names the publisher of its leaf certificate and an
# Authenticode check reads it; a file-attribute set, an OEM id and an EKU a record carries
# nothing of, and guessing at one would be a `blocked` about a file that loads.
_ANSWERABLE = ("CertPublisher",)
# `SigningScenario Value` of kernel mode, which is the only scenario whose rules say
# anything about a driver; 12 is the user-mode one. A scenario that does not say which it
# is counts as this one: "it did not say" is not "user mode".
DRIVER_SCENARIO = "131"
# The ends of the range of file versions a `<Deny>` may be scoped to. Which attribute
# names which end depends on which of them the rule carries, and `_version_range` reads it
# as Microsoft documents it; a rule whose range is the whole of this one reaches every
# version of the file and therefore the file.
_VERSION_FLOOR = (0, 0, 0, 0)
_VERSION_CEILING = (65535, 65535, 65535, 65535)
_EMPTY_NOTE = "this policy denies nothing: it carries no deny rule and no denied signer"


class PolicyError(Exception):
    """The policy as a whole is unusable (not XML, or not a policy)."""


@dataclass(frozen=True)
class DenyRule:
    kind: str            # "hash" | "filename" | "signer"
    value: str           # hex digest, file name, or TBS hash, all lower case
    rule_id: str
    algorithm: str | None = None   # "sha1" | "sha256", from the value's length alone
    friendly_name: str | None = None
    narrowed: bool = False         # narrowed below what its value alone answers (`comparable`)
    enforced: bool = True          # a driver signing scenario carries this rule
    # A signer rule's `<CertPublisher>`, as the policy spells it: the publisher of the leaf
    # certificate the rule narrows its root to, and None where there is no one of them.
    publisher: str | None = None
    # What narrows a signer rule, by the policy's own element names and in the order of
    # `_NARROWINGS` - which of the two conditions of such a rule a record can answer is
    # read off this (`comparable_publisher`). A file-name rule's version scope is not in
    # here: it is no element, and `narrowed` is what carries it.
    narrowings: tuple[str, ...] = ()


@dataclass(frozen=True)
class Policy:
    source: str                       # "xml" | "p7b"
    version: str | None
    rules: tuple[DenyRule, ...]
    counts: dict[str, int]            # kind -> how many rules of it
    note: str | None = None


def parse_policy_xml(text: str) -> Policy:
    """The deny rules of a Code Integrity policy XML, file rules before signers.

    `counts` names only the kinds that are there, so an empty policy counts
    nothing and says so in `note`.
    """
    try:
        root = ElementTree.fromstring(text)
    except ElementTree.ParseError as exc:
        raise PolicyError(f"not a readable policy XML: {exc}") from exc
    if _local(root.tag) != "SiPolicy":
        raise PolicyError(f"the root element is <{_local(root.tag) or '?'}>, not <SiPolicy>")
    rules = _file_rules(root) + _signer_rules(root)
    counts: dict[str, int] = {}
    for rule in rules:
        counts[rule.kind] = counts.get(rule.kind, 0) + 1
    return Policy(source="xml", version=_version(root), rules=tuple(rules), counts=counts,
                  note=None if rules else _EMPTY_NOTE)


def comparable(rule: DenyRule) -> bool:
    """Whether a driver may be held against this rule **by its value alone**.

    Two things take a rule out of that comparison, and both are about the rule and not
    about the file: it is `narrowed` below what its value alone answers (a signer rule cut
    down from its root to one publisher's files, a file-name rule scoped to part of the
    range of file versions), or it is not `enforced` - no signing scenario of the driver
    carries it, so Code Integrity would not apply it to a driver load at all. Such a rule
    is read, counted and published by `unenforced_rules` or the two `narrowed_*` functions;
    what it must never be is the evidence of a `blocked`, because the file would load.

    A rule this leaves out may still be comparable by more than its value: a signer rule
    narrowed to a publisher and to nothing else is answered by its root **and** its
    publisher (`comparable_publisher`), which is a different comparison and has its own
    gate. This one stays the gate of the value: a root held against a driver without the
    publisher beside it is the false `blocked` the whole split exists for.
    """
    return rule.enforced and not rule.narrowed


def comparable_publisher(rule: DenyRule) -> bool:
    """Whether a driver may be held against this signer rule by its root **and** its
    publisher.

    Which needs three things of the rule. It is a signer rule narrowed to a publisher
    (`publisher`), it is narrowed by nothing else (`narrowings`) - a rule that also names
    file attributes has a second condition nothing here can answer, and answering half a
    rule would be a `blocked` about a file Code Integrity lets load - and it is `enforced`,
    as every rule must be that a verdict rests on.

    20 of the 217 signer rules of the published blocklist pass this, 144 fail it on the
    file-attribute reference beside their publisher. What the publisher is held against is
    `driver_catalog`'s: the common name of the subject the signature reports.
    """
    return rule.kind == "signer" and rule.enforced and _answerable(rule)


def _answerable(rule: DenyRule) -> bool:
    """Whether the narrowing of a signer rule is one a record can answer at all: a
    publisher this carries, and nothing beside it. Enforcement is a separate question
    (`unenforced_rules`), so that a rule left out for it is named by its own cause."""
    return rule.publisher is not None and rule.narrowings == _ANSWERABLE


def digests(policy: Policy) -> dict[str, frozenset[str]]:
    """The hash rules under `sha1` and `sha256`, the names their lengths give.

    A value of no digest's length has no algorithm and is in neither set: nothing
    could look it up, and guessing a length would be a comparison the policy does
    not support. A rule no signing scenario references is in neither set either
    (`comparable`): a file it names loads, and reporting it as a block would be the
    one error this module may not make."""
    out: dict[str, set[str]] = {}
    for rule in policy.rules:
        if rule.kind == "hash" and rule.algorithm and comparable(rule):
            out.setdefault(rule.algorithm, set()).add(rule.value)
    return {algorithm: frozenset(values) for algorithm, values in out.items()}


def filenames(policy: Policy) -> frozenset[str]:
    """The denied file names a driver may be held against, lower case.

    Only the rules that are unscoped and enforced (`comparable`). A rule that reaches only
    part of the range of file versions is in `narrowed_filenames` instead: Code Integrity
    holds such a rule against the file's own version resource, a record carries no file
    version, and answering it by the name alone would read `blocked` for a current file the
    rule does not reach.
    """
    return frozenset(rule.value for rule in policy.rules
                     if rule.kind == "filename" and comparable(rule))


def signers(policy: Policy) -> frozenset[str]:
    """The TBS hashes of the signers a rule denies outright, lower case.

    Only those: a rule that narrows its root to a publisher, to file attributes, to an OEM
    id or to an EKU denies *those* files under the root, and a driver held against the
    root alone would read as blocked whoever signed it. `publisher_signers` carries the
    rules whose narrowing a record can answer - the root beside the publisher, as the pair
    it is - and `narrowed_signers` names the roots of the rest, so that whoever compares
    can say the rule was compared with nothing instead of answering for it. Only the
    driver scenario's denied signers are rules at all (`_signer_rules`).
    """
    return frozenset(rule.value for rule in policy.rules
                     if rule.kind == "signer" and comparable(rule))


def publisher_signers(policy: Policy) -> frozenset[tuple[str, str]]:
    """`(TBS hash of the root, publisher)` of every signer rule both halves of which can be
    compared: the pairs of `comparable_publisher`.

    A pair and not two sets, because the two halves are one condition: `VeriSign Class 3
    Code Signing 2010 CA` carries 21 of the live signer rules and `GlobalSign CodeSigning
    CA - G2` 13, so a root matched without its own publisher beside it is the `blocked` for
    every other vendor under that CA that this whole split exists to prevent - and a
    publisher matched under another root is a rule that says nothing about the file.

    The publisher is the value as the policy spells it, stripped of surrounding space and
    in no other way normalised. What it is held against is the common name of the subject
    an Authenticode check reports, and that comparison is `driver_catalog`'s.
    """
    return frozenset((rule.value, rule.publisher) for rule in policy.rules
                     if comparable_publisher(rule))


def narrowed_signers(policy: Policy) -> frozenset[str]:
    """The TBS hashes of the denied signers whose rule narrows them below what anything
    here can answer.

    Which is still most of them: of the 217 signer rules of the published blocklist
    (`DriverPolicy_Enforced.xml`, 10.0.29545.0) 198 carry a narrowing, and 178 of those
    carry one no record can answer - 167 a `<FileAttribRef>`, 16 a `<CertOemID>`, and 144
    of them a `<CertPublisher>` as well, which is the half of such a rule that *could* be
    answered while the other half cannot. Those 178 rules stand on 54 of its 75 distinct
    roots - which is not the same as 54 roots that can be answered by nothing: 12 of the 54
    also carry a publisher rule that *is* compared, so **42** of the 75 are reached by no
    compared rule at all. Among them `Microsoft Windows Third Party Component CA 2014`, the
    CA an attested third-party driver chains to. A record carries no file-attribute set, no
    OEM id and no EKU to answer such a rule with, so these are the roots of the rules
    nothing here can compare: a caller holds `signers` and `publisher_signers` against a
    driver and reports *these* as a comparison it could not make.

    The 20 rules narrowed to a publisher alone are not here: both of their conditions can
    be answered, so they are compared (`publisher_signers`) and naming them as a gap would
    claim one that is closed. Where a record brings no publisher to answer them with, that
    is a gap in the record and not in the policy, and the matcher reports it as `complete`
    false - which is the distinction `uncompared` rests on.

    Several rules may share one root, so this is which roots, not how many rules; the
    policy's own `counts` carries the number of rules, narrowed and not.
    """
    return frozenset(rule.value for rule in policy.rules
                     if rule.kind == "signer" and rule.narrowed and not _answerable(rule))


def narrowed_filenames(policy: Policy) -> frozenset[str]:
    """The denied file names whose rule reaches only part of the range of file versions.

    `MinimumFileVersion` and `MaximumFileVersion` on a `<Deny FileName=...>` are what Code
    Integrity holds against the file's **own** version resource, and 3 of the 11 file-name
    rules of the published blocklist carry such a range: `klmd.sys` up to 2.13.0.10,
    `kprocesshacker.sys` up to 3.1.65535.65535, `amp.sys` up to 5.4.11.1. A record carries
    neither a file version nor an original file name - and one of the live values,
    `FileName="安全专用"`, is no name a file on disk has, which is what these values are:
    version-resource attributes, not the base name of a path. So such a rule is a rule
    nothing here can be held against, like a narrowed signer rule, and this is where it is
    named instead of guessed at. Which bound is which end of the range is
    `_version_range`'s: a rule carrying one of the two is not the half-open range it looks
    like.

    The same shape as `narrowed_signers`: which names, not how many rules.
    """
    return frozenset(rule.value for rule in policy.rules
                     if rule.kind == "filename" and rule.narrowed)


def unenforced_rules(policy: Policy) -> tuple[DenyRule, ...]:
    """The deny rules no signing scenario of the driver carries, in the order read.

    Code Integrity applies a file rule only where a signing scenario references it by id
    (`<FileRuleRef RuleID="...">`), and only the driver scenario's references say anything
    about a driver load. 50 of the 1713 `<Deny>` rules of the published blocklist
    (10.0.29545.0) are referenced from nowhere at all - every `ID_DENY_IOBITUNLOCKER_*`,
    the Cuba-ransomware driver - and a file one of them names **loads**. They are read and
    counted, because the policy carries them, and they are kept out of `digests` and
    `filenames`, because a verdict of `blocked` on one of them would be a false one.

    The same statement for a signer: a `<Signer>` only the user-mode scenario's
    `<DeniedSigner>` names is denied by the policy and does not stop a driver, so it is
    here and not in `signers` (`_signer_rules`).

    The rules themselves and not their values: the kinds differ, and what a reader needs
    in order to look one up in the policy is its id. A policy that carries no
    `<FileRuleRef>` at all - a hand-written one, a fragment - says nothing about
    enforcement, and then every rule counts as enforced rather than as refuted; so does a
    policy with no `<SigningScenario>` for its denied signers to sit in.
    """
    return tuple(rule for rule in policy.rules if not rule.enforced)


def _local(tag: str) -> str:
    """A tag without its namespace: `{urn:...}Deny` and `Deny` are both `Deny`."""
    return tag.rpartition("}")[2]


def _elements(parent, name: str) -> list:
    """Every element at or under `parent` whose local tag name is `name`."""
    return [element for element in parent.iter() if _local(element.tag) == name]


def _attribute(element, name: str) -> str:
    return (element.get(name) or "").strip()


def _hex(value) -> str | None:
    """`value` as lower-case hex of whole bytes, or None when it is not that."""
    text = (value or "").strip().lower()
    return text if _HEX_RE.fullmatch(text) else None


def _version(root) -> str | None:
    for element in _elements(root, "VersionEx"):
        version = (element.text or "").strip()
        if version:
            return version
    return None


def _file_rules(root) -> list[DenyRule]:
    """A rule per `<Deny>`: for its hash, for its file name, or one of each.

    `<Allow>` is not read, in `<FileRules>` or anywhere else. A signing scenario
    references file rules by id (`<FileRuleRef RuleID="...">`), and an `<Allow>`
    listed there among the deny rules of the driver scenario is still a rule that
    allows.

    Two things a rule carries about itself, because Code Integrity would not apply it to a
    driver without them (`comparable`): whether a signing scenario of the driver
    references it (`enforced`), and for a file-name rule whether it reaches every version
    of the file (`narrowed` where it does not).
    """
    referenced = _referenced(root)
    out = []
    for element in _elements(root, "Deny"):
        rule_id = _attribute(element, "ID")
        friendly_name = _attribute(element, "FriendlyName") or None
        enforced = referenced is None or rule_id in referenced
        digest = _hex(element.get("Hash"))
        if digest:
            out.append(DenyRule(kind="hash", value=digest, rule_id=rule_id,
                                algorithm=_ALGORITHMS.get(len(digest) // 2),
                                friendly_name=friendly_name, enforced=enforced))
        name = _attribute(element, "FileName").lower()
        if name:
            out.append(DenyRule(kind="filename", value=name, rule_id=rule_id,
                                friendly_name=friendly_name, narrowed=_version_scoped(element),
                                enforced=enforced))
    return out


def _referenced(root) -> set[str] | None:
    """The `RuleID`s the driver signing scenarios reference, None where nothing does.

    None is "this policy says nothing about enforcement" - a hand-written policy or a
    fragment with no `<FileRuleRef>` anywhere - and then a rule counts as enforced: the
    absence of a reference refutes nothing. Where there are references, a rule outside
    them is one Code Integrity would not apply (`unenforced_rules`).
    """
    if not _elements(root, "FileRuleRef"):
        return None
    out = set()
    for scenario in _driver_scenarios(root):
        out |= {_attribute(reference, "RuleID")
                for reference in _elements(scenario, "FileRuleRef")}
    out.discard("")
    return out


def _driver_scenarios(root) -> list:
    """The signing scenarios whose rules apply to a driver load.

    Kernel mode (`Value="131"`), and a scenario that does not say which it is - a
    hand-written policy writes `<SigningScenario>` bare, and "it did not say" must not read
    as "user mode" and drop its rules. A scenario that *does* say user mode (12) is left
    out: a rule of it says nothing about a driver.
    """
    return [scenario for scenario in _elements(root, "SigningScenario")
            if _attribute(scenario, "Value") in ("", DRIVER_SCENARIO)]


def _version_scoped(element) -> bool:
    """Whether a `<Deny>` reaches only some file versions rather than every one.

    Code Integrity holds the rule's version range against the file's **own** version
    resource, which a record does not carry - so a rule that denies part of the range is a
    rule nothing here can be held against, and one that denies all of it is a rule about
    the file.
    """
    return _version_range(element) != (_VERSION_FLOOR, _VERSION_CEILING)


def _version_range(element) -> tuple[tuple[int, ...], tuple[int, ...]] | None:
    """The versions a `<Deny>` denies, lowest and highest, or None where a bound is no
    version at all.

    Which attribute is which end of the range depends on which of them the rule carries,
    and reading a lone `MinimumFileVersion` as the low end is the error this function
    exists in order not to make. Microsoft documents the three shapes (*Understand App
    Control for Business policy rules and file rules*, the note under the file rule
    levels):

      * both bounds - a deny rule blocks a version **greater than or equal** to
        `MinimumFileVersion` and **less than or equal** to `MaximumFileVersion`.
      * `MinimumFileVersion` alone - "For Deny rules, file with version **less than or
        equal** to the specified version are blocked", so the minimum is the range's
        **upper** end. `MinimumFileVersion="65535.65535.65535.65535"` alone therefore
        denies **every** version (37 of the 661 `<Deny>` rules of Microsoft's recommended
        user-mode block rules, as the Surface reference policy carries them, are written
        exactly that way), while `MinimumFileVersion="0.0.0.0"` alone denies nothing but
        0.0.0.0 and is a rule that stops no file.
      * `MaximumFileVersion` alone - "file with version **greater than or equal** to the
        specified version are blocked", so the maximum is the range's **lower** end.

    Neither attribute at all is every version. A bound that is there and is no version
    returns None, which counts as a scope: "this may not apply" is the only honest reading
    of a bound nobody could read.
    """
    minimum = _attribute(element, "MinimumFileVersion")
    maximum = _attribute(element, "MaximumFileVersion")
    low = _file_version(minimum) if minimum else _VERSION_FLOOR
    high = _file_version(maximum) if maximum else _VERSION_CEILING
    if low is None or high is None:
        return None
    if minimum and not maximum:
        return (_VERSION_FLOOR, low)         # a lone minimum is the range's upper end
    if maximum and not minimum:
        return (high, _VERSION_CEILING)      # a lone maximum is its lower end
    return (low, high)


def _file_version(text: str) -> tuple[int, ...] | None:
    """A file version as four numbers, None where the value is no version at all."""
    parts = text.split(".")
    if len(parts) > 4 or not all(part.isdigit() for part in parts):
        return None
    return tuple(int(part) for part in parts) + (0,) * (4 - len(parts))


def _signer_rules(root) -> list[DenyRule]:
    """A rule per certificate root of every `<Signer>` a `<DeniedSigner>` names.

    Only a root of type TBS becomes a rule: a `Wellknown` root is an index into
    the roots Windows ships, which is no hash and nothing a certificate can be
    compared with.

    Only the **driver** scenario's `<DeniedSigner>`s are compared (`_driver_scenarios`): a
    signer the user-mode scenario denies does not stop a driver from loading, and a rule of
    it would be a `blocked` about a file that loads. It is carried all the same, with
    `enforced=False` - the policy does deny that signer, and dropping the rule made `note`
    say "this policy denies nothing" about a policy that denies something. So `signers`
    leaves it out, `counts` keeps it and `unenforced_rules` names it, which is what the
    file-rule half does with a rule of that scenario. All 217 signer rules of the published
    blocklist sit in the driver scenario, so this is latent there and not a change of its
    answer. A policy with no `<SigningScenario>` at all is read as it was before: a
    `<DeniedSigner>` is then not in any scenario, and dropping it would lose the rule
    rather than scope it.

    A rule carries whether it is `narrowed` - whether the `<Signer>` holds anything that
    cuts it down from "this root" to "these files under this root" (`_NARROWINGS`) - and,
    where there is one, the publisher it is cut down to. It is read and not dropped: the
    policy does deny something, and a verdict has to be able to say that the rule was
    there and could not be compared, or to compare both halves of it where it can
    (`comparable_publisher`).
    """
    scenarios = _elements(root, "SigningScenario")
    denied = _denied_signers(scenarios or [root])
    for_drivers = _denied_signers(_driver_scenarios(root)) if scenarios else denied
    out = []
    for signer in _elements(root, "Signer"):
        signer_id = _attribute(signer, "ID")
        if signer_id not in denied:
            continue
        narrowings = tuple(name for name in _NARROWINGS if _elements(signer, name))
        publisher = _publisher(signer)
        for cert_root in _elements(signer, "CertRoot"):
            if _attribute(cert_root, "Type").lower() != "tbs":
                continue
            tbs = _hex(cert_root.get("Value"))
            if tbs:
                out.append(DenyRule(kind="signer", value=tbs, rule_id=signer_id,
                                    friendly_name=_signer_name(signer),
                                    narrowed=bool(narrowings),
                                    enforced=signer_id in for_drivers,
                                    publisher=publisher, narrowings=narrowings))
    return out


def _publisher(signer) -> str | None:
    """The one publisher a signer rule narrows its root to, None where there is no one of
    them: no `<CertPublisher>`, an empty value, or two of them.

    All 164 publisher rules of the published blocklist carry exactly one, and the policy
    schema allows no more - but a policy is a download, and a merged or hand-written one
    may carry two. Answering such a rule by the first of them would read "this publisher's
    file is not denied" about a file the second one signed, so it is no rule this can
    answer and `narrowed_signers` keeps naming it as the gap it is.
    """
    values = [value for value in (_attribute(element, "Value")
                                  for element in _elements(signer, "CertPublisher")) if value]
    return values[0] if len(values) == 1 else None


def _denied_signers(sources) -> set[str]:
    """The `SignerId`s the `<DeniedSigner>`s under `sources` name."""
    out = {_attribute(reference, "SignerId")
           for source in sources for reference in _elements(source, "DeniedSigner")}
    out.discard("")
    return out


def _signer_name(signer) -> str | None:
    """What to call a denied signer: its `<CertPublisher>`, which names the vendor
    whose driver is denied, and the `<Signer>` name, which is its CA's, only where
    there is no publisher."""
    for publisher in _elements(signer, "CertPublisher"):
        value = _attribute(publisher, "Value")
        if value:
            return value
    return _attribute(signer, "Name") or None
