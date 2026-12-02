"""Microsoft's Code Integrity policy XML read into deny rules.

The BYOVD question of the DRIVERS tab is "which known-vulnerable driver is not
blocked here?", and the first half of the answer is what the machine's policy
denies. Microsoft publishes that as a Code Integrity policy (the recommended
driver block rules, an `SiPolicy` XML): file rules that deny a hash or a file
name, and signers a signing scenario denies. This module reads that file and
nothing else; matching a driver against the rules is `driver_catalog`'s.

What the reading has to get right:

  * Only what denies. A policy carries allow rules in the same `<FileRules>`
    (the `FileName="*"` of a base policy, and the same hash spelled once more as
    an `<Allow>`) and signers it allows beside the ones it denies. A reader that
    took every hash it saw would report a driver as blocked on the strength of a
    rule that allows it. So `<Deny>` elements become rules, and a `<Signer>`
    only where a `<DeniedSigner>` names it.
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
    `<CertOemID>` or a `<CertEKU>` narrow in the same way. A rule carries the TBS
    hash alone, and nothing a record holds can answer a narrowing, so a narrowed
    rule is not a root a driver may be held against: `signers` names only the
    roots denied outright and `narrowed_signers` the rest. 198 of the 217 signer
    rules of the published blocklist are narrowed, so this is the common case and
    not a corner of it - matching them by their root would have read `blocked`
    for every other vendor under the same CA (the round-1 ruling on task 10).
  * A `<Deny>` counts wherever it stands. Code Integrity enforces a file rule
    only where a signing scenario references it, and a version-scoped rule only
    up to its `MinimumFileVersion`; neither is checked here. The published
    blocklist references all of its file rules from the driver scenario and
    scopes them to every version. A rule keyed on `InternalName` or
    `ProductName` instead of `FileName` is not read.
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
    narrowed: bool = False         # a signer rule narrowed below its root (see _NARROWINGS)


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


def digests(policy: Policy) -> dict[str, frozenset[str]]:
    """The hash rules under `sha1` and `sha256`, the names their lengths give.

    A value of no digest's length has no algorithm and is in neither set: nothing
    could look it up, and guessing a length would be a comparison the policy does
    not support."""
    out: dict[str, set[str]] = {}
    for rule in policy.rules:
        if rule.kind == "hash" and rule.algorithm:
            out.setdefault(rule.algorithm, set()).add(rule.value)
    return {algorithm: frozenset(values) for algorithm, values in out.items()}


def filenames(policy: Policy) -> frozenset[str]:
    """The denied file names, lower case."""
    return frozenset(rule.value for rule in policy.rules if rule.kind == "filename")


def signers(policy: Policy) -> frozenset[str]:
    """The TBS hashes of the signers a rule denies outright, lower case.

    Only those: a rule that narrows its root to a publisher, to file attributes, to an OEM
    id or to an EKU denies *those* files under the root, and a driver held against the
    root alone would read as blocked whoever signed it. `narrowed_signers` names the roots
    left out, so that whoever compares can say the rule was compared with nothing instead
    of answering for it.
    """
    return frozenset(rule.value for rule in policy.rules
                     if rule.kind == "signer" and not rule.narrowed)


def narrowed_signers(policy: Policy) -> frozenset[str]:
    """The TBS hashes of the denied signers whose rule narrows them below the root.

    Which is most of them: of the 217 signer rules of the published blocklist
    (`DriverPolicy_Enforced.xml`, 10.0.29545.0) 198 carry a narrowing - 187 a
    `<CertPublisher>` or a `<FileAttribRef>`, 11 more an OEM id alone - and 56 of its 75
    distinct roots appear in narrowed rules only, among them
    "Microsoft Windows Third Party Component CA 2014", the CA an attested third-party
    driver chains to. A record carries no publisher attribute, no file-attribute set and
    no OEM id to answer such a rule with, so these are the roots of the rules nothing here
    can compare: a caller holds `signers` against a driver and reports *these* as a
    comparison it could not make.

    Several rules may share one root, so this is which roots, not how many rules; the
    policy's own `counts` carries the number of rules, narrowed and not.
    """
    return frozenset(rule.value for rule in policy.rules
                     if rule.kind == "signer" and rule.narrowed)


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
    """
    out = []
    for element in _elements(root, "Deny"):
        rule_id = _attribute(element, "ID")
        friendly_name = _attribute(element, "FriendlyName") or None
        digest = _hex(element.get("Hash"))
        if digest:
            out.append(DenyRule(kind="hash", value=digest, rule_id=rule_id,
                                algorithm=_ALGORITHMS.get(len(digest) // 2),
                                friendly_name=friendly_name))
        name = _attribute(element, "FileName").lower()
        if name:
            out.append(DenyRule(kind="filename", value=name, rule_id=rule_id,
                                friendly_name=friendly_name))
    return out


def _signer_rules(root) -> list[DenyRule]:
    """A rule per certificate root of every `<Signer>` a `<DeniedSigner>` names.

    Only a root of type TBS becomes a rule: a `Wellknown` root is an index into
    the roots Windows ships, which is no hash and nothing a certificate can be
    compared with.

    A rule carries whether it is `narrowed` - whether the `<Signer>` holds anything that
    cuts it down from "this root" to "these files under this root" (`_NARROWINGS`). It is
    read and not dropped: the policy does deny something, and a verdict has to be able to
    say that the rule was there and could not be compared.
    """
    denied = {_attribute(reference, "SignerId") for reference in _elements(root, "DeniedSigner")}
    denied.discard("")
    out = []
    for signer in _elements(root, "Signer"):
        signer_id = _attribute(signer, "ID")
        if signer_id not in denied:
            continue
        narrowed = any(_elements(signer, name) for name in _NARROWINGS)
        for cert_root in _elements(signer, "CertRoot"):
            if _attribute(cert_root, "Type").lower() != "tbs":
                continue
            tbs = _hex(cert_root.get("Value"))
            if tbs:
                out.append(DenyRule(kind="signer", value=tbs, rule_id=signer_id,
                                    friendly_name=_signer_name(signer), narrowed=narrowed))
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
