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

  * `Hash` in a policy is the Authenticode hash of the image, or the hash of its
    first page, not the hash of the file's bytes, and the rule says only how long
    the value is: 20 bytes read as `sha1`, 32 as `sha256`, and only a
    `FriendlyName` that says "Authenticode" is taken at its word for more. A rule
    compared with a file's own SHA-256 can therefore miss a driver the policy
    does block; it cannot invent a block that is not there.
  * A denied signer is denied by the TBS hash of its certificate root, which a
    `<CertPublisher>` may narrow to one publisher. A rule carries the TBS hash
    alone, so matching by it is wider than the policy.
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
_EMPTY_NOTE = "this policy denies nothing: it carries no deny rule and no denied signer"


class PolicyError(Exception):
    """The policy as a whole is unusable (not XML, or not a policy)."""


@dataclass(frozen=True)
class DenyRule:
    kind: str            # "hash" | "filename" | "signer"
    value: str           # hex digest, file name, or TBS hash, all lower case
    rule_id: str
    algorithm: str | None = None   # "sha1" | "sha256" | "authenticode_sha1" | "authenticode_sha256"
    friendly_name: str | None = None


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
    """The hash rules by algorithm. A value of no digest's length has no algorithm
    and is in none of the sets: nothing can look it up, and guessing a length
    would be a comparison the policy does not support."""
    out: dict[str, set[str]] = {}
    for rule in policy.rules:
        if rule.kind == "hash" and rule.algorithm:
            out.setdefault(rule.algorithm, set()).add(rule.value)
    return {algorithm: frozenset(values) for algorithm, values in out.items()}


def filenames(policy: Policy) -> frozenset[str]:
    """The denied file names, lower case."""
    return frozenset(rule.value for rule in policy.rules if rule.kind == "filename")


def signers(policy: Policy) -> frozenset[str]:
    """The TBS hashes of the denied signers, lower case."""
    return frozenset(rule.value for rule in policy.rules if rule.kind == "signer")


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
                                algorithm=_algorithm(digest, friendly_name),
                                friendly_name=friendly_name))
        name = _attribute(element, "FileName").lower()
        if name:
            out.append(DenyRule(kind="filename", value=name, rule_id=rule_id,
                                friendly_name=friendly_name))
    return out


def _algorithm(digest: str, friendly_name: str | None) -> str | None:
    base = _ALGORITHMS.get(len(digest) // 2)
    if base and "authenticode" in (friendly_name or "").lower():
        return "authenticode_" + base
    return base


def _signer_rules(root) -> list[DenyRule]:
    """A rule per certificate root of every `<Signer>` a `<DeniedSigner>` names.

    Only a root of type TBS becomes a rule: a `Wellknown` root is an index into
    the roots Windows ships, which is no hash and nothing a certificate can be
    compared with.
    """
    denied = {_attribute(reference, "SignerId") for reference in _elements(root, "DeniedSigner")}
    denied.discard("")
    out = []
    for signer in _elements(root, "Signer"):
        signer_id = _attribute(signer, "ID")
        if signer_id not in denied:
            continue
        for cert_root in _elements(signer, "CertRoot"):
            if _attribute(cert_root, "Type").lower() != "tbs":
                continue
            tbs = _hex(cert_root.get("Value"))
            if tbs:
                out.append(DenyRule(kind="signer", value=tbs, rule_id=signer_id,
                                    friendly_name=_signer_name(signer)))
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
