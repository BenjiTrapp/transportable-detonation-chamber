"""The LOLDrivers catalog, and what a policy's deny rules say about a driver.

The DRIVERS tab asks two things about a `.sys`: is this a known-vulnerable
driver, and is it blocked on this machine? `driver_policy` reads the deny rules;
this module holds the other half - the published LOLDrivers catalog
(`https://www.loldrivers.io/api/drivers.json`) read into entries that can be
looked up by hash - and puts the two together into one tri-state verdict. It
computes no digest and opens no file: a driver's digests are what the caller
hands over, so this module runs anywhere (an Authenticode hash is not a thing
macOS has) and the caller decides how much of it there is.

What the reading has to get right:

  * An entry is what can be looked up. An entry whose `KnownVulnerableSamples`
    carry no hash of a usable length - the key absent, an empty string, a word
    where a digest belongs - is a row that can never match anything, and one
    without an `Id` can be neither addressed nor linked. Both are counted in
    `skipped` and left out, never guessed at: the catalog is a published file
    that gains fields and loses them, and a load that died on one entry would
    take the whole tab with it.
  * A broken catalog is a `CatalogError`. The input is a download, so a
    truncated file or the error document a feed answered with raises
    `CatalogError` with the reason - and never reads as a catalog of nothing,
    which would leave every driver `unknown` and look like an answer.
  * The strongest digest decides. A file is matched by SHA-256, then SHA-1, then
    MD5, each against the entries that carry one; the weaker two are in the
    catalog because some entries have nothing else, and the order makes sure a
    collision in them cannot outvote a SHA-256.
  * `unknown` is not clean, and `allowed` is not "not blocked". The states are
    the design's: `blocked` - a deny rule applies, with its kind and id as the
    evidence, and the rule is one Code Integrity would apply; `allowed` - the
    catalog knows this driver and no rule applies, which is the BYOVD case;
    `unknown` - there is no deny rule to check against (no policy, or one that
    denies nothing), no comparison could be made against the rules there are, or
    the catalog does not know the file. A
    verdict rests on a comparison and not on a rule: a policy that denies
    nothing, one whose rules can be compared with nothing, and a caller that
    brought nothing any rule could be held against all say the same thing, which
    is nothing (Review Focus 1, Ruling 10). The inverse reading would declare
    every machine a BYOVD paradise.
  * What was compared belongs to the answer. A hash rule in a policy is 20 or 32
    bytes and says nothing else (`driver_policy`): the value may be the digest of
    the file's bytes or the Authenticode digest of the image, and the policy does
    not say which. So `digests` is a mapping of everything the caller could
    compute, each kind is held against the rules, `basis` names what the answer
    rests on - the comparison that matched, or every comparison that was made
    where none did - and `complete` is False as soon as a rule kind the policy
    carries had no value to be compared with (Ruling 5). An `allowed` with
    `complete` False means "no rule matched among what could be compared", and
    whoever shows it has to say so.
  * `complete` is about this file, `uncompared` is about the policy (Ruling 21,
    as corrected). A digest that could not be computed is a gap in *this* record
    and makes `complete` False; a rule the policy carries that **no** record could
    ever answer - a signer rule narrowed below its root, a file-name rule scoped
    to a version window, a rule no signing scenario enforces - is a gap in the
    policy and is named in `uncompared`. Putting the second kind into `complete`
    (as the first cut of the narrowed-signer fix did) made it False on every row
    of the live list, which took the field's one meaning away: a file that was
    fully compared could no longer be told from one whose Authenticode digest
    failed. Both are shown, and neither is read as the other.

Three limits of the matching:

  * A page-hash rule can never hit. The third thing a policy hash may be is the
    hash of the image's first page; nothing here computes one, and no rule says
    it is one, so such a rule is compared against like any other and silently
    matches nothing. Neither `complete` nor `uncompared` can express that - the
    policy does not mark such a rule, so nothing here can count them.
  * A signer matches only where a rule denies a root outright. `driver_policy`
    reads whether a rule narrows its root to a publisher, to file attributes, to
    an OEM id or to an EKU; a record carries none of those, so such a rule is a
    rule nothing here can be held against. It matches nothing and is named in
    `uncompared` as `signer_narrowed`. 198 of the 217 signer rules of the
    published list are narrowed, so most of the signer coverage is this gap and
    not a match (the round-1 ruling on task 10).
    What *is* compared is `tbs`: every TBS hash the caller could compute over the
    file's certificate chain, because a rule may name the top of it or the leaf
    and does not say which it did. The catalog's own `Authentihash` per sample is
    not read: an entry is looked up by the file's digests, and the Authenticode
    ones exist for the policy, whose rules are the ambiguous side.
  * A file-name rule is held against the base name of the path, and Code
    Integrity holds one against the file's **own** `FileName` attribute out of its
    version resource. The two agree for a file nobody renamed and differ for one
    somebody did, in both directions - so a rule scoped to a version window,
    which is what makes the attribute reading visible, is not compared at all and
    is named in `uncompared` as `filename_narrowed` (`driver_policy`). The
    unscoped ones are compared by the base name, which is the only name a record
    has.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

import driver_policy

SOURCE = "loldrivers"
_LINK = "https://www.loldrivers.io/drivers/{id}/"
_HEX_RE = re.compile(r"(?:[0-9a-f]{2})+")
# What a hash rule of each length is held against, the strongest first. Both keys per
# algorithm, because a policy does not say which digest its value is; no md5, because a
# policy's hash rules are 20 or 32 bytes long and never 16, so the MD5 an entry is
# matched by has no rule here it could be compared with.
_HASH_COMPARISONS = (("sha256", ("sha256", "authenticode_sha256")),
                     ("sha1", ("sha1", "authenticode_sha1")))


class CatalogError(Exception):
    """The catalog as a whole is unusable (not JSON, or not a list of entries)."""


@dataclass(frozen=True)
class CatalogEntry:
    id: str
    name: str                      # the file name of the known sample, lower case
    tags: tuple[str, ...]
    category: str | None
    link: str
    commands: str | None
    sha256: frozenset[str]
    sha1: frozenset[str]
    md5: frozenset[str]
    publishers: frozenset[str]
    imports: tuple[str, ...]


@dataclass(frozen=True)
class Catalog:
    entries: tuple[CatalogEntry, ...]
    by_sha256: dict[str, CatalogEntry]
    by_sha1: dict[str, CatalogEntry]
    by_md5: dict[str, CatalogEntry]
    fetched_at: str | None
    skipped: int                   # entries without a usable sample
    source: str


def load_catalog(text: str, fetched_at: str | None = None) -> Catalog:
    """The LOLDrivers JSON read into entries, with a lookup per hash length.

    `fetched_at` is when the file was downloaded, which the catalog cannot know
    about itself; `skipped` counts the entries nothing could be looked up by.
    """
    try:
        document = json.loads(text)
    except ValueError as exc:
        raise CatalogError(f"not a readable catalog JSON: {exc}") from exc
    if not isinstance(document, list):
        raise CatalogError(f"the catalog is a {type(document).__name__}, not a list of entries")
    entries, skipped = [], 0
    for item in document:
        entry = _entry(item) if isinstance(item, dict) else None
        if entry is None:
            skipped += 1
            continue
        entries.append(entry)
    by_sha256: dict[str, CatalogEntry] = {}
    by_sha1: dict[str, CatalogEntry] = {}
    by_md5: dict[str, CatalogEntry] = {}
    for entry in entries:
        for index, values in ((by_sha256, entry.sha256), (by_sha1, entry.sha1), (by_md5, entry.md5)):
            for value in values:
                index.setdefault(value, entry)     # one hash under two entries stays with the first
    return Catalog(entries=tuple(entries), by_sha256=by_sha256, by_sha1=by_sha1, by_md5=by_md5,
                   fetched_at=fetched_at, skipped=skipped, source=SOURCE)


def match(catalog: Catalog, *, digests: Mapping[str, str]) -> CatalogEntry | None:
    """The entry a file's digests name, SHA-256 first, then SHA-1, then MD5.

    `digests` is the mapping of `blocklist_state`; only the three digests of the
    file itself are looked up, as those are what the catalog publishes.
    """
    for name, index in (("sha256", catalog.by_sha256), ("sha1", catalog.by_sha1),
                        ("md5", catalog.by_md5)):
        value = _digest(digests.get(name))
        if value and value in index:
            return index[value]
    return None


def blocklist_state(entry: CatalogEntry | None, policy: driver_policy.Policy | None, *,
                    digests: Mapping[str, str],
                    name: str, tbs: str | Iterable[str] | None) -> dict:
    """Whether the policy blocks this driver, and what the answer rests on.

    `{"state", "rule_kind", "rule_id", "policy_source", "basis", "complete",
    "uncompared"}`. Hash rules first (both digests of every length the policy carries
    rules for), then the signer by `tbs`, then the file name. `entry` decides between
    `allowed` and `unknown` where comparisons were made and none matched, never
    whether it is `blocked`; where none could be made at all the answer is
    `unknown`, as with no policy, so `basis` is never empty on an `allowed`.

    `complete` is about this file and `uncompared` about the policy: a value this record
    could not bring makes the answer incomplete, while a rule **no** record could answer
    is named in `uncompared` and leaves `complete` alone (Ruling 21, as corrected).

    `tbs` is one TBS hash or several: a signature carries a certificate chain and a
    signer rule may name any certificate of it, under any of the lengths a policy
    writes, so the caller hands over every hash it could compute and each is held
    against the rules. They are one comparison all the same - `signer_tbs` stands in
    the basis once, and a hit names the rule the value that matched belongs to.
    """
    if policy is None or not policy.rules:
        # Review Focus 1: no deny rule to find is "no statement", not "not blocked".
        # Nothing was compared here, so there is no basis and the answer is not complete.
        return _state("unknown", None, None, policy_source=None, basis=[], complete=False,
                      uncompared=[])
    uncompared = _uncompared(policy)
    hash_rules = driver_policy.digests(policy)
    # one entry per comparison: (rule kind, what is compared, the values, what they are
    # held against) - the values, because a signature carries a chain and a rule may name
    # any certificate of it
    comparisons = []
    for algorithm, keys in _HASH_COMPARISONS:
        denied = hash_rules.get(algorithm, frozenset())  # only the algorithms with rules are keys
        if denied:
            comparisons += [("hash", key, _values(digests.get(key)), denied) for key in keys]
    filename = _filename(name)     # not a digest, so not a value `_values` would keep
    for kind, what, given, denied in (
            ("signer", "signer_tbs", _values(tbs), driver_policy.signers(policy)),
            ("filename", "filename", (filename,) if filename else (),
             driver_policy.filenames(policy))):
        if denied:
            comparisons.append((kind, what, given, denied))

    basis: list[str] = []
    hit, complete = None, True
    for kind, what, given, denied in comparisons:
        if not given:
            complete = False       # a rule kind the policy carries that nothing was given for
            continue
        basis.append(what)
        if hit is None:
            matched = next((value for value in given if value in denied), None)
            if matched is not None:
                hit = (kind, what, matched)
    if not basis:
        # Ruling 10: a verdict rests on a comparison, not on a rule, so one condition
        # covers both ways of having none - a policy whose rules can be compared with
        # nothing (a hash of neither 20 nor 32 bytes is in none of the sets above, and
        # neither is a rule no signing scenario enforces) and a caller that brought
        # nothing any of its rules could be held against. The policy was read and does
        # carry rules, so it keeps its source; only no policy has none.
        return _state("unknown", None, None, policy_source=policy.source, basis=[],
                      complete=False, uncompared=uncompared)
    if hit is None:
        # `allowed` is "no rule matched", and that is a BYOVD finding only about a driver
        # the catalog knows; about a file it does not know, no rule matching says nothing
        return _state("allowed" if entry else "unknown", None, None,
                      policy_source=policy.source, basis=basis, complete=complete,
                      uncompared=uncompared)
    kind, what, given = hit
    return _state("blocked", kind, _rule_id(policy, kind, given),
                  policy_source=policy.source, basis=[what], complete=complete,
                  uncompared=uncompared)


def _state(state: str, rule_kind: str | None, rule_id: str | None, *,
           policy_source: str | None, basis: list[str], complete: bool,
           uncompared: list[str]) -> dict:
    return {"state": state, "rule_kind": rule_kind, "rule_id": rule_id,
            "policy_source": policy_source, "basis": basis, "complete": complete,
            "uncompared": uncompared}


def _uncompared(policy: driver_policy.Policy) -> list[str]:
    """The kinds of rule this policy carries that nothing of any record could answer.

    A statement about the policy and not about the file, so it is the same on every record
    of one run - which is exactly why it is not in `complete`. Three kinds, each named
    after what a caller would have had to bring:

      * `signer_narrowed` - a signer rule cut down from its root to one publisher's (or
        one product's, or one OEM's) files. A record carries no such attribute, and
        holding the root alone against a driver would read `blocked` for every other
        vendor under the same CA: 198 of the 217 signer rules of Microsoft's list are
        narrowed that way (the round-1 ruling on task 10).
      * `filename_narrowed` - a file-name rule scoped to a window of file versions, which
        Code Integrity holds against the file's own version resource. 3 of the 11
        file-name rules of the published list carry such a window.
      * `unenforced` - a deny rule the driver's own signing scenario does not carry: a
        file rule no signing scenario references, or a signer only the user-mode scenario
        denies. Code Integrity would not apply either to a driver load at all. 50 of the
        1713 `<Deny>` rules of the published list are referenced from nowhere, and all 217
        of its denied signers do sit in the driver scenario.

    In that order, loudest coverage gap first; `driver_policy` is what reads each of them.
    """
    out = []
    if driver_policy.narrowed_signers(policy):
        out.append("signer_narrowed")
    if driver_policy.narrowed_filenames(policy):
        out.append("filename_narrowed")
    if driver_policy.unenforced_rules(policy):
        out.append("unenforced")
    return out


def _rule_id(policy: driver_policy.Policy, kind: str, value: str) -> str | None:
    """The id of the rule a value matched: the sets of `digests`, `signers` and
    `filenames` carry values and no ids, and the evidence of a block is the rule.

    Only a rule that took part in the comparison (`driver_policy.comparable`): where one
    value stands under two rules - a root denied outright and narrowed under another
    vendor, a hash a scenario references and one it does not - the one that was left out
    of the comparison must not be cited as the evidence. The point of `rule_id` is that a
    `blocked` can be looked up in the policy and found to say what the verdict says.
    """
    for rule in policy.rules:
        if rule.kind == kind and rule.value == value and driver_policy.comparable(rule):
            return rule.rule_id
    return None


def _entry(item: dict) -> CatalogEntry | None:
    """One catalog entry, or None where nothing could look it up: an entry needs an
    `Id` to be addressed by and one sample hash to be found by."""
    samples = [sample for sample in _items(item.get("KnownVulnerableSamples"))
               if isinstance(sample, dict)]
    identifier = _text(item.get("Id"))
    sha256 = _sample_hashes(samples, "SHA256", 32)
    sha1 = _sample_hashes(samples, "SHA1", 20)
    md5 = _sample_hashes(samples, "MD5", 16)
    if not identifier or not (sha256 or sha1 or md5):
        return None
    tags = tuple(tag for tag in (_text(value) for value in _items(item.get("Tags"))) if tag)
    publishers = (_text(sample.get("Publisher")) for sample in samples)
    return CatalogEntry(id=identifier, name=_entry_name(samples, tags), tags=tags,
                        category=_text(item.get("Category")) or None,
                        link=_LINK.format(id=identifier),
                        commands=_commands(item.get("Commands")),
                        sha256=sha256, sha1=sha1, md5=md5,
                        publishers=frozenset(p for p in publishers if p),
                        imports=_imports(samples))


def _items(value) -> list:
    return value if isinstance(value, list) else []


def _text(value) -> str:
    return value.strip() if isinstance(value, str) else ""


def _digest(value) -> str | None:
    """`value` as lower-case hex of whole bytes, or None where it is not that.

    None is "nothing to compare", which is what makes an answer incomplete, so a
    value that is no digest must not pass as one."""
    text = _text(value).lower()
    return text if _HEX_RE.fullmatch(text) else None


def _filename(value) -> str | None:
    """A file name to compare, lower case as the rules are; None where there is none."""
    return _text(value).lower() or None


def _values(value) -> tuple[str, ...]:
    """The digests of `value`, which is one of them or several, each once and in order.

    A string is one value and not a sequence of characters, so a caller that hands over a
    single hash is read as it always was. A value that is no digest is left out, as it is
    singly: nothing that could not be compared may pass as something that was.
    """
    items = [value] if value is None or isinstance(value, str) else list(value)
    out: list[str] = []
    for item in items:
        digest = _digest(item)
        if digest and digest not in out:
            out.append(digest)
    return tuple(out)


def _sample_hashes(samples: list, key: str, size: int) -> frozenset[str]:
    """The hashes of `key` over an entry's samples, only those of the right length.

    The published catalog spells a hash it does not have as an empty string, and an
    older one as a word; a value of the wrong length is no digest of this kind and
    would file an entry where nothing can find it."""
    out = set()
    for sample in samples:
        digest = _digest(sample.get(key))
        if digest and len(digest) == size * 2:
            out.add(digest)
    return frozenset(out)


def _entry_name(samples: list, tags: tuple[str, ...]) -> str:
    """What to call an entry: the first sample that names a file, else the first tag,
    which in this catalog is the file name of the sample."""
    for value in [sample.get("Filename") for sample in samples] + list(tags):
        name = _filename(value)
        if name:
            return name
    return ""


def _commands(value) -> str | None:
    """The command line of an entry: `Commands` is an object in the published catalog
    (the command plus what it is for), a bare string in an older copy."""
    if isinstance(value, dict):
        value = value.get("Command")
    return _text(value) or None


def _imports(samples: list) -> tuple[str, ...]:
    """The imports of an entry's samples, lower case as every file name here is, each
    once and in the order the catalog lists them."""
    out = []
    for sample in samples:
        for value in _items(sample.get("Imports")):
            name = _filename(value)
            if name and name not in out:
                out.append(name)
    return tuple(out)
