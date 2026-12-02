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
  * A signer is compared by what the rule's own conditions are. A rule that denies
    a certificate root outright is compared by `tbs`: every TBS hash the caller
    could compute over the file's certificate chain, because a rule may name the
    top of it or the leaf and does not say which it did; that comparison stands in
    `basis` as `signer_tbs`. A rule that narrows its root to a publisher
    (`<CertPublisher>`) has two conditions and both are answered - the root by
    those same hashes, the publisher by the subject the signature reports - so it
    stands in the basis as `signer_publisher` and blocks only where the root
    matches **and** the publisher does. 20 of the 217 signer rules of the
    published list are that shape.
    A rule narrowed to file attributes, to an OEM id or to an EKU stays a rule
    nothing here can be held against: a record carries no such attribute, it
    matches nothing, and it is named in `uncompared` as `signer_narrowed` - as is
    a rule narrowed by a publisher *and* by file attributes, because answering one
    of two conditions is not answering the rule. 178 of the 217 live rules are in
    that set, so most of the signer coverage is still this gap and not a match
    (the round-1 ruling on task 10).
    What the publisher is compared as is `_publisher_name`'s: the common name of
    the subject, exactly as the rule spells it. Where a rule's publisher is known
    and the file's is not - an unsigned driver, a signature that could not be
    read, a batch that timed out - the rule is uncomparable for *that file*, which
    makes the answer incomplete and is never "the publisher differs". The root
    half is matched as `signer_tbs` matches it, against every certificate of the
    chain under every length a policy writes, which is wider than the one
    certificate Code Integrity holds a publisher rule's root against - the same
    breadth the root comparison has had, because a rule carries its value and not
    the level it was made at, and here the publisher narrows it. The catalog's own
    `Authentihash` per sample is not read: an entry is looked up by the file's
    digests, and the Authenticode ones exist for the policy, whose rules are the
    ambiguous side.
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
# What an attribute type of a subject's relative name looks like: `CN`, `O`, `SERIALNUMBER`,
# the `OID.1.2.840...` of a type Windows has no name for, and the bare form of that another
# tool writes. A key that is none of these - `Inc., O`, `/CN` - is how a subject this cannot
# read gives itself away (`_relative_names`).
_ATTRIBUTE_TYPE = re.compile(r"[A-Z][A-Z0-9]*|(?:OID\.)?[0-9]+(?:\.[0-9]+)+")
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
                    name: str, tbs: str | Iterable[str] | None,
                    publisher: str | None = None) -> dict:
    """Whether the policy blocks this driver, and what the answer rests on.

    `{"state", "rule_kind", "rule_id", "policy_source", "basis", "complete",
    "uncompared"}`. Hash rules first (both digests of every length the policy carries
    rules for), then the signer by `tbs`, then the signer rules a publisher narrows, then
    the file name. `entry` decides between `allowed` and `unknown` where comparisons were
    made and none matched, never whether it is `blocked`; where none could be made at all
    the answer is `unknown`, as with no policy, so `basis` is never empty on an `allowed`.

    `complete` is about this file and `uncompared` about the policy: a value this record
    could not bring makes the answer incomplete, while a rule **no** record could answer
    is named in `uncompared` and leaves `complete` alone (Ruling 21, as corrected).

    `tbs` is one TBS hash or several: a signature carries a certificate chain and a
    signer rule may name any certificate of it, under any of the lengths a policy
    writes, so the caller hands over every hash it could compute and each is held
    against the rules. They are one comparison all the same - `signer_tbs` stands in
    the basis once, and a hit names the rule the value that matched belongs to.

    `publisher` is the subject of the signature's leaf certificate as the caller read it
    off the file (`verify`'s own field), and what a `<CertPublisher>` is held against is
    the common name of it. It takes part in one comparison of its own, `signer_publisher`,
    over the rules that narrow a root to a publisher and to nothing else: those name both
    a root and a publisher, so a pair of the file's is what is compared, and a rule
    matches only where both halves do. None - an unsigned file, a signature nobody could
    ask about - is nothing to compare, as a missing digest is, and makes the answer
    incomplete rather than reading as a publisher that differs.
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
    roots = _values(tbs)
    publishers = driver_policy.publisher_signers(policy)
    for kind, what, given, denied in (
            ("signer", "signer_tbs", roots, driver_policy.signers(policy)),
            ("signer", "signer_publisher", _publishers(roots, publisher, publishers), publishers),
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

      * `signer_narrowed` - a signer rule cut down from its root to one product's (or
        one OEM's) files, by a `<FileAttribRef>`, a `<CertOemID>` or a `<CertEKU>`. A
        record carries no such attribute, and holding the root alone against a driver
        would read `blocked` for every other vendor under the same CA: 178 of the 217
        signer rules of Microsoft's list are narrowed that way (the round-1 ruling on task
        10), 144 of them by a `<CertPublisher>` as well - which is the one condition of
        such a rule that could be answered, while the other cannot. The 20 rules narrowed
        to a publisher and to nothing else are not here: both of their conditions are
        compared (`driver_policy.publisher_signers`), and a record that brought no
        publisher to answer them with reports that in `complete`, where a gap of the
        record belongs.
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


def _rule_id(policy: driver_policy.Policy, kind: str, value) -> str | None:
    """The id of the rule a value matched: the sets of `digests`, `signers`,
    `publisher_signers` and `filenames` carry values and no ids, and the evidence of a
    block is the rule.

    Only a rule that took part in the comparison (`driver_policy.comparable`,
    `comparable_publisher`): where one value stands under two rules - a root denied
    outright and narrowed under another vendor, a hash a scenario references and one it
    does not - the one that was left out of the comparison must not be cited as the
    evidence. The point of `rule_id` is that a `blocked` can be looked up in the policy
    and found to say what the verdict says.

    A `(root, publisher)` pair is what the publisher comparison matched, and then both
    halves have to be the rule's: one root may carry a rule for this publisher, one for
    another and one narrowed by file attributes besides, and only the first of them
    answered anything.
    """
    value, publisher = value if isinstance(value, tuple) else (value, None)
    for rule in policy.rules:
        if rule.kind != kind or rule.value != value:
            continue
        if publisher is None:
            if driver_policy.comparable(rule):
                return rule.rule_id
        elif rule.publisher == publisher and driver_policy.comparable_publisher(rule):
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


def _publishers(roots: tuple[str, ...], publisher,
                denied: frozenset[tuple[str, str]]) -> tuple[tuple[str, str], ...]:
    """The `(root, publisher)` pairs this file is held against the publisher rules by:
    its own publisher under every TBS hash it brought.

    Nothing where the comparison cannot be made, which is not the same as a comparison
    that matched nothing - the caller reports the first in `complete` and the second as
    `allowed`:

      * the file brings no publisher to compare, or none this could read a common name
        out of (`_publisher_name`), or no TBS hash at all. A rule names a root and a
        publisher, and answering one half of it is answering nothing.
      * the file's publisher differs from one a rule carries under the same root **only
        in case**. Whether Code Integrity folds case is not something the data settles:
        Microsoft's own list spells `LENOVO` and `Lenovo`, `SOKNO S.R.L.` and
        `Sokno S.R.L.` as rules of their own, and both spellings turn up as real leaf
        common names - so each is reached by its own rule and nothing here needs to fold
        anything. Of 2664 real rule/leaf pairs of the LOLDrivers corpus that share a root,
        453 are equal and not one differs only in case or in surrounding space, so this
        decides no live row either way. What it refuses is the one verdict the exact
        comparison could get wrong: an `allowed` over a spelling Code Integrity might
        match, and a `blocked` over one it might not.
    """
    name = _publisher_name(publisher)
    if not name or not roots:
        return ()
    spellings = {value for root, value in denied if root in roots}
    if name not in spellings and any(value.casefold() == name.casefold() for value in spellings):
        return ()
    return tuple((root, name) for root in roots)


def _publisher_name(value) -> str | None:
    """What a policy's `<CertPublisher>` is held against: the common name of the subject
    of the signature's leaf certificate. None where there is none to compare.

    `verify` reports the subject as the certificate spells it and Windows prints it -
    `Get-AuthenticodeSignature`'s `SignerCertificate.Subject`, which is `CertNameToStr`
    with `CERT_X500_NAME_STR` - and a `<CertPublisher>` is the common name of exactly
    that (Microsoft's own definition of the publisher rule level: the certificate above
    the leaf, plus the leaf's CN). So the comparison is the CN against the rule's value,
    and both sides are what their own source spells, stripped of surrounding space and
    normalised in no other way: of 2664 real rule/leaf pairs of the LOLDrivers corpus
    that share a certificate root, 453 are equal as they stand and not one is equal only
    after folding case or space.

    None rather than a guess in three cases, because a name read wrong is worse than a
    name not read - it is compared against a real rule and answers "the publisher
    differs", which is an `allowed` nothing verified:

      * the subject carries no `CN`. Code Integrity's publisher rule could not match such
        a certificate either, but saying so would rest on this reading of a subject being
        complete, and "I could not ask" is the answer that costs nothing.
      * the subject does not come apart into relative names cleanly (`_relative_names`
        leaves a key no attribute type looks like). `CN=Acme, Inc., O=Acme` is not a
        subject Windows writes - it quotes a value that carries a comma - but read as it
        stands it yields `Acme`, a different vendor's name, which would have blocked a
        file of theirs and let this one through. An unquoted plus is the same error, and
        a relative name that really carries two attributes - which Windows does write
        with a plus - is read as the two it is.
      * the subject names two different publishers, which is the pair of the policy side
        refusing a `<Signer>` that carries two `<CertPublisher>`s: neither can be
        answered for the other.
    """
    names = [name for key, name in _relative_names(_text(value)) if key == "CN" and name]
    return names[0] if len(set(names)) == 1 else None


def _relative_names(subject: str) -> list[tuple[str, str]]:
    """`(key, value)` of the relative names of an X.500 subject string, in the order it
    spells them, the keys upper case and every value unquoted. Nothing at all for a
    string that is no such subject.

    The format is the one Windows writes and .NET hands on: the relative names separated
    by `, ` (the most specific first), the attributes of one of them by `+`, and a value
    **in double quotation marks** where it carries a comma, a plus, an equal sign, a
    quotation mark or leading or trailing space, with an inner quotation mark written
    twice (`CertNameToStr`, `CERT_X500_NAME_STR`). 41 of the 164 publishers of the
    published blocklist carry a comma - `CAPCOM Co.,Ltd.` and
    `Open Source Developer, Benjamin Delpy` among the 20 rules this can answer at all -
    so a subject split on commas would cut exactly those names in half and compare
    `CN="CAPCOM Co.` against nothing.

    Two things follow from the producer quoting rather than escaping, and both are the
    quotation marks being taken at their word:

      * a backslash is a character of a name and never an escape. `CertNameToStr` quotes
        what would otherwise need escaping and writes no backslash of its own, so reading
        `\\,` as a comma would be reading a format this field is never written in - and it
        turned `CN=PC\\ Tools` into `PC Tools`, which is a live rule publisher and would
        have blocked a file Code Integrity loads. 0 of 2102 real leaf subjects of the
        LOLDrivers corpus carry a backslash, so nothing measurable rests on it either way.
      * a quoted value is returned as it stands, unstripped. Leading and trailing space is
        one of the things the quotation marks are there for, so `CN=" Acme "` is the name
        ` Acme ` and not `Acme`. Only an unquoted value is stripped, where the space is the
        subject's own layout - the one before the `+ ` of a multi-valued relative name -
        and no part of the name.

    A string this does not come out of cleanly yields nothing rather than its halves: an
    unquoted comma inside a value leaves the rest of the subject as one relative name
    whose key is `Inc., O`, a subject in another format altogether (OpenSSL's slashes)
    leaves one whose key is `/CN`. Neither is an attribute type (`_ATTRIBUTE_TYPE`), and a
    value read off either is a name the certificate does not carry. Text behind a value
    that was quoted is the same kind of nothing: what stands in the quotation marks is the
    value, so anything after them means this is not the format it is being read as.
    """
    out: list[tuple[str, str]] = []
    key, value, quoted, closed, at = "", [], False, False, 0
    while at < len(subject):
        char = subject[at]
        if quoted:
            if char != '"':
                value.append(char)
            elif subject[at + 1:at + 2] == '"':    # an inner quotation mark is written twice
                value.append('"')
                at += 1
            else:
                quoted, closed = False, True
        elif char in ",;+" and key:
            out.append((key, _rdn_value(value, closed)))
            key, value, closed = "", [], False
        elif closed and not char.isspace():
            return []              # text behind what was quoted: not the value, nor this format
        elif closed:
            pass                   # the space before a `+ ` separator is none of the value
        elif char == '"' and not "".join(value).strip():
            quoted, value = True, []               # a quotation mark opens a value, not a name
        elif char == "=" and not key:
            key, value = "".join(value).strip().upper(), []
        else:
            value.append(char)
        at += 1
    if key:
        out.append((key, _rdn_value(value, closed)))
    elif "".join(value).strip():
        return []              # text behind the last relative name: `CN=Acme, Ltd` is a
                               # name with an unquoted comma and not the name `Acme`
    return out if all(_ATTRIBUTE_TYPE.fullmatch(key) for key, _ in out) else []


def _rdn_value(value: list[str], quoted: bool) -> str:
    """The value of one relative name: as it stands where the producer put it in quotation
    marks, stripped where it did not. Stripping a quoted value would undo the one thing the
    quotation marks are written for."""
    return "".join(value) if quoted else "".join(value).strip()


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
