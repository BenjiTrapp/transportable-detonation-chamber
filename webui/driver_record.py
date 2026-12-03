"""The driver record: one row per file, identified by its SHA-256, out of all three parts.

`driver_inventory` finds the files, `driver_catalog` says what a file is and whether
a rule blocks it, and `driver_policy` holds the rules. This module is what joins
them into the record the DRIVERS tab shows, the store writes and the search reads -
and it is the only place that opens a driver and computes a digest.

Two things are injected, and neither for the sake of testing alone:

  * `read`, because the inventory hands over rows and not bytes: a `Found` is a row
    about a file, not a copy of it, and holding ~400 driver files in memory to carry
    their bytes here would be the wrong trade (Ruling 13).
  * `verify`, because the Authenticode check lives in `app.py`
    (`_authenticode_verify`, `_driver_verifier`) and runs PowerShell on the box -
    and because the TBS hashes of the signature's certificates are computed there
    too, over the image's own bytes. This module must import and run on a machine
    that has neither Flask nor Windows, so the signer arrives as an answer, not as
    a call.

What the record has to get right:

  * A file is its bytes. Two paths with the same SHA-256 are one record with two
    `paths` and the union of their `sources` - the same driver in System32, as a
    loaded module and dropped by a sample is one file, and three rows would be three
    answers to one question. A file whose bytes could not be read has no SHA-256 and
    is still a record: `sha256` is None, `state` says why, and nothing is dropped
    silently. Two of those are two records, because a missing digest is not an
    identity two files share.
  * The digests are the image's, not only the file's. A hash rule in a CI policy is
    an Authenticode or a page hash and the policy does not say which
    (`driver_policy`), so every digest a rule could be held against is computed here
    and the matcher is given all of them (Ruling 5). Where one cannot be computed -
    not a PE, truncated, an optional header that does not reach its own checksum -
    its key is absent and the matcher reports `complete` False. None is ever faked: a
    digest over the wrong bytes compares against a real deny rule and answers
    `allowed`.
  * A name is a name. A policy's `FileName` rule carries a bare file name, while a
    driver's path is `C:\\Windows\\System32\\drivers\\foo.sys` or a service's
    `\\SystemRoot\\System32\\drivers\\foo.sys`, so the base name is what the rules
    are held against - a path would miss every file-name rule and read `allowed`.
  * The signer is a chain, not a certificate. A signer rule denies a TBS hash and does
    not say which certificate of the chain it was made over, so the verifier's answer
    carries every one it computed (`tbs_candidates`) and all of them go to the matcher,
    while `tbs` - the topmost certificate the signature carries, which is what a rule's
    `CertRoot` usually names - is the one the record shows. One value is kept as one
    value: an answer with no candidates is still compared by its `tbs`. The signature's
    `publisher` goes to the matcher beside them, because a signer rule may narrow its
    root to one publisher and then the root alone answers nothing: 20 of the 217 signer
    rules of Microsoft's list are that shape, and which part of the subject such a rule is
    held against is `driver_catalog`'s to decide, not this module's.
  * The verdict stays the matcher's. `blocklist` is the dict `blocklist_state`
    returned, whole: the tri-state, what the answer rests on, whether it is complete
    for *this file* and which kinds of rule the *policy* carries that nothing could be
    held against (`uncompared`). `unknown` has three causes - no deny rule to check
    against, nothing comparable, a file the catalog does not know - and collapsing
    them, here or in a log line, would make "nothing is known" read as "nothing is
    wrong".
  * The strongest source names the record, and none is lost. `dropped` >
    `uploaded` > `loaded` > `disk`, as `driver_inventory` orders them (Ruling 11):
    `sources` keeps all of them, so the precedence only decides which one the record
    is shown under, and that a sample brought the driver is recorded in no other
    field while `loaded` has one of its own.
  * Every record carries the posture it was built under. A BYOVD verdict is about
    one machine in one state; the same driver on a box with the blocklist off and on
    a hardened one are two findings, and a record that lost its posture could not
    tell them apart afterwards.

Three limits of this model:

  * A page hash is never computed, so a rule that carries one matches nothing and no
    field says so: nothing in a policy distinguishes a page-hash rule from any other
    (Ruling 8), so neither `complete` nor `uncompared` can express it.
  * The Authenticode digest is taken over the whole file with the three excluded
    stretches cut out, which is what `signify` computes and what Windows answers for
    every image a linker wrote. The spec gets there by hashing the headers and then
    the sections in file-offset order, so for an image whose sections are not
    contiguous or not in that order - which no signing tool produces and no loader
    accepts - the digest here can differ from the one Windows would compute.
  * `flags` are what the import pass read, and nothing more. `driver_static.import_pass`
    reads the import table and the strings of the image - no code is decoded, so an import
    shows that a driver can call a routine and not that it does, with what, or for whom -
    and its limits are in `static["imports"]["limits"]`, one sentence each. The code pass
    (`static["code"]`) is not run here: it is asked for, one driver at a time, and a record
    says `not_run` until then. An empty `flags` is therefore a measured nothing only where
    `static["imports"]["state"]` is `done`; where it is `skipped`, `failed` or `not_run`, no
    finding was possible, and a record stored before the import pass has no `static` at all.
    A flag is not a verdict: it never reaches the blocklist state or a row's severity.
"""

from __future__ import annotations

import hashlib
import ntpath
from collections.abc import Callable, Mapping

import driver_catalog
import driver_inventory
import driver_policy
import driver_static

CERTIFICATE_TABLE = 4            # IMAGE_DIRECTORY_ENTRY_SECURITY, the attribute certificate table
# what the record carries, and what the matcher is given under the same names
_DIGESTS = ("sha256", "sha1", "md5", "authenticode_sha256", "authenticode_sha1")
_STATEMENTS = ("blocked", "allowed", "unknown")     # the strongest statement about a file first
_UNVERIFIED = {"signer": None, "publisher": None, "tbs": None, "tbs_candidates": [],
               "status": "unknown", "signed_at": None, "detail": None}
# A pass nobody has run. A record never holds this dict itself but a copy of it (`_not_run`).
NOT_RUN = {"state": "not_run", "detail": None, "limits": [], "analyzed_at": None, "posture": None}


def build(found: list[driver_inventory.Found], *, read: Callable[[str], bytes],
          verify: Callable[[str], dict], catalog: driver_catalog.Catalog | None,
          policy: driver_policy.Policy | None, posture: dict, now: str,
          check: Callable[[], None] | None = None) -> list[dict]:
    """One record per file: the rows read, hashed, identified, verified and matched.

    Every row is read once and the records are merged over their SHA-256, so a file
    several sources claim is one record, and a row whose bytes could not be had is a
    record that says so. `verify` is asked only about a file whose bytes were there;
    `posture` is the state of the box the records are built under and `now` the time
    they are stamped with. `check` is called before every row; what it raises ends the
    run there.
    """
    records = []
    for row in found:
        if check is not None:
            check()
        records.append(_record(row, read=read, verify=verify, catalog=catalog, policy=policy,
                               posture=posture, now=now))
    return merge(records)


def merge(records: list[dict]) -> list[dict]:
    """The records of one file as one record, over its SHA-256.

    `paths` and `sources` are the union, the strongest source names the record and
    spells its `name`, every field the strongest row does not know is filled in from
    the others, and `analyzed_at` is the latest of them - so a stored record and a
    fresh inventory merge into one that is as new as the newer half. `blocklist` is
    the one field the strongest source does not decide: there the strongest
    *statement* wins, because a deny rule that applies under one of the file's names
    applies to the file.

    Takes the records this module builds, and the store's JSON of them.
    """
    groups: dict[str, list[dict]] = {}
    for record in records:
        groups.setdefault(_key(record), []).append(record)
    return [_merged(group) for group in groups.values()]


def log_events(record: dict) -> list[dict]:
    """The record as events of the LOGS source `drivers`: `{"time", "message", "fields"}`.

    One event for the find, and one more where the catalog knows the file - the
    BYOVD question, whose answer is the whole point of the tab - and then the static
    findings of the record (`flag_events`): one for every medium and high flag, with the
    severity of its own flag, and one summary of the low ones. The find stays the first,
    and its severity is the BYOVD ladder's alone (`severity`). The fields are
    scalars, because the search makes a `field=value` of a scalar and text of
    anything else: `blocklist` is the state and `posture` the switches that are on,
    while the record the `sha256` names keeps the whole of both.

    No field is named `id`, `time`, `source` or `message` (nor `sourcetype`, `index`,
    `_time`, `_raw`): `log_search` resolves those off the event itself before it looks
    in `fields`, so a field of one of those names would sit in every row and no query
    would reach it. Hence `driver_source` for the provenance (Ruling 18) - and the
    provenance is the field this tab can least afford to lose, because a driver
    reachable only through its service key is the BYOVD row it exists for.
    """
    entry = record["catalog"]
    fields = _fields(record)
    events = [_event(record, "driver_found", _found_message(record), fields)]
    if entry:
        events.append(_event(record, "known_vulnerable_driver", _verdict_message(record, entry),
                             dict(fields, catalog_id=entry["id"],
                                  rule_kind=record["blocklist"]["rule_kind"],
                                  rule_id=record["blocklist"]["rule_id"])))
    return events + flag_events(record, record.get("flags") or [], record["analyzed_at"])


def flag_events(record: dict, flags: list[dict], time: str) -> list[dict]:
    """The LOGS events of `flags`, which are findings of `record`: one for each `medium` and `high`
    flag, and one `static_findings` event for all the rest, only where there is a rest.

    The `drivers` source is a ring the Sysmon driver loads share, and an inventory logs every
    record again: one event per `low` import of every driver would push the BYOVD answers out of
    it. A low flag is in the record, whole; LOGS gets how many there are. The summary's fields
    count the flags given per severity (`flags_high`, `flags_medium`, `flags_low`) and per type
    (`flags_<type>`), all of them scalars; its `severity` is `low`.

    The fields of an event of its own are the record's - the ones the find carries, so
    `sha256=<hex>` and `blocklist=allowed` reach a finding too - with `finding` the flag's `type`,
    `severity` the flag's and not the BYOVD ladder's, and `address` as the flag gives it. `api` is
    there where the evidence names one and `needs_corroboration` only where it is true, as a bool.
    The evidence itself (`why`, `basis`, `sddl`...) is the record's to show.

    A stored flag is read with care: one that is no dict, or has no `type` or no `address`, is
    skipped - a record outlives a deploy, and one bad flag must not take the others' events along.
    """
    base = _fields(record)
    events, rest = [], []
    counts = {severity: 0 for severity in driver_static.SEVERITIES}
    for flag in flags or ():
        if not isinstance(flag, dict) or not isinstance(flag.get("type"), str) \
                or not isinstance(flag.get("address"), str):
            continue
        severity = flag.get("severity")
        if severity in counts:
            counts[severity] += 1
        if severity not in ("high", "medium"):
            rest.append(flag)
            continue
        fields = dict(base, finding=flag["type"], severity=severity, address=flag["address"])
        evidence = flag.get("evidence") if isinstance(flag.get("evidence"), dict) else {}
        if isinstance(evidence.get("api"), str):
            fields["api"] = evidence["api"]
        if flag.get("needs_corroboration") is True:
            fields["needs_corroboration"] = True
        events.append({"time": time, "message": f"{record.get('name')}: {flag.get('detail') or flag['type']}",
                       "fields": fields})
    if rest:
        types: dict[str, int] = {}
        for flag in rest:
            types[flag["type"]] = types.get(flag["type"], 0) + 1
        fields = dict(base, finding="static_findings", severity="low",
                      **{f"flags_{severity}": n for severity, n in counts.items()},
                      **{f"flags_{name}": n for name, n in sorted(types.items())
                         if f"flags_{name}" not in ("flags_high", "flags_medium", "flags_low")})
        named = ", ".join(f"{n} {name}" for name, n in sorted(types.items()))
        events.append({"time": time, "fields": fields,
                       "message": f"{record.get('name')}: {len(rest)} low static finding(s), not logged one by one "
                                  f"({named}); the record holds them"})
    return events


def severity(record: dict) -> str | None:
    """The BYOVD ladder of a record (`_severity`), None where a stored record is of too old a shape
    to say - the store outlives a deploy."""
    try:
        return _severity(record)
    except (AttributeError, KeyError, TypeError):
        return None


def _fields(record: dict) -> dict:
    return {"sha256": record["sha256"], "name": record["name"], "signer": record["signer"],
            "blocklist": record["blocklist"]["state"], "severity": _severity(record),
            "posture": _switches(record["posture"]), "driver_source": record["source"],
            "kind": record["kind"], "state": record["state"]}


def _record(row: driver_inventory.Found, *, read, verify, catalog, policy, posture, now) -> dict:
    """One row as one record, before anything is merged into it."""
    data, state, detail = _contents(read, row)
    digests = _digests(data) if data is not None else {}
    identity = driver_inventory.identify(data) if data is not None else _unidentified()
    signature = _signature(verify, row.path) if data is not None else _unverified()
    signature.update(_signature_facts(data, signature["signed_at"], now))
    static, flags = _static(data, state, detail, posture, now)
    entry = driver_catalog.match(catalog, digests=digests) if catalog is not None else None
    name = ntpath.basename(row.path)
    record = {key: digests.get(key) for key in _DIGESTS}
    record.update(paths=[row.path], name=name, source=row.source, sources=[row.source],
                  state=state, detail=detail,
                  kind=identity["kind"], arch=identity["arch"], subsystem=identity["subsystem"],
                  kind_detail=identity["detail"],
                  signer=signature["signer"], signature=signature,
                  catalog=_catalog(entry), loaded=_loaded(row), flags=flags, static=static,
                  blocklist=driver_catalog.blocklist_state(entry, policy, digests=digests,
                                                           name=name,
                                                           tbs=signature["tbs_candidates"],
                                                           publisher=signature["publisher"]),
                  posture=dict(posture or {}), analyzed_at=now)
    return record


def _static(data: bytes | None, state: str, detail: str | None, posture: dict,
            now: str) -> tuple[dict, list[dict]]:
    """`(the record's `static`, its `flags`)`: the import pass over the bytes, and no code pass.

    A record with no bytes has no pass to show, so its imports are `not_run` and say why in
    the words of its own state. A pass that raises is a `failed` pass and not the inventory's
    fate, as a signature check is not: a file off a machine under analysis is anything.
    """
    static = {"imports": _not_run(), "code": _not_run()}
    if data is None:
        static["imports"]["detail"] = detail or state
        return static, []
    try:
        result = driver_static.import_pass(data)
    except Exception as exc:
        result = {"state": "failed", "detail": f"the import pass raised: {type(exc).__name__}: {exc}",
                  "limits": [], "flags": []}
    flags = driver_static.sorted_flags(result.pop("flags", None) or [])
    static["imports"] = dict(result, analyzed_at=now, posture=dict(posture or {}))
    return static, flags


def _not_run() -> dict:
    """A fresh `not_run` pass: its `limits` is a list, and one list shared by every record
    would be changed by the first one that wrote to it."""
    return dict(NOT_RUN, limits=[])


def _signature_facts(data: bytes | None, signed_at: str | None, now: str) -> dict:
    """The certificates of the file and what they say, for `record["signature"]`.

    The same keys with or without bytes: a record that has none says so in `facts_detail`
    and leaves every fact None, because "valid at signing" asked of nothing is not an answer.
    """
    if data is None:
        return {"certificates": [], "valid_at_signing": None, "expired_now": None, "sha1_only": None,
                "revocation": "not_checked", "facts_detail": "there are no bytes to read a certificate from",
                "facts_scope": driver_static.SIGNATURE_SCOPE}
    try:
        return driver_static.signature_facts(data, signed_at=signed_at, now=now)
    except Exception as exc:
        return {"certificates": [], "valid_at_signing": None, "expired_now": None, "sha1_only": None,
                "revocation": "not_checked",
                "facts_detail": f"the certificates could not be read: {type(exc).__name__}: {exc}",
                "facts_scope": driver_static.SIGNATURE_SCOPE}


def _contents(read, row: driver_inventory.Found) -> tuple[bytes | None, str, str | None]:
    """`(the file's bytes, state, detail)` - None where there are none.

    A row the inventory could not read is not read again: its state is the file
    system's answer about that path and this module has nothing to add to it. Where
    the bytes were there a moment ago and are not now, the read's own failure is the
    state - the catch sits around one path, never around the inventory.
    """
    if row.state != "ok":
        return None, row.state, row.detail
    try:
        data = read(row.path)
    except Exception as exc:
        return None, "unreadable", f"cannot be read: {exc}"
    if data is None:                  # a reader that answers nothing has not read the file
        return None, "unreadable", "cannot be read: the reader gave no bytes"
    return data, "ok", None


def _digests(data: bytes) -> dict[str, str]:
    """Every digest a deny rule could be held against, and only the ones there are.

    The three of the file's bytes, which the catalog is looked up by, and the
    Authenticode ones of the image, which a policy's hash rules may be. A key that is
    absent is "nothing to compare" and makes the matcher's answer incomplete, which
    is the honest answer (Ruling 5).
    """
    digests = {"sha256": hashlib.sha256(data).hexdigest(),
               "sha1": hashlib.sha1(data).hexdigest(),
               "md5": hashlib.md5(data).hexdigest()}
    digests.update(_authenticode(data))
    return digests


def _authenticode(data: bytes) -> dict[str, str]:
    """The Authenticode digests of a PE image, or nothing where they cannot be had.

    The Authenticode digest is the hash of the file with three stretches cut out: the
    optional header's `CheckSum`, which is written after signing; the certificate
    table's entry in the data directory; and the attribute certificate table itself,
    which is the signature. That is what makes it a digest of the image - signing a
    file, signing it again with another certificate and writing its checksum all
    leave it alone, while every one of those changes the file's own SHA-256.
    """
    excluded = _excluded(data)
    if excluded is None:
        return {}
    sha256, sha1 = hashlib.sha256(), hashlib.sha1()
    for block in _hashed(data, excluded):
        sha256.update(block)
        sha1.update(block)
    return {"authenticode_sha256": sha256.hexdigest(), "authenticode_sha1": sha1.hexdigest()}


def _excluded(data: bytes) -> list[tuple[int, int]] | None:
    """`(offset, length)` of every stretch an Authenticode digest leaves out, or None
    where the header that says where they are cannot be read: not a PE, truncated, an
    optional header that does not reach its own checksum field.

    The offsets come out of the parsed header and are nowhere written down: the data
    directory sits at a different place in a PE32 than in a PE32+, and a constant
    would be the wrong one for half of all images. The bytes are a file off a machine
    under analysis, so every failure of pefile's own is caught - and answered with
    None, never with a digest over the wrong stretch.
    """
    try:
        import pefile
    except ImportError:
        return None
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except Exception:
        return None
    try:
        if pe.FILE_HEADER.SizeOfOptionalHeader < 68:
            return None            # an optional header too short to carry a CheckSum field
        excluded = [(pe.OPTIONAL_HEADER.get_field_absolute_offset("CheckSum"), 4)]
        directory = _certificate_directory(pe)
        if directory is None:              # an image with fewer than five data directories
            return excluded
        excluded.append((directory.get_file_offset(), 8))
        start, size = directory.VirtualAddress, directory.Size
        headers_end = pe.OPTIONAL_HEADER.get_file_offset() + pe.FILE_HEADER.SizeOfOptionalHeader
        # The certificate table is the one data directory whose address is a file offset
        # and not an RVA. A table that would reach into the headers or past the end of
        # the file is no table: cutting it out would blank out bytes Windows hashes.
        if size and headers_end <= start and start + size <= len(data):
            excluded.append((start, size))
        return excluded
    except Exception:
        return None
    finally:
        pe.close()


def _certificate_directory(pe):
    """The certificate table's entry in the data directory, None where the image has
    none: `NumberOfRvaAndSizes` is a field of the file and may be smaller than five."""
    directories = getattr(pe.OPTIONAL_HEADER, "DATA_DIRECTORY", None) or ()
    return directories[CERTIFICATE_TABLE] if len(directories) > CERTIFICATE_TABLE else None


def _hashed(data: bytes, excluded: list[tuple[int, int]]) -> list[bytes]:
    """The stretches of `data` the digest is taken over: everything outside `excluded`,
    in file order. A range inside one already left out is left out with it."""
    blocks, cursor = [], 0
    for start, length in sorted(excluded):
        if start < cursor:
            continue
        blocks.append(data[cursor:start])
        cursor = start + length
    blocks.append(data[cursor:])
    return blocks


def _signature(verify, path: str) -> dict:
    """What `verify` says about one path, in its fields and never an exception.

    The check runs PowerShell on the box, and one file's signature is not the
    inventory's fate: where it could not be asked, `detail` says why, `signer` stays
    None and nothing reads a failure as a signature. `tbs` comes back lower case, as
    the signer rules of a policy are.

    `tbs_candidates` is every TBS hash the verifier computed and `tbs` the one of them a
    rule's `CertRoot` most likely names - the signature's topmost certificate, which for
    a driver is the CA under the root on the machine. A signature carries a
    certificate chain, a rule carries its value and not the level it was made at, so all
    of them are what the matcher is given; an answer from a verifier that names no
    candidates carries the one `tbs` it has, which is still a comparison that can be made.
    """
    try:
        answer = verify(path) or {}
    except Exception as exc:
        return _unverified(detail=f"cannot be verified: {exc}")
    tbs = _tbs(answer.get("tbs"))
    answered = answer.get("tbs_candidates")
    answered = [answered] if isinstance(answered, str) else list(answered or [])
    candidates = [value for value in (_tbs(item) for item in answered) if value]
    return {"signer": answer.get("signer"), "publisher": answer.get("publisher"),
            "tbs": tbs, "tbs_candidates": candidates or ([tbs] if tbs else []),
            "status": answer.get("status") or "unknown",
            "signed_at": answer.get("signed_at"), "detail": None}


def _unverified(detail: str | None = None) -> dict:
    """What a record says about a signature nobody could ask about: every field empty and
    `detail` naming why. A copy each time, because `tbs_candidates` is a list."""
    return dict(_UNVERIFIED, tbs_candidates=[], detail=detail)


def _tbs(value) -> str | None:
    """A TBS hash as the rules of a policy carry it: lower case, or None where there is
    none. `driver_policy` stores a rule's value lower case, so this is where the one
    comparison the signer side rests on is made into a comparison and not a case question."""
    return value.strip().lower() if isinstance(value, str) and value.strip() else None


def _unidentified() -> dict:
    """What there is to say about a file whose bytes nobody has - and not what
    `identify(b"")` says, which is "not a PE this can read" about a file nothing ever
    read."""
    return {"kind": "unknown", "arch": None, "subsystem": None,
            "detail": "there are no bytes to identify"}


def _catalog(entry: driver_catalog.CatalogEntry | None) -> dict | None:
    """What the record says about a catalog entry: the five fields of the design's
    shape, `tags` as a list - a record is written as JSON and read back, so it holds
    nothing JSON does not."""
    if entry is None:
        return None
    return {"id": entry.id, "tags": list(entry.tags), "category": entry.category,
            "link": entry.link, "commands": entry.commands}


def _loaded(row: driver_inventory.Found) -> dict | None:
    """What the machine says about this image - the kernel service it is registered
    as and where the loaded image sits - or None where it says neither, which is a
    file that is only a file. `device` and `started_at` are in the shape and nobody's
    to fill here: a device name comes off the loaded driver, a start time out of a
    load run."""
    if row.service is None and row.base is None and row.size is None:
        return None
    return {"service": row.service, "base": row.base, "size": row.size,
            "device": None, "started_at": None}


def _key(record: dict) -> str:
    """What identifies a record: its SHA-256, and its first path where there is none.

    A file whose bytes could not be read is still a record, and two of them are two
    records - a missing digest is not an identity two files share."""
    return record["sha256"] or "path:" + (record["paths"][0].lower() if record["paths"] else "")


def _merged(group: list[dict]) -> dict:
    """One file's records as one, the strongest source first."""
    order = sorted(group, key=lambda record: _precedence(record["source"]))
    merged = dict(order[0])
    for record in order[1:]:
        for field, value in record.items():
            if merged.get(field) is None:   # the weaker row fills in what the stronger does not know
                merged[field] = value
    merged["paths"] = _paths(path for record in order for path in record["paths"])
    merged["sources"] = sorted({source for record in order for source in record["sources"]},
                               key=_precedence)
    merged["source"] = merged["sources"][0]
    merged["name"] = ntpath.basename(merged["paths"][0])
    merged["signature"] = _signed(order)
    merged.update(_measured(order))
    merged["signer"] = merged["signature"]["signer"]
    merged["blocklist"] = _blocklist(order)
    merged["analyzed_at"] = max((record["analyzed_at"] for record in order
                                 if record["analyzed_at"]), default=None)
    return merged


def _precedence(source: str) -> int:
    """Where a source ranks: `dropped` > `uploaded` > `loaded` > `disk` (Ruling 11),
    the order `driver_inventory` merges its claims in. A source from nowhere ranks
    last rather than raising."""
    sources = driver_inventory.SOURCES
    return sources.index(source) if source in sources else len(sources)


def _paths(paths) -> list[str]:
    """Every path once, in the order they were found and as a Windows file system
    compares them: two spellings of one path are one path, and the first one stands."""
    out, seen = [], set()
    for path in paths:
        if path.lower() not in seen:
            seen.add(path.lower())
            out.append(path)
    return out


def _signed(records: list[dict]) -> dict:
    """The signature of the record: the first answer that found a signer.

    The same bytes under two paths are verified twice, and the answer is about the
    path as much as about the file - a catalog-signed driver answers for the copy in
    System32 and not for the one a sample dropped in `C:\\temp`. The answer that
    found a signer is the one about the file, and `signer` is taken from the same
    answer, so the two cannot disagree.
    """
    return next((record["signature"] for record in records if record["signature"]["signer"]),
                records[0]["signature"])


def _measured(records: list[dict]) -> dict:
    """`static` and `flags` of the record that names the merge, as one pair.

    Two rows of one SHA-256 are the same bytes, so the import pass of either is the pass of
    both, and what a weaker row knows is not filled in field by field: a `static` taken from
    one row and `flags` from another could say `done` beside the findings of a pass that was
    never made. A record stored before the import pass has no `static`, and its `flags` are
    not a measurement; the pair then comes from the first record that has one, and where
    none has, the merge has none either.
    """
    for record in records:
        if isinstance(record.get("static"), dict):
            return {"static": record["static"], "flags": record.get("flags") or []}
    return {}


def _blocklist(records: list[dict]) -> dict:
    """The strongest statement about the file: `blocked` > `allowed` > `unknown`.

    The same bytes under two names are one record, and a file-name rule that applies
    to one of them applies to the file - a record that took the other name's answer
    would read `allowed` while the driver is blocked. And `allowed` is a comparison
    that was made and matched nothing, which says more than an `unknown`, where
    nothing was compared at all.
    """
    return min((record["blocklist"] for record in records),
               key=lambda blocklist: _statement(blocklist["state"]))


def _statement(state: str) -> int:
    return _STATEMENTS.index(state) if state in _STATEMENTS else len(_STATEMENTS)


def _event(record: dict, finding: str, message: str, fields: dict) -> dict:
    return {"time": record["analyzed_at"], "message": message,
            "fields": dict(fields, finding=finding)}


def _found_message(record: dict) -> str:
    parts = [f"{record['source']} driver {record['name']}: {record['kind']}"]
    if record["signer"]:
        parts.append(f"signed by {record['signer']}")
    if record["state"] != "ok":
        parts.append(record["state"])
    return ", ".join(parts)


def _verdict_message(record: dict, entry: dict) -> str:
    return (f"{record['name']} is a known-vulnerable driver ({entry['id']}): "
            f"{_verdict(record['blocklist'])}")


def _verdict(blocklist: dict) -> str:
    """What the blocklist state says in words, and `allowed` says "no rule matched"
    and never "not blocked" (Ruling 5). The two causes an `unknown` can have about a
    driver the catalog knows are told apart: a policy that was read and had nothing to
    compare is not the same as having no policy at all.

    "no deny rule to check it against" and not "no policy": `policy_source` is None both
    where there is no policy file and where one was read and denies nothing
    (`driver_catalog.blocklist_state`), so the sentence names both rather than claiming
    the first about a box that has a policy.
    """
    if blocklist["state"] == "blocked":
        return f"blocked by a {blocklist['rule_kind']} rule"
    if blocklist["state"] == "allowed":
        return "no deny rule matches it"
    if blocklist["policy_source"] is None:
        return "there is no deny rule to check it against: no policy, or one that denies nothing"
    return "nothing in the policy could be compared with it"


def _severity(record: dict) -> str:
    """What the record is worth in the log, and it answers the BYOVD question alone:
    `high` where the catalog knows this driver and no deny rule matched, which is the
    BYOVD case; `medium` where the catalog knows it and nothing could be said about a
    rule; `low` otherwise - a driver a rule blocks, and a file no catalog knows.

    Both loud rungs ask the record's own `catalog` and not only the state.
    `driver_catalog` answers `allowed` only about a file it knows, so the two conditions
    agree today - but the ladder is read off a record, a stored one included, and a `high`
    that rested on another module's invariant would score a row with no catalog entry as
    the loudest finding of the tab.
    """
    state = record["blocklist"]["state"]
    if record["catalog"] and state == "allowed":
        return "high"
    if record["catalog"] and state == "unknown":
        return "medium"
    return "low"


def _switches(posture: Mapping) -> str:
    """The switches a posture has on, as one value a search can be made of. Only its
    booleans are switches; the whole posture is in the record."""
    return ",".join(sorted(name for name, value in (posture or {}).items() if value is True))
