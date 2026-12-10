"""The driver record the DRIVERS tab reads (webui/driver_record.py).

Pure logic: inventory rows, a `read` and a `verify` go in, and the records the
tab, the search and the store read come out - so nothing here needs Windows or
Flask, which is what both injections exist for. The bytes are the two PE fixtures
in tests/samples/drivers; make_driver_samples.py there says how they were made.

The Authenticode digests are the one thing in this module that can be quietly
wrong - a digest computed over the wrong bytes compares against a real deny rule
and reports `allowed`. Two things hold them: the values of
test_the_authenticode_digest_is_the_image_not_the_file, which come from signify
0.9.3 (`signify.authenticode.signed_file.SignedPEFile.get_fingerprint`), an
implementation of the same Microsoft spec that shares no code with this one, and
the three invariants the spec guarantees - signing a file, re-signing it and
writing its checksum all leave the digest alone, while a byte of the image
changes it.
"""

import hashlib
import json
import os
import struct

from driver_catalog import load_catalog
from driver_inventory import Found
from driver_policy import parse_policy_xml
import driver_record
import driver_static
from driver_record import NOT_RUN, build, flag_events, log_events, merge

SAMPLES = os.path.join(os.path.dirname(__file__), "samples", "drivers")
NOW = "2026-11-30T12:00:00Z"
POSTURE = {"secure_boot": False, "hvci": False, "blocklist": False, "testsigning": True}


def read_bytes(name):
    with open(os.path.join(SAMPLES, name), "rb") as f:
        return f.read()


TINY = read_bytes("tiny.sys")                       # a native image that imports ntoskrnl.exe
RENAMED = read_bytes("renamed.sys")                 # a PE that is simply not a driver
TINY_SHA256 = hashlib.sha256(TINY).hexdigest()
TINY_SHA1 = hashlib.sha1(TINY).hexdigest()
# The Authenticode digests of tiny.sys, from signify 0.9.3 - see this file's docstring
AUTHENTICODE_SHA256 = "199bb19d71a4ca7898e7e0d450c9f31cfcb8b66bfb2de26ef17236adeffbd622"
AUTHENTICODE_SHA1 = "12280e7eedc38ceb16dc96e97ea45d9a43de589c"
# ... and of tiny.sys with the byte at file offset 0x3C0 replaced by 0x90
FLIPPED_SHA256 = "e08480c8ad2e41ef87549cbfbf29c5e4d6800059304aa2fe3b17b926a44358f2"
# Where the two excluded header fields are in these fixtures, from the PE spec and not
# from pefile: e_lfanew 0x40 + sizeof("PE\0\0") + sizeof(COFF header) = 0x58, the optional
# header; + 64 the CheckSum, + 112 + 4 * 8 the certificate table's data directory entry.
CHECKSUM_AT = 0x58 + 64
CERT_DIRECTORY_AT = 0x58 + 112 + 4 * 8
# and the COFF header's own `SizeOfOptionalHeader`, 16 bytes into it
SIZE_OF_OPTIONAL_HEADER_AT = 0x44 + 16


def patched(data, offset, blob):
    out = bytearray(data)
    out[offset:offset + len(blob)] = blob
    return bytes(out)


def signed(data, blob):
    """`data` with `blob` as its attribute certificate table - a signed PE as far as
    the hashing is concerned: a WIN_CERTIFICATE at the end of the file, padded to 8,
    and the security data directory pointing at it."""
    table = struct.pack("<IHH", len(blob) + 8, 0x0200, 0x0002) + blob
    table += bytes(-len(table) % 8)
    out = bytearray(data)
    out[CERT_DIRECTORY_AT:CERT_DIRECTORY_AT + 8] = struct.pack("<II", len(out), len(table))
    return bytes(out) + table


def found(path=r"C:\a.sys", source="disk", *, service=None, base=None, size=None,
          state="ok", detail=None):
    """One inventory row as `driver_inventory.collect` returns one."""
    return Found(path=path, source=source, service=service, base=base, size=size,
                 state=state, detail=detail)


def reads(files=None, *, unreadable=()):
    """A `read` as `build` takes one: the bytes of a path, raising where a file system
    would. A path nothing names is `C:\\a.sys` with the bytes of tiny.sys."""
    files = {r"C:\a.sys": TINY} if files is None else files

    def read(path):
        if path in unreadable:
            raise PermissionError(f"access is denied: {path}")
        if path not in files:
            raise FileNotFoundError(path)
        return files[path]
    return read


def verifier(**answer):
    """A `verify` as `build` takes one: the Authenticode answer about a path, which
    on this machine comes out of `app.py` and in these tests out of this dict."""
    out = {"signer": None, "publisher": None, "tbs": None, "status": "NotSigned",
           "signed_at": None}
    out.update(answer)
    return lambda path: dict(out)


def catalog_of(*digests, entry_id="entry-tiny", name="tiny.sys"):
    """A LOLDrivers catalog that knows one sample, by the digests given."""
    sample = {"Filename": name, "Publisher": "Example Driver Publisher",
              "Imports": ["ntoskrnl.exe"]}
    for digest in digests:
        sample[{64: "SHA256", 40: "SHA1", 32: "MD5"}[len(digest)]] = digest
    return load_catalog(json.dumps([{"Id": entry_id, "Tags": [name], "Category": "vulnerable driver",
                                     "Commands": {"Command": f"sc.exe create {entry_id}"},
                                     "KnownVulnerableSamples": [sample]}]),
                        fetched_at="2026-11-30T09:00:00Z")


def policy_of(*rules):
    """A Code Integrity policy that denies what the `<Deny .../>` fragments say."""
    return parse_policy_xml("<SiPolicy><FileRules>" + "".join(rules) + "</FileRules></SiPolicy>")


def signer_policy(tbs):
    return parse_policy_xml(
        '<SiPolicy><Signers><Signer ID="ID_SIGNER_A" Name="Example Class 3 Code Signing CA">'
        f'<CertRoot Type="TBS" Value="{tbs}" /></Signer></Signers><SigningScenarios>'
        '<SigningScenario Value="131" ID="ID_SIGNINGSCENARIO_DRIVERS_1"><ProductSigners>'
        '<DeniedSigners><DeniedSigner SignerId="ID_SIGNER_A" /></DeniedSigners>'
        "</ProductSigners></SigningScenario></SigningScenarios></SiPolicy>")


def publisher_signer_policy(tbs, publisher):
    """A policy whose one denied signer narrows its root to `publisher` and to nothing
    else - the shape 20 of the 217 signer rules of Microsoft's published list have."""
    return parse_policy_xml(
        '<SiPolicy><Signers><Signer ID="ID_SIGNER_N" Name="Example Class 3 Code Signing CA">'
        f'<CertRoot Type="TBS" Value="{tbs}" /><CertPublisher Value="{publisher}" />'
        "</Signer></Signers><SigningScenarios>"
        '<SigningScenario Value="131" ID="ID_SIGNINGSCENARIO_DRIVERS_1"><ProductSigners>'
        '<DeniedSigners><DeniedSigner SignerId="ID_SIGNER_N" /></DeniedSigners>'
        "</ProductSigners></SigningScenario></SigningScenarios></SiPolicy>")


def built(rows, **changed):
    """`build` with everything a test does not care about filled in."""
    arguments = {"read": reads(), "verify": verifier(), "catalog": None, "policy": None,
                 "posture": POSTURE, "now": NOW}
    arguments.update(changed)
    return build(rows, **arguments)


# --- one record per file, and the file is its bytes ----------------------------------------

def test_two_paths_one_sha256_become_one_record_with_two_paths():       # Review Focus 3
    recs = built([found(r"C:\a.sys", "loaded", base=0x1000, size=0x8000), found(r"C:\b.sys", "disk")],
                 read=reads({r"C:\a.sys": TINY, r"C:\b.sys": TINY}))
    assert len(recs) == 1 and sorted(recs[0]["paths"]) == [r"C:\a.sys", r"C:\b.sys"]
    assert set(recs[0]["sources"]) == {"loaded", "disk"}
    # one file, one record, and the record loses neither path's facts
    assert recs[0]["sha256"] == TINY_SHA256 and recs[0]["loaded"]["base"] == 0x1000


def test_two_files_with_different_bytes_are_two_records():
    recs = built([found(r"C:\a.sys"), found(r"C:\b.sys")],
                 read=reads({r"C:\a.sys": TINY, r"C:\b.sys": RENAMED}))
    assert [r["name"] for r in recs] == ["a.sys", "b.sys"]
    assert len({r["sha256"] for r in recs}) == 2


def test_a_missing_file_still_yields_a_record_without_hashes():
    recs = built([found(r"C:\gone.sys", "disk", service="ghost", state="missing",
                        detail="no file at this path")])
    assert recs[0]["sha256"] is None
    # a row that could not be read is a record that says so, never a dropped row
    assert (recs[0]["state"], recs[0]["detail"]) == ("missing", "no file at this path")
    assert recs[0]["kind"] == "unknown" and recs[0]["kind_detail"]


def test_a_read_that_fails_is_a_record_and_not_an_exception():
    recs = built([found(r"C:\locked.sys")], read=reads({}, unreadable={r"C:\locked.sys"}))
    assert (recs[0]["state"], recs[0]["sha256"]) == ("unreadable", None)
    assert "access is denied" in recs[0]["detail"]


def test_two_unreadable_files_are_two_records():
    """A record is identified by its bytes, and a file whose bytes could not be had
    has none - so the missing sha256 of one row is not the missing sha256 of the
    next, and merging them would make two drivers one."""
    recs = built([found(r"C:\gone.sys", state="missing", detail="no file at this path"),
                  found(r"C:\also-gone.sys", state="missing", detail="no file at this path")])
    assert [r["name"] for r in recs] == ["gone.sys", "also-gone.sys"]
    assert [r["sha256"] for r in recs] == [None, None]


# --- the digests: what a deny rule is held against ------------------------------------------

def test_the_record_carries_every_digest_a_rule_could_be_held_against():
    rec = built([found()])[0]
    assert (rec["sha256"], rec["sha1"]) == (TINY_SHA256, TINY_SHA1)
    assert rec["md5"] == hashlib.md5(TINY).hexdigest()
    assert (rec["authenticode_sha256"], rec["authenticode_sha1"]) == (AUTHENTICODE_SHA256,
                                                                      AUTHENTICODE_SHA1)


def test_the_authenticode_digest_is_the_image_not_the_file():            # Ruling 5
    """The three things the spec excludes, each proved by the invariant it buys: the
    checksum field, so writing a checksum does not change the digest; the certificate
    table's directory entry and the table itself, so signing a file and signing it
    again with another certificate do not either. The file's own SHA-256 changes in
    every one of those, which is why a hash rule cannot be compared with it alone.

    The expected values are signify's (see this file's docstring), so this is not this
    module's arithmetic checked against itself.
    """
    variants = {"as it is": TINY,
                "a checksum somebody wrote": patched(TINY, CHECKSUM_AT, b"\xef\xbe\xad\xde"),
                "signed": signed(TINY, b"cert!"),
                "signed again, by somebody else": signed(TINY, b"other signature")}
    for what, data in variants.items():
        rec = built([found(r"C:\x.sys")], read=reads({r"C:\x.sys": data}))[0]
        assert (rec["authenticode_sha256"], rec["authenticode_sha1"]) == (
            AUTHENTICODE_SHA256, AUTHENTICODE_SHA1), what
        assert rec["sha256"] == hashlib.sha256(data).hexdigest(), what
    # four files, four file hashes, one Authenticode digest
    assert len({hashlib.sha256(data).hexdigest() for data in variants.values()}) == 4
    assert AUTHENTICODE_SHA256 not in {hashlib.sha256(d).hexdigest() for d in variants.values()}
    # and a byte of the image itself does change it
    flipped = signed(patched(TINY, 0x3C0, b"\x90"), b"cert!")
    rec = built([found(r"C:\x.sys")], read=reads({r"C:\x.sys": flipped}))[0]
    assert rec["authenticode_sha256"] == FLIPPED_SHA256


def test_a_hash_rule_on_the_authenticode_digest_blocks_the_record():     # Ruling 5
    """What the whole computation is for: a policy's hash rule is an Authenticode or a
    page hash, not the file's SHA-256. This rule carries the Authenticode digest and
    nothing else, so a record that compared only file hashes would call it allowed."""
    rec = built([found()], catalog=catalog_of(TINY_SHA256),
                policy=policy_of(f'<Deny ID="ID_DENY_AUTH" Hash="{AUTHENTICODE_SHA256.upper()}" />'))[0]
    assert rec["blocklist"]["state"] == "blocked"
    assert rec["blocklist"]["rule_id"] == "ID_DENY_AUTH"
    assert rec["blocklist"]["basis"] == ["authenticode_sha256"]


def test_a_file_that_is_no_pe_has_no_authenticode_digest_and_says_so():
    """Where a digest cannot be computed the key is absent, never faked: the matcher
    then reports `complete` False, which is the honest answer - a rule of that kind
    was there and nothing could be held against it."""
    rec = built([found(r"C:\x.sys")], read=reads({r"C:\x.sys": b"not a PE at all"}),
                catalog=catalog_of(hashlib.sha256(b"not a PE at all").hexdigest()),
                policy=policy_of('<Deny ID="ID_DENY_H" Hash="%s" />' % ("ab" * 32)))[0]
    assert rec["authenticode_sha256"] is None and rec["authenticode_sha1"] is None
    assert rec["sha256"] == hashlib.sha256(b"not a PE at all").hexdigest()
    assert rec["blocklist"]["state"] == "allowed" and rec["blocklist"]["complete"] is False
    assert rec["blocklist"]["basis"] == ["sha256"]


def test_a_header_that_does_not_reach_its_own_checksum_has_no_authenticode_digest():
    """The digest is defined by what it leaves out, and the first of those is the
    checksum field: an optional header that does not reach it is a header this cannot
    hash by the spec, and pefile reads such a file without a word. So the key is
    absent, as it is for everything else that could not be computed - a digest over
    the bytes a real one leaves out would be compared against deny rules.
    """
    short = patched(TINY, SIZE_OF_OPTIONAL_HEADER_AT, struct.pack("<H", 28))
    rec = built([found(r"C:\x.sys")], read=reads({r"C:\x.sys": short}))[0]
    assert rec["sha256"] == hashlib.sha256(short).hexdigest()
    assert (rec["authenticode_sha256"], rec["authenticode_sha1"]) == (None, None)


def test_without_pefile_there_is_no_authenticode_digest_and_nothing_raises(monkeypatch):
    """The file hashes are hashlib's and stand without pefile; the Authenticode ones
    need the header offsets, and without them the keys are absent - not a tab that
    cannot be opened."""
    import sys
    monkeypatch.setitem(sys.modules, "pefile", None)        # `import pefile` raises ImportError
    rec = built([found()])[0]
    assert rec["sha256"] == TINY_SHA256 and rec["authenticode_sha256"] is None


# --- the policy: a name is a name, not a path -----------------------------------------------

def test_a_filename_rule_is_held_against_the_base_name_of_the_path():
    """A policy's `FileName` rule carries a bare name, and a driver's path never is
    one: a service's `ImagePath` reads `\\SystemRoot\\System32\\drivers\\foo.sys`.
    Passing the path would miss every file-name rule and answer `allowed`."""
    rule = '<Deny ID="ID_DENY_NAME" FileName="TINY.sys" />'
    for path in (r"\SystemRoot\System32\drivers\tiny.sys", r"System32\drivers\tiny.sys",
                 r"C:\Windows\System32\drivers\tiny.sys"):
        rec = built([found(path)], read=reads({path: TINY}), catalog=catalog_of(TINY_SHA256),
                    policy=policy_of(rule))[0]
        assert rec["blocklist"]["state"] == "blocked", path
        assert rec["blocklist"]["rule_kind"] == "filename" and rec["name"] == "tiny.sys"


def test_a_signer_deny_rule_reaches_the_record_through_the_tbs():
    rec = built([found()], catalog=catalog_of(TINY_SHA256), policy=signer_policy("bb" * 20),
                verify=verifier(signer="Acme", publisher="Acme", tbs="BB" * 20,
                                status="Valid", signed_at="2013-04-01T00:00:00Z"))[0]
    assert rec["blocklist"]["state"] == "blocked" and rec["blocklist"]["rule_kind"] == "signer"
    assert rec["blocklist"]["rule_id"] == "ID_SIGNER_A"


def test_the_publisher_of_the_signature_reaches_the_rules_that_narrow_a_root_to_one():
    """A signer rule narrowed to a publisher has two conditions, and the record brings both:
    the TBS hashes of the chain and the subject the verifier read off the signature.

    The record passes the subject on as the verifier gave it; which part of it a
    `<CertPublisher>` is held against is `driver_catalog`'s (the common name). What this is
    about is that the field travels at all - before this it was carried and compared with
    nothing, and 20 of the 217 signer rules of Microsoft's list, among them the rules over
    mimikatz' kernel driver and Cheat Engine, rest on it.
    """
    policy = publisher_signer_policy("bb" * 20, "Acme Driver Ltd")
    rec = built([found()], catalog=catalog_of(TINY_SHA256), policy=policy,
                verify=verifier(signer="Acme Driver Ltd", status="Valid", tbs="BB" * 20,
                                publisher="CN=Acme Driver Ltd, O=Acme Driver Ltd, C=DE"))[0]
    assert rec["signature"]["publisher"] == "CN=Acme Driver Ltd, O=Acme Driver Ltd, C=DE"
    assert rec["blocklist"]["state"] == "blocked" and rec["blocklist"]["rule_kind"] == "signer"
    assert rec["blocklist"]["rule_id"] == "ID_SIGNER_N"
    assert rec["blocklist"]["basis"] == ["signer_publisher"]

    # another vendor under the same root is not blocked, and the comparison was made
    rec = built([found()], catalog=catalog_of(TINY_SHA256), policy=policy,
                verify=verifier(signer="Another Vendor Ltd", status="Valid", tbs="BB" * 20,
                                publisher="CN=Another Vendor Ltd, C=DE"))[0]
    assert rec["blocklist"]["state"] == "allowed"
    assert rec["blocklist"]["basis"] == ["signer_publisher"] and rec["blocklist"]["complete"] is True

    # and a signature nobody could ask about leaves the rule uncomparable for this file:
    # `complete` false, no basis, and never an `allowed` that rests on it
    rec = built([found()], catalog=catalog_of(TINY_SHA256), policy=policy,
                verify=lambda path: (_ for _ in ()).throw(OSError("this is Windows only")))[0]
    assert rec["blocklist"]["state"] == "unknown" and rec["blocklist"]["basis"] == []
    assert rec["blocklist"]["complete"] is False


def test_every_tbs_hash_the_verifier_found_is_held_against_the_rules():
    """A signature carries a certificate chain and a policy may name any certificate of it
    under any of the lengths it writes, so the verifier answers with every TBS hash it
    computed and all of them are compared. `tbs` is the one the record shows - the root of
    the chain, which is what a rule's `CertRoot` names - and a rule that names another
    certificate of the same chain blocks the file all the same."""
    answer = dict(signer="Acme", publisher="Acme", status="Valid",
                  tbs="aa" * 32, tbs_candidates=["aa" * 32, "AA" * 20, "bb" * 20])
    rec = built([found()], catalog=catalog_of(TINY_SHA256), policy=signer_policy("bb" * 20),
                verify=verifier(**answer))[0]
    assert rec["blocklist"]["state"] == "blocked" and rec["blocklist"]["rule_kind"] == "signer"
    assert rec["signature"]["tbs"] == "aa" * 32            # what the record shows is the root's
    assert rec["signature"]["tbs_candidates"] == ["aa" * 32, "aa" * 20, "bb" * 20]
    # an answer from before this field existed is still one tbs hash to compare
    rec = built([found()], catalog=catalog_of(TINY_SHA256), policy=signer_policy("bb" * 20),
                verify=verifier(signer="Acme", tbs="bb" * 20, status="Valid"))[0]
    assert rec["blocklist"]["state"] == "blocked"
    assert rec["signature"]["tbs_candidates"] == ["bb" * 20]
    # and a signature nobody could ask about carries no candidate, which is not an empty answer
    rec = built([found()], catalog=catalog_of(TINY_SHA256), policy=signer_policy("bb" * 20),
                verify=lambda path: (_ for _ in ()).throw(OSError("this is Windows only")))[0]
    assert rec["signature"]["tbs_candidates"] == [] and rec["blocklist"]["complete"] is False


def test_an_unknown_blocklist_state_is_never_written_as_allowed():
    rec = built([found()], catalog=catalog_of(TINY_SHA256), policy=None)[0]
    assert rec["blocklist"]["state"] == "unknown" and rec["blocklist"]["policy_source"] is None
    # the matcher's answer whole, so that whoever shows it can tell the three
    # causes of `unknown` apart: no policy, nothing comparable, not in the catalog -
    # and `complete` (this file) from `uncompared` (this policy)
    assert rec["blocklist"] == {"state": "unknown", "rule_kind": None, "rule_id": None,
                                "policy_source": None, "basis": [], "complete": False,
                                "uncompared": []}


def test_a_file_the_catalog_does_not_know_is_unknown_and_not_allowed():
    rec = built([found()], catalog=catalog_of("11" * 32),
                policy=policy_of('<Deny ID="ID_DENY_H" Hash="%s" />' % ("ab" * 32)))[0]
    assert rec["catalog"] is None and rec["blocklist"]["state"] == "unknown"


# --- what the record says about the driver --------------------------------------------------

def test_the_record_names_the_driver_the_catalog_knows():
    rec = built([found(r"C:\Windows\System32\drivers\tiny.sys", "loaded", service="tiny",
                       base=0xFFFFF80012340000, size=0x8000)],
                read=reads({r"C:\Windows\System32\drivers\tiny.sys": TINY}),
                catalog=catalog_of(TINY_SHA256, TINY_SHA1))[0]
    assert (rec["kind"], rec["arch"], rec["subsystem"]) == ("wdm", "x64", 1)
    assert rec["catalog"] == {"id": "entry-tiny", "tags": ["tiny.sys"],
                              "category": "vulnerable driver",
                              "link": "https://www.loldrivers.io/drivers/entry-tiny/",
                              "commands": "sc.exe create entry-tiny"}
    assert rec["loaded"] == {"service": "tiny", "base": 0xFFFFF80012340000, "size": 0x8000,
                             "device": None, "started_at": None}
    assert rec["analyzed_at"] == NOW and [f["type"] for f in rec["flags"]] == ["permissive_device"]


def test_a_renamed_dll_is_a_record_that_says_it_is_no_driver():
    rec = built([found(r"C:\x.sys")], read=reads({r"C:\x.sys": RENAMED}))[0]
    assert rec["kind"] == "unknown" and rec["subsystem"] == 3 and rec["kind_detail"]


def test_a_file_that_is_only_a_file_is_not_loaded():
    assert built([found()])[0]["loaded"] is None


def test_the_record_carries_the_posture_it_was_built_under():
    assert built([found()], posture={"testsigning": True})[0]["posture"]["testsigning"] is True


def test_the_signer_comes_from_the_injected_verifier():
    recs = built([found()], verify=lambda p: {"signer": "Acme", "tbs": "bb" * 20,
                                              "publisher": "Acme", "status": "valid",
                                              "signed_at": "2013-04-01T00:00:00Z"})
    assert recs[0]["signer"] == "Acme" and recs[0]["signature"]["signed_at"].startswith("2013")
    assert recs[0]["signature"]["status"] == "valid" and recs[0]["signature"]["tbs"] == "bb" * 20


def test_a_verifier_that_fails_leaves_the_record_unsigned_with_the_reason():
    """One file's signature check is not the inventory's fate - and `signer` stays
    None, so nothing reads the failure as a signature."""
    def verify(path):
        raise OSError("powershell is not here")

    rec = built([found()], verify=verify)[0]
    assert rec["signer"] is None and rec["signature"]["status"] == "unknown"
    assert "powershell is not here" in rec["signature"]["detail"]


def test_a_file_with_no_bytes_is_not_sent_to_the_verifier():
    asked = []
    built([found(r"C:\gone.sys", state="missing", detail="no file at this path")],
          verify=lambda path: asked.append(path) or {})
    assert asked == []


# --- merge ----------------------------------------------------------------------------------

def test_the_strongest_source_names_the_record_and_every_source_is_kept():   # Ruling 11
    """`dropped` > `uploaded` > `loaded` > `disk`: that a sample brought the driver is
    recorded in no other field, while `loaded` has one of its own. `sources` keeps
    all of them, so the precedence only decides which one the record is shown under."""
    rows = [found(r"C:\Windows\System32\drivers\x.sys", "disk"),
            found(r"C:\x.sys", "loaded", base=0x1000, size=0x2000),
            found(r"C:\temp\x.sys", "dropped")]
    recs = built(rows, read=reads({row.path: TINY for row in rows}))
    assert len(recs) == 1 and recs[0]["source"] == "dropped"
    assert recs[0]["sources"] == ["dropped", "loaded", "disk"]
    assert recs[0]["name"] == "x.sys" and recs[0]["paths"][0] == r"C:\temp\x.sys"
    assert recs[0]["loaded"]["base"] == 0x1000


def test_a_deny_rule_that_applies_under_one_name_blocks_the_record():
    """The same bytes under two names are one record, and a file-name rule applies to
    one of them. `blocked` is a fact about the policy and the file, so it survives the
    merge - the record must not read `allowed` because its other name is clean."""
    rows = [found(r"C:\Windows\System32\drivers\clean.sys"), found(r"C:\temp\vulndrv.sys", "dropped")]
    recs = built(rows, read=reads({row.path: TINY for row in rows}),
                 catalog=catalog_of(TINY_SHA256),
                 policy=policy_of('<Deny ID="ID_DENY_B" FileName="vulndrv.sys" />'))
    assert len(recs) == 1 and recs[0]["blocklist"]["state"] == "blocked"
    assert recs[0]["blocklist"]["rule_id"] == "ID_DENY_B"


def test_a_comparison_that_was_made_outranks_one_that_was_not():
    """`allowed` means a comparison was made and no rule matched; `unknown` can mean
    nothing was compared at all. Merging the two keeps the one that says something."""
    allowed = built([found()], catalog=catalog_of(TINY_SHA256),
                    policy=policy_of('<Deny ID="ID_DENY_H" Hash="%s" />' % ("ab" * 32)))[0]
    unknown = built([found(r"C:\b.sys")], read=reads({r"C:\b.sys": TINY}),
                    catalog=catalog_of(TINY_SHA256), policy=None)[0]
    assert (allowed["blocklist"]["state"], unknown["blocklist"]["state"]) == ("allowed", "unknown")
    assert merge([unknown, allowed])[0]["blocklist"] == allowed["blocklist"]


def test_merge_keeps_the_later_analysis_and_fills_in_what_the_stronger_row_does_not_know():
    stored = built([found(r"C:\temp\x.sys", "dropped")], read=reads({r"C:\temp\x.sys": TINY}),
                   now="2026-11-29T08:00:00Z")[0]
    fresh = built([found(r"C:\x.sys", "loaded", service="x", base=0x1000, size=0x2000)],
                  read=reads({r"C:\x.sys": TINY}),
                  verify=verifier(signer="Acme", tbs="bb" * 20, status="Valid"))[0]
    merged = merge([stored, fresh])
    assert len(merged) == 1 and merged[0]["source"] == "dropped"
    assert merged[0]["analyzed_at"] == NOW                  # the record was last looked at then
    assert merged[0]["loaded"]["service"] == "x"
    # the signature is the answer that found a signer, and `signer` is that same
    # answer's - a record whose two halves disagreed would be shown both ways
    assert merged[0]["signer"] == "Acme" and merged[0]["signature"]["signer"] == "Acme"
    assert merged[0]["signature"]["tbs"] == "bb" * 20


def test_a_record_survives_json_and_merging_it_again_changes_nothing():
    """The store writes a record as JSON and reads it back to merge a new inventory
    into it, so a record holds nothing JSON does not (no tuple, no set) and merging
    is idempotent - a path the file system spells in another case included."""
    rec = built([found(r"C:\Windows\System32\drivers\tiny.sys", "loaded", service="tiny",
                       base=0x1000, size=0x2000)],
                read=reads({r"C:\Windows\System32\drivers\tiny.sys": TINY}),
                catalog=catalog_of(TINY_SHA256),
                policy=policy_of('<Deny ID="ID_DENY_H" Hash="%s" />' % ("ab" * 32)),
                verify=verifier(signer="Acme", tbs="bb" * 20, status="Valid"))[0]
    stored = json.loads(json.dumps(rec))
    assert stored == rec
    again = dict(stored, paths=[r"c:\windows\system32\DRIVERS\tiny.sys"])
    assert merge([stored, again]) == [rec]


# --- the LOGS source ------------------------------------------------------------------------

def test_log_events_expose_the_searchable_fields():
    record = built([found()], catalog=catalog_of(TINY_SHA256),
                   verify=verifier(signer="Acme", tbs="bb" * 20, status="Valid"))[0]
    ev = log_events(record)[0]
    assert {"sha256", "name", "signer", "blocklist", "severity"} <= set(ev["fields"])
    assert (ev["time"], ev["fields"]["sha256"]) == (NOW, TINY_SHA256)
    assert "a.sys" in ev["message"]
    # the search makes a field=value of a scalar; a dict is text nothing can be searched by
    for name, value in ev["fields"].items():
        assert value is None or isinstance(value, (str, int, bool)), name


def test_the_provenance_is_a_field_a_query_can_reach(): # Ruling 18
    """`driver_source` and not `source`: log_search resolves `id`, `time`, `source` and
    `message` (and the aliases `sourcetype`, `index`, `_time`, `_raw`) off the event
    before it looks in `fields`, so a field of one of those names sits in every row and no
    query reaches it - `source=loaded` would answer "no results" and look like an answer.
    And the provenance is what the inventory works hardest to get right: a driver
    reachable only through its service key is the BYOVD row this tab exists for.
    """
    import log_search                      # noqa: WPS433 - after conftest set sys.path
    record = built([found(r"C:\a.sys", "loaded", base=0x1000, size=0x8000)],
                   catalog=catalog_of(TINY_SHA256))[0]
    for event in log_events(record):
        assert event["fields"]["driver_source"] == "loaded"
        shadowed = set(event["fields"]) & set(log_search._TOP_LEVEL)
        assert not shadowed, shadowed


def test_a_known_vulnerable_driver_no_rule_blocks_is_the_high_event():
    """The BYOVD finding: in the catalog, and `allowed` - which means no deny rule
    matched, never "not blocked". That is the one event of this tab worth a high
    severity, and the catalog hit is its own event."""
    record = built([found()], catalog=catalog_of(TINY_SHA256),
                   policy=policy_of('<Deny ID="ID_DENY_H" Hash="%s" />' % ("ab" * 32)))[0]
    events = [e for e in log_events(record) if e["fields"]["finding"] != "permissive_device"]
    assert [e["fields"]["finding"] for e in events] == ["driver_found", "known_vulnerable_driver"]
    assert {e["fields"]["severity"] for e in events} == {"high"}
    assert events[1]["fields"]["catalog_id"] == "entry-tiny"
    assert "no deny rule" in events[1]["message"]


def test_a_blocked_driver_is_not_the_byovd_finding():
    record = built([found()], catalog=catalog_of(TINY_SHA256),
                   policy=policy_of(f'<Deny ID="ID_DENY_AUTH" Hash="{AUTHENTICODE_SHA256}" />'))[0]
    events = [e for e in log_events(record) if e["fields"]["finding"] != "permissive_device"]
    assert {e["fields"]["severity"] for e in events} == {"low"}
    assert events[1]["fields"]["rule_id"] == "ID_DENY_AUTH"
    assert "blocked" in events[1]["message"]


def test_an_unknown_state_is_never_logged_as_clean_and_names_its_cause():
    """`unknown` has three causes and none of them is "clean". The two a catalog hit
    can have are told apart, because a policy that was read and said nothing about
    this driver is not the same as having no policy at all."""
    no_policy = built([found()], catalog=catalog_of(TINY_SHA256), policy=None)[0]
    nothing_comparable = built([found()], catalog=catalog_of(TINY_SHA256),
                               policy=policy_of('<Deny ID="ID_DENY_ODD" Hash="AABB" />'))[0]
    for record in (no_policy, nothing_comparable):
        events = log_events(record)
        assert {e["fields"]["severity"] for e in events} == {"medium"}
        assert "allowed" not in events[1]["message"] and "blocked" not in events[1]["message"]
    assert "no policy" in log_events(no_policy)[1]["message"]
    assert "could be compared" in log_events(nothing_comparable)[1]["message"]


def test_a_driver_the_catalog_does_not_know_is_one_event():
    record = built([found()])[0]
    events = [e for e in log_events(record) if e["fields"]["finding"] != "permissive_device"]
    assert [e["fields"]["finding"] for e in events] == ["driver_found"]
    assert events[0]["fields"]["severity"] == "low"


def test_the_byovd_severity_asks_the_record_s_own_catalog_entry():
    """`high` is "the catalog knows this driver and no rule stopped it" and the ladder is
    read off a record - a stored one, one a later matcher built. `allowed` alone used to be
    enough, on the strength of an invariant in `driver_catalog`; a record with no catalog
    entry then scored as the loudest finding the tab has."""
    record = built([found()], catalog=catalog_of(TINY_SHA256),
                   policy=policy_of('<Deny ID="ID_DENY_H" Hash="%s" />' % ("ab" * 32)))[0]
    assert record["blocklist"]["state"] == "allowed"
    assert log_events(record)[0]["fields"]["severity"] == "high"
    assert log_events(dict(record, catalog=None))[0]["fields"]["severity"] == "low"


def test_every_annotation_of_this_module_names_something():
    """`from __future__ import annotations` makes an annotation a string, so an undefined
    name in one raises nowhere until somebody resolves it - which `get_type_hints` does,
    and which a tool that reads the record's shape would. `Mapping` was such a name."""
    import typing

    import driver_record
    for name in dir(driver_record):
        value = getattr(driver_record, name)
        if callable(value) and getattr(value, "__module__", None) == "driver_record":
            typing.get_type_hints(value)


def test_the_posture_of_an_event_is_the_switches_it_was_found_under():
    """A field is searchable where its value is a scalar, and the posture is a dict -
    so the event names the switches that are on, and the record keeps the whole of
    it."""
    record = built([found()], posture={"testsigning": True, "hvci": False, "debug": True})[0]
    assert log_events(record)[0]["fields"]["posture"] == "debug,testsigning"


def test_a_record_without_bytes_is_still_an_event_that_says_so():
    """A file that could not be read is a record, so it is a line in the log too -
    and the line says what happened instead of claiming a driver was examined."""
    record = built([found(r"C:\gone.sys", "loaded", base=0x1000, state="missing",
                          detail="no file at this path")])[0]
    events = log_events(record)
    assert len(events) == 1 and events[0]["fields"]["state"] == "missing"
    assert "gone.sys" in events[0]["message"] and "missing" in events[0]["message"]


# --- the import pass in the record (Plan B, Task 3) -----------------------------------------

def with_flags(record, *flags):
    """`record` with findings made by hand: the one finding tiny.sys has is not the loudest."""
    return dict(record, flags=list(flags))


MEMORY = driver_static.make_flag("memory_primitive", "high", "MmMapIoSpace is imported.", 0x140001010,
                                 why="it maps physical memory", basis="import", api="MmMapIoSpace")


def test_the_record_carries_the_import_findings():
    rec = built([found()])[0]
    assert [f["type"] for f in rec["flags"]] == ["permissive_device"]
    imports = rec["static"]["imports"]
    assert imports["state"] == "done" and rec["static"]["code"]["state"] == "not_run"
    assert set(imports) == {"state", "detail", "limits", "analyzed_at", "posture"}
    assert imports["limits"] and (imports["analyzed_at"], imports["posture"]) == (NOW, POSTURE)
    imports["posture"]["hvci"] = "changed"                   # a copy: the record's own posture is not it
    assert rec["posture"]["hvci"] is False


def test_a_missing_file_has_no_import_pass():
    rec = built([found(r"C:\gone.sys", state="missing", detail="no file at this path")])[0]
    assert rec["static"]["imports"]["state"] == "not_run" and rec["flags"] == []
    assert rec["static"]["imports"]["detail"] == "no file at this path"
    assert rec["static"]["code"] == NOT_RUN


def test_a_read_that_fails_has_no_import_pass_and_names_the_failure():
    rec = built([found()], read=reads(unreadable=(r"C:\a.sys",)))[0]
    assert rec["static"]["imports"]["state"] == "not_run"
    assert "access is denied" in rec["static"]["imports"]["detail"]


def test_a_file_that_is_no_driver_is_a_skipped_import_pass_with_the_reason():
    rec = built([found(r"C:\x.sys")], read=reads({r"C:\x.sys": RENAMED}))[0]
    assert rec["flags"] == [] and rec["static"]["imports"]["state"] == "skipped"
    assert rec["static"]["imports"]["detail"] == rec["kind_detail"]
    assert rec["static"]["imports"]["analyzed_at"] == NOW


def test_not_run_is_the_pass_state_and_no_record_shares_it():
    assert NOT_RUN == {"state": "not_run", "detail": None, "limits": [], "analyzed_at": None, "posture": None}
    first, second = built([found(r"C:\g1.sys", state="missing", detail="gone"),
                           found(r"C:\g2.sys", state="missing", detail="gone")])
    assert first["static"]["code"] == NOT_RUN and first["static"]["code"] is not NOT_RUN
    assert first["static"]["code"] is not second["static"]["code"]
    first["static"]["code"]["limits"].append("changed")
    assert NOT_RUN["limits"] == [] and second["static"]["code"]["limits"] == []


def test_the_signature_carries_its_facts():
    sig = built([found()])[0]["signature"]
    assert sig["revocation"] == "not_checked"
    assert sig["certificates"] == [] and sig["facts_detail"]
    assert (sig["valid_at_signing"], sig["expired_now"], sig["sha1_only"]) == (None, None, None)
    assert sig["status"] == "NotSigned"                       # the verifier's keys are still there
    assert {"signer", "publisher", "tbs", "tbs_candidates", "signed_at", "detail"} <= set(sig)


def test_the_signature_facts_are_read_with_the_signing_time_of_the_verifier(monkeypatch):
    seen = []

    def facts(data, *, signed_at, now):
        seen.append((data, signed_at, now))
        return {"certificates": [], "valid_at_signing": True, "expired_now": False, "sha1_only": False,
                "revocation": "not_checked", "facts_detail": None}
    monkeypatch.setattr(driver_static, "signature_facts", facts)
    sig = built([found()], verify=verifier(signer="Acme", signed_at="2013-04-01T00:00:00Z"))[0]["signature"]
    assert seen == [(TINY, "2013-04-01T00:00:00Z", NOW)]
    assert sig["valid_at_signing"] is True and sig["signer"] == "Acme"


def test_a_file_with_no_bytes_still_has_the_signature_keys_and_says_why():
    sig = built([found(r"C:\gone.sys", state="missing", detail="no file at this path")])[0]["signature"]
    assert sig["certificates"] == [] and sig["revocation"] == "not_checked"
    assert (sig["valid_at_signing"], sig["expired_now"], sig["sha1_only"]) == (None, None, None)
    assert "no bytes" in sig["facts_detail"] and "not verified" in sig["facts_scope"]


def test_a_signature_fact_that_raises_is_a_detail_and_not_the_run(monkeypatch):
    def facts(data, *, signed_at, now):
        raise ValueError("boom")
    monkeypatch.setattr(driver_static, "signature_facts", facts)
    sig = built([found()])[0]["signature"]
    assert sig["certificates"] == [] and "boom" in sig["facts_detail"] and "not verified" in sig["facts_scope"]


def test_an_import_pass_that_raises_is_a_failed_pass_and_not_the_run(monkeypatch):
    def broken(data):
        raise RuntimeError("boom")
    monkeypatch.setattr(driver_static, "import_pass", broken)
    rec = built([found()])[0]
    assert rec["flags"] == [] and rec["static"]["imports"]["state"] == "failed"
    assert "boom" in rec["static"]["imports"]["detail"]


def test_the_record_with_its_static_state_survives_json():
    rec = built([found()])[0]
    assert json.loads(json.dumps(rec)) == rec


def test_merge_keeps_the_static_state_of_the_record_that_names_the_merge():
    dropped = built([found(r"C:\temp\x.sys", "dropped")], read=reads({r"C:\temp\x.sys": TINY}),
                    now="2026-11-29T08:00:00Z", posture={"hvci": True})[0]
    loaded = built([found(r"C:\x.sys", "loaded", base=0x1000, size=0x2000)],
                   read=reads({r"C:\x.sys": TINY}))[0]
    merged = merge([loaded, dropped])[0]
    assert merged["source"] == "dropped"
    assert merged["static"] == dropped["static"] and merged["flags"] == dropped["flags"]
    assert merged["static"]["imports"]["analyzed_at"] == "2026-11-29T08:00:00Z"
    assert merged["static"]["imports"]["posture"] == {"hvci": True}


def test_merge_does_not_let_a_weaker_row_overwrite_or_union_the_static_state():
    strong = built([found(r"C:\temp\x.sys", "dropped")], read=reads({r"C:\temp\x.sys": TINY}))[0]
    weak = json.loads(json.dumps(built([found(r"C:\x.sys", "disk")], read=reads({r"C:\x.sys": TINY}))[0]))
    weak["flags"] = [MEMORY]
    weak["static"]["code"] = {"state": "done", "detail": None, "limits": [], "analyzed_at": NOW, "posture": None}
    merged = merge([weak, strong])[0]
    assert [f["type"] for f in merged["flags"]] == ["permissive_device"]
    assert merged["static"]["code"]["state"] == "not_run"


def test_a_stored_record_from_before_the_import_pass_takes_the_pair_of_the_fresh_one():
    old = json.loads(json.dumps(built([found(r"C:\temp\x.sys", "dropped")],
                                      read=reads({r"C:\temp\x.sys": TINY}))[0]))
    del old["static"]
    old["flags"] = []
    fresh = built([found(r"C:\x.sys", "disk")], read=reads({r"C:\x.sys": TINY}))[0]
    merged = merge([old, fresh])[0]
    assert merged["source"] == "dropped"
    assert merged["static"] == fresh["static"] and merged["flags"] == fresh["flags"]
    assert "static" not in merge([old])[0]


def test_the_first_log_event_is_still_the_find():                       # Entscheidung 8
    record = with_flags(built([found()])[0], MEMORY)
    events = log_events(record)
    assert events[0]["fields"]["finding"] == "driver_found"
    assert events[0]["fields"]["severity"] == "low"      # the BYOVD ladder, whatever the flags say


def test_every_flag_is_a_searchable_event_with_its_own_severity():
    record = with_flags(built([found()])[0], MEMORY)
    ev = [e for e in log_events(record) if e["fields"]["finding"] == "memory_primitive"]
    assert len(ev) == 1
    fields = ev[0]["fields"]
    assert fields["severity"] == "high" and fields["address"] == "0x140001010"
    assert fields["api"] == "MmMapIoSpace" and fields["sha256"] == TINY_SHA256
    assert "needs_corroboration" not in fields
    assert ev[0]["time"] == NOW and "MmMapIoSpace" in ev[0]["message"]


def test_the_events_of_tiny_are_the_find_and_its_one_lead():
    events = log_events(built([found()])[0])
    assert [e["fields"]["finding"] for e in events] == ["driver_found", "permissive_device"]
    lead = events[1]["fields"]
    assert lead["severity"] == "medium" and lead["needs_corroboration"] is True
    assert lead["api"] == "IoCreateDevice" and lead["address"].startswith("0x")


def test_the_flag_events_come_after_the_catalog_event():
    record = built([found()], catalog=catalog_of(TINY_SHA256))[0]
    assert [e["fields"]["finding"] for e in log_events(record)] == \
        ["driver_found", "known_vulnerable_driver", "permissive_device"]


def test_flag_events_fields_are_scalars_and_none_is_a_reserved_name():
    import log_search
    record = with_flags(built([found()], catalog=catalog_of(TINY_SHA256))[0], MEMORY,
                        driver_static.make_flag("no_access_check", "medium", "d", 0x140001020, why="w",
                                                basis="import", needs_corroboration=True,
                                                primitive="MmMapIoSpace", checks_looked_for=["SeAccessCheck"]))
    for event in flag_events(record, record["flags"], NOW):
        assert not set(event["fields"]) & set(log_search._TOP_LEVEL)
        for name, value in event["fields"].items():
            assert value is None or isinstance(value, (str, int, bool)), name


def test_a_flag_event_without_an_api_has_no_api_field():
    flag = driver_static.make_flag("permissive_device", "high", "d", 0x140002000, why="w", basis="string",
                                   sddl="D:(A;;GA;;;WD)")
    event = flag_events(built([found()])[0], [flag], NOW)[0]
    assert "api" not in event["fields"] and event["fields"]["finding"] == "permissive_device"


def test_flag_events_take_the_time_they_are_given():
    event = flag_events(built([found()])[0], [MEMORY], "2027-01-01T00:00:00Z")[0]
    assert event["time"] == "2027-01-01T00:00:00Z"


def test_a_stored_record_without_flags_has_no_flag_events():
    record = dict(built([found()])[0])
    del record["flags"]
    assert [e["fields"]["finding"] for e in log_events(record)] == ["driver_found"]


def test_without_cryptography_the_signature_facts_say_so_and_the_import_pass_still_runs(monkeypatch):
    monkeypatch.setattr(driver_static, "x509", None)
    rec = built([found()])[0]
    assert rec["signature"]["certificates"] == [] and "cryptography" in rec["signature"]["facts_detail"]
    assert rec["static"]["imports"]["state"] == "done" and rec["flags"]


# --- what reaches LOGS of the static findings ----------------------------------------------------

LOW_MODEL = driver_static.make_flag("model_primitive", "low", "ZwCreateFile is imported.", 0x140001030,
                                    why="w", basis="import", api="ZwCreateFile")
LOW_KEY = driver_static.make_flag("model_primitive", "low", "ZwOpenKey is imported.", 0x140001038,
                                  why="w", basis="import", api="ZwOpenKey")


def test_low_flags_are_folded_into_one_summary_event():
    events = flag_events(built([found()])[0], [LOW_MODEL, LOW_KEY], NOW)
    assert len(events) == 1
    fields = events[0]["fields"]
    assert fields["finding"] == "static_findings" and fields["severity"] == "low"
    assert fields["flags_low"] == 2 and fields["flags_high"] == 0 and fields["flags_medium"] == 0
    assert fields["flags_model_primitive"] == 2
    for name, value in fields.items():
        assert value is None or isinstance(value, (str, int, bool)), name


def test_medium_and_high_flags_are_one_event_each_and_low_ones_one_more():
    events = flag_events(built([found()])[0], [MEMORY, LOW_MODEL, LOW_KEY], NOW)
    assert [e["fields"]["finding"] for e in events] == ["memory_primitive", "static_findings"]
    assert events[1]["fields"]["flags_high"] == 1 and events[1]["fields"]["flags_low"] == 2


def test_no_low_flag_means_no_summary_event():
    assert [e["fields"]["finding"] for e in flag_events(built([found()])[0], [MEMORY], NOW)] == ["memory_primitive"]
    assert flag_events(built([found()])[0], [], NOW) == []


def test_an_inventory_of_a_driver_with_only_low_flags_logs_one_summary_event():
    record = with_flags(built([found()])[0], LOW_MODEL, LOW_KEY)
    assert [e["fields"]["finding"] for e in log_events(record)] == ["driver_found", "static_findings"]


def test_a_malformed_stored_flag_is_skipped_not_raised():
    record = with_flags(built([found()])[0], {"severity": "high"}, {"type": "x", "severity": "high"},
                        "not a flag", MEMORY)
    events = flag_events(record, record["flags"], NOW)
    assert [e["fields"]["finding"] for e in events] == ["memory_primitive"]


def test_severity_is_the_ladder_read_off_the_record():
    record = with_flags(built([found()])[0], {"broken": True})
    assert driver_record.severity(record) == "low"
    assert driver_record.severity(built([found()], catalog=catalog_of(TINY_SHA256))[0]) in ("high", "medium")


def test_build_calls_check_before_every_row():
    """The same cooperative deadline as `collect`: one check before each row is read."""
    read_paths = []
    files = reads({r"C:\a.sys": TINY, r"C:\b.sys": RENAMED})

    def read(path):
        read_paths.append(path)
        return files(path)
    seen = []
    built([found(r"C:\a.sys"), found(r"C:\b.sys")], read=read,
          check=lambda: seen.append(len(read_paths)))
    assert seen == [0, 1]


def test_a_check_that_raises_stops_build_before_the_next_row():
    read_paths = []
    files = reads({r"C:\a.sys": TINY, r"C:\b.sys": RENAMED})

    def read(path):
        read_paths.append(path)
        return files(path)

    def check():
        if read_paths:
            raise TimeoutError("past the deadline")
    try:
        built([found(r"C:\a.sys"), found(r"C:\b.sys")], read=read, check=check)
    except TimeoutError:
        pass
    else:
        raise AssertionError("the check's exception was swallowed")
    assert read_paths == [r"C:\a.sys"]
