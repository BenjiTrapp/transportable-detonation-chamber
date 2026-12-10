"""The routes of the DRIVERS tab, the record store and the posture read (webui/app.py).

What is tested here is the wiring: the four pure modules are held to their own
contracts in test_driver_{policy,catalog,inventory,record}.py, and these tests are
about what `app.py` adds around them - the routes, the store a record survives a
restart in, the posture every record is stamped with, and the adapter that keeps
one failed source enumeration from taking the whole inventory with it.

What is *not* tested here, and cannot be: the ctypes fetcher
(`_Win32DriverReader`) and the PowerShell signature batch. Both only answer on
Windows, and on this machine they refuse with a reason - which is itself a state
these tests hold them to. Everything that can be reached without Windows is kept
out of them and tested on its own: the `ImagePath` shapes in
`_driver_resolve_path`, the per-source catch in `_DriverSources`, and the
decoding of a module buffer.
"""

import copy
import ctypes
import hashlib
import json
import ntpath
import os
import struct
import subprocess
import threading
import time

import pytest

import driver_inventory
from app import _normalize_scan

SAMPLES = os.path.join(os.path.dirname(__file__), "samples", "drivers")
POSTURE_FIELDS = {"secure_boot", "hvci", "blocklist", "testsigning", "kernel_debug", "makemeppl"}


def read_bytes(name):
    with open(os.path.join(SAMPLES, name), "rb") as f:
        return f.read()


TINY = read_bytes("tiny.sys")                   # a native image that imports ntoskrnl.exe
RENAMED = read_bytes("renamed.sys")             # a PE that is simply not a driver
TINY_SHA256 = hashlib.sha256(TINY).hexdigest()

LOADED = r"C:\Windows\System32\drivers\tiny.sys"
DROPPED = r"C:\Users\analyst\AppData\Local\Temp\tiny.sys"

# --- the signer of a driver, as a policy denies one ---------------------------------------------
#
# samples/drivers/signer.pem is the certificate "Microsoft Windows Third Party Component CA 2014"
# (see make_driver_samples.py for where it comes from). The three constants below are not computed
# here: the first is the value Microsoft's own published blocklist carries for this certificate
# (`<CertRoot Type="TBS" Value="D8BE9E4D...CF0AE" />` in DriverPolicy_Enforced.xml, version
# 10.0.29545.0, where it stands under 14 of the 217 signer rules), which is what makes the test of
# `_tbs_hash` a check against Microsoft's ground truth rather than against the library the
# implementation uses. The other two are the same TBS bytes under the other two lengths a rule
# carries, and the certificate's thumbprint - the digest of the *whole* certificate, which is the
# value a TBS hash is confused with and which this one must not be.
SIGNER_TBS_SHA256 = "d8be9e4d9074088ef818bc6f6fb64955e90378b2754155126feebbbd969cf0ae"
SIGNER_TBS_SHA1 = "0c5e5f24590b53bc291e28583acb78e5adc95601"
SIGNER_TBS_SHA384 = ("260ad59ba706420f68ba212931153bd89f760c464b21be55fba9d014fff32240"
                     "7859d4ebfb78ea9a3330f60dc9821a63")
SIGNER_THUMBPRINT = "1906dcf62629b563252c826fdd874efceb6856c6"
SIGNER_DER_SHA256 = "a0f259a07039908eeb943e223fdf996e5e1e131d9aa6a602ff4672f7b9298aee"
SIGNER_SUBJECT = "CN=Microsoft Windows Third Party Component CA 2014"


def certificate_der(name="signer.pem"):
    """The DER bytes of a PEM certificate beside this file.

    PEM is what the fixture is kept as - text, which anybody can read with any tool - and
    the DER it decodes to is the certificate's own bytes, byte for byte: nothing is
    re-encoded here, so a hash over them is a hash over what the CA published.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    with open(os.path.join(SAMPLES, name), "rb") as fh:
        certificate = x509.load_pem_x509_certificate(fh.read())
    return certificate.public_bytes(serialization.Encoding.DER)


def tbs_of(der):
    """The TBSCertificate of a DER certificate, sliced out by hand: the first element of
    the outer SEQUENCE, header included.

    A second implementation on purpose. The expectation of a test about a digest must not
    come out of the same library the code under test uses, or the test says only that the
    library agrees with itself - so this walks the two DER tag-length headers itself and
    nothing of `cryptography` is involved.
    """
    def header(at):
        length, head = der[at + 1], 2
        if length & 0x80:                       # a long form length: n bytes of it follow
            count = length & 0x7F
            length = int.from_bytes(der[at + 2:at + 2 + count], "big")
            head = 2 + count
        return der[at], head, length

    tag, head, _ = header(0)                    # Certificate ::= SEQUENCE
    assert tag == 0x30, hex(tag)
    tag, inner_head, inner_length = header(head)       # its first element: TBSCertificate
    assert tag == 0x30, hex(tag)
    return der[head:head + inner_head + inner_length]


def leaf_der(issuer):
    """A DER certificate that names `issuer` as its issuer: the leaf of a chain.

    Made here rather than kept as a fixture, because a chain under the real certificate
    this file carries cannot be made at all - a CA's key is not in a repository. Nothing
    of a TBS hash depends on the signature being one that verifies: the hash is over the
    bytes the issuer signed, and this certificate carries those bytes like any other.
    """
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Example Driver Publisher")])
    since = datetime.datetime(2020, 1, 1, tzinfo=datetime.timezone.utc)
    certificate = (x509.CertificateBuilder()
                   .subject_name(subject).issuer_name(issuer)
                   .public_key(key.public_key()).serial_number(0x4242)
                   .not_valid_before(since).not_valid_after(since + datetime.timedelta(days=365))
                   .sign(key, hashes.SHA256()))
    return certificate.public_bytes(serialization.Encoding.DER)


def issuer_name(der):
    """The subject of a DER certificate, as the issuer field of a certificate under it."""
    from cryptography import x509
    return x509.load_der_x509_certificate(der).subject


def pkcs7_blob(*certificates):
    """A PKCS#7 SignedData carrying `certificates` and nothing else.

    What the attribute certificate table of a signed image holds. It is written out here
    instead of being signed with a key: the code under test reads the certificates out of
    the blob and verifies nothing, and a hand-written envelope keeps the fixture
    deterministic. `openssl pkcs7 -print_certs` reads it.
    """
    def element(tag, body):
        if len(body) < 0x80:
            return bytes([tag, len(body)]) + body
        count = (len(body).bit_length() + 7) // 8
        return bytes([tag, 0x80 | count]) + len(body).to_bytes(count, "big") + body

    signed_data = element(0x30,
                          element(0x02, b"\x01")                       # version
                          + element(0x31, b"")                         # digestAlgorithms
                          + element(0x30, element(0x06, bytes([42, 134, 72, 134, 247, 13, 1, 7, 1])))
                          + element(0xA0, b"".join(certificates))      # [0] certificates
                          + element(0x31, b""))                        # signerInfos
    return element(0x30, element(0x06, bytes([42, 134, 72, 134, 247, 13, 1, 7, 2]))
                   + element(0xA0, signed_data))


def signed_pe(data, *certificates):
    """`data` with an attribute certificate table appended that carries `certificates`.

    What `signtool` leaves behind: one WIN_CERTIFICATE of revision 2 and type
    PKCS_SIGNED_DATA at the end of the file, and the certificate table's entry in the
    data directory pointing at it by *file offset* (the one directory that is not an
    RVA). The Authenticode digest of the image is unchanged by it, which is the point of
    cutting the table out of that digest - test_driver_record.py holds that side.
    """
    import pefile
    image = pefile.PE(data=data, fast_load=True)
    directory = image.OPTIONAL_HEADER.DATA_DIRECTORY[4].get_file_offset()
    image.close()
    out = bytearray(data)
    out += bytes(-len(out) % 8)
    at = len(out)
    blob = pkcs7_blob(*certificates)
    entry = struct.pack("<IHH", 8 + len(blob), 0x0200, 0x0002) + blob
    entry += bytes(-len(entry) % 8)
    out += entry
    out[directory:directory + 8] = struct.pack("<II", at, len(entry))
    return bytes(out)


SIGNER_DER = certificate_der()
SIGNED = signed_pe(TINY, SIGNER_DER)            # tiny.sys, signed under the certificate above
SIGNED_SHA256 = hashlib.sha256(SIGNED).hexdigest()
SIGNED_PATH = r"C:\Windows\System32\drivers\signed.sys"


class FakeMachine(driver_inventory.SystemReader):
    """A Windows box as data: what `_DriverSources` reads this machine through.

    `files` maps a path to its bytes; `modules`, `services` and `disk` are the three
    system sources, each named by path. A source in `fails` raises when it is
    enumerated, which is what `_DriverSources` has to survive. `missing` names a path
    the sources claim and the file system does not have.
    """

    def __init__(self, *, files=None, modules=(), services=(), disk=(), fails=(), missing=()):
        self.files = {path.lower(): data for path, data in (files or {}).items()}
        self.modules, self.services, self.disk = list(modules), list(services), list(disk)
        self.fails, self.missing = set(fails), {path.lower() for path in missing}
        self.reads = []

    def _fail(self, source):
        if source in self.fails:
            raise OSError(f"{source} cannot be enumerated here")

    def kernel_modules(self):
        self._fail("kernel_modules")
        return [{"name": ntpath.basename(path), "path": path, "base": 0xFFFFF80012340000, "size": 0x8000}
                for path in self.modules]

    def kernel_services(self):
        self._fail("kernel_services")
        return [{"service": ntpath.basename(path)[:-4], "image_path": path, "start": 3}
                for path in self.services]

    def driver_files(self):
        self._fail("driver_files")
        return list(self.disk)

    def read_file(self, path):
        self.reads.append(path)
        if self.stat(path) is None:
            raise FileNotFoundError(path)
        return self.files[path.lower()]

    def stat(self, path):
        if path.lower() in self.missing or path.lower() not in self.files:
            return None
        return {"size": len(self.files[path.lower()])}


def machine(**kwargs):
    """A box with tiny.sys loaded from System32, registered as a service and on disk."""
    files = {LOADED: TINY}
    files.update(kwargs.pop("files", None) or {})
    for source, default in (("modules", [LOADED]), ("services", [LOADED]), ("disk", [LOADED])):
        kwargs.setdefault(source, default)
    return FakeMachine(files=files, **kwargs)


def catalog_file(path, *digests, entry_id="entry-tiny", name="tiny.sys"):
    """A LOLDrivers catalog on disk that knows one sample, by the digests given."""
    sample = {"Filename": name, "Publisher": "Example Driver Publisher"}
    for digest in digests:
        sample[{64: "SHA256", 40: "SHA1", 32: "MD5"}[len(digest)]] = digest
    path.write_text(json.dumps([{"Id": entry_id, "Tags": [name], "Category": "vulnerable driver",
                                 "Commands": {"Command": f"sc.exe create {entry_id}"},
                                 "KnownVulnerableSamples": [sample]}]), encoding="utf-8")
    return str(path)


def policy_file(path, *rules, signers=(), narrowed=(), publishers=(), references=()):
    """A Code Integrity policy on disk that denies what the `<Deny .../>` fragments say,
    the certificate roots `signers` names outright, the roots `narrowed` names for one set
    of file attributes, and the `(root, publisher)` pairs of `publishers` for one publisher.

    A denied signer is two halves in a policy: a `<Signer>` with its `<CertRoot>`, and a
    `<DeniedSigner>` of a signing scenario that references it - a `<Signer>` nothing
    denies is one the policy allows, which is why `driver_policy` wants both. What stands
    beside the root is what narrows the rule below it: 198 of the 217 signer rules of
    Microsoft's published list carry such a narrowing, and such a rule denies that
    vendor's files under the root and not the root itself.

    The two narrowings are not the same thing to a record. A `<FileAttribRef>` (167 of the
    live rules) names a set of file attributes, which a record carries nothing to answer -
    the rule is compared with nothing. A `<CertPublisher>` alone (20 of them) names the
    publisher of the leaf certificate, which the signature reports - so the rule is
    compared by root **and** publisher.

    `references` are the `RuleID`s the driver scenario references by `<FileRuleRef>`, which
    is what makes a file rule one Code Integrity enforces. Empty writes no references at
    all, as a policy fragment has none - and then every file rule counts as enforced,
    because a policy that references nothing says nothing about enforcement.
    """
    denied = "".join(f'<Signer ID="ID_SIGNER_{at}" Name="Example Vendor Code Signing">'
                     f'<CertRoot Type="TBS" Value="{tbs}" /></Signer>'
                     for at, tbs in enumerate(signers))
    denied += "".join(f'<Signer ID="ID_SIGNER_N{at}" Name="Example Class 3 Code Signing CA">'
                      f'<CertRoot Type="TBS" Value="{tbs}" />'
                      '<FileAttribRef RuleID="ID_FILEATTRIB_VULNDRV" /></Signer>'
                      for at, tbs in enumerate(narrowed))
    denied += "".join(f'<Signer ID="ID_SIGNER_P{at}" Name="Example Class 3 Code Signing CA">'
                      f'<CertRoot Type="TBS" Value="{tbs}" />'
                      f'<CertPublisher Value="{publisher}" /></Signer>'
                      for at, (tbs, publisher) in enumerate(publishers))
    identifiers = [f"ID_SIGNER_{at}" for at in range(len(signers))]
    identifiers += [f"ID_SIGNER_N{at}" for at in range(len(narrowed))]
    identifiers += [f"ID_SIGNER_P{at}" for at in range(len(publishers))]
    denied_signers = "<DeniedSigners>%s</DeniedSigners>" % "".join(
        f'<DeniedSigner SignerId="{at}" />' for at in identifiers) if identifiers else ""
    file_rules_ref = "<FileRulesRef>%s</FileRulesRef>" % "".join(
        f'<FileRuleRef RuleID="{at}" />' for at in references) if references else ""
    scenario = (f"<Signers>{denied}</Signers><SigningScenarios><SigningScenario Value=\"131\""
                ' ID="ID_SIGNINGSCENARIO_DRIVERS_1"><ProductSigners>'
                f"{file_rules_ref}{denied_signers}</ProductSigners></SigningScenario>"
                "</SigningScenarios>") if identifiers or references else ""
    path.write_text("<SiPolicy><FileRules>" + "".join(rules) + "</FileRules>" + scenario
                    + "</SiPolicy>", encoding="utf-8")
    return str(path)


def artifacts(tdc, monkeypatch, tmp_path, *, catalog=(), policy=(), signers=(), narrowed=(),
              publishers=(), references=()):
    """Point CATALOG_FILE and POLICY_FILE at files of this test's own."""
    monkeypatch.setattr(tdc, "CATALOG_FILE", catalog_file(tmp_path / "loldrivers.json", *catalog))
    monkeypatch.setattr(tdc, "POLICY_FILE",
                        policy_file(tmp_path / "policy.xml", *policy, signers=signers,
                                    narrowed=narrowed, publishers=publishers,
                                    references=references))


def inventory(tdc, monkeypatch, reader):
    """Run the inventory against `reader` instead of against this machine."""
    monkeypatch.setattr(tdc, "_win32_system_reader", lambda: reader)
    monkeypatch.setattr(tdc, "_save_scan_history", lambda history: None)
    return reader


def overrunning(tdc, monkeypatch, reader, seconds=0.4):
    """A run of `reader` that will not be finished when its request gives up: its listing
    of the disk is held up, and the timeout is shorter than that."""
    disk = reader.driver_files

    def slow():
        time.sleep(seconds)
        return disk()
    reader.driver_files = slow
    monkeypatch.setattr(tdc, "DRIVER_INVENTORY_TIMEOUT", 0.05)
    monkeypatch.setattr(tdc, "DRIVER_INVENTORY_GRACE", 0.05)
    return inventory(tdc, monkeypatch, reader)


def module_buffer(tdc, rows):
    """What `NtQuerySystemInformation(SystemModuleInformation)` writes, for the
    `(path, base, size)` rows given: a count, then that many module structures."""
    modules = (tdc._RTL_PROCESS_MODULE_INFORMATION * len(rows))()
    for slot, (path, base, size) in zip(modules, rows):
        slot.ImageBase, slot.ImageSize = base, size
        slot.FullPathName = path.encode("ascii")
        slot.OffsetToFileName = len(path) - len(ntpath.basename(path))
    at = tdc._RTL_PROCESS_MODULES.Modules.offset
    buffer = ctypes.create_string_buffer(at + ctypes.sizeof(modules))
    ctypes.memmove(buffer, ctypes.byref(ctypes.c_ulong(len(rows))), ctypes.sizeof(ctypes.c_ulong))
    ctypes.memmove(ctypes.addressof(buffer) + at, modules, ctypes.sizeof(modules))
    return buffer


# --- the posture of the box ---------------------------------------------------------------------


def test_posture_reports_every_field_even_when_nothing_can_be_read(tdc, client):
    d = client.get("/api/posture").get_json()
    assert POSTURE_FIELDS <= set(d)


def test_a_posture_field_nothing_could_read_is_none_with_a_reason(tdc, client):
    """A missing key would read as "off"; None with a reason beside it is a state."""
    d = client.get("/api/posture").get_json()
    for field in sorted(POSTURE_FIELDS):
        assert d[field] is None, field                 # nothing of it can be read off a Mac
        assert d["detail"][field], field               # and every field says why not
    assert d["read_at"]


def test_a_posture_switch_that_raises_is_a_reason_and_not_the_banner_s_fate(tdc):
    """Five switches still say what the box is doing when the sixth cannot be read, which
    is the only part of the posture read that can be held to anything off Windows."""
    assert tdc._posture_field(lambda: (True, "read from here"), "a switch") == (True, "read from here")
    value, detail = tdc._posture_field(lambda: 1 / 0, "the kernel debugger state")
    assert value is None
    assert detail == "the kernel debugger state could not be read: ZeroDivisionError: division by zero"


# --- the inventory, the list and the dossier ----------------------------------------------------


def test_drivers_is_empty_before_an_inventory_run(tdc, client):
    assert client.get("/api/drivers").get_json()["drivers"] == []


def test_inventory_stores_records_and_lists_them(tdc, client, monkeypatch, tmp_path):
    # SystemReader gefälscht, Katalog und Policy aus den Fixtures
    artifacts(tdc, monkeypatch, tmp_path, catalog=(TINY_SHA256,))
    inventory(tdc, monkeypatch, machine())
    assert client.post("/api/drivers/inventory").status_code == 200
    assert client.get("/api/drivers").get_json()["drivers"][0]["sha256"]


def test_a_record_survives_a_restart_through_the_result_store(tdc, client, monkeypatch, app_module):
    inventory(tdc, monkeypatch, machine())
    client.post("/api/drivers/inventory")
    sha = client.get("/api/drivers").get_json()["drivers"][0]["sha256"]
    app_module._driver_records = app_module._ResultStore(app_module.DRIVER_RESULTS_DIR, limit=600)
    assert client.get(f"/api/drivers/{sha}").status_code == 200


def test_an_unknown_sha256_is_404(tdc, client):
    assert client.get("/api/drivers/" + "ff" * 32).status_code == 404


def test_a_bad_sha256_is_400_not_404(tdc, client):
    assert client.get("/api/drivers/nope").status_code == 400


def test_the_dossier_is_the_whole_record_and_the_row_is_what_the_list_shows(
        tdc, client, monkeypatch, tmp_path):
    artifacts(tdc, monkeypatch, tmp_path, catalog=(TINY_SHA256,),
              policy=('<Deny ID="ID_DENY_OTHER" FileName="other.sys" />',))
    inventory(tdc, monkeypatch, machine())
    client.post("/api/drivers/inventory")
    row = client.get("/api/drivers").get_json()["drivers"][0]
    # the columns of the list: name, signer, BYOVD state, how many findings, loaded or not
    assert row["name"] == "tiny.sys" and row["source"] == "loaded" and row["flag_count"] == 1
    assert row["loaded"]["service"] == "tiny" and row["signer"] is None
    assert row["catalog"]["id"] == "entry-tiny" and row["blocklist"]["state"] == "allowed"
    assert row["severity"] == "high"               # in the catalog and no rule denies it: BYOVD
    record = client.get(f"/api/drivers/{TINY_SHA256}").get_json()["driver"]
    # one path claimed by three sources is one row under the strongest of them
    # (driver_inventory._merged); that a service points at it is in `loaded`
    assert record["paths"] == [LOADED] and record["sources"] == ["loaded"]
    assert record["kind"] == "wdm" and record["arch"] == "x64" and record["md5"]
    assert record["posture"] and record["analyzed_at"] == row["analyzed_at"]


def test_the_blocklist_dict_reaches_the_api_verbatim(tdc, client, monkeypatch, tmp_path):
    """`unknown` has three causes and only `policy_source` with an empty `basis` tells
    them apart, so the matcher's dict is passed through whole - in the row and in the
    dossier. `uncompared` travels with it: it is what the policy could not be asked, as
    `complete` is what this file could not answer."""
    artifacts(tdc, monkeypatch, tmp_path, catalog=(TINY_SHA256,),
              policy=('<Deny ID="ID_DENY_X" FileName="tiny.sys" />',))
    inventory(tdc, monkeypatch, machine())
    client.post("/api/drivers/inventory")
    row = client.get("/api/drivers").get_json()["drivers"][0]
    assert row["blocklist"] == {"state": "blocked", "rule_kind": "filename", "rule_id": "ID_DENY_X",
                                "policy_source": "xml", "basis": ["filename"], "complete": True,
                                "uncompared": []}
    assert client.get(f"/api/drivers/{TINY_SHA256}").get_json()["driver"]["blocklist"] == row["blocklist"]


def test_without_a_policy_the_state_is_unknown_and_names_no_source(tdc, client, monkeypatch, tmp_path):
    """The first of the three causes of `unknown`: there is no policy at all, which is
    told from "nothing could be compared" by `policy_source` being None."""
    artifacts(tdc, monkeypatch, tmp_path, catalog=(TINY_SHA256,))
    monkeypatch.setattr(tdc, "POLICY_FILE", str(tmp_path / "no-policy-here.xml"))
    inventory(tdc, monkeypatch, machine())
    client.post("/api/drivers/inventory")
    blocklist = client.get("/api/drivers").get_json()["drivers"][0]["blocklist"]
    assert blocklist["state"] == "unknown" and blocklist["policy_source"] is None
    assert blocklist["basis"] == [] and blocklist["complete"] is False


def test_a_driver_whose_file_is_gone_is_a_record_with_a_state(tdc, client, monkeypatch):
    """A service pointing at a file nobody can read is a row that says so: no digest,
    a state, and not a driver that was silently dropped."""
    inventory(tdc, monkeypatch, FakeMachine(services=[r"C:\temp\vanished.sys"]))
    assert client.post("/api/drivers/inventory").status_code == 200
    rows = client.get("/api/drivers").get_json()["drivers"]
    assert len(rows) == 1 and rows[0]["sha256"] is None
    assert rows[0]["state"] == "missing" and rows[0]["detail"] == "no file at this path"
    # a missing digest is no identity: the record is listed, and the dossier is for digests
    assert client.get("/api/drivers/" + rows[0]["id"]).status_code == 400


# --- a deny rule Code Integrity would not apply (the two Criticals of the fix wave) ------------


def test_a_deny_rule_no_signing_scenario_references_does_not_block_a_driver(
        tdc, client, monkeypatch, tmp_path):
    """Critical 1, end to end. Code Integrity enforces a file rule only where a signing
    scenario references it, and 50 of the 1713 `<Deny>` rules of Microsoft's published list
    (10.0.29545.0) are referenced from nowhere at all - the whole `ID_DENY_IOBITUNLOCKER_*`
    family, over a LOLDrivers entry (Cuba ransomware) that loads.

    Such a rule answered `blocked` with `severity: low` - the quiet state - and the tab
    printed "Code Integrity refuses to load it while the policy is in force" about a driver
    nothing stops. Now it is the BYOVD row it is, and the rule is named as one the policy
    could not be asked.
    """
    artifacts(tdc, monkeypatch, tmp_path, catalog=(TINY_SHA256,),
              policy=(f'<Deny ID="ID_DENY_IOBITUNLOCKER_3" Hash="{TINY_SHA256.upper()}" />',
                      '<Deny ID="ID_DENY_LIVE" FileName="notthis.sys" />'),
              references=("ID_DENY_LIVE",))
    inventory(tdc, monkeypatch, machine())
    client.post("/api/drivers/inventory")
    row = client.get("/api/drivers").get_json()["drivers"][0]
    assert row["blocklist"]["state"] == "allowed" and row["blocklist"]["rule_id"] is None
    assert row["blocklist"]["uncompared"] == ["unenforced"]
    assert row["severity"] == "high"          # the BYOVD finding, not a quiet `blocked`/`low`
    # and the policy still carries the rule: it is counted, not dropped
    assert client.get("/api/drivers/catalog").get_json()["policy"]["counts"] == {"hash": 1,
                                                                                 "filename": 1}


def test_a_file_name_rule_scoped_to_a_version_window_does_not_block_a_driver(
        tdc, client, monkeypatch, tmp_path):
    """Critical 2, end to end. `ID_DENY_KLMD` of the published list denies `klmd.sys` up to
    version 2.13.0.10, and Code Integrity reads that version out of the file's own version
    resource. A record carries neither a file version nor an original file name - and one
    live rule, `FileName="安全专用"`, is no name any file on disk has, which is what these
    values are - so a current Kaspersky `klmd.sys` read `blocked` by a rule that does not
    reach it while Code Integrity loads it.
    """
    path = r"C:\Windows\System32\drivers\klmd.sys"
    artifacts(tdc, monkeypatch, tmp_path, catalog=(TINY_SHA256,),
              policy=('<Deny ID="ID_DENY_KLMD" FileName="klmd.sys" MinimumFileVersion="0.0.0.0"'
                      ' MaximumFileVersion="2.13.0.10" />',
                      f'<Deny ID="ID_DENY_H" Hash="{"ab" * 32}" />'))
    inventory(tdc, monkeypatch, FakeMachine(files={path: TINY}, modules=[path], disk=[path]))
    client.post("/api/drivers/inventory")
    row = client.get("/api/drivers").get_json()["drivers"][0]
    assert row["name"] == "klmd.sys"
    assert row["blocklist"]["state"] == "allowed" and row["blocklist"]["rule_id"] is None
    assert row["blocklist"]["basis"] == ["sha256", "authenticode_sha256"]   # not `filename`
    assert row["blocklist"]["uncompared"] == ["filename_narrowed"]
    assert row["severity"] == "high"
    # an unscoped rule of the same name is compared and does block, as it always did
    artifacts(tdc, monkeypatch, tmp_path, catalog=(TINY_SHA256,),
              policy=('<Deny ID="ID_DENY_KLMD_ALL" FileName="klmd.sys"'
                      ' MinimumFileVersion="0.0.0.0"'
                      ' MaximumFileVersion="65535.65535.65535.65535" />',))
    client.post("/api/drivers/inventory")
    row = client.get("/api/drivers").get_json()["drivers"][0]
    assert row["blocklist"]["state"] == "blocked" and row["blocklist"]["rule_id"] == "ID_DENY_KLMD_ALL"
    # and so does the other shape Microsoft writes "every version" in: a lone
    # MinimumFileVersion is the range's *upper* end on a deny rule, so 65535.65535.65535.65535
    # alone reaches every version. Reading it as a lower bound made this row `allowed` about
    # a known-vulnerable driver the policy does block
    artifacts(tdc, monkeypatch, tmp_path, catalog=(TINY_SHA256,),
              policy=('<Deny ID="ID_DENY_KLMD_MIN" FileName="klmd.sys"'
                      ' MinimumFileVersion="65535.65535.65535.65535" />',))
    client.post("/api/drivers/inventory")
    row = client.get("/api/drivers").get_json()["drivers"][0]
    assert row["blocklist"]["state"] == "blocked"
    assert row["blocklist"]["rule_id"] == "ID_DENY_KLMD_MIN"
    assert row["blocklist"]["uncompared"] == []
    # while the same attribute at the floor denies only 0.0.0.0, i.e. nothing: not blocked,
    # and the gap named rather than a rule cited
    artifacts(tdc, monkeypatch, tmp_path, catalog=(TINY_SHA256,),
              policy=('<Deny ID="ID_DENY_KLMD_NOOP" FileName="klmd.sys"'
                      ' MinimumFileVersion="0.0.0.0" />',
                      f'<Deny ID="ID_DENY_H" Hash="{"ab" * 32}" />'))
    client.post("/api/drivers/inventory")
    row = client.get("/api/drivers").get_json()["drivers"][0]
    assert row["blocklist"]["state"] == "allowed" and row["blocklist"]["rule_id"] is None
    assert row["blocklist"]["uncompared"] == ["filename_narrowed"]


# --- a path a sample wrote is not a path this box opens ----------------------------------------


@pytest.mark.parametrize("image_path,resolved", [
    (r"\??\UNC\host\share\vuln.sys", r"\\host\share\vuln.sys"),
    (r"\\host\share\vuln.sys", r"\\host\share\vuln.sys"),
    (r"\\.\PhysicalDrive0", r"\\.\PhysicalDrive0"),
    ("C:\\temp\\vuln.sys\nC:\\Windows\\System32\\drivers\\tiny.sys", None),
])
def test_a_path_that_is_no_file_on_a_drive_of_this_box_is_never_opened(
        tdc, client, monkeypatch, image_path, resolved):
    """Every path of this tab comes out of a registry a detonated sample can write, and
    three shapes of it are not a driver file: a share, which `os.stat` would reach out to
    and authenticate against from inside the chamber; a device, which `isabs` calls
    absolute and which would be read up to 64 MB; and a path with a newline, which would
    put a second line into the list the signature batch hands PowerShell and make the real
    path's answer unfindable.

    Each is carried as `unreadable` with that as the reason - the row still names the path,
    because a driver service pointing at a share is a finding - and nothing is opened.
    """
    reader = inventory(tdc, monkeypatch, FakeMachine(services=[image_path]))
    assert client.post("/api/drivers/inventory").status_code == 200
    rows = client.get("/api/drivers").get_json()["drivers"]
    assert len(rows) == 1 and rows[0]["sha256"] is None
    assert rows[0]["state"] == "unreadable", rows[0]
    assert "not a path on a drive of this box" in rows[0]["detail"], rows[0]["detail"]
    assert reader.reads == [], "the path was opened"
    if resolved:
        assert rows[0]["paths"] == [resolved]


def test_the_path_guard_is_the_one_the_signature_batch_uses(tdc):
    """One predicate for both places: the row's state and the lines of the verify listing.
    A path with a newline in it would otherwise be two lines in that file."""
    assert tdc._driver_local(r"C:\Windows\System32\drivers\tiny.sys")
    for path in (r"\\host\share\x.sys", r"\\.\PhysicalDrive0", "C:\\a.sys\nC:\\b.sys",
                 r"\Device\HarddiskVolume3\temp\vuln.sys", r"System32\drivers\x.sys", "", None):
        assert not tdc._driver_local(path), path
    assert tdc._driver_verify_paths([r"C:\a.sys", r"C:\a.sys", r"\\host\share\x.sys",
                                     "C:\\b.sys\nC:\\c.sys"]) == [r"C:\a.sys"]


def test_the_list_filters_by_source_and_by_blocklist_state(tdc, client, monkeypatch, tmp_path):
    artifacts(tdc, monkeypatch, tmp_path, catalog=(TINY_SHA256,))
    inventory(tdc, monkeypatch, machine(files={DROPPED: RENAMED}, disk=[LOADED, DROPPED]))
    client.post("/api/drivers/inventory")
    assert client.get("/api/drivers").get_json()["count"] == 2
    assert [r["name"] for r in client.get("/api/drivers?source=loaded").get_json()["drivers"]] \
        == ["tiny.sys"]
    assert client.get("/api/drivers?blocklist=unknown").get_json()["count"] == 2
    assert client.get("/api/drivers?blocklist=blocked").get_json()["drivers"] == []
    assert client.get("/api/drivers?source=nonsense").status_code == 400
    assert client.get("/api/drivers?blocklist=nonsense").status_code == 400


# --- one source that fails is not the inventory's fate (carried finding 1) ----------------------


@pytest.mark.parametrize("source", ["kernel_modules", "kernel_services", "driver_files"])
def test_a_source_that_cannot_be_enumerated_is_named_and_the_rest_is_inventoried(
        tdc, client, monkeypatch, source):
    """EnumDeviceDrivers fails without the privilege for it and the registry can be
    refused, so a run that lost one source answers with the two it has and names the
    third - never a 500, and never an inventory that silently lost the loaded
    modules."""
    inventory(tdc, monkeypatch, machine(fails=[source]))
    answer = client.post("/api/drivers/inventory").get_json()
    assert answer["sources"][source]["state"] == "failed"
    assert "cannot be enumerated here" in answer["sources"][source]["detail"]
    for other in {"kernel_modules", "kernel_services", "driver_files"} - {source}:
        assert answer["sources"][other] == {"state": "ok", "count": 1, "skipped": 0,
                                            "detail": None}
    assert answer["count"] == 1 and answer["drivers"][0]["sha256"] == TINY_SHA256


def test_a_source_that_had_to_leave_rows_out_is_partial_and_says_how_many(tdc, client, monkeypatch):
    """A service key the registry refuses is the row that matters most: a driver outside
    System32\\drivers - `C:\\temp\\vuln.sys` from an `sc create`, the BYOVD case - is
    reachable only through its service key, so a source that lost one must not read as
    complete. A short count with nothing beside it is not readable as short."""
    reader = machine()
    reader.skipped = {"kernel_services": {"count": 2, "detail": r"vuln: [Error 5] Access is denied"}}
    inventory(tdc, monkeypatch, reader)
    answer = client.post("/api/drivers/inventory").get_json()
    assert answer["sources"]["kernel_services"] == {
        "state": "partial", "count": 1, "skipped": 2,
        "detail": "2 of 3 could not be read: vuln: [Error 5] Access is denied"}
    # the other two said nothing about losses, and nothing is invented for them
    assert answer["sources"]["driver_files"] == {"state": "ok", "count": 1, "skipped": 0,
                                                "detail": None}
    assert answer["count"] == 1              # and the run still answers what it has


@pytest.mark.parametrize("kind,is_driver", [
    (1, True),                  # SERVICE_KERNEL_DRIVER
    (2, True),                  # SERVICE_FILE_SYSTEM_DRIVER
    (16, False),                # SERVICE_WIN32_OWN_PROCESS
    (32, False),                # SERVICE_WIN32_SHARE_PROCESS
    (None, False),              # a key with no Type value at all
])
def test_only_a_kernel_or_file_system_service_is_a_driver(tdc, kind, is_driver):
    """The other half of the two `None`s: a key whose `Type` is not a driver's is a row
    that is not there, and must not be counted as a loss or degrade the source. A key that
    could not be *read* raises instead, one level up, where it is counted."""
    row = tdc._driver_service_row("vuln", kind, r"\??\C:\temp\vuln.sys", 3)
    assert bool(row) is is_driver
    if is_driver:
        assert row == {"service": "vuln", "image_path": r"\??\C:\temp\vuln.sys", "start": 3}


def test_a_run_whose_every_source_failed_answers_what_it_has(tdc, client, monkeypatch):
    inventory(tdc, monkeypatch, machine(fails=["kernel_modules", "kernel_services", "driver_files"]))
    answer = client.post("/api/drivers/inventory").get_json()
    assert answer["count"] == 0 and answer["drivers"] == []
    assert {source["state"] for source in answer["sources"].values()} == {"failed"}


def test_the_source_adapter_asks_each_source_once(tdc):
    """`collect` reads each source once; the adapter must not turn that into two reads
    of the registry and of System32."""
    asked = []

    class Counting(FakeMachine):
        def kernel_modules(self):
            asked.append("kernel_modules")
            return super().kernel_modules()

    sources = tdc._DriverSources(Counting(modules=[LOADED], files={LOADED: TINY}))
    found = driver_inventory.collect(sources)
    assert asked == ["kernel_modules"] and [row.path for row in found] == [LOADED]


# --- the shapes an ImagePath comes in (carried finding 2) ---------------------------------------


@pytest.mark.parametrize("raw,resolved", [
    (r"C:\Windows\System32\drivers\foo.sys", r"C:\Windows\System32\drivers\foo.sys"),
    (r"\SystemRoot\System32\drivers\foo.sys", r"C:\Windows\System32\drivers\foo.sys"),
    (r"\systemroot\system32\drivers\foo.sys", r"C:\Windows\system32\drivers\foo.sys"),
    (r"System32\drivers\foo.sys", r"C:\Windows\System32\drivers\foo.sys"),
    (r"\??\C:\temp\vuln.sys", r"C:\temp\vuln.sys"),
    (r"\??\UNC\host\share\vuln.sys", r"\\host\share\vuln.sys"),
    (r"%SystemRoot%\System32\drivers\foo.sys", r"C:\Windows\System32\drivers\foo.sys"),
    (r"\\host\share\vuln.sys", r"\\host\share\vuln.sys"),
    (r"\Device\HarddiskVolume3\temp\vuln.sys", r"\Device\HarddiskVolume3\temp\vuln.sys"),
    ("", ""),
    (None, ""),
])
def test_an_image_path_is_resolved_in_every_shape_windows_writes(tdc, raw, resolved):
    """Unresolved, a driver that is there reads as `state: missing` - a lie the tab
    would show as a fact. The volume-device path is the limit: it is left as it
    stands, because resolving it needs the drive letter map, and a path that cannot be
    resolved is answered as it came rather than guessed at."""
    assert tdc._driver_resolve_path(raw, r"C:\Windows") == resolved


def test_a_relative_image_path_keeps_a_driver_off_the_missing_list(tdc, client, monkeypatch):
    """The two registry shapes, end to end: `\\SystemRoot\\System32\\drivers\\tiny.sys`
    and the bare-relative `System32\\drivers\\tiny.sys` are the same file as the loaded
    module, so they merge into one record instead of adding two that read `missing`."""
    monkeypatch.setattr(tdc, "_driver_system_root", lambda: r"C:\Windows")
    reader = inventory(tdc, monkeypatch, machine())
    reader.services = [r"\SystemRoot\System32\drivers\tiny.sys"]
    reader.disk = [r"System32\drivers\tiny.sys"]
    answer = client.post("/api/drivers/inventory").get_json()
    assert answer["count"] == 1 and answer["drivers"][0]["state"] == "ok"
    assert answer["drivers"][0]["paths"] == [LOADED]


# --- the signature, asked once per run (carried finding 3) --------------------------------------


def test_every_path_is_verified_in_one_batch_per_run(tdc, client, monkeypatch):
    """One `Get-AuthenticodeSignature` per path is ~400 PowerShell processes for one run
    of this box, so they go in one batch - and each path still gets its own answer,
    because `driver_record` takes the one that found a signer (the copy in System32 is
    catalog-signed, the one a sample dropped in Temp is not)."""
    calls = []

    def batch(paths):
        calls.append(sorted(paths))
        return {LOADED.lower(): {"signer": "Example Driver Publisher", "publisher": "CN=Example",
                                 "tbs": None, "status": "Valid", "signed_at": None}}, "not asked"

    monkeypatch.setattr(tdc, "_driver_verify_batch", batch)
    inventory(tdc, monkeypatch, machine(files={DROPPED: TINY}, disk=[LOADED, DROPPED]))
    client.post("/api/drivers/inventory")
    assert calls == [sorted([LOADED, DROPPED])]        # one batch, both paths, and no second one
    record = client.get(f"/api/drivers/{TINY_SHA256}").get_json()["driver"]
    assert record["signer"] == "Example Driver Publisher" and record["signature"]["status"] == "Valid"
    # the same bytes under two paths are one record with both paths and both sources
    assert record["paths"] == [LOADED, DROPPED] and record["sources"] == ["loaded", "disk"]


def test_a_path_the_batch_said_nothing_about_is_a_signature_with_a_reason(tdc, client, monkeypatch):
    """Nothing can be verified on this machine at all, and that is the state: the record
    says it could not be asked, and does not read as unsigned."""
    inventory(tdc, monkeypatch, machine())
    client.post("/api/drivers/inventory")
    signature = client.get(f"/api/drivers/{TINY_SHA256}").get_json()["driver"]["signature"]
    assert signature["signer"] is None and signature["status"] == "unknown"
    assert "Windows" in signature["detail"]


def test_a_signature_batch_that_answered_for_nothing_is_a_named_state_of_the_run(
        tdc, client, monkeypatch):
    """The batch is one PowerShell run with one timeout for all ~400 paths, so it fails for
    the whole box at once: every record then carries `signer: None` and a `detail`. A run
    line that said `ok` for its three enumerations while the signer half of every answer is
    absent would read as a complete inventory, which is the one thing that line exists
    against - so the batch is the fourth source of a run and says what it answered.
    """
    inventory(tdc, monkeypatch, machine())
    answer = client.post("/api/drivers/inventory").get_json()
    assert answer["signatures"]["state"] == "failed"
    assert answer["signatures"] == {"state": "failed", "asked": 1, "answered": 0,
                                    "detail": tdc.VERIFY_WINDOWS_ONLY}
    assert client.get("/api/drivers").get_json()["run"]["signatures"]["state"] == "failed"

    # a batch that answered for every path it was given says `ok` and names no reason
    monkeypatch.setattr(tdc, "_driver_verify_batch", verified(LOADED))
    answer = client.post("/api/drivers/inventory").get_json()
    assert answer["signatures"] == {"state": "ok", "asked": 1, "answered": 1, "detail": None}

    # and one that answered for some of them is `partial`: the paths with no answer are
    # the records that will carry a `detail`, and the run says how many there were
    reader = inventory(tdc, monkeypatch, machine(files={DROPPED: RENAMED},
                                                 disk=[LOADED, DROPPED]))
    assert reader
    answer = client.post("/api/drivers/inventory").get_json()
    assert answer["signatures"]["state"] == "partial"
    assert (answer["signatures"]["asked"], answer["signatures"]["answered"]) == (2, 1)
    assert answer["signatures"]["detail"]


# --- the signer rules of a policy, over the TBS hash --------------------------------------------


def verified(*paths, signer="Example Driver Publisher"):
    """A `_driver_verify_batch` that answers for `paths` as Get-AuthenticodeSignature does.

    It is faked because PowerShell is the half of the answer this machine cannot have -
    and it answers with no TBS hash, because that is what Get-AuthenticodeSignature
    publishes: a thumbprint and no TBS hash. What the test is about is the other half,
    which is computed from the file's own bytes and is therefore real here.
    """
    answers = {path.lower(): {"signer": signer, "publisher": f"CN={signer}", "tbs": None,
                              "status": "Valid", "signed_at": None} for path in paths}
    return lambda wanted: (answers, "no answer for this path")


def signed_machine(path=SIGNED_PATH, data=SIGNED):
    """A box with one driver, loaded from System32 and signed."""
    return FakeMachine(files={path: data}, modules=[path], disk=[path])


def test_the_signer_fixture_is_the_certificate_microsofts_blocklist_denies():
    """Every expectation of the tests below rests on these bytes being that certificate,
    so a fixture somebody replaced is caught here and not as three wrong digests."""
    from cryptography import x509
    assert hashlib.sha256(SIGNER_DER).hexdigest() == SIGNER_DER_SHA256
    assert SIGNER_SUBJECT in x509.load_der_x509_certificate(SIGNER_DER).subject.rfc4514_string()


def test_the_verifier_computes_the_tbs_hash_not_the_thumbprint(tdc):
    """A TBS hash is not a thumbprint, and the whole gap this closes hangs on it.

    A thumbprint is a digest over the whole certificate, the issuer's signature included;
    a policy's `CertRoot Type="TBS"` carries a digest over the TBSCertificate alone - the
    part the issuer signed. The two are different values over overlapping bytes, so a
    thumbprint held against a signer rule matches nothing and reads as "no rule matched".

    The expectations come from two places outside the implementation: `SIGNER_TBS_SHA256`
    is the value Microsoft's published blocklist denies this certificate by, and `tbs_of`
    slices the TBSCertificate out of the DER by hand, so no digest here is checked against
    the library that computed it.
    """
    assert tdc._tbs_hash(SIGNER_DER) == SIGNER_TBS_SHA1
    assert tdc._tbs_hash(SIGNER_DER) != hashlib.sha1(SIGNER_DER).hexdigest()
    assert hashlib.sha1(SIGNER_DER).hexdigest() == SIGNER_THUMBPRINT     # what it is not
    assert tdc._tbs_hash(SIGNER_DER, "sha256") == SIGNER_TBS_SHA256      # Microsoft's own value
    assert tdc._tbs_hash(SIGNER_DER, "sha384") == SIGNER_TBS_SHA384
    for algorithm in ("sha1", "sha256", "sha384"):
        assert tdc._tbs_hash(SIGNER_DER, algorithm) == \
            hashlib.new(algorithm, tbs_of(SIGNER_DER)).hexdigest(), algorithm


def test_every_certificate_of_the_signature_is_a_candidate_in_every_length(tdc):
    """A rule says no more about its value than how long it is, and the published list
    carries all three lengths (116 of its 217 signer rules are 20 bytes, 84 are 32, 17 are
    48), so each certificate is hashed under each of them. The first candidate is what the
    record shows: the digest the certificate's own signature algorithm names, which is the
    one a policy written for it carries."""
    tbs, candidates = tdc._signer_tbs(SIGNED)
    assert tbs == SIGNER_TBS_SHA256 and candidates[0] == tbs
    assert set(candidates) == {SIGNER_TBS_SHA1, SIGNER_TBS_SHA256, SIGNER_TBS_SHA384}
    assert SIGNER_THUMBPRINT not in candidates


def test_the_root_of_the_chain_is_the_tbs_hash_the_record_shows(tdc):
    """`CertRoot` names the root of the chain in the rule's sense, which for a driver's
    signature is the CA above the vendor and not the leaf that names it - the certificate
    Microsoft's list denies 14 times over. The leaf stays a candidate behind it."""
    leaf = leaf_der(issuer_name(SIGNER_DER))
    tbs, candidates = tdc._signer_tbs(signed_pe(TINY, leaf, SIGNER_DER))
    assert tbs == SIGNER_TBS_SHA256
    leaf_tbs = hashlib.sha256(tbs_of(leaf)).hexdigest()
    assert leaf_tbs in candidates and candidates.index(tbs) < candidates.index(leaf_tbs)


def test_a_file_with_no_embedded_signature_has_no_tbs_hash_to_compare(tdc):
    """Nothing is ever guessed at: a file with no signature, a file that is no PE and a
    certificate table that cannot be read all yield no hash, which the matcher reports as
    `complete` false - and never a digest over the wrong bytes."""
    assert tdc._signer_tbs(TINY) == (None, [])
    assert tdc._signer_tbs(b"MZ this is not a PE") == (None, [])
    assert tdc._signer_tbs(signed_pe(TINY, b"\x30\x03\x02\x01\x01")) == (None, [])


def test_a_signer_deny_rule_now_blocks_a_signed_driver(tdc, client, monkeypatch, tmp_path):
    """The gap, closed end to end through the route: the policy denies the certificate root
    of the driver's signature **outright** - the shape 19 of the 217 signer rules of
    Microsoft's list have, and the only one that can be compared - and says nothing else
    about the file, so the record reads `blocked` with that rule as its evidence. The
    rule's value is upper case as Microsoft writes it, and the comparison is a comparison
    and not a case question."""
    artifacts(tdc, monkeypatch, tmp_path, catalog=(SIGNED_SHA256,),
              signers=(SIGNER_TBS_SHA256.upper(),))
    monkeypatch.setattr(tdc, "_driver_verify_batch", verified(SIGNED_PATH))
    inventory(tdc, monkeypatch, signed_machine())
    assert client.post("/api/drivers/inventory").status_code == 200
    record = client.get(f"/api/drivers/{SIGNED_SHA256}").get_json()["driver"]
    assert record["signature"]["tbs"] == SIGNER_TBS_SHA256
    assert record["signature"]["signer"] == "Example Driver Publisher"   # the PowerShell half
    assert record["blocklist"] == {"state": "blocked", "rule_kind": "signer",
                                   "rule_id": "ID_SIGNER_0", "policy_source": "xml",
                                   "basis": ["signer_tbs"], "complete": True,
                                   "uncompared": []}
    row = client.get("/api/drivers").get_json()["drivers"][0]
    assert row["severity"] == "low"             # a known-vulnerable driver a rule stops


def test_a_driver_under_a_narrowed_signer_rule_is_not_blocked(tdc, client, monkeypatch, tmp_path):
    """The round-1 ruling on task 10, end to end. The policy denies the very CA this driver
    is signed under - but only for the files one `<FileAttribRef>` names, which is the
    shape 167 of the 217 signer rules of Microsoft's list have.

    Nothing of the record can answer that narrowing - a record carries no file-attribute
    set - so the rule is compared with nothing: the driver is **not** blocked, the rule is
    named as one the policy could not be asked, and the row keeps the BYOVD severity it has
    as a known-vulnerable driver no rule stopped. Matching such a rule by its root alone
    would have turned this very row into a quiet `blocked`/`low`.

    Where that is said is `uncompared` and not `complete` (Ruling 21, as corrected): the
    narrowed rule is a gap in the policy, the same on every row of a run, while `complete`
    is about the values this file brought - and this file brought every one a compared rule
    kind wanted.
    """
    artifacts(tdc, monkeypatch, tmp_path, catalog=(SIGNED_SHA256,),
              policy=('<Deny ID="ID_DENY_OTHER" FileName="notthis.sys" />',),
              narrowed=(SIGNER_TBS_SHA256.upper(),))
    monkeypatch.setattr(tdc, "_driver_verify_batch", verified(SIGNED_PATH))
    inventory(tdc, monkeypatch, signed_machine())
    client.post("/api/drivers/inventory")
    record = client.get(f"/api/drivers/{SIGNED_SHA256}").get_json()["driver"]
    assert record["signature"]["tbs"] == SIGNER_TBS_SHA256        # the hash was computed
    assert record["blocklist"]["state"] == "allowed"              # and held against nothing
    assert record["blocklist"]["rule_kind"] is None and record["blocklist"]["rule_id"] is None
    assert record["blocklist"]["basis"] == ["filename"]           # `signer_tbs` is not in it
    assert record["blocklist"]["complete"] is True
    assert record["blocklist"]["uncompared"] == ["signer_narrowed"]
    row = client.get("/api/drivers").get_json()["drivers"][0]
    assert row["severity"] == "high"            # the BYOVD finding, not a silenced one


def test_a_signer_rule_narrowed_to_this_driver_s_publisher_blocks_it(tdc, client, monkeypatch,
                                                                     tmp_path):
    """The gap this task closes, end to end: the policy denies the CA the driver is signed
    under, for one publisher - and that publisher is this driver's.

    Both halves of the rule are answered out of the file itself: the root by a TBS hash
    over the certificates of the embedded signature, the publisher by the common name of
    the subject `Get-AuthenticodeSignature` reported. The evidence is the publisher rule,
    and `basis` says which comparison it was. 20 of the 217 signer rules of Microsoft's
    list are this shape, among them the rules over mimikatz' kernel driver, Cheat Engine
    and RWEverything - before this they matched nothing.
    """
    artifacts(tdc, monkeypatch, tmp_path, catalog=(SIGNED_SHA256,),
              publishers=((SIGNER_TBS_SHA256.upper(), "Example Driver Publisher"),))
    monkeypatch.setattr(tdc, "_driver_verify_batch", verified(SIGNED_PATH))
    inventory(tdc, monkeypatch, signed_machine())
    client.post("/api/drivers/inventory")
    record = client.get(f"/api/drivers/{SIGNED_SHA256}").get_json()["driver"]
    assert record["signature"]["publisher"] == "CN=Example Driver Publisher"
    assert record["blocklist"] == {"state": "blocked", "rule_kind": "signer",
                                   "rule_id": "ID_SIGNER_P0", "policy_source": "xml",
                                   "basis": ["signer_publisher"], "complete": True,
                                   "uncompared": []}
    row = client.get("/api/drivers").get_json()["drivers"][0]
    assert row["severity"] == "low"             # a known-vulnerable driver a rule stops


def test_another_vendor_under_the_same_root_is_not_blocked_by_its_publisher_rule(
        tdc, client, monkeypatch, tmp_path):
    """And the half that may never be lost: the same rule over another vendor's publisher
    does **not** block this driver, although the root is the one it is signed under.

    `VeriSign Class 3 Code Signing 2010 CA` carries 21 of the live signer rules and
    `GlobalSign CodeSigning CA - G2` 13, so a root held against a driver alone would read
    `blocked` for every other vendor under them. The comparison was made and matched
    nothing, so the row is `allowed`, complete, and still the BYOVD finding it is.
    """
    artifacts(tdc, monkeypatch, tmp_path, catalog=(SIGNED_SHA256,),
              publishers=((SIGNER_TBS_SHA256.upper(), "Another Vendor Ltd"),))
    monkeypatch.setattr(tdc, "_driver_verify_batch", verified(SIGNED_PATH))
    inventory(tdc, monkeypatch, signed_machine())
    client.post("/api/drivers/inventory")
    record = client.get(f"/api/drivers/{SIGNED_SHA256}").get_json()["driver"]
    assert record["blocklist"]["state"] == "allowed"
    assert record["blocklist"]["rule_id"] is None
    assert record["blocklist"]["basis"] == ["signer_publisher"]
    assert record["blocklist"]["complete"] is True and record["blocklist"]["uncompared"] == []
    row = client.get("/api/drivers").get_json()["drivers"][0]
    assert row["severity"] == "high"            # the BYOVD finding


def test_a_publisher_rule_is_uncomparable_for_a_driver_nobody_could_ask_about(
        tdc, client, monkeypatch, tmp_path):
    """A batch that could not answer for a path is "I could not ask" and never "the
    publisher differs": the comparison is not made, the answer is not complete, and no
    `allowed` rests on it. The signer run reports the same thing for the whole box."""
    artifacts(tdc, monkeypatch, tmp_path, catalog=(SIGNED_SHA256,),
              publishers=((SIGNER_TBS_SHA256.upper(), "Example Driver Publisher"),))
    monkeypatch.setattr(tdc, "_driver_verify_batch", lambda paths: ({}, "PowerShell is Windows only"))
    inventory(tdc, monkeypatch, signed_machine())
    client.post("/api/drivers/inventory")
    record = client.get(f"/api/drivers/{SIGNED_SHA256}").get_json()["driver"]
    assert record["signature"]["publisher"] is None
    assert record["blocklist"]["state"] == "unknown"        # nothing was compared
    assert record["blocklist"]["basis"] == [] and record["blocklist"]["complete"] is False
    assert record["blocklist"]["uncompared"] == []          # the policy's rule is answerable


def test_a_rule_that_names_the_leaf_certificate_blocks_as_well(tdc, client, monkeypatch, tmp_path):
    """The list denies some drivers by the CA above them and others by the vendor's own
    certificate, and a rule carries its value and not the level it was made at - so every
    certificate of the chain is held against the rules, the leaf included."""
    leaf = leaf_der(issuer_name(SIGNER_DER))
    image = signed_pe(TINY, leaf, SIGNER_DER)
    artifacts(tdc, monkeypatch, tmp_path, catalog=(hashlib.sha256(image).hexdigest(),),
              signers=(hashlib.sha256(tbs_of(leaf)).hexdigest(),))
    monkeypatch.setattr(tdc, "_driver_verify_batch", verified(SIGNED_PATH))
    inventory(tdc, monkeypatch, signed_machine(data=image))
    client.post("/api/drivers/inventory")
    row = client.get("/api/drivers").get_json()["drivers"][0]
    assert row["blocklist"]["state"] == "blocked" and row["blocklist"]["rule_kind"] == "signer"
    assert row["blocklist"]["rule_id"] == "ID_SIGNER_0"


def test_a_signed_driver_no_signer_rule_denies_is_a_comparison_that_was_made(tdc, client,
                                                                             monkeypatch, tmp_path):
    """The other half of closing the gap: a signer rule this chain is not named by is a
    comparison that *was* made, so `signer_tbs` is in the basis and the answer is complete.
    Before this task the same row said `complete` false with an empty basis, which is the
    honest reading of having nothing to compare - and the loudest finding of the tab
    (`allowed` about a driver the catalog knows) could never be a complete one."""
    artifacts(tdc, monkeypatch, tmp_path, catalog=(SIGNED_SHA256,), signers=("bb" * 20,))
    monkeypatch.setattr(tdc, "_driver_verify_batch", verified(SIGNED_PATH))
    inventory(tdc, monkeypatch, signed_machine())
    client.post("/api/drivers/inventory")
    row = client.get("/api/drivers").get_json()["drivers"][0]
    assert row["blocklist"]["state"] == "allowed" and row["blocklist"]["basis"] == ["signer_tbs"]
    assert row["blocklist"]["complete"] is True
    assert row["severity"] == "high"            # known-vulnerable and no rule stops it: BYOVD


def test_a_driver_without_an_embedded_signature_keeps_the_honest_gap(tdc, client,
                                                                     monkeypatch, tmp_path):
    """Most drivers of a Windows box are catalog-signed and carry no embedded signature, so
    there is no chain to hash and the signer rules of the policy have nothing to be held
    against. That is still `complete` false with an empty basis: the gap is narrower now,
    not gone, and a row must not read as "the signer was compared"."""
    artifacts(tdc, monkeypatch, tmp_path, catalog=(TINY_SHA256,), signers=("bb" * 20,))
    monkeypatch.setattr(tdc, "_driver_verify_batch", verified(LOADED))
    inventory(tdc, monkeypatch, machine(services=[], disk=[]))
    client.post("/api/drivers/inventory")
    row = client.get("/api/drivers").get_json()["drivers"][0]
    assert row["blocklist"]["state"] == "unknown" and row["blocklist"]["basis"] == []
    assert row["blocklist"]["complete"] is False and row["blocklist"]["policy_source"] == "xml"


# --- the posture a record carries (carried finding 4) -------------------------------------------


def test_a_second_run_replaces_the_stored_record_rather_than_merging_it(tdc, client, monkeypatch):
    """`driver_record.merge` keeps the posture of the strongest source with the later
    `analyzed_at`, so merging a stored record into a fresh one across a change of
    posture would hand one half of the finding the other half's posture. Persistence
    therefore never merges across runs: a run replaces the record of every file it
    found, whole, and a record is the posture it was built under."""
    monkeypatch.setattr(tdc, "_posture", lambda: {"testsigning": False, "detail": {}})
    inventory(tdc, monkeypatch, machine())
    client.post("/api/drivers/inventory")
    first = client.get(f"/api/drivers/{TINY_SHA256}").get_json()["driver"]
    assert first["posture"] == {"testsigning": False, "detail": {}}

    monkeypatch.setattr(tdc, "_posture", lambda: {"testsigning": True, "detail": {}})
    client.post("/api/drivers/inventory")
    second = client.get(f"/api/drivers/{TINY_SHA256}").get_json()["driver"]
    assert second["posture"] == {"testsigning": True, "detail": {}}
    assert second["analyzed_at"] >= first["analyzed_at"]


# --- the catalog and the policy on disk ---------------------------------------------------------


def test_catalog_route_reports_missing_artifacts_as_a_state(tdc, client):
    d = client.get("/api/drivers/catalog").get_json()
    assert d["catalog"]["state"] == "missing" and d["policy"]["state"] == "missing"


def test_catalog_route_counts_what_it_read(tdc, client, monkeypatch, tmp_path):
    artifacts(tdc, monkeypatch, tmp_path, catalog=(TINY_SHA256,),
              policy=('<Deny ID="ID_DENY_X" FileName="tiny.sys" />',
                      '<Deny ID="ID_DENY_Y" Hash="AA" />'))
    d = client.get("/api/drivers/catalog").get_json()
    assert d["catalog"] == {"state": "ok", "path": tdc.CATALOG_FILE, "source": "loldrivers",
                            "entries": 1, "skipped": 0, "detail": None,
                            "fetched_at": d["catalog"]["fetched_at"]}
    assert d["catalog"]["fetched_at"]                  # the file's own mtime: when it arrived here
    assert d["policy"]["state"] == "ok" and d["policy"]["rules"] == 2
    assert d["policy"]["counts"] == {"filename": 1, "hash": 1} and d["policy"]["note"] is None


def test_a_broken_catalog_is_a_state_and_not_a_catalog_of_nothing(tdc, client, monkeypatch, tmp_path):
    """A truncated download must not read as "no driver is known": that would leave
    every driver `unknown` and look like an answer."""
    (tmp_path / "loldrivers.json").write_text('[{"Id": "x"', encoding="utf-8")
    (tmp_path / "policy.xml").write_text("<NotAPolicy />", encoding="utf-8")
    monkeypatch.setattr(tdc, "CATALOG_FILE", str(tmp_path / "loldrivers.json"))
    monkeypatch.setattr(tdc, "POLICY_FILE", str(tmp_path / "policy.xml"))
    d = client.get("/api/drivers/catalog").get_json()
    assert d["catalog"]["state"] == "unreadable" and "catalog JSON" in d["catalog"]["detail"]
    assert d["policy"]["state"] == "unreadable" and "SiPolicy" in d["policy"]["detail"]


def test_an_inventory_run_without_a_catalog_still_inventories(tdc, client, monkeypatch):
    """The catalog is how a driver is recognised, not how it is found."""
    inventory(tdc, monkeypatch, machine())
    answer = client.post("/api/drivers/inventory").get_json()
    assert answer["catalog"]["state"] == "missing" and answer["count"] == 1
    assert answer["drivers"][0]["catalog"] is None


# --- the run itself: thread, timeout, history ---------------------------------------------------


def test_an_inventory_run_without_windows_says_so(tdc, client):
    """No reader is injected here, so the real one is asked - and on a Mac it refuses
    with a reason instead of a traceback out of the route."""
    answer = client.post("/api/drivers/inventory")
    assert answer.status_code == 501 and "Windows" in answer.get_json()["error"]


def test_an_overrun_run_is_a_504_and_its_work_is_not_thrown_away(tdc, client, monkeypatch):
    """The run is on a thread of its own with a timeout, as `_syscall_read_process` is.
    What it finished after the request gave up is still stored: every run of this box
    takes about as long, so dropping it would leave the tab empty for good."""
    overrunning(tdc, monkeypatch, machine())
    answer = client.post("/api/drivers/inventory")
    assert answer.status_code == 504 and "timed out" in answer.get_json()["error"]
    assert tdc._driver_inventory_wait(10), "the run of a request that gave up never ended"
    assert client.get("/api/drivers").get_json()["drivers"][0]["sha256"] == TINY_SHA256


def test_what_each_source_answered_is_readable_after_a_504(tdc, client, monkeypatch):
    """A slow box 504s routinely, which is why the 504 is survivable - so it must not be
    the one path that throws the provenance away. A run whose `kernel_modules` enumeration
    was refused would otherwise look exactly like a complete one: the inventory has
    silently lost the loaded modules, which is the failure carried finding 1 names.

    The thread publishes its own state, because the request has stopped listening, and
    `GET /api/drivers` carries it.
    """
    overrunning(tdc, monkeypatch, machine(fails=["kernel_modules"]))
    gave_up = client.post("/api/drivers/inventory")
    assert gave_up.status_code == 504
    # while it runs, the rows are already appearing one by one: the run says it is not done
    running = client.get("/api/drivers").get_json()["run"]
    assert running["state"] == "running" and running["count"] is None
    assert running["sources"]["kernel_modules"]["state"] == "failed"

    assert tdc._driver_inventory_wait(10), "the run of a request that gave up never ended"
    run = client.get("/api/drivers").get_json()["run"]
    assert run["state"] == "done" and run["count"] == 1 and run["analyzed_at"]
    assert run["sources"]["kernel_modules"]["state"] == "failed"
    assert "cannot be enumerated here" in run["sources"]["kernel_modules"]["detail"]
    assert run["sources"]["driver_files"]["state"] == "ok" and run["took"] is not None
    assert "drivers" not in run                   # the rows are the list's, not the run's
    # and the answer of the request that gave up names it too, without waiting for a poll
    assert gave_up.get_json()["run"]["state"] == "running"


def test_a_partial_source_is_readable_after_a_504_as_well(tdc, client, monkeypatch):
    """The same for the loss that does not fail a source: `skipped` has to survive the one
    path on which nobody reads the run's answer."""
    reader = machine()
    reader.skipped = {"kernel_services": {"count": 3, "detail": "WinError 5"}}
    overrunning(tdc, monkeypatch, reader)
    assert client.post("/api/drivers/inventory").status_code == 504
    assert tdc._driver_inventory_wait(10)
    services = client.get("/api/drivers").get_json()["run"]["sources"]["kernel_services"]
    assert services["state"] == "partial" and services["skipped"] == 3


def test_there_is_no_run_to_read_before_the_first_one(tdc, client):
    """A run nobody started is null and not an empty report: "no source came up short" is
    a statement about a run that happened."""
    assert client.get("/api/drivers").get_json()["run"] is None


def test_a_run_that_broke_names_what_broke_and_publishes_what_it_had(tdc, client, monkeypatch):
    """Whatever a run raises is the run's and not the thread's: the request says what it
    was, the history keeps it as an error, the box is free for the next run, and the run
    state is `failed` with what each source had said before it broke."""
    def broken(found, **kwargs):
        raise RuntimeError("pefile is gone")

    monkeypatch.setattr(tdc.driver_record, "build", broken)
    inventory(tdc, monkeypatch, machine(fails=["driver_files"]))
    answer = client.post("/api/drivers/inventory")
    assert answer.status_code == 500 and "RuntimeError: pefile is gone" in answer.get_json()["error"]
    assert tdc._driver_inventory_wait(10)
    run = client.get("/api/drivers").get_json()["run"]
    assert run["state"] == "failed" and run["detail"] == "RuntimeError: pefile is gone"
    assert run["sources"]["driver_files"]["state"] == "failed"
    assert run["sources"]["kernel_modules"]["state"] == "ok" and run["count"] is None


class SlowMachine(FakeMachine):
    """A box of `files` drivers on disk, each with bytes of its own (so each is a record),
    whose every read takes `per_file` seconds.

    The inventory reads every file once and `driver_record.build` once more, so read
    number `files` is the first read of `build`. `on_read` maps a read's number to what
    happens just before it. `hold_in_build` holds that first read of `build`: `held` is
    set when it waits there, and `release` lets it go on."""

    def __init__(self, *, per_file=0.0, files=20, hold_in_build=False, on_read=None):
        paths = [rf"C:\Windows\System32\drivers\slow{at:02d}.sys" for at in range(files)]
        super().__init__(files={path: TINY + bytes([at]) for at, path in enumerate(paths)},
                         disk=paths)
        self.per_file, self.count, self.hold_in_build = per_file, files, hold_in_build
        self.on_read = dict(on_read or {})
        self.held, self.release = threading.Event(), threading.Event()

    def read_file(self, path):
        hook = self.on_read.pop(len(self.reads), None)
        if hook is not None:
            hook()
        if self.hold_in_build and len(self.reads) == self.count:
            self.held.set()
            self.release.wait(10)
        time.sleep(self.per_file)
        return super().read_file(path)


def install(tdc, monkeypatch, reader):
    """`inventory`, and the signature batch answers for nothing at once, as off Windows."""
    monkeypatch.setattr(tdc, "_driver_verify_batch", lambda paths: ({}, "not on this box"))
    return inventory(tdc, monkeypatch, reader)


def wait_for_run(client, done, seconds=10):
    """The run of `GET /api/drivers` once `done(run)` holds; fails after `seconds`."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        run = client.get("/api/drivers").get_json()["run"]
        if run is not None and done(run):
            return run
        time.sleep(0.02)
    pytest.fail(f"the run never got there: {run}")


def past_the_deadline(tdc, monkeypatch):
    """What happens before a read that makes the run late: the deadline shrinks to 0.2 s
    and the read takes longer than that, so the run's next check finds it past it - at a
    point the test chose, however slow the runner is before it."""
    def late():
        monkeypatch.setattr(tdc, "DRIVER_INVENTORY_DEADLINE", 0.2)
        time.sleep(0.25)
    return late


def test_a_run_past_its_deadline_fails_names_its_phase_and_frees_the_lock(tdc, client, monkeypatch):
    """A run that hangs keeps the tab locked for good: every later POST is a 409 until the
    web UI restarts. The thread has a deadline of its own now, checked cooperatively before
    every phase and every file, and a run past it fails at its next check with where it
    stood."""
    monkeypatch.setattr(tdc, "DRIVER_INVENTORY_DEADLINE", 900)
    # the third file's read is the late one; the check before the fourth finds it
    install(tdc, monkeypatch, SlowMachine(files=20, on_read={2: past_the_deadline(tdc, monkeypatch)}))
    client.post("/api/drivers/inventory")
    run = wait_for_run(client, lambda r: r["state"] != "running")
    assert run["state"] == "failed" and run["phase"] == "read"
    assert run["progress"] == {"done": 3, "total": 20}
    assert run["detail"] == ("the run was past its deadline of 0.2 s at its next check, "
                             "in phase read after 3 of 20")
    assert client.get("/api/drivers").get_json()["drivers"] == []
    assert tdc._driver_inventory_running is False
    assert client.post("/api/drivers/inventory").status_code != 409


def test_a_running_inventory_publishes_its_phase_and_progress(tdc, client, monkeypatch):
    """What the run is doing is readable while it does it, not only once it is over."""
    reader = install(tdc, monkeypatch, SlowMachine(files=3, hold_in_build=True))
    monkeypatch.setattr(tdc, "DRIVER_INVENTORY_TIMEOUT", 0.05)
    monkeypatch.setattr(tdc, "DRIVER_INVENTORY_GRACE", 0.05)
    try:
        assert client.post("/api/drivers/inventory").status_code == 504
        assert reader.held.wait(10), "the run never reached build"
        run = wait_for_run(client, lambda r: r["phase"] == "build")
        assert run["state"] == "running" and run["progress"]["total"] == 3
        assert 0 <= run["progress"]["done"] <= run["progress"]["total"]
    finally:
        reader.release.set()
    assert tdc._driver_inventory_wait(10)
    run = client.get("/api/drivers").get_json()["run"]
    assert run["state"] == "done" and run["phase"] == "done"


def test_a_run_past_its_deadline_in_build_stores_nothing(tdc, client, monkeypatch):
    """Stopped while it builds, a run stores none of what it built: a half-built inventory
    is not stored as if it were the box."""
    monkeypatch.setattr(tdc, "DRIVER_INVENTORY_DEADLINE", 900)
    # read number 3 is the first of build; the check before its second row finds it late
    install(tdc, monkeypatch, SlowMachine(files=3, on_read={3: past_the_deadline(tdc, monkeypatch)}))
    assert client.post("/api/drivers/inventory").status_code == 500
    run = client.get("/api/drivers").get_json()
    assert run["run"]["state"] == "failed" and run["run"]["phase"] == "build"
    assert run["run"]["progress"] == {"done": 1, "total": 3}
    assert run["drivers"] == []


def test_a_run_that_reached_its_store_stores_everything_past_its_deadline(tdc, client, monkeypatch):
    """The store is not cut: storing is cheap, and stopping there would throw away what was
    built and leave the store half refreshed."""
    monkeypatch.setattr(tdc, "DRIVER_INVENTORY_DEADLINE", 900)
    store = tdc._driver_store

    def late_store(record, into):
        monkeypatch.setattr(tdc, "DRIVER_INVENTORY_DEADLINE", 0)
        time.sleep(0.01)
        return store(record, into)

    monkeypatch.setattr(tdc, "_driver_store", late_store)
    install(tdc, monkeypatch, SlowMachine(files=3))
    answer = client.post("/api/drivers/inventory")
    assert answer.status_code == 200, answer.get_json()
    listed = client.get("/api/drivers").get_json()
    assert listed["run"]["state"] == "done" and listed["count"] == 3


def test_progress_is_published_every_25_files_and_at_every_phase(tdc, client, monkeypatch):
    """Often enough to see a run move, and not once per file of some 400."""
    seen = []
    publish = tdc._driver_run_publish

    def recording(run):
        seen.append((run["state"], run["phase"], (run["progress"] or {}).get("done")))
        return publish(run)

    monkeypatch.setattr(tdc, "_driver_run_publish", recording)
    install(tdc, monkeypatch, SlowMachine(files=60))
    assert client.post("/api/drivers/inventory").status_code == 200
    assert seen == [("running", "enumerate", 0),
                    ("running", "read", 0), ("running", "read", 25), ("running", "read", 50),
                    ("running", "verify", 0),
                    ("running", "build", 0), ("running", "build", 25), ("running", "build", 50),
                    ("running", "store", 0), ("running", "store", 25), ("running", "store", 50),
                    ("done", "done", 60)]


class _BatchThatHangs:
    """A `subprocess.Popen` whose child never answers within the timeout, and whose
    pipes answer at once after it was killed. A `communicate()` without a timeout is
    the unbounded wait on Windows this replaced, so it fails the test."""

    made = []

    def __init__(self, args, **kwargs):
        self.args, self.kwargs, self.killed, self.timeouts = args, kwargs, False, []
        _BatchThatHangs.made.append(self)

    def communicate(self, input=None, timeout=None):
        if timeout is None:
            pytest.fail("communicate() without a timeout can wait forever on Windows")
        self.timeouts.append(timeout)
        if not self.killed:
            raise subprocess.TimeoutExpired(self.args, timeout)
        return b"", b""

    def kill(self):
        self.killed = True


def test_a_batch_that_outlives_its_timeout_is_killed_and_read_with_a_bound(tdc, monkeypatch):
    _BatchThatHangs.made = []
    monkeypatch.setattr(tdc.os, "name", "nt")
    monkeypatch.setattr(tdc.subprocess, "Popen", _BatchThatHangs)
    answers, detail = tdc._driver_verify_batch([r"C:\a.sys"])
    assert answers == {} and f"did not answer within {tdc.DRIVER_VERIFY_TIMEOUT}s" in detail
    (batch,) = _BatchThatHangs.made
    assert batch.killed and batch.timeouts == [tdc.DRIVER_VERIFY_TIMEOUT, 10]


def test_a_batch_whose_pipes_stay_open_after_the_kill_gives_up_reading(tdc, monkeypatch):
    """A child of the batch that inherited the pipes keeps them open past the kill; the
    read after it gives up after its own bound and says so. The pipes are abandoned and
    not closed: communicate's reader threads still block in a read of them, and closing a
    buffered pipe waits for the lock that read holds - it would hang as the read does."""

    class Stuck(_BatchThatHangs):
        def communicate(self, input=None, timeout=None):
            if timeout is None:
                pytest.fail("communicate() without a timeout can wait forever on Windows")
            raise subprocess.TimeoutExpired(self.args, timeout)

    class Pipe:
        def close(self):
            pytest.fail("a pipe a reader thread still reads was closed: that close() blocks")

    def stuck(args, **kwargs):
        batch = Stuck(args, **kwargs)
        batch.stdout, batch.stderr = Pipe(), Pipe()
        return batch

    monkeypatch.setattr(tdc.os, "name", "nt")
    monkeypatch.setattr(tdc.subprocess, "Popen", stuck)
    answers, detail = tdc._driver_verify_batch([r"C:\a.sys"])
    assert answers == {} and detail == (
        f"Get-AuthenticodeSignature did not answer within {tdc.DRIVER_VERIFY_TIMEOUT}s, and "
        "its pipes were still open 10s after it was killed: reading them was given up")


def test_a_batch_that_answers_is_decoded_as_run_cmd_decodes(tdc, monkeypatch):
    class Answers(_BatchThatHangs):
        returncode = 0

        def communicate(self, input=None, timeout=None):
            if timeout is None:
                pytest.fail("communicate() without a timeout can wait forever on Windows")
            out = json.dumps([{"path": r"C:\a.sys", "status": "Valid", "subject": "CN=Ä"}])
            return out.encode("utf-8"), b""

    monkeypatch.setattr(tdc.os, "name", "nt")
    monkeypatch.setattr(tdc.subprocess, "Popen", Answers)
    answers, detail = tdc._driver_verify_batch([r"C:\a.sys"])
    assert answers[r"c:\a.sys"]["status"] == "Valid", (answers, detail)


def test_a_run_while_one_is_going_on_is_refused(tdc, client, monkeypatch):
    """Two runs would read every driver file on the box twice over, at the same time."""
    monkeypatch.setattr(tdc, "_driver_inventory_running", True)
    answer = client.post("/api/drivers/inventory")
    assert answer.status_code == 409 and "already" in answer.get_json()["error"]


def test_a_reader_that_raises_anything_else_still_frees_the_box_for_the_next_run(
        tdc, client, monkeypatch):
    """The route takes the box before it has a reader, and only an OSError used to give it
    back: anything else escaped with `_driver_inventory_running` still True, and every
    later POST answered 409 until the web UI was restarted. The release is in a `finally`
    now, so a reader that raises is one failed request and not a tab that is over."""
    def broken():
        raise RuntimeError("winreg is gone")

    monkeypatch.setattr(tdc, "_win32_system_reader", broken)
    with pytest.raises(RuntimeError, match="winreg is gone"):
        client.post("/api/drivers/inventory")
    assert tdc._driver_inventory_running is False
    # and the next run goes through
    inventory(tdc, monkeypatch, machine())
    assert client.post("/api/drivers/inventory").status_code == 200


def old_record(**changed):
    """A record as an older release stored it: every key of it but `static`."""
    record = {"sha256": "ab" * 32, "paths": [LOADED], "name": "old.sys", "source": "disk",
              "sources": ["disk"], "signer": None, "signature": {"status": "unknown"},
              "blocklist": {"state": "unknown", "basis": [], "policy_source": None, "rule_kind": None,
                            "rule_id": None},
              "catalog": None, "kind": "wdm", "arch": "x64", "state": "ok", "detail": None,
              "loaded": None, "flags": [], "posture": {}, "analyzed_at": "2026-11-30T10:00:00+00:00"}
    record.update(changed)
    return record


def stored_record(tdc, **changed):
    record = old_record(**changed)
    tdc._driver_store(record, tdc._driver_records)
    return record


def test_a_row_says_what_was_measured(tdc, client, monkeypatch):
    inventory(tdc, monkeypatch, machine())
    client.post("/api/drivers/inventory")
    row = client.get("/api/drivers").get_json()["drivers"][0]
    assert row["static"] == "imports" and row["flag_count"] == 1
    assert row["flag_severity"] == {"high": 0, "medium": 1, "low": 0}
    record = client.get(f"/api/drivers/{TINY_SHA256}").get_json()["driver"]
    assert [f["type"] for f in record["flags"]] == ["permissive_device"]
    assert record["static"]["imports"]["state"] == "done" and record["static"]["code"]["state"] == "not_run"
    assert record["signature"]["revocation"] == "not_checked"


def test_a_record_from_before_plan_b_reads_as_unmeasured(tdc, client):      # Review Focus 3
    stored_record(tdc)
    row = client.get("/api/drivers").get_json()["drivers"][0]
    assert row["static"] == "none" and row["flag_count"] == 0
    assert row["flag_severity"] == {"high": 0, "medium": 0, "low": 0}


def test_a_row_reads_its_static_state_from_the_record_defensively(tdc):
    for static, expected in [(None, "none"), ({}, "none"), ("done", "none"), ({"imports": None}, "none"),
                             ({"imports": {"state": "failed"}}, "none"),
                             ({"imports": {"state": "done"}}, "imports"),
                             ({"imports": {"state": "done"}, "code": {"state": "done"}}, "code"),
                             ({"imports": {"state": "not_run"}, "code": {"state": "done"}}, "code")]:
        assert tdc._driver_row({"sha256": "ab" * 32, "static": static})["static"] == expected, static
    assert tdc._driver_row({"sha256": "ab" * 32, "flags": None})["flag_severity"] == \
        {"high": 0, "medium": 0, "low": 0}


def test_a_high_flag_does_not_reorder_the_list(tdc):                       # Entscheidung 8
    high = {"type": "memory_primitive", "severity": "high", "detail": "d", "address": "0x1400",
            "evidence": {"why": "w", "basis": "import"}}
    byovd = old_record(sha256="aa" * 32, paths=[r"C:\\byovd.sys"], name="byovd.sys",
                       catalog={"id": "x"}, blocklist={"state": "allowed", "rule_kind": None, "rule_id": None})
    plain = old_record(sha256="bb" * 32, paths=[r"C:\\plain.sys"], name="plain.sys", flags=[high])
    rows = tdc._driver_rows([plain, byovd])
    assert [r["name"] for r in rows] == ["byovd.sys", "plain.sys"]
    assert [r["severity"] for r in rows] == ["high", "low"]
    assert rows[1]["flag_severity"] == {"high": 1, "medium": 0, "low": 0} and rows[1]["flag_count"] == 1


def test_one_scan_history_entry_per_run_and_not_one_per_record(tdc, client, monkeypatch, tmp_path):
    recorded = []
    monkeypatch.setattr(tdc, "_record_scan",
                        lambda tool, filename, result, status="ok":
                        recorded.append((tool, filename, status, result)) or "id-1")
    artifacts(tdc, monkeypatch, tmp_path, catalog=(TINY_SHA256,))
    inventory(tdc, monkeypatch, machine(files={DROPPED: RENAMED}, disk=[LOADED, DROPPED]))
    answer = client.post("/api/drivers/inventory").get_json()
    assert answer["count"] == 2 and len(recorded) == 1
    tool, filename, status, result = recorded[0]
    assert (tool, filename, status) == ("Drivers", "2 drivers", "ok")
    assert result["count"] == 2 and result["known_vulnerable"] == 1 and result["flag_count"] == 1
    assert answer["scan_id"] == "id-1"


def test_a_run_that_timed_out_is_recorded_as_a_timeout(tdc, client, monkeypatch):
    recorded = []
    monkeypatch.setattr(tdc, "_record_scan",
                        lambda tool, filename, result, status="ok":
                        recorded.append((tool, status, result)) or "")
    overrunning(tdc, monkeypatch, machine(fails=["kernel_modules"]))
    assert client.post("/api/drivers/inventory").status_code == 504
    assert len(recorded) == 1 and recorded[0][:2] == ("Drivers", "timeout")
    result = recorded[0][2]
    assert "timed out" in result["error"]
    # the entry in the shared timeline is not a measurement without provenance: it keeps
    # the run as it stood when the request gave up
    assert result["run"]["state"] == "running"
    assert result["run"]["sources"]["kernel_modules"]["state"] == "failed"
    assert tdc._driver_inventory_wait(10)


def test_normalize_scan_maps_drivers_to_analyzed():
    assert _normalize_scan("Drivers", {"flag_count": 3})[0] == "analyzed"


def test_a_driver_run_is_never_a_file_verdict():
    """`blocklist: allowed` is the BYOVD finding of this tab, not a detection: as a
    `detected` it would write every look at a driver into the score history as a hit.
    A run that analyzed nothing says `unknown`, as capa's branch does."""
    assert _normalize_scan("Drivers", {"flag_count": 0, "allowed": 7}) == ("analyzed", None, None, None)
    assert _normalize_scan("Drivers", {"error": "the inventory timed out"})[0] == "unknown"


# --- the ctypes fetcher, as far as it can be reached without Windows ----------------------------


def test_the_win32_fetcher_refuses_on_this_machine(tdc):
    with pytest.raises(OSError, match="Windows"):
        tdc._win32_system_reader()


def test_a_module_buffer_is_decoded_into_rows_and_counts_what_it_left_out(tdc):
    """What `NtQuerySystemInformation(SystemModuleInformation)` answers, decoded: the
    count decides how many rows are read, `FullPathName` is NUL-terminated ANSI, and a
    module that names no path is left out *and counted* - nothing could read or hash it,
    but a row the inventory never saw must not read as a module that is not there. This
    holds the decoding loop, not the struct layout - only Windows can hold that."""
    rows, left_out = tdc._driver_modules(module_buffer(
        tdc, [(r"\SystemRoot\System32\drivers\a.sys", 0x1000, 0x200),
              (r"\??\C:\temp\b.sys", 0x2000, 0x300),
              ("", 0, 0)]))
    assert rows == [{"name": "a.sys", "path": r"\SystemRoot\System32\drivers\a.sys",
                     "base": 0x1000, "size": 0x200},
                    {"name": "b.sys", "path": r"\??\C:\temp\b.sys", "base": 0x2000, "size": 0x300}]
    assert left_out == 1


def test_a_count_larger_than_the_buffer_reads_only_the_buffer_and_counts_the_rest(tdc):
    """The count and the rows come out of one buffer the kernel filled; a count that
    does not fit in it is read down to what does, never past the end, and what did not
    fit is what the run reports as left out."""
    buffer = module_buffer(tdc, [(r"C:\a.sys", 0x1000, 0x200)])
    ctypes.memmove(buffer, ctypes.byref(ctypes.c_ulong(4096)), ctypes.sizeof(ctypes.c_ulong))
    rows, left_out = tdc._driver_modules(buffer)
    assert [row["path"] for row in rows] == [r"C:\a.sys"] and left_out == 4095


# --- the code pass: a rizin session of its own, on a copy -----------------------------------------
#
# The real rizin is not asked here: FakeDriverRizin stands in for `_driver_rizin()` and answers
# every command out of code_x64.answers.json, which test_driver_code.py holds to what rizin says.
# What is tested is the wiring around `driver_code.analyze`: which file rizin opens, that the
# session always ends, the one-at-a-time rule, and that the pass is kept beside the record and
# joined into it on every read rather than written into it.

import shutil                                                       # noqa: E402
import sys                                                          # noqa: E402
import threading                                                    # noqa: E402

import app as app_module                                            # noqa: E402
import rizin_sessions                                               # noqa: E402

with open(os.path.join(SAMPLES, "code_x64.answers.json"), encoding="utf-8") as _fh:
    CODE_X64_ANSWERS = json.load(_fh)
DRIVERS_DIR = "C:\\Windows\\System32\\drivers\\"
_BOX = {}


class FakeDriverSession:
    def __init__(self, owner):
        self.owner = owner

    @property
    def closed(self):
        return self.owner.session_closed

    @property
    def analysis(self):
        owner = self.owner
        if owner.held and not owner.released.is_set():
            return {"state": "running", "step": "aaa", "level": "aaa", "note": None}
        note = "the analysis was stopped after 600 s" if owner.state == "stopped" else None
        return {"state": owner.state, "step": None, "level": "aaa", "note": note}

    def json(self, cmd, wait=2.0):
        self.owner.asked.append(cmd)
        for prefix, exc in self.owner.failing:
            if cmd.startswith(prefix):
                raise exc
        return copy.deepcopy(CODE_X64_ANSWERS.get(cmd))


class FakeDriverRizin:
    """The private rizin manager of the code pass, as data: `open` remembers the path,
    the session answers from the frozen answers of code_x64.sys, and both ends are counted."""

    def __init__(self):
        self.paths, self.asked, self.failing = [], [], []
        self.opened = self.closed = 0
        self.state, self.held, self.released = "done", False, threading.Event()
        self.analysis_limit, self.session_closed, self.opened_sha256 = 600, False, None

    def fail_on(self, cmd, exc=None):
        self.failing.append((cmd, exc or rizin_sessions.RizinDied("rizin is not running (any more)")))

    def answer_sha256(self, digest):
        """What `open` reports as the SHA-256 of the file it opened, instead of the file's own."""
        self.opened_sha256 = digest

    def analysis_state(self, state):
        self.state = state

    def hold_open(self):
        self.held = True
        self.released.clear()

    def release(self):
        self.released.set()

    def open(self, path, tab):
        self.paths.append(path)
        self.opened += 1
        return {"session": "s%d" % self.opened, "analysis": None,
                "file": {"path": path, "sha256": self.opened_sha256 or sha256_of(path)}}

    def get(self, sid):
        return FakeDriverSession(self)

    def close(self, sid):
        self.closed += 1


@pytest.fixture(autouse=True)
def _driver_box(monkeypatch, tmp_path):
    """What the helpers below patch through, and an upload directory of the test's own."""
    monkeypatch.setattr(app_module, "RIZIN_UPLOAD_DIR", str(tmp_path / "rizin_uploads"))
    _BOX.clear()
    _BOX.update(monkeypatch=monkeypatch)
    yield
    _BOX.clear()


@pytest.fixture
def fake_rizin_for(tdc, monkeypatch):
    fake = FakeDriverRizin()
    monkeypatch.setattr(tdc, "_driver_rizin", lambda: fake)
    monkeypatch.setattr(rizin_sessions, "RIZIN_EXE", sys.executable)    # a file that is there
    return fake


def inventory_with(name):
    """An inventory of a box that has the sample `name` loaded from System32\\drivers; its SHA-256."""
    data = read_bytes(name)
    path = DRIVERS_DIR + name
    box = FakeMachine(files={path: data}, modules=[path], services=[path], disk=[path])
    _BOX["machine"] = box
    _BOX["monkeypatch"].setattr(app_module, "_win32_system_reader", lambda: box)
    _BOX["monkeypatch"].setattr(app_module, "_save_scan_history", lambda history: None)
    assert app_module.app.test_client().post("/api/drivers/inventory").status_code == 200
    return hashlib.sha256(data).hexdigest()


def overwrite_on_disk(name, data):
    _BOX["machine"].files[(DRIVERS_DIR + name).lower()] = data


def uploaded(name):
    os.makedirs(app_module.RIZIN_UPLOAD_DIR, exist_ok=True)
    path = os.path.join(app_module.RIZIN_UPLOAD_DIR, name)
    shutil.copy(os.path.join(SAMPLES, name), path)
    return path


def start_in_thread(request):
    """`request` on a thread of its own, returned once its analysis holds the box."""
    thread = threading.Thread(target=request, daemon=True)
    thread.start()
    deadline = time.monotonic() + 5
    while app_module._driver_analyzing is None and time.monotonic() < deadline:
        time.sleep(0.01)
    return thread


def sha256_of(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def has(record, kind):
    return any(flag["type"] == kind for flag in record.get("flags") or [])


def test_analyze_adds_the_code_findings_to_the_record(tdc, client, fake_rizin_for):
    sha = inventory_with("code_x64.sys")
    d = client.post("/api/drivers/analyze", json={"sha256": sha}).get_json()
    assert {"driver_entry", "ioctl_dispatch", "ioctl_code"} <= {f["type"] for f in d["driver"]["flags"]}
    assert d["row"]["static"] == "code"


def test_analyze_never_uses_the_shared_rizin_manager(tdc, client, fake_rizin_for, monkeypatch):
    monkeypatch.setattr(app_module, "_get_rizin", lambda: pytest.fail("the user's sessions were touched"))
    client.post("/api/drivers/analyze", json={"sha256": inventory_with("code_x64.sys")})


def test_the_session_is_closed_even_when_the_pass_fails(tdc, client, fake_rizin_for):
    fake_rizin_for.fail_on("pdfj")
    client.post("/api/drivers/analyze", json={"sha256": inventory_with("code_x64.sys")})
    assert fake_rizin_for.closed == fake_rizin_for.opened == 1


def test_rizin_opens_a_copy_in_the_upload_dir_not_the_original(tdc, client, fake_rizin_for):
    client.post("/api/drivers/analyze", json={"sha256": inventory_with("code_x64.sys")})
    assert os.path.dirname(fake_rizin_for.paths[0]) == app_module.RIZIN_UPLOAD_DIR


def test_an_inventory_after_a_code_pass_keeps_both(tdc, client, fake_rizin_for):   # Review Focus 4
    sha = inventory_with("code_x64.sys")
    client.post("/api/drivers/analyze", json={"sha256": sha})
    client.post("/api/drivers/inventory")
    before = client.get(f"/api/drivers/{sha}").get_json()["driver"]["static"]["code"]["analyzed_at"]
    client.post("/api/drivers/inventory")
    d = client.get(f"/api/drivers/{sha}").get_json()["driver"]
    assert d["static"]["code"]["state"] == "done" and d["static"]["code"]["analyzed_at"] == before
    assert d["analyzed_at"] and has(d, "ioctl_dispatch")


def test_a_file_that_changed_since_the_record_is_refused(tdc, client, fake_rizin_for):   # Review Focus 4
    sha = inventory_with("code_x64.sys")
    overwrite_on_disk("code_x64.sys", b"MZ changed")
    assert client.post("/api/drivers/analyze", json={"sha256": sha}).status_code == 409


def test_a_path_outside_the_readable_roots_is_403(tdc, client):
    assert client.post("/api/drivers/analyze", json={"path": r"C:\Windows\System32\drivers\x.sys"}).status_code == 403


def test_a_path_inside_the_upload_dir_becomes_an_uploaded_record(tdc, client, fake_rizin_for):
    d = client.post("/api/drivers/analyze", json={"path": uploaded("code_x64.sys")}).get_json()
    assert d["driver"]["source"] == "uploaded"


def test_a_second_analysis_while_one_runs_is_busy(tdc, client, fake_rizin_for):
    sha = inventory_with("code_x64.sys")
    fake_rizin_for.hold_open()                       # die erste Sitzung meldet "running", bis release()
    first = start_in_thread(lambda: client.post("/api/drivers/analyze", json={"sha256": sha}))
    second = client.post("/api/drivers/analyze", json={"sha256": sha})
    fake_rizin_for.release(); first.join()
    assert second.status_code == 409 and second.get_json() == {"busy": True, "sha256": sha}


def test_without_rizin_the_answer_is_503_and_nothing_is_stored(tdc, client, monkeypatch):
    monkeypatch.setattr(rizin_sessions, "RIZIN_EXE", "/nonexistent/rizin")
    sha = inventory_with("code_x64.sys")
    assert client.post("/api/drivers/analyze", json={"sha256": sha}).status_code == 503
    assert client.get(f"/api/drivers/{sha}").get_json()["driver"]["static"]["code"]["state"] == "not_run"


def test_a_failure_does_not_overwrite_a_done_pass(tdc, client, fake_rizin_for):
    sha = inventory_with("code_x64.sys")
    client.post("/api/drivers/analyze", json={"sha256": sha})
    fake_rizin_for.analysis_state("failed")
    assert client.post("/api/drivers/analyze", json={"sha256": sha}).status_code == 502
    assert client.get(f"/api/drivers/{sha}").get_json()["driver"]["static"]["code"]["state"] == "done"


def test_the_code_findings_are_searchable(tdc, client, fake_rizin_for):
    client.post("/api/drivers/analyze", json={"sha256": inventory_with("code_x64.sys")})
    assert client.get("/api/logs/search?q=finding%3Dioctl_code").get_json()["count"] >= 2


def test_rizin_copy_answers_a_path_that_hashes_to_the_record(tdc, client):
    sha = inventory_with("code_x64.sys")
    path = client.post(f"/api/drivers/{sha}/rizin-copy").get_json()["path"]
    assert sha256_of(path) == sha


# --- beyond the brief's list: the other answers of the route, and the join -----------------------


def test_a_rizin_that_died_is_a_502_with_its_name_and_nothing_is_stored(tdc, client, fake_rizin_for):
    sha = inventory_with("code_x64.sys")
    fake_rizin_for.fail_on("pdfj")
    r = client.post("/api/drivers/analyze", json={"sha256": sha})
    assert r.status_code == 502 and "RizinDied" in r.get_json()["error"]
    assert client.get(f"/api/drivers/{sha}").get_json()["driver"]["static"]["code"]["state"] == "not_run"


def test_a_stopped_analysis_names_its_note_in_the_limits(tdc, client, fake_rizin_for):
    fake_rizin_for.analysis_state("stopped")
    d = client.post("/api/drivers/analyze", json={"sha256": inventory_with("code_x64.sys")}).get_json()
    assert "the analysis was stopped after 600 s" in d["driver"]["static"]["code"]["limits"]


def test_the_stored_pass_has_its_own_time_posture_and_level(tdc, client, fake_rizin_for):
    sha = inventory_with("code_x64.sys")
    code = client.post("/api/drivers/analyze", json={"sha256": sha}).get_json()["driver"]["static"]["code"]
    assert code["analyzed_at"] and isinstance(code["posture"], dict) and code["level"] == "aaa"
    stored = tdc._driver_code.lookup(tdc._DRIVER_CODE_KEY, sha256=sha)
    assert stored["sha256"] == sha and {"flags", "commands", "limits"} <= set(stored)


def test_the_join_writes_nothing_into_the_stored_record(tdc, client, fake_rizin_for):     # Entscheidung 4
    sha = inventory_with("code_x64.sys")
    client.post("/api/drivers/analyze", json={"sha256": sha})
    stored = tdc._driver_records.lookup(tdc._DRIVER_KEY, sha256=sha)
    assert stored["static"]["code"]["state"] == "not_run" and not has(stored, "ioctl_code")
    assert has(tdc._driver_with_code(stored), "ioctl_code")
    assert tdc._driver_records.lookup(tdc._DRIVER_KEY, sha256=sha)["static"]["code"]["state"] == "not_run"


def test_the_list_reads_the_code_pass_through_the_join(tdc, client, fake_rizin_for):
    sha = inventory_with("code_x64.sys")
    client.post("/api/drivers/analyze", json={"sha256": sha})
    row = client.get("/api/drivers").get_json()["drivers"][0]
    assert row["static"] == "code" and row["flag_count"] >= 3


def test_an_overrun_analysis_is_a_504_and_its_pass_is_still_stored(tdc, client, fake_rizin_for, monkeypatch):
    monkeypatch.setattr(tdc, "DRIVER_ANALYZE_TIMEOUT", 0.05)
    sha = inventory_with("code_x64.sys")
    fake_rizin_for.hold_open()
    r = client.post("/api/drivers/analyze", json={"sha256": sha})
    assert r.status_code == 504 and r.get_json() == {"running": True}
    fake_rizin_for.release()
    deadline = time.monotonic() + 5
    while tdc._driver_analyzing is not None and time.monotonic() < deadline:
        time.sleep(0.01)
    assert tdc._driver_with_code(tdc._driver_records.lookup(tdc._DRIVER_KEY, sha256=sha))[
        "static"]["code"]["state"] == "done"


def test_an_unknown_record_is_404_and_a_body_without_either_key_is_400(tdc, client):
    assert client.post("/api/drivers/analyze", json={"sha256": "ff" * 32}).status_code == 404
    assert client.post("/api/drivers/analyze", json={}).status_code == 400
    assert client.post("/api/drivers/analyze", json={"sha256": "nope"}).status_code == 400
    assert client.post(f"/api/drivers/{'ff' * 32}/rizin-copy").status_code == 404
    assert client.post("/api/drivers/nope/rizin-copy").status_code == 400


def test_rizin_copy_of_a_file_that_changed_is_409(tdc, client):
    sha = inventory_with("code_x64.sys")
    overwrite_on_disk("code_x64.sys", b"MZ changed")
    assert client.post(f"/api/drivers/{sha}/rizin-copy").status_code == 409


@pytest.mark.skipif(not shutil.which("rizin"), reason="no rizin on PATH")
def test_the_real_rizin_reads_code_x64_end_to_end(tdc, client, monkeypatch):
    monkeypatch.setattr(rizin_sessions, "RIZIN_EXE", shutil.which("rizin"))
    sha = inventory_with("code_x64.sys")
    try:
        r = client.post("/api/drivers/analyze", json={"sha256": sha})
        assert r.status_code == 200, r.get_json()
        d = r.get_json()
        assert {"driver_entry", "ioctl_dispatch", "ioctl_code"} <= {f["type"] for f in d["driver"]["flags"]}
    finally:
        if tdc._driver_rizin_manager is not None:
            tdc._driver_rizin_manager.shutdown()


# --- the review's fixes: the last analysis, an inventoried record kept, a bounded wait ----------


def analysis_of(client):
    return client.get("/api/drivers").get_json()["analysis"]


def wait_for_the_pass(tdc):
    deadline = time.monotonic() + 5
    while tdc._driver_analyzing is not None and time.monotonic() < deadline:
        time.sleep(0.01)
    assert tdc._driver_analyzing is None


def test_there_is_no_analysis_to_read_before_the_first(tdc, client):
    assert analysis_of(client) is None


def test_a_running_analysis_says_so(tdc, client, fake_rizin_for):
    sha = inventory_with("code_x64.sys")
    fake_rizin_for.hold_open()
    first = start_in_thread(lambda: client.post("/api/drivers/analyze", json={"sha256": sha}))
    try:
        running = analysis_of(client)
        assert running["state"] == "running" and running["sha256"] == sha
        assert running["started_at"] and running["finished_at"] is None
    finally:
        fake_rizin_for.release(); first.join()
    assert analysis_of(client)["state"] == "done"


def test_a_pass_that_fails_after_a_504_says_how_it_failed(tdc, client, fake_rizin_for, monkeypatch):
    monkeypatch.setattr(tdc, "DRIVER_ANALYZE_TIMEOUT", 0.05)
    sha = inventory_with("code_x64.sys")
    fake_rizin_for.fail_on("pdfj")
    fake_rizin_for.hold_open()
    assert client.post("/api/drivers/analyze", json={"sha256": sha}).status_code == 504
    fake_rizin_for.release()
    wait_for_the_pass(tdc)
    analysis = analysis_of(client)
    assert analysis["state"] == "failed" and "RizinDied" in analysis["detail"] and analysis["finished_at"]
    assert fake_rizin_for.closed == fake_rizin_for.opened == 1


def test_a_pass_that_succeeds_after_a_504_says_done(tdc, client, fake_rizin_for, monkeypatch):
    monkeypatch.setattr(tdc, "DRIVER_ANALYZE_TIMEOUT", 0.05)
    sha = inventory_with("code_x64.sys")
    fake_rizin_for.hold_open()
    assert client.post("/api/drivers/analyze", json={"sha256": sha}).status_code == 504
    fake_rizin_for.release()
    wait_for_the_pass(tdc)
    assert analysis_of(client)["state"] == "done" and analysis_of(client)["detail"] is None
    assert fake_rizin_for.closed == fake_rizin_for.opened == 1


def test_without_rizin_no_analysis_is_started(tdc, client, monkeypatch):
    monkeypatch.setattr(rizin_sessions, "RIZIN_EXE", "/nonexistent/rizin")
    client.post("/api/drivers/analyze", json={"sha256": inventory_with("code_x64.sys")})
    assert analysis_of(client) is None


def test_a_path_to_inventoried_bytes_keeps_the_record_and_attaches_the_code(tdc, client, fake_rizin_for):
    sha = inventory_with("code_x64.sys")
    before = tdc._driver_records.lookup(tdc._DRIVER_KEY, sha256=sha)
    d = client.post("/api/drivers/analyze", json={"path": uploaded("code_x64.sys")}).get_json()["driver"]
    assert d["source"] == before["source"] == "loaded" and d["sources"] == before["sources"]
    assert d["loaded"] == before["loaded"] and d["static"]["code"]["state"] == "done"
    assert tdc._driver_records.lookup(tdc._DRIVER_KEY, sha256=sha) == before


def test_a_wait_that_never_ends_is_bounded(tdc, client, fake_rizin_for, monkeypatch):
    monkeypatch.setattr(tdc, "DRIVER_ANALYSIS_GRACE", 0)
    fake_rizin_for.analysis_limit = 0.1
    fake_rizin_for.hold_open()                       # never released: rizin reports "running" for good
    sha = inventory_with("code_x64.sys")
    r = client.post("/api/drivers/analyze", json={"sha256": sha})
    assert r.status_code == 502 and "did not end" in r.get_json()["error"]
    assert fake_rizin_for.closed == fake_rizin_for.opened == 1
    assert client.get(f"/api/drivers/{sha}").get_json()["driver"]["static"]["code"]["state"] == "not_run"


def test_a_session_that_closed_while_waiting_ends_the_wait(tdc, client, fake_rizin_for):
    fake_rizin_for.hold_open()
    fake_rizin_for.session_closed = True
    r = client.post("/api/drivers/analyze", json={"sha256": inventory_with("code_x64.sys")})
    assert r.status_code == 502 and "session ended" in r.get_json()["error"]
    assert fake_rizin_for.closed == fake_rizin_for.opened == 1


def test_a_copy_rizin_opened_with_other_bytes_is_refused(tdc, client, fake_rizin_for):
    sha = inventory_with("code_x64.sys")
    fake_rizin_for.answer_sha256("00" * 32)
    r = client.post("/api/drivers/analyze", json={"sha256": sha})
    assert r.status_code == 409 and r.get_json()["error"] == tdc.DRIVER_COPY_CHANGED
    assert fake_rizin_for.closed == fake_rizin_for.opened == 1 and not fake_rizin_for.asked
    assert tdc._driver_code.lookup(tdc._DRIVER_CODE_KEY, sha256=sha) is None


def test_a_busy_session_is_a_named_502_and_is_not_stored(tdc, client, fake_rizin_for):
    sha = inventory_with("code_x64.sys")
    fake_rizin_for.fail_on("pdfj", rizin_sessions.RizinBusy("aaa"))
    r = client.post("/api/drivers/analyze", json={"sha256": sha})
    assert r.status_code == 502 and "RizinBusy" in r.get_json()["error"]
    assert tdc._driver_code.lookup(tdc._DRIVER_CODE_KEY, sha256=sha) is None


def test_a_busy_session_does_not_replace_a_done_pass(tdc, client, fake_rizin_for):
    sha = inventory_with("code_x64.sys")
    client.post("/api/drivers/analyze", json={"sha256": sha})
    done = tdc._driver_code.lookup(tdc._DRIVER_CODE_KEY, sha256=sha)
    fake_rizin_for.fail_on("pdfj", rizin_sessions.SessionEnded("gone"))
    assert client.post("/api/drivers/analyze", json={"sha256": sha}).status_code == 502
    assert tdc._driver_code.lookup(tdc._DRIVER_CODE_KEY, sha256=sha) == done


def test_a_path_that_is_no_pe_is_422_and_no_record(tdc, client, fake_rizin_for):
    os.makedirs(app_module.RIZIN_UPLOAD_DIR, exist_ok=True)
    path = os.path.join(app_module.RIZIN_UPLOAD_DIR, "notes.sys")
    with open(path, "wb") as fh:
        fh.write(b"this is not a driver at all")
    assert client.post("/api/drivers/analyze", json={"path": path}).status_code == 422
    assert client.get("/api/drivers").get_json()["drivers"] == []
    assert fake_rizin_for.opened == 0 and analysis_of(client) is None


def test_the_session_is_closed_when_the_analysis_failed_or_stopped(tdc, client, fake_rizin_for):
    sha = inventory_with("code_x64.sys")
    for state in ("failed", "stopped"):
        fake_rizin_for.analysis_state(state)
        client.post("/api/drivers/analyze", json={"sha256": sha})
    assert fake_rizin_for.closed == fake_rizin_for.opened == 2


# --- the whole-branch review's fixes ------------------------------------------------------------


def logged(client, query):
    from urllib.parse import quote
    return client.get(f"/api/logs/search?q={quote(query)}").get_json()["count"]


def test_the_same_code_pass_twice_is_logged_once(tdc, client, fake_rizin_for):
    sha = inventory_with("code_x64.sys")
    client.post("/api/drivers/analyze", json={"sha256": sha})
    first = logged(client, "finding=ioctl_code")
    assert first >= 1
    client.post("/api/drivers/analyze", json={"sha256": sha})
    assert logged(client, "finding=ioctl_code") == first


def test_the_low_code_findings_are_one_summary_event(tdc, client, fake_rizin_for):
    client.post("/api/drivers/analyze", json={"sha256": inventory_with("code_x64.sys")})
    assert logged(client, "finding=driver_entry") == 0
    assert logged(client, "finding=static_findings") >= 1


def test_a_malformed_stored_flag_keeps_the_row_s_severity(tdc, client):
    sha = inventory_with("tiny.sys")
    record = tdc._driver_records.lookup(tdc._DRIVER_KEY, sha256=sha)
    record["flags"] = [{"severity": "high"}, "junk"] + record["flags"]
    assert tdc._driver_severity(record) == "low"
    assert tdc._driver_row(record)["severity"] == "low"


def test_a_pe_that_pefile_chokes_on_is_422_with_the_reason(tdc, client, fake_rizin_for, monkeypatch):
    import pefile

    def choke(*args, **kwargs):
        raise ValueError("pefile choked")
    path = uploaded("code_x64.sys")
    monkeypatch.setattr(pefile, "PE", choke)
    r = client.post("/api/drivers/analyze", json={"path": path})
    assert r.status_code == 422 and "pefile choked" in r.get_json()["error"]
    with pytest.raises(tdc._DriverAnswer) as raised:
        tdc._driver_image(b"MZ")
    assert raised.value.status == 422


def test_a_path_larger_than_the_read_limit_is_413_with_the_limit(tdc, client, fake_rizin_for, monkeypatch):
    path = uploaded("code_x64.sys")
    monkeypatch.setattr(tdc, "DRIVER_READ_MAX", 100)
    r = client.post("/api/drivers/analyze", json={"path": path})
    assert r.status_code == 413 and "100" in r.get_json()["error"]


def test_the_code_store_lives_in_driver_code_results(app_module):
    assert os.path.basename(app_module.DRIVER_CODE_DIR) == "driver_code_results"
    assert app_module.DRIVER_RIZIN_PROJECTS.startswith(app_module.DRIVER_CODE_DIR)
    with open(os.path.join(os.path.dirname(app_module.__file__), "..", ".gitignore")) as fh:
        assert "webui/driver_code_results/" in fh.read().split()


def test_the_dossier_carries_the_last_analysis_of_its_own_driver_only(tdc, client, fake_rizin_for):
    sha = inventory_with("code_x64.sys")
    assert client.get(f"/api/drivers/{sha}").get_json()["analysis"] is None
    client.post("/api/drivers/analyze", json={"sha256": sha})
    assert client.get(f"/api/drivers/{sha}").get_json()["analysis"]["state"] == "done"
    other = inventory_with("tiny.sys")
    assert client.get(f"/api/drivers/{other}").get_json()["analysis"] is None


# --- submit and the posture (plan C1, task 4) ---------------------------------------------------

import io  # noqa: E402

NORMAL = {"secure_boot": True, "hvci": False, "blocklist": True, "testsigning": False,
          "kernel_debug": False, "makemeppl": False,
          "detail": {name: "read in the test" for name in POSTURE_FIELDS}, "read_at": "2026-12-03T10:00:00+00:00"}
SUBMIT_PID = 4812


class _SubmitAgent:
    ok, status_code, text = True, 200, ""

    def json(self):
        return {"pid": SUBMIT_PID, "file_path": "C:\\Users\\Public\\a.exe"}


@pytest.fixture
def submit_box(tdc, monkeypatch):
    """A submission with everything outside the web UI faked as tests/test_net_ui.py's `submit_world` does, but
    with the real `_record_submission` writing the test's own submissions.json: `calls` lists what the agent was
    sent, `iocs` what the IOC feed was given, and `load()` reads the submissions back."""
    box = type("Box", (), {})()
    box.calls, box.iocs = [], []
    with open(tdc.SUBMISSIONS_FILE, "w") as f:
        json.dump([], f)

    def load():
        with open(tdc.SUBMISSIONS_FILE) as f:
            return json.load(f)

    box.load = load
    monkeypatch.setattr(tdc, "_load_submissions", load)
    monkeypatch.setattr(tdc.requests, "post", lambda url, **kw: box.calls.append(url) or _SubmitAgent())
    monkeypatch.setattr(tdc, "_exit_capture_arm", lambda name: (True, None))
    monkeypatch.setattr(tdc, "_exit_capture_watch", lambda *a: None)
    monkeypatch.setattr(tdc, "_exit_capture_disarm", lambda name: None)
    monkeypatch.setattr(tdc, "_add_hash_to_ioc", lambda *a, **kw: box.iocs.append(a) or {"status": "test"})
    monkeypatch.setattr(tdc, "_run_memory_scans_async", lambda *a: None)
    return box


def submit(client, data, **fields):
    form = dict({"target": "agent"}, **fields)
    form["file"] = (io.BytesIO(data), "a.exe")
    return client.post("/api/submit", data=form, content_type="multipart/form-data")


def no_file_was_kept(box):
    """Nothing of a refused submission left the web UI: the agent was sent nothing, the IOC feed was given no
    hash, and no submission was recorded."""
    return box.calls == [] and box.iocs == [] and box.load() == []


def test_submit_in_the_workbench_posture_without_acknowledgement_is_409(tdc, client, monkeypatch, submit_box):
    monkeypatch.setattr(tdc, "_posture", lambda: dict(NORMAL, testsigning=True))
    r = submit(client, b"MZ...")
    assert r.status_code == 409
    d = r.get_json()
    assert d["posture_refused"] is True and d["visible"] == ["testsigning"] and "watermark" in d["error"]
    assert tdc._load_submissions() == [] and no_file_was_kept(submit_box)


def test_the_refusal_is_the_whole_posture_and_no_busy_answer(tdc, client, monkeypatch, submit_box):
    raw = dict(NORMAL, testsigning=True, makemeppl=True)
    monkeypatch.setattr(tdc, "_posture", lambda: copy.deepcopy(raw))
    d = submit(client, b"MZ...").get_json()
    assert set(d) == {"error", "posture_refused", "stance", "visible", "posture"} and "busy" not in d
    assert d["stance"] == "workbench" and d["visible"] == ["testsigning", "makemeppl"]
    assert d["posture"] == raw | tdc.driver_posture.stance(raw)
    assert d["error"] == tdc.driver_posture.refusal(raw)


@pytest.mark.parametrize("value", ["no", "0", "", "false", "acknowledged"])
def test_anything_but_a_yes_is_no_acknowledgement(tdc, client, monkeypatch, submit_box, value):
    monkeypatch.setattr(tdc, "_posture", lambda: dict(NORMAL, kernel_debug=True))
    r = submit(client, b"MZ...", acknowledge_posture=value)
    assert r.status_code == 409 and r.get_json()["posture_refused"] is True
    assert no_file_was_kept(submit_box)


@pytest.mark.parametrize("value", ["1", "true", "YES", "on"])
def test_an_acknowledged_submission_goes_through_and_says_so(tdc, client, monkeypatch, submit_box, value):
    monkeypatch.setattr(tdc, "_posture", lambda: dict(NORMAL, testsigning=True))
    r = submit(client, b"MZ...", acknowledge_posture=" %s " % value)
    assert r.status_code == 200, r.get_json()
    assert submit_box.calls, "the acknowledged sample was never sent to the agent"
    [sub] = submit_box.load()
    assert sub["posture_acknowledged"] is True
    assert sub["posture"]["stance"] == "workbench" and sub["posture"]["visible"] == ["testsigning"]
    assert sub["posture"]["switches"]["testsigning"] is True
    assert sub["posture"]["read_at"] == NORMAL["read_at"]


def test_the_normal_box_needs_no_acknowledgement(tdc, client, monkeypatch, submit_box):      # Review Focus 1
    monkeypatch.setattr(tdc, "_posture", lambda: copy.deepcopy(NORMAL))
    r = submit(client, b"MZ...")
    assert r.status_code == 200, r.get_json()
    [sub] = submit_box.load()
    assert sub["posture"] == tdc.driver_posture.compact(NORMAL)
    assert sub["posture"]["stance"] == "capable" and sub["posture_acknowledged"] is False


def test_an_unread_switch_does_not_refuse_but_is_named(tdc, client, monkeypatch, submit_box): # Review Focus 2
    monkeypatch.setattr(tdc, "_posture", lambda: dict(NORMAL, kernel_debug=None))
    r = submit(client, b"MZ...")
    assert r.status_code == 200, r.get_json()
    [sub] = submit_box.load()
    assert sub["posture"]["stance"] == "unread" and sub["posture"]["unread"] == ["kernel_debug"]
    assert sub["posture"]["switches"]["kernel_debug"] is None


def test_the_posture_is_read_once_per_submission(tdc, client, monkeypatch, submit_box):
    reads = []
    monkeypatch.setattr(tdc, "_posture", lambda: reads.append(1) or copy.deepcopy(NORMAL))
    assert submit(client, b"MZ...").status_code == 200
    assert len(reads) == 1


@pytest.mark.parametrize("fields", [{"netmode": "isolated"}, {"netmode": "bogus"},
                                    {"netmode": "online", "passthrough": "a.example"},
                                    {"netmode": "isolated", "target": "litterbox"}])
def test_the_posture_is_checked_before_the_network_mode(tdc, client, monkeypatch, submit_box, fields):  # Focus 4
    """Werkbank and any netmode, a valid one or one that would be 400: the answer is posture_refused, not 400 and
    not busy, and the network mode is never looked at."""
    monkeypatch.setattr(tdc, "_posture", lambda: dict(NORMAL, makemeppl=True))
    monkeypatch.setattr(tdc, "_submit_network_mode", lambda *a: pytest.fail("the network mode was settled first"))
    r = submit(client, b"MZ...", **fields)
    assert r.status_code == 409 and r.get_json()["posture_refused"] is True
    assert no_file_was_kept(submit_box)


@pytest.fixture
def isolated_runner(tdc, tmp_path, monkeypatch):
    """The module's network session runner on a fake machine, as tests/test_net_api.py's `machine` fixture builds
    it; whatever is left running is stopped after the test."""
    import net_runner
    import net_system
    from test_net_api import _Clock
    runner = net_runner.SessionRunner(
        ops=net_system.FakeSystemOps(), index=7, artifact_root=str(tmp_path / "network"),
        state_path=str(tmp_path / "session_adapter.json"), ca_state_path=str(tmp_path / "session_ca.json"),
        clock=_Clock(), store=lambda report: tdc._net_store_report(report), network=None)
    monkeypatch.setattr(tdc, "_net_runner", runner)
    yield runner
    assert tdc._net_jobs_wait(30)
    if runner.status()["busy"]:
        try:
            runner.stop()
        except Exception:
            pass


def test_an_isolated_submission_carries_its_posture(tdc, client, monkeypatch, submit_box, isolated_runner):
    monkeypatch.setattr(tdc, "_posture", lambda: dict(NORMAL, testsigning=True))
    r = submit(client, b"MZ...", netmode="isolated", acknowledge_posture="yes")
    assert r.status_code == 202, r.get_json()
    assert tdc._net_jobs_wait(30)
    assert client.get("/api/network/session").get_json()["submission"]["phase"] == "done"
    [sub] = submit_box.load()
    assert sub["posture"] == tdc.driver_posture.compact(dict(NORMAL, testsigning=True))
    assert sub["posture_acknowledged"] is True


def _results_without_the_vm(tdc, monkeypatch):
    monkeypatch.setattr(tdc, "_fetch_many", lambda specs: {})
    monkeypatch.setattr(tdc, "_litterbox_online", lambda: False)
    monkeypatch.setattr(tdc, "_is_fibratus_running", lambda: False)
    monkeypatch.setattr(tdc, "_is_rustinel_running", lambda: False)
    monkeypatch.setattr(tdc, "_network_beaconing_for_pid", lambda pid: {"available": False})
    monkeypatch.setattr(tdc, "_pipe_activity_for", lambda pid, sha256=None, at=None: {"available": False})


def test_the_results_name_the_posture_of_their_submission(tdc, client, monkeypatch, submit_box):
    _results_without_the_vm(tdc, monkeypatch)
    monkeypatch.setattr(tdc, "_posture", lambda: dict(NORMAL, testsigning=True))
    assert submit(client, b"MZ...", acknowledge_posture="1").status_code == 200
    sha = hashlib.sha256(b"MZ...").hexdigest()
    d = client.get(f"/api/detonation/results?sha256={sha}&pid={SUBMIT_PID}").get_json()
    assert d["submission_posture"]["stance"] == "workbench"
    assert d["submission_posture"] == submit_box.load()[0]["posture"]


def test_the_results_take_the_posture_of_the_submission_the_verdict_is_kept_on(tdc, client, monkeypatch,
                                                                                submit_box):
    """The newest submission of this sample that ran as this PID, the rule `_store_submission_verdict` keeps the
    verdict by; one from before this plan has no posture, and no submission at all is None too."""
    _results_without_the_vm(tdc, monkeypatch)
    sha = "ab" * 32
    workbench = tdc.driver_posture.compact(dict(NORMAL, testsigning=True))
    capable = tdc.driver_posture.compact(NORMAL)
    with open(tdc.SUBMISSIONS_FILE, "w") as f:
        json.dump([
            {"id": "other-pid", "sha256": sha, "agent_pid": 7000, "posture": capable, "verdict": None},
            {"id": "new", "sha256": sha.upper(), "agent_pid": 5000, "posture": workbench, "verdict": None},
            {"id": "old", "sha256": sha, "agent_pid": 5000, "posture": capable, "verdict": None},
            {"id": "before-c1", "sha256": "cd" * 32, "agent_pid": 5000, "verdict": None},
        ], f)

    def posture_of(sha256, pid):
        return client.get(f"/api/detonation/results?sha256={sha256}&pid={pid}").get_json()["submission_posture"]

    assert posture_of(sha, 5000) == workbench
    assert posture_of(sha, 7000) == capable
    assert posture_of("cd" * 32, 5000) is None
    assert posture_of("ef" * 32, 5000) is None
    assert posture_of(sha, 1234) is None
    assert tdc._submission_for(sha, "5000")["id"] == "new"
    assert submit_box.load()[1]["verdict"] is not None, "the verdict went to another submission than the posture"


def test_a_submission_from_before_the_posture_still_lists(tdc, client, monkeypatch, submit_box):
    with open(tdc.SUBMISSIONS_FILE, "w") as f:
        json.dump([{"id": "before-c1", "sha256": "cd" * 32, "agent_pid": 5000, "filename": "old.exe",
                    "timestamp": "2026-11-01T10:00:00", "verdict": None}], f)
    r = client.get("/api/submissions")
    assert r.status_code == 200 and r.get_json()[0]["id"] == "before-c1"


def test_a_history_that_cannot_be_read_leaves_the_results_without_a_posture(tdc, client, monkeypatch):
    _results_without_the_vm(tdc, monkeypatch)

    def unreadable():
        raise ValueError("Expecting value: line 1 column 1 (char 0)")

    monkeypatch.setattr(tdc, "_load_submissions", unreadable)
    r = client.get(f"/api/detonation/results?sha256={'ab' * 32}&pid=5000")
    assert r.status_code == 200 and r.get_json()["submission_posture"] is None


def test_an_acknowledgement_is_recorded_only_where_one_was_needed(tdc, client, monkeypatch, submit_box):
    monkeypatch.setattr(tdc, "_posture", lambda: copy.deepcopy(NORMAL))
    assert submit(client, b"MZ...", acknowledge_posture="yes").status_code == 200
    [sub] = submit_box.load()
    assert sub["posture"]["stance"] == "capable" and sub["posture_acknowledged"] is False


def test_an_isolated_submission_reads_the_posture_once(tdc, client, monkeypatch, submit_box, isolated_runner):
    reads = []
    monkeypatch.setattr(tdc, "_posture", lambda: reads.append(1) or dict(NORMAL, testsigning=True))
    r = submit(client, b"MZ...", netmode="isolated", acknowledge_posture="on")
    assert r.status_code == 202, r.get_json()
    assert tdc._net_jobs_wait(30)
    assert submit_box.load()[0]["posture_acknowledged"] is True
    assert len(reads) == 1


# --- the passthroughs that detonate on the box pass the same gate -------------------------------

class _Relayed:
    status_code, content, headers = 200, b'{"relayed": true}', {"Content-Type": "application/json"}


@pytest.fixture
def passthrough(tdc, monkeypatch):
    """LitterBox and the agent faked behind their proxies: `sent` lists (method, url) of what reached them."""
    box = type("Passthrough", (), {})()
    box.sent = []
    monkeypatch.setattr(tdc.requests, "post", lambda url, **kw: box.sent.append(("POST", url)) or _Relayed())
    monkeypatch.setattr(tdc.requests, "get", lambda url, **kw: box.sent.append(("GET", url)) or _Relayed())
    return box


DETONATING = ["/api/litterbox/analyze/dynamic/abc123", "/api/litterbox/api/analyze/dynamic/abc123",
              "/api/agent/execute/exec", "/api/agent/execute"]


@pytest.mark.parametrize("route", DETONATING)
def test_a_passthrough_detonation_in_the_workbench_posture_is_409(tdc, client, monkeypatch, passthrough, route):
    raw = dict(NORMAL, kernel_debug=True)
    monkeypatch.setattr(tdc, "_posture", lambda: copy.deepcopy(raw))
    r = client.post(route)
    assert r.status_code == 409
    d = r.get_json()
    assert set(d) == {"error", "posture_refused", "stance", "visible", "posture"}
    assert d["posture_refused"] is True and d["visible"] == ["kernel_debug"]
    assert d["posture"] == raw | tdc.driver_posture.stance(raw) and d["error"] == tdc.driver_posture.refusal(raw, passthrough=True)
    assert passthrough.sent == []


@pytest.mark.parametrize("route", DETONATING)
@pytest.mark.parametrize("how", ["query", "form", "json", "json-true"])
def test_a_passthrough_detonation_goes_through_when_acknowledged(tdc, client, monkeypatch, passthrough, route, how):
    monkeypatch.setattr(tdc, "_posture", lambda: dict(NORMAL, testsigning=True))
    if how == "query":
        r = client.post(route + "?acknowledge_posture=YES")
    elif how == "form":
        r = client.post(route, data={"acknowledge_posture": " on "})
    elif how == "json":
        r = client.post(route, json={"acknowledge_posture": "1"})
    else:
        r = client.post(route, json={"acknowledge_posture": True})
    assert r.status_code == 200 and r.get_json() == {"relayed": True}
    assert [m for m, _ in passthrough.sent] == ["POST"]


@pytest.mark.parametrize("route", DETONATING)
def test_a_passthrough_detonation_that_says_no_is_still_refused(tdc, client, monkeypatch, passthrough, route):
    monkeypatch.setattr(tdc, "_posture", lambda: dict(NORMAL, makemeppl=True))
    r = client.post(route + "?acknowledge_posture=no", json={"acknowledge_posture": "false"})
    assert r.status_code == 409 and passthrough.sent == []


@pytest.mark.parametrize("route", DETONATING)
def test_a_passthrough_detonation_on_the_normal_box_needs_no_acknowledgement(tdc, client, monkeypatch,
                                                                             passthrough, route):
    monkeypatch.setattr(tdc, "_posture", lambda: copy.deepcopy(NORMAL))
    assert client.post(route).status_code == 200 and len(passthrough.sent) == 1


@pytest.mark.parametrize("method,route", [
    ("POST", "/api/litterbox/upload"), ("POST", "/api/litterbox/analyze/static/abc123"),
    ("GET", "/api/litterbox/analyze/dynamic/abc123"), ("GET", "/api/litterbox/api/results/dynamic/abc123"),
    ("POST", "/api/agent/lock/release"), ("POST", "/api/agent/executed"),
    ("GET", "/api/agent/execute/exec"), ("GET", "/api/agent/logs/execution")])
def test_the_other_passthroughs_are_untouched(tdc, client, monkeypatch, passthrough, method, route):
    monkeypatch.setattr(tdc, "_posture", lambda: pytest.fail("a passthrough that runs nothing read the posture"))
    r = client.open(route, method=method)
    assert r.status_code == 200 and [m for m, _ in passthrough.sent] == [method]


# --- the path that is checked is the path that is proxied (dot segments, re-review) ------------

class _Sent:
    """What reached the faked service behind a proxy: (method, url) as `requests` would send it, its dot segments
    resolved, as `requests` resolves them before it sends."""

    def __init__(self):
        self.sent = []

    def __call__(self, method):
        def send(url, **kw):
            self.sent.append((method, tdc_requests().Request(method, url).prepare().url))
            return _Relayed()
        return send


def tdc_requests():
    import requests
    return requests


@pytest.fixture
def relayed(tdc, monkeypatch):
    sent = _Sent()
    for method in ("get", "post", "put", "delete"):
        monkeypatch.setattr(tdc.requests, method, sent(method.upper()))
    return sent


CLIMBING = [
    ("/api/litterbox/foo/../analyze/dynamic/x", "/analyze/dynamic/x"),
    ("/api/litterbox/api/../analyze/dynamic/x", "/analyze/dynamic/x"),
    ("/api/litterbox/Analyze/Dynamic/x", "/Analyze/Dynamic/x"),
    ("/api/litterbox/./analyze/./dynamic//x", "/analyze/dynamic/x"),
    ("/api/agent/./execute/exec", "/api/execute/exec"),
    ("/api/agent/x/%2e%2e/execute/exec", "/api/execute/exec"),
    ("/api/agent/foo/../execute/exec", "/api/execute/exec"),
    ("/api/agent/foo\\..\\execute\\exec", "/api/execute/exec"),
    ("/api/agent/execute;x", "/api/execute%3Bx"),
]


@pytest.mark.parametrize("route,upstream", CLIMBING)
def test_a_dot_segment_does_not_walk_past_the_gate(tdc, client, monkeypatch, relayed, route, upstream):
    monkeypatch.setattr(tdc, "_posture", lambda: dict(NORMAL, testsigning=True))
    r = client.post(route)
    assert r.status_code == 409 and r.get_json()["posture_refused"] is True and relayed.sent == []


@pytest.mark.parametrize("route,upstream", CLIMBING)
def test_the_path_that_was_checked_is_the_path_that_is_proxied(tdc, client, monkeypatch, relayed, route, upstream):
    monkeypatch.setattr(tdc, "_posture", lambda: dict(NORMAL, testsigning=True))
    r = client.post(route + "?acknowledge_posture=1")
    assert r.status_code == 200
    method, url = relayed.sent[0]
    assert method == "POST" and url.endswith(upstream), (url, upstream)


@pytest.mark.parametrize("route", ["/api/litterbox/../../x", "/api/agent/../x", "/api/agent/a/../../x",
                                   "/api/detonator/../../submissions", "/api/litterbox/x/%2e%2e/%2e%2e/y"])
@pytest.mark.parametrize("method", ["GET", "POST"])
def test_a_path_that_climbs_above_the_root_is_400(tdc, client, monkeypatch, relayed, route, method):
    monkeypatch.setattr(tdc, "_posture", lambda: copy.deepcopy(NORMAL))
    r = client.open(route, method=method)
    assert r.status_code == 400 and relayed.sent == []


def test_a_literal_percent_reaches_the_service_as_one(tdc, client, monkeypatch, relayed):
    """A `%2e` that was `%252e` on the wire is no dot: it is sent quoted, so the service cannot decode it into one."""
    monkeypatch.setattr(tdc, "_posture", lambda: dict(NORMAL, testsigning=True))
    assert client.get("/api/agent/x/%252e%252e/execute/exec").status_code == 200
    assert relayed.sent[0][1].endswith("/api/x/%252e%252e/execute/exec")


@pytest.mark.parametrize("route", ["/api/litterbox/analyze/dynamic/x", "/api/agent/execute/exec",
                                   "/api/detonator/submissions"])
def test_a_malformed_json_body_to_a_detonating_route_does_not_raise(tdc, client, monkeypatch, relayed, route):
    monkeypatch.setattr(tdc, "_posture", lambda: dict(NORMAL, testsigning=True))
    r = client.post(route, data=b'{"acknowledge_posture": tru', content_type="application/json")
    assert r.status_code == 409 and r.get_json()["posture_refused"] is True and relayed.sent == []


# --- the Detonator proxy: every POST and PUT passes the gate --------------------------------------

@pytest.mark.parametrize("method", ["POST", "PUT"])
@pytest.mark.parametrize("path", ["submissions", "profiles/1", "Foo/../submissions"])
def test_a_detonator_write_in_the_workbench_posture_is_409(tdc, client, monkeypatch, relayed, method, path):
    raw = dict(NORMAL, makemeppl=True)
    monkeypatch.setattr(tdc, "_posture", lambda: copy.deepcopy(raw))
    r = client.open(f"/api/detonator/{path}", method=method, json={"file": "x"})
    assert r.status_code == 409 and relayed.sent == []
    assert r.get_json() == {"error": tdc.driver_posture.refusal(raw, passthrough=True), "posture_refused": True,
                            "stance": "workbench", "visible": ["makemeppl"],
                            "posture": raw | tdc.driver_posture.stance(raw)}


@pytest.mark.parametrize("method", ["POST", "PUT"])
def test_a_detonator_write_goes_through_when_acknowledged(tdc, client, monkeypatch, relayed, method):
    monkeypatch.setattr(tdc, "_posture", lambda: dict(NORMAL, testsigning=True))
    r = client.open("/api/detonator/Foo/../submissions", method=method, json={"acknowledge_posture": "yes"})
    assert r.status_code == 200
    assert relayed.sent == [(method, tdc.DETONATOR_API + "/api/submissions")]


@pytest.mark.parametrize("method", ["POST", "PUT"])
def test_a_detonator_write_on_the_normal_box_needs_no_acknowledgement(tdc, client, monkeypatch, relayed, method):
    monkeypatch.setattr(tdc, "_posture", lambda: copy.deepcopy(NORMAL))
    assert client.open("/api/detonator/submissions", method=method, json={}).status_code == 200
    assert [m for m, _ in relayed.sent] == [method]


@pytest.mark.parametrize("method", ["GET", "DELETE"])
def test_a_detonator_read_or_delete_is_untouched(tdc, client, monkeypatch, relayed, method):
    monkeypatch.setattr(tdc, "_posture", lambda: pytest.fail("a Detonator read or delete read the posture"))
    assert client.open("/api/detonator/./submissions/1", method=method).status_code == 200
    assert relayed.sent == [(method, tdc.DETONATOR_API + "/api/submissions/1")]


# --- an acknowledged passthrough is kept in LOGS (final review, Important 1) --------------------

def _acknowledgements(tdc):
    return [e for e in tdc._logs.snapshot() if e["fields"].get("finding") == "posture_acknowledged"]


@pytest.mark.parametrize("route", DETONATING)
def test_a_passthrough_refusal_does_not_promise_the_result_carries_the_posture(tdc, client, monkeypatch,
                                                                               passthrough, route):
    raw = dict(NORMAL, kernel_debug=True)
    monkeypatch.setattr(tdc, "_posture", lambda: copy.deepcopy(raw))
    error = client.post(route).get_json()["error"]
    assert "the result will carry the posture" not in error
    assert error == tdc.driver_posture.refusal(raw, passthrough=True) and "kept in LOGS" not in error
    assert error.endswith("is noted in the LOGS source drivers, which keeps it only until the ring ages it out or "
                          "the web UI restarts.")
    assert _acknowledgements(tdc) == []


def test_a_detonator_refusal_does_not_promise_the_result_carries_the_posture(tdc, client, monkeypatch, relayed):
    raw = dict(NORMAL, makemeppl=True)
    monkeypatch.setattr(tdc, "_posture", lambda: copy.deepcopy(raw))
    error = client.post("/api/detonator/submissions", json={}).get_json()["error"]
    assert error == tdc.driver_posture.refusal(raw, passthrough=True)


def test_the_submit_refusal_keeps_its_sentence(tdc, client, monkeypatch, submit_box):
    raw = dict(NORMAL, testsigning=True)
    monkeypatch.setattr(tdc, "_posture", lambda: copy.deepcopy(raw))
    assert submit(client, b"MZ...").get_json()["error"] == tdc.driver_posture.refusal(raw)


@pytest.mark.parametrize("route,path", [
    ("/api/litterbox/analyze/dynamic/abc123", "analyze/dynamic/abc123"),
    ("/api/litterbox/foo/../api/analyze/dynamic/abc123", "api/analyze/dynamic/abc123"),
    ("/api/agent/./execute/exec", "execute/exec")])
def test_an_acknowledged_passthrough_detonation_writes_one_logs_event(tdc, client, monkeypatch, passthrough,
                                                                      route, path):
    raw = dict(NORMAL, testsigning=True, makemeppl=True, read_at="2026-12-09T10:00:00+00:00")
    monkeypatch.setattr(tdc, "_posture", lambda: copy.deepcopy(raw))
    assert client.post(route + "?acknowledge_posture=1").status_code == 200
    events = _acknowledgements(tdc)
    assert len(events) == 1
    event = events[0]
    assert event["source"] == "drivers"
    assert event["fields"] == {"finding": "posture_acknowledged", "path": path, "stance": "workbench",
                               "visible": "testsigning, makemeppl", "read_at": "2026-12-09T10:00:00+00:00"}
    assert path in event["message"]
    # written before the upstream call: it says the request was acknowledged and sent, never that it ran
    assert "acknowledged the workbench posture and sent" in event["message"] and "POST" in event["message"]
    assert "detonated" not in event["message"]


@pytest.mark.parametrize("method", ["POST", "PUT"])
def test_an_acknowledged_detonator_write_writes_one_logs_event(tdc, client, monkeypatch, relayed, method):
    monkeypatch.setattr(tdc, "_posture", lambda: dict(NORMAL, kernel_debug=True, read_at="t"))
    r = client.open("/api/detonator/Foo/../submissions", method=method, json={"acknowledge_posture": "yes"})
    assert r.status_code == 200
    [event] = _acknowledgements(tdc)
    assert event["fields"]["path"] == "submissions" and event["fields"]["visible"] == "kernel_debug"


def test_an_acknowledgement_on_the_normal_box_writes_nothing(tdc, client, monkeypatch, passthrough):
    monkeypatch.setattr(tdc, "_posture", lambda: copy.deepcopy(NORMAL))
    assert client.post("/api/agent/execute?acknowledge_posture=1").status_code == 200
    assert _acknowledgements(tdc) == []


def test_an_acknowledged_submit_writes_no_passthrough_event(tdc, client, monkeypatch, submit_box):
    monkeypatch.setattr(tdc, "_posture", lambda: dict(NORMAL, testsigning=True))
    submit(client, b"MZ...", acknowledge_posture="1")
    assert _acknowledgements(tdc) == []


def test_an_event_that_cannot_be_stored_does_not_stop_the_detonation(tdc, client, monkeypatch, passthrough):
    class Broken:
        def add(self, *a, **kw):
            raise RuntimeError("full")
    monkeypatch.setattr(tdc, "_posture", lambda: dict(NORMAL, testsigning=True))
    monkeypatch.setattr(tdc, "_logs", Broken())
    assert client.post("/api/agent/execute?acknowledge_posture=1").status_code == 200
    assert len(passthrough.sent) == 1
