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

import ctypes
import hashlib
import json
import ntpath
import os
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


def policy_file(path, *rules):
    """A Code Integrity policy on disk that denies what the `<Deny .../>` fragments say."""
    path.write_text("<SiPolicy><FileRules>" + "".join(rules) + "</FileRules></SiPolicy>", encoding="utf-8")
    return str(path)


def artifacts(tdc, monkeypatch, tmp_path, *, catalog=(), policy=()):
    """Point CATALOG_FILE and POLICY_FILE at files of this test's own."""
    monkeypatch.setattr(tdc, "CATALOG_FILE", catalog_file(tmp_path / "loldrivers.json", *catalog))
    monkeypatch.setattr(tdc, "POLICY_FILE", policy_file(tmp_path / "policy.xml", *policy))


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
    assert row["name"] == "tiny.sys" and row["source"] == "loaded" and row["flag_count"] == 0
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
    dossier."""
    artifacts(tdc, monkeypatch, tmp_path, catalog=(TINY_SHA256,),
              policy=('<Deny ID="ID_DENY_X" FileName="tiny.sys" />',))
    inventory(tdc, monkeypatch, machine())
    client.post("/api/drivers/inventory")
    row = client.get("/api/drivers").get_json()["drivers"][0]
    assert row["blocklist"] == {"state": "blocked", "rule_kind": "filename", "rule_id": "ID_DENY_X",
                                "policy_source": "xml", "basis": ["filename"], "complete": True}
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


def test_a_run_while_one_is_going_on_is_refused(tdc, client, monkeypatch):
    """Two runs would read every driver file on the box twice over, at the same time."""
    monkeypatch.setattr(tdc, "_driver_inventory_running", True)
    answer = client.post("/api/drivers/inventory")
    assert answer.status_code == 409 and "already" in answer.get_json()["error"]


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
    assert result["count"] == 2 and result["known_vulnerable"] == 1 and result["flag_count"] == 0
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
