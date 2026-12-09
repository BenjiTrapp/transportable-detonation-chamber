"""`make symbols`: the kernel's own PDB signature, and the store the box reads it from.

The box has no real internet, so `scripts/fetch-symbols.py` runs on the host. Two defects
these tests exist against:

  * guessing the signature. Which PDB a kernel needs is written in that kernel's own debug
    directory; a version number or a build string is not that answer, and a store built from
    a guess reports symbols that belong to another kernel.
  * a name out of the binary deciding where a file is written. The PDB name is attacker-
    adjacent data (it comes out of a file), so it may name a file and nothing else.
"""

import importlib.util
import os
import struct
import subprocess
import sys
import uuid

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "fetch-symbols.py")

pefile = pytest.importorskip("pefile")


def _module():
    """The script, loaded by path: its name carries a dash, so it cannot be imported."""
    spec = importlib.util.spec_from_file_location("fetch_symbols", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fetch_symbols = _module()

GUID = uuid.UUID("3a2b1c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d")
_DEBUG_DIRECTORY_SIZE = 28
_IMAGE_DEBUG_TYPE_CODEVIEW = 2


def codeview(pdb="ntkrnlmp.pdb", guid=GUID, age=1):
    """A CodeView RSDS record as a PE's debug directory carries it."""
    return b"RSDS" + guid.bytes_le + struct.pack("<I", age) + pdb.encode("utf-8") + b"\0"


def pe_with_debug(record=None, **kwargs):
    """A PE whose DEBUG data directory points at a CodeView record in its own section.

    Built here rather than by the script: a helper the production code carries only for a
    test is test-only code in the wrong place. conftest's `make_pe` gives the PE, this adds
    the debug directory and the record by patching the bytes it produced.
    """
    from conftest import make_pe

    record = codeview() if record is None else record
    payload = b"\0" * _DEBUG_DIRECTORY_SIZE + record
    data = bytearray(make_pe(sections=((".debug", payload),), **kwargs))
    parsed = pefile.PE(data=bytes(data), fast_load=True)
    section = next(s for s in parsed.sections if s.Name.rstrip(b"\0") == b".debug")
    va, raw = section.VirtualAddress, section.PointerToRawData
    entry = struct.pack("<IIHHIIII", 0, 0, 0, 0, _IMAGE_DEBUG_TYPE_CODEVIEW, len(record),
                        va + _DEBUG_DIRECTORY_SIZE, raw + _DEBUG_DIRECTORY_SIZE)
    data[raw:raw + _DEBUG_DIRECTORY_SIZE] = entry
    # DATA_DIRECTORY[6] is IMAGE_DIRECTORY_ENTRY_DEBUG
    directory = parsed.OPTIONAL_HEADER.DATA_DIRECTORY[6]
    offset = directory.get_file_offset()
    data[offset:offset + 8] = struct.pack("<II", va, _DEBUG_DIRECTORY_SIZE)
    parsed.close()
    return bytes(data)


def test_the_signature_comes_out_of_the_binary_not_a_guess():
    found = fetch_symbols.pdb_signature(pe_with_debug())
    assert found == {"pdb": "ntkrnlmp.pdb", "guid": "3A2B1C4D5E6F7A8B9C0D1E2F3A4B5C6D", "age": 1}


def test_an_age_above_nine_is_hex_as_the_symbol_server_spells_it():
    found = fetch_symbols.pdb_signature(pe_with_debug(codeview(age=26)))
    assert found["age"] == 26
    assert fetch_symbols.symbol_key(found) == "3A2B1C4D5E6F7A8B9C0D1E2F3A4B5C6D1A"


@pytest.mark.parametrize("data", [b"", b"MZ", b"MZ" + b"\0" * 4096, b"not a pe at all"])
def test_a_file_that_is_no_pe_is_none_not_an_exception(data):
    assert fetch_symbols.pdb_signature(data) is None


def test_a_pe_without_a_codeview_record_is_none():
    from conftest import make_pe
    assert fetch_symbols.pdb_signature(make_pe()) is None


@pytest.mark.parametrize("record", [b"RSDS", b"RSDS" + b"\0" * 8, b"NB10" + b"\0" * 32,
                                    b"RSDS" + GUID.bytes_le + struct.pack("<I", 1)])
def test_a_cut_or_foreign_codeview_record_is_none(record):
    assert fetch_symbols.pdb_signature(pe_with_debug(record)) is None


def test_the_url_and_the_store_path_are_the_symbol_server_layout():
    signature = {"pdb": "ntkrnlmp.pdb", "guid": "ABCDEF0123456789ABCDEF0123456789", "age": 2}
    key = "ABCDEF0123456789ABCDEF0123456789" + "2"
    assert fetch_symbols.symbol_url(signature) == (
        "https://msdl.microsoft.com/download/symbols/ntkrnlmp.pdb/%s/ntkrnlmp.pdb" % key)
    assert fetch_symbols.store_path("/out", signature) == os.path.join(
        "/out", "ntkrnlmp.pdb", key, "ntkrnlmp.pdb")


@pytest.mark.parametrize("pdb", ["../../x.pdb", "a/b.pdb", "a\\b.pdb", "", "   ", "x" * 300, ".", "..",
                                 "x\0.pdb", "x\n.pdb", None, 7])
def test_a_pdb_name_out_of_a_binary_cannot_decide_where_a_file_goes(pdb):
    with pytest.raises(ValueError):
        fetch_symbols.store_path("/out", {"pdb": pdb, "guid": "A" * 32, "age": 1})
    with pytest.raises(ValueError):
        fetch_symbols.symbol_url({"pdb": pdb, "guid": "A" * 32, "age": 1})


@pytest.mark.parametrize("guid", ["", "ZZZ", "A" * 31, "A" * 33, None, 7, "A" * 32 + "/x"])
def test_a_guid_that_is_not_one_is_refused(guid):
    with pytest.raises(ValueError):
        fetch_symbols.store_path("/out", {"pdb": "nt.pdb", "guid": guid, "age": 1})


@pytest.mark.parametrize("age", [None, "1", -1, 0.5, True])
def test_an_age_that_is_no_age_is_refused(age):
    with pytest.raises(ValueError):
        fetch_symbols.store_path("/out", {"pdb": "nt.pdb", "guid": "A" * 32, "age": age})


def test_dry_run_fetches_nothing_and_names_what_it_would_fetch(tmp_path):
    kernel = tmp_path / "ntoskrnl.exe"
    kernel.write_bytes(pe_with_debug())
    out = tmp_path / "store"
    done = subprocess.run([sys.executable, SCRIPT, "--kernel", str(kernel), "--out", str(out), "--dry-run"],
                          capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr
    assert "msdl.microsoft.com" in done.stdout and "ntkrnlmp.pdb" in done.stdout
    assert not out.exists(), "a dry run writes nothing"


def test_a_kernel_without_a_signature_fails_with_a_reason_and_writes_nothing(tmp_path):
    kernel = tmp_path / "ntoskrnl.exe"
    kernel.write_bytes(b"MZ" + b"\0" * 512)
    out = tmp_path / "store"
    done = subprocess.run([sys.executable, SCRIPT, "--kernel", str(kernel), "--out", str(out), "--dry-run"],
                          capture_output=True, text=True, timeout=120)
    assert done.returncode != 0
    assert "signature" in (done.stdout + done.stderr).lower()
    assert not out.exists()


def test_a_kernel_that_is_not_there_says_so(tmp_path):
    done = subprocess.run([sys.executable, SCRIPT, "--kernel", str(tmp_path / "nope.exe"), "--dry-run"],
                          capture_output=True, text=True, timeout=120)
    assert done.returncode != 0 and "nope.exe" in done.stdout + done.stderr


def test_the_store_record_says_what_it_holds_and_where_it_came_from(tmp_path):
    signature = {"pdb": "ntkrnlmp.pdb", "guid": "A" * 32, "age": 1}
    record = fetch_symbols.store_record(signature, kernel="C:\\Windows\\System32\\ntoskrnl.exe")
    assert record["pdb"] == "ntkrnlmp.pdb" and record["guid"] == "A" * 32 and record["age"] == 1
    assert record["key"] == "A" * 32 + "1"
    assert record["kernel"].endswith("ntoskrnl.exe") and record["fetched_at"]
    assert "msdl.microsoft.com" in record["source"]


def test_the_make_targets_and_the_gitignore_are_there():
    def read(*parts):
        with open(os.path.join(ROOT, *parts), encoding="utf-8") as handle:
            return handle.read()

    assert "\nsymbols:" in read("Makefile") and ".PHONY: symbols" in read("Makefile")
    assert "fetch-symbols.py" in read("Makefile")
    assert "'symbols'" in read("make.ps1")
    assert "prebuilt/symbols/" in read(".gitignore")
    assert "make symbols" in read("docs", "installation.md")


# --- the deferred minors ---------------------------------------------------------------------

def test_one_reader_reads_the_codeview_record_for_both_callers():
    """KV-3: `app._kd_codeview` and `fetch-symbols._codeview` each parsed the RSDS record.

    They disagreed in two ways that decide a symbol state: the key (`name` against `pdb`) and
    what a name that is not UTF-8 does (one replaced the bytes, the other refused). The symbol
    state of a box is `ok` or `stale` by comparing what these two read, so two readers is a
    coin toss by construction.
    """
    sys.path.insert(0, os.path.join(ROOT, "webui"))
    import kd_probe
    record = (b"RSDS" + bytes(range(16)) + struct.pack("<I", 7)
              + b"C:\\build\\ntkrnlmp.pdb\0")
    out = kd_probe.codeview_record(record)
    # The symbol server spells the GUID with the first three fields little-endian and upper
    # case, and the last eight bytes as they lie: 00010203 04 05 / 06 07 -> 03020100 0504 0706.
    assert out == {"pdb": "ntkrnlmp.pdb", "age": 7,
                   "guid": "030201000504070608090A0B0C0D0E0F"}
    # and the script reads it through the same function
    assert _module().codeview_record is kd_probe.codeview_record


@pytest.mark.parametrize("record", [
    b"",
    b"RSDS",
    b"NB10" + bytes(range(16)) + struct.pack("<I", 1) + b"x.pdb\0",
    b"RSDS" + bytes(range(16)) + struct.pack("<I", 1) + b"\0",
    b"RSDS" + bytes(range(16)) + struct.pack("<I", 1) + b"\xff\xfe\\\0",
])
def test_a_record_the_one_reader_cannot_read_is_none_for_both(record):
    sys.path.insert(0, os.path.join(ROOT, "webui"))
    import kd_probe
    assert kd_probe.codeview_record(record) is None


# --- Critical 2: a missing dependency must not be reported as a measurement ------------------

def test_a_missing_pefile_says_that_and_not_that_the_kernel_has_no_record(tmp_path):
    """`make symbols` ran bare `python3`, where `pefile` need not be installed at all.

    `codeview_of_pe` answered None on ImportError, and the script printed "carries no PDB
    signature (no CodeView record), so there is nothing to ask for" - a statement about the
    user's kernel, made without reading it. This is the only route to symbols, and symbols gate
    four of the seven named kd queries.
    """
    sys.path.insert(0, os.path.join(ROOT, "webui"))
    import kd_probe
    with pytest.raises(kd_probe.PefileMissing):
        kd_probe.codeview_of_pe(b"MZ" + b"\0" * 64, pefile_module=None)


def test_the_script_says_which_interpreter_to_install_it_for(tmp_path, monkeypatch, capsys):
    """In this process, because the seam is a function and not an environment variable.

    A knob the script reads only for a test would be production code that exists for the test;
    `_import_pefile` is the real import, and a test brings a version of it that finds nothing.
    """
    kernel = tmp_path / "ntoskrnl.exe"
    kernel.write_bytes(b"MZ" + b"\0" * 64)
    module = _module()
    sys.path.insert(0, os.path.join(ROOT, "webui"))
    import kd_probe
    monkeypatch.setattr(kd_probe, "_import_pefile", lambda: None)
    code = module.main(["--kernel", str(kernel), "--out", str(tmp_path / "store")])
    said = capsys.readouterr().out
    assert code != 0
    assert "pefile" in said, said
    assert "no CodeView record" not in said, said
    assert "make symbols" in said, "it names the target that has the dependency"
    assert not (tmp_path / "store").exists(), "nothing was written"


def test_make_symbols_runs_the_interpreter_that_has_the_dependency():
    """`python3` on a fresh clone is not the venv, and pefile lives in the venv."""
    makefile = open(os.path.join(ROOT, "Makefile"), encoding="utf-8").read()
    target = makefile[makefile.index("\nsymbols:"):]
    target = target[:target.index("\n.PHONY")] if "\n.PHONY" in target else target
    # the Makefile's own name for the venv interpreter, either spelling
    assert "$(PYTHON)" in target or "$(VENV_DIR)/bin/python" in target, target
    assert "\tpython3 scripts/fetch-symbols.py" not in target
    assert "venv-floor" in target or "$(VENV_DIR)/bin/activate" in target, "the venv has to be there first"
    ps = open(os.path.join(ROOT, "make.ps1"), encoding="utf-8").read()
    block = ps[ps.index("    'symbols' {"):]
    block = block[:block.index("\n    'loldrivers'")]
    assert ".venv" in block, block
