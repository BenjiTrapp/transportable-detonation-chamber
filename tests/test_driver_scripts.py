"""The two data files of the DRIVERS tab: fetched on the host, installed in the VM.

`scripts/fetch-loldrivers.py` puts the LOLDrivers catalog and Microsoft's driver
blocklist into `prebuilt/loldrivers`; `scripts/install-loldrivers.ps1` puts them
where `webui/app.py` reads them. Nothing here downloads anything: the fetch runs
against a download of this test's own, and of the installer what is testable off
Windows is tested - its shape, and the two checks that decide whether a file is
good enough to install, run through pwsh.
"""

import glob
import importlib.util
import io
import os
import re
import shutil
import subprocess
import zipfile
from datetime import datetime, timezone

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES = os.path.join(ROOT, "tests", "samples", "drivers")
# Said by the install script and by the stamp: the .p7b is placed, not read.
P7B_NOTE = "has no parser in TDC"
REGISTRY_ARCH = r"HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment"


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def _script():
    return _read("scripts", "install-loldrivers.ps1")


def _fetch_module():
    """scripts/fetch-loldrivers.py as a module; its file name is no identifier."""
    path = os.path.join(ROOT, "scripts", "fetch-loldrivers.py")
    spec = importlib.util.spec_from_file_location("tdc_fetch_loldrivers", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _catalog_blob():
    with open(os.path.join(SAMPLES, "loldrivers_small.json"), "rb") as fh:
        return fh.read()


def _policy_text():
    return _read("tests", "samples", "drivers", "policy_small.xml")


P7B_BLOB = b"\x08\x00\x00\x00" + b"a binary code integrity policy, not XML" * 4


def _package(members=None):
    """The blocklist download as Microsoft publishes it: a ZIP of one folder with
    the policy in both XML formats, the .p7b and the .cip of the same blob."""
    if members is None:
        members = {"VulnerableDriverBlockList/DriverPolicy_Enforced.xml": _policy_text().encode("utf-8"),
                   "VulnerableDriverBlockList/DriverPolicy_Enforced_LegacyFormat.xml":
                       _policy_text().replace("<VersionEx>1.0.0.1", "<VersionEx>0.0.0.1").encode("utf-8"),
                   "VulnerableDriverBlockList/SiPolicy_Enforced_LegacyFormat.p7b": P7B_BLOB,
                   "VulnerableDriverBlockList/{c017f6d6}_Enforced.cip": P7B_BLOB}
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def _download(**answers):
    """A download that answers from url -> bytes, or raises what it is given."""
    def fetch(url):
        answer = answers[url]
        if isinstance(answer, Exception):
            raise answer
        return answer
    return fetch


def _today():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


# --- the host side: scripts/fetch-loldrivers.py ----------------------------

def test_fetch_writes_both_artifacts_and_a_stamp(tmp_path):
    module = _fetch_module()
    code = module.main(fetch=_download(**{module.CATALOG_URL: _catalog_blob(),
                                          module.BLOCKLIST_URL: _package()}),
                       out_dir=str(tmp_path))
    assert code == 0
    # byte for byte what was downloaded: the digest in the stamp and in the VM's
    # marker is of these bytes, and the policy keeps Microsoft's own encoding
    assert (tmp_path / "loldrivers.json").read_bytes() == _catalog_blob()
    assert (tmp_path / "policy.xml").read_text(encoding="utf-8") == _policy_text()
    assert (tmp_path / "policy.p7b").read_bytes() == P7B_BLOB
    stamp = (tmp_path / "SOURCES.md").read_text(encoding="utf-8")
    # stand and source per artifact, so a six-month-old copy can be told from today's
    assert module.CATALOG_URL in stamp and module.BLOCKLIST_URL in stamp
    assert _today() in stamp
    # the fixture: two entries that can be looked up, one that nothing could find
    assert "2 entries, 1 without a usable sample" in stamp
    # four deny rules: the hash, the two file-name rules (one with both bounds, one with a
    # MinimumFileVersion alone) and the denied signer
    assert "4 deny rules" in stamp and "1.0.0.1" in stamp
    assert P7B_NOTE in stamp
    assert "make loldrivers" in stamp


def test_fetch_refuses_a_catalog_the_web_ui_could_not_read(tmp_path):
    """A feed that answered with an error document, or a transfer cut short.

    `driver_catalog` is the reader the VM uses, so what it refuses is refused
    here - on the host, where it can be seen, instead of on the box as an
    `unreadable` catalog."""
    module = _fetch_module()
    for blob in (b"<html><body>503 Service Unavailable</body></html>",
                 _catalog_blob()[:600],
                 b'{"drivers": []}',
                 b""):
        code = module.main(fetch=_download(**{module.CATALOG_URL: blob,
                                              module.BLOCKLIST_URL: _package()}),
                           out_dir=str(tmp_path))
        assert code == 1, blob[:20]
        assert not (tmp_path / "loldrivers.json").exists(), blob[:20]
        # the other artifact is not held hostage by it
        assert (tmp_path / "policy.xml").exists()


def test_fetch_refuses_a_catalog_of_nothing(tmp_path):
    # a list of no entries is not a catalog: it would leave every driver
    # `unknown` and read like an answer (driver_catalog's docstring)
    module = _fetch_module()
    code = module.main(fetch=_download(**{module.CATALOG_URL: b"[]",
                                          module.BLOCKLIST_URL: _package()}),
                       out_dir=str(tmp_path))
    assert code == 1
    assert not (tmp_path / "loldrivers.json").exists()


def test_fetch_keeps_the_copy_it_has_when_a_download_fails(tmp_path):
    """An interrupted refresh changes nothing: what is there still works."""
    module = _fetch_module()
    assert module.main(fetch=_download(**{module.CATALOG_URL: _catalog_blob(),
                                          module.BLOCKLIST_URL: _package()}),
                       out_dir=str(tmp_path)) == 0
    before = (tmp_path / "loldrivers.json").read_bytes()
    code = module.main(fetch=_download(**{module.CATALOG_URL: OSError("connection reset"),
                                          module.BLOCKLIST_URL: OSError("connection reset")}),
                       out_dir=str(tmp_path))
    assert code == 1
    assert (tmp_path / "loldrivers.json").read_bytes() == before
    assert (tmp_path / "policy.xml").read_text(encoding="utf-8") == _policy_text()
    stamp = (tmp_path / "SOURCES.md").read_text(encoding="utf-8")
    # the stamp tells the reader the copy is the old one and why
    assert "connection reset" in stamp
    assert "not refreshed" in stamp.lower()


def test_fetch_says_in_the_stamp_when_there_is_nothing_to_fall_back_on(tmp_path):
    module = _fetch_module()
    code = module.main(fetch=_download(**{module.CATALOG_URL: OSError("no route to host"),
                                          module.BLOCKLIST_URL: OSError("no route to host")}),
                       out_dir=str(tmp_path))
    assert code == 1
    assert sorted(p.name for p in tmp_path.iterdir()) == ["SOURCES.md"]
    stamp = (tmp_path / "SOURCES.md").read_text(encoding="utf-8")
    assert "no route to host" in stamp
    # an absent artifact is a named state: the stamp says what the tab does without it
    assert "unknown" in stamp


def test_fetch_takes_the_current_xml_and_the_p7b_out_of_the_published_package(tmp_path):
    """Both Microsoft artifacts, each under the name the reading side expects.

    The package carries the policy twice (the current format and the legacy one
    for pre-1903 Windows) plus the binary blob as .p7b and .cip. `policy.xml` is
    the current format - `driver_policy` reads either - and `policy.p7b` is
    placed beside it for whoever has a parser for it."""
    module = _fetch_module()
    assert module.main(fetch=_download(**{module.CATALOG_URL: _catalog_blob(),
                                          module.BLOCKLIST_URL: _package()}),
                       out_dir=str(tmp_path)) == 0
    assert "<VersionEx>1.0.0.1" in (tmp_path / "policy.xml").read_text(encoding="utf-8")
    assert (tmp_path / "policy.p7b").read_bytes() == P7B_BLOB


def test_fetch_falls_back_to_the_only_xml_the_package_has(tmp_path):
    # the package's member names have changed before; one XML is enough
    module = _fetch_module()
    package = _package({"VulnerableDriverBlockList/SiPolicy_Enforced_LegacyFormat.xml":
                            _policy_text().encode("utf-8"),
                        "VulnerableDriverBlockList/SiPolicy_Enforced.p7b": P7B_BLOB})
    assert module.main(fetch=_download(**{module.CATALOG_URL: _catalog_blob(),
                                          module.BLOCKLIST_URL: package}),
                       out_dir=str(tmp_path)) == 0
    assert "<VersionEx>1.0.0.1" in (tmp_path / "policy.xml").read_text(encoding="utf-8")


def test_fetch_leaves_no_p7b_of_an_older_package_behind(tmp_path):
    """The blocklist's two files come from one package.

    A `.p7b` of an older one beside a newer `policy.xml` would be a copy nobody
    asked for, under a name that says it belongs to the policy next to it. And a
    package without one is no failure: nothing reads it."""
    module = _fetch_module()
    assert module.main(fetch=_download(**{module.CATALOG_URL: _catalog_blob(),
                                          module.BLOCKLIST_URL: _package()}),
                       out_dir=str(tmp_path)) == 0
    assert (tmp_path / "policy.p7b").read_bytes() == P7B_BLOB
    xml_only = _package({"VulnerableDriverBlockList/DriverPolicy_Enforced.xml":
                             _policy_text().encode("utf-8")})
    assert module.main(fetch=_download(**{module.CATALOG_URL: _catalog_blob(),
                                          module.BLOCKLIST_URL: xml_only}),
                       out_dir=str(tmp_path)) == 0
    assert not (tmp_path / "policy.p7b").exists()
    stamp = (tmp_path / "SOURCES.md").read_text(encoding="utf-8")
    assert "Not in the package" in stamp and P7B_NOTE in stamp
    assert "the package carried no .p7b" in stamp


@pytest.mark.parametrize("package,reason", [
    (b"PK\x03\x04 and then nothing", "not a readable"),
    (_package({"VulnerableDriverBlockList/readme.txt": b"nothing to see"}), "no policy"),
    (_package({"VulnerableDriverBlockList/DriverPolicy_Enforced.xml": b"<Rules><Rule/></Rules>"}),
     "SiPolicy"),
    (_package({"VulnerableDriverBlockList/DriverPolicy_Enforced.xml": b"<SiPolicy><FileRules/></SiPolicy>"}),
     "denies nothing"),
])
def test_fetch_refuses_a_blocklist_that_is_not_one(tmp_path, package, reason):
    """A policy that `driver_policy` could not read, and one that denies nothing.

    An empty policy is not a clean machine: installing it would turn every
    verdict into `unknown` while the file looks fine."""
    module = _fetch_module()
    code = module.main(fetch=_download(**{module.CATALOG_URL: _catalog_blob(),
                                          module.BLOCKLIST_URL: package}),
                       out_dir=str(tmp_path))
    assert code == 1
    assert not (tmp_path / "policy.xml").exists()
    assert not (tmp_path / "policy.p7b").exists()
    stamp = (tmp_path / "SOURCES.md").read_text(encoding="utf-8")
    assert reason in stamp, stamp
    assert (tmp_path / "loldrivers.json").exists()


def test_fetch_validates_with_the_readers_the_web_ui_uses():
    # not a second implementation of the parsing: the host script imports the
    # two modules the tab reads these files with
    source = _read("scripts", "fetch-loldrivers.py")
    assert "import driver_catalog" in source and "import driver_policy" in source
    assert "load_catalog" in source and "parse_policy_xml" in source


def test_the_make_target_refreshes_the_two_files():
    make = _read("Makefile")
    assert re.search(r"(?m)^\.PHONY: loldrivers$", make)
    assert re.search(r"(?m)^loldrivers:", make)
    assert "scripts/fetch-loldrivers.py" in make
    ps1 = _read("make.ps1")
    start = ps1.index("[ValidateSet(")
    assert "'loldrivers'" in ps1[start:ps1.index(")]", start)]
    assert "scripts\\fetch-loldrivers.py" in ps1


# --- the guest side: scripts/install-loldrivers.ps1 ------------------------

def test_the_install_script_satisfies_the_house_rules():
    script = _script()
    params = re.search(r"^param\s*\((.*?)^\)", script, re.S | re.M | re.I)
    assert params, "no param( block"
    assert re.search(r"\[switch\]\s*\$Force\b", params.group(1))
    # the "already there" short cut only applies without -Force
    assert re.search(r"(?m)^\s*\}?\s*(?:if|elseif)\s*\(.*-not\s+\$Force\b.*\)\s*\{", script)
    # the marker, written as every install script writes it
    assert "tdc-release.txt" in script and "Set-Content" in script
    # the OS architecture comes from the registry: a child of an emulated x64
    # process reads AMD64 in its own environment
    assert re.search(REGISTRY_ARCH, script, re.I)
    assert "PROCESSOR_ARCHITEW6432" in script
    assert re.search(r"\$isArm64\s*=\s*\(\$osArch\s+-eq\s+\"ARM64\"\)", script)
    assert not re.search(r'\$env:PROCESSOR_ARCHITECTURE\s+-eq\s+"ARM64"', script, re.I)
    # a file that would not go into the install dir is no install
    for match in re.finditer(r"(?m)^[^#\n]*\b(?:Copy-Item|Move-Item)\b[^\n]*$", script):
        line = match.group(0)
        if "$InstallDir" in line or "$CatalogFile" in line or "$PolicyFile" in line or "$P7bFile" in line:
            assert "-ErrorAction Stop" in line, line


def test_the_install_script_writes_where_the_web_ui_reads():
    """The reading side owns the paths; the installer may not invent its own."""
    app = _read("webui", "app.py")
    assert 'LOLDRIVERS_DIR = r"C:\\tools\\loldrivers"' in app
    assert 'CATALOG_FILE = LOLDRIVERS_DIR + r"\\loldrivers.json"' in app
    assert 'POLICY_FILE = LOLDRIVERS_DIR + r"\\policy.xml"' in app
    script = _script()
    assert re.search(r'\$InstallDir\s*=\s*"C:\\tools\\loldrivers"', script)
    assert re.search(r'\$CatalogFile\s*=\s*"\$InstallDir\\loldrivers\.json"', script)
    assert re.search(r'\$PolicyFile\s*=\s*"\$InstallDir\\policy\.xml"', script)
    assert re.search(r'\$P7bFile\s*=\s*"\$InstallDir\\policy\.p7b"', script)


def test_a_file_that_did_not_arrive_never_breaks_provisioning():
    """The tab works without the catalog - every driver reads `unknown`. So a
    download that failed ends in 0, and only `-Force` (a tool update, which was
    asked to replace something) ends in 1."""
    script = _script()
    assert script.count("exit 1") == 1
    forced = re.search(r"(?m)^if \(\$Force -and[^\n]*\{.*?^\}", script, re.S)
    assert forced and "exit 1" in forced.group(0)
    assert script.rstrip().endswith("exit 0")


def test_the_install_script_prefers_the_copy_the_host_brought():
    """`make loldrivers` puts both files in prebuilt/, which provisioning copies
    to C:\\vagrant\\prebuilt - a box behind a slow line, or one whose feed is
    down, still gets a catalog. Downloading itself is the fallback, not an
    error: provisioning may go to the net."""
    script = _script()
    assert re.search(r'\$Prebuilt\s*=\s*"C:\\vagrant\\prebuilt\\loldrivers"', script)
    assert script.index("$Prebuilt") < script.index("$CatalogUrl")
    assert "https://www.loldrivers.io/api/drivers.json" in script
    assert "https://aka.ms/VulnerableDriverBlockList" in script


def test_a_host_copy_that_does_not_check_out_is_no_source():
    """A corrupt or half-copied file in prebuilt/ must not cost the box the
    catalog the feed would still have given it: each source is checked, and one
    that failed is dropped so the download runs. Nothing is installed except
    from a source that checked out."""
    script = _script()
    for prebuilt, flag, source, check in (
            ('if (Test-Path "$Prebuilt\\loldrivers.json") {', "$catalogOk", "$catalogSource",
             "Test-CatalogFile"),
            ('if (Test-Path "$Prebuilt\\policy.xml") {', "$policyOk", "$policySource",
             "Test-PolicyFile")):
        block = script[script.index(prebuilt):script.index("if (-not %s) {" % source)]
        assert "%s = %s -Path" % (flag, check) in block, prebuilt
        assert "%s = $null" % source in block, prebuilt
        download = script[script.index("if (-not %s) {" % source):script.index("if (%s) {" % flag)]
        assert "if (%s) { %s = %s -Path" % (source, flag, check) in download, source
    assert script.index("if ($catalogOk) {") < script.index("-Destination $CatalogFile")
    assert script.index("if ($policyOk) {") < script.index("-Destination $PolicyFile")


def test_the_installer_leaves_no_p7b_of_an_older_package_behind():
    # the same rule as on the host: the blocklist's two files come from one
    # package, so a .p7b nothing brought this time does not stay
    script = _script()
    removal = re.search(r"\} elseif \(\$policyInstalled -and \(Test-Path \$P7bFile\)\) \{(.*?)\n    \}",
                        script, re.S)
    assert removal and "Remove-Item $P7bFile" in removal.group(1)


def test_the_short_cut_says_how_old_the_copies_are():
    # nothing refreshes these files on its own, and a reader who skips the
    # install has to be able to see a six-month-old catalog for what it is
    script = _script()
    branch = script[script.index("-not $Force) {"):script.index("# --- What a file has to be")]
    assert "tdc-release.txt" in branch and "Get-Content" in branch


def test_the_marker_records_the_stand_and_the_source_of_each_artifact():
    script = _script()
    assert re.search(r'Set-Content -Path "\$InstallDir\\tdc-release\.txt" -Value \$markerLines', script)
    lines = script[script.index("$markerLines = @("):
                   script.index('Set-Content -Path "$InstallDir\\tdc-release.txt"')]
    for needle in ('-Label "catalog"', '-Label "policy"', '-Label "policy-p7b"',
                   "-Source $catalogSource", "-Source $policySource"):
        assert needle in lines, needle
    builder = _function_body(script, "Get-ArtifactLine")
    # the stand is the file's own date, not the day of the install: a catalog the
    # host fetched in June stays a June catalog
    assert "LastWriteTime" in builder
    assert "sha256" in builder and "Length" in builder


def test_nothing_claims_the_p7b_is_read_here():
    """Two artifacts, one parser: `driver_policy` reads the XML, and the .p7b is
    a binary CI policy nothing in this repo opens. It is placed, and said to be
    placed - a file that looks installed and is never read is worse."""
    assert P7B_NOTE in _script()
    assert P7B_NOTE in _read("scripts", "fetch-loldrivers.py")
    # and the web UI reads the XML, which is why that is the one it is given
    assert 'POLICY_FILE = LOLDRIVERS_DIR + r"\\policy.xml"' in _read("webui", "app.py")
    assert "parse_policy_xml" in _read("webui", "driver_policy.py")


def test_the_script_reaches_the_vm():
    name = "install-loldrivers.ps1"
    # every deploy path ships install-*.ps1 by glob, so the name alone carries
    # the script to a VM that is already up
    assert os.path.join(ROOT, "scripts", name) in glob.glob(os.path.join(ROOT, "scripts", "install-*.ps1"))
    assert 'glob.glob(os.path.join(REPO, "scripts", "install-*.ps1"))' in _read("scripts", "deploy-utm.py")
    assert "scripts/install-*.ps1" in _read("Makefile")
    assert "-Filter 'install-*.ps1'" in _read("make.ps1")
    # a fresh box gets it from the provisioners, which are three lists that have
    # to stay in step
    for where, marker in (("Vagrantfile", "scripts/" + name), ("Vagrantfile.utm", "scripts/" + name),
                          ("scripts/setup-macos-utm.sh", '"%s"' % name)):
        text = _read(*where.split("/"))
        assert text.count(marker) == 1, where
        webui = "scripts/install-webui.ps1" if where.startswith("Vagrantfile") else '"install-webui.ps1"'
        assert text.index(marker) < text.index(webui), where


# --- the installer's two checks, run through pwsh ---------------------------

def _pwsh():
    pwsh = shutil.which("pwsh") or ("/opt/homebrew/bin/pwsh" if os.path.exists("/opt/homebrew/bin/pwsh") else None)
    if not pwsh:
        pytest.skip("pwsh not installed")
    return pwsh


def _function_body(script, name):
    match = re.search(r"(?m)^function %s\b[^\n]*\{\n(.*?)^\}" % re.escape(name), script, re.S)
    assert match, f"no function {name}"
    return match.group(1)


def test_the_install_script_parses():
    path = os.path.join(ROOT, "scripts", "install-loldrivers.ps1")
    command = ("$e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile("
               f"'{path}', [ref]$null, [ref]$e); if ($e) {{ $e | ForEach-Object {{ $_.Message }}; exit 1 }}")
    proc = subprocess.run([_pwsh(), "-NoProfile", "-Command", command],
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr


def _run_checks(tmp_path, cases):
    """The installer's own Test-CatalogFile / Test-PolicyFile over files on disk.

    `cases` is name -> (which check, bytes); the answer is name -> True/False."""
    script = _script()
    program = ["Set-StrictMode -Version Latest", "$ErrorActionPreference = 'Continue'",
               "function Test-CatalogFile {\n" + _function_body(script, "Test-CatalogFile") + "}",
               "function Test-PolicyFile {\n" + _function_body(script, "Test-PolicyFile") + "}"]
    for name, (check, blob) in cases.items():
        path = tmp_path / name
        path.write_bytes(blob)
        program.append(f"Write-Host \"RESULT {name}=$(Test-{check}File -Path '{path}')\"")
    source = tmp_path / "checks.ps1"
    source.write_text("\n".join(program) + "\n")
    proc = subprocess.run([_pwsh(), "-NoProfile", "-File", str(source)],
                          capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    answers = dict(re.findall(r"^RESULT (\S+)=(True|False)$", proc.stdout, re.M))
    assert len(answers) == len(cases), proc.stdout + proc.stderr
    return {name: value == "True" for name, value in answers.items()}


def test_the_installer_only_takes_a_file_the_web_ui_could_read(tmp_path):
    """What the two checks are for: a file that reaches C:\\tools\\loldrivers and
    then reads as `unreadable` is worse than the `missing` of a box without it.

    The checks are deliberately cheap - the published catalog is 36 MB of JSON
    and parsing it in PowerShell would cost a minute of provisioning - so they
    answer "a complete file of the right kind", and the web UI does the reading.
    """
    answers = _run_checks(tmp_path, {
        "good.json": ("Catalog", _catalog_blob()),
        "error-page.json": ("Catalog", b"<html><body>503 Service Unavailable</body></html>"),
        "truncated.json": ("Catalog", _catalog_blob()[:1500]),
        "object.json": ("Catalog", b'{"drivers": []}' + b" " * 2000),
        "empty.json": ("Catalog", b""),
        "nothing.json": ("Catalog", b"[]"),
        "good.xml": ("Policy", _policy_text().encode("utf-8")),
        "bom.xml": ("Policy", b"\xef\xbb\xbf" + _policy_text().encode("utf-8")),
        "truncated.xml": ("Policy", _policy_text()[:400].encode("utf-8")),
        "not-a-policy.xml": ("Policy", b"<Rules><Rule/></Rules>"),
        "denies-nothing.xml": ("Policy", b"<SiPolicy><FileRules/></SiPolicy>"),
        "empty.xml": ("Policy", b""),
    })
    assert answers == {"good.json": True, "error-page.json": False, "truncated.json": False,
                       "object.json": False, "empty.json": False, "nothing.json": False,
                       # Microsoft publishes the XML with a byte order mark, and the
                       # web UI reads it through it: so must the check
                       "good.xml": True, "bom.xml": True, "truncated.xml": False,
                       "not-a-policy.xml": False, "denies-nothing.xml": False, "empty.xml": False}
