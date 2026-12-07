"""`install-makemeppl.ps1`: install the artifact, or say which three files are missing.

On this box the script will always take the second path, and that is the behaviour under
test: a missing artifact is a message and `exit 0`, never a failed provision. What it must
never do is build anything (VS2022 and the WDK are not a provisioner's business), and it must
trust the test certificate **before** it makes the service, because `sc start` fails with a
signature error otherwise - test signing or not.
"""

import glob
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAME = "install-makemeppl.ps1"
REGISTRY_ARCH = r"HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment"


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as handle:
        return handle.read()


def _script():
    return read("scripts", NAME)


def _code(text=None):
    return "\n".join(line for line in (text or _script()).splitlines() if not line.strip().startswith("#"))


def test_a_missing_artifact_is_a_message_and_not_a_failed_provision():
    code = _code()
    assert "exit 0" in code
    assert re.search(r"if\s*\(\s*\$Force\s*\)\s*\{\s*exit 1", code), "only -Force fails loudly"


def test_the_script_names_the_directory_and_the_three_files():
    text = _script()
    assert "prebuilt" in text and "makemeppl" in text
    for name in ("MakeMePPL.sys", "PplCtl.exe", "ppl_test.cer"):
        assert name in text, name


def test_the_certificate_goes_into_both_stores_before_the_service_is_made():
    code = _code()
    assert "LocalMachine\\Root" in code and "TrustedPublisher" in code
    made = min([code.index(token) for token in ("New-Service", "sc.exe", "sc start") if token in code] or [None])
    assert made is not None, "the script makes a kernel service"
    assert code.index("TrustedPublisher") < made
    assert code.index("LocalMachine\\Root") < made


def test_the_script_builds_nothing():
    """It may *name* how upstream builds the artifact; it may not build or download one.

    Naming it is the point - a reader with an x64 host needs to know which upstream scripts
    produce the three files - so the check is on what the code runs.
    """
    code = _code().lower()
    # these have no honest place in a message either: they are a toolchain, not a hint
    for forbidden in ("msbuild", "winsdksetup", "vs_buildtools", "cl.exe"):
        assert forbidden not in code, forbidden
    # upstream's own scripts may be named, never invoked
    for line in code.splitlines():
        if "build.ps1" in line or "new-testcert" in line or "sign-driver" in line:
            assert "write-host" in line, line


def test_the_script_reads_the_architecture_from_the_registry():
    text = _script()
    assert re.search(REGISTRY_ARCH, text, re.I)
    assert "PROCESSOR_ARCHITEW6432" in text
    assert re.search(r"\$isArm64\s*=\s*\(\$osArch\s+-eq\s+\"ARM64\"\)", text)
    assert not re.search(r'\$env:PROCESSOR_ARCHITECTURE\s+-eq\s+"ARM64"', text, re.I)


def test_the_script_says_what_an_arm64_box_can_never_have():
    """The honest part: there is no arm64 artifact to copy there, and the reason belongs here too."""
    text = _script()
    assert "arm64" in text
    assert "x64" in text and re.search(r"native|compatibility mode|Arm64", text)


def test_the_script_changes_no_posture_and_reboots_nothing():
    code = _code()
    for forbidden in ("bcdedit /set", "testsigning on", "Restart-Computer", "shutdown"):
        assert forbidden not in code, forbidden


def test_the_script_cleans_up_a_service_it_could_not_start():
    code = _code()
    assert re.search(r"sc\.exe\s+delete|Remove-Service", code), "a service that will not start is removed again"


def test_the_script_follows_the_house_rules():
    text = _script()
    params = re.search(r"^param\s*\((.*?)^\)", text, re.S | re.M | re.I)
    assert params and re.search(r"\[switch\]\s*\$Force\b", params.group(1))
    assert re.search(r"^\$ErrorActionPreference\s*=", text, re.M)
    assert "tdc-release.txt" in text and "Set-Content" in text
    head = text[:text.index("param(")]
    assert re.search(r"(?im)^#\s*Source", head) and re.search(r"(?im)^#.*licen[cs]e", head)
    assert re.search(r"(?im)^#\s*Run as Administrator", head)
    assert "GPL" in head, "MakeMePPL is GPL-3.0: installed, never copied into this repo"


def test_the_script_reaches_the_vm():
    assert os.path.join(ROOT, "scripts", NAME) in glob.glob(os.path.join(ROOT, "scripts", "install-*.ps1"))
    for where, marker in (("Vagrantfile", "scripts/" + NAME), ("Vagrantfile.utm", "scripts/" + NAME),
                          ("scripts/setup-macos-utm.sh", '"%s"' % NAME)):
        text = read(*where.split("/"))
        assert text.count(marker) == 1, where
        webui = "scripts/install-webui.ps1" if where.startswith("Vagrantfile") else '"install-webui.ps1"'
        assert text.index(marker) < text.index(webui), where


def test_the_artifact_directory_is_not_committed():
    assert "prebuilt/" in read(".gitignore")
    assert not glob.glob(os.path.join(ROOT, "prebuilt", "makemeppl", "*", "*.sys"))


def test_the_certificate_is_checked_against_the_driver_before_it_is_trusted():
    """A machine-wide trusted root, out of a file under prebuilt\\, on a box that detonates malware.

    So the thumbprint of the certificate has to be the thumbprint that signed MakeMePPL.sys,
    and both are printed. Without this the script trusted whatever lay there for everything on
    the box.
    """
    code = _code()
    assert "Get-AuthenticodeSignature" in code
    assert re.search(r"SignerCertificate", code)
    assert re.search(r"Thumbprint\s*-ne", code), "the two thumbprints are compared"
    check = code.index("Thumbprint -ne") if "Thumbprint -ne" in code else code.index("Thumbprint  -ne")
    assert check < code.index("Import-Certificate"), "checked before it is trusted"
    assert "$($cert.Thumbprint)" in code and "$($cert.Subject)" in code, "both are printed"


def test_a_failed_start_takes_back_the_trust_and_the_files():
    code = _code()
    assert "function Remove-TrustAndFiles" in code
    assert code.count("Remove-TrustAndFiles ") >= 3, "every failure path after the import takes it back"
    assert code.index("function Remove-TrustAndFiles") < code.index("Import-Certificate")
    helper = code[code.index("function Remove-TrustAndFiles"):]
    assert "Remove-Item" in helper and "MakeMePPL.sys" in helper


def test_force_removes_the_old_service_so_that_an_install_installs():
    """`sc create` fails with "already exists", and `sc start` would start the old binPath."""
    code = _code()
    assert re.search(r"if \(\$existing\) \{", code)
    existing = code.index("if ($existing) {")
    create = code.index("sc.exe create")
    assert existing < create
    assert "sc.exe delete" in code[existing:create]
    assert re.search(r"\$LASTEXITCODE\s*-ne\s*0", code), "the exit code of sc create is read"
