# VirtualBox als dritter Provider – Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** VirtualBox wird neben Hyper-V und UTM/QEMU ein dritter Weg zur selben VM, sodass `make up` auf einem Linux-x86_64-Host (Arch) dieselbe Kammer hochbringt.

**Architecture:** Ein zweiter `config.vm.provider`-Block im bestehenden `Vagrantfile` — Vagrant wertet nur den Block aus, mit dem gestartet wird, also bleibt der Hyper-V-Pfad unberührt und die 20 Provisioner bleiben einmal gepflegt. Darum herum: Provider-Wahl in `Makefile` und `make.ps1`, ein Linux-Zweig im Prerequisites-Skript, und die Doku.

**Tech Stack:** Vagrant 2.4 (Ruby-DSL), VirtualBox 7.x (`VBoxManage modifyvm`), GNU Make, PowerShell 5+, Bash, pytest.

**Spec:** `docs/superpowers/specs/2026-12-09-virtualbox-provider-design.md`

## Global Constraints

- Der `hyperv`-Block und `Vagrantfile.utm` ändern ihr Verhalten nicht. Muss ein bestehender Test dieser Pfade angepasst werden, ist der Weg falsch.
- Die sechs Parity-Stellen `("Vagrantfile", "Vagrantfile.utm")` in `tests/test_tool_update_scripts.py` und `tests/test_driver_scripts.py` werden **nicht** angefasst.
- Im VirtualBox-Block stehen nur diese vier `modifyvm`-Flags: `--clipboard-mode`, `--clipboard-file-transfers`, `--drag-and-drop`, `--nested-hw-virt`. Ein anderes Flag bricht `vagrant up` ab.
- Jeder Service-Forward (5000, 8000, 8080, 1337, 9000, 8888) bekommt `host_ip: "127.0.0.1"` und **kein** `auto_correct`.
- Kein neues Make-Ziel, keine neue Doku-Seite, keine neue Python-Abhängigkeit.
- `README.md` bleibt unter 500 Zeilen mit seinen neun Abschnitten in Reihenfolge; jede Doku-Seite behält genau eine `**Next:**`-Zeile als letzte Zeile; jede alte README-Überschrift lebt weiter.
- Alle neuen Tests liegen in `tests/test_providers.py`.
- Werte, die fest sind: VM-Name `DetonationChamber`, `vb.memory = 8192`, `vb.cpus = 4`, RDP-Forward 3389 → 53389, Platte ≥ 30 GB, RAM 16 GB empfohlen / 8 GB Minimum.

## Review Focus

- **Nicht-Arch-Linux (Debian, Fedora):** Die `pacman`-Zeilen dürfen nur erscheinen, wo es `pacman` gibt; geprüft werden trotzdem dieselben Programme. → Task 3, Step 1.
- **Host-Port schon belegt:** ohne `auto_correct` scheitert `vagrant up` laut statt den Port still zu verschieben — `make open` darf nicht lügen. → Task 1, Step 1 und Task 4, Step 1.
- **Secure Boot an, `vboxdrv` nicht geladen:** der Grund wird genannt, nicht nur das fehlende Modul. → Task 3, Step 1.
- **Eine Warnung darf das Skript nicht töten:** unter `set -e` liefert `((WARNINGS++))` bei altem Wert 0 den Status 1, und `warn()` würde das Skript vor der Zusammenfassung beenden. → Task 3, Step 1 (Laufzeittest).
- **`TDC_VBOX_GUI` mit einem anderen Wert als `1`** (`true`, `0`, leer): das Fenster bleibt zu, nichts bricht. → Task 1, Step 1.

---

### Task 1: Der VirtualBox-Block im `Vagrantfile`

**Files:**
- Modify: `Vagrantfile` (Forwards Zeile 29–36, Provider-Block nach Zeile 47, Kommentar Zeile 52)
- Test: `tests/test_providers.py` (neu)

**Interfaces:**
- Consumes: nichts.
- Produces: `tests/test_providers.py` mit den Helfern `_read(*parts)` (liest eine Repo-Datei) und `_provider_block(name, file="Vagrantfile")` (schneidet `config.vm.provider "<name>" do |x| … \n  end` heraus) — Task 2–4 benutzen `_read`.

- [ ] **Step 1: Write the failing tests**

```python
"""Die drei Hypervisor-Pfade: welcher Provider in welcher Datei steht, wer ihn wählt, was ein Host braucht."""

import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SERVICE_PORTS = (5000, 8000, 8080, 1337, 9000, 8888)
VERIFIED_FLAGS = {"--clipboard-mode", "--clipboard-file-transfers", "--drag-and-drop", "--nested-hw-virt"}


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def _provider_block(name, file="Vagrantfile"):
    text = _read(file)
    start = text.index('config.vm.provider "%s"' % name)
    return text[start:text.index("\n  end\n", start)]


def _forward(port, file="Vagrantfile"):
    lines = [l for l in _read(file).splitlines() if "forwarded_port" in l and "guest: %d," % port in l]
    assert len(lines) == 1, "guest port %d is forwarded %d times in %s" % (port, len(lines), file)
    return lines[0]


def test_the_x64_vagrantfile_carries_both_providers():
    text = _read("Vagrantfile")
    assert 'config.vm.provider "hyperv"' in text
    assert 'config.vm.provider "virtualbox"' in text


def test_the_hyperv_block_keeps_every_value_it_had():
    block = _provider_block("hyperv")
    for line in ('hv.vmname = "DetonationChamber"', "hv.memory = 4096", "hv.cpus = 4", "hv.maxmemory = 8192",
                 "hv.enable_virtualization_extensions = false", "hv.linked_clone = true",
                 'hv.auto_start_action = "Nothing"', 'hv.auto_stop_action = "ShutDown"'):
        assert line in block, line


def test_the_virtualbox_block_names_the_vm_and_its_size():
    block = _provider_block("virtualbox")
    assert 'vb.name = "DetonationChamber"' in block
    assert "vb.memory = 8192" in block, "VirtualBox has no dynamic memory: the fixed value is Hyper-V's ceiling"
    assert "vb.cpus = 4" in block
    assert "vb.linked_clone = true" in block


def test_the_window_stays_closed_unless_the_env_asks_for_it():
    block = _provider_block("virtualbox")
    assert re.search(r'vb\.gui\s*=\s*ENV\[("|\')TDC_VBOX_GUI\1\]\s*==\s*"1"', block), \
        "headless by default, and only the exact value 1 opens a window"


def test_the_chamber_shares_no_clipboard_no_files_and_no_nested_virt():
    block = _provider_block("virtualbox")
    for flag, value in (("--clipboard-mode", "disabled"), ("--clipboard-file-transfers", "disabled"),
                        ("--drag-and-drop", "disabled"), ("--nested-hw-virt", "off")):
        assert '"modifyvm", :id, "%s", "%s"' % (flag, value) in block, flag


def test_no_unverified_vboxmanage_flag_is_used():
    """A flag VBoxManage does not know aborts `vagrant up`; only the four read out of
    VBoxManageModifyVM.cpp are allowed."""
    flags = set(re.findall(r'"(--[a-z0-9-]+)"', _provider_block("virtualbox")))
    assert flags <= VERIFIED_FLAGS, flags - VERIFIED_FLAGS


def test_every_service_port_binds_on_the_loopback_only():
    """Under Hyper-V these lines are decoration; under VirtualBox they bind, and Vagrant
    binds to every interface without host_ip. The web UI has no login."""
    for port in SERVICE_PORTS:
        assert 'host_ip: "127.0.0.1"' in _forward(port), port


def test_no_service_port_is_silently_moved():
    for port in SERVICE_PORTS:
        assert "auto_correct" not in _forward(port), port


def test_rdp_is_forwarded_to_the_port_the_utm_path_already_uses():
    line = _forward(3389)
    assert "host: 53389" in line and 'id: "rdp"' in line
    assert "host: 53389" in _forward(3389, "Vagrantfile.utm")


def test_the_repository_is_not_mounted_into_the_chamber():
    assert 'config.vm.synced_folder ".", "/vagrant", disabled: true' in _read("Vagrantfile")
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `python3 -m pytest tests/test_providers.py -v`
Expected: FAIL — `config.vm.provider "virtualbox"` fehlt, `host_ip` fehlt, kein 3389-Forward.

- [ ] **Step 3: Change `Vagrantfile`**

- Die sechs Service-Forwards bekommen `host_ip: "127.0.0.1"`; die Kommentare am Zeilenende bleiben.
- Eine neue Zeile: `config.vm.network "forwarded_port", guest: 3389, host: 53389, id: "rdp", host_ip: "127.0.0.1"` mit dem Kommentar, dass `vagrant rdp` bei 127.0.0.1 nach dem Forward auf 3389 sucht.
- Nach dem `hyperv`-Block ein `config.vm.provider "virtualbox" do |vb|` mit den Werten aus den Tests, `vb.gui` aus `ENV["TDC_VBOX_GUI"] == "1"`, und je eine `vb.customize ["modifyvm", :id, …]`-Zeile für die vier Flags. Je ein Kommentar sagt, warum: Ablage und Dateitransfer gehören einer Kammer nicht, `--nested-hw-virt off` ist das Gegenstück zu `hv.enable_virtualization_extensions = false`.
- Der Kopfkommentar der Datei (Zeile 1–16) nennt beide Provider und beide Startbefehle.
- Der Kommentar über `synced_folder` sagt die Regel statt des Workarounds: das Repository wird nicht in eine Maschine gemountet, die Malware ausführt — unter VirtualBox wäre es per vboxsf möglich.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `python3 -m pytest tests/test_providers.py -v`
Expected: PASS (12 Tests)

- [ ] **Step 5: Verify the two existing paths are untouched**

Run: `python3 -m pytest tests/test_tool_update_scripts.py tests/test_driver_scripts.py tests/test_docs.py -q`
Expected: PASS, ohne eine Änderung an diesen Dateien.

- [ ] **Step 6: Commit**

```bash
git add Vagrantfile tests/test_providers.py
git commit -m "feat(vagrant): ein zweiter Provider-Block, Ports nur auf dem Loopback, ein Ziel für vagrant rdp"
```

---

### Task 2: Provider-Wahl in `Makefile` und `make.ps1`

**Files:**
- Modify: `Makefile` (Kopfkommentar Zeile 31, Plattform-Block Zeile 42–53)
- Modify: `make.ps1` (param-Block, `$Provider` in der Konfiguration Zeile 55)
- Test: `tests/test_providers.py`

**Interfaces:**
- Consumes: `_read` aus Task 1.
- Produces: nichts für spätere Tasks.

- [ ] **Step 1: Write the failing tests**

```python
def _platform_block():
    make = _read("Makefile")
    start = make.index("ifeq ($(UNAME_S),Darwin)")
    return make[start:make.index("endif", start)]


def _ps1_param_block():
    ps1 = _read("make.ps1")
    m = re.search(r"^param\s*\((.*?)^\)", ps1, re.S | re.M)
    assert m, "no param( block in make.ps1"
    return m.group(1)


def test_the_linux_branch_picks_virtualbox_and_the_x64_vagrantfile():
    block = _platform_block()
    linux = block[block.index("\nelse"):]
    assert "PLATFORM       := linux" in linux
    assert "VAGRANT_FILE   ?= Vagrantfile\n" in linux
    assert "PROVIDER       ?= virtualbox" in linux


def test_the_macos_branch_still_picks_the_utm_file_and_qemu():
    block = _platform_block()
    macos = block[:block.index("\nelse")]
    assert "VAGRANT_FILE   ?= Vagrantfile.utm" in macos
    assert "PROVIDER       ?= qemu" in macos


def test_hyperv_is_never_the_provider_the_makefile_picks():
    assert not re.search(r"PROVIDER\s*[?:]?=\s*hyperv", _read("Makefile")), \
        "Hyper-V is make.ps1's default on Windows; the Makefile must not select it"


def test_both_knobs_can_be_overridden_per_host():
    """An Intel Mac runs PROVIDER=virtualbox VAGRANT_FILE=Vagrantfile make up."""
    make = _read("Makefile")
    assert make.count("VAGRANT_FILE   ?=") == 2 and make.count("PROVIDER       ?=") == 2
    assert "VAGRANT_FILE   :=" not in make and "PROVIDER       :=" not in make


def test_the_makefile_header_no_longer_promises_hyper_v_on_linux():
    make = _read("Makefile")
    assert "Hyper-V or libvirt" not in make
    assert "VirtualBox" in make[:make.index(".DEFAULT_GOAL")]


def test_make_ps1_takes_a_provider_and_hands_it_to_vagrant():
    ps1 = _read("make.ps1")
    block = _ps1_param_block()
    assert "[ValidateSet('hyperv','virtualbox')]" in block
    assert "[string]$Provider = 'hyperv'" in block
    body = ps1[ps1.index("# --- Configuration ---"):]
    assert "$Provider =" not in body, "the parameter must not be overwritten by a script variable"
    assert "vagrant up --provider=$Provider" in ps1
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `python3 -m pytest tests/test_providers.py -k "linux_branch or macos_branch or hyperv_is_never or both_knobs or makefile_header or make_ps1" -v`
Expected: FAIL — der Linux-Zweig setzt `hyperv`, beide Variablen sind `:=`, make.ps1 hat keinen Parameter.

- [ ] **Step 3: Change `Makefile` and `make.ps1`**

- Makefile: beide Zweige auf `?=` für `VAGRANT_FILE` und `PROVIDER`; der Linux-Zweig bekommt `virtualbox`. Die Spaltenbreite der Zuweisungen bleibt, wie sie ist.
- Makefile-Kopf: die Zeile `#   Linux:  Vagrant + Hyper-V or libvirt` sagt, was gilt — VirtualBox auf Linux, und dass `PROVIDER`/`VAGRANT_FILE` überschreibbar sind.
- make.ps1: `$Provider` wird ein Parameter (`[ValidateSet('hyperv','virtualbox')] [string]$Provider = 'hyperv'`) hinter `$VMIp`; die Zuweisung in `# --- Configuration ---` entfällt. `up` bleibt `vagrant up --provider=$Provider`, die Hilfe druckt ihn schon.
- make.ps1: in der Hilfe unter „VM Lifecycle“ eine Zeile, dass `-Provider virtualbox` die Lifecycle-Ziele auf VirtualBox legt und die Deploy-Ziele eine routbare Gast-IP brauchen.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `python3 -m pytest tests/test_providers.py -v`
Expected: PASS

- [ ] **Step 5: Verify make and the docs tests still agree**

Run: `python3 -m pytest tests/test_docs.py -q` und `make help`
Expected: PASS; `make help` druckt auf Linux `Provider: virtualbox`, auf macOS `Provider: qemu`.

- [ ] **Step 6: Commit**

```bash
git add Makefile make.ps1 tests/test_providers.py
git commit -m "feat(make): der Linux-Zweig wählt VirtualBox, beide Front-Ends lassen den Provider wählen"
```

---

### Task 3: Der Linux-Zweig in `scripts/check-prerequisites.sh`

**Files:**
- Modify: `scripts/check-prerequisites.sh`
- Test: `tests/test_providers.py`

**Interfaces:**
- Consumes: `_read` aus Task 1.
- Produces: nichts für spätere Tasks.

- [ ] **Step 1: Write the failing tests**

`import subprocess`, `import platform` und `import pytest` kommen oben in die Datei dazu (Task 1 brauchte sie nicht).

```python
def _prereq():
    return _read("scripts", "check-prerequisites.sh")


def _shell_function(name, script=None):
    script = script or _prereq()
    start = script.index("%s() {" % name)
    return script[start:script.index("\n}\n", start) + 3]


def test_a_warning_does_not_kill_the_script():
    """set -euo pipefail plus ((WARNINGS++)) ends the script on the first warning: the
    expression evaluates to the old value 0, so the status is 1. The summary would never
    print, and on Linux the box note is a warning."""
    helpers = _prereq()
    helpers = helpers[helpers.index("# --- Globals ---"):helpers.index("# --- ISO download helper ---")]
    proc = subprocess.run(["bash", "-euo", "pipefail", "-c", helpers + '\nwarn a\nwarn b\necho "ALIVE:$WARNINGS"'],
                          capture_output=True, text=True, timeout=30)
    assert "ALIVE:2" in proc.stdout, proc.stdout + proc.stderr


def test_the_script_runs_to_its_summary_on_this_host():
    """Whatever is missing, the run ends in the summary and the exit code is the number of
    errors it printed - on a Mac through the QEMU branch, on Linux through the new one.
    On a host neither branch supports the script stops at the architecture, by design."""
    host = (platform.system(), platform.machine())
    if host not in (("Darwin", "arm64"), ("Linux", "x86_64")):
        pytest.skip("neither of the two supported hosts: %s" % (host,))
    proc = subprocess.run(["bash", os.path.join(ROOT, "scripts", "check-prerequisites.sh")],
                          capture_output=True, text=True, timeout=180)
    assert "--- Summary ---" in proc.stdout
    assert proc.returncode == proc.stdout.count("[-]"), proc.stdout[-2000:]


def test_linux_is_a_branch_of_its_own():
    script = _prereq()
    assert "linux_prerequisites" in script and "macos_prerequisites" in script
    assert 'This script is for macOS' not in script, "a Linux host is no longer turned away"


def test_the_linux_branch_checks_virtualbox_the_module_and_the_group():
    body = _shell_function("linux_prerequisites")
    for needle in ("VBoxManage --version", "vboxdrv", "vboxusers", "x86_64"):
        assert needle in body, needle
    assert "SecureBoot" in body or "mokutil" in body, \
        "an unsigned vboxdrv does not load under Secure Boot; the reason gets named"
    assert "/proc/meminfo" in body and "df -BG" in body, "macOS' sysctl and df -g do not exist here"
    assert "30" in body, "the x64 guest needs ~30 GB, not the 80 of the ARM64 one"


def test_the_linux_branch_says_where_vagrant_comes_from_and_needs_no_plugin():
    body = _shell_function("linux_prerequisites")
    assert "AUR" in body, "Vagrant left the Arch repositories"
    assert "gusztavvargadr/windows-11" in body
    assert "plugin" in body, "the VirtualBox provider ships with Vagrant: that is worth one line"


def test_fix_mode_prints_the_commands_on_linux_and_runs_none():
    """Which headers package applies depends on the running kernel, vboxusers needs a new
    login, and Vagrant comes from the AUR - so --fix says the line instead of running it."""
    script = _prereq()
    for line in script.splitlines():
        if "pacman" in line and not line.lstrip().startswith("#"):
            assert re.match(r"\s*(info|warn|ok|fail|echo)\b", line), line
    body = _shell_function("linux_prerequisites")
    for headers in ("linux-headers", "linux-lts-headers", "linux-zen-headers", "linux-hardened-headers"):
        assert headers in body, headers
    assert "command -v pacman" in body, "the pacman lines only show up where pacman exists"


def test_the_macos_branch_keeps_every_check_it_had():
    body = _shell_function("macos_prerequisites")
    for needle in ("brew", "qemu-system-aarch64", "edk2-aarch64-code.fd", "swtpm", "vagrant-qemu",
                   "win11-arm", "build-box-macos.sh"):
        assert needle in body, needle


def test_the_project_file_check_asks_for_the_vagrantfile_of_the_host():
    script = _prereq()
    assert "Vagrantfile.utm" in script and "REQUIRED_VAGRANTFILE" in script


def test_the_summary_only_offers_the_box_builder_to_a_mac():
    """build-box-macos.sh builds an ARM64 box; on Linux `vagrant up` pulls the published
    one, so the closing hint must not send a Linux host to the builder."""
    script = _prereq()
    summary = script[script.index('header "Summary"'):]
    assert "build-box-macos.sh" in summary
    assert "Darwin" in summary or "HOST_OS" in summary
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `python3 -m pytest tests/test_providers.py -k "warning or summary or linux or fix_mode or macos_branch or project_file" -v`
Expected: FAIL — es gibt keine Funktionen, keinen Linux-Zweig, und `test_a_warning_does_not_kill_the_script` zeigt den `set -e`-Abbruch.
- [ ] **Step 3: Restructure `scripts/check-prerequisites.sh`**

- `warn()` und `fail()` zählen mit `WARNINGS=$((WARNINGS + 1))` / `ERRORS=$((ERRORS + 1))`; die vier `((ERRORS--))`/`((WARNINGS--))` in den `--fix`-Zweigen werden zu `$(( … - 1 ))`-Zuweisungen.
- Die heutigen macOS-Abschnitte (Homebrew, QEMU, Vagrant, Box, System Resources) wandern unverändert in `macos_prerequisites() { … }`; die Zeilen selbst bleiben, wie sie sind.
- Neu: `linux_prerequisites() { … }` mit den Abschnitten
  - **VirtualBox:** `VBoxManage --version` (fehlt → Fehler), Version < 7 → Warnung (TPM 2.0 und EFI kommen erst mit 7); `lsmod` auf `vboxdrv` (fehlt → Fehler mit `sudo modprobe vboxdrv` und dem dkms-Paket); Secure Boot an und Modul nicht geladen → der Grund wird genannt; `id -nG` auf `vboxusers` (fehlt → Warnung, wirkt erst nach neuer Anmeldung).
  - **Vagrant:** `command -v vagrant` (fehlt → Fehler, mit dem AUR-Hinweis und HashiCorps Download); eine Zeile, dass der VirtualBox-Provider kein Plugin braucht.
  - **Windows 11 x64 Box:** `vagrant box list` auf `gusztavvargadr/windows-11` — fehlt sie, ist das eine Notiz, kein Fehler: `vagrant up` zieht sie selbst.
  - **System Resources:** Platte über `df -BG .` (≥ 30 GB ok, ≥ 20 GB Warnung, darunter Fehler), RAM aus `/proc/meminfo` (≥ 16 ok, ≥ 8 Warnung, darunter Fehler).
  - Die Paketzeilen stehen hinter `command -v pacman`; das Headers-Paket folgt aus `uname -r`: `lts` → `linux-lts-headers`, `zen` → `linux-zen-headers`, `hardened` → `linux-hardened-headers`, sonst `linux-headers`. Alle vier Namen stehen im Hinweis, der die Regel nennt.
- Die Plattform-Erkennung wird ein `case "$(uname -s)"`: `Darwin` prüft wie heute Apple Silicon und ruft `macos_prerequisites`, setzt `REQUIRED_VAGRANTFILE="Vagrantfile.utm"`; `Linux` prüft `x86_64` (sonst Fehler mit dem Verweis auf den UTM-Pfad) und ruft `linux_prerequisites`, setzt `REQUIRED_VAGRANTFILE="Vagrantfile"`; alles andere ist ein Fehler mit Verweis auf `check-prerequisites.ps1`.
- „Project Files“ und „Summary“ bleiben geteilt: die Dateiliste nimmt `$REQUIRED_VAGRANTFILE`, und der letzte Hinweis der Zusammenfassung nennt `build-box-macos.sh` nur auf Darwin.
- Der Kopfkommentar des Skripts sagt, dass es zwei Hosts prüft, und was `--fix` auf Linux tut.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `python3 -m pytest tests/test_providers.py -v`
Expected: PASS

- [ ] **Step 5: Run the script by hand and read it**

Run: `bash scripts/check-prerequisites.sh; echo "exit=$?"`
Expected: Die Abschnitte des eigenen Hosts, eine Zusammenfassung, `exit` = Zahl der `[-]`-Zeilen.

- [ ] **Step 6: Commit**

```bash
git add scripts/check-prerequisites.sh tests/test_providers.py
git commit -m "feat(prerequisites): ein Linux-Zweig statt eines Abbruchs, und eine Warnung beendet das Skript nicht mehr"
```

---

### Task 4: Die Doku sagt, was ein Linux-Host braucht

**Files:**
- Modify: `docs/setup.md` (Plattform-Tabelle, Prerequisites, Windows-Abschnitt)
- Modify: `docs/installation.md` (Option B)
- Modify: `docs/troubleshooting.md` (neuer Abschnitt nach „macOS: QEMU won't start“)
- Modify: `README.md` (Badges, „Platform support“)
- Test: `tests/test_providers.py`

**Interfaces:**
- Consumes: `_read` aus Task 1.
- Produces: nichts.

- [ ] **Step 1: Write the failing tests**

```python
def test_the_platform_table_has_a_linux_row():
    setup = _read("docs", "setup.md")
    table = setup[setup.index("## Platform Support"):setup.index("## Prerequisites")]
    row = [l for l in table.splitlines() if "Linux" in l]
    assert len(row) == 1, table
    assert "VirtualBox" in row[0] and "x86_64" in row[0] and "`Vagrantfile`" in row[0]


def test_setup_says_what_a_linux_host_needs():
    setup = _read("docs", "setup.md")
    assert "### Linux Host (VirtualBox)" in setup
    section = setup[setup.index("### Linux Host (VirtualBox)"):]
    section = section[:section.index("\n### ")] if "\n### " in section else section
    for needle in ("virtualbox-host-dkms", "vboxusers", "Secure Boot", "AUR", "30 GB"):
        assert needle in section, needle


def test_setup_names_what_virtualbox_costs():
    """Not fixed, documented: the box is recognizable, and TDC's own DRIVERS tab reports
    the VirtualBox driver as covered by Microsoft's blocklist."""
    setup = _read("docs", "setup.md")
    assert "Guest Additions" in setup
    assert "drivers.md" in setup and "blocklist" in setup


def test_setup_says_how_windows_picks_virtualbox_and_what_it_loses():
    setup = _read("docs", "setup.md")
    assert "-Provider virtualbox" in setup
    assert "deploy" in setup[setup.index("### Windows Host"):setup.index("### macOS Host")]


def test_installation_names_the_linux_path():
    option_b = _read("docs", "installation.md")
    option_b = option_b[option_b.index("## Option B"):option_b.index("## Using make")]
    assert "Linux" in option_b and "VirtualBox" in option_b


def test_troubleshooting_covers_the_three_ways_a_virtualbox_host_fails():
    page = _read("docs", "troubleshooting.md")
    assert "## Linux: VirtualBox won't start" in page
    section = page[page.index("## Linux: VirtualBox won't start"):]
    section = section[:section.index("\n## ")]
    for needle in ("vboxdrv", "Secure Boot", "53389"):
        assert needle in section, needle
    assert "host_ip" in page or "already in use" in page, "a bound host port fails loudly: say which and why"


def test_the_readme_names_three_hosts_and_the_badge():
    readme = _read("README.md")
    assert "VirtualBox" in readme
    section = readme[readme.index("## Platform support"):readme.index("## Documentation")]
    for needle in ("Hyper-V", "UTM", "VirtualBox", "Linux"):
        assert needle in section, needle
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `python3 -m pytest tests/test_providers.py -k "platform_table or setup_says or installation_names or troubleshooting or readme_names" -v`
Expected: FAIL — keine der vier Seiten kennt den Linux-Pfad.

- [ ] **Step 3: Write the documentation**

- `docs/setup.md`: dritte Tabellenzeile (`Linux x86_64 | VirtualBox | x86_64 | Vagrantfile | Native`); ein Abschnitt `### Linux Host (VirtualBox)` zwischen dem Windows- und dem macOS-Abschnitt mit `pacman -S --needed virtualbox virtualbox-host-dkms linux-headers`, der Headers-Regel, `vboxusers` samt neuer Anmeldung, Secure Boot, Vagrant aus dem AUR, `make up`, ~30 GB und 8 GB RAM, dem `TDC_VBOX_GUI=1`-Schalter — und einem Absatz „Was VirtualBox kostet“: Guest Additions machen die Box erkennbar, und der DRIVERS-Tab meldet den VirtualBox-Treiber als von der Blockliste gedeckt (Verweis auf `drivers.md`). Im Windows-Abschnitt zwei Sätze: `-Provider virtualbox` für die Lifecycle-Ziele, und dass die Deploy-Ziele dort eine routbare Gast-IP brauchen, die NAT nicht gibt. Die bestehenden Überschriften bleiben, die `**Next:**`-Zeile bleibt die letzte.
- `docs/installation.md`: im „Option B“-Block eine Linux-Zeile (`make up` mit VirtualBox, Box wird gezogen). Die Make-Tabelle bleibt unverändert.
- `docs/troubleshooting.md`: `## Linux: VirtualBox won't start` nach dem QEMU-Abschnitt, im Stil der Nachbarn — `VBoxManage --version`, `lsmod | grep vboxdrv`, der dkms-Neuaufbau, Secure Boot, der belegte Host-Port (die Forwards werden nicht automatisch verschoben) und wohin `vagrant rdp` zeigt (53389).
- `README.md`: ein VirtualBox-Badge neben den beiden Hypervisor-Badges, ein Linux-Badge neben den Plattform-Badges, und „Platform support“ nennt drei Hosts statt zwei. Unter 500 Zeilen bleiben.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `python3 -m pytest tests/test_providers.py -v`
Expected: PASS

- [ ] **Step 5: Run the whole suite and rebuild the offline wiki**

Run: `python3 -m pytest -q` und `make docs`
Expected: PASS; der Wiki-Build läuft durch (er liest dieselben Seiten).

- [ ] **Step 6: Commit**

```bash
git add docs/setup.md docs/installation.md docs/troubleshooting.md README.md webui/static/wiki.html tests/test_providers.py
git commit -m "docs(virtualbox): der dritte Host in der Matrix, was er braucht und was er kostet"
```
