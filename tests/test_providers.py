"""The three hypervisor paths: which provider sits in which file, who picks it, and what a host needs."""

import os
import platform
import re
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SERVICE_PORTS = (5000, 8000, 8080, 1337, 9000, 8888)
# Read out of VBoxManageModifyVM.cpp of v7.0.0 and v7.1.0: a flag VBoxManage does not know aborts `vagrant up`.
# --clipboard-file-transfers is not one of them: it is compiled only with VBOX_WITH_SHARED_CLIPBOARD_TRANSFERS,
# which Config.kmk leaves off in 7.0 and turns on for win and linux only from 7.1 - no Mac build has it.
VERIFIED_FLAGS = {"--clipboard-mode", "--drag-and-drop", "--nested-hw-virt"}


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def _provider_block(name, file="Vagrantfile"):
    text = _read(file)
    start = text.index('config.vm.provider "%s"' % name)
    return text[start:text.index("\n  end\n", start)]


def _forward(port, file="Vagrantfile"):
    lines = [l for l in _read(file).splitlines()
             if "forwarded_port" in l and "guest: %d," % port in l and "disabled: true" not in l]
    assert len(lines) == 1, "guest port %d is forwarded %d times in %s" % (port, len(lines), file)
    return lines[0]


# --- The x64 Vagrantfile: Hyper-V and VirtualBox side by side ----------------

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
    for flag, value in (("--clipboard-mode", "disabled"), ("--drag-and-drop", "disabled"),
                        ("--nested-hw-virt", "off")):
        assert '"modifyvm", :id, "%s", "%s"' % (flag, value) in block, flag


def test_no_unverified_vboxmanage_flag_is_used():
    flags = set(re.findall(r'"(--[a-z0-9-]+)"', _provider_block("virtualbox")))
    assert flags <= VERIFIED_FLAGS, flags - VERIFIED_FLAGS


def test_every_service_port_binds_on_the_loopback_only():
    """Under Hyper-V these lines are decoration; under VirtualBox they bind, and Vagrant
    binds to every interface without host_ip. The web UI has no login."""
    for port in SERVICE_PORTS:
        assert 'host_ip: "127.0.0.1"' in _forward(port), port


def test_no_service_port_is_silently_moved():
    """A port moved by auto_correct makes `make open` point at nothing; a collision fails loudly."""
    for port in SERVICE_PORTS:
        assert "auto_correct" not in _forward(port), port


def test_rdp_is_forwarded_to_the_port_the_utm_path_already_uses():
    line = _forward(3389)
    assert "host: 53389" in line and 'id: "rdp"' in line
    assert "host: 53389" in _forward(3389, "Vagrantfile.utm")


def test_the_box_s_own_rdp_forward_is_switched_off():
    """The box's embedded virtualbox.Vagrantfile forwards 3389 -> 53389 on every interface,
    under Vagrant's default id "tcp53389" (host_ip + protocol + host). The project's forward
    has another id, so both survive the merge and both reach VirtualBox - RDP with an admin
    account of a malware machine on the LAN. The override with the box's id switches it off."""
    block = _provider_block("virtualbox")
    assert re.search(r'config\.vm\.provider "virtualbox" do \|vb, override\|', block)
    line = [l for l in block.splitlines() if "override.vm.network" in l]
    assert len(line) == 1, block
    for part in ('"forwarded_port"', 'id: "tcp53389"', "guest: 3389", "host: 53389", "disabled: true"):
        assert part in line[0], part


def test_the_repository_is_not_mounted_into_the_chamber():
    assert 'config.vm.synced_folder ".", "/vagrant", disabled: true' in _read("Vagrantfile")


# --- Who picks the provider: the Makefile and make.ps1 -----------------------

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


def _ps1_help_vmip(*args):
    import shutil
    pwsh = shutil.which("pwsh") or ("/opt/homebrew/bin/pwsh" if os.path.exists("/opt/homebrew/bin/pwsh") else None)
    if not pwsh:
        pytest.skip("pwsh not installed")
    proc = subprocess.run([pwsh, "-NoProfile", "-File", os.path.join(ROOT, "make.ps1"), "help"] + list(args),
                          capture_output=True, text=True, timeout=120)
    m = re.search(r"VM: (\S+)", proc.stdout)
    assert m, proc.stdout + proc.stderr
    return m.group(1)


def test_under_virtualbox_make_ps1_talks_to_the_loopback():
    """VirtualBox's NAT gives the guest no address the host can reach; the forwards are on
    127.0.0.1. Hyper-V's default address would make `open` and `status` point at nothing."""
    assert _ps1_help_vmip() == "172.17.251.7"
    assert _ps1_help_vmip("-Provider", "virtualbox") == "127.0.0.1"
    assert _ps1_help_vmip("-Provider", "virtualbox", "-VMIp", "10.0.0.5") == "10.0.0.5", \
        "an address the user names wins, e.g. a host-only network"


def test_make_ps1_takes_a_provider_and_hands_it_to_vagrant():
    ps1 = _read("make.ps1")
    block = _ps1_param_block()
    assert "[ValidateSet('hyperv','virtualbox')]" in block
    assert "[string]$Provider = 'hyperv'" in block
    body = ps1[ps1.index("# --- Configuration ---"):]
    assert "$Provider =" not in body, "the parameter must not be overwritten by a script variable"
    assert "vagrant up --provider=$Provider" in ps1


# --- What a host needs: scripts/check-prerequisites.sh -----------------------

def _prereq():
    return _read("scripts", "check-prerequisites.sh")


def _shell_function(name, script=None):
    script = script or _prereq()
    start = script.index("%s() {" % name)
    return script[start:script.index("\n}\n", start) + 3]


def test_a_warning_does_not_kill_the_script():
    """set -euo pipefail plus ((WARNINGS++)) ends the script on the first warning or error:
    the expression evaluates to the old value 0, so the status is 1. Measured on a Mac
    before the fix - the run stopped at the first missing item, without a summary."""
    helpers = _prereq()
    helpers = helpers[helpers.index("# --- Colors ---"):helpers.index("# --- ISO download helper ---")]
    proc = subprocess.run(["bash", "-euo", "pipefail", "-c",
                           helpers + '\nwarn a\nwarn b\nfail c\nfail d\necho "ALIVE:$WARNINGS:$ERRORS"'],
                          capture_output=True, text=True, timeout=30)
    assert "ALIVE:2:2" in proc.stdout, proc.stdout + proc.stderr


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
    assert "This script is for macOS" not in script, "a Linux host is no longer turned away"


def test_the_linux_branch_checks_virtualbox_the_module_and_the_group():
    body = _shell_function("linux_prerequisites")
    for needle in ("VBoxManage --version", "vboxdrv", "vboxusers", "x86_64"):
        assert needle in body, needle
    assert "Secure Boot" in body and "secure_boot_on" in body, \
        "an unsigned vboxdrv does not load under Secure Boot; the reason gets named"
    assert "mokutil" in _shell_function("secure_boot_on")
    assert "/proc/meminfo" in body and "df -BG" in body, "macOS' sysctl and df -g do not exist here"
    assert "30" in body, "the x64 guest needs ~30 GB, not the 80 of the ARM64 one"


def test_the_linux_branch_says_where_vagrant_comes_from_and_needs_no_plugin():
    body = _shell_function("linux_prerequisites")
    assert "AUR" in body, "Vagrant left the Arch repositories"
    assert "gusztavvargadr/windows-11" in body
    assert "plugin" in body, "the VirtualBox provider ships with Vagrant: that is worth one line"


def test_fix_mode_prints_the_commands_on_linux_and_runs_none():
    """Which headers package applies depends on the running kernel, vboxusers needs a new
    login, and Vagrant comes from the AUR - so --fix says the line instead of running it.
    A line may ask whether pacman exists; none may run it."""
    script = _prereq()
    for line in script.splitlines():
        code = line.strip()
        if code.startswith("#") or not re.search(r"(?<![\w$-])pacman\s+-", code):
            continue
        assert re.match(r"(info|warn|ok|fail|echo)\b", code), line
    body = _shell_function("linux_prerequisites")
    for headers in ("linux-headers", "linux-lts-headers", "linux-zen-headers", "linux-hardened-headers"):
        assert headers in body, headers
    assert "command -v pacman" in body, "the pacman lines only show up where pacman exists"


@pytest.mark.parametrize("release, package", [
    ("7.3.7-arch1-1", "linux-headers"),
    ("6.18.67-1-lts", "linux-lts-headers"),
    ("7.3.7-zen1-1-zen", "linux-zen-headers"),
    ("7.3.7-hardened1-1-hardened", "linux-hardened-headers"),
    ("7.2.15-rt3-arch1-1-rt", "linux-rt-headers"),
    ("6.18.67-rt10-1-rt-lts", "linux-rt-lts-headers"),
])
def test_the_headers_package_follows_the_running_kernel(release, package):
    """dkms builds vboxdrv against the headers of the kernel that runs: the wrong package
    installs fine and leaves the module unbuilt."""
    function = _shell_function("arch_headers_package")
    proc = subprocess.run(["bash", "-c", function + '\narch_headers_package "%s"' % release],
                          capture_output=True, text=True, timeout=30)
    assert proc.stdout.strip() == package, proc.stdout + proc.stderr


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


def _kvm_conflict(vbox, kernel):
    function = _shell_function("kvm_blocks_virtualbox")
    proc = subprocess.run(["bash", "-c", function + '\nkvm_blocks_virtualbox "%s" "%s" && echo BLOCKS || echo FINE'
                           % (vbox, kernel)], capture_output=True, text=True, timeout=30)
    return proc.stdout.strip()


@pytest.mark.parametrize("vbox, kernel, verdict", [
    ("7.2.22r171213", "7.3.7-arch1-1", "FINE"),       # Arch today: both fixes present
    ("7.2.2r170484", "6.16.0-1", "FINE"),            # the first pair that works
    ("7.2.1r170000", "6.18.67-1-lts", "BLOCKS"),     # VirtualBox too old for the KVM API
    ("7.2.22r171213", "6.12.43-1-lts", "BLOCKS"),    # kernel too old to offer it
    ("7.1.4r165100", "6.11.9-arch1-1", "FINE"),      # before 6.12 KVM grabbed nothing at load
])
def test_a_loaded_kvm_module_is_only_a_problem_where_it_grabs_vt_x(vbox, kernel, verdict):
    """From 6.12 KVM takes VT-x when its module loads (VERR_VMX_IN_VMX_ROOT_MODE); VirtualBox
    7.2.2 borrows it through the KVM API, which kernel 6.16 brought."""
    assert _kvm_conflict(vbox, kernel) == verdict


@pytest.mark.parametrize("vagrant, vbox, verdict", [
    ("2.4.9", "7.2.22r171213", "OK"),    # Arch today: AUR vagrant, extra/virtualbox
    ("2.4.8", "7.2.22r171213", "NO"),    # meta.rb of 2.4.8 maps 7.0 and 7.1 only
    ("2.4.2", "7.1.4r165100", "OK"),     # 7.1 arrived in 2.4.2
    ("2.4.1", "7.1.4r165100", "NO"),
    ("2.4.1", "7.0.20r163906", "OK"),
    ("2.10.0", "7.2.22r171213", "OK"),   # compared as numbers, not as text
])
def test_vagrant_knows_the_virtualbox_it_drives(vagrant, vbox, verdict):
    """Vagrant maps each VirtualBox minor to a driver (plugins/providers/virtualbox/driver/meta.rb)
    and refuses a version it has no driver for: 7.2 needs Vagrant 2.4.9."""
    function = _shell_function("vagrant_drives_virtualbox")
    proc = subprocess.run(["bash", "-c", function + '\nvagrant_drives_virtualbox "%s" "%s" && echo OK || echo NO'
                           % (vagrant, vbox)], capture_output=True, text=True, timeout=30)
    assert proc.stdout.strip() == verdict, proc.stdout + proc.stderr


# --- The documentation: three hosts, and what the third costs ----------------

def test_the_platform_table_has_a_linux_row():
    setup = _read("docs", "setup.md")
    table = setup[setup.index("## Platform Support"):setup.index("## Prerequisites")]
    row = [l for l in table.splitlines() if "Linux" in l]
    assert len(row) == 1, table
    assert "VirtualBox" in row[0] and "x86_64" in row[0] and "`Vagrantfile`" in row[0]


def _linux_section():
    setup = _read("docs", "setup.md")
    return setup[setup.index("### Linux Host (VirtualBox)"):setup.index("### macOS Host")]


def test_setup_says_what_a_linux_host_needs():
    section = _linux_section()
    for needle in ("virtualbox-host-dkms", "Secure Boot", "AUR", "30 GB", "2.4.9", "TDC_VBOX_GUI=1",
                   "kvm.enable_virt_at_load=0"):
        assert needle in section, needle


def test_setup_names_what_virtualbox_costs():
    """Not fixed, documented - and as read, not as guessed: Packer attaches no additions ISO
    (guest_additions_mode = "disable"), but the box's Chef recipe installs them under VirtualBox
    (gusztavvargadr/packer, recipes/initialize.rb, `if vbox?`) and the box lists 7.2.22. The
    blocklist's VirtualBox rule is the innotek publisher of 2007/08, not today's Oracle drivers."""
    section = _linux_section()
    assert "Guest Additions" in section
    assert "built without" not in section, "the additions are in the box; it was read wrong once"
    assert "VBoxService" in section, "name what the additions put into the guest"
    assert "08:00:27" in section, "the VM is recognizable without the additions too: say how"
    assert "innotek" in section and "drivers.md" in section


def test_setup_says_how_windows_picks_virtualbox_and_what_it_loses():
    setup = _read("docs", "setup.md")
    windows = setup[setup.index("### Windows Host"):setup.index("### Linux Host")]
    assert "-Provider virtualbox" in windows
    assert "deploy" in windows


def test_installation_names_the_linux_path():
    page = _read("docs", "installation.md")
    option_b = page[page.index("## Option B"):page.index("## Using make")]
    assert "Linux" in option_b and "VirtualBox" in option_b


def test_troubleshooting_covers_the_ways_a_virtualbox_host_fails():
    page = _read("docs", "troubleshooting.md")
    assert "## Linux: VirtualBox won't start" in page
    section = page[page.index("## Linux: VirtualBox won't start"):]
    section = section[:section.index("\n## ")]
    for needle in ("vboxdrv", "Secure Boot", "53389", "VERR_VMX_IN_VMX_ROOT_MODE", "already in use",
                   "xfreerdp3"):
        assert needle in section, needle


def test_the_readme_names_three_hosts_and_the_badge():
    readme = _read("README.md")
    assert 'alt="VirtualBox"' in readme
    section = readme[readme.index("## Platform support"):readme.index("## Documentation")]
    for needle in ("Hyper-V", "UTM", "VirtualBox", "Linux"):
        assert needle in section, needle


def test_the_rdp_client_vagrant_looks_for_is_named():
    """Vagrant 2.4.9 on Linux runs xfreerdp or rdesktop (plugins/hosts/linux/cap/rdp.rb); Arch's
    freerdp 3 installs xfreerdp3 only, so `make rdp` finds no client on a stock Arch host."""
    assert "xfreerdp3" in _linux_section()
    body = _shell_function("linux_prerequisites")
    assert "xfreerdp3" in body and "command -v xfreerdp" in body
