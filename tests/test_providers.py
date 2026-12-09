"""The three hypervisor paths: which provider sits in which file, who picks it, and what a host needs."""

import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SERVICE_PORTS = (5000, 8000, 8080, 1337, 9000, 8888)
# Read out of VBoxManageModifyVM.cpp (VirtualBox 7.x): a flag VBoxManage does not know aborts `vagrant up`.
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
    for flag, value in (("--clipboard-mode", "disabled"), ("--clipboard-file-transfers", "disabled"),
                        ("--drag-and-drop", "disabled"), ("--nested-hw-virt", "off")):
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


def test_the_repository_is_not_mounted_into_the_chamber():
    assert 'config.vm.synced_folder ".", "/vagrant", disabled: true' in _read("Vagrantfile")
