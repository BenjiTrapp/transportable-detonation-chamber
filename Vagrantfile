# -*- mode: ruby -*-
# vi: set ft=ruby :

# Transportable Detonation Chamber
# Windows 11 VM with Detonator + DetonatorAgent + Fibratus + Rustinel + LitterBox
#
# Prerequisites:
#   - Vagrant >= 2.4
#   - One of:
#       Hyper-V enabled (Windows host, run as Administrator)
#       VirtualBox >= 7 (Linux host; or any x86_64 host - see docs/setup.md)
#
# Usage:
#   vagrant up --provider=hyperv       # Windows host  (.\make.ps1 up)
#   vagrant up --provider=virtualbox   # Linux host    (make up)
#   vagrant rdp              # Connect via RDP
#   vagrant ssh              # SSH into the VM (if OpenSSH installed)
#   vagrant halt             # Stop the VM
#   vagrant destroy          # Delete the VM

Vagrant.configure("2") do |config|
  config.vm.box = "gusztavvargadr/windows-11"
  config.vm.hostname = "detonation-chamber"

  # Communicator settings for Windows
  config.vm.communicator = "winrm"
  config.winrm.username = "vagrant"
  config.winrm.password = "vagrant"
  config.winrm.timeout = 1800
  config.winrm.retry_limit = 30

  # Network: expose Detonator Web UI and API, DetonatorAgent API, LitterBox.
  # Hyper-V ignores these (it uses a virtual switch); under VirtualBox they bind,
  # and on the loopback only: the Web UI has no login and /api/submit executes
  # files. No auto_correct either - a silently moved port makes `make open` lie.
  config.vm.network "forwarded_port", guest: 5000, host: 5000, host_ip: "127.0.0.1"  # Detonator Web UI
  config.vm.network "forwarded_port", guest: 8000, host: 8000, host_ip: "127.0.0.1"  # Detonator REST API
  config.vm.network "forwarded_port", guest: 8080, host: 8080, host_ip: "127.0.0.1"  # DetonatorAgent API
  config.vm.network "forwarded_port", guest: 1337, host: 1337, host_ip: "127.0.0.1"  # LitterBox Web UI
  config.vm.network "forwarded_port", guest: 9000, host: 9000, host_ip: "127.0.0.1"  # Unified Web UI
  config.vm.network "forwarded_port", guest: 8888, host: 8888, host_ip: "127.0.0.1"  # theZoo-WebUI
  # `vagrant rdp` on 127.0.0.1 looks for the forward of guest port 3389;
  # 53389 is the host port Vagrantfile.utm uses too.
  config.vm.network "forwarded_port", guest: 3389, host: 53389, id: "rdp", host_ip: "127.0.0.1"  # RDP

  # Hyper-V provider settings
  config.vm.provider "hyperv" do |hv|
    hv.vmname = "DetonationChamber"
    hv.memory = 4096
    hv.cpus = 4
    hv.maxmemory = 8192
    hv.enable_virtualization_extensions = false
    hv.linked_clone = true
    hv.auto_start_action = "Nothing"
    hv.auto_stop_action = "ShutDown"
  end

  # VirtualBox provider settings - the same machine as the Hyper-V one above.
  # Vagrant evaluates only the block of the provider it starts with.
  config.vm.provider "virtualbox" do |vb, override|
    vb.name = "DetonationChamber"
    # VirtualBox has no dynamic memory: Hyper-V's ceiling, the UTM path's value
    vb.memory = 8192
    vb.cpus = 4
    vb.linked_clone = true
    # Headless; TDC_VBOX_GUI=1 opens the window, e.g. to watch the first boot
    vb.gui = ENV["TDC_VBOX_GUI"] == "1"
    # A detonation chamber shares no clipboard with its host - and with the
    # clipboard off, no file goes over it either. (--clipboard-file-transfers
    # exists only in the Windows and Linux builds of 7.1+, and aborts
    # `vagrant up` everywhere else.) These are VirtualBox's defaults; a box may
    # bring others.
    vb.customize ["modifyvm", :id, "--clipboard-mode", "disabled"]
    vb.customize ["modifyvm", :id, "--drag-and-drop", "disabled"]
    # The counterpart of hv.enable_virtualization_extensions = false
    vb.customize ["modifyvm", :id, "--nested-hw-virt", "off"]
    # The box's own Vagrantfile forwards RDP to 53389 on every interface, under
    # Vagrant's default id "tcp53389". The loopback forward above replaces it.
    override.vm.network "forwarded_port", id: "tcp53389", guest: 3389, host: 53389, disabled: true
  end

  # Increase boot timeout for Windows
  config.vm.boot_timeout = 900

  # No synced folder: the repository is not mounted into a machine that runs
  # malware. (Hyper-V could not do it anyway; VirtualBox could, over vboxsf.)
  config.vm.synced_folder ".", "/vagrant", disabled: true

  # Copy config and webui into the VM via file provisioners (no SMB needed)
  config.vm.provision "file", source: "config", destination: "C:\\vagrant_config"
  config.vm.provision "file", source: "webui", destination: "C:\\vagrant\\webui"
  config.vm.provision "file", source: "rules", destination: "C:\\vagrant\\rules"
  # Install scripts for the tool updates (the web UI re-runs them with -Force)
  config.vm.provision "file", source: "scripts", destination: "C:\\tdc\\scripts"

  # Host-built binaries (scripts/build-aether.sh). Optional: the installers
  # fall back to building or downloading inside the VM when absent.
  if Dir.exist?("prebuilt")
    config.vm.provision "file", source: "prebuilt", destination: "C:\\vagrant\\prebuilt"
  end

  # Provisioning: run scripts in order
  config.vm.provision "prerequisites",
    type: "shell",
    path: "scripts/install-prerequisites.ps1",
    privileged: true

  config.vm.provision "brave",
    type: "shell",
    path: "scripts/install-brave.ps1",
    privileged: true

  config.vm.provision "fibratus",
    type: "shell",
    path: "scripts/install-fibratus.ps1",
    privileged: true

  config.vm.provision "sysmon",
    type: "shell",
    path: "scripts/install-sysmon.ps1",
    privileged: true

  config.vm.provision "rustinel",
    type: "shell",
    path: "scripts/install-rustinel.ps1",
    privileged: true

  config.vm.provision "detection-rules",
    type: "shell",
    path: "scripts/install-detection-rules.ps1",
    privileged: true

  config.vm.provision "detonator",
    type: "shell",
    path: "scripts/install-detonator.ps1",
    privileged: true

  config.vm.provision "litterbox",
    type: "shell",
    path: "scripts/install-litterbox.ps1",
    privileged: true

  config.vm.provision "thezoo",
    type: "shell",
    path: "scripts/install-thezoo.ps1",
    privileged: true

  config.vm.provision "hunt-sleeping-beacons",
    type: "shell",
    path: "scripts/install-hunt-sleeping-beacons.ps1",
    privileged: true

  config.vm.provision "beaconeye",
    type: "shell",
    path: "scripts/install-beaconeye.ps1",
    privileged: true

  config.vm.provision "aether",
    type: "shell",
    path: "scripts/install-aether.ps1",
    privileged: true

  # Must run while the box is still clean: it hashes the known-good modules
  # that later dumps are allowed to skip.
  config.vm.provision "process-dump",
    type: "shell",
    path: "scripts/install-process-dump.ps1",
    privileged: true

  config.vm.provision "scanner-tools",
    type: "shell",
    path: "scripts/install-scanner-tools.ps1",
    privileged: true

  config.vm.provision "ember",
    type: "shell",
    path: "scripts/install-ember.ps1",
    privileged: true

  config.vm.provision "capa",
    type: "shell",
    path: "scripts/install-capa.ps1",
    privileged: true

  config.vm.provision "re-tools",
    type: "shell",
    path: "scripts/install-re-tools.ps1",
    privileged: true

  config.vm.provision "rizin",
    type: "shell",
    path: "scripts/install-rizin.ps1",
    privileged: true

  config.vm.provision "ntsleuth",
    type: "shell",
    path: "scripts/install-ntsleuth.ps1",
    privileged: true

  # The DRIVERS tab's two data files. Prefers prebuilt/loldrivers, which the file
  # provisioner above carries up when the host built it (`make loldrivers`),
  # downloads them itself otherwise, and never fails provisioning: without them
  # every driver of the tab reads "unknown".
  # The Debugging Tools for Windows: the kd.exe the KERNEL views ask. Optional - without it
  # those views say so, and nothing else changes. It sets no boot option: local kernel
  # debugging also needs Secure Boot off, which is set-workbench-mode.ps1's business.
  config.vm.provision "debuggers",
    type: "shell",
    path: "scripts/install-debuggers.ps1",
    privileged: true

  # The MakeMePPL artifact for the INSIDE view, if the host built one. Optional, and there is
  # none for arm64 at all - the script says why. It starts no driver at boot and changes no
  # boot option.
  config.vm.provision "makemeppl",
    type: "shell",
    path: "scripts/install-makemeppl.ps1",
    privileged: true

  config.vm.provision "loldrivers",
    type: "shell",
    path: "scripts/install-loldrivers.ps1",
    privileged: true

  config.vm.provision "webui",
    type: "shell",
    path: "scripts/install-webui.ps1",
    privileged: true

  config.vm.provision "binary-graph",
    type: "shell",
    path: "scripts/build-binary-graph.ps1",
    privileged: true

  config.vm.provision "logging",
    type: "shell",
    path: "scripts/configure-logging.ps1",
    privileged: true,
    run: "always"

  config.vm.provision "configure",
    type: "shell",
    path: "scripts/configure-services.ps1",
    privileged: true,
    run: "always"

  # Measures whether local kernel debugging works on this box and writes C:\tools\kd\probe.json, which the web
  # UI reads and never guesses. It changes nothing; -Force makes every provision measure again.
  config.vm.provision "probe-kd",
    type: "shell",
    path: "scripts/probe-local-kd.ps1",
    args: ["-Force"],
    privileged: true,
    run: "always"
end
