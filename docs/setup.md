# Setup

What your host needs before the VM exists, and what is different on an ARM64 Mac.

## Platform Support

| Host OS | Hypervisor | Guest Arch | Vagrantfile | Performance |
|---------|-----------|------------|-------------|-------------|
| Windows 10/11 (x86_64) | Hyper-V | x86_64 | `Vagrantfile` | Native |
| Linux (x86_64) | VirtualBox | x86_64 | `Vagrantfile` | Native |
| macOS Apple Silicon (M1-M4) | QEMU via vagrant-qemu | ARM64 | `Vagrantfile.utm` | Near-native via hvf |

Hyper-V and VirtualBox start the same machine from the same file: the same box
(`gusztavvargadr/windows-11`), the same provisioners, the same ports. Vagrant reads
only the provider block of the hypervisor it starts with.

## Prerequisites

What has to be in place before the VM can be provisioned, per host.

### Windows Host

- Windows 10/11 with **Hyper-V** enabled
- **Vagrant** >= 2.4 ([download](https://www.vagrantup.com/downloads))
- **Administrator** PowerShell (required for Hyper-V)
- ~30 GB disk, ~8 GB RAM

```powershell
# Enable Hyper-V (reboot required)
Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All
```

VirtualBox works on a Windows host too: `.\make.ps1 up -Provider virtualbox`.
With `-Provider virtualbox`, `open` and the HTTP targets go to `127.0.0.1`, where
the forwards are. The `deploy`, `restart`, `logs` and `services` targets of
`make.ps1` talk PowerShell remoting to `-VMIp`, which Hyper-V's switch gives the
guest and VirtualBox's NAT does not; under VirtualBox they need a host-only network
you add yourself (and its address as `-VMIp`), or the `make` targets from Git Bash
or WSL.

### Linux Host (VirtualBox)

- Linux on **x86_64** (the guest is Windows 11 x64; there is no ARM64 path on Linux)
- **VirtualBox** >= 7 with its kernel module `vboxdrv`
- **Vagrant** >= 2.4.9 — the first release with a driver for VirtualBox 7.2; older
  ones refuse it at `vagrant up`. The VirtualBox provider is built in, no plugin
- ~30 GB disk, ~8 GB RAM for the VM (16 GB on the host recommended)

On Arch:

```bash
# VirtualBox, and the headers dkms builds vboxdrv against: the package of the
# kernel that runs (linux-lts -> linux-lts-headers, linux-zen -> linux-zen-headers ...)
sudo pacman -S --needed virtualbox virtualbox-host-dkms linux-headers
sudo modprobe vboxdrv

# Vagrant left the Arch repositories; it is in the AUR
yay -S vagrant            # or any AUR helper, or HashiCorp's package

make prerequisites        # says what is still missing, and the command for it
make up                   # pulls the box on its first run, then provisions
```

`make` picks `Vagrantfile` and `virtualbox` on Linux by itself; on an Intel Mac
the same is `make up PROVIDER=virtualbox VAGRANT_FILE=Vagrantfile`. The VM runs
headless; `TDC_VBOX_GUI=1 make up` opens its window, to watch the first boot.
`make rdp` connects to `127.0.0.1:53389` with `xfreerdp` or `rdesktop`, the two
clients Vagrant looks for. Arch's `freerdp` installs only `xfreerdp3`: link it
(`sudo ln -s /usr/bin/xfreerdp3 /usr/local/bin/xfreerdp`) or connect by hand,
`xfreerdp3 /v:127.0.0.1:53389 /u:vagrant /p:vagrant`.

Where it can go wrong before the first boot:

- **Secure Boot** on: an unsigned `vboxdrv` does not load. Sign it (dkms with a MOK
  key) or switch Secure Boot off.
- **KVM** loaded: from kernel 6.12 it takes VT-x when its module loads, and VirtualBox
  fails with `VERR_VMX_IN_VMX_ROOT_MODE`. VirtualBox 7.2.2 and newer borrow it through
  the KVM API of kernel 6.16 and newer; on an older pair, boot with
  `kvm.enable_virt_at_load=0`.

`scripts/check-prerequisites.sh` checks both, and `--fix` prints the commands on Linux
instead of running them: which headers package is right depends on the running
kernel, and Vagrant comes from the AUR.

**What VirtualBox costs, compared with Hyper-V.** The box's VirtualBox build
carries the Guest Additions: Packer does not attach their ISO
(`guest_additions_mode = "disable"`), but the box's own provisioning installs them
when it runs under VirtualBox, and the box lists them (7.2.22 in 2611.0.0). Their
drivers (`VBoxGuest`, `VBoxMouse`, `VBoxSF`, `VBoxWddm`) and services (`VBoxService`,
`VBoxTray`) are in the guest, so a sample that looks for VirtualBox finds it by
name - besides the MAC prefix `08:00:27` and the firmware strings `innotek GmbH` and
`VirtualBox`, which every VirtualBox VM shows. That is also why the Vagrantfile
turns the shared clipboard and drag-and-drop off on the host side and mounts no
synced folder: the additions in the guest would carry all three. The DRIVERS tab
does not flag the additions: the only VirtualBox rule of Microsoft's blocklist is
the publisher `innotek GmbH` (the builds of 2007 and 2008), today's additions are
not signed by innotek, no file-name rule names a VirtualBox driver, and the LOLDrivers
catalog matches digests of a few old `VBoxDrv.sys` (see [Drivers](drivers.md)). A
sample that brings one of those old drivers is reported as it should be. Not yet
seen in a running VirtualBox guest.

### macOS Host (Apple Silicon)

- macOS on Apple Silicon (M1/M2/M3/M4)
- **UTM** (recommended): `brew install --cask utm` or [mac.getutm.app](https://mac.getutm.app)
- **QEMU tools**: `brew install qemu` (for `qemu-img`)
- **Python 3** with `pywinrm`: `pip3 install pywinrm requests-ntlm`
- **Windows 11 ARM64 ISO** from [Microsoft](https://www.microsoft.com/software-download/windows11arm64)
- ~80 GB disk, ~8 GB RAM

#### Recommended Setup (UTM + automated provisioning)

The fastest path on Apple Silicon uses UTM as the hypervisor with automated
provisioning via WinRM. A single script handles everything after the initial
Windows installation:

```bash
# Full guided setup (installs prerequisites, guides VM creation, provisions)
./scripts/setup-macos-utm.sh

# Or step by step:
./scripts/setup-macos-utm.sh --skip-prerequisites   # if tools already installed
./scripts/setup-macos-utm.sh --provision-only --vm-ip 192.168.64.4  # re-provision existing VM
```

**Manual steps** (the script guides you through these):

1. Install UTM and create a Windows 11 ARM64 VM (8 GB RAM, 4 cores, 80 GB disk)
2. Install Windows normally with a local admin account (`vagrant`/`vagrant` recommended)
3. Run `scripts/prepare-vagrant-winrm.ps1` inside the VM (enables WinRM remote management)
4. Run `./scripts/setup-macos-utm.sh --provision-only --vm-ip <vm-ip>`

The provisioning installs all detection engines, analysis tools, and the unified
Web UI (~20-40 minutes on first run).

#### Alternative: Vagrant/QEMU (headless, experimental)

For a fully headless Vagrant-managed workflow, see
[Vagrantfile.utm](../Vagrantfile.utm). This path requires building a custom
`win11-arm` Vagrant box from the ISO:

```bash
make prerequisites-fix          # Install QEMU, Vagrant, vagrant-qemu plugin
./scripts/build-box-macos.sh --iso ~/Downloads/Win11_ARM64.iso
make build                      # Provision the VM
```

> **Note:** Headless QEMU boot of Windows 11 ARM64 ISOs can be unreliable on
> some QEMU/firmware combinations. The UTM path above is recommended.

### Local Development Only

No VM, just the Web UI: the tabs and features render, the backend services are
absent.

- **Python 3.10+** (any platform)
- **Make** (macOS: Xcode CLI tools; Windows: not needed, use `make.ps1`)

## ARM64 Compatibility

On an ARM64 VM the OS, the agent and the runtimes are native; the detection
engines and the memory scanners that have no ARM64 build run under Windows'
x86_64 emulation, which is what the x64 samples do too.

| Component | ARM64 Support | Notes |
|-----------|--------------|-------|
| Sysmon | Native | `Sysmon64a.exe` (ARM64 binary) |
| Fibratus | Emulated (x86_64) | No ARM64 build; ~10-20% overhead |
| Rustinel | Emulated (x86_64) | No ARM64 build; ETW works under emulation |
| .NET 8 / Python 3.12 | Native | Full ARM64 SDK and runtime |
| DetonatorAgent | Native | Compiled from source via .NET 8 |
| Detonator / LitterBox | Native | Python-based |
| Aether | Emulated (x86_64) | Deliberately x64: its thread-context probe uses the AMD64 `CONTEXT` layout, so a native ARM64 build would misread it |
| Process Dump | Emulated (x86_64) | `-closemon` is **not used**: it writes x64 hook bytes into every process and cannot tell ARM64 processes apart (Exit Capture replaces it) |
| Exit Capture | Native | OS feature (Silent Process Exit); emulator translation cache is recognized and not scored |
| Hunt-Sleeping-Beacons / BeaconEye | Emulated (x86_64) | x64 builds; reliable for x64 (emulated) targets, results for native ARM64 processes are marked as limited |
| NTSleuth | Native and emulated | Both `ntsleuth-arm64.exe` and `ntsleuth-x64.exe` are installed on ARM64, one baseline of the syscall stubs per view; the x64 one runs under emulation (see [memory.md](memory.md#syscall-integrity)) |
| rizin + rz-ghidra | Emulated (x86_64) | Cutter's Windows package is x64 only; `aaa` of a 150 KB sample takes about 2 s, `aa` of a 31 MB exit dump about 3 s (see [rizin.md](rizin.md)) |
| Driver inventory, catalog and blocklist | Native on both | No architecture of its own: a digest is a digest and a deny rule of a Code Integrity policy is data, so the inventory, the LOLDrivers lookup and the comparison answer the same on either host (see [drivers.md](drivers.md)). What is bound to one architecture is the material, not the code: a kernel loads only drivers of its own, and the published catalog is x64 — on an ARM64 box it answers about the x64 `.sys` a sample brings, while the box's own ARM64 drivers end up *nothing is known* rather than clean |
| Reading a `.sys` (identity, digests, signature) | Native on both | An x64 driver is read completely on an ARM64 box; it does not have to run for that. `kind`, `arch` and `subsystem` come from the PE itself, and the Authenticode digests are computed over the file. The static findings of a driver are native on both, too: the import pass reads the import table and strings with `pefile` in every inventory, and the code pass reads `DriverEntry`, the IOCTL handler and its codes out of rizin (x64 under emulation, see the rizin row above) for an x64 **and** an ARM64 driver; another architecture gets a named limit and the entry point only. An empty list means "nothing in what was read", whose limits the record names, and not "nothing found" |
| The DRIVERS tab and the `drivers` log source | Native on both | Both draw records and search them; nothing in either runs a driver. The posture of the box is read from the kernel and the registry (`NtQuerySystemInformation`, Secure Boot and blocklist keys), which is architecture-neutral as well |
| Switching the posture (`set-workbench-mode.ps1`, `make workbench-prep`) | Native on both, the host step differs | The script is PowerShell and `bcdedit` in the guest and the same on either architecture. The host step is not: on a Hyper-V host `make.ps1` turns Secure Boot off in the VM's firmware, on a UTM host (ARM64 Mac) `make` only reads the bundle and prints the steps by hand, because with a TPM 2.0 device UTM boots the Secure Boot firmware, per UTM's behaviour and not measured by TDC (see [Drivers](drivers.md#switching-to-the-workbench-posture)) |
| Driver loading, the kd session, LiveKD, MakeMePPL | Native binaries, per architecture | Loading (plan C2) and LiveKD are not in this release, and the kd session and MakeMePPL are ([Kernel views](kernel-views.md)); this is what is bound: `kd.exe` is the one of the OS architecture and nothing else, LiveKD is x64 only (Sysinternals ships no ARM64 build — an upstream limit, not TDC's, which is why `kd -kl` is the basis and LiveKD the extra), and the MakeMePPL artifact is a contract per architecture (`prebuilt/makemeppl/<arch>/`): with an ARM64 set the PPL part works on ARM64. The design's rule is that there is no "not supported on this architecture" — only named states that say which file is missing and who could deliver it |

What this costs in a memory verdict is in [memory.md](memory.md#arm64-hosts) under the
ARM64 hosts section.

**Next:** [Installation](installation.md)
