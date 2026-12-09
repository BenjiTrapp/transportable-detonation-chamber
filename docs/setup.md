# Setup

What your host needs before the VM exists, and what is different on an ARM64 Mac.

## Platform Support

| Host OS | Hypervisor | Guest Arch | Vagrantfile | Performance |
|---------|-----------|------------|-------------|-------------|
| Windows 10/11 (x86_64) | Hyper-V | x86_64 | `Vagrantfile` | Native |
| macOS Apple Silicon (M1-M4) | QEMU via vagrant-qemu | ARM64 | `Vagrantfile.utm` | Near-native via hvf |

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
