# Installation

How the Web UI and the full VM come up, with `make`, with `make.ps1` or by hand.

Before any of this, check [setup.md](setup.md): the VM needs a hypervisor, a Windows
11 image and about 30 GB (x86_64) or 80 GB (ARM64) of disk.

## Option A: local UI only (no VM)

Run the Web UI locally for development or UI testing. Backend services won't be
available, but all tabs and features render normally.

```bash
# macOS / Linux
make install    # Creates venv, installs Flask + deps
make run        # Starts on http://localhost:9000
```

```powershell
.\make.ps1 install
.\make.ps1 run
```

## Option B: full VM (recommended for analysis)

```bash
# macOS Apple Silicon (M1-M4) — UTM-based setup (recommended)
./scripts/setup-macos-utm.sh    # Guided: installs tools, creates VM, provisions

# macOS — Vagrant/QEMU-based (requires pre-built box)
make up         # Provisions the full Windows 11 VM
make open       # Opens http://<vm-ip>:9000 in browser

# Linux x86_64 — VirtualBox; the box is pulled on the first run
make prerequisites   # VirtualBox, vboxdrv, Vagrant >= 2.4.9
make up              # vagrant up --provider=virtualbox
make open            # http://127.0.0.1:9000 (the ports bind on the loopback only)
```

```powershell
# Windows, run as Administrator
.\make.ps1 up
.\make.ps1 open
```

> First boot takes ~20-30 minutes (Windows) or ~30-45 minutes (macOS ARM).

The provisioning installs the detection engines, the analysis tools and the Web UI;
`scripts/configure-services.ps1` registers the services and runs on every boot. The
guided UTM path and its `--provision-only` re-run are described in
[setup.md](setup.md).

## Using make / make.ps1

The project includes a cross-platform build system:

| Command | Description |
|---------|-------------|
| `install` | Create Python venv + install Flask, requests, watchdog, pefile |
| `run` | Start Web UI locally on port 9000 |
| `run-debug` | Start with Flask auto-reload (watches file changes) |
| `up` | Provision and start the full VM |
| `halt` | Stop the VM gracefully |
| `destroy` | Delete the VM |
| `deploy` | Sync webui files (HTML/CSS/JS) to running VM |
| `deploy-app` | Sync Flask backend (app.py) to VM |
| `restart` | Restart the Web UI service on VM |
| `deploy-restart` | Deploy + restart in one step |
| `open` | Open Web UI in default browser |
| `status` | Show VM + service health |
| `services` | List all service states |
| `alerts` | Show recent detection alerts |
| `test` | Submit test sample to verify pipeline. `ACK=1` sends `acknowledge_posture=1` (detonate although the box stands in the workbench posture); without it such a box answers 409, which is printed with its `error` and fails the target (`.\make.ps1 test -Ack`) |
| `submit FILE=x` | Submit a file for detonation. The answer is printed whatever its status, and a status that is not 2xx fails the target; `ACK=1` sends `acknowledge_posture=1`, which detonates although the box stands in the workbench posture (`.\make.ps1 submit -File x -Ack`) |
| `logs` | Tail Web UI logs from VM |
| `sysmon-config` | Re-apply the Sysmon config in the running VM: `install-sysmon.ps1 -ConfigOnly` rewrites it in place and applies it with `sysmon -c`, without reinstalling Sysmon (see [Troubleshooting](troubleshooting.md#the-sysmon-log-is-full-of-wevtutil-sc-and-tasklist)) |
| `docs` | Build the offline wiki from `docs/` into `webui/static/wiki.html` |
| `loldrivers` | Fetch the DRIVERS tab's two data files on the host into `prebuilt/loldrivers`: the LOLDrivers catalog and Microsoft's recommended driver block rules (needs internet). The Vagrant paths and `scripts/deploy-utm.py --install install-loldrivers.ps1` carry that folder into the VM; the guided UTM setup does not, and the installer downloads both inside the VM instead (see [Drivers](drivers.md#the-two-files-and-where-they-come-from)) |
| `workbench-prep` | The host's step before the workbench posture (`set-workbench-mode.ps1 -On` in the guest, which refuses while Secure Boot is on). It acts on the detonation chamber unless told otherwise, and says which VM it acts on. Hyper-V (`make.ps1`): stops the VM, turns Secure Boot off in its firmware, starts it; `-VMName` names the VM (default `DetonationChamber`). VirtualBox (`make` with `PROVIDER=virtualbox`, the Linux default; `make.ps1 -Provider virtualbox`): shuts the VM down over ACPI (never hard), runs `VBoxManage modifynvram <vm> secureboot --disable` and starts it again if it was running; `VBOX_VM` / `-VMName` name the VM. That switch exists from VirtualBox 7.1 on, so on 7.0 it changes nothing and prints the step by hand (exit 2, mapped to 0 by `make`). UTM (`make`): reads the VM's bundle and prints what to do by hand (check BitLocker while the guest runs, then snapshot, then switch the TPM 2.0 device off in UTM); it writes nothing. `UTM_VM` names the VM. The script exits 2 when a step by hand is needed; that is a successful read, so `make` maps it to 0 and prints no `Error 2`; a missing or unreadable bundle stays a failure (1). For another VM than the chamber, turn Secure Boot off in that VM's firmware yourself (Hyper-V: `Set-VMFirmware -VMName <name> -EnableSecureBoot Off`) |
| `symbols` | Fetch the PDB of the box's own kernel into `prebuilt/symbols`, for the KERNEL views of the Kernel Workbench (needs internet; `make symbols KERNEL=path/to/ntoskrnl.exe`, `.\make.ps1 symbols -File path\to\ntoskrnl.exe`). The signature is read out of that kernel, never guessed; a Windows update makes the store stale, which `/api/kd/status` reports and this fixes |
| `workbench-vm` | Create an **emulated x86_64** Windows workbench VM on macOS (`make workbench-vm ISO=path/to/windows-x64.iso`): the only way to the upstream MakeMePPL artifact on an Apple Silicon host, and so to the inside view of a protected process. It runs about an order of magnitude slower than the native box and is a **workbench, not a detonation chamber**. It installs no Windows, and the installation has not been tried end to end (see [Kernel views](kernel-views.md)) |
| `ssh` / `rdp` | Connect to VM |
| `clean` | Destroy VM + remove .vagrant |
| `clean-all` | Also remove cached Vagrant boxes |
| `uninstall` | Remove local Python venv |

**macOS / Linux:**

```bash
make install        # Local venv setup
make run            # Local server
make up             # Full VM
make deploy-restart # Push changes to VM
```

**Windows (PowerShell):**

```powershell
.\make.ps1 install
.\make.ps1 run
.\make.ps1 up              # Run as Administrator
.\make.ps1 deploy-restart
```

## Manual Installation

```bash
cd webui
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py               # http://localhost:9000
```

## Pushing changes to a running VM

`make deploy-restart` copies the Web UI files to the VM and restarts Flask in one
step; `scripts/deploy-utm.py` does the same over WinRM with `--restart` (without it
it only deploys) and can also run a single installer script:

```bash
python3 scripts/deploy-utm.py --vm-ip <vm> --vm-user tdc --vm-pass tdc --install install-sysmon.ps1
```

**Next:** [Configuration](configuration.md)
