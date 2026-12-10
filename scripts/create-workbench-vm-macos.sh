#!/usr/bin/env bash
# create-workbench-vm-macos.sh
# Creates an **x86_64 Windows VM under full emulation** on an Apple Silicon Mac: the one way
# to the upstream MakeMePPL artifact on this host, and therefore to the inside view of a
# protected process.
#
# Why emulation. A kernel driver has no compatibility mode on arm64 - Microsoft requires
# every driver there to be built as native Arm64 - and MakeMePPL is x64-only upstream (its
# README requires a Windows x64 test VM) and ships no release. An arm64 artifact would need
# the PS_PROTECTION offset per NT build, which upstream has for x64 only; deriving our own
# would be a fork of that project and a wrong offset writes into a field nobody chose. So the
# honest third way is to run x86_64 Windows, and x86_64 cannot be virtualised on Apple
# Silicon: QEMU's TCG interpreter runs it instead.
#
# What that costs, said here because it decides what this VM is for: an order of magnitude
# slower than the native arm64 chamber. It is a workbench, **not a detonation chamber** - a
# sample can measure the timing of a box this slow, and a verdict taken there would be a
# verdict about the emulator. Defender runs in it like in any Windows VM, which is what makes
# it useful: MakeMePPL can be built in it (VS2022 and the WDK) and its driver can be loaded
# there, without touching the chamber.
#
# What this script does and does not do. It creates the disk, the firmware copy and a start
# script, and prints what to do next. It installs no Windows: that is a Windows installer in
# a window, with the keyboard of whoever is sitting there.
#
# Two things Windows Setup will say, named here because they decide whether the route walks:
#   * the disk and the network are **IDE and e1000**, not virtio: Windows Setup ships no virtio
#     driver, and a virtio system disk ends the install at "no drives were found". Slower, and
#     it boots.
#   * Windows **11** Setup refuses a machine without a TPM and without Secure Boot - which is
#     exactly what this VM is. Either install Windows 10 x64, or use the Setup registry bypass
#     (Shift+F10, `reg add HKLM\SYSTEM\Setup\LabConfig /v BypassTPMCheck /t REG_DWORD /d 1`,
#     and the same for BypassSecureBootCheck). This script does neither for you.
#
# NOT TESTED END TO END. Installing Windows x86_64 under TCG on Apple Silicon has not been
# tried in this work: the script's inputs, its arguments and its dry run are tested, the
# Windows installation is not. See docs/kernel-views.md.
#
# Usage:
#   scripts/create-workbench-vm-macos.sh --iso path/to/windows-x64.iso [--dir DIR]
#                                        [--disk GB] [--ram MB] [--cpus N] [--dry-run]
#
# Exit codes:
#   0  the VM was created, or --dry-run said what it would create
#   2  an argument is missing or wrong (no --iso, an ISO that is not there, no qemu)

set -euo pipefail

ISO=""
DIR="${HOME}/tdc-workbench-x64"
DISK_GB=80
RAM_MB=8192
CPUS=4
DRY_RUN=0

say() { printf '%s\n' "$*"; }
die() { printf '[!] %s\n' "$*" >&2; exit 2; }

while [ $# -gt 0 ]; do
    case "$1" in
        --iso) ISO="${2:-}"; shift 2 ;;
        --dir) DIR="${2:-}"; shift 2 ;;
        --disk) DISK_GB="${2:-}"; shift 2 ;;
        --ram) RAM_MB="${2:-}"; shift 2 ;;
        --cpus) CPUS="${2:-}"; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) sed -n '2,40p' "$0"; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done

say "=== An x86_64 Windows workbench VM, under emulation ==="
say "    This VM is a workbench and not a detonation chamber: under emulation it runs about an"
say "    order of magnitude slower than the native box, and a sample can measure that. Detonate"
say "    in the chamber; use this one to look inside a protected process."
say ""

[ -n "$ISO" ] || die "--iso path/to/windows-x64.iso is needed: this creates the VM, Windows installs itself from that image"
[ -f "$ISO" ] || die "$ISO is not a file"

# These three end up inside the start script this writes, so they are numbers or nothing.
for pair in "disk:$DISK_GB" "ram:$RAM_MB" "cpus:$CPUS"; do
    case "${pair#*:}" in
        ''|*[!0-9]*) die "--${pair%%:*} takes a number, not '${pair#*:}'" ;;
    esac
done
case "$ISO" in *[\'\"\$\`]*) die "the path of the image carries a character this cannot put into a script: $ISO" ;; esac
case "$DIR" in *[\'\"\$\`]*) die "the VM directory carries a character this cannot put into a script: $DIR" ;; esac

QEMU="$(command -v qemu-system-x86_64 || true)"
[ -n "$QEMU" ] || die "qemu-system-x86_64 is not installed (brew install qemu)"
IMG="$(command -v qemu-img || true)"
[ -n "$IMG" ] || die "qemu-img is not installed (brew install qemu)"

# The plain OVMF firmware, never the `secboot` variant: Secure Boot refuses both test signing
# and bcdedit /debug on, which is everything this VM exists for. No TPM device either - UTM
# and friends pick the secure-boot firmware when a TPM is present, and that would bring
# Secure Boot back in through the side door.
FIRMWARE=""
for candidate in \
    "$(brew --prefix 2>/dev/null || echo /opt/homebrew)/share/qemu/edk2-x86_64-code.fd" \
    "/opt/homebrew/share/qemu/edk2-x86_64-code.fd" \
    "/usr/local/share/qemu/edk2-x86_64-code.fd"; do
    if [ -f "$candidate" ]; then FIRMWARE="$candidate"; break; fi
done
[ -n "$FIRMWARE" ] || die "no edk2-x86_64-code.fd found; install qemu, or pass its share directory"

VARS_TEMPLATE=""
for candidate in \
    "$(dirname "$FIRMWARE")/edk2-i386-vars.fd" \
    "$(dirname "$FIRMWARE")/edk2-x86_64-vars.fd"; do
    if [ -f "$candidate" ]; then VARS_TEMPLATE="$candidate"; break; fi
done

DISK="${DIR}/disk.qcow2"
VARS="${DIR}/efi-vars.fd"
RUN="${DIR}/run.sh"

say "[*] VM directory : $DIR"
say "    disk         : ${DISK_GB}G at $DISK"
say "    firmware     : $FIRMWARE (no Secure Boot, no TPM)"
say "    memory / cpus: ${RAM_MB}M / ${CPUS}"
say "    install image: $ISO"
say "    accelerator  : none - TCG, because x86_64 cannot be virtualised on this host"

if [ "$DRY_RUN" -eq 1 ]; then
    say ""
    say "[*] dry run: nothing was created."
    exit 0
fi

mkdir -p "$DIR"
"$IMG" create -f qcow2 "$DISK" "${DISK_GB}G" >/dev/null
if [ -n "$VARS_TEMPLATE" ]; then
    cp "$VARS_TEMPLATE" "$VARS"
else
    # A zero-byte pflash image makes QEMU refuse to start at all, which would look like a bug
    # in the VM rather than a missing file here.
    die "no edk2 vars template found beside $FIRMWARE (edk2-i386-vars.fd); install qemu's firmware files"
fi

cat > "$RUN" <<RUNSH
#!/usr/bin/env bash
# Starts the x86_64 workbench VM. Written by scripts/create-workbench-vm-macos.sh.
# This VM is a workbench, not a detonation chamber: it runs under emulation.
# Pass --install to boot from the installation image.
set -euo pipefail
CDROM=()
if [ "\${1:-}" = "--install" ]; then CDROM=(-cdrom "$ISO" -boot order=d); fi
exec "$QEMU" \\
    -machine q35 \\
    -accel tcg \\
    -cpu qemu64,+sse4.2,+popcnt \\
    -smp "$CPUS" \\
    -m "$RAM_MB" \\
    -drive "if=pflash,format=raw,readonly=on,file=$FIRMWARE" \\
    -drive "if=pflash,format=raw,file=$VARS" \\
    -drive "file=$DISK,if=none,id=sys,format=qcow2" \\
    -device ide-hd,drive=sys,bus=ide.0 \\
    -netdev user,id=net0,hostfwd=tcp::9001-:9000,hostfwd=tcp::5986-:5985 \\
    -device e1000,netdev=net0 \\
    -device VGA \\
    -device qemu-xhci -device usb-tablet -device usb-kbd \\
    -display default,show-cursor=on \\
    "\${CDROM[@]}"
RUNSH
chmod +x "$RUN"

say ""
say "[+] The VM is created. What is left is yours to do:"
say "    1. $RUN --install     and install Windows x64 in the window (this is slow)"
say "    2. $RUN               from then on"
say "    3. In the guest, turn WinRM on the way the chamber does (scripts/prepare-vagrant-winrm.ps1)"
say "    4. On the host: python3 scripts/deploy-utm.py --vm-ip 127.0.0.1  (WinRM is forwarded to 5986, so"
say "       pass that port; the web UI is on 9001). \`make deploy\` assumes WinRM on 5985 and will not reach it."
say "    5. In the guest: install-debuggers.ps1, then scripts/set-workbench-mode.ps1 -On -Reboot (test"
say "       signing and kernel debugging on; this firmware has no Secure Boot, so there is nothing to turn"
say "       off first)"
say "    6. After that reboot: install-makemeppl.ps1 with the artifact in prebuilt/makemeppl/x64/ (it rolls"
say "       back without test signing, so it comes after step 5)"
say "    7. In the guest: scripts/probe-local-kd.ps1, which measures whether a local kd session opens"
say ""
say "    Remember what this box is: a workbench. It is not a detonation chamber."
exit 0
