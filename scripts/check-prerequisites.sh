#!/usr/bin/env bash
# check-prerequisites.sh
# Checks the prerequisites for the Transportable Detonation Chamber on two hosts:
#   macOS on Apple Silicon - UTM/QEMU provider, Windows 11 ARM64 guest (Vagrantfile.utm)
#   Linux on x86_64        - VirtualBox provider, Windows 11 x64 guest (Vagrantfile)
# A Windows host uses .\scripts\check-prerequisites.ps1 instead.
#
# Usage:
#   ./scripts/check-prerequisites.sh          # Check only
#   ./scripts/check-prerequisites.sh --fix    # macOS: install what is missing via Homebrew
#                                             # Linux: print the commands, run none of them -
#                                             # the headers package depends on the running
#                                             # kernel, vboxusers needs a new login, and
#                                             # Vagrant comes from the AUR on Arch
#
# Prerequisites checked on macOS:
#   1. macOS on Apple Silicon (M1/M2/M3/M4)
#   2. Homebrew
#   3. QEMU (with EFI firmware)
#   4. Vagrant
#   5. vagrant-qemu plugin
#   6. Windows 11 ARM64 box (win11-arm)
#   7. Sufficient disk space (80 GB)
#   8. Sufficient RAM (16 GB recommended, 8 GB minimum)
#
# Prerequisites checked on Linux:
#   1. x86_64
#   2. VirtualBox >= 7 (VBoxManage), the vboxdrv module, the vboxusers group
#   3. KVM not holding VT-x (kernel >= 6.12 with VirtualBox < 7.2.2 or kernel < 6.16)
#   4. Vagrant (the VirtualBox provider is built in, no plugin)
#   5. Windows 11 x64 box (gusztavvargadr/windows-11 - `vagrant up` pulls it)
#   6. Sufficient disk space (30 GB)
#   7. Sufficient RAM (16 GB recommended, 8 GB minimum)

set -euo pipefail

# --- Colors ---
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m' # No Color

# --- Globals ---
FIX_MODE=false
ERRORS=0
WARNINGS=0
HOST_OS="$(uname -s)"

if [[ "${1:-}" == "--fix" || "${1:-}" == "-f" ]]; then
    FIX_MODE=true
fi

# --- Helpers ---
# The counters are plain assignments: under set -e, ((WARNINGS++)) evaluates to
# the old value, so the first warning of a run (0) would end the script.
info()    { echo -e "${CYAN}[*]${NC} $1"; }
ok()      { echo -e "${GREEN}[+]${NC} $1"; }
warn()    { echo -e "${YELLOW}[!]${NC} $1"; WARNINGS=$((WARNINGS + 1)); }
fail()    { echo -e "${RED}[-]${NC} $1"; ERRORS=$((ERRORS + 1)); }
header()  { echo -e "\n${BOLD}--- $1 ---${NC}"; }

# --- ISO download helper ---
WIN11_ISO_DIR="$HOME/.cache/detonation-chamber"
WIN11_ISO_NAME="Win11_ARM64.iso"
WIN11_ISO_PATH="$WIN11_ISO_DIR/$WIN11_ISO_NAME"
# Microsoft's UUP dump or direct download URL for Windows 11 ARM64 evaluation
# Note: Microsoft doesn't provide a direct stable URL for ARM64 ISOs.
# Users need to get it from: https://www.microsoft.com/software-download/windows11arm64
# or via UUP dump: https://uupdump.net/
WIN11_DOWNLOAD_PAGE="https://www.microsoft.com/software-download/windows11arm64"

# ============================================================================
# macOS host: UTM/QEMU provider, Windows 11 ARM64 guest (Vagrantfile.utm)
# ============================================================================

macos_prerequisites() {
# ============================================================================
header "Homebrew"
# ============================================================================

if command -v brew &>/dev/null; then
    BREW_VERSION=$(brew --version | head -1)
    ok "Homebrew installed ($BREW_VERSION)"
else
    fail "Homebrew not installed"
    if $FIX_MODE; then
        info "Installing Homebrew..."
        /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
        eval "$(/opt/homebrew/bin/brew shellenv)"
        ok "Homebrew installed"
        ERRORS=$((ERRORS - 1))
    else
        info "Install with: /bin/bash -c \"\$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)\""
    fi
fi

# ============================================================================
header "QEMU"
# ============================================================================

if command -v qemu-system-aarch64 &>/dev/null; then
    QEMU_VERSION=$(qemu-system-aarch64 --version | head -1)
    ok "QEMU installed ($QEMU_VERSION)"
else
    fail "QEMU not installed"
    if $FIX_MODE; then
        info "Installing QEMU via Homebrew..."
        brew install qemu
        ok "QEMU installed"
        ERRORS=$((ERRORS - 1))
    else
        info "Install with: brew install qemu"
    fi
fi

# Check EFI firmware
EFI_PATH="/opt/homebrew/share/qemu/edk2-aarch64-code.fd"
ALT_EFI="/usr/local/share/qemu/edk2-aarch64-code.fd"
if [[ -f "$EFI_PATH" ]]; then
    ok "EFI firmware found: $EFI_PATH"
elif [[ -f "$ALT_EFI" ]]; then
    ok "EFI firmware found: $ALT_EFI"
    # Vagrantfile.utm auto-detects both locations now
else
    fail "EFI firmware not found"
    if $FIX_MODE; then
        info "Reinstalling QEMU to ensure firmware files are present..."
        brew reinstall qemu
        if [[ -f "$EFI_PATH" ]] || [[ -f "$ALT_EFI" ]]; then
            ok "EFI firmware now available"
            ERRORS=$((ERRORS - 1))
        else
            fail "EFI firmware still not found after reinstall"
        fi
    else
        info "This should be installed with QEMU. Try: brew reinstall qemu"
    fi
fi

# Check swtpm (TPM 2.0 emulator - optional but recommended)
if command -v swtpm &>/dev/null; then
    ok "swtpm found (TPM 2.0 emulation)"
else
    warn "swtpm not found (optional - Windows 11 TPM requirement will be bypassed)"
    if $FIX_MODE; then
        info "Installing swtpm via Homebrew..."
        brew install swtpm
        if command -v swtpm &>/dev/null; then
            ok "swtpm installed"
            WARNINGS=$((WARNINGS - 1))
        fi
    else
        info "Install with: brew install swtpm"
    fi
fi

# ============================================================================
header "Vagrant"
# ============================================================================

if command -v vagrant &>/dev/null; then
    VAGRANT_VERSION=$(vagrant --version)
    ok "Vagrant installed ($VAGRANT_VERSION)"
else
    fail "Vagrant not installed"
    if $FIX_MODE; then
        info "Installing Vagrant via Homebrew..."
        brew install --cask vagrant
        ok "Vagrant installed"
        ERRORS=$((ERRORS - 1))
    else
        info "Install with: brew install --cask vagrant"
    fi
fi

# Check vagrant-qemu plugin
if command -v vagrant &>/dev/null; then
    if vagrant plugin list 2>/dev/null | grep -q "vagrant-qemu"; then
        PLUGIN_VERSION=$(vagrant plugin list 2>/dev/null | grep "vagrant-qemu" | awk '{print $2}')
        ok "vagrant-qemu plugin installed $PLUGIN_VERSION"
    else
        fail "vagrant-qemu plugin not installed"
        if $FIX_MODE; then
            info "Installing vagrant-qemu plugin..."
            vagrant plugin install vagrant-qemu
            ok "vagrant-qemu plugin installed"
            ERRORS=$((ERRORS - 1))
        else
            info "Install with: vagrant plugin install vagrant-qemu"
        fi
    fi
fi

# ============================================================================
header "Windows 11 ARM64 Vagrant Box"
# ============================================================================

if command -v vagrant &>/dev/null; then
    if vagrant box list 2>/dev/null | grep -q "win11-arm"; then
        BOX_INFO=$(vagrant box list 2>/dev/null | grep "win11-arm")
        ok "win11-arm box found: $BOX_INFO"
    else
        fail "win11-arm Vagrant box not found"
        echo ""
        info "A Windows 11 ARM64 Vagrant box is required."
        echo ""
        echo "  ${BOLD}Recommended: Use the automated box builder:${NC}"
        echo "    ./scripts/build-box-macos.sh"
        echo ""
        echo "  This script will:"
        echo "    1. Guide you to download the ISO from Microsoft"
        echo "       ($WIN11_DOWNLOAD_PAGE)"
        echo "    2. Create an unattended install (Autounattend.xml)"
        echo "    3. Install Windows 11 ARM64 via QEMU automatically"
        echo "    4. Configure WinRM, RDP, and vagrant user"
        echo "    5. Package and import the Vagrant box"
        echo ""
        echo "  Alternative: Import a pre-built .box file:"
        echo "    vagrant box add win11-arm /path/to/windows11-arm.box --provider qemu"
        echo ""

        if $FIX_MODE; then
            echo ""
            info "Searching for Windows 11 ARM64 ISO..."

            # Search common locations for the ISO
            FOUND_ISO=""
            for search_dir in "$HOME/Downloads" "$HOME/Desktop" "$HOME/Documents" "$HOME/.cache/detonation-chamber"; do
                if [[ -d "$search_dir" ]]; then
                    found=$(find "$search_dir" -maxdepth 2 \( \
                        -iname "*Win11*ARM*iso" -o \
                        -iname "*Windows*11*ARM*iso" -o \
                        -iname "*Win11*aarch64*iso" \
                    \) 2>/dev/null | head -1)
                    if [[ -n "$found" ]]; then
                        FOUND_ISO="$found"
                        break
                    fi
                fi
            done

            if [[ -n "$FOUND_ISO" ]]; then
                ok "Found ISO: $FOUND_ISO"
                echo ""
                info "Run the box builder to create the Vagrant box:"
                echo "    ./scripts/build-box-macos.sh --iso \"$FOUND_ISO\""
                echo ""
            else
                warn "No Windows 11 ARM64 ISO found locally."
                echo ""
                echo "  Download from: $WIN11_DOWNLOAD_PAGE"
                echo ""
                echo "  Then run:"
                echo "    ./scripts/build-box-macos.sh --iso ~/Downloads/<iso-filename>.iso"
                echo ""

                # Attempt to open the download page in the browser
                info "Opening Microsoft download page in browser..."
                open "$WIN11_DOWNLOAD_PAGE" 2>/dev/null || true
            fi
        fi
    fi
fi

# ============================================================================
header "System Resources"
# ============================================================================

# Check available disk space
DISK_AVAIL_GB=$(df -g . | awk 'NR==2 {print $4}')
if [[ "$DISK_AVAIL_GB" -ge 80 ]]; then
    ok "Disk space: ${DISK_AVAIL_GB} GB available (80 GB needed)"
elif [[ "$DISK_AVAIL_GB" -ge 40 ]]; then
    warn "Disk space: ${DISK_AVAIL_GB} GB available (80 GB recommended, may be tight)"
else
    fail "Disk space: ${DISK_AVAIL_GB} GB available (80 GB needed for VM disk)"
fi

# Check RAM
TOTAL_RAM_GB=$(( $(sysctl -n hw.memsize) / 1073741824 ))
if [[ "$TOTAL_RAM_GB" -ge 16 ]]; then
    ok "RAM: ${TOTAL_RAM_GB} GB total (8 GB allocated to VM)"
elif [[ "$TOTAL_RAM_GB" -ge 8 ]]; then
    warn "RAM: ${TOTAL_RAM_GB} GB total (8 GB allocated to VM - this leaves little for macOS)"
    info "Consider reducing VM memory in Vagrantfile.utm if you experience issues"
else
    fail "RAM: ${TOTAL_RAM_GB} GB total (minimum 8 GB needed, 16 GB recommended)"
fi
}

# ============================================================================
# Linux host: VirtualBox provider, Windows 11 x64 guest (Vagrantfile)
# ============================================================================

# The headers package dkms needs to build vboxdrv for the kernel that runs
# (Arch: one headers package per kernel flavour).
arch_headers_package() {
    case "$1" in
        *-rt-lts)   echo "linux-rt-lts-headers" ;;
        *-rt)       echo "linux-rt-headers" ;;
        *-lts)      echo "linux-lts-headers" ;;
        *-zen)      echo "linux-zen-headers" ;;
        *-hardened) echo "linux-hardened-headers" ;;
        *)          echo "linux-headers" ;;
    esac
}

# From kernel 6.12 KVM takes VT-x as soon as its module loads, and VirtualBox
# fails with VERR_VMX_IN_VMX_ROOT_MODE. VirtualBox 7.2.2 borrows VT-x through
# the KVM API that kernel 6.16 brought. Succeeds when the pair conflicts.
kvm_blocks_virtualbox() {
    local vbox="${1%%[!0-9.]*}" kernel="${2%%[!0-9.]*}"
    local vmaj vmin vpat kmaj kmin
    IFS=. read -r vmaj vmin vpat <<< "$vbox"
    IFS=. read -r kmaj kmin _ <<< "$kernel"
    local k=$(( ${kmaj:-0} * 1000 + ${kmin:-0} ))
    local v=$(( ${vmaj:-0} * 1000000 + ${vmin:-0} * 1000 + ${vpat:-0} ))
    (( k < 6012 )) && return 1
    (( v >= 7002002 && k >= 6016 )) && return 1
    return 0
}

# Vagrant has a driver per VirtualBox minor (plugins/providers/virtualbox/
# driver/meta.rb) and refuses one it lacks: 7.1 arrived in 2.4.2, 7.2 in 2.4.9.
# 0 = supported, 1 = too old, 2 = a VirtualBox newer than this script knows.
vagrant_drives_virtualbox() {
    local vagrant="${1%%[!0-9.]*}" vbox="${2%%[!0-9.]*}"
    local amaj amin apat vmaj vmin need
    IFS=. read -r amaj amin apat <<< "$vagrant"
    IFS=. read -r vmaj vmin _ <<< "$vbox"
    case "${vmaj:-0}.${vmin:-0}" in
        7.0) need=2004000 ;;
        7.1) need=2004002 ;;
        7.2) need=2004009 ;;
        *)   return 2 ;;
    esac
    (( ${amaj:-0} * 1000000 + ${amin:-0} * 1000 + ${apat:-0} >= need ))
}

secure_boot_on() {
    if command -v mokutil &>/dev/null; then
        [[ "$(mokutil --sb-state 2>/dev/null)" == *"SecureBoot enabled"* ]]
        return
    fi
    local var
    var=$(ls /sys/firmware/efi/efivars/SecureBoot-* 2>/dev/null | head -1) || true
    [[ -n "$var" ]] && [[ "$(od -An -t u1 "$var" 2>/dev/null | awk '{print $NF}')" == "1" ]]
}

linux_prerequisites() {
    local headers vbox_version="" has_pacman=false

    # VirtualBox runs an x64 guest on an x64 host; the ARM64 guest is the UTM path.
    if [[ "$(uname -m)" != "x86_64" ]]; then
        fail "x86_64 required for the VirtualBox path. Detected: $(uname -m)"
        fail "The ARM64 guest runs under UTM on an Apple Silicon Mac (Vagrantfile.utm)"
        exit 1
    fi
    ok "x86_64 detected"

    headers=$(arch_headers_package "$(uname -r)")
    command -v pacman &>/dev/null && has_pacman=true

    # ========================================================================
    header "VirtualBox"
    # ========================================================================

    if command -v VBoxManage &>/dev/null; then
        vbox_version=$(VBoxManage --version 2>/dev/null | tail -1) || true
        if [[ "${vbox_version%%.*}" =~ ^[0-9]+$ ]] && (( ${vbox_version%%.*} >= 7 )); then
            ok "VirtualBox installed ($vbox_version)"
        else
            warn "VirtualBox $vbox_version is older than 7 (EFI and TPM 2.0 for Windows 11 came with 7)"
        fi
    else
        fail "VirtualBox not installed (VBoxManage not found)"
        if $has_pacman; then
            info "Install with: sudo pacman -S --needed virtualbox virtualbox-host-dkms $headers"
        else
            info "Install VirtualBox >= 7 from your distribution or https://www.virtualbox.org/wiki/Linux_Downloads"
        fi
    fi

    # The kernel module: without it no VM starts, whatever VBoxManage says.
    if grep -q '^vboxdrv ' /proc/modules 2>/dev/null; then
        ok "Kernel module vboxdrv loaded"
    else
        fail "Kernel module vboxdrv not loaded"
        if secure_boot_on; then
            info "Secure Boot is on: an unsigned vboxdrv does not load. Sign the module"
            info "(dkms with a MOK key) or turn Secure Boot off in the firmware."
        fi
        if $has_pacman; then
            info "dkms builds it for the running kernel ($(uname -r)), which needs its headers:"
            info "  linux -> linux-headers, linux-lts -> linux-lts-headers,"
            info "  linux-zen -> linux-zen-headers, linux-hardened -> linux-hardened-headers"
            info "  sudo pacman -S --needed virtualbox-host-dkms $headers"
        fi
        info "Then load it: sudo modprobe vboxdrv"
    fi

    # KVM and VirtualBox cannot both hold VT-x on some kernel/VirtualBox pairs.
    if grep -q '^kvm ' /proc/modules 2>/dev/null && [[ -n "$vbox_version" ]] \
            && kvm_blocks_virtualbox "$vbox_version" "$(uname -r)"; then
        fail "KVM is loaded and holds VT-x: VirtualBox $vbox_version on kernel $(uname -r) cannot start a VM"
        info "Use VirtualBox >= 7.2.2 on kernel >= 6.16, or boot with kvm.enable_virt_at_load=0"
    fi

    # vboxusers is for USB passthrough, which the chamber does not use.
    local groups=" $(id -nG 2>/dev/null) "
    if [[ "$groups" == *" vboxusers "* ]]; then
        ok "User $(id -un) is in vboxusers"
    else
        info "User $(id -un) is not in vboxusers - only needed for USB passthrough, which TDC does not use"
    fi

    # `make rdp` (vagrant rdp) runs xfreerdp or rdesktop; Arch's freerdp 3
    # installs only xfreerdp3. Not an error: any RDP client reaches 127.0.0.1:53389.
    if command -v xfreerdp &>/dev/null || command -v rdesktop &>/dev/null; then
        ok "RDP client for 'make rdp' found"
    elif command -v xfreerdp3 &>/dev/null; then
        info "xfreerdp3 found, but 'make rdp' looks for xfreerdp. Either link it:"
        info "  sudo ln -s /usr/bin/xfreerdp3 /usr/local/bin/xfreerdp"
        info "or connect by hand: xfreerdp3 /v:127.0.0.1:53389 /u:vagrant /p:vagrant"
    else
        info "No RDP client for 'make rdp' (it looks for xfreerdp or rdesktop); any client reaches 127.0.0.1:53389"
    fi

    # ========================================================================
    header "Vagrant"
    # ========================================================================

    if command -v vagrant &>/dev/null; then
        local vagrant_version
        vagrant_version=$(vagrant --version 2>/dev/null | awk '{print $2}') || true
        ok "Vagrant installed ($vagrant_version)"
        info "The VirtualBox provider is built into Vagrant: no plugin to install"
        if [[ -n "$vbox_version" ]]; then
            local drives=0
            vagrant_drives_virtualbox "$vagrant_version" "$vbox_version" || drives=$?
            if (( drives == 1 )); then
                fail "Vagrant $vagrant_version has no driver for VirtualBox $vbox_version (7.2 needs Vagrant >= 2.4.9)"
            elif (( drives == 2 )); then
                warn "VirtualBox $vbox_version is newer than this check knows; vagrant up says whether Vagrant drives it"
            fi
        fi
    else
        fail "Vagrant not installed"
        if $has_pacman; then
            info "Vagrant left the Arch repositories; it is in the AUR: https://aur.archlinux.org/packages/vagrant"
            info "Or HashiCorp's package: https://developer.hashicorp.com/vagrant/install"
        else
            info "Install it from https://developer.hashicorp.com/vagrant/install"
        fi
    fi

    # ========================================================================
    header "Windows 11 x64 Vagrant Box"
    # ========================================================================

    # Not an error: `vagrant up` pulls the published box on its first run.
    if command -v vagrant &>/dev/null; then
        local boxes line found=false
        boxes=$(vagrant box list 2>/dev/null) || true
        while IFS= read -r line; do
            [[ "$line" == gusztavvargadr/windows-11\ *virtualbox* ]] && found=true
        done <<< "$boxes"
        if $found; then
            ok "gusztavvargadr/windows-11 (virtualbox) box present"
        else
            info "gusztavvargadr/windows-11 (virtualbox) not downloaded yet - 'make up' pulls it"
        fi
    else
        info "Checked once Vagrant is installed; 'make up' pulls gusztavvargadr/windows-11 itself"
    fi

    # ========================================================================
    header "System Resources"
    # ========================================================================

    local disk_gb ram_gb
    disk_gb=$(df -BG . | awk 'NR==2 {gsub("G", "", $4); print $4}')
    if (( disk_gb >= 30 )); then
        ok "Disk space: ${disk_gb} GB available (30 GB needed)"
    elif (( disk_gb >= 20 )); then
        warn "Disk space: ${disk_gb} GB available (30 GB recommended, may be tight)"
    else
        fail "Disk space: ${disk_gb} GB available (30 GB needed for the VM disk)"
    fi

    ram_gb=$(awk '/^MemTotal:/ {print int(($2 + 524288) / 1048576)}' /proc/meminfo)
    if (( ram_gb >= 16 )); then
        ok "RAM: ${ram_gb} GB total (8 GB allocated to VM)"
    elif (( ram_gb >= 8 )); then
        warn "RAM: ${ram_gb} GB total (8 GB allocated to VM - this leaves little for the host)"
        info "Consider lowering vb.memory in Vagrantfile if you experience issues"
    else
        fail "RAM: ${ram_gb} GB total (minimum 8 GB needed, 16 GB recommended)"
    fi

    if $FIX_MODE; then
        echo ""
        info "--fix runs nothing on Linux: the commands to run are printed above."
    fi
}

# ============================================================================
header "Platform Detection"
# ============================================================================

case "$HOST_OS" in
    Darwin)
        ok "macOS detected"
        # Check Apple Silicon
        ARCH=$(uname -m)
        if [[ "$ARCH" != "arm64" ]]; then
            fail "Apple Silicon (ARM64) required. Detected: $ARCH"
            fail "The UTM/QEMU setup requires an M1/M2/M3/M4 Mac"
            exit 1
        fi
        ok "Apple Silicon ($ARCH) detected"
        REQUIRED_VAGRANTFILE="Vagrantfile.utm"
        PROVIDER="qemu"
        macos_prerequisites
        ;;
    Linux)
        ok "Linux detected"
        REQUIRED_VAGRANTFILE="Vagrantfile"
        PROVIDER="virtualbox"
        linux_prerequisites
        ;;
    *)
        fail "Unsupported host: $HOST_OS. On Windows, use: .\\scripts\\check-prerequisites.ps1"
        exit 1
        ;;
esac

# ============================================================================
header "Project Files"
# ============================================================================

# Check that required directories exist
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

REQUIRED_DIRS=("config" "webui" "rules" "scripts")
for dir in "${REQUIRED_DIRS[@]}"; do
    if [[ -d "$PROJECT_DIR/$dir" ]]; then
        ok "Directory exists: $dir/"
    else
        fail "Missing directory: $dir/"
    fi
done

# Check key files
REQUIRED_FILES=(
    "$REQUIRED_VAGRANTFILE"
    "config/rustinel-config.toml"
    "config/fibratus.yml"
    "webui/app.py"
    "webui/requirements.txt"
)
for file in "${REQUIRED_FILES[@]}"; do
    if [[ -f "$PROJECT_DIR/$file" ]]; then
        ok "File exists: $file"
    else
        fail "Missing file: $file"
    fi
done

# Check rules directory has content
SIGMA_COUNT=$(find "$PROJECT_DIR/rules/sigma" -name "*.yml" 2>/dev/null | wc -l | tr -d ' ')
YARA_COUNT=$(find "$PROJECT_DIR/rules/yara" -name "*.yar" 2>/dev/null | wc -l | tr -d ' ')
if [[ "$SIGMA_COUNT" -gt 0 ]]; then
    ok "Sigma rules: $SIGMA_COUNT files"
else
    warn "No Sigma rules found in rules/sigma/"
fi
if [[ "$YARA_COUNT" -gt 0 ]]; then
    ok "YARA rules: $YARA_COUNT files"
else
    warn "No YARA rules found in rules/yara/"
fi

# ============================================================================
header "Summary"
# ============================================================================

echo ""
if [[ $ERRORS -eq 0 && $WARNINGS -eq 0 ]]; then
    echo -e "${GREEN}${BOLD}All prerequisites met! Ready to run:${NC}"
    echo "  make up"
    echo "  # or: VAGRANT_VAGRANTFILE=$REQUIRED_VAGRANTFILE vagrant up --provider=$PROVIDER"
elif [[ $ERRORS -eq 0 ]]; then
    echo -e "${YELLOW}${BOLD}Prerequisites met with $WARNINGS warning(s).${NC}"
    echo "You can proceed, but review the warnings above."
    echo ""
    echo "  make up"
else
    echo -e "${RED}${BOLD}$ERRORS error(s) and $WARNINGS warning(s) found.${NC}"
    if [[ "$HOST_OS" == "Darwin" ]]; then
        if ! $FIX_MODE; then
            echo ""
            echo "Run with --fix to auto-install missing dependencies:"
            echo "  ./scripts/check-prerequisites.sh --fix"
        fi
        echo ""
        echo "If the only missing item is the Vagrant box, build it with:"
        echo "  ./scripts/build-box-macos.sh --iso /path/to/Win11_ARM64.iso"
    else
        echo ""
        echo "The commands for each missing item are printed above it."
    fi
fi
echo ""

exit $ERRORS
