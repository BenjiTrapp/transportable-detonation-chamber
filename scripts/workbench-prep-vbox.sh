#!/usr/bin/env bash
# What `make workbench-prep` does on a VirtualBox host: the counterpart of make.ps1's
# Hyper-V case. The workbench posture (set-workbench-mode.ps1 -On in the guest) refuses
# while Secure Boot is on, so the VM is shut down, Secure Boot is turned off in its UEFI
# variable store, and the VM is started again if it was running.
#
# `VBoxManage modifynvram <vm> secureboot --disable` exists from VirtualBox 7.1.0 on
# (VBoxManageModifyNvram.cpp, absent in v7.0.0-v7.0.26). On 7.0 the script writes nothing
# and prints the step by hand. A VM with BIOS firmware has no Secure Boot: nothing to do.
#
# The guest is shut down over ACPI and given TDC_VBOX_STOP_TIMEOUT seconds (default 300);
# it is never powered off hard. The in-guest step is not run from here.
#
# Exit codes: 0 done or nothing to do, 2 a step by hand is needed, 1 no such VM, a shutdown
# that did not finish, or a switch VBoxManage refused.
#
# Usage: bash scripts/workbench-prep-vbox.sh [--vm-name NAME]   (default: DetonationChamber)

set -uo pipefail

VM="DetonationChamber"
STOP_TIMEOUT="${TDC_VBOX_STOP_TIMEOUT:-300}"
POLL="${TDC_VBOX_POLL:-2}"
GUEST_STEP='  In the guest: C:\tdc\scripts\set-workbench-mode.ps1 -On   (then reboot the guest)'

while [ $# -gt 0 ]; do
    case "$1" in
        --vm-name) VM="${2:?--vm-name needs a name}"; shift 2 ;;
        *) echo "[workbench-prep] unknown argument: $1" >&2; exit 1 ;;
    esac
done

say() { echo "[workbench-prep] $*"; }

vm_value() {  # the value of KEY in showvminfo --machinereadable, without its quotes
    VBoxManage showvminfo "$VM" --machinereadable 2>/dev/null \
        | sed -n "s/^$1=\"\{0,1\}\([^\"]*\)\"\{0,1\}\$/\1/p" | head -n 1
}

if ! command -v VBoxManage >/dev/null 2>&1; then
    say "VBoxManage is not on PATH - is VirtualBox installed?"
    exit 1
fi

say "Acting on the VirtualBox VM $VM (VBOX_VM=<name> names another)."
if ! VBoxManage showvminfo "$VM" --machinereadable >/dev/null 2>&1; then
    say "VirtualBox knows no VM named $VM (VBoxManage list vms names them)."
    exit 1
fi

firmware="$(vm_value firmware)"
if [ "$firmware" = "BIOS" ]; then
    say "$VM boots BIOS firmware, which has no Secure Boot - nothing to switch on the host."
    echo "$GUEST_STEP"
    exit 0
fi

version="$(VBoxManage --version 2>/dev/null)"
major="${version%%.*}"
rest="${version#*.}"
minor="${rest%%.*}"
if ! [[ "$major" =~ ^[0-9]+$ && "$minor" =~ ^[0-9]+$ ]] || [ "$major" -lt 7 ] || { [ "$major" -eq 7 ] && [ "$minor" -lt 1 ]; }; then
    say "VirtualBox ${version:-of unknown version} has no 'modifynvram ... secureboot' (from 7.1 on); nothing was changed."
    echo "  By hand: shut $VM down, then Settings > System > Motherboard > untick 'Enable Secure Boot', start it."
    echo "$GUEST_STEP"
    exit 2
fi

state="$(vm_value VMState)"
was_running=0
if [ "$state" != "poweroff" ] && [ "$state" != "aborted" ] && [ "$state" != "saved" ]; then
    was_running=1
    say "Shutting $VM down over ACPI (up to ${STOP_TIMEOUT}s; it is never powered off hard)."
    VBoxManage controlvm "$VM" acpipowerbutton >/dev/null
    waited=0
    while [ "$(vm_value VMState)" != "poweroff" ]; do
        if [ "$waited" -ge "$STOP_TIMEOUT" ]; then
            say "$VM did not shut down within ${STOP_TIMEOUT}s; Secure Boot was not touched. Shut the guest down and run this again."
            exit 1
        fi
        sleep "$POLL"
        waited=$((waited + POLL))
    done
elif [ "$state" = "saved" ]; then
    say "$VM is in a saved state; its firmware is not changed under a saved state. Start it and shut it down, then run this again."
    exit 1
fi

rc=0
if VBoxManage modifynvram "$VM" secureboot --disable; then
    say "Secure Boot is off in the UEFI variable store of $VM."
else
    say "VBoxManage refused to turn Secure Boot off in $VM (above). Nothing else was changed."
    rc=1
fi

if [ "$was_running" -eq 1 ]; then
    VBoxManage startvm "$VM" --type headless >/dev/null || { say "$VM did not start again: VBoxManage startvm $VM"; rc=1; }
else
    say "$VM was off and stays off."
fi
[ "$rc" -eq 0 ] && echo "$GUEST_STEP"
exit "$rc"
