#!/usr/bin/env python3
"""What `make workbench-prep` does on a UTM host: read the VM's bundle, say what stands in the way, print the steps.

The workbench posture (set-workbench-mode.ps1 -On in the guest) refuses while Secure Boot is on. Under UTM's QEMU
backend a VM with a TPM 2.0 device boots the Secure Boot firmware (edk2-aarch64-secure-code.fd), per UTM's behaviour
(not measured by this script), and the switch lives in UTM's editor, not in anything this script may write. So the script only reads: it opens config.plist of the bundle with
plistlib, reports Backend, UEFIBoot, TPMDevice and Architecture, and prints the steps to take by hand. It never writes
the bundle and never starts, stops or edits the VM.

A switch the script could not read is not "off": a bundle without a TPMDevice setting gets the steps, and says so.

Exit codes: 0 nothing to do (TPM off), 2 a step by hand is needed, 1 no bundle, or one that could not be read.

Usage:
  python3 scripts/workbench-prep-utm.py [--vm-name NAME] [--bundle PATH]

  --vm-name NAME   the VM's name in UTM (default: Transportable Detonation Chamber)
  --bundle PATH    a .utm bundle or its config.plist, instead of the one under UTM's documents folder
"""

import argparse
import os
import plistlib
import sys

DEFAULT_VM = "Transportable Detonation Chamber"
DOCUMENTS = os.path.join("~", "Library", "Containers", "com.utmapp.UTM", "Data", "Documents")
SNAPSHOT = "tdc-before-workbench"


def bundle_plist(bundle=None, vm_name=DEFAULT_VM):
    """The path of the config.plist to read: the given bundle or plist, or the VM's bundle under UTM's documents."""
    if bundle:
        path = os.path.expanduser(bundle)
        return os.path.join(path, "config.plist") if os.path.isdir(path) else path
    return os.path.join(os.path.expanduser(DOCUMENTS), vm_name + ".utm", "config.plist")


def _dict(value):
    return value if isinstance(value, dict) else {}


def _qcow2_images(config):
    """The ImageName of every drive that ends in .qcow2, wherever the drive entries sit under 'Drive'."""
    found = []

    def walk(node):
        if isinstance(node, dict):
            name = node.get("ImageName")
            if isinstance(name, str) and name.lower().endswith(".qcow2"):
                found.append(name)
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(config.get("Drive"))
    return found


def read_facts(plist_path):
    """The four settings and the qcow2 paths of the bundle. A setting that is missing or not a boolean is None."""
    with open(plist_path, "rb") as f:
        config = plistlib.load(f)
    if not isinstance(config, dict):
        raise ValueError("config.plist is not a dictionary")
    qemu = _dict(config.get("QEMU"))
    system = _dict(config.get("System"))
    data = os.path.join(os.path.dirname(os.path.abspath(plist_path)), "Data")

    def flag(value):
        return value if isinstance(value, bool) else None

    return {
        "backend": config.get("Backend"),
        "uefi": flag(qemu.get("UEFIBoot")),
        "tpm": flag(qemu.get("TPMDevice")),
        "arch": system.get("Architecture"),
        "disks": [os.path.join(data, name) for name in _qcow2_images(config)],
    }


def _shown(value):
    return "not set" if value is None else str(value)


def report(plist_path, facts):
    """The finding and, where a step by hand is needed, the steps; returns the exit code."""
    lines = [
        "Bundle:        %s" % os.path.dirname(os.path.abspath(plist_path)),
        "Backend:       %s" % _shown(facts["backend"]),
        "Architecture:  %s" % _shown(facts["arch"]),
        "UEFI boot:     %s" % _shown(facts["uefi"]),
        "TPM 2.0 device: %s" % _shown(facts["tpm"]),
        "",
    ]
    if facts["tpm"] is False:
        lines.append("This VM does not use the TPM, so UTM boots it without the Secure Boot firmware "
                     "(per UTM's behaviour; not measured here); run set-workbench-mode.ps1 -On in the guest.")
        print("\n".join(lines))
        return 0
    if facts["tpm"] is None:
        lines.append("The TPM setting (QEMU/TPMDevice) is not set or is not a yes/no value in config.plist, so the TPM "
                     "is not assumed to be off. The steps are the same:")
    else:
        firmware = ""
        if facts["arch"] == "aarch64" and facts["uefi"] is True:
            firmware = " (edk2-aarch64-secure-code.fd)"
        lines.append("This VM has a TPM 2.0 device, so UTM boots it with a Secure Boot firmware%s "
                     "(per UTM's behaviour; not measured here), and set-workbench-mode.ps1 -On will refuse. By hand:"
                     % firmware)
    lines.append("")
    disks = facts["disks"] or ["<the VM's .qcow2 disk: none is listed in config.plist>"]
    lines += [
        "  1. While the guest still runs, check manage-bde -status C: in it, because if BitLocker is on,",
        "     switching the TPM off can require a BitLocker recovery.",
        "  2. Take a snapshot: shut the VM down, then",
    ]
    for disk in disks:
        lines.append('       qemu-img snapshot -c %s "%s"' % (SNAPSHOT, disk))
    lines += [
        '  3. In UTM, with the VM still shut down: Edit -> QEMU -> turn "TPM 2.0 Device" off.',
        "  4. Start the VM, then in the guest run C:\\tdc\\scripts\\set-workbench-mode.ps1 -Status. It must report",
        "     Secure Boot off; if it does not, the TPM was not the reason, and -On still refuses.",
        "  5. Run set-workbench-mode.ps1 -On, then restart the guest.",
    ]
    print("\n".join(lines))
    return 2


def main(argv=None):
    parser = argparse.ArgumentParser(description="Read a UTM bundle and say what to do by hand before the workbench posture.")
    parser.add_argument("--vm-name", default=DEFAULT_VM, help="the VM's name in UTM (default: %(default)s)")
    parser.add_argument("--bundle", help="a .utm bundle or its config.plist, instead of the one under UTM's documents")
    args = parser.parse_args(argv)

    path = bundle_plist(args.bundle, args.vm_name)
    if not os.path.isfile(path):
        print("No UTM bundle found: looked for %s" % path, file=sys.stderr)
        return 1
    try:
        facts = read_facts(path)
    except Exception as exc:
        print("Could not read %s: %s" % (path, exc), file=sys.stderr)
        return 1
    return report(path, facts)


if __name__ == "__main__":
    sys.exit(main())
