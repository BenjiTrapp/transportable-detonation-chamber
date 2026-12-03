"""The six posture switches in their two groups, and which stance the box stands in.

Pure logic, importable without Flask and without Windows.

Three switches change what a sample can see (`visible`): test signing, kernel debugging
and a loaded MakeMePPL. Three only allow a workbench box to load what a normal one
refuses (`capable`): Secure Boot off, HVCI off, the vulnerable-driver blocklist off.
They change nothing a sample reads.

The stance is decided in this order (STANCES):

  workbench   a `visible` switch stands on its workbench value
  unread      else a `visible` switch could not be read (None)
  capable     else a `capable` switch stands on its workbench value
  detonation  everything else

A switch nothing could read is None and is never "off". An unread `capable` switch is
listed in `unread` but colours nothing. A key missing from the mapping counts as None.
"""

SWITCHES = {
    "testsigning": {
        "group": "visible", "workbench": True, "label": "Test signing",
        "means": "test signing is on: Windows draws a watermark and a sample can read the code-integrity options",
    },
    "kernel_debug": {
        "group": "visible", "workbench": True, "label": "Kernel debugging",
        "means": "kernel debugging is on: every process can read KdDebuggerEnabled",
    },
    "makemeppl": {
        "group": "visible", "workbench": True, "label": "MakeMePPL",
        "means": "MakeMePPL is loaded: a sample that lists the kernel modules sees a tool driver",
    },
    "secure_boot": {
        "group": "capable", "workbench": False, "label": "Secure Boot",
        "means": "Secure Boot is off: unsigned boot components and test-signed drivers can load",
    },
    "hvci": {
        "group": "capable", "workbench": False, "label": "HVCI",
        "means": "HVCI is off: drivers that memory integrity would refuse can load",
    },
    "blocklist": {
        "group": "capable", "workbench": False, "label": "Vulnerable-driver blocklist",
        "means": "the vulnerable-driver blocklist is off: drivers Microsoft denies can load",
    },
}

STANCES = ("workbench", "unread", "capable", "detonation")


def _on_workbench_value(posture, name):
    value = posture.get(name)
    return value is not None and bool(value) is SWITCHES[name]["workbench"]


def stance(posture):
    """`{"stance", "visible", "capable", "unread"}`: the stance of the box and, in the
    order of SWITCHES, the switches of each group standing on their workbench value and
    the switches nothing could read."""
    visible = [n for n, s in SWITCHES.items()
               if s["group"] == "visible" and _on_workbench_value(posture, n)]
    capable = [n for n, s in SWITCHES.items()
               if s["group"] == "capable" and _on_workbench_value(posture, n)]
    unread = [n for n in SWITCHES if posture.get(n) is None]
    if visible:
        name = "workbench"
    elif any(SWITCHES[n]["group"] == "visible" for n in unread):
        name = "unread"
    elif capable:
        name = "capable"
    else:
        name = "detonation"
    return {"stance": name, "visible": visible, "capable": capable, "unread": unread}


def compact(posture):
    """The form a submission carries: the stance, when it was read and the six values."""
    return stance(posture) | {
        "read_at": posture.get("read_at"),
        "switches": {name: posture.get(name) for name in SWITCHES},
    }


def refusal(posture):
    """The sentence of the 409: every `visible` switch that is on and what it does to a sample."""
    means = "; ".join(SWITCHES[name]["means"] for name in stance(posture)["visible"])
    return (f"This box stands in the workbench posture: {means}. "
            "A sample detonated now sees this and behaves differently. "
            "Send acknowledge_posture to detonate anyway; the result will carry the posture.")
