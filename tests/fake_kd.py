#!/usr/bin/env python3
"""A stand-in for ``kd.exe -kl`` in the tests (no box, no kernel, no Windows).

It speaks the shape a local kd session speaks: a banner on start-up, then one command line
per input line and an answer per line. The session finds the end of an answer by its own
``.echo <marker>``, which this script echoes back like kd does.

Environment:
  FAKE_KD_LOG     every line received is appended, one per line, the start-up as
                  ``START <argv as JSON>``
  FAKE_KD_SLOW    "<first token>:<seconds>": sleep that long before answering it
  FAKE_KD_CRASH   "<first token>": die without an answer on it
  FAKE_KD_HUGE    "<first token>:<bytes>": answer with that many bytes, on one line
  FAKE_KD_LINES   "<first token>:<lines>:<bytes per line>": answer with that many lines of
                  that many bytes each. A real answer is many lines, and an over-cap answer
                  read line by line is the case the one-line HUGE never reached
  FAKE_KD_CUT     "<first token>:<lines>": answer that many lines of 1000 bytes and then die,
                  without the marker. The over-cap flush then cannot finish, which is the
                  branch that has to end the session rather than claim it lives
  FAKE_KD_NO_KL   set: refuse ``-kl`` the way a box without kernel debugging refuses it
  FAKE_KD_ENV_LOG  the value of ``_NT_SYMBOL_PATH`` as this process inherited it is written
                   there, so a test can see what the session told the debugger
"""

import json
import os
import sys
import time

BANNER = ("Microsoft (R) Windows Debugger Version 10.0.26100.0\n"
          "Connected to Windows 11 26220 x64 target at (Mon Dec  7 08:00:00.000 2026), ptr64 TRUE\n"
          "Local kernel debugging session\n")

NO_KL = ("Error: local kernel debugging requires the kernel debugger to be enabled for this boot\n"
         "and Secure Boot to be off. Use bcdedit to enable it, then reboot.\n")

ANSWERS = {
    "!drvobj": ("Driver object (ffffe00001234560) is for:\n \\Driver\\WdFilter\n"
                "Dispatch routines:\n"
                "[00] IRP_MJ_CREATE                      fffff80012340000\tWdFilter+0x1000\n"
                "[0e] IRP_MJ_DEVICE_CONTROL              fffff80012341000\tWdFilter+0x2000\n"),
    "!devobj": ("Device object (ffffe00001234abc) is for:\n \\Driver\\WdFilter DriverObject ffffe00001234560\n"
                "SecurityDescriptor ffffb00012340000\n"),
    "!fltkd.filters": ("Filter List: ffffe00001000000 \"Frame 0\"\n"
                       "   FLT_FILTER: ffffe00001111111 \"WdFilter\" \"328010\"\n"
                       "   FLT_FILTER: ffffe00002222222 \"SysmonDrv\" \"385201\"\n"),
    "!object": ("Object: ffffe00001234560  Type: (ffffe00000001234) Driver\n"
                "    Directory Object: ffffb00000001111  Name: WdFilter\n"),
    "!process": "PROCESS ffffe00004440000  Cid: 10f4  Peb: 00007ff7 ParentCid: 0244\n",
    "dps": ("fffff80012350000  fffff80012360000 WdFilter+0x5000\n"
            "fffff80012350008  0000000000000000\n"),
    "dt": "   +0x87a Protection : _PS_PROTECTION\n      Level : 0x31 ''\n",
    "lm": "start             end                 module name\nfffff80012000000 fffff80013000000   nt (pdb symbols)\n",
    "version": ("Windows 11 Kernel Version 26220 MP (4 procs) Free arm64\n"
                "Kernel base = 0xfffff800`12000000\n"),
    ".sympath": "Symbol search path is: srv*\n",
    "dp": "fffff80012350000  0000000000000001\n",
    "dq": "fffff80012350000  0000000000000001\n",
    "dd": "fffff80012350000  00000001\n",
    "db": "fffff80012350000  01 02 03 04\n",
    "du": 'fffff80012350000  "WdFilter"\n',
    "dc": "fffff80012350000  00000001  ....\n",
    "x": "fffff80012340000 nt!PspCreateProcessNotifyRoutine = <no type information>\n",
    "ln": "(fffff80012340000)   nt!PspCreateProcessNotifyRoutine\n",
}


def log(line):
    path = os.environ.get("FAKE_KD_LOG")
    if not path:
        return
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(line.rstrip("\n") + "\n")


def knob(name, token):
    """The value of a `<token>:<value>` knob when it names this token."""
    raw = os.environ.get(name, "")
    if not raw or ":" not in raw:
        return None
    wanted, value = raw.split(":", 1)
    return value if wanted == token else None


def answer(statement):
    token = statement.split()[0] if statement.split() else ""
    if token == ".echo":
        return statement.split(None, 1)[1] + "\n" if len(statement.split(None, 1)) > 1 else "\n"
    slow = knob("FAKE_KD_SLOW", token)
    if slow is not None:
        time.sleep(float(slow))
    if os.environ.get("FAKE_KD_CRASH") == token:
        sys.exit(3)
    huge = knob("FAKE_KD_HUGE", token)
    if huge is not None:
        return "A" * int(huge) + "\n"
    lines = knob("FAKE_KD_LINES", token)
    if lines is not None:
        count, width = (lines.split(":") + ["64"])[:2]
        return "".join("A" * int(width) + "\n" for _ in range(int(count)))
    cut = knob("FAKE_KD_CUT", token)
    if cut is not None:
        sys.stdout.write("".join("A" * 1000 + "\n" for _ in range(int(cut))))
        sys.stdout.flush()
        sys.exit(4)
    if token == "q":
        return ""
    return ANSWERS.get(token, f"Couldn't resolve error at '{statement}'\n")


def main():
    log("START " + json.dumps(sys.argv[1:]))
    env_log = os.environ.get("FAKE_KD_ENV_LOG")
    if env_log:
        with open(env_log, "w", encoding="utf-8") as handle:
            handle.write(str(os.environ.get("_NT_SYMBOL_PATH")))
    if "-kl" not in sys.argv[1:]:
        sys.stdout.write("Error: no debugging target was given\n")
        return 1
    if os.environ.get("FAKE_KD_NO_KL"):
        sys.stdout.write(NO_KL)
        sys.stdout.flush()
        return 1
    sys.stdout.write(BANNER)
    sys.stdout.flush()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        log(line)
        out = []
        for statement in line.split(";"):
            statement = statement.strip()
            if statement:
                out.append(answer(statement))
        sys.stdout.write("".join(out))
        sys.stdout.flush()
        if any(part.strip() == "q" for part in line.split(";")):
            return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
