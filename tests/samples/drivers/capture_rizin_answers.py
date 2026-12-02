"""Freeze what rizin answers the code pass for the four code_*.sys next to this script:

    .venv/bin/python tests/samples/drivers/capture_rizin_answers.py

Each driver is opened with the real rizin through `rizin_sessions.RizinSessions`
(the same manager the web UI uses, with one session and a temporary projects
directory), the script waits until the session's own analysis (`aaa`) has ended,
and then runs `driver_code.analyze` against it with an `ask` that writes down every
command and its parsed answer. The result is `<name>.answers.json` beside the
driver, `{command: answer}`, and tests/test_driver_code.py replays it, so the tests
run where no rizin is installed.

The answers were made with rizin 0.9.1 (Homebrew, darwin-arm-64), opened through
`RizinSessions` directly: on macOS it needs no Windows job object (`_job_for` returns
None off Windows), so no fallback to a bare `rizin -q0` was needed.

The rizin it runs is $TDC_RIZIN, else /opt/homebrew/bin/rizin, else the first rizin on PATH.
`live(path, commands)` asks a fresh session the given commands; the test that checks the
frozen answers are still what rizin says uses it.
"""

import json
import os
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.join(ROOT, "webui"))

import pefile                                                       # noqa: E402 - after sys.path

import driver_code                                                  # noqa: E402
import driver_inventory                                             # noqa: E402
import rizin_sessions                                               # noqa: E402

NAMES = ("code_x64.sys", "code_x64_gs.sys", "code_arm64.sys", "code_kmdf.sys")
ANALYSIS_WAIT = 120.0


def rizin_exe():
    for candidate in (os.environ.get("TDC_RIZIN"), "/opt/homebrew/bin/rizin", shutil.which("rizin")):
        if candidate and os.path.isfile(candidate):
            return candidate
    return None


def image(data):
    """What `analyze` is told about the image: ImageBase, SizeOfImage and the entry point's VA."""
    pe = pefile.PE(data=data, fast_load=True)
    try:
        base = pe.OPTIONAL_HEADER.ImageBase
        return {"image_base": base, "size_of_image": pe.OPTIONAL_HEADER.SizeOfImage,
                "entry": base + pe.OPTIONAL_HEADER.AddressOfEntryPoint}
    finally:
        pe.close()


def _with_session(path, work):
    """`work(session)` against a session of `path` whose analysis has ended; the manager always shuts down."""
    manager = rizin_sessions.RizinSessions(exe=rizin_exe(), max_sessions=1,
                                           projects_dir=tempfile.mkdtemp(prefix="tdc-driver-rizin-"))
    try:
        described = manager.open(os.path.abspath(path), "capture")
        session = manager.get(described["session"])
        deadline = time.monotonic() + ANALYSIS_WAIT
        while session.analysis["state"] == "running":
            if time.monotonic() > deadline:
                raise TimeoutError(f"rizin's analysis of {path} did not end in {ANALYSIS_WAIT:.0f} s")
            time.sleep(0.1)
        return work(session)
    finally:
        manager.shutdown()


def live(path, commands):
    """`{command: answer}` for `commands`, asked of a fresh rizin session of `path`."""
    return _with_session(path, lambda session: {cmd: session.json(cmd, wait=30.0) for cmd in commands})


def capture(path):
    """`{command: answer}` for every command `driver_code.analyze` asks of `path`, in the order it asked."""
    with open(path, "rb") as fh:
        data = fh.read()
    identity = driver_inventory.identify(data)

    def run(session):
        answers = {}

        def ask(cmd):
            answers[cmd] = session.json(cmd, wait=30.0)
            return answers[cmd]

        driver_code.analyze(ask, arch=identity["arch"], kind=identity["kind"], **image(data))
        return answers

    return _with_session(path, run)


def main():
    if not rizin_exe():
        sys.exit("no rizin: set TDC_RIZIN or put rizin on PATH")
    for name in NAMES:
        answers = capture(os.path.join(HERE, name))
        with open(os.path.join(HERE, name.replace(".sys", ".answers.json")), "w", encoding="utf-8") as fh:
            json.dump(answers, fh, indent=1, sort_keys=False)
            fh.write("\n")
        print(f"{name}: {len(answers)} answers")


if __name__ == "__main__":
    main()
