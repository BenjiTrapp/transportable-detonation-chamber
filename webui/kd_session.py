"""A local kernel debugger session for TDC: what may be asked, and the questions worth asking.

This module holds the gate. `webui/app.py` holds the routes, `webui/kd_probe.py` decides
whether this box can answer at all.

**Why a positive list.** Microsoft's own page on local kernel debugging says that all memory
input *and output* commands are available - a local session may write to kernel memory - and
warns in the same sentence that writing to the wrong place corrupts kernel structures and
usually stops the machine. A deny list would therefore be a list of every way to crash this
box, and the first one forgotten is a bugcheck. So a command reaches kd only when its first
token is named here, verbatim. Anything else is refused with a sentence, and kd never sees
it.

**What a local session cannot do**, which is the other half of being honest: no execution
(`g`, `p`, `t`), no breakpoints, no registers, no stacks (`k`), no dump and no `.crash`. Those
are not withheld by this list alone - they do not work locally at all. The UI says so instead
of offering them.

The named queries are the questions this tab exists for. Each one carries whether it needs
symbols, because `dps nt!Psp...` without `ntoskrnl.pdb` prints addresses nobody can attribute:
such a query is not asked at all rather than answered with something unreadable.
"""

import ntpath
import os
import re
import subprocess
import threading
import time
import uuid

MAX_COMMAND = 2000

# The debugger this runs. On the box it is the native kd.exe of the OS architecture, which
# `scripts\probe-local-kd.ps1` locates and `install-debuggers.ps1` installs; a test points the
# variable at its own stand-in.
KD_EXE_ENV = "TDC_KD"
# Where the Windows SDK puts the debuggers, one directory per architecture.
KD_EXE_DIR = r"C:\Program Files (x86)\Windows Kits\10\Debuggers"
# What an architecture is called there. install-debuggers.ps1 installs the one of the OS
# architecture, read out of the registry, and this has to name the same directory.
# Every value install-debuggers.ps1 can produce has a name here: it reads the OS architecture
# out of the registry and installs `Debuggers\<arm64|x64|x86>`.
KD_EXE_ARCHES = {"arm64": "arm64", "aarch64": "arm64",
                 "x64": "x64", "amd64": "x64", "x86_64": "x64",
                 "x86": "x86", "i386": "x86", "i686": "x86"}


def default_exe(arch):
    """The `kd.exe` of `arch`, or **None** for an architecture this does not know.

    None rather than a guess: `/api/kd/status` shows this path before any session exists, and
    an invented one is a claim about where a debugger is. It used to be the arm64 path whatever
    the box was, so an x64 box was told to look in `Debuggers\arm64`.
    """
    if not isinstance(arch, str):
        return None
    where = KD_EXE_ARCHES.get(arch.strip().lower())
    # ntpath, not os.path: this is a Windows path and the host may be a Mac
    return ntpath.join(KD_EXE_DIR, where, "kd.exe") if where else None

START_TIMEOUT = 120.0        # the banner of a fresh session
COMMAND_TIMEOUT = 60.0       # one command from the console
QUERY_TIMEOUT = 120.0        # one named query, which may walk a callback array
ANSWER_MAX = 8 << 20         # characters one answer may be, before it is refused by name.
                             # Characters, not bytes: the stream is text=True and the cap is
                             # counted with len(line), so bytes would be a number nobody measured
IDLE_SECONDS = 900.0         # a session nobody used is reaped
GATE_WAIT = 2.0              # how long a second caller waits for the one gate
FLUSH_GRACE = 5.0            # s to read the rest of an over-cap answer away


class KdRefused(ValueError):
    """A command or an argument that will not be passed to kd, with the reason."""


class KdBusy(RuntimeError):
    """Another session is open, or another caller holds the gate."""


class KdNotOpen(RuntimeError):
    """The session this was asked of is not open."""


class KdTimeout(RuntimeError):
    """kd did not answer in time; the session was ended."""


class KdDied(RuntimeError):
    """kd ended, or would not start at all."""


class KdTooLarge(RuntimeError):
    """The answer passed the cap; it was not read into memory, and the session lives."""


# Reading only. Every entry is matched against the first token of a statement, verbatim and
# case-blind: there is no prefix match, so `dtx` is not `dt` and `lmf` is not `lm`.
#
#   dt/dps/dp/dq/dd/db/du/dc/x/ln  read memory, symbols and addresses
#   lm                             the loaded modules (locally: the kernel itself)
#   .sympath                       the symbol path, without an argument (reading it)
#   .echo                          writes the frame marker a session reads answers up to
#   version                        what is running
#   !drvobj/!devobj/!object        driver, device and object directory
#   !fltkd.filters                 the minifilter stack
#   !process                       processes as the kernel holds them
#
# `!thread` is deliberately absent: it is a stack question, and a local session has no stacks.
ALLOWED = frozenset({
    "dt", "dps", "dp", "dq", "dd", "db", "du", "dc", "x", "ln", "lm",
    ".sympath", ".echo", "version",
    "!drvobj", "!devobj", "!object", "!fltkd.filters", "!process",
})

# An extension's command is named **individually** above (`!fltkd.filters`), never by its
# extension: a rule that let every command of a named extension through would widen this gate
# by whatever that extension carries. Nothing loads one either - `.load` and `.loadby` are not
# on the list - so an extension is already in the debugger or unavailable.

# The attack list, published so the documentation shows it and the tests hold it: each entry
# must be refused. One entry per class - write, breakpoint, execute, register, stack, dump,
# escape, smuggle.
REFUSED_EXAMPLES = (
    "ed nt!KdDebuggerEnabled 0",
    "eb 0 1",
    ".write_cmd dt nt!_EPROCESS",
    "bp nt!NtCreateFile",
    "ba r4 0",
    "g",
    "p",
    "t",
    "r",
    "k",
    ".dump /f c:\\x.dmp",
    ".crash",
    ".reboot",
    ".shell -ci whoami",
    "!!dir",
    ".load mydll",
    ".loadby sos clr",
    "!drvobj Null 1; g",
    "lm\ng",
    ".sympath+ c:\\x",
)

# `.sympath` with an argument sets the symbol path; only reading it is allowed. The symbol
# store is the host's business (`make symbols`), not a session's.
_SYMPATH_READ_ONLY = ".sympath"

# The questions. `argument` says what has to be filled in: a driver name, an address, or
# nothing. `needs_symbols` is read by kd_probe.queries_available, which refuses a query
# rather than letting it answer unreadably.
QUERIES = {
    "driver_object": {
        "label": "Driver object and dispatch table",
        "command": "!drvobj {name} 7",
        "needs_symbols": False,
        "argument": "name",
    },
    "device_object": {
        "label": "Device object and its security descriptor",
        "command": "!devobj {address}",
        "needs_symbols": False,
        "argument": "address",
    },
    "minifilters": {
        "label": "Minifilter stack",
        "command": "!fltkd.filters",
        "needs_symbols": False,
        "argument": None,
    },
    "process_callbacks": {
        "label": "Process-creation callbacks",
        "command": "dps nt!PspCreateProcessNotifyRoutine L40",
        "needs_symbols": True,
        "argument": None,
    },
    "thread_callbacks": {
        "label": "Thread-creation callbacks",
        "command": "dps nt!PspCreateThreadNotifyRoutine L40",
        "needs_symbols": True,
        "argument": None,
    },
    "image_callbacks": {
        "label": "Image-load callbacks",
        "command": "dps nt!PspLoadImageNotifyRoutine L40",
        "needs_symbols": True,
        "argument": None,
    },
    "process_protection": {
        "label": "Protection of a process, from the kernel",
        "command": "dt nt!_EPROCESS {address} Protection",
        "needs_symbols": True,
        "argument": "address",
    },
}

_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_ADDRESS_RE = re.compile(r"^0x[0-9A-Fa-f]{1,16}$")
# The four commands of a PPL grant (ppl_kd builds them); `ask_fixed` takes these and nothing else.
_GRANT_SHAPES = (
    re.compile(r"dt nt!_EPROCESS Protection"),
    re.compile(r"!process 0n[0-9]{1,10} 0"),
    re.compile(r"db 0x[0-9a-f]{1,16} L1"),
    # a grant writes 0x31, and its clear the byte it read before - which a grant requires to be 0x00
    re.compile(r"eb 0x[0-9a-f]{1,16} (?:31|00)"),
)
# Everything a terminal or a second statement could be smuggled through.
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


def check_command(text):
    """Raise `KdRefused` unless every statement of `text` is on the read-only allowlist.

    The order matters: the shape of the string is checked before its content, so a command
    with a newline in it is refused as a newline and never half-parsed.
    """
    if not isinstance(text, str):
        raise KdRefused("a command has to be text")
    if not text.strip():
        raise KdRefused("an empty command is not a question")
    if len(text) > MAX_COMMAND:
        raise KdRefused(f"a command may be at most {MAX_COMMAND} characters long")
    if "\n" in text or "\r" in text:
        raise KdRefused("a command is one line: a line break would be a second command")
    if "\x00" in text:
        raise KdRefused("a command may not carry a NUL")
    found = _CONTROL_RE.search(text)
    if found:
        raise KdRefused(f"a command may not carry the control character {hex(ord(found.group(0)))}")
    statements = [part.strip() for part in text.split(";")]
    if not all(statements):
        raise KdRefused("every statement between two semicolons has to be a command")
    for statement in statements:
        _check_one(statement)


def _check_one(statement):
    """One statement: its first token has to be named in `ALLOWED`, verbatim."""
    token = statement.split()[0]
    folded = token.casefold()
    # `q` is refused before the membership test only so that its refusal can say the useful
    # thing: the session ends the debugger itself, and a `q` from the console would end it
    # under an answer somebody is waiting for.
    if folded == "q":
        raise KdRefused("use CLOSE to end the session; `q` here would end the debugger mid-answer")
    if folded not in {entry.casefold() for entry in ALLOWED}:
        raise KdRefused(f"'{token}' is not on the read-only allowlist of this session")
    if folded == _SYMPATH_READ_ONLY and statement.strip().casefold() != _SYMPATH_READ_ONLY:
        raise KdRefused("the symbol path is only read here; it is set by the host's symbol store")


def build_query(name, argument=None):
    """The command of the named query, with `argument` checked and put in.

    The result goes through `check_command` as well: a query is not a second way in.
    """
    if not isinstance(name, str) or name not in QUERIES:
        raise KdRefused(f"{name!r} is not one of the named queries")
    query = QUERIES[name]
    wants = query["argument"]
    if wants is None:
        if argument is not None:
            raise KdRefused(f"the query '{name}' takes no argument")
        command = query["command"]
    else:
        command = query["command"].format(**{wants: _argument(wants, argument, name)})
    check_command(command)
    return command


def _argument(kind, value, name):
    if not isinstance(value, str):
        raise KdRefused(f"the query '{name}' needs a {kind} as text")
    value = value.strip()
    pattern = _NAME_RE if kind == "name" else _ADDRESS_RE
    if not pattern.match(value):
        raise KdRefused(f"{value!r} is not a {kind} this session will pass to kd")
    return value


# --- the session -----------------------------------------------------------------------
#
# One process, one gate, one session. The kernel allows a single local debugger, so there is
# no pool here and no pid in a key: `max_sessions` is 1 by construction.
#
# How an answer is found: kd writes a prompt, and a prompt can also appear inside an answer,
# so the end of an answer is not a prompt. Every line sent ends with `.echo <marker>`, and the
# reader stops at the marker it just sent - the same trick the rizin sessions use with their
# NUL, adapted to a debugger that has no NUL.

_MARKER_PREFIX = "tdc-kd-"


class _Job:
    """On Windows, a job object that kills kd when the web UI goes. Elsewhere, nothing.

    A debugger that outlives the process that started it would hold the one local session the
    kernel allows, and nothing could open another.
    """

    def __init__(self):
        self.handle = None
        if os.name != "nt":
            return
        import ctypes
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        # A HANDLE is pointer-sized: without these, ctypes truncates it to a 32-bit int,
        # which happens to work while handles are small and is silently wrong when they
        # are not.
        kernel32.CreateJobObjectW.restype = ctypes.c_void_p
        kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        kernel32.SetInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int,
                                                     ctypes.c_void_p, ctypes.c_uint32]
        handle = kernel32.CreateJobObjectW(None, None)
        if not handle:
            return
        # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
        class _Basic(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                        ("LimitFlags", ctypes.c_uint32), ("MinimumWorkingSetSize", ctypes.c_size_t),
                        ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", ctypes.c_uint32),
                        ("Affinity", ctypes.c_size_t), ("PriorityClass", ctypes.c_uint32),
                        ("SchedulingClass", ctypes.c_uint32)]

        class _Extended(ctypes.Structure):
            _fields_ = [("BasicLimitInformation", _Basic), ("IoInfo", ctypes.c_byte * 48),
                        ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                        ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]

        limits = _Extended()
        limits.BasicLimitInformation.LimitFlags = 0x2000
        kernel32.SetInformationJobObject(handle, 9, ctypes.byref(limits), ctypes.sizeof(limits))
        self.handle = handle
        self._kernel32 = kernel32

    def take(self, pid):
        if self.handle is None or os.name != "nt":
            return
        process = self._kernel32.OpenProcess(0x0200 | 0x1000, False, pid)   # SET_QUOTA | QUERY_LIMITED
        if process:
            try:
                self._kernel32.AssignProcessToJobObject(self.handle, process)
            finally:
                self._kernel32.CloseHandle(process)


class _Session:
    """One kd process and the lock that serialises it."""

    def __init__(self, sid, exe, process, banner):
        self.sid = sid
        self.exe = exe
        self.process = process
        self.banner = banner
        self.started_at = time.time()
        self.used_at = self.started_at
        self.lock = threading.Lock()


class KdSessions:
    """The one local kd session of this box, opened, asked and closed.

    `exe` is the command, as a list or a string; without it the environment or the native
    path of the Debugging Tools is used. The bounds are arguments so that a test can shrink
    them without changing what they mean.
    """

    max_sessions = 1

    def __init__(self, exe=None, idle_seconds=IDLE_SECONDS, command_timeout=COMMAND_TIMEOUT,
                 query_timeout=QUERY_TIMEOUT, start_timeout=START_TIMEOUT, answer_max=ANSWER_MAX,
                 gate_wait=GATE_WAIT, symbol_path=None):
        self.exe = self._command(exe)
        self.symbol_path = symbol_path if isinstance(symbol_path, str) and symbol_path.strip() else None
        # Set by `close_all`, so a reaper written against this manager can end with it. Without
        # it `close_all` ended the session and left its thread sleeping for ever: measured, five
        # managers each closed left five live `kd-reaper` threads, and seventeen were alive in
        # one suite run's timeout dump. A manager that is closed is finished with.
        self.stopped = threading.Event()
        self.idle_seconds = float(idle_seconds)
        self.command_timeout = float(command_timeout)
        self.query_timeout = float(query_timeout)
        self.start_timeout = float(start_timeout)
        self.answer_max = int(answer_max)
        self.gate_wait = float(gate_wait)
        self._session = None
        self._guard = threading.Lock()
        self._job = _Job()

    @staticmethod
    def _command(exe):
        if isinstance(exe, (list, tuple)) and exe:
            return [str(part) for part in exe]
        if isinstance(exe, str) and exe.strip():
            return [exe]
        named = os.environ.get(KD_EXE_ENV)
        if named:
            return [named]
        # **Nothing is guessed here.** This project has one reader of the system architecture -
        # `binary_graph.host_arch`, out of the registry - and it says why in so many words: the
        # web UI's Python can be an x64 build under emulation on ARM64, where
        # `platform.machine()` answers "AMD64". A second reader in this module named
        # `Debuggers\x64\kd.exe` on the arm64 box, while install-debuggers.ps1 had installed
        # the arm64 one. So the caller brings the path (`default_exe(host_arch())`), and a
        # manager without one names no path and says that when it is asked to open.
        return []

    # --- what is there ---------------------------------------------------------------

    def describe(self):
        """The state, without starting anything: the open session, or None, and the command."""
        with self._guard:
            session = self._session
            return {"session": session.sid if session else None,
                    "exe": " ".join(self.exe),
                    "symbol_path": self.symbol_path,
                    "started_at": session.started_at if session else None,
                    "banner": session.banner if session else None}

    # --- opening and closing ---------------------------------------------------------

    def open(self):
        """Start the one session. `KdBusy` while one is open, `KdDied` when kd will not run."""
        if self.stopped.is_set():
            raise KdDied("this session manager was closed; nothing more is opened through it")
        with self._guard:
            if self._session is not None:
                raise KdBusy("a local kernel debugging session is already open, and the kernel allows only one")
            sid = _MARKER_PREFIX + uuid.uuid4().hex[:12]
            process = self._start()
            try:
                banner = self._banner(process)
            except Exception:
                # A kd that started and then refused holds the one local debugger slot the
                # kernel allows. Without this, every POST that fails leaves another one.
                self._kill(process)
                self._close_streams(process)
                raise
            session = _Session(sid, " ".join(self.exe), process, banner)
            self._session = session
            return {"session": sid, "exe": session.exe, "started_at": session.started_at, "banner": banner}

    def _start(self):
        """kd, for local kernel debugging, told where the symbols are and nowhere else.

        `_NT_SYMBOL_PATH` is set to the local store only - no `srv*` and no
        `msdl.microsoft.com`. The box has no real internet, and a debugger that reached for a
        symbol server would hang on every command instead of saying it has no symbols. Where
        there is no store, the variable is cleared rather than inherited: an inherited one
        from whoever started the web UI is not this box's answer.
        """
        if not self.exe:
            raise KdDied("the architecture of this box was not read, so no debugger path is known: "
                         "set TDC_KD_EXE, or let the web UI name it")
        env = dict(os.environ)
        if self.symbol_path:
            env["_NT_SYMBOL_PATH"] = self.symbol_path
        else:
            env.pop("_NT_SYMBOL_PATH", None)
        try:
            return subprocess.Popen(self.exe + ["-kl"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True, bufsize=1, env=env,
                                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except OSError as exc:
            raise KdDied(f"the kernel debugger could not be started ({self.exe[0]}): {exc}") from exc

    def _banner(self, process):
        """The start-up text, up to a marker this writes itself.

        The end of the banner is not recognised by its wording: a kd that refuses local
        kernel debugging prints a sentence about local kernel debugging too. Instead the
        session asks the debugger to echo a marker and keeps everything before it; a kd that
        ends before the marker never answered, and that is `KdDied` with what it printed.
        """
        self._job.take(process.pid)
        marker = _MARKER_PREFIX + uuid.uuid4().hex[:8]
        lines, deadline = [], time.time() + self.start_timeout
        try:
            process.stdin.write(f".echo {marker}\n")
            process.stdin.flush()
        except (OSError, ValueError):
            pass            # it is already gone; what it printed is read below
        while time.time() < deadline:
            line = self._line_of(process, deadline)
            if line is None:
                text = "".join(lines).strip()
                raise KdDied(text or "the kernel debugger ended without saying why")
            if marker in line:
                return "".join(lines).strip()
            lines.append(line)
        self._kill(process)
        raise KdTimeout(f"the kernel debugger did not announce itself within {self.start_timeout:g} s")

    def close(self, sid):
        """End `sid`. `KdNotOpen` when it is not the open one.

        A command may be running. `_end` writes `q` into the same stdin the answering thread
        writes its commands to, so this waits `gate_wait` for that thread - and where the
        command is slower than that, the process is killed outright instead: nobody is going to
        read that answer, and two threads writing one pipe is how a line gets cut in half.
        The wait is bounded, because the user pressed CLOSE and a query may run for minutes.
        """
        with self._guard:
            session = self._session
            if session is None or sid != session.sid:
                raise KdNotOpen(f"{sid!r} is not an open kernel debugging session")
            self._session = None
        held = session.lock.acquire(timeout=self.gate_wait)
        try:
            if held:
                self._end(session)
            else:
                self._kill(session.process)
                self._close_streams(session.process)
        finally:
            if held:
                session.lock.release()
        return sid

    def close_all(self):
        """End whatever is open and finish this manager. Used at shutdown and by the tests.

        `stopped` is set, so a reaper loop ends at once rather than sleeping out its interval,
        and a later `open` is refused: this is the end of the manager, not a pause.
        """
        self.stopped.set()
        with self._guard:
            session, self._session = self._session, None
        if session is not None:
            self._end(session)

    def reap(self):
        """End a session nobody has used for `idle_seconds`. The ids it ended."""
        with self._guard:
            session = self._session
            if session is None or (time.time() - session.used_at) < self.idle_seconds:
                return []
            self._session = None
        self._end(session)
        return [session.sid]

    # --- asking ----------------------------------------------------------------------

    def command(self, sid, text):
        """One command from the console, after the allowlist. The answer as text."""
        check_command(text)
        return self._ask(sid, text, self.command_timeout)

    def query(self, sid, name, argument=None):
        """One named query: `{name, command, output}`."""
        command = build_query(name, argument)
        return {"name": name, "command": command, "output": self._ask(sid, command, self.query_timeout)}

    def ask_fixed(self, sid, command):
        """One command of a PPL grant, as `ppl_kd` builds them, and nothing else. The answer as text.

        This is the only way a write reaches kd, and it is not the console's: `check_command` keeps
        refusing `eb`. A command passes only in one of the four exact shapes of a grant - the offset
        from the PDB, one process by decimal PID, one byte read, one byte written (0x31, or 0x00 back) - so no other
        address range, no second statement and no other value can come through here."""
        if not isinstance(command, str) or not any(shape.fullmatch(command) for shape in _GRANT_SHAPES):
            raise ValueError(f"{command!r} is not a command of a PPL grant")
        return self._ask(sid, command, self.query_timeout)

    def _ask(self, sid, command, timeout):
        session = self._held(sid)
        if not session.lock.acquire(timeout=self.gate_wait):
            raise KdBusy("the session is answering another command")
        try:
            marker = _MARKER_PREFIX + uuid.uuid4().hex[:8]
            try:
                session.process.stdin.write(f"{command};.echo {marker}\n")
                session.process.stdin.flush()
            except (OSError, ValueError) as exc:
                self._drop(session)
                raise KdDied(f"the kernel debugger did not take the command: {exc}") from exc
            answer = self._read(session, marker, timeout, command)
            session.used_at = time.time()
            return answer
        finally:
            if session.lock.locked():
                session.lock.release()

    def _read(self, session, marker, timeout, command):
        """Everything up to `marker`, bounded by the clock and by the cap.

        `command` travels in only so that a message about a session that is already gone can
        name the question that hung."""
        out, size, deadline = [], 0, time.time() + timeout
        while True:
            if time.time() >= deadline:
                self._drop(session)
                # The command is named: a reader of the message otherwise has to guess which
                # of the panel's questions hung, and the session is gone by then.
                raise KdTimeout(f"the kernel debugger did not answer `{command}` within {timeout:g} s; "
                                "the session was ended")
            line = self._line(session, deadline)
            if line is None:
                self._drop(session)
                raise KdDied("the kernel debugger ended while it was answering")
            if marker in line:
                return "".join(out).strip()
            size += len(line)
            if size > self.answer_max:
                drained = self._flush(session, marker)
                if drained:
                    raise KdTooLarge(f"the answer passed {self.answer_max} characters and was not read; "
                                     "the session is open")
                raise KdTooLarge(f"the answer passed {self.answer_max} characters, and the rest of it could not be "
                                 "read away; the session was ended so that the next answer is not this one's tail")
            out.append(line)

    def _line(self, session, deadline):
        return self._line_of(session.process, deadline)

    @staticmethod
    def _line_of(process, deadline):
        """One line, "" when the deadline is up, None when kd is gone.

        The read runs in a thread so that a debugger that says nothing cannot hold the
        request past its deadline; the thread dies with the process.
        """
        reader = {"line": None}

        def pull():
            try:
                reader["line"] = process.stdout.readline()
            except (OSError, ValueError):
                reader["line"] = None

        thread = threading.Thread(target=pull, daemon=True)
        thread.start()
        thread.join(max(0.0, deadline - time.time()))
        if thread.is_alive():
            return ""
        return reader["line"] or None

    def _flush(self, session, marker):
        """Read the rest of an over-cap answer away, so the next one starts clean.

        It gets a deadline of its own: the caller's is usually spent by the time an answer
        goes over the cap, and a flush that gives up at once would leave the rest of the
        answer in the pipe for the next command to read as its own. True when the pipe is
        clean again and the session may live; False when it was ended.
        """
        # Bounded by a grace, not by another full command timeout: a query's own timeout can be
        # minutes, and `session.lock` is held throughout - every other caller would get KdBusy
        # for that long while this reads an answer nobody asked for.
        deadline = time.time() + min(self.command_timeout, FLUSH_GRACE)
        while time.time() < deadline:
            line = self._line(session, deadline)
            if line is None:
                self._drop(session)
                return False
            if marker in line:
                session.used_at = time.time()
                return True
        self._drop(session)
        return False

    # --- holding and ending ----------------------------------------------------------

    def _held(self, sid):
        with self._guard:
            session = self._session
            if session is None or not isinstance(sid, str) or sid != session.sid:
                raise KdNotOpen(f"{sid!r} is not an open kernel debugging session")
            return session

    def _drop(self, session):
        with self._guard:
            if self._session is session:
                self._session = None
        self._end(session)

    def _end(self, session):
        process = session.process
        if process.poll() is None:
            try:
                process.stdin.write("q\n")
                process.stdin.flush()
                process.wait(timeout=5)
            except (OSError, ValueError, subprocess.TimeoutExpired):
                self._kill(process)
        self._close_streams(process)

    @staticmethod
    def _close_streams(process):
        for stream in (process.stdin, process.stdout):
            try:
                if stream:
                    stream.close()
            except OSError:
                pass

    @staticmethod
    def _kill(process):
        try:
            process.kill()
            process.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            pass
