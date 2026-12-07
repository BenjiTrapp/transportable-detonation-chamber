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

import re

MAX_COMMAND = 2000


class KdRefused(ValueError):
    """A command or an argument that will not be passed to kd, with the reason."""


# Reading only. Every entry is matched against the first token of a statement, verbatim and
# case-blind: there is no prefix match, so `dtx` is not `dt` and `lmf` is not `lm`.
#
#   dt/dps/dp/dq/dd/db/du/dc/x/ln  read memory, symbols and addresses
#   lm                             the loaded modules (locally: the kernel itself)
#   .sympath                       the symbol path, without an argument (reading it)
#   .echo                          writes the frame marker a session reads answers up to
#   version, q                     what is running, and ending the session
#   !drvobj/!devobj/!object        driver, device and object directory
#   !fltkd.filters                 the minifilter stack
#   !process                       processes as the kernel holds them
#
# `!thread` is deliberately absent: it is a stack question, and a local session has no stacks.
ALLOWED = frozenset({
    "dt", "dps", "dp", "dq", "dd", "db", "du", "dc", "x", "ln", "lm",
    ".sympath", ".echo", "version", "q",
    "!drvobj", "!devobj", "!object", "!fltkd.filters", "!process",
})

# The extensions whose commands may appear above. Nothing loads them: `.load` and `.loadby`
# are not on the allowlist, so an extension is either already in the debugger or unavailable.
EXTENSIONS = frozenset({"kdexts", "fltkd"})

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
