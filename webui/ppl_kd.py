"""The kd commands of a PPL grant on the arm64 box, and the reading of their answers (pure, no I/O).

A grant writes one byte, the `Protection` of the EPROCESS of a helper TDC started itself, through the
local kernel debugger: `!process` finds the EPROCESS, `dt nt!_EPROCESS Protection` the offset from the
kernel PDB, `db` reads the byte before and after, `eb` writes it. This module only builds those command
lines and reads kd's text answers; running them is the caller's.

`write_command` is the one place an `eb` line is made, and it makes one only for PPL antimalware (0x31)
and for the byte the caller read before the grant, so restoring is the only other write there is.

kd prints 64-bit addresses with a backtick between the halves (`ffffb10c`2a1e8080`); both forms are read.
Every reader answers None for what it cannot read - a missing symbol, an error in any language, an empty
answer or None - and never a guessed value."""

import re

PROTECTION_PPL_AM = 0x31        # PsProtectedSignerAntimalware << 4 | PsProtectedTypeProtectedLight
SYSTEM_PROTECTION = 0x72        # the System process: WinSystem signer, protected - the offset's cross-check
SYSTEM_PID = 4

OFFSET_COMMAND = "dt nt!_EPROCESS Protection"

_MAX_ADDR = 0xFFFFFFFFFFFFFFFF
_ADDR = r"([0-9a-fA-F]{8}`?[0-9a-fA-F]{8})"
_PROCESS = re.compile(r"^\s*(?:l?kd> )?PROCESS\s+" + _ADDR + r"\b", re.MULTILINE)
_CID = re.compile(r"(?<![0-9A-Za-z_])Cid:\s*([0-9a-fA-F]+)\b")
_IMAGE = re.compile(r"^\s*Image:\s*(\S.*?)\s*$", re.MULTILINE)
_OFFSET = re.compile(r"\+0x([0-9a-fA-F]+)\s+Protection\s*:")
# kd starts its answer with its prompt (`lkd> ` in a local session, measured on the arm64 box); one prompt is allowed
_DB_LINE = re.compile(r"^\s*(?:l?kd> )?" + _ADDR + r"\s+(\S\S)(?!\S)", re.MULTILINE)


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _address(addr):
    if not _is_int(addr) or not 0 <= addr <= _MAX_ADDR:
        raise ValueError("not an address: %r" % (addr,))
    return addr


def _byte(value, what):
    if not _is_int(value) or not 0 <= value <= 0xFF:
        raise ValueError("%s is not a byte: %r" % (what, value))
    return value


def process_command(pid):
    """`!process 0n<pid> 0`: the EPROCESS of one PID, decimal so kd cannot read it as hex."""
    if not _is_int(pid) or pid < 0:
        raise ValueError("not a PID: %r" % (pid,))
    return "!process 0n%d 0" % pid


def byte_command(addr):
    """`db 0x<addr> L1`: the one byte at `addr`."""
    return "db 0x%x L1" % _address(addr)


def write_command(addr, value, original):
    """`eb 0x<addr> <value>`, for 0x31 or the `original` byte read before the grant and for nothing else.

    Any other value is a ValueError, so the caller cannot build an `eb` that writes something new."""
    _address(addr)
    _byte(value, "value")
    _byte(original, "original")
    if value != PROTECTION_PPL_AM and value != original:
        raise ValueError("refusing to write 0x%02x: only 0x%02x or the byte read before (0x%02x)"
                         % (value, PROTECTION_PPL_AM, original))
    return "eb 0x%x %02x" % (addr, value)


def _hex_addr(text):
    return int(text.replace("`", ""), 16)


def eprocess_of(output, pid):
    """The EPROCESS address of the `PROCESS` block whose own `Cid:` (hex) is `pid`, or None.

    A block runs from its `PROCESS` line to the next one; a `ParentCid:` is not the block's Cid."""
    if not output or not _is_int(pid):
        return None
    starts = list(_PROCESS.finditer(output))
    for i, match in enumerate(starts):
        end = starts[i + 1].start() if i + 1 < len(starts) else len(output)
        cid = _CID.search(output, match.end(), end)
        if cid and int(cid.group(1), 16) == pid:
            return _hex_addr(match.group(1))
    return None


def image_of(output):
    """The name after the first `Image:`, or None."""
    if not output:
        return None
    match = _IMAGE.search(output)
    return match.group(1) if match else None


def protection_offset(output):
    """The offset of `Protection` in `dt nt!_EPROCESS Protection`, or None unless there is exactly one."""
    if not output:
        return None
    found = _OFFSET.findall(output)
    return int(found[0], 16) if len(found) == 1 else None


def byte_at(output, addr):
    """The first byte of the `db` line that starts at `addr`, or None (`??` is unreadable memory)."""
    if not output or not _is_int(addr):
        return None
    for match in _DB_LINE.finditer(output):
        if _hex_addr(match.group(1)) == addr:
            text = match.group(2)
            try:
                return int(text, 16)
            except ValueError:
                return None
    return None
