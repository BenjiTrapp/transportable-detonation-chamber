"""What this box has measured about local kernel debugging, and whether its symbols are usable.

Pure logic: the caller brings the marker's text and the two PDB signatures, this module
decides. Nothing here reads a file, starts a process or asks Windows anything, so every state
below is reachable in a test without a box.

Two rules carry the module:

  * **A verdict is measured, never inferred.** `scripts\\probe-local-kd.ps1` measures on the
    box and writes `probe.json`. No marker means `unprobed` - not "does not work". A marker
    that cannot be read, or one measured against another Windows build, is `unprobed` too: an
    answer about a kernel that is no longer running is not an answer about this one.
  * **A question that cannot be asked is not answered.** `dps nt!Psp...` without
    `ntoskrnl.pdb` prints addresses nobody can attribute, so such a query comes back as
    unavailable with the symbol state as its reason, instead of an answer that looks empty.
"""

import json
import os
import struct

import kd_session

# The four a probe may write, and the fifth this module answers with when there is nothing
# trustworthy to report.
VERDICTS = ("works", "refused", "unavailable", "error", "unprobed")
MEASURED = VERDICTS[:4]

PROBE_SCRIPT = r"scripts\probe-local-kd.ps1"
SYMBOL_TARGET = "make symbols"

# How to run it, not just its name: the box's execution policy refuses a .ps1 called by name
# (measured on the real box - `& C:\tdc\scripts\probe-local-kd.ps1` answers with a
# PSSecurityException), and an instruction that does not work is worse than none.
PROBE_COMMAND = (r"powershell -NoProfile -ExecutionPolicy Bypass -File "
                 r"C:\tdc\scripts\probe-local-kd.ps1 -Force")
_NO_MARKER = (f"nothing has measured local kernel debugging on this box yet: run `{PROBE_COMMAND}` as "
              "administrator. This tab does not guess the answer.")
# What travels out of the marker as evidence, beside the verdict and its reason.
_EVIDENCE = ("at", "build", "arch", "kd", "secure_boot", "debug", "elevated", "command", "output")


def read_marker(text):
    """The marker as the UI may use it: the verdict, its reason, the evidence, `stale_build`.

    Anything unusable comes back `unprobed` with the reason. The one thing this must never do
    is report a measurement nobody made.
    """
    answer = {field: None for field in _EVIDENCE}
    answer.update(verdict="unprobed", reason=_NO_MARKER, stale_build=False)
    if not isinstance(text, str) or not text.strip():
        return answer
    try:
        raw = json.loads(text)
    except ValueError as exc:
        answer["reason"] = f"{PROBE_SCRIPT} left a marker that is not JSON ({exc}); run `{PROBE_COMMAND}` again."
        return answer
    if not isinstance(raw, dict):
        answer["reason"] = f"{PROBE_SCRIPT} left a marker that is not an object; run `{PROBE_COMMAND}` again."
        return answer
    for field in _EVIDENCE:
        if field in raw:
            answer[field] = raw[field]
    verdict = raw.get("verdict")
    if verdict not in MEASURED:
        answer["reason"] = (f"{PROBE_SCRIPT} left a marker whose verdict is {verdict!r}, and that is none of "
                            f"{', '.join(MEASURED)}; run `{PROBE_COMMAND}` again.")
        return answer
    answer["verdict"] = verdict
    reason = raw.get("reason")
    answer["reason"] = reason.strip() if isinstance(reason, str) and reason.strip() else "the marker gives no reason"
    return answer


def marker_build_matches(marker, build):
    """Whether `marker` was measured on `build`. None where either side is unknown.

    A marker from another build is turned into `unprobed` **in place**: a Windows update
    moves the kernel, and the probe's answer belongs to the kernel it ran against.
    """
    measured = _text(marker.get("build")) if isinstance(marker, dict) else None
    running = _text(build)
    if measured is None or running is None:
        return None
    if measured == running:
        return True
    marker["stale_build"] = True
    marker["verdict"] = "unprobed"
    marker["reason"] = (f"local kernel debugging was measured on build {measured}, and this box runs {running}: "
                        f"run `{PROBE_COMMAND}` again.")
    return False


_MISSING = object()          # "the caller named no module", which None does not say

# "RSDS" + GUID (16 bytes) + age (4) + a NUL-terminated PDB name
_RSDS_HEAD = 4 + 16 + 4


def codeview_record(record):
    """`{pdb, guid, age}` out of a PE's CodeView record, or None where it cannot be read.

    **The one reader.** Two callers compare what they read here - the web UI reads the box's
    kernel, `scripts/fetch-symbols.py` reads the kernel a store was built from - and the
    symbol state of a box is `ok` or `stale` by whether the two agree. Two parsers made that
    a coin toss: they disagreed on the key (`name` against `pdb`) and on what a name that is
    not UTF-8 does (one replaced the bytes, the other refused).

    The GUID is spelled as the symbol server spells it: the first three fields little-endian
    and upper case, the last eight bytes as they lie.
    """
    if not isinstance(record, (bytes, bytearray)) or len(record) <= _RSDS_HEAD:
        return None
    record = bytes(record)
    if record[:4] != b"RSDS":
        return None
    data1, data2, data3 = struct.unpack_from("<IHH", record, 4)
    age = struct.unpack_from("<I", record, 20)[0]
    name = record[_RSDS_HEAD:].split(b"\0", 1)[0]
    if not name:
        return None
    try:
        decoded = name.decode("utf-8")
    except UnicodeDecodeError:
        # A PDB name that is not UTF-8 is not a name this can hand to a symbol store path.
        # Replacing the bytes would build a store under a name no kernel ever carried.
        return None
    pdb = os.path.basename(decoded.replace("\\", "/"))
    if not pdb:
        return None
    return {"pdb": pdb, "guid": "%08X%04X%04X%s" % (data1, data2, data3, record[12:20].hex().upper()),
            "age": age}


class PefileMissing(RuntimeError):
    """`pefile` is not installed for the interpreter that is asking.

    A **state of the host**, not an answer about the file: without this, a missing dependency
    came back as None and the caller said "this kernel carries no CodeView record" - a
    statement about the user's kernel, made without reading it. `make symbols` is the only
    route to symbols, and symbols gate four of the seven named kd queries.
    """


def _import_pefile():
    try:
        import pefile
    except ImportError:
        return None
    return pefile


def codeview_of_pe(data, pefile_module=_MISSING):
    """`codeview_record` of the CodeView entry of a PE image, or None where the PE has none.

    Both callers walked the debug directory themselves with the same twenty lines. `pefile` is
    imported on the way in rather than at module import, so this module stays importable on a
    host that has no pefile - the verdicts and the symbol state do not need it. Where it is
    missing, this **raises** `PefileMissing`: a dependency the host does not have is not an
    answer about the file.

    `pefile_module` is the seam: a test brings None for the missing case.
    """
    pefile = _import_pefile() if pefile_module is _MISSING else pefile_module
    if pefile is None:
        raise PefileMissing("pefile is not installed for this interpreter, so the debug directory of the "
                            "file was not read at all")
    try:
        parsed = pefile.PE(data=data, fast_load=True)
    except Exception:
        return None
    try:
        parsed.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"]])
        for entry in getattr(parsed, "DIRECTORY_ENTRY_DEBUG", None) or []:
            if getattr(entry.struct, "Type", None) != 2:        # IMAGE_DEBUG_TYPE_CODEVIEW
                continue
            start, size = entry.struct.PointerToRawData, entry.struct.SizeOfData
            found = codeview_record(bytes(parsed.__data__[start:start + size]))
            if found:
                return found
        return None
    except Exception:
        return None
    finally:
        try:
            parsed.close()
        except Exception:
            pass


def marker_posture_matches(marker, posture):
    """Whether the box still stands as it stood when the probe measured. None where unknown.

    A `works` marker belongs to a posture: turn Secure Boot back on, or boot without the
    kernel debugger, and the measurement is about a box that no longer exists. Left alone, the
    status would say `works` beside a live `kernel_debug: false`, `open` would start kd anyway
    and the user would get a 500 where a named state belonged. So a mismatch demotes the
    marker to `unprobed` **in place**, exactly as a build mismatch does.

    Only a `works` marker is re-judged: a refusal already says what was in the way, and a
    posture that has since changed does not make that refusal a measurement of anything else.
    """
    if not isinstance(marker, dict) or marker.get("verdict") != "works":
        return None
    live = posture if isinstance(posture, dict) else {}
    pairs = (("secure_boot", live.get("secure_boot")), ("debug", live.get("kernel_debug")))
    moved = []
    for field, now in pairs:
        then = marker.get(field)
        if not isinstance(then, bool) or not isinstance(now, bool):
            return None
        if then != now:
            moved.append(field.replace("_", " "))
    if not moved:
        return True
    marker["verdict"] = "unprobed"
    marker["reason"] = (f"the posture of this box moved since the measurement ({', '.join(moved)}): run "
                        f"`{PROBE_COMMAND}` again")
    return False


def symbol_state(expected, found):
    """`{state, expected, found, reason}` for the kernel's PDB.

    `expected` is the signature out of this box's own `ntoskrnl.exe`, `found` the one the
    local store carries; each is `{guid, age[, pdb]}` or None. `missing` is no store at all,
    `stale` a store for another kernel, and `unread` means one of the two could not be read -
    which is not the same as a store that is absent.
    """
    answer = {"state": "unread", "expected": expected, "found": found, "reason": ""}
    want = _signature(expected)
    if want is None:
        answer["reason"] = ("the PDB signature of this box's ntoskrnl.exe could not be read, so nothing can be said "
                            "about the symbol store")
        return answer
    if found is None:
        answer["state"] = "missing"
        answer["reason"] = (f"no symbol store holds {_name(expected)} for this kernel ({_text_of(want)}): run "
                            f"`{SYMBOL_TARGET}` on the host")
        return answer
    have = _signature(found)
    if have is None:
        answer["reason"] = "a symbol store is there, but its own signature could not be read"
        return answer
    if have == want:
        answer["state"] = "ok"
        answer["reason"] = f"the symbol store matches this kernel ({_text_of(want)})"
        return answer
    answer["state"] = "stale"
    answer["reason"] = (f"the symbol store holds {_text_of(have)} and this kernel is {_text_of(want)}: run "
                        f"`{SYMBOL_TARGET}` on the host again")
    return answer


def queries_available(marker, symbols):
    """Per named query of `kd_session.QUERIES`: `{available, reason}`.

    Two gates, in this order: a probe that does not say `works` closes every query, because
    there is no session to ask at all; after that, a query that needs symbols stays closed
    unless the store matches this kernel.
    """
    marker = marker if isinstance(marker, dict) else {}
    symbols = symbols if isinstance(symbols, dict) else {}
    verdict = marker.get("verdict")
    probe_reason = _text(marker.get("reason")) or _NO_MARKER
    symbol_reason = _text(symbols.get("reason")) or (
        f"the state of the symbol store is unknown: run `{SYMBOL_TARGET}` on the host")
    out = {}
    for name, query in kd_session.QUERIES.items():
        # The label travels with the answer: the browser should not have to invent a name for
        # a query by taking the underscores out of its key.
        entry = {"label": query["label"], "argument": query["argument"]}
        if verdict != "works":
            entry.update(available=False, reason=probe_reason)
        elif query["needs_symbols"] and symbols.get("state") != "ok":
            entry.update(available=False, reason=f"this query needs the kernel's symbols: {symbol_reason}")
        else:
            entry.update(available=True, reason=None)
        out[name] = entry
    return out


def _signature(value):
    """`(guid, age)` of a signature dict, or None unless it carries both in a usable shape."""
    if not isinstance(value, dict):
        return None
    guid, age = value.get("guid"), value.get("age")
    if not isinstance(guid, str) or not guid.strip():
        return None
    if not isinstance(age, int) or isinstance(age, bool):
        return None
    return guid.strip().upper(), age


def _name(value):
    name = _text(value.get("pdb")) if isinstance(value, dict) else None
    return name or "the kernel's PDB"


def _text(value):
    return value.strip() if isinstance(value, str) and value.strip() else None


def _text_of(signature):
    guid, age = signature
    return f"{guid}{age}"
