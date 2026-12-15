"""The EDR HUNTING agent: a product as a set of parts, found by name, checked by signature.

An EDR is not a file but a bundle - a protected user-mode process, its driver, its
minifilter, its services. `edr_system` reads what the box has (processes, services,
minifilters), DRIVERS holds the driver records, and this module is what joins them into
the dossier the tab shows: the definition of an agent goes in, its parts come out, each
with the sentence that says which rule found it. Nothing here opens a file, reads the
registry or calls Windows, so it runs on a machine with neither Flask nor Windows; the
snapshot, the records and the signer answers arrive as values.

Why the signature checks and does not collect - measured on the box with
`Get-AuthenticodeSignature`: Microsoft signs nearly every file Windows ships
(`MsMpEng.exe` is "Microsoft Windows Publisher", `WdFilter.sys` "Microsoft Windows"), so
"signed by Microsoft" as a rule for finding parts would draw all of Windows into
Defender. And a third party's driver carries Microsoft's attestation signature
("Microsoft Windows Hardware Compatibility Publisher"), which names the signing
programme and not the vendor. So parts are found by the names the definition lists, and
the signature then confirms a part or contradicts it: a file under the right name with
somebody else's signature is a finding in its own right.

What the parts have to get right:

  * `expected` and `unread` are two different sentences. `expected` says the definition
    names a part and the source that would show it was read and does not have it - a
    finding. `unread` says the source could not be read, or that it left entries out
    (`skipped`), and carries its reason. A part whose source failed or left entries out is
    never `expected`; a part that was found is unaffected.
  * A signature nobody checked is `unread`, never `match`. A verdict names what it rests
    on: the subject it compared and the signer of the definition it was held against.
  * Every instance and every record is its own part: two running `MsMpEng.exe` are two
    parts, and two driver records at different paths are two parts. Only a service and a
    record that point at the same path are one part, with both bases named.
  * Every part carries its basis, the sentence of the rule that found it.
"""

import re
import unicodedata

DEFENDER = {
    "id": "defender", "name": "Microsoft Defender", "builtin": True,
    "processes": ["MsMpEng.exe", "NisSrv.exe", "MpDefenderCoreService.exe"],
    "drivers": ["WdFilter.sys", "WdNisDrv.sys", "WdBoot.sys"],
    "services": ["WinDefend", "WdNisSvc", "MDCoreSvc", "WdFilter", "WdNisDrv", "WdBoot"],
    "minifilters": ["WdFilter"],
    "paths": [],
    "signers": ["Microsoft Corporation"],
    "modules": ["mpclient.dll", "mpoav.dll"],
}

LIST_FIELDS = ("processes", "drivers", "services", "minifilters", "paths", "signers", "modules")
MAX_ITEMS = 32
MAX_AGENTS = 32
# Characters in one entry. MAX_ITEMS caps how many a field holds; without this nothing
# capped one of them, and a definition is user-written JSON that is stored and then
# rendered into a page. 512 is well past the 260 of MAX_PATH, so no real path is refused:
# a guard that turned away a legitimate path would be a bug and not a guard.
MAX_ENTRY = 512
RESERVED = frozenset({"defender"})

# lines of the agent that find parts; signers and modules only judge them
_FINDING_FIELDS = ("processes", "drivers", "services", "minifilters", "paths")
_NAME_FIELDS = ("processes", "drivers", "services", "minifilters", "modules")

VERDICT_ORDER = ("mismatch", "invalid", "unsigned", "unread", "attested", "match", "n/a")

_ID_RE = re.compile(r"[a-z0-9-]{1,40}")
# A `%NAME%` nothing expanded. **The one rule**: app.py asks this, rather than keeping a second
# copy of the pattern one file away from the fix that named exactly that defect (KV-3).
_UNEXPANDED_RE = re.compile(r"%[^%\\/]+%")


def unexpanded_variable(value):
    """Whether `value` carries a `%NAME%` nothing here expanded."""
    return bool(_UNEXPANDED_RE.search(value)) if isinstance(value, str) else False
_DRIVE_PATH_RE = re.compile(r"^[A-Za-z]:\\")
# a signature status that says nothing was checked: Get-AuthenticodeSignature never got to an answer
_UNCHECKED_STATUSES = frozenset({"unknownerror", "unknown"})
_ATTESTATION_CN = "microsoft windows hardware compatibility publisher"
_HOOK_CAP = 200

_PROTECTION_TYPES = {0: "none", 1: "light", 2: "full"}
_PROTECTION_SIGNERS = {0: "none", 1: "authenticode", 2: "codegen", 3: "antimalware", 4: "lsa",
                       5: "windows", 6: "wintcb", 7: "winsystem", 8: "app"}
_PROTECTION_SIGNER_WORDS = {"none": "None", "authenticode": "Authenticode", "codegen": "CodeGen",
                            "antimalware": "Antimalware", "lsa": "Lsa", "windows": "Windows",
                            "wintcb": "WinTcb", "winsystem": "WinSystem", "app": "App"}


class DefinitionError(ValueError):
    """A definition the tab may not save; `str(exc)` is the reason the user reads."""


def _has_control(text):
    return any(unicodedata.category(c) == "Cc" for c in text)


def _module_pattern(pattern):
    """A `modules` entry as a regex: `*` is the one wildcard, every other character is itself."""
    return re.compile(".*".join(re.escape(piece) for piece in pattern.split("*")), re.I | re.S)


def _basename(path):
    return path.replace("/", "\\").rsplit("\\", 1)[-1]


def agent_id(name):
    """The slug of a name: lower case, runs of anything but a-z and 0-9 become one `-`,
    no `-` at either end, at most 40 characters. A name with nothing left is refused."""
    if not isinstance(name, str):
        raise DefinitionError("the name of an agent is text")
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:40].strip("-")
    if not slug:
        raise DefinitionError("the name has no letter or digit to build an id from")
    return slug


def _clean_list(field, value):
    if value is None:
        return []
    if not isinstance(value, list):
        raise DefinitionError(f"{field} is a list of text entries")
    seen, out = set(), []
    for item in value:
        if not isinstance(item, str):
            raise DefinitionError(f"{field} holds an entry that is not text")
        item = item.strip()
        if not item:
            continue
        if _has_control(item):
            raise DefinitionError(f"{field} holds an entry with a control character")
        if len(item) > MAX_ENTRY:
            raise DefinitionError(f"{field} holds an entry of {len(item)} characters; the most is {MAX_ENTRY}")
        key = item.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    if len(out) > MAX_ITEMS:
        raise DefinitionError(f"{field} holds {len(out)} entries; the most is {MAX_ITEMS}")
    for item in out:
        if field in _NAME_FIELDS:
            if "\\" in item or "/" in item or ".." in item:
                raise DefinitionError(f"{field}: `{item}` is not a base name (no path separator, no `..`)")
            if "*" in item and field != "modules":
                raise DefinitionError(f"{field}: `{item}` holds `*`, which only modules may")
        elif field == "paths":
            if item.startswith("\\\\") or not _DRIVE_PATH_RE.match(item):
                raise DefinitionError(f"paths: `{item}` is not an absolute drive path such as C:\\dir\\file.exe")
            if ".." in re.split(r"[\\/]", item):
                raise DefinitionError(f"paths: `{item}` has a `..` part")
    return out


def validate(body):
    """One normalised definition with `builtin` False, or a `DefinitionError` that says
    why not. Whether the id is reserved is the route's to decide, not this function's."""
    if not isinstance(body, dict):
        raise DefinitionError("the definition is an object")
    name = body.get("name")
    if not isinstance(name, str) or not name.strip():
        raise DefinitionError("an agent needs a name")
    name = name.strip()
    if len(name) > 80:
        raise DefinitionError("the name is longer than 80 characters")
    if _has_control(name):
        raise DefinitionError("the name holds a control character")
    given = body.get("id")
    if given in (None, ""):
        ident = agent_id(name)
    elif isinstance(given, str) and _ID_RE.fullmatch(given):
        ident = given
    else:
        raise DefinitionError("the id is 1 to 40 characters of a-z, 0-9 and -")
    out = {"id": ident, "name": name, "builtin": False}
    for field in LIST_FIELDS:
        out[field] = _clean_list(field, body.get(field))
    if not any(out[field] for field in _FINDING_FIELDS):
        raise DefinitionError("the definition names nothing to look for: give at least one process, "
                              "driver, service, minifilter or path")
    return out


def decode_protection(raw):
    """The `PS_PROTECTION` byte of a process in words: the type in bits 0-2 (none, light,
    full), the signer in bits 4-7. `None` is a process that could not be opened, and says
    "not read" - never "none", which is a process that was read and is not protected."""
    if raw is None:
        return {"raw": None, "type": None, "signer": None, "word": "not read"}
    raw = int(raw) & 0xFF
    kind = _PROTECTION_TYPES.get(raw & 0x7)
    signer_bits = raw >> 4
    signer = _PROTECTION_SIGNERS.get(signer_bits, f"signer {signer_bits}")
    if raw == 0:
        word = "none"
    elif kind == "light":
        word = "PPL " + _PROTECTION_SIGNER_WORDS.get(signer, signer)
    elif kind == "full":
        word = "PP " + _PROTECTION_SIGNER_WORDS.get(signer, signer)
    elif kind == "none":
        word = "none"
    else:
        word = f"unknown type {raw & 0x7}"
    return {"raw": f"0x{raw:02x}", "type": kind, "signer": signer, "word": word}


def _subject_names(subject):
    """The `O=` and `CN=` values of a subject string, quoted values with commas included."""
    names = []
    for attr, quoted, plain in re.findall(r'(?:^|,)\s*(O|CN)\s*=\s*(?:"((?:[^"]|"")*)"|([^,]*))', subject or "", re.I):
        value = (quoted.replace('""', '"') if quoted else plain).strip()
        if value:
            names.append((attr.upper(), value))
    return names


def _verdict(verdict, subject=None, matched=None, detail=None):
    return {"verdict": verdict, "subject": subject, "matched": matched, "detail": detail}


def _file_path(value):
    """`value` where it is an absolute path - a drive path, or a `\\\\` one (a share or a device, which
    the caller refuses to open but which is a path that was read) - else None. A bare image name
    (`MsMpEng.exe`, what Toolhelp lists when the process could not be opened) or an ImagePath left with an
    unset `%VAR%` names no file this box can find: it is a name and not a path."""
    if isinstance(value, str) and (_DRIVE_PATH_RE.match(value) or value.startswith("\\\\")):
        return value
    return None


def path_reason(value):
    """Why `_file_path` would not take `value`, or None where it takes it or there was nothing.

    Without this, every rejected value became the one sentence "no file path was read for this
    part" - and for a `%VAR%` an ImagePath still carries, or a `\\Device\\HarddiskVolume3\\...`
    path, that sentence is false: a path **was** read, and what it needs is a drive letter map
    or an environment nothing here has. A reader who is told nothing was read goes looking for
    a source that failed, and there is none.
    """
    if not isinstance(value, str) or not value.strip():
        return None
    if _file_path(value):
        return None
    said = f"the path this names is `{value}`"
    if unexpanded_variable(value):
        return f"{said}, which still holds a variable nothing here expands: the file was never looked for"
    low = value.lower()
    if low.startswith("\\device\\"):
        return (f"{said}, a device path that needs the drive letter map to become a file name: nothing "
                "here guesses it")
    if low.startswith("\\??\\"):
        return (f"{said}, an NT object path: the driver records resolve it into a file name, and this "
                "part was not resolved through them")
    if low.startswith("\\systemroot\\") or low.startswith("%systemroot%\\"):
        return (f"{said}, a path relative to the system root: it names a file this box has, and nothing "
                "here resolved it")
    if "/" in value and "\\" not in value:
        return (f"{said}, which Windows opens but this names with forward slashes: nothing here rewrote "
                "them, so no file was looked for")
    if "\\" in value or "/" in value:
        return (f"{said}, a path relative to the system root or to something else nothing here knows: it "
                "was not resolved, so no file was looked for")
    return f"this names `{value}`, which is a name and not a path: no file was looked for"


def signature_verdict(answer, signers, reason):
    """What a signature says about a part, against the signers the definition names.

    `answer` is an entry of `app._driver_signatures` (`signer`, `publisher` = the whole
    subject, `status`), or None when nobody checked, with `reason` saying why. The order:
    a definition without signers has nothing to hold the file against (`unread`); no
    answer is `unread`; `NotSigned` is `unsigned`; `UnknownError` and `unknown` (or no status) mean
    the check never reached an answer, which is `unread` with the status named; any other
    status but `Valid` is `invalid` with the status named. A valid signature that names no
    subject has nothing to compare and is `unread`. Otherwise it is `match` when `O=` or
    `CN=` of the subject is a listed signer (the matched one is named), `attested` when it
    is Microsoft's hardware-compatibility attestation and the agent names no Microsoft
    signer, and `mismatch` - a finding - when somebody else signed it."""
    if not signers:
        return _verdict("unread", detail="the definition names no signer")
    if not answer:
        return _verdict("unread", detail=reason or "the signature was not checked")
    subject = answer.get("publisher") or answer.get("signer")
    status = answer.get("status")
    if status == "NotSigned":
        return _verdict("unsigned", subject, detail="the file carries no signature")
    if not status or str(status).lower() in _UNCHECKED_STATUSES:
        return _verdict("unread", subject, detail=f"the signature was not read: status {status or 'no status'}")
    if status != "Valid":
        return _verdict("invalid", subject, detail=f"the signature is not valid: {status}")
    if not subject:
        return _verdict("unread", detail="the signature is valid and was read, but it names no subject to hold "
                                         "against the signers")
    names = _subject_names(answer.get("publisher"))
    if answer.get("signer"):
        names.append(("CN", answer["signer"]))
    by_lower = {value.lower() for _, value in names}
    for signer in signers:
        if signer.lower() in by_lower:
            return _verdict("match", subject, signer)
    cns = {value.lower() for attr, value in names if attr == "CN"}
    if _ATTESTATION_CN in cns and not any("microsoft" in s.lower() for s in signers):
        return _verdict("attested", subject, detail="Microsoft's attestation signature: it says the driver "
                                                    "passed Microsoft's signing, not who made it")
    return _verdict("mismatch", subject, detail=f"a file under this name signed by {subject}")


def _part(kind, name, state, basis, **fields):
    part = {"kind": kind, "name": name, "state": state, "basis": basis, "path": None, "pid": None,
            "started": None, "protection": None, "sha256": None, "service_state": None, "altitude": None,
            "frame": None, "instances": None, "unread_reason": None, "state_reason": None,
            # why `path` is None although the source named something: see `path_reason`
            "path_reason": None}
    part.update(fields)
    return part


def _source(snapshot, key):
    source = (snapshot or {}).get(key) or {}
    return source.get("rows") or [], source.get("error")


def left_out(snapshot, key):
    """Why a source that was read may still lack a part: "<source> left out <N> entries: <detail>", or None
    when it left nothing out. A part missing from such a source is unread, not expected."""
    skipped = ((snapshot or {}).get(key) or {}).get("skipped") or {}
    count = skipped.get("count") or 0
    if count <= 0:
        return None
    reason = f"{key} left out {count} {'entry' if count == 1 else 'entries'}"
    return f"{reason}: {skipped['detail']}" if skipped.get("detail") else reason


def _process_part(row, basis):
    image = row.get("image") or ""
    return _part("process", _basename(image) or "?", "running", basis, path=_file_path(image), path_reason=path_reason(image),
                 pid=row.get("pid"),
                 started=row.get("started"), protection=decode_protection(row.get("protection")))


def _driver_basis(name, services, has_record):
    via = []
    if services:
        names = ", ".join(f"`{s}`" for s in services)
        via.append(f"the ImagePath of service{'s' if len(services) > 1 else ''} {names}")
    if has_record:
        via.append("the driver inventory")
    return f"named in the definition: driver `{name}`, " + " and ".join(via)


def _driver_parts(name, snapshot, records):
    service_rows, service_error = _source(snapshot, "services")
    wanted = name.lower()
    entries = {}
    for row in service_rows:
        path = row.get("path")
        if path and _basename(path).lower() == wanted:
            entries.setdefault(path.lower(), {"path": path, "services": [], "records": []})["services"].append(row)
    for record in records or []:
        path = record.get("path")
        if path and _basename(path).lower() == wanted:
            entries.setdefault(path.lower(), {"path": path, "services": [], "records": []})["records"].append(record)
    parts = []
    for entry in entries.values():
        services = entry["services"]
        running = any(s.get("state") == "running" for s in services)
        service_state = services[0].get("state") if services else None
        unknown = any(s.get("state") is None for s in services)
        for record in entry["records"] or [None]:
            loaded = running or bool(record and record.get("loaded"))
            state_reason = (None if loaded or not unknown
                            else "the state of the service was not read, so it is not known whether it runs")
            parts.append(_part("driver", _basename(entry["path"]), "loaded" if loaded else "present",
                               _driver_basis(name, [s.get("name") for s in services], record is not None),
                               path=_file_path(entry["path"]), path_reason=path_reason(entry["path"]),
                               sha256=record.get("sha256") if record else None,
                               service_state=service_state, state_reason=state_reason))
    if parts:
        return parts
    basis = f"named in the definition: driver `{name}`"
    unread = service_error or left_out(snapshot, "services")
    if unread:
        return [_part("driver", name, "unread", basis, unread_reason=unread)]
    return [_part("driver", name, "expected", basis)]


def find_parts(definition, snapshot, records):
    """The parts of an agent, without signatures: one or more per name the definition lists,
    in the definition's order, then in the order the source showed them.

    `snapshot` is `edr_system.snapshot()` with the services' `path` resolved, `records` the
    DRIVERS records (`sha256`, `path`, `name`, `loaded`). A driver is found twice over - by
    the ImagePath of a service and by a record's path - and the two are one part when they
    name the same path. Where the path is only named by the user, the state is `running` with
    a process of that exact image, `present` where the process list was read and holds none -
    whether the file exists is for the caller to decide by its signature, not for this module
    to open - and `unread` where the process list could not be read at all, because then
    neither half is known and `present` would count as found on no evidence."""
    process_rows, process_error = _source(snapshot, "processes")
    service_rows, service_error = _source(snapshot, "services")
    filter_rows, filter_error = _source(snapshot, "minifilters")
    # Why a source cannot answer for a name it does not hold: it failed, or it left entries
    # out. Read once per source - it was read twice per name before, in the condition of
    # every branch and again in its body.
    process_why = process_error or left_out(snapshot, "processes")
    service_why = service_error or left_out(snapshot, "services")
    filter_why = filter_error or left_out(snapshot, "minifilters")
    parts = []
    for field in _FINDING_FIELDS:
        for name in definition.get(field) or []:
            if field == "processes":
                basis = f"named in the definition: process `{name}`"
                hits = [r for r in process_rows if _basename(r.get("image") or "").lower() == name.lower()]
                if hits:
                    parts.extend(_process_part(r, basis) for r in hits)
                elif process_why:
                    parts.append(_part("process", name, "unread", basis, unread_reason=process_why))
                else:
                    parts.append(_part("process", name, "expected", basis))
            elif field == "services":
                basis = f"named in the definition: service `{name}`"
                hits = [r for r in service_rows if (r.get("name") or "").lower() == name.lower()]
                if hits:
                    for row in hits:
                        # `state` is None both where nobody could ask and where the box
                        # answered a number this build has no word for; `state_said` carries
                        # the number, so the two get different sentences instead of one.
                        said = row.get("state_said")
                        if row.get("state") is not None:
                            state_reason = None
                        elif said is not None:
                            state_reason = (f"the box answered a state this build has no word for ({said}), "
                                            "so it is not known whether it runs")
                        else:
                            state_reason = ("the state of this service was not read, so it is not known "
                                            "whether it runs")
                        parts.append(_part("service", row.get("name") or name,
                                           "running" if row.get("state") == "running" else "present", basis,
                                           path=_file_path(row.get("path")), path_reason=path_reason(row.get("path")),
                                           service_state=row.get("state"),
                                           state_reason=state_reason))
                elif service_why:
                    parts.append(_part("service", name, "unread", basis, unread_reason=service_why))
                else:
                    parts.append(_part("service", name, "expected", basis))
            elif field == "drivers":
                parts.extend(_driver_parts(name, snapshot, records))
            elif field == "minifilters":
                basis = f"named in the definition: minifilter `{name}`"
                hits = [r for r in filter_rows if (r.get("name") or "").lower() == name.lower()]
                if hits:
                    for row in hits:
                        parts.append(_part("minifilter", row.get("name") or name, "loaded", basis,
                                           altitude=row.get("altitude"), frame=row.get("frame"),
                                           instances=row.get("instances")))
                elif filter_why:
                    parts.append(_part("minifilter", name, "unread", basis, unread_reason=filter_why))
                else:
                    parts.append(_part("minifilter", name, "expected", basis))
            else:
                basis = f"named by the user: `{name}`"
                running = [r for r in process_rows if (r.get("image") or "").lower() == name.lower()]
                if running:
                    for row in running:
                        part = _process_part(row, basis)
                        part.update(kind="path", path=name)
                        parts.append(part)
                elif process_why:
                    # Both halves unknown: nothing here opens the file (by design), and the
                    # process list that would say whether it runs could not be read. `present`
                    # counted it as found on no evidence at all.
                    parts.append(_part("path", _basename(name), "unread", basis, path=name,
                                       unread_reason=f"the process list was not read, so it is not known "
                                                     f"whether this path runs, and nothing here opens the "
                                                     f"file to see whether it is there: {process_why}"))
                else:
                    parts.append(_part("path", _basename(name), "present", basis, path=name))
    return parts


def with_signatures(parts, signatures, reason, signers):
    """The parts with `signature` set. `signatures` maps the lower-case path to an answer of
    `app._driver_signatures`; `reason` is why an answer is missing (the batch failed, not
    Windows). A part that was not found has no file to check and a part whose source was
    unreadable has no file to read: both are `unread` with their own reason. A part
    without a path is `n/a` for a minifilter, which has no file, and `unread` for any other
    kind: a process, service, driver or path whose path was not read was not checked."""
    out = []
    for part in parts:
        part = dict(part)
        if part["state"] == "expected":
            sig = _verdict("unread", detail="the part was not found, so there is no file to check")
        elif part["state"] == "unread":
            sig = _verdict("unread", detail=part.get("unread_reason") or "the source of this part was not read")
        elif not part.get("path"):
            if part["kind"] == "minifilter":
                sig = _verdict("n/a", detail="the part has no file")
            else:
                sig = _verdict("unread", detail=part.get("path_reason")
                               or "no file path was read for this part")
        else:
            sig = signature_verdict((signatures or {}).get(part["path"].lower()), signers or [], reason)
        part["signature"] = sig
        out.append(part)
    return out


def hooks(definition, measurements):
    """What the agent hooks in other processes, as far as the stored syscall measurements
    say: the deviations whose `target_owner` matches one of the definition's `modules`.

    The state says what the answer rests on - `no-measurement` (nothing stored),
    `none-names-this-agent` (measurements exist and no deviation points at a module of this
    agent, which for a user-mode-quiet product like Defender is a result and not a gap),
    `found`, or `unread` when the history could not be read (`measurements` None). `count`
    is the full number of hits; `hits` is cut at 200. `measurements` is how many stored
    measurements were looked at: 0 where there is none and where the history could not be
    read, which `state` tells apart."""
    if measurements is None:
        return {"state": "unread", "count": 0, "measurements": 0, "hits": [],
                "detail": "the scan history could not be read"}
    if not measurements:
        return {"state": "no-measurement", "count": 0, "measurements": 0, "hits": [],
                "detail": "no syscall measurement is stored"}
    patterns = [_module_pattern(m) for m in definition.get("modules") or []]
    hits = []
    for measurement in measurements:
        for deviation in measurement.get("deviations") or []:
            owner = _basename(str(deviation.get("target_owner") or ""))
            if owner and any(p.fullmatch(owner) for p in patterns):
                hits.append({"measurement": measurement.get("id"), "at": measurement.get("at"),
                             "process": measurement.get("process"), "pid": measurement.get("pid"),
                             "syscall": deviation.get("name"), "target_owner": deviation.get("target_owner"),
                             "pattern": deviation.get("pattern"), "state": deviation.get("state")})
    count = len(measurements)
    plural = "s" if count != 1 else ""
    if not hits:
        detail = f"{count} measurement{plural}, none names this agent"
        if not patterns:
            detail += " (the definition names no hook module)"
        return {"state": "none-names-this-agent", "count": 0, "measurements": count, "hits": [],
                "detail": detail}
    return {"state": "found", "count": len(hits), "measurements": count, "hits": hits[:_HOOK_CAP],
            "detail": f"{len(hits)} deviation{'s' if len(hits) != 1 else ''} in {count} measurement{plural}"}


def summary(parts):
    """The row of the agent list: how many parts were found, expected and unread, the
    protection of the first running process (of any kind of part: a path the user named that matches
    one is a `path` part and carries it too), the loudest signature verdict and - where that
    is `match` and every matching part matched one and the same signer - its name in `matched`. With
    no process running the protection says "no process running" only when the process list
    was read; an unreadable list says "not read" and why.
    A part nobody has run a signature check on counts as `unread` there."""
    found = sum(1 for p in parts if p["state"] in ("running", "loaded", "present"))
    protection = decode_protection(None)
    protection["word"] = "no process running"
    # Any part that **is** a running process, whatever its kind: a path the user named that
    # matches one becomes `kind="path"` and keeps its pid and its protection byte. Filtering on
    # the kind put "no process running" beside `found: 1` and threw a measured PPL level away.
    for part in parts:
        if part["state"] == "running" and part.get("protection"):
            # A copy: a caller that edits the row it was handed would be editing the part.
            protection = dict(part["protection"])
            break
    else:
        unread = next((p for p in parts if p["kind"] in ("process", "path") and p["state"] == "unread"), None)
        if unread:
            protection["word"] = f"not read: {unread.get('unread_reason')}"
    verdicts = {(p.get("signature") or {}).get("verdict", "unread") for p in parts}
    loudest = next((v for v in VERDICT_ORDER if v in verdicts), "n/a")
    # Which signer, where the loudest is a match and every matching part matched the same one.
    # The list row has the summary and nothing else, and said "signed by a listed signer" where
    # the dossier below it named the signer. Two names is not one name: then None, and the row
    # says no more than it knows.
    matched = None
    if loudest == "match":
        names = {(p.get("signature") or {}).get("matched") for p in parts
                 if (p.get("signature") or {}).get("verdict") == "match"}
        names.discard(None)
        matched = next(iter(names)) if len(names) == 1 else None
    return {"found": found, "expected": sum(1 for p in parts if p["state"] == "expected"),
            "unread": sum(1 for p in parts if p["state"] == "unread"), "protection": protection,
            "loudest": loudest, "matched": matched}


def closed_sections(posture, artifact=None, grant=None):
    """Why INSIDE and KERNEL are closed, in sentences.

    Two things are always true - the inside view needs PPL granted through a MakeMePPL
    artifact, the kernel view a local kernel debugger - and the rest is what this box reports.
    `artifact` is `ppl_grant.artifact_state`'s answer where the caller has it: its reason
    then replaces the generic sentence, so the page never claims that no artifact is
    installed on a box that has one. Without it the sentence says where to look instead of
    guessing. The posture adds what stands in the way: Secure Boot on refuses test signing
    and `bcdedit /debug on`, and a Secure Boot nobody read says that it was not read.
    """
    reason = artifact.get("reason") if isinstance(artifact, dict) else None
    inside = ["The inside view (memory, modules, a dump) needs PPL, granted through a MakeMePPL artifact. "
              + (str(reason) if isinstance(reason, str) and reason.strip()
                 else "What of that artifact this box has is at /api/ppl/status.")]
    # `grant` is ppl_grant.grant_route's answer: where PPL goes through the local kernel debugger, that is the
    # way of this box and its reason replaces the artifact's; a grant that is ready leaves INSIDE nothing to say
    if isinstance(grant, dict) and grant.get("ready"):
        inside = []
    elif isinstance(grant, dict) and grant.get("via") == "kd":
        inside = ["The inside view (memory, modules, a dump) needs PPL, granted on this box through the local "
                  "kernel debugger: " + str(grant.get("reason") or "it is not ready") + "."]
    kernel = ["The kernel view (callbacks, the driver's dispatch table) needs a local kernel debugger. "
              "Whether this box can be asked at all is measured, and the KD panel of DRIVERS says what it "
              "measured."]
    secure_boot = (posture or {}).get("secure_boot")
    if secure_boot is True:
        extra = "Secure Boot is on, which refuses test signing and bcdedit /debug on."
    elif secure_boot is None:
        extra = "Whether Secure Boot is on could not be read."
    else:
        extra = None
    if extra:
        if inside:
            inside.append(extra)
        kernel.append(extra)
    return {"inside": inside, "kernel": kernel}
