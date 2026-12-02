#!/usr/bin/env python3
"""Fetch the two data files of the DRIVERS tab to the host (needs internet, run by `make loldrivers`).

The tab asks of every `.sys`: is this a known-vulnerable driver, and is it
blocked on this machine? Two published files answer that, and neither is in this
repo:

  * the LOLDrivers catalog (https://www.loldrivers.io/api/drivers.json, the
    project is Apache-2.0), read by webui/driver_catalog.py
  * Microsoft's recommended driver block rules
    (https://aka.ms/VulnerableDriverBlockList, a ZIP of the Code Integrity
    policy), read by webui/driver_policy.py

They land in prebuilt/loldrivers, which provisioning copies into the VM as
C:\\vagrant\\prebuilt\\loldrivers; scripts/install-loldrivers.ps1 installs them
to C:\\tools\\loldrivers, where webui/app.py reads them. The folder is
git-ignored on purpose: the catalog is tens of MB and would put a new blob in
git history on every refresh, and the blocklist is Microsoft's to publish.
The installer downloads them itself when the host brought none, so this script
is the faster and quieter way, not the only one.

Every file is read with the module the web UI reads it with before it replaces
anything: a feed that answered with an error document, a transfer cut short, a
catalog without a single usable entry and a policy that denies nothing are all
refused here, on the host, where it can be seen - instead of on the box, where
they would show up as an `unreadable` artifact. A refusal keeps the copy that is
there; what did arrive is written, and SOURCES.md says of every file whether it
is today's, the old one, or absent (which is a named state: the tab works
without the catalog, every driver simply reads `unknown`).

The `.p7b` of the package is the binary Code Integrity policy. It has no parser
in TDC - driver_policy.py reads the XML - and is placed beside it unread, for
whoever brings one.

Usage:
  python3 scripts/fetch-loldrivers.py
"""
import hashlib
import http.client
import io
import os
import sys
import urllib.request
import zipfile
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "webui"))

import driver_catalog  # noqa: E402
import driver_policy  # noqa: E402

OUT_DIR = os.path.join(ROOT, "prebuilt", "loldrivers")
CATALOG_URL = "https://www.loldrivers.io/api/drivers.json"
BLOCKLIST_URL = "https://aka.ms/VulnerableDriverBlockList"
CATALOG_NAME = "loldrivers.json"
POLICY_NAME = "policy.xml"
P7B_NAME = "policy.p7b"
STAMP_NAME = "SOURCES.md"
TIMEOUT = 180
MICROSOFT = "published by Microsoft; fetched from the official download, not redistributed here"

# What each file is, for SOURCES.md: where it comes from, who reads it, and what
# the tab does without it.
FILES = {
    CATALOG_NAME: {
        "url": CATALOG_URL,
        "what": "the published LOLDrivers catalog, read by `webui/driver_catalog.py`",
        "licence": "Apache-2.0 (magicsword-io/LOLDrivers)",
        "absent": "every driver of the tab reads `unknown` until it is there",
    },
    POLICY_NAME: {
        "url": BLOCKLIST_URL,
        "what": "Microsoft's recommended driver block rules as a Code Integrity policy XML, "
                "read by `webui/driver_policy.py`",
        "licence": MICROSOFT,
        "absent": "every blocklist verdict reads `unknown` until it is there",
    },
    P7B_NAME: {
        "url": BLOCKLIST_URL,
        "what": "the binary Code Integrity policy of the same package; it has no parser in TDC "
                "(`driver_policy` reads the XML) and is placed unread, for whoever brings one",
        "licence": MICROSOFT,
        "absent": "nothing reads it yet, so nothing misses it",
    },
}


class Unusable(Exception):
    """A download is not the artifact it should be; the message is the reason for the stamp."""


def download(url):
    """The bytes at ``url``; raises when the transfer was cut short."""
    request = urllib.request.Request(url, headers={"User-Agent": "tdc-fetch-loldrivers/1.0"})
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
        blob = response.read()
        expected = response.headers.get("Content-Length")
    if expected is not None and int(expected) != len(blob):
        raise Unusable(f"got {len(blob)} of {expected} bytes")
    return blob


def read_catalog(blob):
    """``({file name: bytes}, {file name: what to say about it})`` for the catalog.

    Read with driver_catalog, so what the tab would call `unreadable` is refused
    here. A catalog of no entries is refused too: it would leave every driver
    `unknown` and look like an answer."""
    try:
        catalog = driver_catalog.load_catalog(blob.decode("utf-8", errors="replace"))
    except driver_catalog.CatalogError as exc:
        raise Unusable(str(exc)) from exc
    if not catalog.entries:
        raise Unusable("the catalog carries no entry anything could be looked up by")
    detail = f"{len(catalog.entries)} entries, {catalog.skipped} without a usable sample"
    return {CATALOG_NAME: blob}, {CATALOG_NAME: detail}


def read_blocklist(blob):
    """The policy XML and the binary policy out of Microsoft's published ZIP.

    The package carries the policy twice - in the format of today's Windows and
    in the legacy one for pre-1903 - plus the binary blob as `.p7b` and once
    more as `.cip`. driver_policy reads either XML; the current format is the
    one installed. The member names have changed before, so they are picked by
    suffix and not by name."""
    try:
        archive = zipfile.ZipFile(io.BytesIO(blob))
        names = archive.namelist()
        xml_name = _member(names, ".xml")
        p7b_name = _member(names, ".p7b")
        xml_blob = archive.read(xml_name) if xml_name else None
        p7b_blob = archive.read(p7b_name) if p7b_name else None
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        raise Unusable(f"not a readable blocklist package: {exc}") from exc
    if xml_blob is None:
        raise Unusable("no policy XML in the package (%s)" % (", ".join(names[:6]) or "it is empty"))
    # Microsoft writes the XML with a byte order mark, which utf-8-sig drops for the
    # reading; the bytes are placed as they came, so the digest is of the published file
    policy = _policy(xml_blob.decode("utf-8-sig", errors="replace"))
    counts = ", ".join(f"{number} {kind}" for kind, number in sorted(policy.counts.items()))
    files = {POLICY_NAME: xml_blob}
    details = {POLICY_NAME: f"{xml_name}, policy version {policy.version}, "
                            f"{len(policy.rules)} deny rules ({counts})"}
    if p7b_blob is None:
        details[POLICY_NAME] += "; the package carried no .p7b"
    else:
        files[P7B_NAME] = p7b_blob
        details[P7B_NAME] = p7b_name
    return files, details


def _member(names, suffix):
    """The member to take, the current format before the legacy one, or None."""
    matching = [name for name in names if name.lower().endswith(suffix)]
    ordered = sorted(n for n in matching if "legacyformat" not in n.lower()) + sorted(matching)
    return ordered[0] if ordered else None


def _policy(text):
    """The policy of ``text``, or Unusable with the reader's own reason.

    A policy that denies nothing is refused as well: an empty policy is not a
    clean machine, and a file that looks installed would turn every verdict into
    `unknown`."""
    try:
        policy = driver_policy.parse_policy_xml(text)
    except driver_policy.PolicyError as exc:
        raise Unusable(str(exc)) from exc
    if not policy.rules:
        raise Unusable(policy.note or "the policy denies nothing")
    return policy


def place(out_dir, name, blob):
    """Write one file through a temporary name: an interrupted write leaves the
    copy that is there."""
    path = os.path.join(out_dir, name)
    partial = path + ".part"
    with open(partial, "wb") as handle:
        handle.write(blob)
    os.replace(partial, path)


def discard(out_dir, name):
    """Drop a file the fetched package does not carry.

    The policy's two files come from one package: a `.p7b` of an older one
    beside a newer `policy.xml` would be a copy nobody asked for, under a name
    that says it belongs to the policy next to it."""
    try:
        os.remove(os.path.join(out_dir, name))
        return True
    except OSError:
        return False


def facts(path):
    """``(the day it was written, its size, its sha256)``, or None when there is no file."""
    try:
        with open(path, "rb") as handle:
            blob = handle.read()
        stamp = os.stat(path).st_mtime
    except OSError:
        return None
    day = datetime.fromtimestamp(stamp, timezone.utc).strftime("%Y-%m-%d")
    return day, len(blob), hashlib.sha256(blob).hexdigest()


def write_stamp(out_dir, details, reasons):
    """SOURCES.md: of every file, whether it is today's, the old one, or absent.

    This is what tells a six-month-old catalog from today's, so the sizes and
    digests are read back off the files that are now there and not from what was
    downloaded."""
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    lines = [
        "# The two data files of the DRIVERS tab\n",
        "Written by `make loldrivers` (`scripts/fetch-loldrivers.py`). Provisioning copies this\n"
        "folder into the VM as `C:\\vagrant\\prebuilt\\loldrivers`, and `scripts/install-loldrivers.ps1`\n"
        "installs it to `C:\\tools\\loldrivers`, where `webui/app.py` reads it. Not committed:\n"
        "`prebuilt/` is git-ignored, the catalog would add a new blob of tens of MB to git history\n"
        "on every refresh, and the blocklist is Microsoft's to publish.\n",
    ]
    for name, about in FILES.items():
        lines.append(_stamp_line(out_dir, name, about, details.get(name), reasons.get(name), today))
    lines.append(
        "\nAn absent file is a named state, not a failure: the tab works without the catalog and\n"
        "says so per driver. Refresh with `make loldrivers`; the installer in the VM downloads the\n"
        "same two sources itself when this folder brought none.\n")
    with open(os.path.join(out_dir, STAMP_NAME), "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines))


def _stamp_line(out_dir, name, about, detail, reason, today):
    there = facts(os.path.join(out_dir, name))
    if reason is None and there:
        return (f"- `{name}` - {about['what']}. Fetched {today} from {about['url']}: {detail}; "
                f"{there[1]} bytes, sha256 {there[2]}. Licence: {about['licence']}.")
    if reason is None:
        # the artifact was fetched and this file was no part of it; the .p7b is
        # the one that may be absent without anything being wrong
        return (f"- `{name}` - {about['what']}. Not in the package fetched {today} from "
                f"{about['url']}: {about['absent']}.")
    if there:
        return (f"- `{name}` - **not refreshed** on {today} ({reason}); the copy of {there[0]} is "
                f"still there and still read: {there[1]} bytes, sha256 {there[2]}, "
                f"from {about['url']}.")
    return (f"- `{name}` - **not refreshed** on {today} ({reason}) and there is none: "
            f"{about['absent']}. Source: {about['url']}.")


def main(fetch=download, out_dir=OUT_DIR):
    """Fetch both artifacts into ``out_dir``; 1 when one of them did not arrive.

    One failing download never takes the other with it, and never deletes what
    is there - but `make loldrivers` was asked for both files, so half the work
    does not end in 0."""
    os.makedirs(out_dir, exist_ok=True)
    details, reasons = {}, {}
    for names, url, read in (((CATALOG_NAME,), CATALOG_URL, read_catalog),
                             ((POLICY_NAME, P7B_NAME), BLOCKLIST_URL, read_blocklist)):
        print(f"fetching {url}")
        try:
            files, said = read(fetch(url))
        except (Unusable, OSError, ValueError, http.client.HTTPException) as exc:
            # HTTPException covers the truncated answer of a chunked transfer, which is
            # no OSError; every other way a download goes wrong is one
            print(f"  not refreshed: {exc}", file=sys.stderr)
            reasons.update({name: str(exc) or exc.__class__.__name__ for name in names})
            continue
        for name, blob in files.items():
            place(out_dir, name, blob)
            print(f"  wrote {name}: {len(blob)} bytes - {said[name]}")
        for name in names:
            if name not in files and discard(out_dir, name):
                print(f"  dropped {name}: the package fetched now carries none")
        details.update(said)
    write_stamp(out_dir, details, reasons)
    print(f"  wrote {STAMP_NAME}")
    if reasons:
        print("fetch-loldrivers: %s was not refreshed; see %s"
              % (", ".join(sorted(reasons)), os.path.join(out_dir, STAMP_NAME)), file=sys.stderr)
        return 1
    print("done")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except OSError as exc:
        print(f"fetch-loldrivers failed: {exc}", file=sys.stderr)
        sys.exit(1)
