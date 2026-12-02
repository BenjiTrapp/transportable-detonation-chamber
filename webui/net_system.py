"""The seam between the fake internet and the operating system.

Everything the fake internet does to the machine it runs on - addresses on the adapter, the adapter's own
configuration, a firewall rule, a certificate in the machine store, the packet capture of the adapter, and the
question "which process owns this connection" - goes through ``SystemOps``. ``FakeSystemOps`` records what it was
asked and answers from what it was given, so every other module of the fake internet is tested on a developer's
machine; ``WindowsSystemOps`` is the real thing and the only class that can only run on Windows. Importing this
module needs no Windows: only constructing ``WindowsSystemOps`` does.

How it shells out. No value is ever part of a command line as text. ``netsh`` and ``certutil`` get their values as
list items (no shell: ``run_powershell`` of ``firewall_rules`` is the runner, it runs any program). What needs
PowerShell (reading the adapter, the firewall rules) is **one fixed script**, ``_SCRIPT``, of which a run gets the
prelude and the branch of its operation (the whole would pass the 32767 characters of a command line), run with
``-EncodedCommand``; the only thing that varies between calls of an operation is a base64 JSON payload that the script decodes into
data and hands to one cmdlet as parameters. Base64 cannot close the quotes around it, so nothing the caller gave can
become code, and unlike ``firewall_rules.ps1`` there is no second file to deploy. ``-Command`` is never used with the
values in it, for the reason ``firewall_rules`` gives: it joins its arguments into one line and parses it. The system
proxy's registry values are read and written with ``winreg`` (no command line at all), and only WinHTTP's is set by
``netsh winhttp set proxy``.

What a failure looks like. A program that exits non-zero is a ``SystemOpsError`` with the first line of what it
printed - netsh writes its errors to stdout, not stderr, so both are read. A value that cannot be what it must be
(an adapter index that is not a positive integer, an address that is not IPv4, a rule name outside ``TDC-``) is a
``ValueError`` and nothing is run.

The adapter. ``netsh interface ipv4 add address`` puts a static address on the adapter, and on an adapter that is
configured by DHCP that switches DHCP off: the leased address goes at once, the client stops renewing and the
machine disappears from the network. That is not a theory: it cost the test VM its network
(scripts/measure-secondary-addresses.ps1, ``dhcp_before`` Enabled, ``dhcp_after_adding`` Disabled). So the caller
reads the addressing first (``read_addressing``), makes the adapter static with the real address
(``set_static``), only then adds addresses, and at the end hands exactly what it read back to
``restore_addressing``. ``add_address`` itself does not look at DHCP: that is the caller's order, kept in one place.
"""

from __future__ import annotations

import base64
import copy
import ctypes
import hashlib
import ipaddress
import json
import math
import ntpath
import os
import re
import ssl
import stat
import struct
import sys
import tempfile
import weakref
from typing import Any, Callable, Dict, List, Optional, Tuple

from firewall_rules import run_powershell

_SYSTEM32 = ntpath.join(os.environ.get("SystemRoot") or r"C:\Windows", "System32")
POWERSHELL = ntpath.join(_SYSTEM32, "WindowsPowerShell", "v1.0", "powershell.exe")
NETSH = ntpath.join(_SYSTEM32, "netsh.exe")
CERTUTIL = ntpath.join(_SYSTEM32, "certutil.exe")
IPCONFIG = ntpath.join(_SYSTEM32, "ipconfig.exe")
AUDITPOL = ntpath.join(_SYSTEM32, "auditpol.exe")
PKTMON = ntpath.join(_SYSTEM32, "PktMon.exe")

CA_STORE = "Root"          # the machine's Trusted Root Certification Authorities

# Rules of the fake internet live in the TDC- namespace and never in TDC-FW-: those are the FIREWALL tab's, which
# lists, switches off around and removes them by that prefix (firewall_rules). A prefix that could reach them, or a
# rule that could be mistaken for one of them, is refused.
RULE_NAMESPACE = "TDC-"
FIREWALL_TAB_PREFIX = "TDC-FW-"
_RULE_NAME = re.compile(r"TDC-[A-Za-z0-9][A-Za-z0-9._-]{0,60}")
_THUMBPRINT = re.compile(r"[0-9A-Fa-f]{40}")

# The packet capture. pktmon has one session: one ``start``, one ``stop``, one ``status`` (measured on the project's
# VM, where PktMon.exe is in System32 and ``etl2pcap`` writes pcapng).
#
# ``--comp nics`` stays, and now by measurement rather than by assumption (Measurement 3 of
# docs/superpowers/specs/2026-12-01-packet-capture-design.md, run on 2026-12-02 by scripts/measure-recording.py).
# The open question was whether the network cards also see a packet whose two ends are both this machine - what an
# isolated session's traffic is, because the fake internet puts its servers on this machine's own addresses.
# Measured, twice for each selector, with an off-machine control in the same capture: **neither ``nics`` nor ``all``
# sees it**. A conversation to this machine's own address (``http://192.168.64.4:9000/...`` from the guest) and a
# datagram to it are in neither capture, while a lookup that leaves the machine is in both. So ``all`` buys nothing
# here, and it costs: it logs every packet **four times** (one datagram, four frames) and writes frames without
# their Ethernet header into a file whose one interface says LINKTYPE_ETHERNET, which ``net_flows`` then reads 14
# bytes out of place. What that measurement means for the recording's worth is in the spec, under Measurement 3.
CAPTURE_COMPONENTS = "nics"     # --comp: the network cards, and not ``all`` - see above
# The one thing read of ``pktmon status``: the line that says no capture is under way. Its words are the machine's
# language. Measured on the project's VM (German): "Paketmonitor wird nicht ausgef" + u-umlaut + "hrt." - whole, as
# UTF-8, because that is what pktmon writes and what the runner decodes (the two outputs, as the runner hands them
# over, are in tests/test_net_system.py). "not running" is the English form of the same message, admitted without
# having been measured. Anything else counts as *running* (``capture_running``).
_CAPTURE_NOT_RUNNING = re.compile(r"not running|nicht ausgef", re.IGNORECASE)

ERROR_INSUFFICIENT_BUFFER = 122
AF_INET = 2
TCP_TABLE_OWNER_PID_ALL = 5
TCP_TABLE_RETRIES = 8
TCP_TABLE_SLACK = 24 * 64      # rows that may appear between asking for the size and reading the table
MIB_TCP_STATE_LISTEN = 2
MIB_TCP_STATE_SYN_SENT = 3     # tcpmib.h, MIB_TCP_STATE: CLOSED 1, LISTEN 2, SYN_SENT 3, SYN_RCVD 4, ESTAB 5, ...

IDLE_PID = 0

# Who may own and write the notes of the fake internet (``read_note``): the web UI runs as SYSTEM (the scheduled
# task of scripts/configure-services.ps1), and an administrator may look after them. Anyone else - a sample above all,
# which ProgramData lets create files - is not to be believed.
SID_SYSTEM = "S-1-5-18"
SID_ADMINISTRATORS = "S-1-5-32-544"
TRUSTED_SIDS = (SID_SYSTEM, SID_ADMINISTRATORS)
NOTE_DIRS = ("TDC", "network")      # the folder of the notes is <somewhere>\TDC\network
NOTE_NAMES = ("session_adapter.json", "session_ca.json")


class SystemOpsError(Exception):
    """An operating system call that failed. The message is for the analyst: the program and its first line."""


# --------------------------------------------------------------------------------------------------
# What may be asked
# --------------------------------------------------------------------------------------------------


class SystemOps:
    """Protocol of the operations the fake internet performs on the machine."""

    def add_address(self, index, address, mask):
        """Add a secondary IPv4 address to adapter ``index``, with ``skipassource`` so that no connection of the
        machine leaves from it."""
        raise NotImplementedError

    def remove_address(self, index, address):
        raise NotImplementedError

    def set_static(self, index, address, mask, gateway, dns):
        """Configure adapter ``index`` statically with ``address``/``mask``, ``gateway`` (None: leave it) and the
        ``dns`` servers (None: leave them, an empty list: none). The caller does this before it adds an address."""
        raise NotImplementedError

    def set_dns(self, index, servers):
        """Point adapter ``index`` at ``servers`` (a list; empty: none) and touch nothing else. It is what
        ``set_static`` does for DNS, without repeating the address: a second ``set address`` with the address the
        adapter has can answer "The object already exists" or briefly drop the address."""
        raise NotImplementedError

    def network_profile(self, index):
        """The firewall profile in force on adapter ``index`` (``"Domain"``, ``"Private"`` or ``"Public"``), or
        None when it cannot be told. A rule written while that profile is switched off bites nothing."""
        raise NotImplementedError

    def read_addressing(self, index):
        """The adapter's addressing as a dict that ``restore_addressing`` takes as it is, DHCP state included."""
        raise NotImplementedError

    def restore_addressing(self, index, state):
        """Put adapter ``index`` back to ``state``, which is what ``read_addressing`` returned for it. On an adapter
        that was not changed this changes nothing."""
        raise NotImplementedError

    def add_firewall_rule(self, name, spec):
        """Write one firewall rule ``name`` (``TDC-...``) as ``spec`` describes it (see ``WindowsSystemOps``).
        Returns the firewall profiles that are switched off: a rule written while one is off does nothing there."""
        raise NotImplementedError

    def remove_firewall_rules(self, prefix):
        """Remove every rule whose name starts with ``prefix``; returns how many there were."""
        raise NotImplementedError

    def firewall_rule_state(self, name, index):
        """Whether the rule of exactly ``name`` (``TDC-...``) still bites on adapter ``index``, read at once:
        ``{"present", "enabled", "action" ("Block", "Allow" or None when absent), "profiles_off" (the firewall
        profiles switched off), "profile" (the adapter's, as ``network_profile`` says it, or None)}``. A sample with
        admin rights can remove the isolation rule, switch it off, turn it into an Allow or switch the firewall off
        during a detonation, and the session polls this to find out; an answer that cannot be read is a
        ``SystemOpsError``, never "absent"."""
        raise NotImplementedError

    def tcp_listeners(self):
        """``[(local_ip, local_port, pid)]`` of the IPv4 sockets listening on this machine (the TCP table's LISTEN rows),
        ``pid`` None where the table names none: who holds a port the fake internet could not bind."""
        raise NotImplementedError

    def install_ca(self, pem):
        """Add the certificate to the machine's trusted roots; returns its thumbprint."""
        raise NotImplementedError

    def remove_ca(self, thumbprint):
        """Remove the certificate with that thumbprint; True if one was there, False if not (not an error)."""
        raise NotImplementedError

    def tcp_owner(self, owner_ip, owner_port, peer_ip, peer_port):
        """The pid of the process whose end of a TCP connection is ``owner_ip:owner_port`` and whose peer is
        ``peer_ip:peer_port``, or None. **The owner's end comes first.** A connection between two sockets of this
        machine is two entries of the TCP table, one per process, each with the ends the other way round, and the
        answer is the pid of the entry whose *local* end is the first pair. Asked with the server's end first, the
        answer is the server's own pid, with no error: to find the process that connected, pass its end first."""
        raise NotImplementedError

    def process_image(self, pid):
        """The full path of the image of the running process ``pid``, or "" when there is none to read (the process
        has ended, or this program may not open it). Asked once per connection whose owner the TCP table named, while
        the process most likely still runs; a pid that is not a positive 32-bit integer is a ``ValueError``."""
        raise NotImplementedError

    def terminate_process(self, pid, image, since):
        """End the running process ``pid`` when it is the sample's (Ruling 196): its image's file name is ``image``
        (compared without regard to case) and it started no earlier than the Unix time ``since``. Returns ``{"pid",
        "outcome", "image", "started"}``, ``outcome`` ``"terminated"`` (it was ended and has exited),
        ``"not_running"`` (no such process, or it had exited), ``"other_image"`` or ``"older"`` (the pid is another
        process's now: it is left alone), ``"windows_own"`` (one of Windows' own by its full path under %SystemRoot%,
        ``windows_own``: left alone), ``image``/``started`` what was found (None when nothing was). The pids 0 to 4 are
        a ``ValueError``, whatever a caller was told; a
        process that cannot be opened or ended, or that still runs after ``TERMINATE_WAIT_MS``, is a
        ``SystemOpsError``. No program is started: the calls are kernel32's (``end_process``)."""
        raise NotImplementedError

    def syn_sent(self):
        """``[(local_ip, local_port, remote_ip, remote_port, pid)]`` of the IPv4 connections this machine is opening
        and that nobody has answered yet (the TCP table's SYN-SENT rows), in the table's order. ``pid`` is None where
        the table names no process. A sample that connects to a port nothing listens on, or to an address the
        isolation blocks, is in this list for as long as its SYN goes unanswered, and only then; it is read in a
        loop, so it changes nothing on the machine."""
        raise NotImplementedError

    def default_routes(self):
        """The IPv4 default routes (``0.0.0.0/0``) of this machine, read at once and changing nothing: ``[{"index",
        "alias", "next_hop", "route_metric", "interface_metric", "metric"}]``, ``metric`` the sum Windows ranks them
        by (route metric plus interface metric). An empty list is no default route; an answer that cannot be read is a
        ``SystemOpsError``, never "none". The session's adapter is the one with the lowest ``metric``."""
        raise NotImplementedError

    def path_security(self, paths):
        """Who owns each of ``paths`` (absolute) and who may write it, read at once and changing nothing:
        ``[{"path", "exists", "owner" (a SID, None when absent), "writers" (the SIDs an Allow entry gives any right
        to write, delete, change the permissions or take the ownership)}]``, in the order asked. The notes of the fake
        internet are trusted only when SYSTEM or Administrators own them and no one else may write them
        (``read_note``). An answer that cannot be read is a ``SystemOpsError``, never "secure"."""
        raise NotImplementedError

    def secure_dirs(self, paths):
        """Make each of ``paths`` (a ``TDC`` or ``TDC\\network`` folder, in order) a folder only SYSTEM and
        Administrators may write: created when absent, its access list replaced by theirs (Full Control, inherited by
        what is in it) and protected from inheriting anything else. A folder someone else owns is not taken: it is a
        ``SystemOpsError`` that names the owner (a sample may have made it first)."""
        raise NotImplementedError

    def ca_subject(self, thumbprint):
        """The subject of the certificate with that thumbprint in the machine's trusted roots, as Windows writes it
        (``CN="TDC fake internet, session CA 1a2b3c4d", O=Detonation Chamber``), or None when there is none."""
        raise NotImplementedError

    def audit_policy(self, guid):
        """The system audit setting of the subcategory ``guid`` (``{XXXXXXXX-...}``), read at once and changing
        nothing: the number Windows keeps for it, ``AUDIT_SUCCESS`` (1) and ``AUDIT_FAILURE`` (2) or-ed, 0 for none.
        Read by GUID and as a number, never as the localised words auditpol shows. An answer that cannot be read is a
        ``SystemOpsError``, never "no auditing"."""
        raise NotImplementedError

    def set_audit_policy(self, guid, success, failure):
        """Set the system audit setting of the subcategory ``guid``: success and failure auditing on (True) or off
        (False), both said explicitly."""
        raise NotImplementedError

    def wfp_blocked(self, start_ts, end_ts, cap):
        """The Windows Filtering Platform's "connection blocked" audit events (Security, event 5157) logged between two
        Unix times, oldest first and at most ``cap`` of them: ``{"records": [record], "read": n}``, ``read`` the number
        of events the log gave (``cap`` when the read was cut). A record is ``{"ts", "pid", "application",
        "direction" ("outbound", "inbound" or the raw value), "protocol" (the IP protocol number), "source_ip",
        "source_port", "dest_ip", "dest_port", "filter_rtid"}`` (``wfp_record``); an event that is not one is left out.
        Nothing logged is ``{"records": [], "read": 0}``; a log that cannot be read is a ``SystemOpsError``."""
        raise NotImplementedError

    def read_proxy(self):
        """The system proxy as the registry holds it, read at once and changing nothing (Ruling 178): every value of
        ``PROXY_VALUES`` in both registry views and whether each key of ``PROXY_KEYS`` exists, as ``{"values":
        [{"view", "key", "name", "type" (None when absent), "data"}], "keys": [{"view", "key", "existed"}]}``, which
        is JSON and what ``restore_proxy`` takes. Read as values, never as the localised text netsh shows."""
        raise NotImplementedError

    def set_proxy(self, server, bypass):
        """Point WinINet (machine-wide: ``ProxySettingsPerUser`` 0) and WinHTTP at ``server`` (``127.0.0.1:<port>``)
        with ``bypass`` (a list such as ``PROXY_BYPASS``), in both registry views."""
        raise NotImplementedError

    def restore_proxy(self, state):
        """Put every value and key back as ``state`` (what ``read_proxy`` returned) says, byte for byte: a value that
        was absent is removed, a key that did not exist is removed once empty. Every value is attempted; one that does
        not read back as the original is a ``SystemOpsError`` that names it."""
        raise NotImplementedError

    def capture_start(self, path, size_mb):
        """Start the machine's one packet capture: whole packets of the network cards into the ``.etl`` file ``path``,
        with ``size_mb`` megabytes given to pktmon as its ``--file-size``.

        **What that limit does was measured and is not what this contract used to promise** (Measurement 1 of
        docs/superpowers/specs/2026-12-01-packet-capture-design.md): pktmon's log mode is circular unless
        ``--log-mode`` says otherwise, and not passing it is what selects circular - ``pktmon start`` prints
        "Protokollierungsmodus: Circular" on every start. So the oldest packets are what goes, not the newest, and
        an implementation may not claim otherwise. Neither is ``size_mb`` a bound on the file: ``--file-size 4``
        left 7,327,450 bytes and ``--file-size 1`` left 1,837,886, about 1.8 times the limit in both. A caller that
        needs a recording's beginning sets a limit the recording cannot reach and reads
        ``net_record.ETL_AT_LIMIT``, which says what the reading is worth.
        """
        raise NotImplementedError

    def capture_stop(self):
        """Stop the capture and close its file. A capture that is not running is not an error: a sample with admin
        rights can have stopped it, and the way out of a recording must run all the same."""
        raise NotImplementedError

    def capture_running(self):
        """Whether a capture is under way. An answer that cannot be read counts as running, never as stopped: the
        safe direction is to attempt a stop."""
        raise NotImplementedError

    def capture_to_pcapng(self, etl_path, out_path):
        """Convert the capture file ``etl_path`` to the pcapng file ``out_path``, which the analysis reads."""
        raise NotImplementedError


# The audit subcategory "Filtering Platform Connection": its failure events are 5157, a connection the Windows Filtering
# Platform blocked (Ruling 188). By GUID: the names are localised.
WFP_CONNECTION_AUDIT = "{0CCE9226-69AE-11D9-BED3-505054503030}"
AUDIT_SUCCESS, AUDIT_FAILURE = 1, 2
WFP_BLOCKED_EVENT = 5157
WFP_OUTBOUND = "%%14593"            # the Direction of 5157 for an outbound connection (%%14592 is inbound)
WFP_INBOUND = "%%14592"
_GUID = re.compile(r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}")
_SYSTEM_TIME = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z")
WFP_MAX_CAP = 100000


def _guid(value: Any) -> str:
    if not isinstance(value, str) or not _GUID.fullmatch(value):
        raise ValueError(f"not a GUID in braces: {str(value)[:50]!r}")
    return value.upper()


def _flag(value: Any, what: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{what} must be True or False, not {str(value)[:20]!r}")
    return value


def _audit_value(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= AUDIT_SUCCESS | AUDIT_FAILURE:
        raise ValueError(f"not an audit setting (0 to 3): {str(value)[:20]!r}")
    return value


def _span(start_ts: Any, end_ts: Any, cap: Any) -> Tuple[float, float, int]:
    times = []
    for value in (start_ts, end_ts):
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value \
                or value in (float("inf"), float("-inf")) or value < 0:
            raise ValueError(f"not a Unix time: {str(value)[:30]!r}")
        times.append(float(value))
    if times[0] > times[1]:
        raise ValueError("the span ends before it starts")
    if isinstance(cap, bool) or not isinstance(cap, int) or not 0 < cap <= WFP_MAX_CAP:
        raise ValueError(f"the cap must be 1 to {WFP_MAX_CAP}, not {str(cap)[:20]!r}")
    return times[0], times[1], cap


def system_time(ts: float) -> str:
    """A Unix time as the event log's SystemTime in an XPath filter (UTC, milliseconds)."""
    import datetime as _dt
    return _dt.datetime.fromtimestamp(float(ts), _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def parse_system_time(text: Any) -> float:
    """The event log's SystemTime (``2026-11-28T00:57:35.1234567Z``, up to nine digits of fraction) as Unix seconds."""
    import calendar
    import time as _time
    match = _SYSTEM_TIME.fullmatch(text.strip()) if isinstance(text, str) else None
    if not match:
        raise ValueError(f"not an event time: {str(text)[:40]!r}")
    whole = calendar.timegm(_time.strptime(match.group(1), "%Y-%m-%dT%H:%M:%S"))
    fraction = match.group(2) or ""
    return whole + (int(fraction) / 10 ** len(fraction) if fraction else 0.0)


def wfp_record(time_text: Any, data: Any) -> Dict[str, Any]:
    """One 5157 event as ``wfp_blocked`` answers it, from its SystemTime and its EventData by name (ProcessID,
    Application, Direction, SourceAddress, SourcePort, DestAddress, DestPort, Protocol, FilterRTID). What Windows
    cannot write there is a ``ValueError``. The fake and the Windows class read an event through this one function."""
    if not isinstance(data, dict):
        raise ValueError("the event has no EventData")

    def number(name: str, top: int) -> int:
        text = data.get(name)
        if not isinstance(text, str) or not text.strip().isdigit() or int(text) > top:
            raise ValueError(f"not a {name}: {str(text)[:20]!r}")
        return int(text)

    def address(name: str) -> str:
        try:
            return str(ipaddress.ip_address(str(data.get(name, "")).strip()))
        except ValueError:
            raise ValueError(f"not a {name}: {str(data.get(name))[:40]!r}") from None

    application = data.get("Application", "")
    if not isinstance(application, str):
        raise ValueError("not an Application")
    raw = str(data.get("Direction", "")).strip()
    direction = {WFP_OUTBOUND: "outbound", WFP_INBOUND: "inbound"}.get(raw, raw)
    return {"ts": parse_system_time(time_text), "pid": number("ProcessID", 0xFFFFFFFF),
            "application": application[:MAX_PATH_CHARS], "direction": direction,
            "protocol": number("Protocol", 255), "source_ip": address("SourceAddress"),
            "source_port": number("SourcePort", 65535), "dest_ip": address("DestAddress"),
            "dest_port": number("DestPort", 65535),
            "filter_rtid": number("FilterRTID", 2 ** 64 - 1) if str(data.get("FilterRTID", "")).strip() else None}


def _wfp_records(events: Any) -> List[Dict[str, Any]]:
    out = []
    for event in events:
        try:
            out.append(wfp_record(event.get("time") if isinstance(event, dict) else None,
                                  event.get("data") if isinstance(event, dict) else None))
        except ValueError:
            continue
    return out


def audit_backup_value(text: str, guid: str) -> int:
    """The setting of ``guid`` in what ``auditpol /backup`` wrote: its rows are Machine Name, Policy Target,
    Subcategory, Subcategory GUID, Inclusion Setting, Exclusion Setting, Setting Value. Only the GUID and the number
    are read (the names and the words are localised); a subcategory with no row is 0, nothing audited. A row of that
    GUID whose value is not a setting is a ``ValueError``."""
    import csv
    import io
    guid = _guid(guid)
    for row in csv.reader(io.StringIO(text)):
        if len(row) >= 7 and row[3].strip().upper() == guid:
            value = row[6].strip()
            if not value.isdigit():
                raise ValueError(f"the setting of {guid} is not a number: {value[:20]!r}")
            return _audit_value(int(value))
    return 0


# --------------------------------------------------------------------------------------------------
# The system proxy (Ruling 178)
# --------------------------------------------------------------------------------------------------
#
# WinHTTP's default proxy is the value WinHttpSettings that ``netsh winhttp set proxy`` writes; WinINet is made
# machine-wide by the policy "Make proxy settings per-machine (rather than per-user)", ProxySettingsPerUser 0 under
# HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings (Microsoft Learn, HKLMProxyServer and
# HKLMProxyEnable), with the proxy in HKLM's Internet Settings: ProxyEnable, ProxyServer and ProxyOverride, and the
# binary DefaultConnectionSettings (and SavedLegacySettings, the same) under its Connections, which is what WinINet
# reads. Each in the 64-bit view and in the 32-bit one (WOW6432Node), which 32-bit programs read: much malware is one.

PROXY_HOST = "127.0.0.1"
PROXY_PORT = 8899                   # free on the VM: 1337, 8000, 8080, 8888 and 9000 are taken, 8899 by nothing
PROXY_SERVER = "%s:%d" % (PROXY_HOST, PROXY_PORT)
PROXY_BYPASS = ("<local>", "localhost", "127.0.0.1", "[::1]")

REG_NONE, REG_SZ, REG_EXPAND_SZ, REG_BINARY, REG_DWORD, REG_MULTI_SZ, REG_QWORD = 0, 1, 2, 3, 4, 7, 11
REGISTRY_VIEWS = ("64", "32")
POLICY_KEY = r"SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings"
INTERNET_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings"
CONNECTIONS_KEY = INTERNET_KEY + r"\Connections"
# Parents first: a key the set made is removed by the restore once empty, children before parents.
PROXY_KEYS = (r"SOFTWARE\Policies\Microsoft", r"SOFTWARE\Policies\Microsoft\Windows",
              r"SOFTWARE\Policies\Microsoft\Windows\CurrentVersion", POLICY_KEY, INTERNET_KEY, CONNECTIONS_KEY)
PROXY_VALUES = ((POLICY_KEY, "ProxySettingsPerUser"), (INTERNET_KEY, "ProxyEnable"), (INTERNET_KEY, "ProxyServer"),
                (INTERNET_KEY, "ProxyOverride"), (CONNECTIONS_KEY, "DefaultConnectionSettings"),
                (CONNECTIONS_KEY, "SavedLegacySettings"), (CONNECTIONS_KEY, "WinHttpSettings"))
WININET_VERSION = 0x46              # the first DWORD of DefaultConnectionSettings
WININET_PROXY = 0x03                # its flags: PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY, "use a proxy server"
_PROXY_SERVER = re.compile(r"127\.0\.0\.1:([0-9]{1,5})")
_BYPASS_ENTRY = re.compile(r"[A-Za-z0-9.:\[\]<>*_-]{1,100}")


def _proxy_server(value: Any) -> str:
    """A proxy on this machine's loopback: a caller's mistake must not point every program of it elsewhere."""
    match = _PROXY_SERVER.fullmatch(value) if isinstance(value, str) else None
    if not match or not 0 < int(match.group(1)) < 65536:
        raise ValueError(f"not a proxy on the loopback (127.0.0.1:<port>): {str(value)[:40]!r}")
    return value


def _proxy_bypass(value: Any) -> List[str]:
    if not isinstance(value, (list, tuple)) or not 1 <= len(value) <= 16 \
            or not all(isinstance(v, str) and _BYPASS_ENTRY.fullmatch(v) for v in value):
        raise ValueError(f"not a bypass list (1 to 16 names, no ';'): {str(value)[:60]!r}")
    return list(value)


def wininet_settings(server: str, bypass: str, counter: int) -> bytes:
    """DefaultConnectionSettings for "use a proxy server": version, counter, flags, then the proxy, the bypass list and
    the automatic configuration URL (none), each a DWORD length and ASCII, and 32 bytes of zeros."""
    def text(value: str) -> bytes:
        raw = value.encode("ascii")
        return struct.pack("<I", len(raw)) + raw
    return struct.pack("<III", WININET_VERSION, counter & 0xFFFFFFFF, WININET_PROXY) + text(server) + text(bypass) \
        + text("") + b"\0" * 32


def _winhttp_settings(server: str, bypass: str) -> bytes:
    """What the fake writes where ``netsh winhttp set proxy`` writes WinHttpSettings: the Windows class never builds
    this, netsh does."""
    def text(value: str) -> bytes:
        raw = value.encode("ascii")
        return struct.pack("<I", len(raw)) + raw
    return struct.pack("<III", 0x28, 0, WININET_PROXY) + text(server) + text(bypass)


class MemoryRegistry:
    """The registry keys and values the system proxy touches, in memory: the fake's machine, and the tests' for the
    Windows class. ``values`` maps ``(view, key, name)`` to ``(type, data)`` as ``winreg`` gives them; ``keys`` holds
    ``(view, key)``. Setting a value makes its key and the missing keys above it, as ``CreateKeyEx`` does."""

    def __init__(self, keys=(), values=None):
        self.keys = set(keys)
        self.values = dict(values or {})

    def key_exists(self, view, key):
        return (view, key) in self.keys

    def get(self, view, key, name):
        return self.values.get((view, key, name))

    def set(self, view, key, name, kind, data):
        parts = key.split("\\")
        for i in range(len(parts), 2, -1):
            above = "\\".join(parts[:i])
            if (view, above) in self.keys:
                break
            self.keys.add((view, above))
        self.values[(view, key, name)] = (kind, data)

    def delete(self, view, key, name):
        self.values.pop((view, key, name), None)

    def delete_key(self, view, key):
        """Remove ``key`` when it holds no value and no key; else leave it."""
        inside = key + "\\"
        if any(v == view and (k == key or k.startswith(inside)) for v, k, _n in self.values) \
                or any(v == view and k.startswith(inside) for v, k in self.keys):
            return
        self.keys.discard((view, key))


class _WinRegistry:
    """``MemoryRegistry``'s methods on HKEY_LOCAL_MACHINE, through ``winreg``, in the view asked for."""

    def __init__(self):
        import winreg
        self._w = winreg

    def _view(self, view):
        return self._w.KEY_WOW64_64KEY if view == "64" else self._w.KEY_WOW64_32KEY

    def key_exists(self, view, key):
        try:
            self._w.OpenKeyEx(self._w.HKEY_LOCAL_MACHINE, key, 0, self._w.KEY_READ | self._view(view)).Close()
        except FileNotFoundError:
            return False
        return True

    def get(self, view, key, name):
        try:
            with self._w.OpenKeyEx(self._w.HKEY_LOCAL_MACHINE, key, 0, self._w.KEY_READ | self._view(view)) as h:
                data, kind = self._w.QueryValueEx(h, name)
        except FileNotFoundError:
            return None
        return kind, data

    def set(self, view, key, name, kind, data):
        with self._w.CreateKeyEx(self._w.HKEY_LOCAL_MACHINE, key, 0,
                                 self._w.KEY_SET_VALUE | self._view(view)) as h:
            self._w.SetValueEx(h, name, 0, kind, data)

    def delete(self, view, key, name):
        try:
            with self._w.OpenKeyEx(self._w.HKEY_LOCAL_MACHINE, key, 0,
                                   self._w.KEY_SET_VALUE | self._view(view)) as h:
                self._w.DeleteValue(h, name)
        except FileNotFoundError:
            pass

    def delete_key(self, view, key):
        try:
            with self._w.OpenKeyEx(self._w.HKEY_LOCAL_MACHINE, key, 0, self._w.KEY_READ | self._view(view)) as h:
                subkeys, values, _ = self._w.QueryInfoKey(h)
        except FileNotFoundError:
            return
        if subkeys == 0 and values == 0:
            self._w.DeleteKeyEx(self._w.HKEY_LOCAL_MACHINE, key, self._view(view), 0)


def _reg_entry(view: str, key: str, name: str, found: Any) -> Dict[str, Any]:
    """One value as JSON: strings and numbers as they are, a list of strings as a list, anything else as hex."""
    entry: Dict[str, Any] = {"view": view, "key": key, "name": name, "type": None, "data": None}
    if found is None:
        return entry
    kind, data = found
    if not isinstance(kind, int) or isinstance(kind, bool):
        raise SystemOpsError(f"the registry value {name} has no type")
    if kind in (REG_SZ, REG_EXPAND_SZ) and isinstance(data, str):
        value: Any = data
    elif kind in (REG_DWORD, REG_QWORD) and isinstance(data, int) and not isinstance(data, bool):
        value = data
    elif kind == REG_MULTI_SZ and isinstance(data, list) and all(isinstance(s, str) for s in data):
        value = list(data)
    elif kind not in (REG_SZ, REG_EXPAND_SZ, REG_DWORD, REG_QWORD, REG_MULTI_SZ) \
            and (data is None or isinstance(data, (bytes, bytearray))):
        value = bytes(data or b"").hex()
    else:
        raise SystemOpsError(f"the registry value {name} of type {kind} holds what that type cannot: {type(data)}")
    entry.update(type=kind, data=value)
    return entry


def _reg_data(entry: Dict[str, Any]) -> Any:
    """What ``set`` writes for an entry of ``_reg_entry``."""
    kind, data = entry["type"], entry["data"]
    if kind in (REG_SZ, REG_EXPAND_SZ, REG_DWORD, REG_QWORD):
        return data
    if kind == REG_MULTI_SZ:
        return list(data)
    return bytes.fromhex(data)


def _checked_entry(entry: Any) -> Dict[str, Any]:
    if not isinstance(entry, dict) or set(entry) != {"view", "key", "name", "type", "data"}:
        raise ValueError("not a value of read_proxy")
    kind, data = entry["type"], entry["data"]
    if kind is None:
        if data is not None:
            raise ValueError("an absent value with data")
        return entry
    if isinstance(kind, bool) or not isinstance(kind, int) or not 0 <= kind <= 0xFFFF:
        raise ValueError(f"not a registry type: {str(kind)[:20]!r}")
    if kind in (REG_SZ, REG_EXPAND_SZ):
        ok = isinstance(data, str)
    elif kind == REG_DWORD:
        ok = isinstance(data, int) and not isinstance(data, bool) and 0 <= data <= 0xFFFFFFFF
    elif kind == REG_QWORD:
        ok = isinstance(data, int) and not isinstance(data, bool) and 0 <= data < 2 ** 64
    elif kind == REG_MULTI_SZ:
        ok = isinstance(data, list) and all(isinstance(s, str) for s in data)
    else:
        ok = isinstance(data, str) and re.fullmatch(r"(?:[0-9a-f]{2})*", data) is not None
    if not ok:
        raise ValueError(f"the value {entry['name']} is not what a value of type {kind} holds")
    return entry


def checked_proxy_state(state: Any) -> Dict[str, Any]:
    """``state`` if it is what ``read_proxy`` returns, else ``ValueError``: every value of ``PROXY_VALUES`` and every
    key of ``PROXY_KEYS``, in both views, once. Restoring from anything else could leave the machine's proxy half
    ours, so nothing is run on a state that is not understood."""
    if not isinstance(state, dict) or set(state) != {"values", "keys"} \
            or not isinstance(state["values"], list) or not isinstance(state["keys"], list):
        raise ValueError("not a state of read_proxy")
    values = [_checked_entry(e) for e in state["values"]]
    if sorted((e["view"], e["key"], e["name"]) for e in values) != sorted(
            (v, k, n) for v in REGISTRY_VIEWS for k, n in PROXY_VALUES):
        raise ValueError("the state of read_proxy does not hold every proxy value of both views once")
    for entry in state["keys"]:
        if not isinstance(entry, dict) or set(entry) != {"view", "key", "existed"} \
                or not isinstance(entry["existed"], bool):
            raise ValueError("not a key of read_proxy")
    if sorted((e["view"], e["key"]) for e in state["keys"]) != sorted(
            (v, k) for v in REGISTRY_VIEWS for k in PROXY_KEYS):
        raise ValueError("the state of read_proxy does not hold every proxy key of both views once")
    return state


def _read_proxy(registry: Any) -> Dict[str, Any]:
    try:
        keys = [{"view": v, "key": k, "existed": bool(registry.key_exists(v, k))}
                for v in REGISTRY_VIEWS for k in PROXY_KEYS]
        values = [_reg_entry(v, k, n, registry.get(v, k, n)) for v in REGISTRY_VIEWS for k, n in PROXY_VALUES]
    except OSError as e:
        raise SystemOpsError(f"the proxy settings cannot be read from the registry: {e}") from e
    return {"values": values, "keys": keys}


def _counter(state: Dict[str, Any], view: str) -> int:
    """The counter of the view's DefaultConnectionSettings plus one, so that WinINet sees a change; 1 without one."""
    for entry in state["values"]:
        if (entry["view"], entry["key"], entry["name"]) == (view, CONNECTIONS_KEY, "DefaultConnectionSettings") \
                and entry["type"] == REG_BINARY and len(entry["data"]) >= 16:
            return struct.unpack("<I", bytes.fromhex(entry["data"])[4:8])[0] + 1
    return 1


def _apply_proxy(registry: Any, server: str, bypass: List[str], winhttp: Callable[[], None]) -> None:
    """WinHTTP first (``winhttp`` writes the 64-bit view, which is then copied to the 32-bit one), then WinINet's
    values, and the policy that makes them the machine's last."""
    state = _read_proxy(registry)
    override = ";".join(bypass)
    winhttp()
    try:
        found = registry.get("64", CONNECTIONS_KEY, "WinHttpSettings")
        if not found or found[0] != REG_BINARY or server.encode("ascii") not in bytes(found[1] or b""):
            raise SystemOpsError("netsh winhttp set proxy reported success, but WinHttpSettings does not name %s"
                                 % server)
        registry.set("32", CONNECTIONS_KEY, "WinHttpSettings", REG_BINARY, bytes(found[1]))
        for view in REGISTRY_VIEWS:
            blob = wininet_settings(server, override, _counter(state, view))
            registry.set(view, INTERNET_KEY, "ProxyEnable", REG_DWORD, 1)
            registry.set(view, INTERNET_KEY, "ProxyServer", REG_SZ, server)
            registry.set(view, INTERNET_KEY, "ProxyOverride", REG_SZ, override)
            registry.set(view, CONNECTIONS_KEY, "DefaultConnectionSettings", REG_BINARY, blob)
            registry.set(view, CONNECTIONS_KEY, "SavedLegacySettings", REG_BINARY, blob)
        for view in REGISTRY_VIEWS:
            registry.set(view, POLICY_KEY, "ProxySettingsPerUser", REG_DWORD, 0)
    except OSError as e:
        raise SystemOpsError(f"the proxy could not be written to the registry: {e}") from e


def _restore_proxy(registry: Any, state: Dict[str, Any]) -> None:
    state = checked_proxy_state(state)
    failures: List[str] = []
    for entry in state["values"]:
        try:
            if entry["type"] is None:
                registry.delete(entry["view"], entry["key"], entry["name"])
            else:
                registry.set(entry["view"], entry["key"], entry["name"], entry["type"], _reg_data(entry))
        except OSError as e:
            failures.append("%s (%s-bit view): %s" % (entry["name"], entry["view"], e))
    for entry in reversed(state["keys"]):
        if not entry["existed"]:
            try:
                registry.delete_key(entry["view"], entry["key"])
            except OSError as e:
                failures.append("the key %s (%s-bit view): %s" % (entry["key"], entry["view"], e))
    try:
        now = _read_proxy(registry)
    except SystemOpsError as e:
        failures.append(str(e))
    else:
        wanted = {(e["view"], e["key"], e["name"]): e for e in state["values"]}
        for entry in now["values"]:
            if entry != wanted[(entry["view"], entry["key"], entry["name"])]:
                failures.append("%s (%s-bit view) does not read back as before" % (entry["name"], entry["view"]))
    if failures:
        raise SystemOpsError("the system proxy could not be given back completely: " + "; ".join(failures[:8]))


def _default_proxy_registry() -> MemoryRegistry:
    """The fake's machine: Internet Settings with its Connections in both views, WinHTTP direct, no proxy policy."""
    reg = MemoryRegistry(keys=[(v, k) for v in REGISTRY_VIEWS
                               for k in (r"SOFTWARE\Policies\Microsoft", r"SOFTWARE\Policies\Microsoft\Windows",
                                         INTERNET_KEY, CONNECTIONS_KEY)])
    for view in REGISTRY_VIEWS:
        reg.set(view, CONNECTIONS_KEY, "WinHttpSettings", REG_BINARY,
                bytes.fromhex("1800000000000000010000000000000000000000"))
    return reg


# --------------------------------------------------------------------------------------------------
# In-memory fake
# --------------------------------------------------------------------------------------------------

_DEFAULT_ADDRESSING = {
    "dhcp": False,
    "addresses": [{"address": "10.0.0.5", "mask": "255.255.255.0", "skip_as_source": False}],
    "gateway": "10.0.0.1",
    "dns": ["10.0.0.1"],
    "dns_static": ["10.0.0.1"],
}
# The adapter every test of a session uses (index 7), with the gateway of the default addressing.
_FAKE_ROUTES = [{"index": 7, "alias": "Ethernet", "next_hop": "10.0.0.1", "route_metric": 0, "interface_metric": 25}]


class FakeSystemOps(SystemOps):
    """A machine that is only a list of what was asked of it.

    ``calls`` holds one tuple per call, ``(method, *arguments)`` with the arguments in the order of the signature
    however the call was spelled, in the order the calls came. Asking who owns a connection (``tcp_owner``) is not
    recorded: it is asked once per accepted connection and says nothing about what was done to the machine.

    ``tcp_owners`` maps ``(owner_ip, owner_port, peer_ip, peer_port)`` to a pid, the owner's end first as at
    ``SystemOps.tcp_owner``; ``images`` maps a pid to what ``process_image`` answers ("" for a pid it does not hold),
    and that is not recorded either. ``addressing`` is what ``read_addressing`` answers (a copy; its shape is the caller's, the
    Windows class's is described at ``WindowsSystemOps.read_addressing``, and ``restore_addressing`` insists on that
    one). ``fail`` maps a method name to an exception that is raised by that method, after the call is recorded and
    before it has any effect (``tcp_owner`` and ``syn_sent``, which are not recorded, raise it too). ``syn_sent`` is
    the table of SYN-SENT rows ``syn_sent()`` answers, kept as ``syn_sent_rows`` for a test to change between polls;
    a pid of 0 is answered as None, as the Windows class does. ``profiles_off`` is what
    ``add_firewall_rule`` reports and ``profile`` what ``network_profile`` answers. ``default_routes`` is the table
    ``default_routes()`` answers (by default one route on adapter 7), kept as ``default_routes_rows``. ``rules`` (name to spec) and ``cas`` (thumbprint to pem) hold what was written and
    not yet removed. ``registry`` (a ``MemoryRegistry``) is the machine's registry as far as the system proxy goes:
    ``read_proxy``, ``set_proxy`` and ``restore_proxy`` work on it through the functions the Windows class uses, and
    ``set_proxy`` writes WinHTTP's value where ``netsh winhttp set proxy`` would. ``capture_is_running`` is what
    ``capture_running()`` answers, a bool a test changes between polls; starting or stopping a capture does not touch
    it, so a test says for itself what the machine reports.

    **It refuses what ``WindowsSystemOps`` refuses**, with the same ``ValueError`` and by the same functions: an
    adapter index that is not a positive integer, an address that is not IPv4 or (for ``add_address``) not in
    198.18.0.0/15, a rule name or prefix outside ``TDC-`` or inside ``TDC-FW-``, a spec that is not understood, a
    state that is not what ``read_addressing`` returned, something that is not a PEM certificate, a thumbprint that is
    not 40 hex digits, a capture file pktmon would read as an option of its own, a capture size that is not a positive
    number of megabytes. The call is recorded first, so a test can still see what was attempted. A fake that accepted
    what Windows refuses would let a caller's mistake pass every test and fail in the guest.
    """

    def __init__(self, tcp_owners: Optional[Dict[Tuple[str, int, str, int], int]] = None,
                 addressing: Optional[Dict[str, Any]] = None, fail: Optional[Dict[str, BaseException]] = None,
                 profiles_off: Optional[List[str]] = None, profile: Optional[str] = "Private",
                 syn_sent: Optional[List[Tuple[str, int, str, int, Optional[int]]]] = None,
                 listeners: Optional[List[Tuple[str, int, Optional[int]]]] = None,
                 images: Optional[Dict[int, str]] = None,
                 default_routes: Optional[List[Dict[str, Any]]] = None,
                 security: Optional[Dict[str, Dict[str, Any]]] = None,
                 roots: Optional[Dict[str, str]] = None,
                 audit: Optional[Dict[str, int]] = None,
                 wfp_events: Optional[List[Dict[str, Any]]] = None,
                 registry: Optional[MemoryRegistry] = None,
                 processes: Optional[Dict[int, Dict[str, Any]]] = None,
                 capture_is_running: bool = False):
        self.calls: List[tuple] = []
        self.processes = {_pid(k): dict(v) for k, v in (processes or {}).items()}
        self.registry = registry if registry is not None else _default_proxy_registry()
        self.audit = {_guid(k): _audit_value(v) for k, v in (audit or {}).items()}
        self.wfp_events = list(wfp_events or [])
        self.security = {k: dict(v) for k, v in (security or {}).items()}
        self.roots = {_thumbprint(k): v for k, v in (roots or {}).items()}
        self.secured: List[List[str]] = []
        self.capture_is_running = bool(capture_is_running)
        self.default_routes_rows = [dict(r) for r in (_FAKE_ROUTES if default_routes is None else default_routes)]
        self.tcp_owners = dict(tcp_owners or {})
        self.images = dict(images or {})
        self.syn_sent_rows = list(syn_sent or [])
        self.listener_rows = list(listeners or [])
        self.rules_disabled = set()         # names of written rules a test has switched off
        self.addressing = addressing
        self.fail = dict(fail or {})
        self.profiles_off = list(profiles_off or [])
        self.profile = profile
        self.rules: Dict[str, Any] = {}
        self.cas: Dict[str, str] = {}

    def _did(self, method: str, *args: Any) -> None:
        self.calls.append((method,) + args)
        failure = self.fail.get(method)
        if failure is not None:
            raise failure

    def add_address(self, index, address, mask):
        self._did("add_address", index, address, mask)
        _index(index), _fake_internet_address(address), _mask(mask)

    def remove_address(self, index, address):
        self._did("remove_address", index, address)
        _index(index), _ipv4(address)

    def set_static(self, index, address, mask, gateway, dns):
        self._did("set_static", index, address, mask, gateway, dns)
        _index(index), _ipv4(address), _mask(mask), _servers(dns)
        if gateway is not None:
            _ipv4(gateway, "gateway")

    def set_dns(self, index, servers):
        self._did("set_dns", index, servers)
        _index(index), _dns_list(servers)

    def network_profile(self, index):
        self._did("network_profile", index)
        _index(index)
        return self.profile

    def read_addressing(self, index):
        self._did("read_addressing", index)
        _index(index)
        if self.addressing is not None:
            return copy.deepcopy(self.addressing)
        return dict(copy.deepcopy(_DEFAULT_ADDRESSING), index=index)

    def restore_addressing(self, index, state):
        self._did("restore_addressing", index, state)
        _checked_state(_index(index), state)

    def add_firewall_rule(self, name, spec):
        self._did("add_firewall_rule", name, spec)
        _rule_name(name), _rule_spec(spec)
        self.rules[name] = spec
        return list(self.profiles_off)

    def remove_firewall_rules(self, prefix):
        self._did("remove_firewall_rules", prefix)
        _rule_prefix(prefix)
        gone = [n for n in self.rules if n.startswith(prefix)]
        for name in gone:
            del self.rules[name]
        return len(gone)

    def firewall_rule_state(self, name, index):
        # Not recorded, like syn_sent: it is polled. The name and index are checked as Windows checks them.
        failure = self.fail.get("firewall_rule_state")
        if failure is not None:
            raise failure
        name, _ = _rule_name(name), _index(index)
        spec = self.rules.get(name)
        present = spec is not None
        return {"present": present, "enabled": present and name not in self.rules_disabled,
                "action": _rule_spec(spec)["action"] if present else None,
                "profiles_off": list(self.profiles_off), "profile": self.profile}

    def tcp_listeners(self):
        # Not recorded, like tcp_owner. A row Windows could not have is refused.
        failure = self.fail.get("tcp_listeners")
        if failure is not None:
            raise failure
        return [_listener_row(*row) for row in self.listener_rows]

    def install_ca(self, pem):
        self._did("install_ca", pem)
        thumbprint = thumbprint_of(pem)
        self.cas[thumbprint] = pem
        return thumbprint

    def remove_ca(self, thumbprint):
        self._did("remove_ca", thumbprint)
        thumbprint = _thumbprint(thumbprint)
        return (self.cas.pop(thumbprint, None) is not None) | (self.roots.pop(thumbprint, None) is not None)

    def ca_subject(self, thumbprint):
        # Not recorded: a read. What install_ca put in is named as Windows names it; ``roots`` are the others.
        failure = self.fail.get("ca_subject")
        if failure is not None:
            raise failure
        thumbprint = _thumbprint(thumbprint)
        if thumbprint in self.cas:
            return _windows_subject(self.cas[thumbprint])
        return self.roots.get(thumbprint)

    def path_security(self, paths):
        # Not recorded, like the other reads of TDC's own files: they are not what was done to the machine's network.
        failure = self.fail.get("path_security")
        if failure is not None:
            raise failure
        out = []
        for path in _abs_paths(paths):
            entry = self.security.get(path) or {}
            reparse = bool(entry.get("reparse")) or os.path.islink(path)
            if not reparse and not os.path.exists(path):
                out.append({"path": path, "exists": False, "reparse": False, "owner": None, "writers": []})
                continue
            if reparse:
                out.append({"path": path, "exists": True, "reparse": True, "owner": None, "writers": []})
                continue
            out.append({"path": path, "exists": True, "reparse": False, "owner": entry.get("owner", SID_SYSTEM),
                        "writers": list(entry.get("writers", [SID_SYSTEM, SID_ADMINISTRATORS]))})
        return out

    def secure_dirs(self, paths):
        # Kept in ``secured``, not in ``calls`` (see path_security). A folder someone else owns is refused as Windows
        # refuses it, before anything is made.
        failure = self.fail.get("secure_dirs")
        if failure is not None:
            raise failure
        paths = _note_dirs(paths)
        for path in paths:
            if (self.security.get(path) or {}).get("reparse") or os.path.islink(path):
                raise SystemOpsError("%s is a link (a reparse point), not a folder TDC made" % path)
            owner = (self.security.get(path) or {}).get("owner")
            if os.path.exists(path) and owner is not None and owner not in TRUSTED_SIDS:
                raise SystemOpsError("%s is owned by %s, not by SYSTEM or Administrators" % (path, owner))
            os.makedirs(path, exist_ok=True)
            self.security[path] = {"owner": owner if owner in TRUSTED_SIDS else SID_SYSTEM,
                                   "writers": [SID_SYSTEM, SID_ADMINISTRATORS]}
        self.secured.append(list(paths))

    def tcp_owner(self, owner_ip, owner_port, peer_ip, peer_port):
        # Not recorded (see the class), but a failure that was asked for is raised: it is the path on which a caller
        # whose table cannot be read falls back to another way of finding the process.
        failure = self.fail.get("tcp_owner")
        if failure is not None:
            raise failure
        _tcp_ends(owner_ip, owner_port, peer_ip, peer_port)
        return self.tcp_owners.get((owner_ip, owner_port, peer_ip, peer_port))

    def process_image(self, pid):
        # Not recorded, like tcp_owner, whose answer it follows.
        failure = self.fail.get("process_image")
        if failure is not None:
            raise failure
        return self.images.get(_pid(pid), "")

    def terminate_process(self, pid, image, since):
        # Recorded: it changes the machine. ``processes`` maps a pid to {"image": its full path, "started": its Unix
        # start time}; a pid it does not hold is not running. Checked and decided by the functions the Windows class
        # uses, and a process it ends is gone from ``processes``.
        self._did("terminate_process", pid, image, since)
        pid, image, since = _terminable(pid, image, since)
        found = self.processes.get(pid)
        if found is None:
            return _ended(pid, NOT_RUNNING)
        outcome = termination_check(found.get("image"), found.get("started"), image, since)
        if outcome is None:
            del self.processes[pid]
            outcome = TERMINATED
        return _ended(pid, outcome, found.get("image"), found.get("started"))

    def syn_sent(self):
        # Not recorded, like tcp_owner: it is polled. A row Windows could not have (an address that is not IPv4, a
        # port out of range) is refused, so a test cannot feed the caller what the real table never holds.
        failure = self.fail.get("syn_sent")
        if failure is not None:
            raise failure
        return [_syn_sent_row(*row) for row in self.syn_sent_rows]

    def default_routes(self):
        # Recorded, like read_addressing: it is read once per runner, not polled. A row Windows could not have is
        # refused (ValueError), so a test cannot feed the caller what the real answer never holds.
        self._did("default_routes")
        return [_default_route(row) for row in self.default_routes_rows]

    def audit_policy(self, guid):
        # Not recorded: a read, like ca_subject. A subcategory it was given no setting for audits nothing, as on a
        # Windows left at its defaults.
        failure = self.fail.get("audit_policy")
        if failure is not None:
            raise failure
        return self.audit.get(_guid(guid), 0)

    def set_audit_policy(self, guid, success, failure):
        self._did("set_audit_policy", guid, success, failure)
        guid = _guid(guid)
        self.audit[guid] = (AUDIT_SUCCESS if _flag(success, "success") else 0) | \
            (AUDIT_FAILURE if _flag(failure, "failure") else 0)

    def wfp_blocked(self, start_ts, end_ts, cap):
        # Not recorded: a read. ``wfp_events`` are the log's events as the Windows class gets them ({"time": the
        # SystemTime, "data": the EventData by name}), oldest first; read through the same ``wfp_record``.
        failure = self.fail.get("wfp_blocked")
        if failure is not None:
            raise failure
        start, end, cap = _span(start_ts, end_ts, cap)
        inside = []
        for event in self.wfp_events:
            try:
                ts = parse_system_time(event.get("time"))
            except (AttributeError, ValueError):
                continue
            if start <= ts <= end:
                inside.append(event)
        inside = inside[:cap]
        return {"records": _wfp_records(inside), "read": len(inside)}

    def read_proxy(self):
        # Not recorded: a read, like audit_policy. ``registry`` is the machine (a ``MemoryRegistry``).
        failure = self.fail.get("read_proxy")
        if failure is not None:
            raise failure
        return _read_proxy(self.registry)

    def set_proxy(self, server, bypass):
        self._did("set_proxy", server, list(bypass) if isinstance(bypass, (list, tuple)) else bypass)
        server, bypass = _proxy_server(server), _proxy_bypass(bypass)
        _apply_proxy(self.registry, server, bypass, lambda: self.registry.set(
            "64", CONNECTIONS_KEY, "WinHttpSettings", REG_BINARY, _winhttp_settings(server, ";".join(bypass))))

    def restore_proxy(self, state):
        self._did("restore_proxy", state)
        _restore_proxy(self.registry, state)

    def capture_start(self, path, size_mb):
        self._did("capture_start", path, size_mb)
        _capture_file(path, "capture file"), _capture_size(size_mb)

    def capture_stop(self):
        self._did("capture_stop")

    def capture_running(self):
        # Not recorded, like syn_sent: it is polled. ``capture_is_running`` is what the machine reports, a bool a
        # test changes between polls - a sample with admin rights can stop the capture.
        failure = self.fail.get("capture_running")
        if failure is not None:
            raise failure
        return bool(self.capture_is_running)

    def capture_to_pcapng(self, etl_path, out_path):
        self._did("capture_to_pcapng", etl_path, out_path)
        _capture_file(etl_path, "capture file"), _capture_file(out_path, "pcapng file")


# --------------------------------------------------------------------------------------------------
# What may be handed to the system
# --------------------------------------------------------------------------------------------------


def _index(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"not an adapter index: {str(value)[:20]!r}")
    return value


def _ipv4(value: Any, what: str = "address") -> str:
    try:
        if not isinstance(value, str):
            raise ValueError
        return str(ipaddress.IPv4Address(value))
    except ValueError:
        raise ValueError(f"not an IPv4 {what}: {str(value)[:40]!r}") from None


FAKE_INTERNET = ipaddress.IPv4Network("198.18.0.0/15")      # RFC 2544: routable nowhere


def _fake_internet_address(value: Any) -> str:
    """An address that may be added to the adapter by ``add_address``: one of the fake internet's own. A caller's
    mistake must not be able to put a real address, a public one least of all, on the machine's adapter."""
    address = _ipv4(value)
    if ipaddress.IPv4Address(address) not in FAKE_INTERNET:
        raise ValueError(f"{address} is not in {FAKE_INTERNET}: add_address only adds the fake internet's own addresses")
    return address


def _pid(pid: Any) -> int:
    """A process id as Windows has them: a positive integer of 32 bits (0 is the idle process, nobody's image)."""
    if isinstance(pid, bool) or not isinstance(pid, int) or not 0 < pid < 2 ** 32:
        raise ValueError(f"a pid must be a positive 32-bit integer, not {pid!r}")
    return pid


# Ending a sample's process (Ruling 196). Windows' own processes are never ended, whatever a tree names: the system's,
# its services' hosts, the shell's and Defender's and Sysmon's - one of these names whose image is under %SystemRoot%
# (``windows_own``; the name alone proves nothing, a sample can call itself svchost.exe, T1036.005, Ruling 198). A
# cmd.exe or powershell.exe the sample started is the sample's and is not among them.
WINDOWS_PROCESSES = frozenset((
    "system", "registry", "memory compression", "secure system", "smss.exe", "csrss.exe", "wininit.exe",
    "winlogon.exe", "services.exe", "lsass.exe", "lsaiso.exe", "svchost.exe", "explorer.exe", "dwm.exe",
    "fontdrvhost.exe", "sihost.exe", "taskhostw.exe", "taskhost.exe", "taskeng.exe", "ctfmon.exe", "spoolsv.exe",
    "wmiprvse.exe", "dllhost.exe", "runtimebroker.exe", "searchindexer.exe", "searchhost.exe", "searchapp.exe",
    "startmenuexperiencehost.exe", "shellexperiencehost.exe", "textinputhost.exe", "conhost.exe", "audiodg.exe",
    "wudfhost.exe", "msmpeng.exe", "nissrv.exe", "mpdefendercoreservice.exe", "securityhealthservice.exe",
    "smartscreen.exe", "sysmon.exe", "sysmon64.exe", "trustedinstaller.exe", "tiworker.exe", "winrshost.exe",
    "wsmprovhost.exe"))
LAST_SYSTEM_PID = 4             # 0 is the idle process, 4 the System process
TERMINATE_WAIT_MS = 5000        # how long an ended process is given to exit
TERMINATED, NOT_RUNNING, OTHER_IMAGE, OLDER = "terminated", "not_running", "other_image", "older"
WINDOWS_OWN = "windows_own"
SYSTEM_ROOT = os.environ.get("SystemRoot") or r"C:\Windows"


def _windows_path(value: Any) -> str:
    text = str(value or "").strip()
    for prefix in ("\\\\?\\", "\\??\\"):
        if text.startswith(prefix):
            text = text[len(prefix):]
    return ntpath.normcase(ntpath.normpath(text)) if text else ""


PROGRAM_DATA = os.environ.get("ProgramData") or r"C:\ProgramData"
PROGRAM_FILES = os.environ.get("ProgramFiles") or r"C:\Program Files"
# Where each of Windows' own programs lives: (folder, levels) - the image's folder is that folder itself (0), or one
# folder inside it (1: a package of SystemApps, a component of WinSxS, a version of Defender's platform). Nothing else
# counts: %SystemRoot%\Temp, \Tasks, \tracing, System32\Tasks or System32\spool\drivers\color are writable by users
# (the re-check of N1).
_SYSTEM = (("%SystemRoot%\\System32", 0), ("%SystemRoot%\\SysWOW64", 0))
_SYSTEM_APPS = (("%SystemRoot%\\SystemApps", 1),)
_DEFENDER = (("%ProgramData%\\Microsoft\\Windows Defender\\Platform", 1), ("%ProgramFiles%\\Windows Defender", 0))
WINDOWS_FOLDERS = dict(
    {name: _SYSTEM for name in (
        "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "lsaiso.exe",
        "svchost.exe", "dwm.exe", "fontdrvhost.exe", "sihost.exe", "taskhostw.exe", "taskhost.exe", "taskeng.exe",
        "ctfmon.exe", "spoolsv.exe", "dllhost.exe", "runtimebroker.exe", "searchindexer.exe", "conhost.exe",
        "audiodg.exe", "wudfhost.exe", "securityhealthservice.exe", "smartscreen.exe", "winrshost.exe",
        "wsmprovhost.exe")},
    **{"explorer.exe": (("%SystemRoot%", 0),) + _SYSTEM,
       "wmiprvse.exe": (("%SystemRoot%\\System32\\wbem", 0), ("%SystemRoot%\\SysWOW64\\wbem", 0)),
       "sysmon.exe": (("%SystemRoot%", 0),), "sysmon64.exe": (("%SystemRoot%", 0),),
       "trustedinstaller.exe": (("%SystemRoot%\\servicing", 0),),
       "tiworker.exe": (("%SystemRoot%\\WinSxS", 1),),
       "startmenuexperiencehost.exe": _SYSTEM_APPS, "shellexperiencehost.exe": _SYSTEM_APPS,
       "textinputhost.exe": _SYSTEM_APPS, "searchhost.exe": _SYSTEM_APPS, "searchapp.exe": _SYSTEM_APPS,
       "msmpeng.exe": _DEFENDER, "nissrv.exe": _DEFENDER, "mpdefendercoreservice.exe": _DEFENDER})
# Processes without an image file: QueryFullProcessImageNameW names them by a bare name.
_PSEUDO_PROCESSES = frozenset(("system", "registry", "memory compression", "secure system"))


def _folder(template: str) -> str:
    return _windows_path(template.replace("%SystemRoot%", SYSTEM_ROOT).replace("%ProgramData%", PROGRAM_DATA)
                         .replace("%ProgramFiles%", PROGRAM_FILES))


def windows_own(image: Any) -> bool:
    """Whether a process of the full image path ``image`` is one of Windows' own: one of ``WINDOWS_PROCESSES`` in
    exactly the folder it lives in (``WINDOWS_FOLDERS``: System32 and SysWOW64, %SystemRoot% itself for explorer.exe,
    a package of SystemApps, a component of WinSxS, Defender's platform), or a process without an image file (System,
    Registry). The same name anywhere else - a subfolder of System32 included - is not Windows' own (Ruling 198)."""
    path = _windows_path(image)
    if not path:
        return False
    if "\\" not in path and ":" not in path:
        return path in _PSEUDO_PROCESSES
    parent, name = ntpath.split(path)
    for template, levels in WINDOWS_FOLDERS.get(name, ()):
        folder = _folder(template)
        if levels == 0 and parent == folder:
            return True
        if levels == 1 and ntpath.dirname(parent) == folder and ntpath.basename(parent):
            return True
    return False


def _image_name(value: Any) -> str:
    return ntpath.basename(str(value or "")).strip().lower()


def _terminable(pid: Any, image: Any, since: Any) -> Tuple[int, str, float]:
    """``(pid, image, since)`` of a process that may be ended, or ``ValueError``: a pid of the system (0 to 4), an
    image that is no file name, a ``since`` that is no finite Unix time. Whether it is Windows' own is decided by the
    path the process has (``termination_check``), not by this name."""
    pid = _pid(pid)
    if pid <= LAST_SYSTEM_PID:
        raise ValueError(f"pid {pid} is the system's and is never ended")
    if not isinstance(image, str) or not image.strip() or len(image) > MAX_PATH_CHARS or "\0" in image:
        raise ValueError(f"the image of a process to end must be its file name, not {str(image)[:40]!r}")
    name = _image_name(image)
    if not name:
        raise ValueError(f"the image of a process to end must be its file name, not {str(image)[:40]!r}")
    if isinstance(since, bool) or not isinstance(since, (int, float)) or not math.isfinite(since):
        raise ValueError(f"since must be a Unix time, not {since!r}")
    return pid, name, float(since)


def termination_check(found_image: Any, found_started: Any, image: str, since: float) -> Optional[str]:
    """None when the process found at a pid is the one to end, else why not: ``OTHER_IMAGE`` (another program has
    the pid now, or its image could not be read), ``WINDOWS_OWN`` (its full path makes it one of Windows' own,
    ``windows_own``), ``OLDER`` (it started before ``since``, or when cannot be told)."""
    if _image_name(found_image) != _image_name(image):
        return OTHER_IMAGE
    if windows_own(found_image):
        return WINDOWS_OWN
    if isinstance(found_started, bool) or not isinstance(found_started, (int, float)) or found_started < since:
        return OLDER
    return None


def _ended(pid: int, outcome: str, image: Any = None, started: Any = None) -> Dict[str, Any]:
    return {"pid": pid, "outcome": outcome, "image": image or None,
            "started": float(started) if isinstance(started, (int, float)) and not isinstance(started, bool) else None}


def _tcp_ends(owner_ip: Any, owner_port: Any, peer_ip: Any, peer_port: Any) -> Tuple[Any, Any]:
    ips = []
    for value in (owner_ip, peer_ip):
        try:
            if not isinstance(value, str):
                raise ValueError
            ips.append(ipaddress.ip_address(value))
        except ValueError:
            raise ValueError(f"not an IP address: {str(value)[:40]!r}") from None
    for value in (owner_port, peer_port):
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 65535:
            raise ValueError(f"not a port: {str(value)[:20]!r}")
    return ips[0], ips[1]


def _syn_sent_row(local_ip: Any, local_port: Any, remote_ip: Any, remote_port: Any,
                  pid: Any) -> Tuple[str, int, str, int, Optional[int]]:
    _ipv4(local_ip), _ipv4(remote_ip)
    _tcp_ends(local_ip, local_port, remote_ip, remote_port)
    if pid is not None and (isinstance(pid, bool) or not isinstance(pid, int) or not 0 <= pid <= 0xFFFFFFFF):
        raise ValueError(f"not a pid: {str(pid)[:20]!r}")
    return (local_ip, local_port, remote_ip, remote_port, None if pid == IDLE_PID else pid)


def _listener_row(local_ip: Any, local_port: Any, pid: Any) -> Tuple[str, int, Optional[int]]:
    _ipv4(local_ip)
    if isinstance(local_port, bool) or not isinstance(local_port, int) or not 0 <= local_port <= 65535:
        raise ValueError(f"not a port: {str(local_port)[:20]!r}")
    if pid is not None and (isinstance(pid, bool) or not isinstance(pid, int) or not 0 <= pid <= 0xFFFFFFFF):
        raise ValueError(f"not a pid: {str(pid)[:20]!r}")
    return (local_ip, local_port, None if pid == IDLE_PID else pid)


def _metric(value: Any, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 0xFFFFFFFF:
        raise ValueError(f"not a {what}: {str(value)[:20]!r}")
    return value


def _default_route(row: Any) -> Dict[str, Any]:
    """One default route as ``default_routes`` answers it, checked: what Windows cannot report is a ``ValueError``."""
    if not isinstance(row, dict):
        raise ValueError("not a route: %r" % (str(row)[:40],))
    alias = row.get("alias")
    if alias is not None and not isinstance(alias, str):
        raise ValueError("not an interface alias: %r" % (str(alias)[:40],))
    route_metric = _metric(row.get("route_metric"), "route metric")
    interface_metric = _metric(row.get("interface_metric"), "interface metric")
    return {"index": _index(row.get("index")), "alias": alias or "", "next_hop": _ipv4(row.get("next_hop"), "next hop"),
            "route_metric": route_metric, "interface_metric": interface_metric,
            "metric": route_metric + interface_metric}


def note_path(name: str, beside: str, windows: Optional[bool] = None) -> str:
    """Where a note of the fake internet (``session_adapter.json``, ``session_ca.json``) is kept by default. On Windows
    ``%ProgramData%\\TDC\\network\\<name>``, outside the web UI's folder: a redeploy kills the web UI and deletes that
    folder, and with it the only record of what a session it killed changed. Elsewhere (the host, the tests) beside
    the module ``beside``, where .gitignore keeps it out of the repository. ``windows`` None asks the machine."""
    if windows is None:
        windows = _is_windows()
    if windows:
        return ntpath.join(os.environ.get("ProgramData") or "C:\\ProgramData", "TDC", "network", name)
    return os.path.join(os.path.dirname(os.path.abspath(beside)), name)


def _parts(path: str) -> List[str]:
    return [p for p in re.split(r"[\\/]+", path) if p]


def _abs_paths(value: Any) -> List[str]:
    """1 to 8 absolute paths, Windows' or the host's (the tests'), without a NUL."""
    if not isinstance(value, list) or not 1 <= len(value) <= 8:
        raise ValueError("not a list of 1 to 8 paths: %r" % (str(value)[:60],))
    for path in value:
        if not isinstance(path, str) or not path or "\0" in path or len(path) > 1000 \
                or not (ntpath.isabs(path) or os.path.isabs(path)):
            raise ValueError("not an absolute path: %r" % (str(path)[:60],))
    return list(value)


def _note_dirs(value: Any) -> List[str]:
    """Absolute paths of a ``TDC`` folder or of its ``network`` folder, and nothing else: an access list replaced on
    another folder (a drive, ProgramData, Windows) would take it from everyone who needs it."""
    paths = _abs_paths(value)
    for path in paths:
        tail = [p.lower() for p in _parts(path)][-2:]
        if not (tail[-1:] == ["tdc"] or tail == ["tdc", "network"]):
            raise ValueError("not a folder of the notes (...\\TDC or ...\\TDC\\network): %r" % (path[:60],))
    return paths


def _windows_subject(pem: Any) -> str:
    """A certificate's subject as Windows writes it (most specific first, a value with a comma in quotes); "" for
    what is not a certificate. For the fake: the real store's answer is Windows' own."""
    try:
        from cryptography import x509
        names = x509.load_pem_x509_certificate(pem.encode("ascii")).subject.rdns
    except Exception:       # noqa: BLE001 - the fake holds what a test put in
        return ""
    keys = {"commonName": "CN", "organizationName": "O", "organizationalUnitName": "OU", "countryName": "C",
            "localityName": "L", "stateOrProvinceName": "S"}
    out = []
    for rdn in reversed(list(names)):
        for attribute in rdn:
            value = str(attribute.value)
            if re.search(r'[,+="<>#;]', value):
                value = '"%s"' % value.replace('"', '""')
            out.append("%s=%s" % (keys.get(attribute.oid._name, attribute.oid.dotted_string), value))
    return ", ".join(out)


def _untrusted(entry: Dict[str, Any], what: str) -> Optional[str]:
    if entry["owner"] not in TRUSTED_SIDS:
        return "%s %s is owned by %s, not by SYSTEM or Administrators" % (what, entry["path"], entry["owner"])
    others = [w for w in entry["writers"] if w not in TRUSTED_SIDS]
    if others:
        return "%s %s may be written by %s, not only by SYSTEM and Administrators" % (what, entry["path"],
                                                                                    ", ".join(others))
    return None


def _in_note_layout(folder: str) -> bool:
    return [p.lower() for p in _parts(folder)][-2:] == [d.lower() for d in NOTE_DIRS]


_trusted_notes: "weakref.WeakKeyDictionary[Any, Dict[str, Any]]" = weakref.WeakKeyDictionary()
_trusted_dirs: "weakref.WeakKeyDictionary[Any, set]" = weakref.WeakKeyDictionary()
_REPARSE_POINT = 0x400              # FILE_ATTRIBUTE_REPARSE_POINT: a junction or a symbolic link


class UntrustedNote(SystemOpsError):
    """A note that must not be believed (``read_note``); the text says why."""


def _is_link(path: str) -> Optional[bool]:
    """Whether ``path`` itself is a link (a junction, a symbolic link: any reparse point), not following it; None
    when there is nothing there."""
    try:
        st = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & _REPARSE_POINT)


def _link(what: str, path: str) -> UntrustedNote:
    return UntrustedNote("%s %s is a link (a reparse point), not one TDC made: it is not followed" % (what, path))


def _identity(st: Any) -> Tuple[int, int, int, int]:
    return (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size)


def _check_note(entry: Dict[str, Any], path: str) -> None:
    if entry["reparse"]:
        raise _link("the note", path)
    if not entry["exists"]:
        raise UntrustedNote("the note %s changed while it was checked" % path)
    why = _untrusted(entry, "the note")
    if why is not None:
        raise UntrustedNote(why)


def _held_by_adapter_note(ops: Any, folder: str, path: str, loose: List[Dict[str, Any]]) -> Optional[str]:
    """The adapter note beside ``path`` when repairing the ``loose`` folders would make it pass (every foreign writer
    it has would go with theirs), else None. Only that note counts: the CA note's step removes nothing but TDC session
    CAs, and a note with an entry of its own for someone else stays refused after a repair."""
    beside = os.path.join(folder, NOTE_NAMES[0])
    if beside == path or not os.path.lexists(beside):
        return None
    entry = ops.path_security([beside])[0]
    handed = {w for where in loose for w in where["writers"] if w not in TRUSTED_SIDS}
    foreign = {w for w in entry["writers"] if w not in TRUSTED_SIDS}
    if entry["exists"] and not entry["reparse"] and foreign and foreign <= handed:
        return beside
    return None


def read_note(ops: Any, path: str) -> Optional[str]:
    """The text of the note at ``path``, or None when there is none, read only when it may be believed: it, its folder
    and the folder above are no links (junctions, symbolic links - a user may make one in ProgramData, and both
    Python's own look, ``lstat``, and ``path_security`` say so without following it), are owned by SYSTEM or
    Administrators, and no one else may write them. A sample that plants an adapter note gets its addressing (its DNS)
    restored, and one that plants a CA note gets a trusted root of its choosing deleted.

    The folders are checked whether or not a note is there, and a folder of the notes (``...\\TDC\\network`` or the
    ``TDC`` above it) that TDC owns but lets others write is repaired at once (``secure_dirs``) instead of being refused
    for ever. The note is judged by who could write it before that repair (the repair hands the protected list down to
    its inherited entries), so a note others could write is refused and the folder is left as it was found; after the
    repair the note is asked about again only to see that it is still there and still no link. The file read is the
    file checked: its identity when it was found (``lstat``) must be that of the handle that is read (``fstat``), or
    it changed while it was checked and is refused. Found trusted, the folders are not asked about again (only SYSTEM
    and Administrators can change them), nor the note until it changes (each ask costs a PowerShell run).

    ``UntrustedNote`` for a note or folder that must not be believed; ``SystemOpsError`` when who owns and may write
    them cannot be read; ``OSError`` or ``ValueError`` when the note cannot be read."""
    folder = os.path.dirname(path)
    parent = os.path.dirname(folder)
    for where in (parent, folder):
        if _is_link(where):
            raise _link("the folder", where)
    try:
        before = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        before = None
    if before is not None and (stat.S_ISLNK(before.st_mode)
                               or getattr(before, "st_file_attributes", 0) & _REPARSE_POINT):
        raise _link("the note", path)
    dirs = _trusted_dirs.setdefault(ops, set())
    notes = _trusted_notes.setdefault(ops, {})
    dirs_known = folder in dirs
    note_known = before is not None and notes.get(path) == _identity(before)
    if not dirs_known or (before is not None and not note_known):
        ask_note = before is not None and not note_known
        asked = ([] if dirs_known else [parent, folder]) + ([path] if ask_note else [])
        found = {entry["path"]: entry for entry in ops.path_security(asked)}
        if not dirs_known:
            repair = []
            for where in (parent, folder):
                entry = found[where]
                if not entry["exists"]:
                    return None         # no folder of the notes yet: nothing in it to believe
                if entry["reparse"]:
                    raise _link("the folder", where)
                why = _untrusted(entry, "the folder")
                if why is None:
                    continue
                if entry["owner"] not in TRUSTED_SIDS or not _in_note_layout(folder):
                    raise UntrustedNote(why)
                repair.append(where)
        if ask_note:
            # Judged as it was found, before any repair: the repair hands the folder's protected list down to the
            # note's inherited entries, so a note others could write until then would pass a second look.
            _check_note(found[path], path)
        if not dirs_known:
            if repair:
                # The repair would hand the protected list down to the adapter note beside this one, which would then
                # pass at its own read although others could write it until now: the folder is left as it was found.
                # Only the adapter note counts (the CA note's step removes nothing but TDC session CAs), and only when
                # the repair would remove every foreign writer it has (one of its own entries stays and refuses it).
                held = _held_by_adapter_note(ops, folder, path, [found[where] for where in repair])
                if held is not None:
                    try:
                        print("[network] %s lets others write and so does the adapter note %s in it: not repaired, "
                              "so that note stays refused; %s is read as it is" % (" and ".join(repair), held, path))
                    except Exception:       # noqa: BLE001 - a log line must not fail the read
                        pass
                else:
                    ops.secure_dirs(repair)
                    try:
                        print("[network] %s let others write: its access list is SYSTEM's and Administrators' again"
                              % " and ".join(repair))
                    except Exception:       # noqa: BLE001 - a log line must not fail the read
                        pass
                    if ask_note:
                        again = ops.path_security([path])[0]        # only: is it still there, and still no link
                        if again["reparse"]:
                            raise _link("the note", path)
                        if not again["exists"]:
                            raise UntrustedNote("the note %s changed while it was checked" % path)
                    dirs.add(folder)
            else:
                dirs.add(folder)
    if before is None:
        return None
    with open(path, "r", encoding="utf-8") as f:
        if _identity(os.fstat(f.fileno())) != _identity(before):
            raise UntrustedNote("the note %s changed while it was checked: the file opened is not the one checked"
                                % path)
        text = f.read()
    notes[path] = _identity(before)
    return text


def secure_note_dir(ops: Any, path: str) -> None:
    """Before a note is first written: make its folder and the one above (``...\\TDC\\network`` and ``...\\TDC``)
    folders only SYSTEM and Administrators may write (``secure_dirs``, which refuses a link and a folder someone else
    owns). A note outside that layout (a test's own path) is written where it is, as before. Once per folder and
    machine. Not while the adapter note beside it is one the repair would make pass (``_held_by_adapter_note``): the
    note is then written where it is, into a loose folder, and is not believed at its next read."""
    folder = os.path.dirname(path)
    if not _in_note_layout(folder):
        return
    dirs = _trusted_dirs.setdefault(ops, set())
    if folder in dirs:
        return
    if path != os.path.join(folder, NOTE_NAMES[0]) and os.path.lexists(os.path.join(folder, NOTE_NAMES[0])):
        loose = [entry for entry in ops.path_security([os.path.dirname(folder), folder])
                 if entry["exists"] and not entry["reparse"] and entry["owner"] in TRUSTED_SIDS
                 and _untrusted(entry, "the folder") is not None]
        if loose and _held_by_adapter_note(ops, folder, path, loose) is not None:
            return      # written where it is: the repair would make the refused adapter note beside it pass
    ops.secure_dirs([os.path.dirname(folder), folder])
    dirs.add(folder)


def note_written(ops: Any, path: str) -> None:
    """The note at ``path`` was just written by TDC into a folder found or made secure: it is trusted as it is now,
    without asking again."""
    if os.path.dirname(path) not in _trusted_dirs.get(ops, ()):
        return
    try:
        st = os.lstat(path)
    except OSError:
        return
    _trusted_notes.setdefault(ops, {})[path] = _identity(st)


def _mask(value: Any) -> str:
    try:
        if not isinstance(value, str):
            raise ValueError
        return str(ipaddress.IPv4Network("0.0.0.0/" + value).netmask)
    except ValueError:
        raise ValueError(f"not an IPv4 netmask: {str(value)[:40]!r}") from None


def _servers(value: Any) -> Optional[List[str]]:
    if value is None:
        return None
    if isinstance(value, str) or not hasattr(value, "__iter__"):
        raise ValueError("dns must be a list of addresses")
    return [_ipv4(v, "dns server") for v in value]


def _dns_list(value: Any) -> List[str]:
    """The servers of ``set_dns``: a list, possibly empty. ``None`` means "leave them" for ``set_static`` and is not
    a thing to set here."""
    servers = _servers(value)
    if servers is None:
        raise ValueError("dns must be a list of addresses")
    return servers


def _rule_name(value: Any) -> str:
    if not isinstance(value, str) or not _RULE_NAME.fullmatch(value) or value.startswith(FIREWALL_TAB_PREFIX):
        raise ValueError(f"not a rule name of the fake internet (TDC-..., not TDC-FW-): {str(value)[:60]!r}")
    return value


def _rule_prefix(value: Any) -> str:
    if not isinstance(value, str) or not _RULE_NAME.fullmatch(value):
        raise ValueError(f"not a rule prefix of the fake internet (TDC-...): {str(value)[:60]!r}")
    if value.startswith(FIREWALL_TAB_PREFIX) or FIREWALL_TAB_PREFIX.startswith(value):
        raise ValueError(f"{value!r} would reach the rules of the FIREWALL tab (TDC-FW-)")
    return value


def _thumbprint(value: Any) -> str:
    if not isinstance(value, str) or not _THUMBPRINT.fullmatch(value):
        raise ValueError(f"not a SHA-1 thumbprint: {str(value)[:60]!r}")
    return value.upper()


def thumbprint_of(pem: Any) -> str:
    """The thumbprint Windows shows for a certificate: SHA-1 of its DER form, upper-case hex, no spaces.

    One certificate only. Raises ``ValueError`` for anything that is not one."""
    text = pem.decode("ascii", "strict") if isinstance(pem, (bytes, bytearray)) else pem
    try:
        der = ssl.PEM_cert_to_DER_cert(text.strip())
    except Exception:
        raise ValueError("not a PEM certificate") from None
    if not der:
        raise ValueError("not a PEM certificate")
    return hashlib.sha1(der).hexdigest().upper()


def _capture_file(value: Any, what: str) -> str:
    """A file the capture is given on a command line: text, no NUL, and nothing pktmon would read as an option of
    its own (``--file-name --out`` would make the next argument the file name). Checked before anything is run, like
    every other value that reaches a command line here."""
    if not isinstance(value, str) or not value.strip() or "\0" in value or len(value) > MAX_PATH_CHARS \
            or value.strip().startswith("-"):
        raise ValueError(f"not a path of the {what}: {str(value)[:60]!r}")
    return value


def _capture_size(value: Any) -> int:
    """The megabytes of the capture file's limit: a positive integer. Anything else would reach pktmon as a word it
    does not read as a number, or as no limit at all."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"not a size of the capture file in MB: {str(value)[:20]!r}")
    return value


_DIRECTIONS = {"in": "Inbound", "inbound": "Inbound", "out": "Outbound", "outbound": "Outbound"}
_ACTIONS = {"allow": "Allow", "block": "Block"}
_PROTOCOLS = {"tcp": "TCP", "udp": "UDP", "any": None}
_SPEC_KEYS = ("direction", "action", "program", "protocol", "remote_address", "local_address", "remote_port",
              "local_port")
MAX_PATH_CHARS = 4096


def _many(value: Any, what: str) -> list:
    items = list(value) if isinstance(value, (list, tuple)) else [value]
    if not items:
        raise ValueError(f"{what} is an empty list: leave it out for 'any'")
    return items


def _rule_address(value: Any) -> str:
    """An address, a ``a/n`` network or an ``a-b`` range, IPv4 or IPv6: the forms ``-RemoteAddress`` takes that
    say exactly which addresses, and none of its keywords."""
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(f"not an address: {str(value)[:40]!r}")
    try:
        if "-" in value:
            low, _, high = value.partition("-")
            a, b = ipaddress.ip_address(low), ipaddress.ip_address(high)
            if a.version != b.version or a > b:
                raise ValueError
        elif "/" in value:
            ipaddress.ip_network(value, strict=False)
        else:
            ipaddress.ip_address(value)
    except ValueError:
        raise ValueError(f"not an address, network or range: {str(value)[:40]!r}") from None
    return value


def _rule_port(value: Any) -> str:
    """A port or an ``a-b`` range of ports as the text ``-LocalPort`` takes, never one of its keywords."""
    text = str(value) if isinstance(value, int) and not isinstance(value, bool) else value
    if not isinstance(text, str) or not re.fullmatch(r"[0-9]{1,5}(-[0-9]{1,5})?", text):
        raise ValueError(f"not a port or port range: {str(value)[:20]!r}")
    numbers = [int(n) for n in text.split("-")]
    if any(not 1 <= n <= 65535 for n in numbers) or numbers != sorted(numbers):
        raise ValueError(f"not a port or port range: {text!r}")
    return text


def _rule_program(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("program must be a path")
    text = value.strip()
    if not text or len(text) > MAX_PATH_CHARS or text.startswith("-") \
            or any(ord(c) < 32 or ord(c) == 127 for c in text):
        raise ValueError("program is not a usable path")
    return text


def _rule_spec(spec: Any) -> Dict[str, Any]:
    """``spec`` as the payload of the script: what is there, spelled the way ``New-NetFirewallRule`` wants it.

    ``action`` is required (``"allow"`` or ``"block"``). ``direction`` is ``"out"`` unless it says ``"in"``.
    ``protocol`` is ``"tcp"``, ``"udp"`` or ``"any"``. ``program`` is a path. ``remote_address`` and
    ``local_address`` are an address, a network ``a/n`` or a range ``a-b``, or a list of them; ``remote_port`` and
    ``local_port`` a port or a range ``a-b``, or a list of them. Anything left out means "any". Anything else is
    refused, so that a key that is not understood does not silently widen a rule.
    """
    if not isinstance(spec, dict):
        raise ValueError("a rule spec is a dict")
    unknown = sorted(set(spec) - set(_SPEC_KEYS))
    if unknown:
        raise ValueError(f"unknown rule spec key: {unknown[0]!r}")
    action = _ACTIONS.get(str(spec.get("action")).lower()) if isinstance(spec.get("action"), str) else None
    if action is None:
        raise ValueError("a rule needs an action, allow or block")
    direction = _DIRECTIONS.get(str(spec.get("direction", "out")).lower()) \
        if isinstance(spec.get("direction", "out"), str) else None
    if direction is None:
        raise ValueError(f"direction is in or out, not {str(spec.get('direction'))[:20]!r}")
    out: Dict[str, Any] = {"direction": direction, "action": action}
    if "protocol" in spec:
        key = str(spec["protocol"]).lower() if isinstance(spec["protocol"], str) else None
        if key not in _PROTOCOLS:
            raise ValueError(f"protocol is tcp, udp or any, not {str(spec['protocol'])[:20]!r}")
        if _PROTOCOLS[key]:
            out["protocol"] = _PROTOCOLS[key]
    if "program" in spec:
        out["program"] = _rule_program(spec["program"])
    for key in ("remote_address", "local_address"):
        if key in spec:
            out[key] = [_rule_address(v) for v in _many(spec[key], key)]
    for key in ("remote_port", "local_port"):
        if key in spec:
            out[key] = [_rule_port(v) for v in _many(spec[key], key)]
    return out


# --------------------------------------------------------------------------------------------------
# The TCP table (ctypes, iphlpapi)
# --------------------------------------------------------------------------------------------------


class _TcpRowOwnerPid(ctypes.Structure):
    """MIB_TCPROW_OWNER_PID. Addresses are in network byte order in memory; a port is in the low 16 bits, network
    byte order. Fixed-width fields, not ``wintypes.DWORD``: that is ``c_ulong`` and 8 bytes wide on the macOS and
    Linux hosts these tests run on."""
    _fields_ = [("state", ctypes.c_uint32), ("local_addr", ctypes.c_uint32), ("local_port", ctypes.c_uint32),
                ("remote_addr", ctypes.c_uint32), ("remote_port", ctypes.c_uint32),
                ("owning_pid", ctypes.c_uint32)]


_ROW_SIZE = ctypes.sizeof(_TcpRowOwnerPid)

_iphlpapi = None
if os.name == "nt":
    _iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
    _iphlpapi.GetExtendedTcpTable.restype = ctypes.c_uint32
    _iphlpapi.GetExtendedTcpTable.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32), ctypes.c_int,
                                              ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]


PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
IMAGE_PATH_MAX = 32768          # characters: the longest path QueryFullProcessImageNameW can give
_kernel32 = None
if os.name == "nt":
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.OpenProcess.restype = ctypes.c_void_p
    _kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    _kernel32.QueryFullProcessImageNameW.restype = ctypes.c_int
    _kernel32.QueryFullProcessImageNameW.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_wchar_p,
                                                     ctypes.POINTER(ctypes.c_uint32)]
    _kernel32.CloseHandle.argtypes = [ctypes.c_void_p]


def _win_error(code: int, what: str) -> SystemOpsError:
    fmt = getattr(ctypes, "FormatError", None)
    text = fmt(code).strip() if fmt else f"error {code}"
    return SystemOpsError(f"{what} failed ({code}): {text}")


def _port(raw: int) -> int:
    return ((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF)


def _address(raw: int) -> str:
    return str(ipaddress.IPv4Address(struct.pack("=I", raw)))


def read_tcp_table() -> bytes:
    """The IPv4 TCP table as ``GetExtendedTcpTable`` writes it: a count and that many ``_TcpRowOwnerPid``.

    The call answers 122 (insufficient buffer) with the size it needs, and the table can grow between that answer
    and the next call, so it is asked again with some room until it fits. That return value is the error code
    itself; it is not in ``GetLastError``."""
    if _iphlpapi is None:
        raise SystemOpsError("the TCP table needs Windows (iphlpapi)")
    size = ctypes.c_uint32(0)
    buf = None
    for _ in range(TCP_TABLE_RETRIES):
        code = _iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(size), 0, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
        if code == 0:
            return buf.raw[:size.value]
        if code != ERROR_INSUFFICIENT_BUFFER:
            raise _win_error(code, "GetExtendedTcpTable")
        size = ctypes.c_uint32(size.value + TCP_TABLE_SLACK)
        buf = ctypes.create_string_buffer(size.value)
    raise SystemOpsError("GetExtendedTcpTable failed: the table kept growing")


def read_process_image(pid: int) -> str:
    """The image of a running process: ``OpenProcess`` with ``PROCESS_QUERY_LIMITED_INFORMATION`` (which a process
    of another user, and most protected ones, grant an administrator) and ``QueryFullProcessImageNameW``, two calls
    and no process started. "" when the process cannot be opened (it has ended, or access is denied) or its name
    not read; off Windows a ``SystemOpsError``, since "no image" must not be the answer to "could not look"."""
    if _kernel32 is None:
        raise SystemOpsError("the image of a process needs Windows (kernel32)")
    handle = _kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return ""
    try:
        buf = ctypes.create_unicode_buffer(IMAGE_PATH_MAX)
        size = ctypes.c_uint32(IMAGE_PATH_MAX)
        if _kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
            return buf.value
        return ""
    finally:
        _kernel32.CloseHandle(handle)


PROCESS_TERMINATE = 0x0001
SYNCHRONIZE = 0x00100000
ERROR_INVALID_PARAMETER = 87    # OpenProcess's answer for a pid no process has
WAIT_OBJECT_0 = 0
_EPOCH_AS_FILETIME = 116444736000000000     # 1970-01-01 in 100 ns units since 1601-01-01


class _FileTime(ctypes.Structure):
    _fields_ = [("low", ctypes.c_uint32), ("high", ctypes.c_uint32)]


if _kernel32 is not None:
    _kernel32.GetProcessTimes.restype = ctypes.c_int
    _kernel32.GetProcessTimes.argtypes = [ctypes.c_void_p] + [ctypes.POINTER(_FileTime)] * 4
    _kernel32.TerminateProcess.restype = ctypes.c_int
    _kernel32.TerminateProcess.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    _kernel32.WaitForSingleObject.restype = ctypes.c_uint32
    _kernel32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]


class _Kernel32Processes:
    """The kernel32 calls ``end_process`` makes, one method each (a test gives its own object)."""

    def __init__(self):
        if _kernel32 is None:
            raise SystemOpsError("ending a process needs Windows (kernel32)")

    @staticmethod
    def _open(pid, access):
        handle = _kernel32.OpenProcess(access, False, pid)
        if handle:
            return handle
        code = ctypes.get_last_error()
        if code == ERROR_INVALID_PARAMETER:
            return None
        raise _win_error(code, "OpenProcess(%d)" % pid)

    def open(self, pid):
        """A handle that may only read and wait for ``pid`` (which a protected process grants); None when no process
        has the pid."""
        return self._open(pid, PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE)

    def open_terminate(self, pid):
        """A handle that may end and wait for ``pid``, asked only once it was found to be the sample's."""
        handle = self._open(pid, PROCESS_TERMINATE | SYNCHRONIZE)
        if handle is None:
            raise SystemOpsError("OpenProcess(%d) for ending it found no process" % pid)
        return handle

    def exited(self, handle):
        return _kernel32.WaitForSingleObject(handle, 0) == WAIT_OBJECT_0

    def image(self, handle):
        buf = ctypes.create_unicode_buffer(IMAGE_PATH_MAX)
        size = ctypes.c_uint32(IMAGE_PATH_MAX)
        if not _kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
            raise _win_error(ctypes.get_last_error(), "QueryFullProcessImageNameW")
        return buf.value

    def started(self, handle):
        times = [_FileTime() for _ in range(4)]
        if not _kernel32.GetProcessTimes(handle, *(ctypes.byref(t) for t in times)):
            raise _win_error(ctypes.get_last_error(), "GetProcessTimes")
        created = (times[0].high << 32) | times[0].low
        return (created - _EPOCH_AS_FILETIME) / 1e7

    def terminate(self, handle):
        if not _kernel32.TerminateProcess(handle, 1):
            raise _win_error(ctypes.get_last_error(), "TerminateProcess")

    def wait(self, handle, ms):
        return _kernel32.WaitForSingleObject(handle, ms) == WAIT_OBJECT_0

    def close(self, handle):
        _kernel32.CloseHandle(handle)


def end_process(pid: int, image: str, since: float, api: Any = None) -> Dict[str, Any]:
    """``SystemOps.terminate_process`` on Windows, for what ``_terminable`` let through: the process opened by its
    pid with a handle that only reads (which a protected service host grants), its image and start time read from
    it and checked (``termination_check``: Windows' own, another program's now), and only then a second handle asked
    for ending it, while the first is held, so the pid cannot change hands between the check and the end (Windows
    does not reuse a pid while a handle to its process is open). No program is started and no command line is made."""
    api = api if api is not None else _Kernel32Processes()
    handle = api.open(pid)
    if handle is None:
        return _ended(pid, NOT_RUNNING)
    try:
        if api.exited(handle):
            return _ended(pid, NOT_RUNNING)
        found, started = api.image(handle), api.started(handle)
        outcome = termination_check(found, started, image, since)
        if outcome is not None:
            return _ended(pid, outcome, found, started)
        ending = api.open_terminate(pid)
        try:
            api.terminate(ending)
            if not api.wait(ending, TERMINATE_WAIT_MS):
                raise SystemOpsError("pid %d (%s) still runs %d ms after it was ended"
                                     % (pid, image, TERMINATE_WAIT_MS))
        finally:
            api.close(ending)
        return _ended(pid, TERMINATED, found, started)
    finally:
        api.close(handle)


def parse_tcp_table(raw: bytes) -> List[Tuple[int, str, int, str, int, int]]:
    """``[(state, local_ip, local_port, remote_ip, remote_port, pid)]`` of the table ``read_tcp_table`` returns.

    A table that ends inside a row is an error and not a shorter table: a row that is missing is an owner that
    cannot be found, and "nobody owns it" must not be the answer to "could not read it"."""
    if len(raw) < 4:
        raise SystemOpsError("the TCP table is shorter than its header")
    (count,) = struct.unpack_from("<I", raw, 0)
    if len(raw) < 4 + count * _ROW_SIZE:
        raise SystemOpsError(f"the TCP table says {count} rows but holds only {(len(raw) - 4) // _ROW_SIZE}")
    rows = []
    for n in range(count):
        row = _TcpRowOwnerPid.from_buffer_copy(raw, 4 + n * _ROW_SIZE)
        rows.append((row.state, _address(row.local_addr), _port(row.local_port), _address(row.remote_addr),
                     _port(row.remote_port), row.owning_pid))
    return rows


# --------------------------------------------------------------------------------------------------
# PowerShell: the one script
# --------------------------------------------------------------------------------------------------

# The only text that reaches PowerShell as code. ``@@PAYLOAD@@`` is replaced by base64 (A-Z a-z 0-9 + / =), which
# cannot leave the single quotes around it. Written for PowerShell 5.1, what Windows ships.
#
# Errors: with $ErrorActionPreference Stop every failure ends in the catch, which writes its first line to stderr
# and exits 1. (Anything else on stderr under -EncodedCommand would be CLIXML.) Output is one JSON object.
#
# 'read' is what ``read_addressing`` needs and the cmdlets give: the DHCP flag, the addresses with the prefix
# length and SkipAsSource, the default gateway, the DNS servers in force, and - separately - the DNS servers that are
# *configured*. The registry value NameServer of the interface is non-empty exactly when DNS is static; whether it is
# is the one thing Get-DnsClientServerAddress does not say, and restoring DNS to DHCP or to a static list depends on
# it. Link-local addresses (the 169.254 a DHCP client falls back on) are not the adapter's configuration.
#
# 'add_rule' writes the rule for all profiles, then reads it back and fails when it is not enabled, and says which
# profiles are off: New-NetFirewallRule succeeds on a profile that is switched off and the rule then bites nothing.
_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
try {
    $p = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('@@PAYLOAD@@')) | ConvertFrom-Json
    switch ($p.op) {
        'read' {
            $i = [int]$p.index
            $ipif = Get-NetIPInterface -InterfaceIndex $i -AddressFamily IPv4
            $addresses = @(Get-NetIPAddress -InterfaceIndex $i -AddressFamily IPv4 |
                Where-Object { $_.SuffixOrigin -ne 'Link' } |
                ForEach-Object { [ordered]@{ address = [string]$_.IPAddress; prefix = [int]$_.PrefixLength;
                                             skip_as_source = [bool]$_.SkipAsSource } })
            $route = Get-NetRoute -InterfaceIndex $i -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' `
                -ErrorAction SilentlyContinue | Sort-Object -Property RouteMetric | Select-Object -First 1
            $gateway = $null
            if ($route -and $route.NextHop -and ([string]$route.NextHop -ne '0.0.0.0')) { $gateway = [string]$route.NextHop }
            $dns = @(Get-DnsClientServerAddress -InterfaceIndex $i -AddressFamily IPv4 |
                ForEach-Object { $_.ServerAddresses } | ForEach-Object { [string]$_ })
            $guid = [string](Get-NetAdapter -InterfaceIndex $i).InterfaceGuid
            $key = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\' + $guid
            $ns = [string](Get-ItemProperty -LiteralPath $key -Name NameServer -ErrorAction SilentlyContinue).NameServer
            $static = @($ns -split '[,\s]+' | Where-Object { $_ })
            ConvertTo-Json -Compress -Depth 5 -InputObject ([ordered]@{
                dhcp = ([string]$ipif.Dhcp -eq 'Enabled'); addresses = $addresses; gateway = $gateway
                dns = $dns; dns_static = $static })
        }
        'add_rule' {
            $s = $p.spec
            $a = @{ Name = [string]$p.name; DisplayName = [string]$p.name; Direction = [string]$s.direction
                    Action = [string]$s.action; Enabled = 'True'; Profile = 'Any' }
            if ($s.program) { $a['Program'] = [string]$s.program }
            if ($s.protocol) { $a['Protocol'] = [string]$s.protocol }
            if ($s.remote_address) { $a['RemoteAddress'] = @($s.remote_address | ForEach-Object { [string]$_ }) }
            if ($s.local_address) { $a['LocalAddress'] = @($s.local_address | ForEach-Object { [string]$_ }) }
            if ($s.remote_port) { $a['RemotePort'] = @($s.remote_port | ForEach-Object { [string]$_ }) }
            if ($s.local_port) { $a['LocalPort'] = @($s.local_port | ForEach-Object { [string]$_ }) }
            New-NetFirewallRule @a | Out-Null
            $rule = Get-NetFirewallRule -Name ([string]$p.name)
            if ([string]$rule.Enabled -ne 'True') { throw "$($p.name) was written but is not enabled" }
            $off = @(Get-NetFirewallProfile -All | Where-Object { [string]$_.Enabled -ne 'True' } |
                ForEach-Object { [string]$_.Name })
            ConvertTo-Json -Compress -InputObject ([ordered]@{ profiles_off = $off })
        }
        'profile' {
            $c = @(Get-NetConnectionProfile -InterfaceIndex ([int]$p.index) -ErrorAction SilentlyContinue) |
                Select-Object -First 1
            $category = $null
            if ($c) { $category = [string]$c.NetworkCategory }
            ConvertTo-Json -Compress -InputObject ([ordered]@{ category = $category })
        }
        'rule_state' {
            $rule = @(Get-NetFirewallRule -Name ([string]$p.name) -ErrorAction SilentlyContinue) | Select-Object -First 1
            $present = $false; $enabled = $false; $action = $null
            if ($rule) { $present = $true; $enabled = ([string]$rule.Enabled -eq 'True'); $action = [string]$rule.Action }
            $off = @(Get-NetFirewallProfile -All | Where-Object { [string]$_.Enabled -ne 'True' } |
                ForEach-Object { [string]$_.Name })
            $c = @(Get-NetConnectionProfile -InterfaceIndex ([int]$p.index) -ErrorAction SilentlyContinue) |
                Select-Object -First 1
            $category = $null
            if ($c) { $category = [string]$c.NetworkCategory }
            ConvertTo-Json -Compress -InputObject ([ordered]@{ present = $present; enabled = $enabled
                action = $action; profiles_off = $off; category = $category })
        }
        'remove_rules' {
            $found = @(Get-NetFirewallRule -Name (([string]$p.prefix) + '*') -ErrorAction SilentlyContinue)
            if ($found.Count -gt 0) { $found | Remove-NetFirewallRule }
            ConvertTo-Json -Compress -InputObject ([ordered]@{ removed = $found.Count })
        }
        'default_routes' {
            # No default route is the one error let through ("No matching MSFT_NetRoute objects"); any other failure of
            # the read, and a route whose interface cannot be read, fail the read instead of passing for "no route".
            $found = @()
            try {
                $found = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -PolicyStore ActiveStore `
                    -ErrorAction Stop)
            } catch {
                if (-not ([string]$_.CategoryInfo.Category -eq 'ObjectNotFound' -or
                          [string]$_.Exception.Message -match 'No matching MSFT_NetRoute')) { throw }
            }
            $routes = @($found | ForEach-Object {
                $ipif = Get-NetIPInterface -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4 -ErrorAction Stop
                [ordered]@{ index = [int]$_.InterfaceIndex; alias = [string]$_.InterfaceAlias
                            next_hop = [string]$_.NextHop; route_metric = [int]$_.RouteMetric
                            interface_metric = [int]$ipif.InterfaceMetric }
            })
            ConvertTo-Json -Compress -Depth 4 -InputObject ([ordered]@{ routes = $routes })
        }
        'path_security' {
            # The owner and every SID an Allow entry gives a right to write data, append, write attributes, delete
            # (the object or what is in it), change the permissions or take the ownership, generic rights included:
            # 0x500D0156. Inherited entries count as much as explicit ones.
            # A link (a junction or a symbolic link: a reparse point) is said to be one, and its ACL is not read:
            # Get-Acl follows it and would answer for the target, which a sample may have chosen.
            $sid = [System.Security.Principal.SecurityIdentifier]
            $out = @(foreach ($path in @($p.paths)) {
                $path = [string]$path
                $item = $null
                if (Test-Path -LiteralPath $path) { $item = Get-Item -LiteralPath $path -Force }
                if (-not $item) {
                    [ordered]@{ path = $path; exists = $false; reparse = $false; owner = $null; writers = @() }
                } elseif (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                    [ordered]@{ path = $path; exists = $true; reparse = $true; owner = $null; writers = @() }
                } else {
                    $acl = Get-Acl -LiteralPath $path
                    $writers = @($acl.GetAccessRules($true, $true, $sid) | Where-Object {
                            [string]$_.AccessControlType -eq 'Allow' -and
                            (([int64][int]$_.FileSystemRights) -band 0x500D0156) -ne 0 } |
                        ForEach-Object { [string]$_.IdentityReference.Value } | Sort-Object -Unique)
                    [ordered]@{ path = $path; exists = $true; reparse = $false
                                owner = [string]$acl.GetOwner($sid).Value; writers = $writers }
                }
            })
            ConvertTo-Json -Compress -Depth 4 -InputObject ([ordered]@{ paths = $out })
        }
        'secure_dirs' {
            # A folder someone else owns is not taken: a sample may have made it first, with a note inside. The access
            # list is a new one, protected (nothing inherited), of SYSTEM and Administrators with Full Control that
            # what is in the folder inherits; it is written alone, not the owner.
            $sid = [System.Security.Principal.SecurityIdentifier]
            $trusted = @('S-1-5-18', 'S-1-5-32-544')
            foreach ($path in @($p.paths)) {
                $path = [string]$path
                if (-not (Test-Path -LiteralPath $path)) { New-Item -ItemType Directory -Path $path -Force | Out-Null }
                $item = Get-Item -LiteralPath $path -Force
                # A link is refused before anything reads or writes through it: reading and setting an ACL follow
                # it, and a sample's junction to a service's folder would have that folder locked to everyone else.
                if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                    throw "$path is a link (a reparse point), not a folder TDC made: delete the link itself (rmdir, without /s) in an elevated prompt and start again"
                }
                if (-not $item.PSIsContainer) { throw "$path is not a folder" }
                $owner = [string](Get-Acl -LiteralPath $path).GetOwner($sid).Value
                if ($trusted -notcontains $owner) {
                    throw "$path is owned by $owner, not by SYSTEM or Administrators: TDC did not make it; delete the folder in an elevated PowerShell and start again"
                }
                $acl = New-Object System.Security.AccessControl.DirectorySecurity
                $acl.SetAccessRuleProtection($true, $false)
                foreach ($t in $trusted) {
                    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
                        (New-Object System.Security.Principal.SecurityIdentifier($t)), 'FullControl',
                        'ContainerInherit, ObjectInherit', 'None', 'Allow')))
                }
                $item.SetAccessControl($acl)
            }
            ConvertTo-Json -Compress -InputObject ([ordered]@{ secured = @($p.paths).Count })
        }
        'ca_subject' {
            $path = 'Cert:\LocalMachine\Root\' + [string]$p.thumbprint
            $present = $false; $subject = $null
            if (Test-Path -LiteralPath $path) { $present = $true; $subject = [string](Get-Item -LiteralPath $path).Subject }
            ConvertTo-Json -Compress -InputObject ([ordered]@{ present = $present; subject = $subject })
        }
        'wfp_blocked' {
            # Security 5157 (the Windows Filtering Platform blocked a connection) of a span, oldest first and at most
            # the cap. The times are ours (Python wrote them) and checked again here before they are in the XPath.
            # No event in the span is the one error let through, by its error id, which is not localised.
            $start = [string]$p.start; $end = [string]$p.end
            $time = '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$'
            if (($start -notmatch $time) -or ($end -notmatch $time)) { throw "not a span of event times" }
            $q = "*[System[(EventID=5157) and TimeCreated[@SystemTime>='" + $start + "' and @SystemTime<='" + $end + "']]]"
            $found = @()
            try {
                $found = @(Get-WinEvent -LogName Security -FilterXPath $q -MaxEvents ([int]$p.cap) -Oldest -ErrorAction Stop)
            } catch {
                if (-not ([string]$_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*')) { throw }
            }
            $events = @(foreach ($e in $found) {
                $x = [xml]$e.ToXml()
                $d = [ordered]@{}
                foreach ($n in @($x.Event.EventData.Data)) { if ($n) { $d[[string]$n.Name] = [string]$n.InnerText } }
                [ordered]@{ time = [string]$x.Event.System.TimeCreated.SystemTime; data = $d }
            })
            ConvertTo-Json -Compress -Depth 5 -InputObject ([ordered]@{ events = $events; read = $found.Count })
        }
        default { throw "unknown operation: $($p.op)" }
    }
} catch {
    [Console]::Error.WriteLine((([string]$_.Exception.Message) -split "`r?`n")[0])
    exit 1
}
"""


def _split_script(script: str) -> Tuple[str, Dict[str, str], str]:
    """``script`` cut into the lines up to ``switch``, each operation's branch and the rest (the default branch and
    the catch). Every line is in exactly one part, so a run's script is the full script's own text."""
    lines = script.split("\n")
    start = lines.index("    switch ($p.op) {")
    end = next(i for i, line in enumerate(lines) if line.startswith("        default {"))
    branches: Dict[str, str] = {}
    i = start + 1
    while i < end:
        match = re.match(r"^        '([a-z_]+)' \{$", lines[i])
        if not match or match.group(1) in branches:
            raise RuntimeError(f"not a branch of the switch: {lines[i]!r}")
        close = lines.index("        }", i)
        if close >= end:
            raise RuntimeError(f"the branch {match.group(1)} does not end before the default")
        branches[match.group(1)] = "\n".join(lines[i:close + 1])
        i = close + 1
    return "\n".join(lines[:start + 1]), branches, "\n".join(lines[end:])


# A run gets the prelude and the one branch it needs (Ruling 191): the whole script as -EncodedCommand passed the
# 32767 characters CreateProcess takes for a command line (WinError 206). Not a file: one a sample could write
# would be code run as SYSTEM.
_PRELUDE, _BRANCHES, _REST = _split_script(_SCRIPT)


def _script_for(op: Any) -> str:
    if not isinstance(op, str) or op not in _BRANCHES:
        raise ValueError(f"not an operation of the script: {op!r}")
    return "\n".join((_PRELUDE, _BRANCHES[op], _REST))


def _first_line(*texts: Any) -> str:
    for text in texts:
        for line in str(text or "").splitlines():
            if line.strip():
                return line.strip()[:300]
    return ""


def _is_windows() -> bool:
    return sys.platform == "win32"


def _mask_of(prefix: int) -> str:
    return str(ipaddress.IPv4Network("0.0.0.0/%d" % prefix).netmask)


def _text_list(value: Any) -> List[str]:
    """A list of strings from what ConvertTo-Json made of one: a list, a bare string, or nothing."""
    if value is None or value == "":
        return []
    if isinstance(value, str):
        return [value]
    return [str(v) for v in value]


def _same_addresses(a: List[Dict[str, Any]], b: List[Dict[str, Any]]) -> bool:
    def key(entries):
        return sorted((e["address"], e["mask"], bool(e.get("skip_as_source"))) for e in entries)
    return key(a) == key(b)


def _checked_state(index: int, state: Any) -> Dict[str, Any]:
    """``state`` if it is what ``read_addressing`` returns, else ``ValueError``. Restoring from anything else could
    take the adapter's address away, so nothing is run on a state that is not understood."""
    if not isinstance(state, dict) or not isinstance(state.get("dhcp"), bool) \
            or not isinstance(state.get("addresses"), list) or not isinstance(state.get("dns_static"), list):
        raise ValueError("not a state of read_addressing")
    if "index" in state and state["index"] != index:
        raise ValueError(f"the state is of adapter {state['index']}, not of {index}")
    for entry in state["addresses"]:
        if not isinstance(entry, dict):
            raise ValueError("not a state of read_addressing")
        _ipv4(entry.get("address"))
        _mask(entry.get("mask"))
    if not state["dhcp"] and not state["addresses"]:
        raise ValueError("a static state without an address cannot be restored")
    _servers(state["dns_static"])
    if state.get("gateway") is not None:
        _ipv4(state["gateway"], "gateway")
    return state


class WindowsSystemOps(SystemOps):
    """The real operations: ``netsh``, ``certutil``, ``pktmon``, one PowerShell script, and ``iphlpapi`` through
    ctypes.

    ``run`` is the runner, ``run(args: list[str]) -> (returncode, stdout, stderr)`` (``firewall_rules.run_powershell``
    by default); ``read_tcp_table`` returns the raw table (``read_tcp_table`` by default), ``read_process_image(pid)``
    a process's image (``read_process_image`` by default), ``registry`` the registry of the system proxy (HKLM through
    ``winreg`` by default, made at its first use; a ``MemoryRegistry`` in the tests), ``processes`` the kernel32 calls
    that end a sample's process (``end_process``). All five are for the tests.
    Raises ``RuntimeError`` when constructed off Windows.

    The addressing as ``read_addressing`` returns it::

        {"index": 7, "dhcp": False,
         "addresses": [{"address": "10.0.0.5", "mask": "255.255.255.0", "skip_as_source": False}, ...],
         "gateway": "10.0.0.1" or None,
         "dns": [...servers in force...], "dns_static": [...servers that are configured, [] if from DHCP...]}

    The address that is not ``skip_as_source`` comes first: it is the adapter's own and the one a static restore
    sets first. ``restore_addressing`` accepts exactly this dict and nothing else.

    The firewall spec of ``add_firewall_rule`` is described at ``_rule_spec``.
    """

    def __init__(self, run: Optional[Callable[[List[str]], Tuple[int, str, str]]] = None,
                 read_tcp_table: Optional[Callable[[], bytes]] = None,
                 read_process_image: Optional[Callable[[int], str]] = None,
                 registry: Any = None, processes: Any = None):
        if not _is_windows():
            raise RuntimeError("WindowsSystemOps needs Windows; use FakeSystemOps")
        self._run = run or run_powershell
        self._read_table = read_tcp_table or globals()["read_tcp_table"]
        self._read_image = read_process_image or globals()["read_process_image"]
        self._processes = processes     # the kernel32 calls of ``end_process`` (made at the first use when None)
        self._registry = registry

    # -- running --

    def _call(self, args: List[str]) -> Tuple[int, str, str]:
        try:
            rc, out, err = self._run(args)
        except Exception as e:
            raise SystemOpsError(f"could not run {ntpath.basename(args[0])}: {type(e).__name__}: {e}") from e
        return int(rc), out or "", err or ""

    def _checked(self, args: List[str], what: str) -> str:
        rc, out, err = self._call(args)
        if rc != 0:
            raise SystemOpsError(f"{what} failed ({rc}): {_first_line(err, out) or 'no message'}")
        return out

    def _netsh(self, *args: str) -> str:
        # netsh writes its errors to stdout
        return self._checked([NETSH] + list(args), "netsh " + " ".join(args[:4]))

    def _powershell(self, payload: Dict[str, Any], what: str) -> Dict[str, Any]:
        script = _script_for(payload.get("op"))
        data = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
        script = script.replace("@@PAYLOAD@@", data)
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        out = self._checked([POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                             "-EncodedCommand", encoded], what)
        try:
            answer = json.loads(out)
        except ValueError:
            raise SystemOpsError(f"cannot read the answer for {what}: {_first_line(out)[:80]!r}") from None
        if not isinstance(answer, dict):
            raise SystemOpsError(f"cannot read the answer for {what}: not an object")
        return answer

    # -- addresses --

    def add_address(self, index, address, mask):
        self._add_address(_index(index), _fake_internet_address(address), mask)

    def _add_address(self, index, address, mask):
        # without the range check of add_address: a restore re-adds the adapter's own secondary addresses, whatever
        # they are
        self._netsh("interface", "ipv4", "add", "address", str(index), _ipv4(address), _mask(mask),
                    "skipassource=true")

    def remove_address(self, index, address):
        self._netsh("interface", "ipv4", "delete", "address", str(_index(index)), _ipv4(address))

    def _set_dns(self, index: int, servers: List[str]) -> None:
        name = f"name={index}"
        if not servers:
            self._netsh("interface", "ipv4", "set", "dnsservers", name, "source=static", "address=none")
            return
        self._netsh("interface", "ipv4", "set", "dnsservers", name, "source=static", "address=" + servers[0],
                    "validate=no")
        for position, server in enumerate(servers[1:], start=2):
            self._netsh("interface", "ipv4", "add", "dnsservers", name, "address=" + server,
                        f"index={position}", "validate=no")

    def set_dns(self, index, servers):
        self._set_dns(_index(index), _dns_list(servers))

    def network_profile(self, index):
        answer = self._powershell({"op": "profile", "index": _index(index)}, "reading the network profile")
        # Get-NetConnectionProfile says DomainAuthenticated where Get-NetFirewallProfile says Domain
        names = {"Public": "Public", "Private": "Private", "DomainAuthenticated": "Domain"}
        category = answer.get("category")
        return names.get(category) if isinstance(category, str) else None

    def set_static(self, index, address, mask, gateway, dns):
        index = _index(index)
        args = ["interface", "ipv4", "set", "address", f"name={index}", "source=static",
                "address=" + _ipv4(address), "mask=" + _mask(mask)]
        if gateway is not None:
            args.append("gateway=" + _ipv4(gateway, "gateway"))
        servers = _servers(dns)
        self._netsh(*args)
        if servers is not None:
            self._set_dns(index, servers)

    # -- reading and restoring the addressing --

    def read_addressing(self, index):
        index = _index(index)
        answer = self._powershell({"op": "read", "index": index}, "reading the addressing")
        if not isinstance(answer.get("dhcp"), bool) or "addresses" not in answer:
            raise SystemOpsError("cannot read the answer for reading the addressing: no dhcp state or addresses")
        raw = answer["addresses"]
        entries = [raw] if isinstance(raw, dict) else list(raw or [])
        addresses = []
        try:
            for entry in entries:
                addresses.append({"address": _ipv4(entry["address"]), "mask": _mask_of(int(entry["prefix"])),
                                  "skip_as_source": bool(entry.get("skip_as_source"))})
            gateway = answer.get("gateway")
            gateway = _ipv4(gateway, "gateway") if gateway else None
            dns = [_ipv4(s, "dns server") for s in _text_list(answer.get("dns"))]
            dns_static = [_ipv4(s, "dns server") for s in _text_list(answer.get("dns_static"))]
        except (KeyError, TypeError, ValueError) as e:
            raise SystemOpsError(f"cannot read the answer for reading the addressing: {e}") from e
        # The adapter's own address first, whatever order the cmdlet listed them in: sort() is stable.
        addresses.sort(key=lambda a: a["skip_as_source"])
        return {"index": index, "dhcp": answer["dhcp"], "addresses": addresses, "gateway": gateway, "dns": dns,
                "dns_static": dns_static}

    def restore_addressing(self, index, state):
        index = _index(index)
        state = _checked_state(index, state)
        try:
            current = self.read_addressing(index)
        except SystemOpsError:
            current = None             # the way back must not depend on the thing that may be broken
        if current is not None and self._unchanged(state, current):
            return
        failures: List[str] = []

        def step(function: Callable[..., Any], *args: Any) -> Any:
            try:
                return function(*args)
            except SystemOpsError as e:
                failures.append(str(e))
                return None

        # The address first: without one the machine is off the network and nothing else matters until it is back.
        # netsh refuses to switch on DHCP that is already on ("DHCP is already enabled"), and a restore that worked
        # must not report that as a failure; its DNS may still differ, so the rest still runs.
        renew = False
        if state["dhcp"]:
            if current is None or not current["dhcp"]:
                step(self._netsh, "interface", "ipv4", "set", "address", f"name={index}", "source=dhcp")
                renew = True
        else:
            self._restore_static(index, state, failures, step)
        if state["dns_static"]:
            step(self._set_dns, index, list(state["dns_static"]))
        else:
            step(self._netsh, "interface", "ipv4", "set", "dnsservers", f"name={index}", "source=dhcp")
        if renew:
            # What the measurement script does after it has put DHCP back: ask for the lease now instead of
            # waiting for the client to notice. Best effort; the lease comes anyway.
            try:
                self._run([IPCONFIG, "/renew"])
            except Exception:
                pass
        if failures:
            raise SystemOpsError("restoring the addressing of adapter %d did not complete: %s"
                                 % (index, "; ".join(failures)))

    def _restore_static(self, index: int, state: Dict[str, Any], failures: List[str], step: Callable) -> None:
        primary = state["addresses"][0]
        args = ["interface", "ipv4", "set", "address", f"name={index}", "source=static",
                "address=" + primary["address"], "mask=" + primary["mask"]]
        if state.get("gateway"):
            args.append("gateway=" + state["gateway"])
        failed_before = len(failures)
        step(self._netsh, *args)
        if len(failures) > failed_before:
            return                      # the primary address did not go back: nothing below can be judged
        try:
            now = self.read_addressing(index)["addresses"]
        except SystemOpsError as e:
            failures.append(str(e))
            return
        wanted = {(a["address"], a["mask"], a["skip_as_source"]) for a in state["addresses"]}
        for entry in now:
            if (entry["address"], entry["mask"], entry["skip_as_source"]) not in wanted:
                step(self.remove_address, index, entry["address"])
        have = {(a["address"], a["mask"], a["skip_as_source"]) for a in now}
        for entry in state["addresses"][1:]:
            if (entry["address"], entry["mask"], entry["skip_as_source"]) in have:
                continue
            if entry["skip_as_source"]:
                step(self._add_address, index, entry["address"], entry["mask"])
            else:
                step(self._netsh, "interface", "ipv4", "add", "address", str(index), entry["address"],
                     entry["mask"])

    @staticmethod
    def _unchanged(state: Dict[str, Any], current: Dict[str, Any]) -> bool:
        """Whether the adapter is as ``state`` says. A DHCP adapter is only compared by that: its lease may be a
        different one, and putting DHCP back on an adapter that is on DHCP would release what it has."""
        if state["dhcp"] != current["dhcp"] or list(state["dns_static"]) != list(current["dns_static"]):
            return False
        if state["dhcp"]:
            return True
        return _same_addresses(state["addresses"], current["addresses"]) \
            and (state.get("gateway") or None) == (current.get("gateway") or None)

    # -- the firewall --

    def add_firewall_rule(self, name, spec):
        name = _rule_name(name)
        answer = self._powershell({"op": "add_rule", "name": name, "spec": _rule_spec(spec)},
                                  f"writing the rule {name}")
        return _text_list(answer.get("profiles_off"))

    def remove_firewall_rules(self, prefix):
        prefix = _rule_prefix(prefix)
        answer = self._powershell({"op": "remove_rules", "prefix": prefix}, f"removing the rules {prefix}*")
        try:
            return int(answer["removed"])
        except (KeyError, TypeError, ValueError):
            raise SystemOpsError("cannot read the answer for removing the rules: no count") from None

    def firewall_rule_state(self, name, index):
        # One PowerShell run for all of it: each run costs a second of CPU, and the poll comes every few seconds.
        # Get-NetFirewallRule -Name reads the persistent store, where New-NetFirewallRule wrote the rule and from
        # which netsh advfirewall or Remove-NetFirewallRule take it away. The name is exact: _rule_name admits no
        # wildcard character. Get-NetFirewallProfile says which profiles are off ("netsh advfirewall set allprofiles
        # state off" leaves the rule present and enabled), Get-NetConnectionProfile which one the adapter is on.
        name, index = _rule_name(name), _index(index)
        what = f"reading the rule {name}"
        answer = self._powershell({"op": "rule_state", "name": name, "index": index}, what)
        present, enabled, action = answer.get("present"), answer.get("enabled"), answer.get("action")
        if not isinstance(present, bool) or not isinstance(enabled, bool) \
                or not (action is None or isinstance(action, str)) or (present and not action):
            raise SystemOpsError(f"cannot read the answer for {what}: no presence, enabled state or action")
        off = answer.get("profiles_off")
        if not (off is None or isinstance(off, (str, list))):
            raise SystemOpsError(f"cannot read the answer for {what}: the profiles that are off")
        names = {"Public": "Public", "Private": "Private", "DomainAuthenticated": "Domain"}
        category = answer.get("category")
        return {"present": present, "enabled": enabled, "action": action, "profiles_off": _text_list(off),
                "profile": names.get(category) if isinstance(category, str) else None}

    def tcp_listeners(self):
        # The LISTEN rows (MIB_TCP_STATE_LISTEN, 2) of the same table tcp_owner and syn_sent read.
        return [_listener_row(laddr, lport, pid)
                for state, laddr, lport, _raddr, _rport, pid in parse_tcp_table(self._read_table())
                if state == MIB_TCP_STATE_LISTEN]

    def default_routes(self):
        # Get-NetRoute of 0.0.0.0/0 in the active store, each joined with Get-NetIPInterface for the interface metric:
        # Windows ranks default routes by the sum. "routes" is absent only when the answer is not ours; null (no
        # route), one object or a list are what ConvertTo-Json makes of none, one or several.
        answer = self._powershell({"op": "default_routes"}, "reading the default routes")
        if "routes" not in answer:
            raise SystemOpsError("cannot read the answer for reading the default routes: no routes")
        raw = answer["routes"]
        if raw is None:
            return []
        if isinstance(raw, dict):
            raw = [raw]
        if not isinstance(raw, list):
            raise SystemOpsError("cannot read the answer for reading the default routes: not a list")
        try:
            return [_default_route(row) for row in raw]
        except ValueError as e:
            raise SystemOpsError(f"cannot read the answer for reading the default routes: {e}") from e

    def path_security(self, paths):
        paths = _abs_paths(paths)
        what = "reading who owns and may write " + ", ".join(paths)
        answer = self._powershell({"op": "path_security", "paths": paths}, what)
        raw = answer.get("paths")
        raw = [raw] if isinstance(raw, dict) else raw
        if not isinstance(raw, list) or len(raw) != len(paths):
            raise SystemOpsError(f"cannot read the answer for {what}: not one entry per path")
        out = []
        for path, entry in zip(paths, raw):
            exists = entry.get("exists") if isinstance(entry, dict) else None
            reparse = entry.get("reparse") if isinstance(entry, dict) else None
            owner, writers = (entry.get("owner"), entry.get("writers")) if isinstance(entry, dict) else (None, None)
            writers = [] if writers is None else ([writers] if isinstance(writers, str) else writers)
            if not isinstance(exists, bool) or not isinstance(reparse, bool) \
                    or (exists and not reparse and not (isinstance(owner, str) and owner)) \
                    or not isinstance(writers, list) or not all(isinstance(w, str) and w for w in writers):
                raise SystemOpsError(f"cannot read the answer for {what}: no owner, presence or writers of {path}")
            plain = exists and not reparse
            out.append({"path": path, "exists": exists, "reparse": exists and reparse,
                        "owner": owner if plain else None, "writers": list(writers) if plain else []})
        return out

    def secure_dirs(self, paths):
        paths = _note_dirs(paths)
        self._powershell({"op": "secure_dirs", "paths": paths}, "securing " + ", ".join(paths))

    def ca_subject(self, thumbprint):
        thumbprint = _thumbprint(thumbprint)
        what = f"reading the subject of {thumbprint} in the trusted roots"
        answer = self._powershell({"op": "ca_subject", "thumbprint": thumbprint}, what)
        present, subject = answer.get("present"), answer.get("subject")
        if not isinstance(present, bool) or (present and not isinstance(subject, str)):
            raise SystemOpsError(f"cannot read the answer for {what}: no presence or subject")
        return subject if present else None

    # -- the audit of the Windows Filtering Platform --

    def audit_policy(self, guid):
        # auditpol /get /r writes the setting in words of the machine's language; /backup writes it as a number, the
        # one form read here. Into a folder of its own, removed after.
        guid = _guid(guid)
        folder = tempfile.mkdtemp(prefix="tdc-audit-")
        path = os.path.join(folder, "audit.csv")
        try:
            self._checked([AUDITPOL, "/backup", "/file:" + path], "auditpol /backup")
            try:
                with open(path, "rb") as f:
                    raw = f.read(4 * 1024 * 1024)
            except OSError as e:
                raise SystemOpsError(f"auditpol /backup wrote no file it could be read from: {e}") from e
        finally:
            try:
                if os.path.exists(path):
                    os.unlink(path)
                os.rmdir(folder)
            except OSError:
                pass
        if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
            text = raw.decode("utf-16", errors="replace")
        else:
            text = raw.decode("utf-8-sig", errors="replace")
        try:
            return audit_backup_value(text, guid)
        except ValueError as e:
            raise SystemOpsError(f"cannot read the audit setting of {guid}: {e}") from e

    def set_audit_policy(self, guid, success, failure):
        guid = _guid(guid)
        on = {True: "enable", False: "disable"}
        self._checked([AUDITPOL, "/set", "/subcategory:" + guid, "/success:" + on[_flag(success, "success")],
                       "/failure:" + on[_flag(failure, "failure")]], "auditpol /set " + guid)

    def wfp_blocked(self, start_ts, end_ts, cap):
        start, end, cap = _span(start_ts, end_ts, cap)
        what = "reading the blocked connections of the Windows Filtering Platform (Security 5157)"
        answer = self._powershell({"op": "wfp_blocked", "start": system_time(start), "end": system_time(end),
                                   "cap": cap}, what)
        raw, read = answer.get("events"), answer.get("read")
        raw = [] if raw is None else ([raw] if isinstance(raw, dict) else raw)
        if not isinstance(raw, list) or isinstance(read, bool) or not isinstance(read, int) or read < 0:
            raise SystemOpsError(f"cannot read the answer for {what}: no events or count")
        return {"records": _wfp_records(raw), "read": read}

    # -- the system proxy (Ruling 178) --

    def _proxy_registry(self):
        if self._registry is None:
            self._registry = _WinRegistry()
        return self._registry

    def read_proxy(self):
        return _read_proxy(self._proxy_registry())

    def set_proxy(self, server, bypass):
        # WinHTTP through netsh, whose exit code is the only thing read of it (its words are localised): what it wrote
        # is read back from WinHttpSettings and copied to the 32-bit view. WinINet's values are written directly.
        server, bypass = _proxy_server(server), _proxy_bypass(bypass)
        registry = self._proxy_registry()
        _apply_proxy(registry, server, bypass, lambda: self._netsh(
            "winhttp", "set", "proxy", "proxy-server=" + server, "bypass-list=" + ";".join(bypass)))

    def restore_proxy(self, state):
        # Byte for byte through the registry, not netsh winhttp reset or import: those write a default, not what was.
        _restore_proxy(self._proxy_registry(), state)

    # -- the certificate --

    def install_ca(self, pem):
        thumbprint = thumbprint_of(pem)
        text = pem.decode("ascii") if isinstance(pem, (bytes, bytearray)) else pem
        handle, path = tempfile.mkstemp(suffix=".cer", prefix="tdc-ca-")
        try:
            with os.fdopen(handle, "w", newline="\n") as f:
                f.write(text)
            self._checked([CERTUTIL, "-f", "-addstore", CA_STORE, path], "certutil -addstore")
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass
        # What was installed is what was asked for, or this is not a thumbprint that can be removed again.
        rc, out, err = self._call([CERTUTIL, "-store", CA_STORE, thumbprint])
        if rc != 0:
            raise SystemOpsError(f"certutil -addstore reported success but {thumbprint} is not in the {CA_STORE} "
                                 f"store: {_first_line(err, out)}")
        return thumbprint

    def remove_ca(self, thumbprint):
        thumbprint = _thumbprint(thumbprint)
        rc, out, err = self._call([CERTUTIL, "-delstore", CA_STORE, thumbprint])
        if rc == 0:
            return True
        # certutil's exit code and message are localised and an absent certificate is one of its failures, so
        # absence is judged by looking: a certificate that is still there is the error, one that is not is done.
        again, _, _ = self._call([CERTUTIL, "-store", CA_STORE, thumbprint])
        if again == 0:
            raise SystemOpsError(f"certutil -delstore failed ({rc}): {_first_line(err, out) or 'no message'}")
        return False

    # -- the TCP table --

    def tcp_owner(self, owner_ip, owner_port, peer_ip, peer_port):
        owner, peer = _tcp_ends(owner_ip, owner_port, peer_ip, peer_port)
        if owner.version != 4 or peer.version != 4:
            return None                 # only the IPv4 table is read: the fake internet is IPv4
        wanted = (str(owner), owner_port, str(peer), peer_port)
        found = None
        for _, laddr, lport, raddr, rport, pid in parse_tcp_table(self._read_table()):
            if (laddr, lport, raddr, rport) == wanted and pid != IDLE_PID:
                found = pid     # a TIME_WAIT leftover of the same four numbers has pid 0 and never wins
        return found

    def process_image(self, pid):
        return self._read_image(_pid(pid))

    def terminate_process(self, pid, image, since):
        pid, image, since = _terminable(pid, image, since)
        return end_process(pid, image, since, self._processes)

    def syn_sent(self):
        # What this relies on, from the Windows documentation of MIB_TCPROW_OWNER_PID and GetExtendedTcpTable:
        # - TCP_TABLE_OWNER_PID_ALL (5) with AF_INET gives a MIB_TCPTABLE_OWNER_PID: a DWORD dwNumEntries, then that
        #   many MIB_TCPROW_OWNER_PID of six DWORDs each (24 bytes, no padding): dwState, dwLocalAddr, dwLocalPort,
        #   dwRemoteAddr, dwRemotePort, dwOwningPid. "ALL" holds listeners and connections, so the state is filtered.
        # - dwState is a MIB_TCP_STATE value, and SYN-SENT ("waiting for a matching connection request after having
        #   sent a connection request") is 3. 2 is LISTEN.
        # - dwLocalPort and dwRemotePort are in network byte order: the port is the low 16 bits of the DWORD, its
        #   high byte first in memory; the upper 16 bits are not part of it (``_port`` masks them off).
        # - dwLocalAddr and dwRemoteAddr have the in_addr layout, the address's first octet first in memory, so the
        #   DWORD is unpacked in the machine's own byte order (``_address``), which is little-endian on x64 and ARM64.
        # - dwOwningPid is the process that bound the socket; 0 names none.
        return [_syn_sent_row(laddr, lport, raddr, rport, pid)
                for state, laddr, lport, raddr, rport, pid in parse_tcp_table(self._read_table())
                if state == MIB_TCP_STATE_SYN_SENT]

    # -- the packet capture --

    def capture_start(self, path, size_mb):
        # The arguments as the VM's own usage names them. ``--pkt-size 0`` logs the whole packet (the default is
        # 128 bytes) and ``--comp`` restricts it to the network cards (see ``CAPTURE_COMPONENTS``).
        #
        # ``--log-mode`` is never passed, and the measurement took away the reason this comment used to give.
        # Omitting it does not avoid the circular mode: it *selects* it, which ``pktmon start`` prints back
        # ("Protokollierungsmodus: Circular"). It stays unpassed all the same - writing ``circular`` would be the
        # same choice spelled out, and the only other modes pktmon offers are not this recorder's (``multi-file``
        # writes a second and a third ``.etl`` that nothing here looks for, ``memory`` and ``real-time`` write no
        # log at all). What the circular mode costs is said where a reader of a recording looks for it
        # (``net_record.ETL_AT_LIMIT``) and the size limit is set so that a recording does not reach it
        # (``net_record.SIZE_MB``); choosing a different mode is a decision of its own and not this measurement's.
        self._checked([PKTMON, "start", "--capture", "--comp", CAPTURE_COMPONENTS, "--pkt-size", "0",
                       "--file-name", _capture_file(path, "capture file"),
                       "--file-size", str(_capture_size(size_mb))], "pktmon start")

    def capture_stop(self):
        rc, out, err = self._call([PKTMON, "stop"])
        if rc == 0:
            return
        # pktmon's exit code and message are localised and a capture that is not running is one of its failures, so
        # absence is judged by looking, as remove_ca does: one that still runs is the error, one that does not is
        # done.
        try:
            running = self.capture_running()
        except SystemOpsError:
            running = True      # the status cannot be read either: then the stop's own reason is the one to report
        if running:
            raise SystemOpsError(f"pktmon stop failed ({rc}): {_first_line(err, out) or 'no message'}")

    def capture_running(self):
        rc, out, err = self._call([PKTMON, "status"])
        if rc != 0:
            raise SystemOpsError(f"pktmon status failed ({rc}): {_first_line(err, out) or 'no message'}")
        # Only the "not running" line is read (``_CAPTURE_NOT_RUNNING``): everything else pktmon prints about its
        # session is in the machine's language. Measured on the VM, both outputs came on **stdout** with an empty
        # stderr and exit code 0 (the two of them are in tests/test_net_system.py); both streams are read all the
        # same, because one measured machine does not say where every build and locale writes that line. An output
        # this cannot read counts as running, never as stopped: the safe direction is to attempt a stop.
        return not _CAPTURE_NOT_RUNNING.search(f"{out}\n{err}")

    def capture_to_pcapng(self, etl_path, out_path):
        # Measured on the VM: etl2pcap writes pcapng, which net_flows' own block reader reads.
        self._checked([PKTMON, "etl2pcap", _capture_file(etl_path, "capture file"),
                       "--out", _capture_file(out_path, "pcapng file")], "pktmon etl2pcap")
