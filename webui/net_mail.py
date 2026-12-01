"""The fake internet's mail and file servers: SMTP, IMAP, POP3 and FTP, and where what a sample uploads is kept.

An infostealer's harvest leaves by mail or by FTP more often than by anything else, with an account written into the
sample. What a server here has to do is take it: accept any credential, accept the message or the file, and say what a
real server says, so that the sample gets to the point where it sends. Nothing more: a mailbox is empty, a file asked
for does not exist, a command that is not known is refused as a real server refuses it. The banners and replies are
written for these servers, in the form the RFCs give them.

These servers are built on the connection layer of ``net_servers`` (one connection object per accepted connection,
``feed``/``close``, one conversation in the capture per connection, TLS terminated in memory) and keep its promises:
input arrives in pieces and several commands in one piece; a line longer than ``MAX_LINE`` is refused, not held;
nothing a guest sends raises out of ``feed``; a connection can be closed in the middle of anything and the capture
reads back. What is different here:

  * The server speaks first. The banner is the connection's ``greeting``, which the runner sends after the accept and
    which is the first turn of the conversation. On a port that is TLS from the first byte (465, 990, 993, 995) there
    is no greeting: the banner comes after the handshake, encrypted, as a real server sends it.
  * STARTTLS (SMTP), STLS (POP3), STARTTLS (IMAP) and AUTH TLS (FTP) are offered when the session has a CA, and the
    rest of the connection is TLS. What the client sent before the upgrade is forgotten, as RFC 3207 requires (a
    command smuggled in behind STARTTLS is not answered inside TLS). The capture has the plaintext up to the upgrade
    and then the TLS records; the decrypted SMTP, IMAP, POP3 and FTP go to the session's recorder as the events
    ``net_mail_ftp`` makes of a plaintext flow, with ``tls`` True, and the plaintext part is not given to the recorder
    (the capture has it). A TLS setup that fails ends the connection, without raising.
  * An FTP transfer takes a second connection. ``PASV``/``EPSV`` name a port on our address and list it as an open
    data endpoint (``FtpServer.data_endpoints``); the runner listens there (through the server's ``bind``, before
    the reply naming the port is sent, so a port that cannot be bound is a ``425`` and not a port nobody listens on)
    and hands the connection that arrives to ``FtpServer.accept_data``. ``PORT``/``EPRT`` name a port on the guest,
    which the runner dials and hands to ``FtpServer.connect_data`` (Windows' ftp.exe and WinINet without the
    passive flag speak active FTP). A ``PORT`` to another host than the guest is refused, so the runner is never
    asked to dial anywhere else. Each data connection is a connection of its own in the capture, written in the
    direction it was opened: an active one as our address connecting to the guest's port. ``226`` at the end of a
    transfer is said on the control connection without the guest having written to it, so the runner takes it from
    ``drain()``; it must never call ``drain()`` between a ``feed()`` returning and the bytes it returned being sent,
    or a ``226`` could overtake the ``150`` it follows.

What a sample uploads (an FTP ``STOR`` or ``APPE``, a message given to SMTP's ``DATA``, an IMAP ``APPEND``) is kept in
the session's ``files_dir`` as ``<sha256>.bin``: the bytes as they came, never opened, never parsed, only hashed. A
file is written under a temporary name and renamed when it is whole, so a ``.bin`` is always a complete upload. It
is bounded: a file over ``MAX_FILE_BYTES`` is not kept, and once the session has kept ``MAX_FILES_BYTES`` the rest is
not; either is counted, and its hash and size are still known. ``uploads(ctx)`` says what was kept and what was not.
"""

import base64
import binascii
import hashlib
import os
import posixpath
import re
import tempfile
import threading
import weakref

import net_flows
import net_mail_ftp
from net_servers import Connection, _PlainFlow, _Server

MAX_LINE = 8192                         # a command line longer than this is refused, not held
MAX_LITERAL = 64 * 1024                 # an IMAP literal inside a command (an APPEND's message is an upload)
MAX_FILE_BYTES = net_flows.MAX_STREAM_BYTES     # an upload larger than this is not kept
MAX_FILES_BYTES = 128 * 1024 * 1024     # what a session keeps of uploads in all
MAX_LISTED = 1000                       # uploads listed in ``uploads()``; the rest are counted
PASSIVE_PORTS = (50000, 50999)          # where PASV and EPSV open a data endpoint, first and last

_B64 = re.compile(rb"[A-Za-z0-9+/]*={0,2}\Z")
_VERB = re.compile(rb"[A-Za-z][A-Za-z0-9]{0,15}\Z")
_ATOM = re.compile(rb"[^\x00-\x20(){%*\"\\\]\x7f-\xff]+\Z")


# --- uploads --------------------------------------------------------------------------------------------------------

class _Uploads:
    """What one session kept of its uploads, and what it did not keep and why."""

    def __init__(self):
        self.lock = threading.Lock()
        self.used = 0                   # bytes reserved or written in files_dir
        self.kept = 0
        self.kept_bytes = 0
        self.duplicates = 0
        self.too_large = 0
        self.over_budget = 0
        self.incomplete = 0
        self.failed = 0
        self.error = ""
        self.files = []
        self.files_more = 0

    def reserve(self, size):
        with self.lock:
            if self.used + size > MAX_FILES_BYTES:
                return False
            self.used += size
            return True

    def release(self, size):
        with self.lock:
            self.used -= size

    def add(self, record, reason):
        with self.lock:
            if reason in ("too_large", "over_budget", "incomplete", "failed"):
                setattr(self, reason, getattr(self, reason) + 1)
            if len(self.files) < MAX_LISTED:
                self.files.append(record)
            else:
                self.files_more += 1


_SESSIONS = weakref.WeakKeyDictionary()
_SESSIONS_LOCK = threading.Lock()


def _uploads_of(ctx):
    with _SESSIONS_LOCK:
        found = _SESSIONS.get(ctx)
        if found is None:
            found = _SESSIONS[ctx] = _Uploads()
        return found


def uploads(ctx):
    """What the servers of the session ``ctx`` were given to keep, as copies, for the report.

    ``kept`` files written to ``files_dir`` (``kept_bytes`` their size; the same content twice is one file and counts
    in ``duplicates``), and what was not kept: ``too_large`` (over ``MAX_FILE_BYTES``), ``over_budget`` (the session
    had kept ``MAX_FILES_BYTES``), ``incomplete`` (the connection ended before the upload did: a message without its
    final dot), ``failed`` (the disk refused; ``error`` says why). ``files`` lists every upload, kept or not, up to
    ``MAX_LISTED`` (``files_more`` the rest): ``protocol``, ``name`` (the file name given, "" for a message), ``dest``
    and ``port`` of the server, ``ts``, ``size``, ``sha256``, ``kept`` and ``reason`` ("" when kept, otherwise one of
    the counters' names, or ``no_files_dir``).
    """
    found = _uploads_of(ctx)
    with found.lock:
        return {"kept": found.kept, "kept_bytes": found.kept_bytes, "duplicates": found.duplicates,
                "too_large": found.too_large, "over_budget": found.over_budget, "incomplete": found.incomplete,
                "failed": found.failed, "error": found.error, "files": [dict(f) for f in found.files],
                "files_more": found.files_more}


class _Upload:
    """One upload as it arrives: hashed whole, written under a temporary name while it stays within the bounds, and
    renamed to its hash when it ends. Never opened or read back."""

    def __init__(self, conn, protocol, name=""):
        self.ctx = conn.server.ctx
        self.protocol = protocol
        self.name = name
        self.dest = conn.name or conn.local_ip
        self.port = conn.local_port
        self.ts = conn._now()
        self.size = 0
        self.ended = False
        self._hash = hashlib.sha256()
        self._store = _uploads_of(self.ctx)
        self._dir = getattr(self.ctx, "files_dir", None)
        self._reason = "" if self._dir else "no_files_dir"
        self._file = None
        self._temp = None
        self._reserved = 0

    def write(self, data):
        if self.ended or not data:
            return
        self._hash.update(data)
        self.size += len(data)
        if self._reason:
            return
        if self.size > MAX_FILE_BYTES:
            self._drop("too_large")
            return
        if not self._store.reserve(len(data)):
            self._drop("over_budget")
            return
        self._reserved += len(data)
        try:
            if self._file is None:
                fd, self._temp = tempfile.mkstemp(prefix=".upload-", suffix=".part", dir=self._dir)
                self._file = os.fdopen(fd, "wb")
            self._file.write(data)
        except OSError as exc:
            self._fail(exc)

    def finish(self, complete=True):
        """End the upload: kept when it is whole and within the bounds; listed in ``uploads`` either way."""
        if self.ended:
            return
        self.ended = True
        digest = self._hash.hexdigest()
        if not complete:
            self._drop("incomplete")
        kept = False
        if not self._reason:
            try:
                kept = self._keep(digest)
            except OSError as exc:
                self._fail(exc)
        self._store.add({"protocol": self.protocol, "name": self.name, "dest": self.dest, "port": self.port,
                         "ts": self.ts, "size": self.size, "sha256": digest, "kept": kept,
                         "reason": self._reason}, self._reason)

    def _keep(self, digest):
        if self._file is None:                  # nothing was written: an empty upload
            fd, self._temp = tempfile.mkstemp(prefix=".upload-", suffix=".part", dir=self._dir)
            self._file = os.fdopen(fd, "wb")
        self._file.close()
        self._file = None
        target = os.path.join(self._dir, digest + ".bin")
        if os.path.exists(target):              # the same content again: one file is enough
            self._remove()
            self._store.release(self._reserved)
            with self._store.lock:
                self._store.duplicates += 1
            return True
        os.replace(self._temp, target)
        self._temp = None
        with self._store.lock:
            self._store.kept += 1
            self._store.kept_bytes += self.size
        return True

    def _drop(self, reason):
        if not self._reason:
            self._reason = reason
        self._remove()
        self._store.release(self._reserved)
        self._reserved = 0

    def _fail(self, exc):
        with self._store.lock:
            if not self._store.error:
                self._store.error = str(exc) or exc.__class__.__name__
        self._drop("failed")

    def _remove(self):
        if self._file is not None:
            try:
                self._file.close()
            except OSError:
                pass
            self._file = None
        if self._temp is not None:
            try:
                os.remove(self._temp)
            except OSError:
                pass
            self._temp = None


# --- the line protocols ---------------------------------------------------------------------------------------------

def _b64decode(line):
    """The bytes of a base64 line of an AUTH exchange, or None when it is not base64."""
    text = line.strip()
    if not _B64.match(text):
        return None
    try:
        return base64.b64decode(text + b"=" * (-len(text) % 4), validate=True)
    except (ValueError, binascii.Error):
        return None


def _text(raw):
    """Bytes as text that gives the same bytes back (``surrogateescape``), for a reply that repeats them."""
    return raw.decode("utf-8", "surrogateescape")


def _wire(text):
    return text.encode("utf-8", "surrogateescape")


def _decrypted_events(conn, greeted=True):
    """The ``smtp``, ``imap``, ``pop3`` or ``ftp`` events of what a connection carried inside TLS, marked as such.
    ``greeted`` is False when the server's greeting was said before the upgrade, so it is not in what was read."""
    flow = _PlainFlow(conn, conn._plain, conn._plain_capped)
    flow.greeted = greeted
    events = net_mail_ftp.events_from_flow(flow)
    for event in events:
        event["tls"] = True
    return events


class _LineConnection(Connection):
    """A protocol of CRLF-terminated lines in which the server speaks first.

    ``_line(line)`` answers one whole line (its line end included) and is the protocol. A line longer than
    ``MAX_LINE`` is not kept: what arrived of it is dropped and ``_too_long`` answers it when its end comes. A protocol
    can ask for a number of bytes that are not lines (an IMAP literal) with ``_literal``; they go to ``_on_literal``.
    """

    def __init__(self, *args):
        super().__init__(*args)
        self._buffer = bytearray()
        self._overlong = False
        self._literal = 0
        self._implicit = self.local_port in self.server.implicit_tls
        if not self._implicit:
            self.greeting = self._banner()
            self._keep_raw("s", self.greeting)

    @property
    def host(self):
        """The name this server calls itself in its banner and replies."""
        return self.name or self.local_ip

    def _banner(self):
        raise NotImplementedError

    def _on_established(self):
        return self._banner() if self._implicit else b""

    def _can_tls(self):
        return self._tls is None and getattr(self.server.ctx, "ca", None) is not None

    def _upgrade(self):
        """Start TLS for STARTTLS and its kind; True when it could be set up. What the client sent behind the
        command is dropped (RFC 3207 4.2); on failure the connection is done."""
        self._buffer = bytearray()
        self._begin_tls()
        return self._tls is not None

    def _on_data(self, data):
        # The buffer is read with a cursor and cut once at the end: a message of short lines cut off line by line
        # would move the rest of the buffer once per line.
        self._buffer += data
        buf = self._buffer
        pos = 0
        out = []
        tls = self._tls
        while not self.done and self._tls is tls:
            if self._literal:
                take = bytes(buf[pos:pos + self._literal])
                pos += len(take)
                self._literal -= len(take)
                out.append(self._on_literal(take, not self._literal))
                if self._literal:
                    break
                continue
            eol = buf.find(b"\n", pos)
            if eol < 0:
                if len(buf) - pos > MAX_LINE:
                    out.append(self._overflow(bytes(buf[pos:])))
                    pos = len(buf)
                break
            line = bytes(buf[pos:eol + 1])
            pos = eol + 1
            if self._overlong:
                self._overlong = False
                out.append(self._too_long(line))
            else:
                out.append(self._line(line))
        if self._buffer is buf:         # an upgrade to TLS has dropped it already
            del buf[:pos]
        if self.done:
            self._buffer = bytearray()
        return b"".join(out)

    def _overflow(self, chunk):
        """A piece of a line that has grown past ``MAX_LINE``: dropped, and the line refused when it ends."""
        self._overlong = True
        return b""

    def _too_long(self, rest):
        raise NotImplementedError

    def _on_literal(self, data, last):
        return b""


class _MailServer(_Server):
    tls = True
    implicit_tls = ()


# --- SMTP -----------------------------------------------------------------------------------------------------------

class SmtpConnection(_LineConnection):
    """One SMTP session (RFC 5321) with AUTH (RFC 4954: PLAIN and LOGIN, any credential is good) and STARTTLS
    (RFC 3207). Every message is accepted and kept as an upload, from its first header byte to the line before the
    final dot, with the dots the client added at a line's start (RFC 5321 4.5.2) taken off again."""

    def __init__(self, *args):
        super().__init__(*args)
        self._reset_session()

    def _reset_session(self):
        self._authed = False
        self._expect = None             # "plain", "login_user", "login_pass": the next line belongs to AUTH
        self._reset_mail()

    def _reset_mail(self):
        self._from = False
        self._rcpts = 0
        self._message = None
        self._midline = False

    def _banner(self):
        return _wire("220 %s ESMTP ready\r\n" % self.host)

    def _too_long(self, rest):
        return b"500 5.5.0 Line too long\r\n"

    def _overflow(self, chunk):
        if self._message is None:
            return super()._overflow(chunk)
        self._body(chunk)
        self._midline = True
        return b""

    def _body(self, data):
        if not self._midline and data.startswith(b"."):
            data = data[1:]
        self._message.write(data)

    def _line(self, line):
        if self._message is not None:
            if not self._midline and line.rstrip(b"\r\n") == b".":
                self._message.finish()
                self._reset_mail()
                return b"250 2.0.0 Ok: queued as %s\r\n" % os.urandom(5).hex().upper().encode("ascii")
            self._body(line)
            self._midline = False
            return b""
        text = line.rstrip(b"\r\n")
        if self._expect:
            return self._auth_step(text)
        verb, _sep, arg = text.strip().partition(b" ")
        if not _VERB.match(verb):
            return b"500 5.5.2 Error: command not recognized\r\n"
        handler = getattr(self, "_cmd_" + verb.decode("ascii").upper(), None)
        if handler is None:
            return b"500 5.5.2 Error: command not recognized\r\n"
        return handler(arg.strip())

    def _cmd_HELO(self, arg):
        self._reset_mail()
        return _wire("250 %s\r\n" % self.host)

    def _cmd_EHLO(self, arg):
        self._reset_mail()
        lines = [self.host, "PIPELINING", "SIZE 52428800", "8BITMIME", "AUTH PLAIN LOGIN", "AUTH=PLAIN LOGIN"]
        if self._can_tls():
            lines.append("STARTTLS")
        lines.append("ENHANCEDSTATUSCODES")
        return _wire("".join("250%s%s\r\n" % ("-" if i < len(lines) - 1 else " ", line)
                             for i, line in enumerate(lines)))

    def _cmd_AUTH(self, arg):
        if self._authed:
            return b"503 5.5.1 Error: already authenticated\r\n"
        mechanism, _sep, initial = arg.partition(b" ")
        mechanism = mechanism.upper()
        initial = initial.strip()
        if mechanism == b"PLAIN":
            self._expect = "plain"
            return self._auth_step(initial) if initial else b"334 \r\n"
        if mechanism == b"LOGIN":
            self._expect = "login_user"
            return self._auth_step(initial) if initial else b"334 VXNlcm5hbWU6\r\n"
        if not mechanism:
            return b"501 5.5.4 Syntax: AUTH mechanism\r\n"
        return b"504 5.5.4 Unrecognized authentication type\r\n"

    def _auth_step(self, text):
        expect, self._expect = self._expect, None
        if text.strip() == b"*":
            return b"501 5.7.0 Authentication aborted\r\n"
        if _b64decode(text) is None:
            return b"501 5.5.2 Cannot decode response\r\n"
        if expect == "login_user":
            self._expect = "login_pass"
            return b"334 UGFzc3dvcmQ6\r\n"
        self._authed = True
        return b"235 2.7.0 Authentication successful\r\n"

    def _cmd_MAIL(self, arg):
        if self._from:
            return b"503 5.5.1 Error: nested MAIL command\r\n"
        if not arg.upper().startswith(b"FROM:"):
            return b"501 5.5.4 Syntax: MAIL FROM:<address>\r\n"
        self._from = True
        return b"250 2.1.0 Ok\r\n"

    def _cmd_RCPT(self, arg):
        if not self._from:
            return b"503 5.5.1 Error: need MAIL command\r\n"
        if not arg.upper().startswith(b"TO:"):
            return b"501 5.5.4 Syntax: RCPT TO:<address>\r\n"
        self._rcpts += 1
        return b"250 2.1.5 Ok\r\n"

    def _cmd_DATA(self, arg):
        if not self._from:
            return b"503 5.5.1 Error: need MAIL command\r\n"
        if not self._rcpts:
            return b"503 5.5.1 Error: need RCPT command\r\n"
        self._message = _Upload(self, "smtp")
        self._midline = False
        return b"354 End data with <CR><LF>.<CR><LF>\r\n"

    def _cmd_RSET(self, arg):
        self._reset_mail()
        return b"250 2.0.0 Ok\r\n"

    def _cmd_NOOP(self, arg):
        return b"250 2.0.0 Ok\r\n"

    def _cmd_VRFY(self, arg):
        return b"252 2.0.0 Cannot VRFY user, but will accept message and attempt delivery\r\n"

    def _cmd_HELP(self, arg):
        return b"214 2.0.0 See RFC 5321\r\n"

    def _cmd_QUIT(self, arg):
        self.done = True
        return b"221 2.0.0 Bye\r\n"

    def _cmd_STARTTLS(self, arg):
        if self._tls is not None:
            return b"554 5.5.1 Error: TLS already active\r\n"
        if not self._can_tls() or not self._upgrade():
            return b"454 4.7.0 TLS not available due to local problem\r\n"
        self._reset_session()
        return b"220 2.0.0 Ready to start TLS\r\n"

    def close(self):
        super().close()
        if self._message is not None:
            self._message.finish(complete=False)

    def _plain_events(self):
        return _decrypted_events(self)


class SmtpServer(_MailServer):
    """SMTP on 25, 587 and 2525, and SMTPS (TLS from the first byte) on 465."""

    connection_class = SmtpConnection
    implicit_tls = (465,)


# --- POP3 -----------------------------------------------------------------------------------------------------------

class Pop3Connection(_LineConnection):
    """One POP3 session (RFC 1939, CAPA and STLS from RFC 2449 and 2595, AUTH from RFC 5034): any login is good and
    the mailbox is empty."""

    def __init__(self, *args):
        super().__init__(*args)
        self._expect = None

    def _banner(self):
        return b"+OK POP3 server ready\r\n"

    def _plain_events(self):
        return _decrypted_events(self, greeted=self._implicit)

    def _too_long(self, rest):
        return b"-ERR Line too long\r\n"

    def _line(self, line):
        text = line.rstrip(b"\r\n")
        if self._expect:
            return self._auth_step(text)
        verb, _sep, arg = text.strip().partition(b" ")
        if not _VERB.match(verb):
            return b"-ERR Unknown command\r\n"
        verb = verb.upper()
        arg = arg.strip()
        if verb == b"CAPA":
            caps = ["USER", "SASL PLAIN LOGIN", "TOP", "UIDL", "RESP-CODES", "PIPELINING"]
            if self._can_tls():
                caps.append("STLS")
            return ("+OK Capability list follows\r\n" + "".join(c + "\r\n" for c in caps) + ".\r\n").encode()
        if verb == b"USER":
            return b"+OK\r\n"
        if verb == b"PASS":
            return b"+OK Logged in.\r\n"
        if verb == b"AUTH":
            return self._auth(arg)
        if verb == b"STAT":
            return b"+OK 0 0\r\n"
        if verb == b"LIST":
            return b"-ERR No such message\r\n" if arg else b"+OK 0 messages\r\n.\r\n"
        if verb == b"UIDL":
            return b"-ERR No such message\r\n" if arg else b"+OK\r\n.\r\n"
        if verb in (b"RETR", b"TOP", b"DELE"):
            return b"-ERR No such message\r\n"
        if verb in (b"NOOP", b"RSET"):
            return b"+OK\r\n"
        if verb == b"STLS":
            if self._tls is not None:
                return b"-ERR Command not permitted when TLS active\r\n"
            if not self._can_tls() or not self._upgrade():
                return b"-ERR TLS not available\r\n"
            return b"+OK Begin TLS negotiation now.\r\n"
        if verb == b"QUIT":
            self.done = True
            return b"+OK Logging out.\r\n"
        return b"-ERR Unknown command\r\n"

    def _auth(self, arg):
        mechanism, _sep, initial = arg.partition(b" ")
        mechanism = mechanism.upper()
        if not mechanism:
            return b"+OK\r\nPLAIN\r\nLOGIN\r\n.\r\n"
        if mechanism == b"PLAIN":
            self._expect = "plain"
        elif mechanism == b"LOGIN":
            self._expect = "login_user"
        else:
            return b"-ERR Unsupported authentication mechanism\r\n"
        if initial.strip():
            return self._auth_step(initial.strip())
        return b"+ \r\n" if mechanism == b"PLAIN" else b"+ VXNlcm5hbWU6\r\n"

    def _auth_step(self, text):
        expect, self._expect = self._expect, None
        if text.strip() == b"*":
            return b"-ERR Authentication cancelled\r\n"
        if _b64decode(text) is None:
            return b"-ERR Invalid base64 data\r\n"
        if expect == "login_user":
            self._expect = "login_pass"
            return b"+ UGFzc3dvcmQ6\r\n"
        return b"+OK Logged in.\r\n"


class Pop3Server(_MailServer):
    """POP3 on 110, and POP3S on 995."""

    connection_class = Pop3Connection
    implicit_tls = (995,)


# --- IMAP -----------------------------------------------------------------------------------------------------------

_IMAP_TOKEN = re.compile(rb'"((?:[^"\\]|\\.)*)"|([()])|([^\s()"]+)')
_LITERAL_END = re.compile(rb"\{(\d{1,10})(\+?)\}\Z")
_UIDVALIDITY = 1


class ImapConnection(_LineConnection):
    """One IMAP4rev1 session (RFC 3501, with LITERAL+, SASL-IR and IDLE): any login is good, every mailbox exists and
    is empty, and an ``APPEND`` (a stealer's way of storing its harvest in a Drafts folder) is kept as an upload.

    A command can carry literals (``{n}`` at a line's end, then ``n`` bytes): the server says ``+`` and reads them, or
    reads them unasked for ``{n+}``. A literal larger than ``MAX_LITERAL`` outside an APPEND is refused before it is
    sent, or read past and dropped when the client did not wait.
    """

    def __init__(self, *args):
        super().__init__(*args)
        self._parts = []                # the pieces of the command read so far: ("text", bytes) or ("lit", bytes)
        self._size = 0
        self._sink = None               # where the literal being read goes: an upload, a bytearray, or None (dropped)
        self._expect = None             # (tag, step) of an AUTHENTICATE exchange, or (tag, "idle")

    def _capabilities(self):
        caps = "IMAP4rev1 LITERAL+ SASL-IR ID ENABLE IDLE NAMESPACE AUTH=PLAIN AUTH=LOGIN"
        return caps + (" STARTTLS" if self._can_tls() else "")

    def _banner(self):
        return ("* OK [CAPABILITY %s] IMAP4rev1 server ready\r\n" % self._capabilities()).encode("ascii")

    def _too_long(self, rest):
        self._parts, self._size = [], 0
        return b"* BAD Command line too long\r\n"

    def _plain_events(self):
        return _decrypted_events(self)

    def _line(self, line):
        text = line.rstrip(b"\r\n")
        if self._expect and not self._parts:
            return self._continue(text)
        found = _LITERAL_END.search(text)
        if found:
            size, unasked = int(found.group(1)), bool(found.group(2))
            self._parts.append(("text", text[:found.start()]))
            return self._begin_literal(size, unasked)
        self._parts.append(("text", text))
        parts, self._parts, self._size = self._parts, [], 0
        return self._command(parts)

    def _begin_literal(self, size, unasked):
        head = self._parts[0][1].split(None, 2)
        tag = _text(head[0]) if head else "*"
        # The message of an APPEND is the literal after the mailbox name (which can be a literal itself).
        appending = (len(head) > 1 and head[1].upper() == b"APPEND"
                     and (len(head) > 2 or len(self._parts) > 1))
        self._size += size
        if appending:
            self._sink = _Upload(self, "imap")
        elif self._size <= MAX_LITERAL:
            self._sink = bytearray()
        elif unasked:
            self._sink = None           # read past; the command is refused when it ends
        else:
            self._parts, self._size = [], 0
            return _wire("%s BAD Literal too large\r\n" % tag)
        self._literal = size
        if size == 0:
            self._literal = 0
            return self._on_literal(b"", True) + (b"" if unasked else b"+ Ready for literal data\r\n")
        return b"" if unasked else b"+ Ready for literal data\r\n"

    def _on_literal(self, data, last):
        sink = self._sink
        if isinstance(sink, _Upload):
            sink.write(data)
        elif sink is not None:
            sink += data
        if last:
            if isinstance(sink, _Upload):
                sink.finish()
                self._parts.append(("lit", b""))
            elif sink is None:
                self._parts.append(("lit", None))
            else:
                self._parts.append(("lit", bytes(sink)))
            self._sink = None
        return b""

    def close(self):
        super().close()
        if isinstance(self._sink, _Upload):
            self._sink.finish(complete=False)

    def _command(self, parts):
        tokens = []
        for kind, value in parts:
            if kind == "lit":
                tokens.append(value)
                continue
            for quoted, paren, atom in _IMAP_TOKEN.findall(value):
                if paren:
                    continue
                tokens.append(re.sub(rb"\\(.)", rb"\1", quoted) if quoted or not atom else atom)
        if len(tokens) < 2 or not tokens[0] or not _ATOM.match(tokens[0]) or not tokens[1]:
            return b"* BAD Error in IMAP command\r\n"
        if any(t is None for t in tokens):
            return _wire("%s BAD Literal too large\r\n" % _text(tokens[0]))
        tag, verb, args = _text(tokens[0]), tokens[1].upper(), tokens[2:]
        if verb == b"UID" and args:
            verb, args = args[0].upper(), args[1:]
        handler = getattr(self, "_cmd_" + _text(verb), None) if _VERB.match(verb) else None
        if handler is None:
            return _wire("%s BAD Unknown command\r\n" % tag)
        return handler(tag, args)

    def _ok(self, tag, what, code=""):
        return _wire("%s OK %s%s completed\r\n" % (tag, code + " " if code else "", what))

    def _cmd_CAPABILITY(self, tag, args):
        return ("* CAPABILITY %s\r\n" % self._capabilities()).encode("ascii") + self._ok(tag, "CAPABILITY")

    def _cmd_LOGIN(self, tag, args):
        if len(args) < 2:
            return _wire("%s BAD Missing arguments\r\n" % tag)
        return self._ok(tag, "LOGIN", "[CAPABILITY %s]" % self._capabilities())

    def _cmd_AUTHENTICATE(self, tag, args):
        mechanism = args[0].upper() if args else b""
        if mechanism not in (b"PLAIN", b"LOGIN"):
            return _wire("%s NO Unsupported authentication mechanism\r\n" % tag)
        self._expect = (tag, "plain" if mechanism == b"PLAIN" else "login_user")
        if len(args) > 1:
            return self._continue(args[1])
        return b"+ \r\n" if mechanism == b"PLAIN" else b"+ VXNlcm5hbWU6\r\n"

    def _continue(self, text):
        tag, step = self._expect
        self._expect = None
        if step == "idle":
            if text.strip().upper() == b"DONE":
                return _wire("%s OK IDLE terminated\r\n" % tag)
            self._expect = (tag, step)
            return b""
        if text.strip() == b"*":
            return _wire("%s BAD Authentication cancelled\r\n" % tag)
        if text.strip() != b"=" and _b64decode(text) is None:
            return _wire("%s BAD Invalid base64 data\r\n" % tag)
        if step == "login_user":
            self._expect = (tag, "login_pass")
            return b"+ UGFzc3dvcmQ6\r\n"
        return self._ok(tag, "AUTHENTICATE", "[CAPABILITY %s]" % self._capabilities())

    def _cmd_SELECT(self, tag, args, mode="READ-WRITE", what="SELECT"):
        flags = "\\Answered \\Flagged \\Deleted \\Seen \\Draft"
        return _wire("* FLAGS (%s)\r\n* OK [PERMANENTFLAGS (%s \\*)] Flags permitted.\r\n* 0 EXISTS\r\n* 0 RECENT\r\n"
                     "* OK [UIDVALIDITY %d] UIDs valid\r\n* OK [UIDNEXT 1] Predicted next UID\r\n"
                     % (flags, flags, _UIDVALIDITY)) + self._ok(tag, what, "[%s]" % mode)

    def _cmd_EXAMINE(self, tag, args):
        return self._cmd_SELECT(tag, args, "READ-ONLY", "EXAMINE")

    def _cmd_LIST(self, tag, args, what="LIST"):
        pattern = args[1] if len(args) > 1 else b"*"
        if pattern == b"":
            return _wire('* %s (\\Noselect) "/" ""\r\n' % what) + self._ok(tag, what)
        return _wire('* %s (\\HasNoChildren) "/" INBOX\r\n' % what) + self._ok(tag, what)

    def _cmd_LSUB(self, tag, args):
        return self._cmd_LIST(tag, args, "LSUB")

    def _cmd_STATUS(self, tag, args):
        mailbox = _text(args[0]) if args else "INBOX"
        values = {"MESSAGES": 0, "RECENT": 0, "UIDNEXT": 1, "UIDVALIDITY": _UIDVALIDITY, "UNSEEN": 0}
        asked = [_text(a).upper() for a in args[1:] if _text(a).upper() in values] or list(values)
        items = " ".join("%s %d" % (name, values[name]) for name in asked)
        return _wire('* STATUS "%s" (%s)\r\n' % (mailbox.replace("\\", "\\\\").replace('"', '\\"'), items)) + \
            self._ok(tag, "STATUS")

    def _cmd_SEARCH(self, tag, args):
        return b"* SEARCH\r\n" + self._ok(tag, "SEARCH")

    def _cmd_APPEND(self, tag, args):
        return self._ok(tag, "APPEND")

    def _cmd_NAMESPACE(self, tag, args):
        return b'* NAMESPACE (("" "/")) NIL NIL\r\n' + self._ok(tag, "NAMESPACE")

    def _cmd_ID(self, tag, args):
        return b"* ID NIL\r\n" + self._ok(tag, "ID")

    def _cmd_IDLE(self, tag, args):
        self._expect = (tag, "idle")
        return b"+ idling\r\n"

    def _cmd_STARTTLS(self, tag, args):
        if self._tls is not None:
            return _wire("%s BAD TLS already active\r\n" % tag)
        if not self._can_tls() or not self._upgrade():
            return _wire("%s NO TLS not available\r\n" % tag)
        return _wire("%s OK Begin TLS negotiation now\r\n" % tag)

    def _cmd_LOGOUT(self, tag, args):
        self.done = True
        return b"* BYE Logging out\r\n" + self._ok(tag, "LOGOUT")


for _verb in ("NOOP", "CHECK", "CLOSE", "UNSELECT", "EXPUNGE", "FETCH", "STORE", "COPY", "MOVE", "CREATE", "DELETE",
              "RENAME", "SUBSCRIBE", "UNSUBSCRIBE", "ENABLE"):
    setattr(ImapConnection, "_cmd_" + _verb, (lambda what: lambda self, tag, args: self._ok(tag, what))(_verb))


class ImapServer(_MailServer):
    """IMAP on 143, and IMAPS on 993."""

    connection_class = ImapConnection
    implicit_tls = (993,)


# --- FTP ------------------------------------------------------------------------------------------------------------

class DataEndpoint:
    """A data connection an FTP client asked for and that the runner is to make.

    ``mode`` is ``"passive"`` (PASV/EPSV: the runner listens on ``local_ip``:``local_port`` and hands what arrives to
    ``FtpServer.accept_data``) or ``"active"`` (PORT/EPRT: the runner dials ``peer_ip``:``peer_port`` from
    ``local_ip`` and hands the connection to ``FtpServer.connect_data``; ``local_port`` is 0, any port will do).
    ``control`` is the control connection that asked; ``ts`` when it asked.
    """

    def __init__(self, mode, control, local_port=0, peer=(None, 0)):
        self.mode = mode
        self.control = control
        self.local_ip = control.local_ip
        self.local_port = local_port
        self.peer_ip, self.peer_port = peer
        self.ts = control._now()
        self.conn = None                # the data connection, once it is made
        self.transfer = None            # (verb, argument) of the command it carries

    def __repr__(self):
        return "DataEndpoint(%s, local=%s:%d, peer=%s:%s)" % (self.mode, self.local_ip, self.local_port,
                                                              self.peer_ip, self.peer_port)


class FtpDataConnection(Connection):
    """One FTP data connection. What the guest sends on it is an upload, kept when it ends; what the server has to
    send (a listing) is nothing, so a listing is done as soon as it is asked for and the runner closes it. TLS (after
    ``PROT P``) is recognised by its first byte, as on every connection."""

    def __init__(self, server, local_addr, peer_addr, ts, endpoint):
        super().__init__(server, local_addr, peer_addr, ts)
        self.endpoint = endpoint
        self._upload = None
        self._listing = False
        if endpoint.mode == "active":
            self._opened_by = "s"       # our server dialled the guest's port: the capture shows it so

    def _finish_listing(self, private):
        """The transfer is a listing, which is empty: the connection is done. Under ``PROT P`` the client speaks TLS
        on it and waits for the end of TLS, not of TCP, so it is done once the handshake is and our close_notify is
        sent."""
        self._listing = True
        if not private:
            self.done = True

    def drain(self):
        with self._lock:
            if self.closed or not self._listing or self.done:
                return b""
            out = self._shutdown()
            self._keep_raw("s", out)
            return out

    def _shutdown(self):
        tls = self._tls
        if tls is None or not tls.established or tls.failed:
            return b""
        self.done = True
        return tls.shutdown()

    def _tls_feed(self, data):
        out = super()._tls_feed(data)
        if self._listing and not self.done:
            out += self._shutdown()
        return out

    def _on_data(self, data):
        if self._upload is None:
            self._upload = _Upload(self.endpoint.control, "ftp")
        self._upload.write(data)
        return b""

    def _keep_plain(self, direction, data):
        """The decrypted content of a data connection is the upload, not something to record twice."""

    def close(self):
        if self.closed:
            return
        super().close()
        self.server._data_closed(self)


_STORE = frozenset((b"STOR", b"APPE", b"STOU"))
_LISTING = frozenset((b"LIST", b"NLST", b"MLSD"))


class FtpConnection(_LineConnection):
    """One FTP control connection (RFC 959, EPSV/EPRT from RFC 2428, AUTH TLS/PBSZ/PROT from RFC 4217): any login is
    good, the directory is empty, a file asked for does not exist, and a file sent is kept as an upload."""

    def __init__(self, *args):
        super().__init__(*args)
        self._cwd = "/"
        self._user = False
        self._stou = 0
        self.private = False            # PROT P: the data connections speak TLS

    def _banner(self):
        return b"220 FTP server ready.\r\n"

    def _too_long(self, rest):
        return b"500 Command line too long.\r\n"

    def _line(self, line):
        text = line.rstrip(b"\r\n")
        verb, _sep, arg = text.strip().partition(b" ")
        if not _VERB.match(verb):
            return b"500 Unknown command.\r\n"
        verb = verb.upper()
        handler = getattr(self, "_cmd_" + verb.decode("ascii"), None)
        if handler is None:
            return b"500 Unknown command.\r\n"
        return handler(verb, arg.strip())

    def _path(self, arg):
        path = posixpath.normpath(posixpath.join(self._cwd, _text(arg))) if arg else self._cwd
        return "/" + path.lstrip("/")

    def _quoted(self, path):
        return path.replace('"', '""')

    def _cmd_USER(self, verb, arg):
        self._user = True
        return b"331 Please specify the password.\r\n"

    def _cmd_PASS(self, verb, arg):
        if not self._user:
            return b"503 Login with USER first.\r\n"
        return b"230 Login successful.\r\n"

    def _cmd_ACCT(self, verb, arg):
        return b"202 ACCT not needed.\r\n"

    def _cmd_SYST(self, verb, arg):
        return b"215 UNIX Type: L8\r\n"

    def _cmd_FEAT(self, verb, arg):
        features = ["EPRT", "EPSV", "MDTM", "PASV", "REST STREAM", "SIZE", "TVFS", "UTF8"]
        if self._can_tls() or self._tls is not None:
            features += ["AUTH TLS", "PBSZ", "PROT"]
        return ("211-Features:\r\n" + "".join(" %s\r\n" % f for f in features) + "211 End\r\n").encode("ascii")

    def _cmd_OPTS(self, verb, arg):
        if arg.upper().startswith(b"UTF8"):
            return b"200 Always in UTF8 mode.\r\n"
        return b"501 Option not understood.\r\n"

    def _cmd_PWD(self, verb, arg):
        return _wire('257 "%s" is the current directory\r\n' % self._quoted(self._cwd))

    _cmd_XPWD = _cmd_PWD

    def _cmd_CWD(self, verb, arg):
        self._cwd = self._path(arg)
        return b"250 Directory successfully changed.\r\n"

    _cmd_XCWD = _cmd_CWD

    def _cmd_CDUP(self, verb, arg):
        self._cwd = self._path(b"..")
        return b"250 Directory successfully changed.\r\n"

    _cmd_XCUP = _cmd_CDUP

    def _cmd_MKD(self, verb, arg):
        return _wire('257 "%s" created\r\n' % self._quoted(self._path(arg)))

    _cmd_XMKD = _cmd_MKD

    def _cmd_RMD(self, verb, arg):
        return b"250 Remove directory operation successful.\r\n"

    _cmd_XRMD = _cmd_RMD

    def _cmd_DELE(self, verb, arg):
        return b"250 Delete operation successful.\r\n"

    def _cmd_RNFR(self, verb, arg):
        return b"350 Ready for RNTO.\r\n"

    def _cmd_RNTO(self, verb, arg):
        return b"250 Rename successful.\r\n"

    def _cmd_SIZE(self, verb, arg):
        return b"550 Could not get file size.\r\n"

    def _cmd_MDTM(self, verb, arg):
        return b"550 Could not get file modification time.\r\n"

    def _cmd_TYPE(self, verb, arg):
        kind = arg.upper().split()
        if kind and kind[0] == b"A":
            return b"200 Switching to ASCII mode.\r\n"
        if kind and kind[0] in (b"I", b"L"):
            return b"200 Switching to Binary mode.\r\n"
        return b"500 Unrecognised TYPE command.\r\n"

    def _cmd_MODE(self, verb, arg):
        return b"200 Mode set to S.\r\n" if arg.upper() == b"S" else b"504 Bad MODE command.\r\n"

    def _cmd_STRU(self, verb, arg):
        return b"200 Structure set to F.\r\n" if arg.upper() == b"F" else b"504 Bad STRU command.\r\n"

    def _cmd_ALLO(self, verb, arg):
        return b"202 ALLO command ignored.\r\n"

    def _cmd_REST(self, verb, arg):
        return b"350 Restart position accepted (%s).\r\n" % (arg if arg.isdigit() else b"0")

    def _cmd_ABOR(self, verb, arg):
        return b"225 No transfer to ABOR.\r\n"

    def _cmd_NOOP(self, verb, arg):
        return b"200 NOOP ok.\r\n"

    def _cmd_STAT(self, verb, arg):
        return b"211 End of status\r\n"

    def _cmd_HELP(self, verb, arg):
        return b"214 Help OK.\r\n"

    def _cmd_QUIT(self, verb, arg):
        self.done = True
        return b"221 Goodbye.\r\n"

    # --- TLS ---

    def _cmd_AUTH(self, verb, arg):
        if arg.upper() not in (b"TLS", b"SSL", b"TLS-C", b"TLS-P"):
            return b"504 Unknown AUTH type.\r\n"
        if self._tls is not None:
            return b"503 Already using TLS.\r\n"
        if not self._can_tls() or not self._upgrade():
            return b"534 Could not set up TLS.\r\n"
        self._user = False
        return b"234 Proceed with negotiation.\r\n"

    def _cmd_PBSZ(self, verb, arg):
        return b"200 PBSZ set to 0.\r\n"

    def _cmd_PROT(self, verb, arg):
        level = arg.upper()
        if level in (b"P", b"C"):
            self.private = level == b"P"
            return b"200 PROT now Private.\r\n" if self.private else b"200 PROT now Clear.\r\n"
        return b"536 PROT level not supported.\r\n"

    # --- data connections ---

    def _cmd_PASV(self, verb, arg):
        endpoint = self.server._passive(self)
        if endpoint is None:
            return b"425 Could not open a passive port.\r\n"
        h = self.local_ip.replace(".", ",")
        return ("227 Entering Passive Mode (%s,%d,%d).\r\n"
                % (h, endpoint.local_port >> 8, endpoint.local_port & 0xFF)).encode("ascii")

    def _cmd_EPSV(self, verb, arg):
        if arg.upper() == b"ALL":
            return b"200 EPSV ALL ok.\r\n"
        if arg and arg != b"1":
            return b"522 Network protocol not supported, use (1)\r\n"
        endpoint = self.server._passive(self)
        if endpoint is None:
            return b"425 Could not open a passive port.\r\n"
        return b"229 Entering Extended Passive Mode (|||%d|)\r\n" % endpoint.local_port

    def _cmd_PORT(self, verb, arg):
        numbers = arg.split(b",")
        if len(numbers) != 6 or not all(n.strip().isdigit() and int(n) < 256 for n in numbers):
            return b"500 Illegal PORT command.\r\n"
        values = [int(n) for n in numbers]
        return self._active("%d.%d.%d.%d" % tuple(values[:4]), values[4] * 256 + values[5], b"PORT")

    def _cmd_EPRT(self, verb, arg):
        if len(arg) < 2:
            return b"500 Bad EPRT command.\r\n"
        fields = arg.split(arg[:1])
        if len(fields) != 5 or not fields[3].isdigit():
            return b"500 Bad EPRT command.\r\n"
        if fields[1] != b"1":
            return b"522 Network protocol not supported, use (1)\r\n"
        return self._active(fields[2].decode("ascii", "replace"), int(fields[3]), b"EPRT")

    def _active(self, ip, port, verb):
        # Only the guest itself is dialled: a PORT to another host (an FTP bounce) would make the runner connect
        # wherever the sample says.
        if ip != self.peer_ip or not 0 < port < 65536:
            return b"500 Illegal %s command.\r\n" % verb
        self.server._active(self, (ip, port))
        return b"200 %s command successful. Consider using PASV.\r\n" % verb

    def _transfer(self, verb, arg):
        endpoint, conn = self.server._start(self, verb, arg)
        if endpoint is None:
            return b"425 Use PORT or PASV first.\r\n"
        if verb in _LISTING:
            if conn is not None:
                conn._finish_listing(self.private)
            return b"150 Here comes the directory listing.\r\n"
        if verb == b"STOU":
            return _wire("150 FILE: %s\r\n" % _text(endpoint.transfer[1]))
        return b"150 Ok to send data.\r\n"

    def _cmd_STOR(self, verb, arg):
        return self._transfer(verb, arg)

    _cmd_APPE = _cmd_STOR

    def _cmd_STOU(self, verb, arg):
        self._stou += 1
        return self._transfer(verb, b"file.%d" % self._stou)

    def _cmd_LIST(self, verb, arg):
        return self._transfer(verb, arg)

    _cmd_NLST = _cmd_LIST
    _cmd_MLSD = _cmd_LIST

    def _cmd_RETR(self, verb, arg):
        return b"550 Failed to open file.\r\n"

    def _cmd_MLST(self, verb, arg):
        return b"550 Could not list file.\r\n"

    def close(self):
        if self.closed:
            return
        super().close()
        self.server._control_closed(self)

    def _plain_events(self):
        return _decrypted_events(self)


class FtpServer(_MailServer):
    """FTP on 21 and 2121, and FTPS (TLS from the first byte) on 990, with the data connections of both.

    For the runner:

      * ``bind``, if given, is called as ``bind(port) -> bool`` when a PASV or EPSV has chosen a port, before the
        reply naming it is written: the runner listens on that port (on the control connection's address, or on
        every address) and says whether it could. False (or an exception) makes the reply ``425`` and lists no
        endpoint. Without ``bind`` the runner has to bind from ``data_endpoints()`` before it sends the reply.
      * ``data_endpoints()`` lists the data connections asked for and not made yet (``DataEndpoint``). A passive one
        is to be listened on, an active one dialled. An endpoint that is no longer listed (a new PASV replaced it, the
        control connection closed) is not wanted any more: its listener can be closed.
      * ``accept_data(local_addr, peer_addr, ts=None)`` is the data connection that arrived on a passive endpoint's
        port, or None when no endpoint waits there (or another host than the control connection's came; it is not
        to be served).
      * ``connect_data(endpoint, local_addr, ts=None)`` is the data connection of an active endpoint, once dialled.
      * A data connection is fed and closed like any connection. When it ends, the control connection has ``226``
        to say: the runner takes it from the control connection's ``drain()``.
    """

    connection_class = FtpConnection
    implicit_tls = (990,)

    def __init__(self, ctx, bind=None):
        super().__init__(ctx)
        self._bind = bind
        self._data_lock = threading.Lock()
        self._open = []                 # the endpoints asked for and not connected yet
        self._current = {}              # id(control) -> the endpoint its next transfer uses
        self._reserved = set()          # passive ports chosen and being bound
        self._next_port = 0

    def data_endpoints(self):
        with self._data_lock:
            return list(self._open)

    def accept_data(self, local_addr, peer_addr, ts=None):
        local_ip, local_port = tuple(local_addr)
        with self._data_lock:
            endpoint = next((e for e in self._open if e.mode == "passive" and e.local_port == local_port
                             and e.local_ip == local_ip), None)
            if endpoint is None or tuple(peer_addr)[0] != endpoint.control.peer_ip:
                return None
            self._open.remove(endpoint)
        return self._connect(endpoint, (local_ip, local_port), tuple(peer_addr), ts)

    def connect_data(self, endpoint, local_addr, ts=None):
        with self._data_lock:
            if endpoint not in self._open or endpoint.mode != "active":
                return None
            self._open.remove(endpoint)
        return self._connect(endpoint, tuple(local_addr), (endpoint.peer_ip, endpoint.peer_port), ts)

    def _connect(self, endpoint, local_addr, peer_addr, ts):
        conn = FtpDataConnection(self, local_addr, peer_addr, ts, endpoint)
        with self._data_lock:
            endpoint.conn = conn
            if endpoint.transfer is not None and endpoint.transfer[0] in _LISTING:
                conn._finish_listing(endpoint.control.private)
        return conn

    # --- for the control connection ---

    def _replace(self, control, endpoint):
        """Make ``endpoint`` the one the next transfer of ``control`` uses; one not connected yet is dropped."""
        with self._data_lock:
            self._open = [e for e in self._open if e.control is not control]
            if endpoint is not None:
                self._open.append(endpoint)
            self._current[id(control)] = endpoint

    def _passive(self, control):
        """A passive endpoint for ``control``, or None (the reply is ``425``). With a ``bind`` callable the port is
        bound before the ``227``/``229`` naming it is written, so the guest never connects to a port nobody listens
        on; a port that cannot be bound gives ``425`` and no endpoint."""
        low, high = PASSIVE_PORTS
        span = high - low + 1
        with self._data_lock:
            # A port is not handed out twice while it is open, on any address: the runner may bind every address.
            used = {e.local_port for e in self._open if e.mode == "passive"} | self._reserved
            port = None
            for _ in range(span):
                candidate = low + self._next_port % span
                self._next_port += 1
                if candidate not in used:
                    port = candidate
                    self._reserved.add(port)
                    break
        if port is None:
            self._replace(control, None)
            return None
        try:
            bound = self._bind is None or bool(self._bind(port))
        except Exception:               # noqa: BLE001 - a binder that raises is a port that could not be bound
            bound = False
        endpoint = DataEndpoint("passive", control, port) if bound else None
        with self._data_lock:
            self._reserved.discard(port)
        self._replace(control, endpoint)
        return endpoint

    def _active(self, control, peer):
        self._replace(control, DataEndpoint("active", control, 0, peer))

    def _start(self, control, verb, arg):
        """Give the transfer ``verb arg`` to the control connection's endpoint: ``(endpoint, data connection or
        None)``, or ``(None, None)`` when no data connection was asked for."""
        with self._data_lock:
            endpoint = self._current.pop(id(control), None)
            if endpoint is None:
                return None, None
            endpoint.transfer = (verb, arg)
            return endpoint, endpoint.conn

    def _data_closed(self, conn):
        endpoint = conn.endpoint
        with self._data_lock:
            transfer = endpoint.transfer
            if self._current.get(id(endpoint.control)) is endpoint:
                del self._current[id(endpoint.control)]     # a data connection carries one transfer
        upload = conn._upload
        if upload is not None or (transfer is not None and transfer[0] in _STORE):
            if upload is None:
                upload = _Upload(endpoint.control, "ftp")
            if transfer is not None and transfer[0] in _STORE:
                upload.name = _text(transfer[1])
            upload.finish()
        if transfer is None:
            return
        if transfer[0] in _LISTING:
            endpoint.control._push(b"226 Directory send OK.\r\n")
        elif transfer[0] in _STORE:
            endpoint.control._push(b"226 Transfer complete.\r\n")

    def _control_closed(self, control):
        with self._data_lock:
            self._open = [e for e in self._open if e.control is not control]
            self._current.pop(id(control), None)
