"""Cut one time window out of a capture into a pcap of its own.

The red record button records a whole adapter into one file. A sample that was
submitted while it recorded owns a window of that recording and nothing else,
and this is the knife: ``cut`` reads the source once through
``net_flows.read_packets``, keeps the packets whose timestamp is in
``[start, end)`` and writes them as a classic pcap. What it refuses to do:

  * **Invent a capture.** A window that holds no packet writes no file and
    says so in ``note``. An empty pcap is 24 bytes of header that every reader
    shows as "nothing happened on the wire", and the recording does not support
    that claim about the window: it may have started late, been stopped early
    or been cut, and traffic the window really held would then be missing from
    it. An absent file says "there is nothing to show", which is true. A cut
    that fails before it has written a packet removes the file it had opened,
    so that promise outlives the failure, and ``note`` then says the cut failed
    rather than that the window was empty - "nothing was on the wire" and "the
    cut could not be written" are the two statements this module exists to
    keep apart. ``CutResult.failed`` carries that difference as a boolean,
    because a caller that has to report on its windows cannot be made to read
    prose. A cut that fails *later* keeps what it had written, a short file
    that ``failed`` and ``note`` describe together: dropping packets that are
    already on disk would turn a disk that filled up into a window that looks
    empty.
  * **Claim a boundary twice.** The window is half-open, so two submissions
    whose windows meet at one instant divide that instant's packets between
    them and neither finds a packet of the other in its file.
  * **Mix link layers in one file.** A pcap names its link type once, in its
    global header, and every frame in it is read that way. A source holding
    more than one keeps the first link type the window showed; frames of the
    others are skipped and named in ``note``, because a raw IP frame decoded
    as Ethernet is not a corrupt packet, it is a plausible wrong one.
  * **Write over the recording.** An output that is the recording itself, by
    any spelling or a hard link to it, is refused before anything is opened: a
    window is cut from the recording while it is read, so writing over it would
    destroy the one copy of a detonation's traffic and leave a fragment of it
    behind. That cannot be undone, and the only way to be sure is not to do it,
    so a pair of paths that cannot be compared at all is refused as well - the
    cost of refusing is one window that can be cut again, the cost of
    proceeding is the recording. ``note`` says which of the two it was, because
    they are two different mistakes to go looking for.
  * **Raise on a bad source.** A capture is untrusted data, and neither record
    reader vets the numbers in it. A source that is not a capture, cannot be
    read or ends mid-record comes back as a ``CutResult`` that says so, exactly
    as ``net_flows.read_pcap`` promises; so does a record timed outside the
    range a pcap can name, which is dropped and counted rather than written
    (writing it fails in the middle of the file), and so does a path the
    operating system will not take.

The output is a classic pcap rather than a pcapng because of what a cut is: one
window of one adapter, carrying one link type on one clock. That is precisely
what a pcap's global header states, while pcapng's blocks exist to describe
several interfaces, their names, their resolutions and the host that recorded
them - a cut has none of that to describe, so the format would add structure
without adding information, and dpkt's pcapng writer would emit a single
interface description block anyway. The microsecond fields of a pcap are also
the honest resolution here: a timestamp travels through this module as a float
of seconds since the epoch, which around 2026 resolves to roughly a fifth of a
microsecond, so nanosecond fields would record digits the number does not have.
And a classic pcap is what every reader takes, from tcpdump and Wireshark
through Zeek and Suricata to the analysis in this web UI.
"""

import os
import struct

import dpkt

import net_flows

# The frames are copied whole, so the file's header must not claim a smaller
# limit than the largest frame in it; net_pcap writes the same.
_SNAPLEN = 65535

# A pcap record header holds its seconds in an unsigned 32-bit field, so this
# is every moment such a file can name. A capture's own bytes are not checked
# by either record reader, so a timestamp from one can be anything.
_MAX_TS = float(1 << 32)


class CutResult:
    """What a cut wrote. ``note`` is empty when nothing needs saying.

    ``written`` is the number of packets in the file (0 means no file was
    created) and ``read`` how many records were read from the source, which is
    all of them unless a failure ended the cut early - the window is only a
    part of what has to be read. ``linktypes`` is a sorted tuple of the link
    types the window held; only the first one seen was written. ``format`` is
    the source's ("pcap", "pcapng", or "" when the file is neither) and
    ``truncated`` is True when the source ended mid-record.

    ``failed`` is True when the cut could not be carried out: the output was
    refused before anything was read, a write or the close failed, or a file it
    had opened could not be removed again. On its own it says nothing about
    whether a file is there, because an output is removed only when no packet
    went into it: with ``written == 0`` nothing was left behind, and with
    ``written > 0`` the file is there and **short** - it holds the first
    ``written`` packets of the window and not the rest. A write that fails
    part-way is the ordinary shape of a full disk, where buffered output
    reports the error after the first packets are already through, and what it
    had written is kept, because a short capture of real traffic is worth more
    than none; ``note`` says what happened. ``failed`` is False for the
    ordinary case of a window that simply held no packet, which is
    ``written == 0`` as well. A caller that has to say whether its windows came
    out reads this and not the wording of ``note``: "nothing was on the wire"
    and "the cut could not be written" are the two statements this module keeps
    apart, and a boolean is the only form of that distinction another module
    can rely on.
    """

    def __init__(self):
        self.written = 0
        self.read = 0
        self.linktypes = ()
        self.format = ""
        self.truncated = False
        self.failed = False
        self.note = ""


def _refusal(source, out):
    """Why ``out`` must not be written, or "" when it may be.

    Two different answers, because they are two different facts and a caller
    that is told the wrong one looks for the wrong mistake. The names are
    compared resolved, and the files themselves when both are there, because a
    hard link and a differently spelled path are the same file. A pair that
    cannot be compared at all is refused too, and says that it could not be
    compared: the answer is then unknown, and of the two ways to be wrong only
    this one is reversible.
    """
    try:
        if os.path.realpath(source) == os.path.realpath(out):
            return "the cut would be written over its own source"
        if (os.path.exists(source) and os.path.exists(out)
                and os.path.samefile(source, out)):
            return "the cut would be written over its own source"
        return ""
    except (OSError, ValueError) as exc:
        return "the source and the cut could not be told apart: %s" % exc


def cut(source, out, start, end):
    """Write the packets of ``source`` timed in ``[start, end)`` to ``out``.

    ``start`` and ``end`` are seconds since the epoch, as
    ``net_flows.read_packets`` reports a packet's time. ``out`` becomes a
    classic pcap of the link type of the first packet kept, and is not created
    at all when no packet is kept or when it would be the source itself. Never
    raises: what went wrong with either file is in ``CutResult.note``.
    """
    result = CutResult()
    refusal = _refusal(source, out)
    if refusal:
        result.note = refusal + ", so nothing was read and nothing was written"
        result.failed = True
        return result
    source_result, packets = net_flows.read_packets(source)
    problems = []
    links = set()
    kept_link = None
    matched = 0
    skipped = 0
    unusable = 0
    undatable = 0
    fh = None
    writer = None
    try:
        for ts, frame, linktype in packets:
            if frame is None or linktype is None:
                unusable += 1
                continue
            if not 0.0 <= ts < _MAX_TS:
                # Both record readers take the timestamp from bytes nobody
                # vetted: a corrupt record header, or a pcapng interface whose
                # claimed resolution does not match its ticks, names a moment
                # no pcap can hold. Judging such a record by the window would
                # be meaningless, and writing it fails mid-file, so it is
                # dropped here and counted. The comparison also drops a NaN.
                undatable += 1
                continue
            if ts < start or ts >= end:
                continue
            matched += 1
            links.add(linktype)
            if kept_link is None:
                # the file is opened by the first packet that goes into it, so
                # a window with nothing in it leaves nothing behind
                fh = open(out, "wb")
                writer = dpkt.pcap.Writer(fh, snaplen=_SNAPLEN, linktype=linktype)
                kept_link = linktype
            if linktype != kept_link:
                skipped += 1
                continue
            writer.writepkt(frame, ts)
            result.written += 1
    except OSError as exc:
        problems.append("could not write the cut: %s" % exc.strerror)
        result.failed = True
    except (struct.error, ValueError, OverflowError) as exc:
        # a number or a path the writer cannot use: a result, not an exception
        problems.append("could not write the cut: %s" % exc)
        result.failed = True
    finally:
        if fh is not None:
            try:
                fh.close()
            except OSError as exc:      # the flush of the last packets failed
                problems.append("could not write the cut: %s" % exc.strerror)
                result.failed = True
            if not result.written:
                # a failure between opening the file and writing the first
                # packet into it would leave a bare 24-byte header, which
                # every reader shows as a capture of nothing: the promise that
                # no file is written outlives the failure
                try:
                    os.remove(out)
                except OSError as exc:
                    problems.append("could not remove the empty cut: %s"
                                    % exc.strerror)
                    result.failed = True
        packets.close()
    result.read = source_result.packet_count
    result.format = source_result.format
    result.truncated = source_result.truncated
    result.linktypes = tuple(sorted(links))
    if skipped:
        problems.append(
            "%d frame(s) of link type %s skipped: a pcap holds one link type, "
            "and this one holds %d"
            % (skipped, ", ".join(str(n) for n in sorted(links - {kept_link})),
               kept_link))
    if unusable:
        problems.append("%d record(s) of the source could not be used" % unusable)
    if undatable:
        problems.append("%d record(s) of the source are timed outside what a "
                        "pcap can hold" % undatable)
    if not matched:
        # only then: a window that held packets the cut could not write is not
        # a window that held none
        problems.append("no packet to write, so no file was written")
    notes = [source_result.note] if source_result.note else []
    result.note = "; ".join(notes + problems)
    return result
