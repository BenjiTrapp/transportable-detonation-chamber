"""Cutting one time window out of a capture (webui/net_cut.py).

The red record button records a whole adapter into one file; every submission
that ran while it recorded is a window of that recording. What these tests
hold the knife to:

  * a cut holds exactly the packets timed in ``[start, end)``: the packet
    before the window and the packet at its exclusive end stay out
  * two windows that meet at one instant divide the packets between them, so
    one submission's cut never claims a packet of the next one
  * a window with nothing in it writes no file at all, instead of a 24-byte
    pcap header that every reader shows as "nothing happened on the wire" -
    and a cut that fails after it opened its file removes it again, so that
    header never survives a failure either
  * a note never says the window was empty when the cut merely failed: the two
    statements this module exists to keep apart stay apart, and ``failed``
    carries the difference as a boolean, so a caller reporting on its windows
    never has to recognise a sentence by its wording
  * a record timed outside the range a pcap can name - a corrupt record header,
    a pcapng interface whose resolution does not match its ticks - is dropped
    and counted, because neither record reader vets the numbers it reads
  * a source with more than one link type keeps the first and names the rest:
    a pcap states its link type once, and a raw IP frame read as Ethernet is
    not a corrupt packet but a plausible wrong one
  * a source that is not a capture, is not there, or ends mid-record is a
    ``CutResult`` that says so, never an exception, and neither is an output
    that cannot be written or a path the operating system refuses
  * an output that is the source itself - the same path, a hard link to it or
    another spelling of it - is refused with the source untouched, because a
    cut writes while it reads and would destroy the one recording; a pair that
    cannot be compared at all is refused as that, not as the same file

``net_flows.read_packets``, the raw reader the cut is built on, is tested here
too: that it says which format it read before a packet is read, that each
frame arrives with the link type of its own interface, that a file which is no
capture is a reason and not an exception, and that the capture it holds open
is closed even when the records are never read. It was extracted from
``read_pcap`` for this cut, and ``tests/test_net_flows.py`` stays exactly as it
was to prove the extraction changed nothing for the thirteen modules that read
captures through it.
"""

import gc
import os
import struct

import dpkt

import net_cut
import net_flows

ETH_FRAME = b"ethernet frame"
RAW_FRAME = b"raw ip packet"


def _pcap(path, packets, linktype=dpkt.pcap.DLT_EN10MB):
    """A classic pcap of ``(ts, frame)`` pairs at ``path``, by dpkt's writer."""
    with open(str(path), "wb") as fh:
        writer = dpkt.pcap.Writer(fh, linktype=linktype)
        for ts, frame in packets:
            writer.writepkt(frame, ts)
    return path


def _ng_block(btype, body):
    total = 12 + len(body)
    return struct.pack("<II", btype, total) + body + struct.pack("<I", total)


def _pcapng(path, interfaces, packets):
    """A hand-built pcapng at ``path``, little-endian.

    ``interfaces`` is ``[(linktype, if_tsresol or None)]``, ``packets`` is
    ``[(interface, ts_ticks, frame)]``. Hand-built because dpkt's pcapng writer
    emits one interface description block at one resolution, which is the case
    these fixtures are about.
    """
    blob = _ng_block(0x0A0D0D0A,                    # section header
                     struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    for linktype, tsresol in interfaces:
        options = b""
        if tsresol is not None:
            options = (struct.pack("<HH", 9, 1) + bytes([tsresol]) + b"\0\0\0"
                       + struct.pack("<HH", 0, 0))
        blob += _ng_block(1, struct.pack("<HHI", linktype, 0, 65535) + options)
    for interface, ticks, frame in packets:
        body = struct.pack("<IIIII", interface, ticks >> 32, ticks & 0xFFFFFFFF,
                           len(frame), len(frame))
        blob += _ng_block(6, body + frame + b"\0" * (-len(frame) % 4))
    with open(str(path), "wb") as fh:
        fh.write(blob)
    return path


def _pcapng_two_links(path):
    """A pcapng with two interfaces of different link types, a packet on each.

    Interface 0 is Ethernet (link type 1) with a packet at 1.0s, interface 1 is
    raw IPv4 (101) with one at 2.0s, both at the default microsecond clock.
    """
    return _pcapng(path, [(1, None), (101, None)],
                   [(0, 10 ** 6, ETH_FRAME), (1, 2 * 10 ** 6, RAW_FRAME)])


# --- the brief's behaviours -------------------------------------------------

def test_a_cut_holds_exactly_the_packets_of_its_window(tmp_path):
    source = _pcap(tmp_path / "all.pcap", [(100.0, b"a"), (101.5, b"b"), (103.0, b"c")])
    out = tmp_path / "window.pcap"
    result = net_cut.cut(str(source), str(out), 101.0, 103.0)
    # The brief's draft expected two packets, at [101.5, 102.0]; the fixture it
    # writes holds no packet at 102.0, and 103.0 is the window's exclusive end,
    # so what these three really leave in the window is the one at 101.5.
    assert result.written == 1 and result.read == 3 and result.note == ""
    assert result.failed is False
    kept = list(net_flows.read_packets(str(out))[1])
    assert [ts for ts, _frame, _link in kept] == [101.5]
    assert kept == [(101.5, b"b", 1)]       # the frame itself, and the link type written


def test_an_empty_window_writes_no_file(tmp_path):
    source = _pcap(tmp_path / "all.pcap", [(100.0, b"a")])
    out = tmp_path / "window.pcap"
    result = net_cut.cut(str(source), str(out), 200.0, 300.0)
    assert result.written == 0 and not out.exists()
    assert "no packet" in result.note
    # written == 0 with failed False: the window held nothing, the cut did not fail
    assert result.failed is False


def test_a_source_with_two_link_types_keeps_the_first_and_says_so(tmp_path):
    source = _pcapng_two_links(tmp_path / "two.pcapng")
    out = tmp_path / "o.pcap"
    result = net_cut.cut(str(source), str(out), 0.0, 1e12)
    assert result.linktypes == (1, 101) and "101" in result.note
    assert result.written == 1 and result.read == 2 and result.format == "pcapng"
    assert list(net_flows.read_packets(str(out))[1]) == [(1.0, ETH_FRAME, 1)]


def test_two_windows_that_begin_in_the_same_second_stay_disjoint(tmp_path):
    source = _pcap(tmp_path / "all.pcap", [(100.0, b"a"), (100.4, b"b"), (100.9, b"c")])
    first = net_cut.cut(str(source), str(tmp_path / "1.pcap"), 100.0, 100.5)
    second = net_cut.cut(str(source), str(tmp_path / "2.pcap"), 100.5, 101.0)
    assert first.written == 2 and second.written == 1      # the halves add up to the whole


# --- a source is untrusted data --------------------------------------------

def test_a_source_that_is_not_a_capture_is_a_result_not_an_exception(tmp_path):
    bad = tmp_path / "x.bin"
    bad.write_bytes(b"this is not a capture")
    out = tmp_path / "window.pcap"
    result = net_cut.cut(str(bad), str(out), 0.0, 1e12)
    assert result.written == 0 and result.format == "" and not out.exists()
    assert "not a pcap" in result.note
    # the source is the one at fault, which `format` says; the cut itself did not fail
    assert result.failed is False


def test_a_source_that_is_not_there_is_a_result_not_an_exception(tmp_path):
    out = tmp_path / "window.pcap"
    result = net_cut.cut(str(tmp_path / "gone.pcap"), str(out), 0.0, 1e12)
    assert result.written == 0 and result.read == 0 and not out.exists()
    assert "could not read" in result.note


def test_a_truncated_source_cuts_what_was_readable_and_says_so(tmp_path):
    whole = _pcap(tmp_path / "all.pcap", [(100.0, b"aaaa"), (100.5, b"bbbb")])
    source = tmp_path / "cut.pcap"
    source.write_bytes(whole.read_bytes()[:-2])          # the last frame is half there
    result = net_cut.cut(str(source), str(tmp_path / "o.pcap"), 0.0, 1e12)
    assert result.written == 1 and result.read == 1
    assert result.truncated is True and "truncated" in result.note


def test_a_cut_that_cannot_be_written_is_a_result_not_an_exception(tmp_path):
    source = _pcap(tmp_path / "all.pcap", [(100.0, b"a")])
    out = tmp_path / "gone" / "window.pcap"              # no such directory
    result = net_cut.cut(str(source), str(out), 0.0, 1e12)
    assert result.written == 0 and not out.exists()
    assert "could not write" in result.note and result.failed is True
    # the window held that packet, so it did not hold none
    assert "no packet" not in result.note


def test_an_output_path_the_system_refuses_is_a_result_not_an_exception(tmp_path):
    """A path no system call will take is a ``CutResult``, by whichever refusal.

    The output below carries an embedded null, and which of ``cut``'s two
    refusals it meets is decided by the interpreter underneath it. Python 3.9
    walks the path in ``realpath`` through ``islink``, which swallows the
    ``ValueError`` that ``lstat`` raises for a null byte: the refusal check
    then compares the two paths without raising, the cut proceeds, and
    ``open`` is what refuses - "could not write the cut: embedded null byte".
    The 3.12 of the guest and of CI calls ``os.lstat`` in ``realpath`` itself
    and catches only ``OSError``, so the check raises and the pair genuinely
    could not be told apart - "the source and the cut could not be told apart:
    lstat: embedded null character in path".

    Both notes are true where they are given, and ``net_cut`` keeps those two
    sentences apart on purpose, because they are two different mistakes and a
    caller told the wrong one goes looking for the wrong file - which is what
    ``test_a_pair_of_paths_that_cannot_be_compared_is_refused_as_such`` holds
    it to. Which of them *this* input meets is the platform's business and not
    the contract's, so this test names both and requires neither; pinning one
    of them is what made it pass on 3.9 and fail on 3.12 while the module was
    right on both. What holds everywhere is the contract in this test's name:
    nothing raised, nothing was written, no file was left behind under any
    name, exactly one of the two refusals is named - and the note does not say
    the window was empty, because it held a packet and "nothing was on the
    wire" is the one statement this module exists to prevent.
    """
    source = _pcap(tmp_path / "all.pcap", [(100.0, b"a")])
    out = str(tmp_path / "window.pcap") + "\0truncated here"
    result = net_cut.cut(str(source), out, 0.0, 1e12)    # a result, whichever refusal it is
    assert result.written == 0 and result.failed is True
    assert not (tmp_path / "window.pcap").exists()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["all.pcap"]   # nor under any other name
    refusals = [refusal for refusal
                in ("could not write the cut: ",
                    "the source and the cut could not be told apart: ")
                if refusal in result.note]
    assert len(refusals) == 1, result.note      # it says why: one of the two, and only one
    assert "no packet" not in result.note       # the window held one; it is the path that was refused
    assert "over its own source" not in result.note      # the other mistake, which this is not


def test_a_timestamp_no_pcap_can_hold_is_dropped_and_leaves_no_file(tmp_path):
    """Neither record reader vets the numbers in a capture's record headers.

    A corrupt classic record and a pcapng interface whose claimed resolution
    does not match its ticks both name a moment outside the unsigned 32-bit
    seconds field of a pcap record. Writing one raises out of dpkt in the
    middle of the file, which would leave a bare header behind.
    """
    broken = _pcap(tmp_path / "all.pcap", [(100.0, b"a")])
    bytes_of_it = bytearray(broken.read_bytes())
    bytes_of_it[24:32] = b"\xff" * 8            # the first record's seconds and usec
    broken.write_bytes(bytes(bytes_of_it))
    out = tmp_path / "classic.pcap"
    result = net_cut.cut(str(broken), str(out), 0.0, 1e12)
    assert result.written == 0 and result.read == 1 and not out.exists()
    assert "outside what a pcap can hold" in result.note

    # if_tsresol 0 says one tick is one second; the ticks are microseconds
    ng = _pcapng(tmp_path / "ticks.pcapng", [(1, 0)],
                 [(0, 1796000000000000, ETH_FRAME)])
    out = tmp_path / "ng.pcap"
    result = net_cut.cut(str(ng), str(out), 0.0, 1e18)
    assert result.written == 0 and result.read == 1 and not out.exists()
    assert "outside what a pcap can hold" in result.note


def test_a_cut_that_fails_after_it_opened_its_file_removes_it(tmp_path, monkeypatch):
    """A failure between the open and the first packet leaves no 24-byte header.

    The timestamp check above makes a capture's own bytes unable to reach this
    path, so the writer is made to fail the way it did before that check: what
    is under test is what ``cut`` does with the file afterwards.
    """
    source = _pcap(tmp_path / "all.pcap", [(100.0, b"a")])
    out = tmp_path / "window.pcap"

    def refusing_writepkt(self, frame, ts=None):
        raise struct.error("'I' format requires 0 <= number <= 4294967295")

    monkeypatch.setattr(dpkt.pcap.Writer, "writepkt", refusing_writepkt)
    result = net_cut.cut(str(source), str(out), 0.0, 1e12)
    assert result.written == 0 and not out.exists()
    assert "could not write" in result.note and "no packet" not in result.note
    assert result.failed is True


def test_a_cut_asked_to_write_over_its_source_refuses_and_keeps_it(tmp_path):
    source = _pcap(tmp_path / "all.pcap", [(100.0, b"a"), (101.0, b"b")])
    before = source.read_bytes()
    link = tmp_path / "same.pcap"
    os.link(str(source), str(link))                      # one file, two names
    spelt_round_about = tmp_path / "sub" / ".." / "all.pcap"
    for out in (source, spelt_round_about, link):
        result = net_cut.cut(str(source), str(out), 0.0, 1e12)
        assert result.written == 0 and result.read == 0, out
        assert "over its own source" in result.note, out
        assert result.failed is True, out
    assert source.read_bytes() == before                 # the recording, byte for byte


def test_a_pair_of_paths_that_cannot_be_compared_is_refused_as_such(tmp_path, monkeypatch):
    """The refusal says which of the two cases it is: they are two mistakes.

    A caller told "the cut would be written over its own source" about a pair
    that could not be compared at all would go looking for the wrong one. The
    comparison itself can only fail if a file goes away between the two calls
    that look at it, so that race is what is arranged here.
    """
    source = _pcap(tmp_path / "all.pcap", [(100.0, b"a")])
    out = tmp_path / "window.pcap"
    out.write_bytes(b"")            # it exists, so the two files are compared
    assert net_cut._refusal(str(source), str(source)) == \
        "the cut would be written over its own source"
    assert net_cut._refusal(str(source), str(out)) == ""

    def vanished(one, other):
        raise OSError(2, "No such file or directory")

    monkeypatch.setattr(os.path, "samefile", vanished)
    result = net_cut.cut(str(source), str(out), 0.0, 1e12)
    assert result.written == 0 and "could not be told apart" in result.note
    assert "over its own source" not in result.note
    assert out.read_bytes() == b""          # and the output was left alone


# --- the raw reader the cut is built on ------------------------------------

def test_read_packets_gives_the_format_and_each_frame_with_its_own_link_type(tmp_path):
    source = _pcapng_two_links(tmp_path / "two.pcapng")
    result, packets = net_flows.read_packets(str(source))
    assert result.format == "pcapng"            # known before a packet is read
    assert list(packets) == [(1.0, ETH_FRAME, 1), (2.0, RAW_FRAME, 101)]
    assert result.packet_count == 2 and result.truncated is False and result.note == ""


def test_read_packets_on_what_is_no_capture_gives_a_reason_not_an_exception(tmp_path):
    gone, records = net_flows.read_packets(str(tmp_path / "gone.pcap"))
    assert list(records) == [] and "could not read" in gone.note
    bad = tmp_path / "x.bin"
    bad.write_bytes(b"this is not a capture")
    garbage, records = net_flows.read_packets(str(bad))
    assert list(records) == [] and garbage.format == ""
    assert "not a pcap" in garbage.note


def test_read_packets_closes_the_capture_when_its_records_are_dropped(tmp_path):
    """A caller that wanted only the format must not leak the capture's handle.

    The open file is reached through the generator's frame because nothing else
    exposes it: a leak would otherwise only show up as a ResourceWarning from a
    finalizer, which no assertion sees.
    """
    source = _pcap(tmp_path / "all.pcap", [(100.0, b"a")])
    result, records = net_flows.read_packets(str(source))
    held = records.gi_frame.f_locals["fh"]
    assert result.format == "pcap" and not held.closed     # open while it may be read
    del records                                            # the records are never read
    gc.collect()
    assert held.closed
