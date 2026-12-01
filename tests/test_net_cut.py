"""Cutting one time window out of a capture (webui/net_cut.py).

The red record button records a whole adapter into one file; every submission
that ran while it recorded is a window of that recording. What these tests
hold the knife to:

  * a cut holds exactly the packets timed in ``[start, end)``: the packet
    before the window and the packet at its exclusive end stay out
  * two windows that meet at one instant divide the packets between them, so
    one submission's cut never claims a packet of the next one
  * a window with nothing in it writes no file at all, instead of a 24-byte
    pcap header that every reader shows as "nothing happened on the wire"
  * a source with more than one link type keeps the first and names the rest:
    a pcap states its link type once, and a raw IP frame read as Ethernet is
    not a corrupt packet but a plausible wrong one
  * a source that is not a capture, is not there, or ends mid-record is a
    ``CutResult`` that says so, never an exception, and neither is an output
    that cannot be written
  * an output that is the source itself - the same path, a hard link to it or
    another spelling of it - is refused with the source untouched, because a
    cut writes while it reads and would destroy the one recording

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


def _pcapng_two_links(path):
    """A pcapng with two interfaces of different link types, a packet on each.

    Interface 0 is Ethernet (link type 1) with a packet at 1.0s, interface 1 is
    raw IPv4 (101) with one at 2.0s, both at the default microsecond clock.
    Hand-built because dpkt's pcapng writer emits a single interface
    description block, which is the case this fixture is not about.
    """
    blob = _ng_block(0x0A0D0D0A,                    # section header
                     struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    for linktype in (1, 101):
        blob += _ng_block(1, struct.pack("<HHI", linktype, 0, 65535))
    for interface, seconds, frame in ((0, 1.0, ETH_FRAME), (1, 2.0, RAW_FRAME)):
        ticks = int(seconds * 10 ** 6)
        body = struct.pack("<IIIII", interface, ticks >> 32, ticks & 0xFFFFFFFF,
                           len(frame), len(frame))
        blob += _ng_block(6, body + frame + b"\0" * (-len(frame) % 4))
    with open(str(path), "wb") as fh:
        fh.write(blob)
    return path


# --- the brief's behaviours -------------------------------------------------

def test_a_cut_holds_exactly_the_packets_of_its_window(tmp_path):
    source = _pcap(tmp_path / "all.pcap", [(100.0, b"a"), (101.5, b"b"), (103.0, b"c")])
    out = tmp_path / "window.pcap"
    result = net_cut.cut(str(source), str(out), 101.0, 103.0)
    # The brief's draft expected two packets, at [101.5, 102.0]; the fixture it
    # writes holds no packet at 102.0, and 103.0 is the window's exclusive end,
    # so what these three really leave in the window is the one at 101.5.
    assert result.written == 1 and result.read == 3 and result.note == ""
    kept = list(net_flows.read_packets(str(out))[1])
    assert [ts for ts, _frame, _link in kept] == [101.5]
    assert kept == [(101.5, b"b", 1)]       # the frame itself, and the link type written


def test_an_empty_window_writes_no_file(tmp_path):
    source = _pcap(tmp_path / "all.pcap", [(100.0, b"a")])
    out = tmp_path / "window.pcap"
    result = net_cut.cut(str(source), str(out), 200.0, 300.0)
    assert result.written == 0 and not out.exists()
    assert "no packet" in result.note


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
    assert "could not write" in result.note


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
    assert source.read_bytes() == before                 # the recording, byte for byte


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
