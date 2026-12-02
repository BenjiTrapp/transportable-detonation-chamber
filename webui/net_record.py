"""One recording of the whole adapter, from the red button to the files it leaves behind.

The red button in the NETWORK tab records the machine's network cards once, with Windows' own ``pktmon``, and every
submission that falls inside that recording comes out as a capture of its own, cut from the one recording by time.
This module owns all of it for its lifetime, the way ``net_runner.SessionRunner`` owns a fake-internet session, and
by the same patterns:

  * **One recording at a time.** ``pktmon`` has one capture - one ``start``, one ``stop``, one ``status`` - so a
    second ``claim_start`` is ``RecorderBusy`` naming the one that runs. The start is two halves (``claim_start``
    then ``run_start``, Ruling 187) so a route can answer 202 between them, and a claim whose second half never ran
    is given back (``release_claim``): a claim nobody runs would keep the recorder busy for good.
  * **A submission owns a window of the recording and nothing else.** It runs from the submission's own moment less
    ``LEAD_S`` of lead - so the SYN of a connection that began just before the submission is in it - up to the next
    window's start, or to the stop of the recording for the last one. The next window's start, not the next
    submission's moment: the lead has to come out of somewhere, and if it came out of nothing the two files would
    both hold the lead's seconds, which is a packet in two files and a false statement about one of them. The report
    names the lead (``lead_s``) so a window is never read as more precise than it is, and what a submission's file
    holds is *the traffic from that submission to the next one*, which is true without any further bookkeeping -
    not "the detonation", which the server has no way to know the end of. The price of that boundary is paid out
    loud: two submissions closer together than the lead leave the earlier window ending before its own submission
    was sent, and that window says so in its own ``note`` and in ``incomplete``, naming the submission that took
    the seconds and where the traffic went instead (``_windows``). The windows are kept in the order of the clock
    and not of the order the notes arrived (``_insert_by_moment``), because the next row is what closes each one,
    and a row out of order would close a window before it began and hand its traffic to a later one's file. A
    submission timed while one recording ran that reaches the recorder only after it had stopped is a window of
    neither recording - not of the one that followed, which was not running when it was sent - so the recorder
    keeps that row itself and ``status()`` shows it (``_orphan``), because its traffic is in the stopped
    recording's own capture and nothing else can name it.
  * **It never reads as complete when it is not** (the spec's first anti-goal, the rule under which a session keeps
    its own ``incomplete``). Each of these is its own reason in ``incomplete``: a capture that is no longer running
    at the stop, a capture file that reached its size limit, a capture file that is not there, a capture file that
    could not even be looked at (which says nothing about what the recording holds, unlike one that is absent), a
    conversion that failed, a converted capture that cannot be read as a capture, a cut that could not be written
    and one that was broken off part-way and left a short file (``CutResult.failed``, read as the field it is and
    never as the wording of a note; which of the two reasons is said depends on whether a file is there, because
    naming a file that exists as absent is the same false statement in the other direction), a window that ends
    before its own submission, a submission the clock could not time, and every step of the stop that failed. The
    readings that cut the recording short name the last moment the recording holds rather than the moment it was
    stopped - the difference between "nothing was on the wire" and "the recording does not reach that far".
  * **Nothing is invented.** Without a converted capture no window is cut and no file is claimed; a window with
    nothing in it gets no file either, because ``net_cut`` writes none and an empty capture reads to every tool as
    "nothing happened on the wire". ``submissions[i]["file"]`` is None in both cases and the reason is beside it.
    A file whose analysis failed gets no report of it either (``_reports``).
  * **Every file it leaves becomes a report** (``_reports``), one call of ``net_analyze.analyze_pcap`` per file, so
    that both the whole adapter and every window go through the analysis an import goes through and there is no
    second way through thirteen modules. Each report is ``REPORT_MODE``, because what is in an adapter capture
    really went over the wire; a session of the fake internet beside the recording is a note in the report
    (``SESSION_RAN``) and never the mode. What a recording adds to an import is ``report["recording"]``: the report
    of the whole adapter names every window inside it, and a window's report names its own.
  * **The analysis is called the way a session calls it**, never as a bare import: with ``own_hosts`` and with the
    session's own attribution and classification (``net_session.Attribution``, ``net_session.Traffic``). The reason
    is concrete: the operator's browser sits on the host and talks to the guest over the very adapter being
    recorded, and the ``POST /api/submit`` carries the sample's own bytes across the wire. Without TDC's own
    traffic set aside the sample would be in its own report as "a file that crossed the wire", which is a false
    statement about the sample. ``POST /api/network/import`` passes none of the three, and must not be the model.
  * **A report says what it set aside** (``Traffic.summarise``, ``net_session.traffic_incomplete``), because a
    recording gives the attribution no Sysmon reader and so can name a process for nothing: nearly every event of
    an adapter capture is unattributed, and without the counts, the reasons and the sentence that carry it an
    empty ``evidence_findings`` would read as "nothing was found on the wire" when what is true is that nothing
    could be shown to be the sample's. The reasons go where every reader of a report looks for them,
    ``report["recording"]["incomplete"]`` (``memory_evidence.network_incomplete``), because that list is
    recomputed by its readers and not carried. **In whose words** is ``_traffic_words``: a session's own
    sentences for the report of one submission's window, where they are exact, and this module's own for the
    report of the whole adapter, which names no sample and may not say that anything in it is a sample's. A
    classification that failed is a branch of its own in both, because it scores every event and sets nothing
    aside: an all-zero breakdown nothing decided may not print as three absences, and the rule the ordinary
    sentence names for a scored event is not why these were scored.
  * **Every step of the stop runs whatever the one before it did**, each failure named in ``cleanup["failed"]``, in
    ``incomplete`` and in the web UI's log; nothing raises into a route, not even the caller's own clock, which
    every public method here reads through ``_now`` and none of them passes on (``_stop_time``, ``CLOCK_UNREADABLE``,
    ``SUBMISSION_NOT_TIMED``). A clock that answers NaN or an infinity is read as one that could not be read
    (``_moment``), because a moment every comparison is false against is no moment and would have this module
    stating what it cannot know.
  * **What a web UI that died left is taken back when the next one starts** (``recover``): a stop has a ``finally``,
    a killed process has none. A capture still running is stopped - nothing owns it any more, and until it is
    stopped no recording can start at all - and the folders of recordings that never stopped are named, never
    removed: their ``.etl`` may hold a detonation's traffic. A recovery while a recording runs is refused, because
    it would stop that recording's own capture.
  * **The disk cannot be filled unseen** (the third anti-goal): the newest ``KEEP`` recordings are kept and only as
    many of them as ``BUDGET_BYTES`` holds counted together, the newest among them - it is charged to the budget
    first and is only never removed (``_prune``).

What this module does *not* claim: ``pktmon --comp nics`` records every network card of the machine, not the one
adapter of the default route, so "the adapter" here is the machine's cards. On this chamber that is one adapter; on
a machine with two it would be both, and nothing below says otherwise.

Every system call goes through ``net_system.SystemOps`` (``capture_start``, ``capture_stop``, ``capture_running``,
``capture_to_pcapng``), so all of this is tested off Windows against ``FakeSystemOps``. No thread, socket or poll is
here, as in ``net_runner``: the caller that polls asks ``should_stop()`` whether the recording is over its time.

The files of one recording, in ``C:\\dumps\\network\\rec-<time>\\``: ``adapter.etl`` (pktmon's own),
``adapter.pcapng`` (``pktmon etl2pcap``, which really does write pcapng, and what the windows are cut from), one
``submission-<id>-<sha256[:16]>.pcap`` per submission whose window held a packet, and ``recording.json``, the
recording as ``status()`` says it, so the folder says for itself what it holds. Each name says what its bytes are:
a window is what ``net_cut`` writes, a classic pcap of one link type on one clock (its own reasoning says why), so
``.pcap`` is what a window is called - a name that said pcapng would be a false statement about the file, and
readers that dispatch on the magic bytes would not make it a true one. The reports of those files are not written
here: ``stop()`` hands them to its caller, which keeps them where every network report is kept.

The moment of each submission also lives in the web UI's own submissions file, so a web UI that dies mid-recording
does not take the windows with it; ``recording.json`` is written when the recording stops.
"""

import copy
import json
import math
import os
import re
import shutil
import threading
import time
import uuid

import net_analyze
import net_cut
import net_flows
import net_runner
import net_session

ARTIFACT_ROOT = net_runner.ARTIFACT_ROOT

ETL_NAME = "adapter.etl"                # pktmon's own capture file
PCAPNG_NAME = "adapter.pcapng"          # what ``pktmon etl2pcap`` makes of it; the windows are cut from this
STATE_NAME = "recording.json"           # the recording itself

ADAPTER, SUBMISSION = "adapter", "submission"       # the ``kind`` of each report a recording leaves

# What the analysis is told a recording's captures are. An adapter capture holds the packets that really went over
# the wire, so what was sent was received, which is the reading ``online`` carries. A session of the fake internet
# during the recording does not change that - its own servers answered inside this machine, and those answers went
# over the wire too - so that it ran is a note (``SESSION_RAN``) and never the mode (the spec's decision 8).
REPORT_MODE = "online"

MB = 1024 * 1024

# The three numbers of the space a recording may take, **measured on the project's VM on 2026-12-02** with
# scripts/measure-recording.py (Measurement 1 of docs/superpowers/specs/2026-12-01-packet-capture-design.md, which
# carries every reading). Bytes below are decimal (10^6, 10^9) where they come from a measurement and binary where
# a constant is written as a power of two; each says which. Three things it found, and all three are in the numbers:
#
#   * **How large a minute is depends on what is on the wire, over two orders of magnitude.** Two recordings
#     through this button, each with the Phase 2 probe detonating in an isolated session beside it: 60.5 s left
#     9,032,738 bytes of ``.etl``, 19,713,464 of ``adapter.pcapng`` and a folder of 28,984,727 (**9.0, 19.6 and
#     28.8 MB a minute**), and 60.1 s on a busier wire left 44,194,493, 52,259,000 and a folder of 105,447,848
#     (**44.1, 52.2 and 105.3 MB a minute**). With the operator's own panel polling its connections - TDC's own
#     traffic, over the very adapter being recorded - 22.9 s left 54,519,390 bytes of ``.etl`` and 55,300,280 of
#     conversion: **142.8, 144.9 and 287.7 MB a minute**. On a quiet wire, three recordings: 41.6 s left 702,042
#     bytes of ``.etl`` and a folder of 2,751,340 (**1.0 and 4.0 MB a minute**), and Task 7's two left folders of
#     1,640,436 over 12.25 s and 1,973,638 over 14.12 s (**8.0 and 8.4 MB a minute**, of which 1.95 and 1.55 is
#     the ``.etl``). **The two recordings through the button differ by 3.7x in what the folder grew by** (4.9x in
#     the ``.etl`` alone), so no number here is "a minute": they are the range a minute has been seen to cost.
#   * **The conversion is 1.01 to 3.12 times the ``.etl``**, not a constant: the ``.etl`` is compressed and a
#     pcapng is not, so the ratio follows how compressible the traffic was (1.01x and 1.18x bulk HTTP, 1.72x,
#     2.18x through the button, 3.12x both quiet recordings of Task 7). **A whole folder is 2.4 to 5.4 times its
#     ``.etl``** - measured 2.39x, 3.21x, 3.92x, 4.12x and 5.43x over the five recordings - and the top of that
#     range comes from the cut, which is a second copy of the part of the recording its window covers: in Task 7's
#     second recording the window was 473,772 of 1,134,840 bytes, **24.0% of the folder**, where the first minute
#     through the button had a window of 238,525 bytes (0.8%) and the second one of 8,994,355 (8.5%). Those five
#     figures are read from each folder's own bytes, and so is each of these three shares - but only Task 7's
#     473,772 is a cut file's own size: both windows through the button are what their folder holds beyond its two
#     captures, so each of the two carries a ``recording.json`` of about a kilobyte with it. (The first of them
#     holds 582 of that recording's 16,163 packets, which is 3.6% - a share of the packets, of none of these
#     bytes.) The other two of Measurement 1's seven folder rates come from a **raw** pktmon capture and have no
#     folder to read: ~128 MB a minute with four of this host's threads pulling the web UI's page (47.2 of
#     ``.etl`` plus 81.2 of conversion), and the 287.7 of the operator's panel above. Both are the sum of the
#     ``.etl`` and its conversion, which is a **floor** for what a folder of that wire would be, because a folder
#     adds ``recording.json`` and a cut per submission.
#   * **What ``--file-size`` does is not what the design assumed, and it is not predictable from the number.**
#     pktmon's log mode is circular unless ``--log-mode`` says otherwise - its own ``start`` prints
#     "Protokollierungsmodus: Circular" and its help says "Standard ist kreisf" + o-umlaut + "rmig" - so what goes
#     is the *oldest*, not the newest. And the number is no bound: ``--file-size 4`` left 7,327,450 bytes,
#     ``--file-size 1`` left 1,837,886, about 1.8 times the limit in both. Measured with this host pulling the web
#     UI's page to load the wire: at ``--file-size 16`` the capture came out holding **no packet at all**, twice
#     (the ``.etl`` 3,397 and 3,409 bytes, ``pktmon stop`` reporting no lost events and ``etl2pcap`` "Pakete
#     insgesamt: 0"); at 32 and 64, carrying 6.35 and 5.58 MB/s of wire, the oldest 12 s were missing although the
#     file was far below its limit; at 512, carrying 0.56 MB/s, a 44 s window came out whole, and so did the 60 s
#     recording through the button (its first packet 0.55 s after the start). **Two things differ between those
#     rows at once**, the limit and the load, so which of the two did it is **not** established here - the run that
#     would have separated them (a small limit under a small load) was lost to the guest's intermittent WinRM
#     fault. What is established: every capture that came out whole had a limit of 512 or more, and both that came
#     out empty had 16.
SIZE_MB = 10240                         # --file-size of one recording's .etl, 10 GiB (10.74e9 bytes): large,
                                        # because every capture that came out whole was measured at 512 or above
                                        # and both that came out empty were at 16, and above the 8.57e9 bytes the
                                        # heaviest wire measured (142.8 MB/min) writes in a whole ``CAP_S``. It is
                                        # not a promise about the file's size - measured, pktmon went 1.8x over its
                                        # limit - only a limit that wire does not reach in that time. The file is
                                        # not reserved (``--file-size 10240`` left 27,536 bytes after 2 s) and C:\
                                        # on this chamber had 101.42e9 bytes (94.46 GiB) free
KEEP = 5                                # recording folders kept, newest first - fewer than the session's
                                        # net_runner.NETWORK_KEEP = 20, and it is not what bounds the disk: the
                                        # five folders measured ran from 1,640,436 bytes (a quiet 12.25 s) to
                                        # 105,447,848 (a loud minute through the button), and an hour of the
                                        # heaviest wire reaches ~23e9, a span of four orders of magnitude that no
                                        # count of folders can bound. The budget below is what bites; this keeps
                                        # the ordinary case tidy
BUDGET_BYTES = 24 * 1024 * MB           # and no more than this many bytes (24 GiB, 25.77e9) in the newest ``KEEP``
                                        # folders **counted together**, which is how ``_prune`` counts: the
                                        # recording that was just made is charged to the budget first
                                        # (``used = _folder_bytes(current)``) and is only never *removed*, so this
                                        # is the room for all of them and not the room beside the newest one.
                                        #
                                        # Derived so that the input's own shortcoming is in the number. The
                                        # heaviest wire measured wrote 287.7 MB a minute **of files** (142.8 of
                                        # ``.etl`` plus 144.9 of conversion, read off a raw capture that had no
                                        # folder), and that is a floor: a real folder adds ``recording.json`` and a
                                        # cut per submission, and the largest cut measured was 24.0% of its folder
                                        # (Task 7's second recording). Allowing that share - a folder of 1.32x its
                                        # files - a whole recording of the longest a session may run
                                        # (net_session.HARD_CAP_S = 1800 s) is 11.36e9 bytes, so **two of them fit
                                        # side by side** with 13% to spare and the recording before this one is not
                                        # pruned away for being long. 20 GiB missed that by 5.5% and 8 GiB, which
                                        # reasoned from the floor alone, by far more. One whole ``CAP_S`` recording
                                        # of that wire at the same share (22.72e9) fits as well, so an hour-long
                                        # one does not by itself empty the list.
                                        #
                                        # What it still cannot bound: a folder larger than all of it, which a
                                        # window covering its whole recording would make - the cut is then a second
                                        # conversion, (142.8 + 2 x 144.9) MB a minute, 25.96e9 for an hour, 0.7%
                                        # above this budget. Then every older folder goes and the disk holds that
                                        # one, because ``_prune`` never removes the newest. 24 GiB is 25.4% of the
                                        # free disk measured above

# A session runs for at most ``net_session.HARD_CAP_S``, so a recording must be able to hold a whole one: written as
# a multiple of it, because a recording that ended mid-session would cut a detonation in half. Twice over leaves
# room for a session that starts after the recording did.
CAP_S = 2 * net_session.HARD_CAP_S

# The lead of a window, in seconds: the SYN of a connection that began just before the submission was sent is part
# of what that submission did. It is named in the report, because a window with a lead is not the submission's own
# span and must not be read as one.
LEAD_S = 2.0

BY_OPERATOR = "the operator stopped it"
AT_THE_CAP = "it reached the time limit of a recording (%d s)"

CAPTURE_GONE = ("the packet capture was no longer running when the recording was stopped: pktmon reports no "
                "capture, so something other than this recording stopped it - a sample with administrator rights "
                "can run 'pktmon stop' - and the recording ends where that happened, not at its stop. %s")
NO_CAPTURE_FILE = ("the capture file %s is not there after the stop: pktmon wrote none, or something removed it, so "
                   "this recording holds no packet at all and no window was cut")
NOT_CONVERTED = ("there is no converted capture (%s) of this recording: there is nothing a window of it could be "
                 "cut out of, so what the submissions of this recording say about their traffic is nothing at all, "
                 "and that is the absence of a capture, not a quiet wire")
CONVERTED_IN_PART = ("the conversion of this recording did not finish (the failed step above says why) and yet %s "
                     "is there: it holds as much of the recording as had been written when the conversion broke "
                     "off, and it is the only capture a window of this recording could be cut out of. No window "
                     "of this recording is a window of the whole recording; what each one came to is on its row")
ETL_AT_LIMIT = ("the capture file reached its size limit of %d MB (%d bytes of %d): pktmon's log mode is circular - "
                "its own start prints so - so what goes at the limit is the *oldest* of this recording and not its "
                "end, and measured on this chamber a loaded capture does not always hold its whole span even below "
                "its limit. So this recording is not to be read as one that holds its own beginning, and how much "
                "of it is missing cannot be told from here. %s. A submission anywhere in the recording reads as "
                "quiet when its traffic is simply not in the file")
TRUNCATED = ("the converted capture ends in the middle of a record: the recording was cut off, and what was on the "
             "wire after that point is in no file of this recording")
WINDOW_TOO_EARLY = ("the window of submission %s (%s to %s) ends before the moment that submission was sent (%s), so "
                    "none of its own traffic can be in it: %s. What that submission did on the wire is inside the "
                    "window that follows, where it cannot be told from the traffic of the submission that one is "
                    "named for")
WINDOW_NEXT_CAME = ("submission %s came %g s after it, and a window begins %g s before its submission, so the later "
                    "window takes those seconds back")
WINDOW_STOPPED_AFTER = ("the recording was stopped %g s after it, inside the %g s a window begins before its "
                        "submission")
CUT_FAILED = ("the window of submission %s could not be cut out of the recording: %s. What that window held is in "
              "%s and in no file of its own")
CUT_BROKEN_OFF = ("the cut of submission %s was broken off after %d packet(s): %s. Its file is there but short - it "
                  "holds the beginning of the window and not the rest, and the whole of the window is in %s")
NOT_A_CAPTURE = ("the converted capture %s could not be read as a capture at all (%s), so no window was cut out of "
                 "it: what the submissions of this recording say about their traffic is the absence of a capture, "
                 "not a quiet wire")
ETL_UNMEASURED = ("whether the capture file %s is there, and how large it is, could not be read (the failed step "
                  "above says why), so nothing was converted and no window was cut out of this recording - and "
                  "nothing here says the recording is empty, only that it could not be looked at")
STOP_NOT_TIMED = ("the clock of this recording could not be read when it was stopped (the failed step above says "
                  "why), so the stop has no time of its own: the last moment this recording knows of (%s) stands in "
                  "for it, and the window of the last submission ends there rather than at the stop")
NOT_A_MOMENT = ("the clock answered %s, which is no moment of any clock: every comparison against it is false, so "
                "nothing of this recording could be dated or ordered by it")
CLOCK_UNREADABLE = ("the clock this recording was given could not be read when it started (it is the caller's), so "
                    "the machine's own clock timed the start instead (%s); a submission whose moment that clock "
                    "cannot name gets no window in this recording")
SUBMISSION_NOT_TIMED = ("submission %s came in while this recording ran, but the clock could not be read at that "
                        "moment (it is the caller's), so it has no window and no file of its own here: what it did "
                        "is in the recording of the whole adapter and nowhere else")
# The same sentence for the other way a submission inside a recording ends up with no window: it was timed while one
# recording ran and reached this recorder only after that recording had stopped (``_orphan``). It cannot be said in
# the recording it belongs to - that one had closed its windows and written its ``recording.json`` before the row
# existed - and it must not be said in the recording that followed, which was not running when the submission was
# sent. So the recorder itself keeps the row and ``status()`` shows it; without that the submission is named nowhere
# at all, while its traffic sits in the stopped recording's own capture of the whole adapter.
SUBMISSION_ORPHANED = ("submission %s came in while recording %s ran and reached this recorder only after that "
                       "recording had stopped, so it has no window and no file of its own in it - that recording "
                       "had closed its windows and written its %s before this row existed - and none in any "
                       "recording that followed, because a moment of one recording is no submission of another. "
                       "What it did is in the recording of the whole adapter in %s, whose own report says what is "
                       "there, and in no file of its own anywhere")
ORPHAN_NOT_TIMED = ("and the clock could not be read at that moment either (it is the caller's), so this row "
                    "carries no moment of its own to say where in that recording its traffic is")
LAST_MOMENT = "Nothing in the recording is later than %s"
LAST_MOMENT_UNKNOWN = "How far the recording got cannot be told: it holds no packet that could be read and dated"
STEP_FAILED = "the step %s of the stop failed: %s"
NOT_ANALYZED = ("the capture %s of this recording could not be analyzed (%s), so it is in no report of this web UI: "
                "what it holds is in the file alone, and nothing here says it holds nothing")

# A session beside the recording is a note and never the mode (the spec's decision 8). What the note said before
# Measurement 3 - that this recording is the cross-check of the capture that session generated for itself - is
# measured to be false on this chamber and says the opposite of what the file holds, so it says what was measured
# instead: in two runs, of the 44 and 24 conversations one session's own generated capture held, the recording of
# the same minute held two packets (a SYN and its retransmission) and then none at all, because the fake
# internet's servers sit on this machine's own addresses and that traffic never reaches a network card (with
# ``--comp all`` no more than with ``nics``). The note is the one place a reader of *this* report would look.
SESSION_RAN = ("a session of the fake internet ran while this recording was made (%s): what reached the names of "
               "that session was answered by TDC's own servers inside this machine and not by the internet - and "
               "those servers sit on addresses of this machine, so that traffic went back through the stack and "
               "over no network card. It is therefore not in this recording and this recording is no cross-check "
               "of the capture that session generated for itself: measured on this chamber twice, of 44 and of 24 "
               "conversations in such a capture, two packets and then none were in the recording of the same "
               "minute. What is here is the wire that session was not talking on. The mode of this report is %s "
               "all the same: these are the packets that went over the wire. A session that began and ended "
               "between two of the moments this recording was asked anything is in no note here")

# What the report of the *whole adapter* says of what it scored and what it set aside. A session's own sentences
# (``net_session._traffic_note``, ``net_session.unattributed_incomplete``) are exact for the report of one
# submission's window - that file is one submission's, and an event in it is the sample's or is not - and false
# here, because this capture is of every network card of the machine and names no sample at all. "all 12 event(s)
# are the sample's and were scored" about it would be the plainest false statement this module could make, and
# ``report["note"]`` is the one field of this the web UI already renders. The session's constants are left exactly
# as they are: a session's report depends on them being about a session.
ADAPTER_TRAFFIC = ("this is the recording of the whole adapter and it names no one sample, so nothing in it is "
                   "scored as a sample's doing: %d event(s) were scored (a lookup through the DNS Client service "
                   "is scored whoever asked it, Ruling 164) and %d were set aside - %d of TDC's own, %d "
                   "housekeeping of Windows, %d that no process could be named for. Whose an event is, is asked "
                   "in the report of a submission's window and only there")
# The same for a classification that failed, which is the branch ``net_session._traffic_note`` has had all along
# and this one had none of. ``net_analyze`` catches a ``classify`` that raises, strips ``origin`` from **every**
# event and says so in ``report["errors"]``, so ``summarise(classify_missing=False)`` counts all of them as scored
# and as ``unclassified`` and ``set_aside`` stays all-zero. ``ADAPTER_TRAFFIC`` would then make two false
# statements at once: it names one rule (Ruling 164) as the reason every event was scored, where the reason is
# that the classification failed and no rule was reached; and its three counts print as three measured absences,
# "0 of TDC's own" the worst of them - the operator's browser talks to the guest over the very adapter being
# recorded, and Measurement 1 found that panel to be the heaviest wire on this chamber, so TDC's own traffic is
# the one thing a recording of it certainly holds. What is said instead is that of those events nothing could be
# set aside, which is the honest reading of an all-zero breakdown nothing decided. The sentences speak of the
# unclassified events alone, so they stay true of a summary that holds classified events beside them - which this
# module's own path never produces, every event losing its ``origin`` together, while ``Traffic.summarise`` is
# anyone's to call and its ``set_aside`` carries whatever was decided.
ADAPTER_TRAFFIC_UNCLASSIFIED = ("this is the recording of the whole adapter and it names no one sample, so nothing "
                                "in it is scored as a sample's doing: %d event(s) were not classified (see errors) "
                                "and were all scored, whoever's they are. Of those nothing could be set aside: how "
                                "many of them are TDC's own traffic - which crosses this adapter whenever the "
                                "operator's browser talks to this web UI - how many are housekeeping of Windows "
                                "and how many no process could be named for is not decided here, and none of the "
                                "three is absent for not having been counted. Whose an event is, is asked in the "
                                "report of a submission's window and only there")
ADAPTER_UNATTRIBUTED = ("%d event(s) of this recording could not be attributed to any process and were not "
                        "scored. Whose they are is not decided here either: this report names no sample, and the "
                        "report of a submission's window is where that question is asked (see "
                        "recording.traffic.unattributed.reasons)")
ADAPTER_UNCLASSIFIED = ("%d event(s) of this recording were not classified and were all scored, whoever's they are "
                        "(the classification failed, see errors): none of them could be set aside, so TDC's own "
                        "traffic is among these findings like anything else - the operator's browser talks to this "
                        "web UI over the very adapter being recorded, and measured on this chamber that is the "
                        "heaviest wire there is - and nothing here says how much of this recording is whose (see "
                        "recording.traffic.unclassified)")

# A recording's own words for the two sentences ``net_session`` writes about a session's attribution, which would
# otherwise be carried into ``recording.traffic`` verbatim: NO_READER names "the session" and NOT_ASKED "the fake
# internet", and a reader who has just read SESSION_RAN would take them for statements about *that* session -
# which has a Sysmon reader of its own (``net_runner``), so they would be false of the only session the report
# mentions. Said once here, because this module gives the attribution no Sysmon reader and accepts no connection,
# so this is the one reason every unattributed event of a recording has. A task that gives the recorder a reader
# must let the attribution's own reasons through again instead of this one.
NO_PROCESS_HERE = ("no process could be named for it: a recording of the adapter accepts no connection of its "
                   "own, so the TCP table is asked about nothing, and it gives the attribution no Sysmon records "
                   "to correlate against - so no event of an adapter capture carries a process, whoever sent it")
NO_TREE_HERE = ("no process tree of a sample was looked for: a recording records the adapter and runs no "
                "detonation of its own, so nothing here knows which processes are a sample's")

CAPTURE_TAKEN_BACK = ("a packet capture was still running when the web UI started: pktmon reports one and no "
                      "recording of this web UI owns it, so it was stopped - pktmon has one capture, and until it "
                      "is stopped no recording can start")
LEFT_BEHIND = ("the folder of a recording that never stopped is left as it is: %s (%s), %s. Its capture file may "
               "hold a detonation's traffic; it is counted and pruned like any other recording's folder")

IDLE, STARTING, RUNNING, STOPPING, RECOVERING = "idle", "starting", "running", "stopping", "recovering"

_FOLDER = re.compile(r"rec-\d{8}T\d{6}Z(?:-\d+)?")
_UNSAFE = re.compile(r"[^A-Za-z0-9._-]")
MAX_NAME_PART = 32          # of the id and the hash in a file name: a name of this folder, not a path and not long
MAX_SESSIONS_NAMED = 8      # sessions a report's note names one by one; the rest are counted (``_session_note``)
MAX_ORPHANS = 16            # submissions kept in ``status()["orphans"]`` (``_orphan``): the recorder keeps that list
                            # for its whole lifetime and not for one recording's, so it is capped - the oldest row
                            # goes and ``orphans_total`` counts every one there has been, so a capped list is never
                            # read as the whole count

# Every moment a classic pcap can name (its record header holds the seconds in an unsigned 32-bit field), which is
# what ``net_cut`` writes and what it drops a record for. A capture's own numbers are vetted by no reader, so the
# same bound keeps a corrupt record from dating this module's findings.
_MAX_TS = float(1 << 32)


class RecorderBusy(RuntimeError):
    """A start, a stop or a recovery while a recording is starting, running or stopping. ``recording`` is what
    runs."""

    def __init__(self, message, recording=None):
        super().__init__(message)
        self.recording = dict(recording or {})


class NoRecording(RuntimeError):
    """A stop with no recording to stop."""


def _error_text(exc):
    try:
        return str(exc) or exc.__class__.__name__
    except Exception:                   # an exception whose own text cannot be made
        return exc.__class__.__name__


def _stamp(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def _moment(value):
    """``value`` as a moment of the clock, or None when it is not one. What ``float(value)`` raises is the caller's.

    ``float()`` keeps NaN and the two infinities and raises on neither, so without this a clock that answered one of
    them would be read as a clock that *was* read, and NaN is the worse of the two: every comparison against it is
    False, so the row would stay where it was put in ``_insert_by_moment`` whatever its value, ``at`` would clamp to
    the recording's own start (``max`` keeps the first of the two), the window before it would collapse and say
    "came nan s after it" for a reason, and ``should_stop`` would read it as past the cap and end the recording.
    Each of those is the recorder stating something it cannot know, which is the one thing this module must not do.

    A moment that is not a real finite number is no moment at all, which is what None says, and every reader of the
    clock here already has a stand-in and a reason for a clock it could not read (``_now``, ``_stop_time``).
    """
    moment = float(value)
    return moment if math.isfinite(moment) else None


def _part(value, fallback):
    """One part of a file name, made a name of the recording's own folder and nothing else.

    A submission's id and hash come from a request, so they are not paths: everything but letters, digits, dot,
    dash and underscore goes, leading and trailing dots go with it (``..`` is a folder, not a name), and what is
    left is cut to ``MAX_NAME_PART``. A part that is empty afterwards is ``fallback``.
    """
    text = _UNSAFE.sub("", str(value or ""))[:MAX_NAME_PART].strip(".")
    return text or fallback


def _submission_name(submission_id, sha256):
    """The file name of one submission's window: ``submission-<id>-<the hash's first 8 bytes, 16 hex digits>.pcap``,
    ``.pcap`` because that is what ``net_cut`` writes into it."""
    return "submission-%s-%s.pcap" % (_part(submission_id, "unknown"), _part(sha256, "nosha256")[:16])


def _unique(name, taken):
    """``name``, or a numbered variant when another submission of this recording took it already.

    Two ids that look alike once they are made safe would otherwise write over each other's window, and the
    operator would believe both were recorded (the design's decision 4b: every submission gets its own file).
    """
    base, extension = os.path.splitext(name)
    candidate, n = name, 1
    while candidate in taken:
        n += 1
        candidate = "%s-%d%s" % (base, n, extension)
    taken.add(candidate)
    return candidate


def _folder_bytes(directory):
    """How many bytes a recording's folder holds; what cannot be read counts as nothing.

    The scan is closed whatever it raises (``with``): an iterator left open is a ``ResourceWarning`` in the test
    output of a project that keeps that output clean.
    """
    total = 0
    try:
        with os.scandir(directory) as entries:
            for entry in entries:
                try:
                    if entry.is_file(follow_symlinks=False):
                        total += entry.stat(follow_symlinks=False).st_size
                except OSError:
                    continue
    except OSError:
        return total
    return total


def _write_json(path, data):
    """Replace ``path`` whole: a reader never sees half a ``recording.json``."""
    temporary = path + ".tmp"
    with open(temporary, "w", encoding="utf-8") as fh:
        json.dump(data, fh, default=str)
    os.replace(temporary, path)


def _add_note(report, text):
    """``text`` after what the report's note already says, as ``net_runner`` adds a session's own notes to one."""
    if not text:
        return
    report["note"] = "%s; %s" % (report["note"], text) if report.get("note") else text


def _insert_by_moment(submissions, row):
    """``row`` into ``submissions`` in the order of ``submitted_at``, and the place it took.

    The list is in the order of the clock and not of the order the notes arrived, because every reader of it
    depends on that: ``_windows`` closes each window at the next row's start, ``_cut_submissions`` names and
    numbers the files in that order, and the reports name the windows in it. A submission's moment is read before
    the lock is taken, so two submissions can reach the lock in the other order - the later one first, while the
    earlier one is still inside the caller's session hook - and appending would then close the earlier window
    before it began, hand its traffic to the later one's file, and leave the later one reading as quiet with a
    gap of minus some seconds for a reason.

    The scan is from the end, where a submission belongs when nothing was out of order, so the ordinary case
    walks nothing. Equal moments keep the order they were noted in (``>``, not ``>=``): two submissions of one
    instant are not reordered against each other.
    """
    position = len(submissions)
    while position and submissions[position - 1]["submitted_at"] > row["submitted_at"]:
        position -= 1
    submissions.insert(position, row)
    return position


class Recorder:
    """Runs one recording of the adapter at a time (see the module).

    ``ops`` is the machine's ``net_system.SystemOps``, ``root`` the folder that holds one folder per recording,
    ``clock`` the recording's clock. ``keep`` is how many recording folders are kept and ``budget_bytes`` how many
    of their bytes; ``size_mb`` is the limit pktmon is given for the ``.etl`` and ``cap_s`` the longest a recording
    may run before ``should_stop()`` says it is over its time.

    ``rules``, ``baseline`` and ``own_hosts`` are the analysis's three, the ones a session is given
    (``net_runner.SessionRunner``): the rule files or a loaded ``net_rules.RuleSet``, a
    ``net_baseline.NetBaseline`` and the names TDC itself contacts (``net_session.hosts_of``). ``own_hosts`` left
    empty sets aside nothing by name, so the caller that knows those names passes them, as ``app.py`` does for a
    session. ``session_status`` answers what the fake internet's session runner is doing
    (``net_runner.SessionRunner.status``) and is read wherever this recorder is asked anything, so that its reports
    can say a session ran beside the recording; None when there is nothing to ask.

    **The hook is read with no lock of this recorder held, and only while a recording runs** - that is
    ``_read_session``'s own contract, and the two tests that keep it are
    ``test_the_session_hook_is_never_read_under_the_recorders_lock`` and
    ``test_a_submission_outside_a_recording_asks_nothing_of_the_session_hook``. So nothing the hook does can block
    a submission, a poll of ``status()`` or the stop, and a hook that reaches the machine is not a correctness trap
    here. Reading what is already there is still what it should do rather than building a session runner of its
    own: building one reads the machine (PowerShell), and the first submission inside a recording would pay for
    it.
    """

    def __init__(self, ops, root=ARTIFACT_ROOT, clock=time.time, keep=KEEP, size_mb=SIZE_MB, cap_s=CAP_S,
                 budget_bytes=BUDGET_BYTES, rules=None, baseline=None, own_hosts=(), session_status=None):
        self.ops = ops
        self.root = root
        self.clock = clock
        self.keep = int(keep)
        self.size_mb = int(size_mb)
        self.cap_s = float(cap_s)
        self.budget_bytes = int(budget_bytes)
        self.rules = rules
        self.baseline = baseline
        self.own_hosts = tuple(own_hosts or ())
        self.session_status = session_status
        self._lock = threading.Lock()
        self._phase = IDLE
        self._state = None              # the recording that runs, or the last one that ran
        self._claim_running = False     # the second half of a claim is under way
        self._last_start_error = None
        self._recovery = {"ran": False, "at": None, "taken_back": [], "failed": []}
        # the submissions timed inside a recording that had stopped before their row could be filed (``_orphan``).
        # This recorder's and not one recording's, as ``_recovery`` and ``_last_start_error`` are: the recording
        # they belong to has written its ``recording.json``, and the one that followed must claim nothing of them.
        self._orphans = []
        self._orphans_total = 0

    # --- the phases ---------------------------------------------------------------------------------------------

    def _now(self, fallback=None):
        """``(moment, read)``: the recording's clock, read so that it cannot raise into a caller.

        The clock is the caller's own and a route's thread is on the other side of it, so a clock that raises is
        this module's to absorb rather than to pass on - the same rule the steps of a stop follow, where ``attempt``
        does the absorbing and keeps the error's own words. Outside a stop there is no step machinery, so the read
        comes through here, and every caller of it picks a stand-in it can defend and says where it matters that
        the stand-in was used (``CLOCK_UNREADABLE``, ``SUBMISSION_NOT_TIMED``). ``read`` is False when the clock
        could not be read, so a caller never has to tell a stand-in from a real moment by its value - and a clock
        that answers NaN or an infinity is one that could not be read, which is ``_moment``'s whole reason.
        """
        try:
            moment = _moment(self.clock())
        except Exception:               # noqa: BLE001 - the caller's clock; nothing of it may reach the caller back
            return fallback, False
        return (moment, True) if moment is not None else (fallback, False)

    def _busy(self, what):
        if self._phase == RECOVERING:
            return RecorderBusy("the recovery of what a recording that died left behind is running (the web UI has "
                                "just started); a recording cannot be %s until it has finished" % what)
        state = self._state or {}
        # what runs, as three flat values: nothing of the recorder's own state goes out with an exception
        running = {"id": state.get("id"), "dir": state.get("dir"), "started": state.get("started")}
        return RecorderBusy("a recording of the adapter is %s: %s (started %s); it cannot be %s now"
                            % (self._phase, running["id"], _stamp(running["started"] or 0), what), running)

    def claim_start(self):
        """The first half of the start: the ``starting`` phase taken, nothing changed on the machine. Returns
        ``status()``; ``RecorderBusy`` when a recording is under way. A clock that cannot be read does not refuse
        the start: the machine's own clock times it, and the recording says so."""
        with self._lock:
            if self._phase != IDLE:
                raise self._busy("started")
            self._phase = STARTING
            self._last_start_error = None
            # no recording exists yet, so there is no moment of its own to stand in: the machine's clock is the
            # nearest defensible one, and a recording whose start it timed says that in its own report
            started, read = self._now(time.time())
            self._state = {"id": uuid.uuid4().hex, "dir": None, "started": started, "stopped": None,
                           "reason": None, "submissions": [], "sessions": [], "reports": [],
                           "incomplete": [], "cleanup": self._new_cleanup()}
            if not read:
                self._state["incomplete"].append(CLOCK_UNREADABLE % _stamp(started))
        return self.status()

    def release_claim(self):
        """Give back a claim whose second half never ran (the caller failed between the halves): True when one was
        given back. A claim whose work runs, or none, is left as it is."""
        with self._lock:
            if self._claim_running or self._phase != STARTING:
                return False
            self._phase, self._state = IDLE, None
            return True

    def run_start(self):
        """The second half of the start, after ``claim_start``: the capture started. Returns ``status()``. What the
        machine raises is raised unchanged, with the phase back to idle, nothing of the recording left and the
        reason in ``status()["last_start_error"]``. ``NoRecording`` without a claim to run: a second ``run_start``
        would start a second capture of the one pktmon has."""
        with self._lock:
            if self._phase != STARTING or self._state is None:
                raise NoRecording("there is no claimed start to run (claim_start first); the recorder is %s"
                                  % self._phase)
            self._claim_running = True
            state = self._state
        try:
            self._begin(state)
        except BaseException as exc:
            with self._lock:
                self._last_start_error = _error_text(exc)
                self._phase, self._state, self._claim_running = IDLE, None, False
            self._discard_empty_dir(state.get("dir") if state else None)
            net_runner._say("[network] the recording could not be started: %s" % _error_text(exc))
            raise
        with self._lock:
            self._phase = RUNNING
            self._claim_running = False
        return self.status()

    def status(self):
        """``phase`` (``idle``, ``starting``, ``running``, ``stopping``, and ``recovering`` while a recovery runs),
        and the recording that runs or the last one that ran: ``id``, ``dir``, ``started``, ``stopped``, ``elapsed``,
        ``remaining`` (of ``cap_s``), ``reason`` (why it stopped), ``submissions`` (in the order of the clock, each
        with ``id``, ``sha256``, ``filename``, ``submitted_at``, ``at`` and ``until`` - the window, with ``lead_s``
        of lead in it - ``file``, ``packets`` and the cut's own ``note``; ``until``, ``file`` and ``packets`` are
        None until the recording stops, which is when the window's end is known), ``sessions`` (the sessions of
        the fake internet seen beside this recording: ``id``, ``mode``, ``at``), ``reports`` (one row per report
        the stop made: ``kind`` (``adapter`` or ``submission``), ``id``, ``file``, ``sample_sha256`` and
        ``submission``, the report itself carried by the answer of ``stop()`` and not by this), ``incomplete``
        (every reason this recording is not to be read as a complete one) and ``cleanup`` (what the stop did).
        ``last_start_error`` says why the last start failed, ``recovery`` what ``recover()`` took back when the
        web UI started, and ``orphans`` the submissions this recorder was told of inside a recording that had
        stopped before their row could be filed (``id``, ``sha256``, ``filename``, ``submitted_at``, ``recording``
        and ``dir`` - the recording they were timed in and its folder - and ``reason``). Those three are this
        recorder's own and no recording's: they outlive one recording, so they are in no ``recording.json``, and
        ``orphans`` is the newest ``MAX_ORPHANS`` of them with ``orphans_total`` counting every one there has
        been."""
        with self._lock:
            phase, error = self._phase, self._last_start_error
            state = copy.deepcopy(self._state)
            recovery = copy.deepcopy(self._recovery)
            orphans, orphans_total = copy.deepcopy(self._orphans), self._orphans_total
        out = {"phase": phase, "id": None, "dir": None, "started": None, "stopped": None, "elapsed": None,
               "remaining": None, "lead_s": LEAD_S, "cap_s": self.cap_s, "reason": None, "submissions": [],
               "sessions": [], "reports": [], "incomplete": [], "cleanup": None, "last_start_error": error,
               "recovery": recovery, "orphans": orphans, "orphans_total": orphans_total}
        if state is not None:
            for key in ("id", "dir", "started", "stopped", "reason", "submissions", "sessions", "reports",
                        "incomplete", "cleanup"):
                out[key] = state[key]
            end = state["stopped"] if state["stopped"] is not None else self._now()[0]
            if end is not None:         # a clock that cannot be read leaves both unknown, which is what None says
                out["elapsed"] = max(0.0, end - state["started"])
                out["remaining"] = max(0.0, self.cap_s - out["elapsed"])
        return out

    def note_submission(self, submission_id, sha256, filename):
        """A submission came in now: it owns the window of this recording from now less ``LEAD_S`` to the next
        window's start or to the stop. Nothing when no recording runs - a submission outside a recording is one
        nobody recorded, and saying so is the route's business, not this one's. A submission the clock cannot time
        gets no window either, and the recording says that rather than inventing one.

        A submission timed while one recording ran that reaches this recorder only after that recording had stopped
        is in neither recording's list, and the recorder keeps the row itself (``_orphan``, ``status()["orphans"]``)
        rather than dropping it: nothing else can name it, and its traffic is in the stopped recording's own
        capture of the whole adapter.
        """
        with self._lock:
            if self._phase != RUNNING or self._state is None:
                return                  # and nothing is asked of the caller's hook: every submission of this
                                        # machine comes through here, recording or no recording
            # the recording this submission's moment is taken in, and the folder its traffic ends up in
            noted, noted_dir = self._state["id"], self._state["dir"]
        # The submission's own moment first, before anything that can be slow: its window is cut from it. Then the
        # session, outside the lock (``_read_session``). The lock is given up for both, so below the recording is
        # asked for again - and by its id, not by the phase alone: a moment taken while one recording ran is no
        # submission of the next one, whatever the clock says of its value, and the recording it was taken in has
        # closed its windows by then. The row goes in by its moment (``_insert_by_moment``), because two
        # submissions can reach the lock in the other order while the first is inside the hook.
        at, read = self._now()
        seen = self._read_session()
        with self._lock:
            state = self._state if self._phase == RUNNING else None
            if state is None or state["id"] != noted:
                line = self._orphan(submission_id, sha256, filename, at, read, noted, noted_dir)
            else:
                self._keep_session(state, seen)
                if not read:
                    # a moment nobody can name is no window: every file here is cut by time
                    state["incomplete"].append(SUBMISSION_NOT_TIMED % _part(submission_id, "unknown"))
                    line = ("submission %s came in, but the clock could not be read: it has no window here"
                            % _part(submission_id, "unknown"))
                else:
                    position = _insert_by_moment(state["submissions"], {
                        "id": str(submission_id or "")[:64], "sha256": str(sha256 or "")[:64],
                        "filename": str(filename or "")[:260], "submitted_at": at,
                        # never before the recording: there is no traffic of this recording before it started
                        "at": max(state["started"], at - LEAD_S), "until": None, "file": None, "packets": None,
                        "note": ""})
                    total = len(state["submissions"])
                    line = ("submission %s noted, the %d. of this recording"
                            % (_part(submission_id, "unknown"), total))
                    if position + 1 != total:
                        line += (" - and the %d. by its moment: it was sent before one that was noted before it, "
                                 "and the windows keep the order of the clock" % (position + 1))
        net_runner._say("[network] recording %s: %s" % (noted, line))

    def _orphan(self, submission_id, sha256, filename, at, read, noted, directory):
        """A submission timed inside recording ``noted``, which had stopped before the row could be filed: kept on
        this recorder, shown by ``status()``, and the reason returned for the log. Under this recorder's lock.

        It can go in no recording's own list, which is the whole reason this one exists. Not in the recording it
        belongs to: that one had closed its windows, made its reports and written its ``recording.json`` before
        this row existed. Not in the recording that followed either: that recording was not running when the
        submission was sent, so a window of it would be a window of the wrong span - which is what the id check in
        ``note_submission`` refuses. So nothing but this recorder can name it, and ``SUBMISSION_NOT_TIMED``'s own
        sentence is word for word true of it: it has no window and no file of its own, and what it did is in the
        recording of the whole adapter and nowhere else.

        Dropping the row instead is the one answer that cannot be defended. It is not the answer a submission
        outside a recording gets, because this one *was* inside a recording: its traffic is in that recording's
        ``PCAPNG_NAME``, that recording's report carries ``incomplete: []`` and names no window for it, and the
        route cannot work it out from ``status()`` either - the phase reads ``running`` and names the recording
        that followed, so the operator would be told their submission is being recorded by a recording that will
        never name it.
        """
        reason = SUBMISSION_ORPHANED % (_part(submission_id, "unknown"), noted, STATE_NAME, directory)
        if not read:
            # the clock failed too, so there is not even a moment to place it by inside that recording
            reason = "%s; %s" % (reason, ORPHAN_NOT_TIMED)
        self._orphans.append({"id": str(submission_id or "")[:64], "sha256": str(sha256 or "")[:64],
                              "filename": str(filename or "")[:260], "submitted_at": at, "recording": noted,
                              "dir": directory, "reason": reason})
        self._orphans_total += 1
        if len(self._orphans) > MAX_ORPHANS:
            del self._orphans[0]        # the oldest goes; ``orphans_total`` still counts it
        return reason

    def should_stop(self, now=None):
        """Whether the recording has run past ``cap_s``, and the reason to stop it with: for the caller that polls,
        as a session's own end is ``net_listen``'s loop to notice. ``(False, None)`` when none runs, and the same
        when the clock cannot be read - a recording is never ended on a moment nobody could name, NaN included
        (``_moment``), which would otherwise read as past every cap because ``nan < cap_s`` is False."""
        with self._lock:
            state = self._state
            if self._phase != RUNNING or state is None:
                return False, None
            moment = _moment(now) if now is not None else self._now()[0]
            if moment is None:
                return False, None
            elapsed = moment - state["started"]
        if elapsed < self.cap_s:
            return False, None
        return True, AT_THE_CAP % int(self.cap_s)

    def stop(self, reason=BY_OPERATOR):
        """Stop the capture, convert it, cut one file per submission out of it, make a report of every file and
        answer ``status()`` with ``reports``.

        ``reports`` are the rows ``status()`` names, each with its ``report`` beside it: the status of a recording
        names its reports by their ids and this answer carries them, once, for the caller that keeps them
        (``net_runner``'s way with a session's own report - a poll must not drag every report of the recording
        through it).

        Every step runs whatever the one before it did; what fails is in ``cleanup["failed"]``, in ``incomplete``
        and in the web UI's log, and nothing of it is raised. ``NoRecording`` when none runs, ``RecorderBusy``
        while one starts or stops.
        """
        with self._lock:
            if self._phase == IDLE:
                raise NoRecording("no recording of the adapter is running")
            if self._phase == RECOVERING:
                raise NoRecording("no recording of the adapter is running: the web UI is still taking back what a "
                                  "recording that died left (the recovery at its start)")
            if self._phase != RUNNING:
                raise self._busy("stopped")
            self._phase = STOPPING
            state = self._state
        reports = []
        try:
            self._end(state, str(reason), reports)
        finally:
            with self._lock:
                self._phase = IDLE
        out = self.status()
        out["reports"] = reports
        return out

    # --- what a web UI that died left ---------------------------------------------------------------------------

    def recover(self):
        """Take back what a web UI that died left: the capture it had running (nothing owns it any more, and pktmon
        has one capture, so no recording could start while it runs) and the folders of recordings that never
        stopped, which are named and left as they are. Each step is attempted whatever the other does; what fails
        is in the web UI's log and in the answer.

        Returns ``{"ran", "at", "taken_back" ({"step", "what"}), "failed" ({"step", "error"})}``, which is also
        ``status()["recovery"]``. ``RecorderBusy`` while a recording is under way: the stop below would be that
        recording's own capture. With nothing left it only reads.
        """
        with self._lock:
            if self._phase != IDLE:
                raise self._busy("recovered")
            self._phase = RECOVERING
        taken, failed = [], []

        def attempt(step, action):
            try:
                action()
            except BaseException as exc:            # noqa: BLE001 - the next step runs all the same
                failed.append({"step": step, "error": _error_text(exc)[:500]})
                net_runner._say("[network] recovery of the recording: %s failed: %s" % (step, _error_text(exc)[:500]))

        def took(step, what):
            taken.append({"step": step, "what": what})
            net_runner._say("[network] recovery of the recording: %s" % what)

        def capture():
            if not self.ops.capture_running():
                return
            self.ops.capture_stop()
            took("capture", CAPTURE_TAKEN_BACK)

        def leftovers():
            for directory in self._unfinished():
                etl = os.path.join(directory, ETL_NAME)
                held = "%d byte(s) of capture file" % _folder_bytes(directory) if os.path.isfile(etl) \
                    else "no capture file"
                took("recording", LEFT_BEHIND % (os.path.basename(directory), directory, held))

        try:
            attempt("capture", capture)
            attempt("recordings", leftovers)
        finally:
            recovery = {"ran": True, "at": self._now()[0], "taken_back": taken, "failed": failed}
            with self._lock:
                self._recovery = recovery
                self._phase = IDLE
        return copy.deepcopy(recovery)

    def _unfinished(self):
        """The folders under ``root`` of recordings that never wrote their ``recording.json``: a web UI that was
        killed between the start and the stop of a recording leaves one."""
        if not os.path.isdir(self.root):
            return []
        found = []
        for name in sorted(os.listdir(self.root)):
            directory = os.path.join(self.root, name)
            if _FOLDER.fullmatch(name) and os.path.isdir(directory) \
                    and not os.path.isfile(os.path.join(directory, STATE_NAME)):
                found.append(directory)
        return found

    # --- the start ----------------------------------------------------------------------------------------------

    def _begin(self, state):
        state["dir"] = self._make_dir(state["started"])
        self.ops.capture_start(os.path.join(state["dir"], ETL_NAME), self.size_mb)
        self._note_session(state)
        net_runner._say("[network] recording %s: the adapter's packets into %s, at most %d MB"
                        % (state["id"], os.path.join(state["dir"], ETL_NAME), self.size_mb))

    def _make_dir(self, started):
        base = os.path.join(self.root, "rec-%s" % time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(started)))
        path, n = base, 1
        while os.path.exists(path):
            n += 1
            path = "%s-%d" % (base, n)
        os.makedirs(path)
        return path

    def _discard_empty_dir(self, directory):
        """The folder of a start that failed, removed when nothing was written into it. A folder that holds
        anything - a capture file pktmon had begun - stays: what holds packets is never thrown away here."""
        try:
            if directory and os.path.isdir(directory) and not os.listdir(directory):
                os.rmdir(directory)
        except OSError:
            pass

    def _new_cleanup(self):
        return {"capture_was_running": None, "capture_stopped": False, "converted": False, "etl_measured": False,
                "etl_bytes": None, "etl_limit_bytes": self.size_mb * MB, "cuts": 0, "failed": []}

    # --- the stop -----------------------------------------------------------------------------------------------

    def _end(self, state, reason, reports):
        """Every step of the stop, each whatever the ones before it did. A step that fails is named where it
        happened - in ``cleanup["failed"]`` and in ``incomplete`` at once, so that ``recording.json``, written as
        the last step but one, carries every failure before it rather than a list that was true too early.
        ``reports`` takes the rows with their reports, for ``stop()`` to answer with."""
        cleanup = state["cleanup"]
        state["reason"] = reason
        interrupt = []

        def attempt(step, action):
            try:
                action()
            except BaseException as exc:            # noqa: BLE001 - the steps after it still run
                error = _error_text(exc)[:500]
                cleanup["failed"].append({"step": step, "error": error})
                state["incomplete"].append(STEP_FAILED % (step, error))
                net_runner._say("[network] recording %s: %s failed: %s" % (state["id"], step, error))
                if not isinstance(exc, Exception):
                    interrupt.append(exc)

        # the clock is the caller's, so reading it is a step like any other, and so is the arithmetic on it
        attempt("stopped", lambda: self._stop_time(state))
        attempt("windows", lambda: self._windows(state))
        net_runner._say("[network] recording %s: stopping (%s), %d submission(s)"
                        % (state["id"], reason, len(state["submissions"])))
        # the status before our own stop: it would hide that something else had stopped the capture already
        attempt("capture_status", lambda: self._notice_capture(state))
        attempt("capture_stop", lambda: self._stop_capture(state))
        attempt("capture_file", lambda: self._measure_etl(state))
        attempt("convert", lambda: self._convert(state))
        attempt("findings", lambda: self._findings(state))
        attempt("cuts", lambda: self._cut_submissions(state))
        # the last of the readings: a session still running is one this recording ran beside, and the reports say so
        attempt("sessions", lambda: self._note_session(state))
        attempt("reports", lambda: self._reports(state, reports))
        attempt("recording_file", lambda: self._write_state(state))
        # last, so that the folder it counts holds everything this recording wrote; a failure of it is in
        # ``status()`` and in the log, and says nothing about this recording's own completeness
        attempt("prune", lambda: self._prune(state["dir"]))
        if interrupt:
            raise interrupt[0]

    def _stop_time(self, state):
        """The moment the recording stopped. A clock that raises is the caller's, so the recording's last known
        moment stands in for the stop: every step after this one needs a number, and reaching for the same clock
        again would only raise again. That the stop has no time of its own is said in ``incomplete``.

        A clock that answers NaN or an infinity is read as one that could not be read (``_moment``), and this is
        the one read of the clock that makes it a *failed step* rather than only a reason: ``STOP_NOT_TIMED`` sends
        its reader to "the failed step above" for the why, so a non-moment is raised here (``NOT_A_MOMENT``) for
        ``attempt`` to name there, exactly as a clock that raised would be.
        """
        try:
            value = self.clock()
            state["stopped"] = _moment(value)
            if state["stopped"] is None:
                raise ValueError(NOT_A_MOMENT % value)
        finally:
            if state["stopped"] is None:
                state["stopped"] = max([state["started"]] + [s["submitted_at"] for s in state["submissions"]])
                state["incomplete"].append(STOP_NOT_TIMED % _stamp(state["stopped"]))

    def _windows(self, state):
        """Each submission's window closed: at the next window's start, or at the stop for the last one. The
        windows are adjacent and half-open (``net_cut`` keeps ``[start, end)``), so they are disjoint and no packet
        is in two files; a window that would end before it starts holds nothing instead.

        What this depends on is that ``state["submissions"]`` is in the order of the clock, which is the one
        invariant ``_insert_by_moment`` keeps: "the next window" here is the next row, and out of order that row
        would be one that was sent *earlier*, whose start would close this window before it began.

        A window that ends before its own submission was sent is said so, for the file (``note``) and for the
        recording (``incomplete``): two submissions closer together than ``LEAD_S`` collapse the earlier window
        back past the moment it is named for, so its file can hold only traffic from before that submission, and
        the submission's own traffic is in the next window. Without the reason an operator reads 0 packets, or a
        handful of earlier ones, as "this submission was quiet" - the one thing the recording must never say by
        accident.
        """
        submissions = state["submissions"]
        for n, submission in enumerate(submissions):
            following = submissions[n + 1] if n + 1 < len(submissions) else None
            end = following["at"] if following is not None else state["stopped"]
            submission["until"] = max(submission["at"], end)
            if submission["until"] > submission["submitted_at"]:
                continue
            if following is not None:
                why = WINDOW_NEXT_CAME % (_part(following["id"], "unknown"),
                                          following["submitted_at"] - submission["submitted_at"], LEAD_S)
            else:
                why = WINDOW_STOPPED_AFTER % (state["stopped"] - submission["submitted_at"], LEAD_S)
            reason = WINDOW_TOO_EARLY % (_part(submission["id"], "unknown"), _stamp(submission["at"]),
                                         _stamp(submission["until"]), _stamp(submission["submitted_at"]), why)
            submission["note"] = reason
            state["incomplete"].append(reason)

    def _notice_capture(self, state):
        """Whether pktmon still has the capture this recording started (Review Focus 1). Asked before the stop: a
        sample with administrator rights can run ``pktmon stop``, and after our own stop the answer says nothing."""
        state["cleanup"]["capture_was_running"] = bool(self.ops.capture_running())

    def _stop_capture(self, state):
        self.ops.capture_stop()
        state["cleanup"]["capture_stopped"] = True

    def _measure_etl(self, state):
        """How large the capture file is, now that it is closed, and how large it was allowed to be. Both are in
        the report, because pktmon does not stop at its ``--file-size``: measured on the VM (Measurement 1), a
        capture given ``--file-size 4`` left 7,327,450 bytes and one given 1 left 1,837,886 - about 1.8 times the
        limit in both - so the reading is there to be checked rather than believed, and a file *under* the limit is
        no promise that nothing was lost (``ETL_AT_LIMIT``).

        ``etl_measured`` is whether the reading was made at all. A reading that failed must not be read as "there
        is no capture file": "measured and absent" and "could not be measured" are two different statements, and
        only one of them says the recording is empty.
        """
        cleanup = state["cleanup"]
        path = os.path.join(state["dir"], ETL_NAME)
        size = os.path.getsize(path) if os.path.isfile(path) else None
        cleanup["etl_bytes"], cleanup["etl_measured"] = size, True

    def _convert(self, state):
        """``pktmon etl2pcap``, unless there is no capture file to convert. ``converted`` is whether the converted
        capture is there afterwards, which is the question the windows depend on."""
        cleanup = state["cleanup"]
        if cleanup["etl_bytes"] is None:
            return                      # nothing to convert, and nothing is asked of pktmon
        out = os.path.join(state["dir"], PCAPNG_NAME)
        self.ops.capture_to_pcapng(os.path.join(state["dir"], ETL_NAME), out)
        cleanup["converted"] = os.path.isfile(out)

    def _at_limit(self, cleanup):
        # ``>=`` and nothing looser. pktmon does not stop at its ``--file-size`` - measured, it went about 1.8
        # times over it (``_measure_etl``) - so this fires on a file that is *at or past* the limit and on no
        # other, and a file that ends just under it is not read as cut here. The size and the limit are both in the
        # report (``_measure_etl``) for exactly that case, and a file under its limit is no promise that nothing
        # was lost: under load a capture did not always hold its whole span either (``ETL_AT_LIMIT``).
        return cleanup["etl_bytes"] is not None and cleanup["etl_bytes"] >= cleanup["etl_limit_bytes"]

    def _findings(self, state):
        """Every reason this recording is not to be read as a complete one."""
        cleanup, reasons = state["cleanup"], state["incomplete"]
        source = os.path.join(state["dir"], PCAPNG_NAME)
        gone, at_limit = cleanup["capture_was_running"] is False, self._at_limit(cleanup)
        if gone or at_limit:
            # only then is the whole converted capture read for its latest moment: a recording that ends before its
            # stop has to say where it ends, or a submission after that point reads as having been quiet
            last = self._last_moment(source)
            how_far = LAST_MOMENT % _stamp(last) if last is not None else LAST_MOMENT_UNKNOWN
            if gone:
                reasons.append(CAPTURE_GONE % how_far)
            if at_limit:
                reasons.append(ETL_AT_LIMIT % (self.size_mb, cleanup["etl_bytes"], cleanup["etl_limit_bytes"],
                                               how_far))
        if not cleanup["etl_measured"]:
            reasons.append(ETL_UNMEASURED % os.path.join(state["dir"], ETL_NAME))
        elif cleanup["etl_bytes"] is None:
            reasons.append(NO_CAPTURE_FILE % os.path.join(state["dir"], ETL_NAME))
        elif not cleanup["converted"]:
            # What is on disk decides which of the two statements is true, never the flag on its own: ``converted``
            # is set once the conversion has returned, so a conversion that wrote part of a file and then raised
            # leaves it False beside a file that is there - and ``_cut_submissions`` does cut the windows out of
            # that file. Calling it absent then denies a file this recording's own ``cuts`` were made from. It is
            # the rule a cut that failed already follows: a file that exists is never named as missing.
            #
            # Both reasons are said here, in the step before the cuts, so neither says what the cuts did - that
            # would be a statement made before the thing it describes. They say what is on disk to cut from, and
            # point at the rows of the submissions for what each window came to.
            reasons.append((CONVERTED_IN_PART if os.path.isfile(source) else NOT_CONVERTED) % source)
        # and whether what is there can be read as a capture at all, asked of the recording and not of a cut: a
        # recording without a single submission has no cut to learn it from, and its own report must still say it
        if os.path.isfile(source):
            unreadable = self._unreadable(source)
            if unreadable is not None:
                reasons.append(NOT_A_CAPTURE % (source, unreadable))

    def _unreadable(self, path):
        """Why the converted capture cannot be read as a capture at all, or None when it can be.

        Only its first bytes are read for this: ``net_flows.read_packets`` decides the format from the magic bytes
        before the first record, so an empty ``format`` is the whole answer and the records are never walked. A
        file ``pktmon etl2pcap`` left as something else is then one reason of the recording, said once, whether or
        not a submission was there to run into it.
        """
        result, records = net_flows.read_packets(path)
        records.close()
        return None if result.format else (result.note or "it is not a pcap or a pcapng file")

    def _last_moment(self, path):
        """The latest moment the converted capture holds, or None when it holds no packet that can be dated.

        The whole file is read for it, once and only where a finding needs it: the records of a capture are not
        promised to be in order, and their numbers are vetted by no reader, so the latest readable one inside what
        a pcap can name is the answer. A file that is not there or is no capture holds no moment
        (``net_flows.read_packets`` never raises on either).
        """
        _result, records = net_flows.read_packets(path)
        latest = None
        try:
            for ts, frame, _linktype in records:
                if frame is None or not 0.0 <= ts < _MAX_TS:
                    continue
                if latest is None or ts > latest:
                    latest = ts
        finally:
            records.close()
        return latest

    def _cut_submissions(self, state):
        """One file per submission, cut out of the converted capture by its window. A submission whose window held
        no packet keeps no file (``net_cut`` writes none, and an empty capture would read as a quiet wire); so does
        one whose cut failed, and the cut's own words are beside it either way. With nothing to cut from, no
        submission is cut at all and ``packets`` stays None, which is not the statement 0 makes.

        A cut that **failed** (``CutResult.failed``: the write, the close, or the output refused - a full disk is
        the case the byte budget exists for) is a reason in ``incomplete``, not only a note on a row: the
        recording's own answer to "is this complete?" must not be "nothing to say" while a window could not be
        written. Which reason depends on what is on disk, because ``net_cut`` removes an output only when it wrote
        no packet into it: with none written there is no file and the recording holds that window alone; with some
        written the file is there and **short**, and saying "in no file of its own" about it would be the false
        statement this whole module exists to avoid. A short file is not counted in ``cleanup["cuts"]`` either -
        that counts the windows that came out - and ``packets`` is what its file holds, which is less than its
        window did.
        """
        source = os.path.join(state["dir"], PCAPNG_NAME)
        if not os.path.isfile(source):
            return                      # there is nothing to cut from; the findings say so
        taken, truncated = set(), False
        for submission in state["submissions"]:
            out = os.path.join(state["dir"], _unique(_submission_name(submission["id"], submission["sha256"]), taken))
            result = net_cut.cut(source, out, submission["at"], submission["until"])
            submission["packets"] = result.written
            submission["file"] = out if result.written else None
            # the window's own reason, where there is one, keeps its place in front of the cut's
            submission["note"] = "; ".join([text for text in (submission["note"], result.note) if text])
            truncated = truncated or result.truncated
            if result.failed and result.written:
                state["incomplete"].append(CUT_BROKEN_OFF % (_part(submission["id"], "unknown"), result.written,
                                                             result.note, source))
            elif result.failed:
                state["incomplete"].append(CUT_FAILED % (_part(submission["id"], "unknown"), result.note, source))
            elif result.written:
                state["cleanup"]["cuts"] += 1
            net_runner._say("[network] recording %s: submission %s, %s to %s: %d packet(s)%s"
                            % (state["id"], _part(submission["id"], "unknown"), _stamp(submission["at"]),
                               _stamp(submission["until"]), result.written,
                               ", %s" % result.note if result.note else ""))
        if truncated:
            state["incomplete"].append(TRUNCATED)

    # --- what was recorded, as a report ------------------------------------------------------------------------

    def _note_session(self, state):
        """A session of the fake internet that is under way now, remembered on this recording: the read and the
        keep together, for the callers that hold no lock (the start and the stop).

        Asked wherever this module is already being asked something - the start, every submission, the stop -
        because a session that began and ended between two of those moments is one nothing here can see, and the
        note of the reports says so rather than claiming the whole span was watched.
        """
        self._keep_session(state, self._read_session())

    def _read_session(self):
        """What the session runner of the fake internet says is under way, as a row for ``state["sessions"]``, or
        None when there is nothing to ask and when nothing is under way.

        **Never read under this recorder's lock.** ``net_runner.SessionRunner.status`` takes the runner's lock and,
        while a session runs, the session's and the network's as well; held across that, this recorder's lock would
        make every submission, every poll of ``status()`` and the stop itself wait on three other locks. The hook
        is the caller's besides, so nothing it raises leaves here - the whole read is inside the ``try``, the value
        it answers included, because a value whose ``__str__`` raises is the caller's too - which is the rule every
        read of the caller's clock follows (``_now``).
        """
        if self.session_status is None:
            return None
        try:
            answer = self.session_status() or {}
            phase, session, mode = answer.get("phase"), answer.get("id"), answer.get("mode")
            if phase not in (net_runner.STARTING, net_runner.RUNNING, net_runner.STOPPING) or not session:
                return None
            return {"id": str(session)[:64], "mode": str(mode or "")[:40], "at": self._now()[0]}
        except Exception:               # noqa: BLE001 - the caller's hook; no recording ends because of one
            return None

    def _keep_session(self, state, seen):
        """A session ``_read_session`` found, kept on this recording once: its mode is settled when it starts."""
        if seen is not None and not any(row["id"] == seen["id"] for row in state["sessions"]):
            state["sessions"].append(seen)

    def _reports(self, state, reports):
        """One report per capture file this recording left: the whole adapter, and every window that came out.

        Both go through the analysis an import goes through (the spec's Goal 5, no second way through thirteen
        modules), one call per file, each told ``REPORT_MODE``. What a recording adds is ``report["recording"]``
        (``_marks``): the adapter's report names every window inside it, which is the marking of Goal 4, and a
        window's report names its own and carries the sample it belongs to in ``sample_sha256``.

        A file whose analysis failed gets no report and says so in ``incomplete``: a report nobody could make is
        not invented, and one file's failure takes no other file's report with it.

        ``reports`` takes the rows with their reports for ``stop()`` to answer with; ``state["reports"]`` keeps
        the rows alone, so that a poll of ``status()`` and ``recording.json`` name the reports without carrying
        them.
        """
        source = os.path.join(state["dir"], PCAPNG_NAME)
        files = [(ADAPTER, source, None)] if os.path.isfile(source) else []
        files += [(SUBMISSION, s["file"], s) for s in state["submissions"] if s["file"]]
        if not files:
            return                      # nothing was converted and nothing was cut; the findings say why
        # TDC's own processes, read here rather than at a session's start, because this is the only step that needs
        # them and because the pid that owns the submission's own upload - this web UI's - cannot change while the
        # recorder lives. A service of TDC's that was restarted during the recording owned its connections under a
        # pid nobody can name any more, and nothing here says otherwise.
        own = net_session.own_processes(self.ops)
        if own["error"]:
            net_runner._say("[network] recording %s: TDC's own services: %s" % (state["id"], own["error"]))
        marks, note = self._marks(state), self._session_note(state)
        for kind, path, submission in files:
            try:
                report = self._report_of(path, submission, marks, own, note)
            except Exception as exc:    # noqa: BLE001 - one file's analysis; the other files still get theirs
                error = _error_text(exc)[:500]
                state["cleanup"]["failed"].append({"step": "report of %s" % os.path.basename(path),
                                                   "error": error})
                state["incomplete"].append(NOT_ANALYZED % (path, error))
                net_runner._say("[network] recording %s: the report of %s failed: %s"
                                % (state["id"], os.path.basename(path), error))
                continue
            row = {"kind": kind, "id": report["id"], "file": path, "sample_sha256": report["sample_sha256"],
                   "submission": submission["id"] if submission is not None else None}
            state["reports"].append(row)
            reports.append(dict(row, report=report))
            net_runner._say("[network] recording %s: the report %s of %s, %d event(s)"
                            % (state["id"], report["id"], os.path.basename(path),
                               len(report.get("events") or [])))

    def _marks(self, state):
        """The recording as a report of it carries it: ``id``, ``started``, ``stopped``, the lead every window has
        in it (``lead_s``, so that a window is never read as its submission's own span) and the windows.
        ``_report_of`` adds the two halves that are one report's and not the recording's: the windows it names
        (its own, or all of them) and ``traffic``, what that report scored and what it set aside.

        ``incomplete`` is every reason this recording has as they stand here - a report of a recording with a gap
        must not read as a report of a whole one. All of them, a reason of another window included: a window is
        part of this recording, and what cut the recording short is a reason for every file that came out of it.
        Two kinds of reason cannot be in it, the two steps that come after this one and a report of another file
        that could not be made; ``recording.json`` carries the list as it ended, and each report adds the reasons
        of its own traffic to its own copy.
        """
        return {"id": state["id"], "started": state["started"], "stopped": state["stopped"], "lead_s": LEAD_S,
                "submissions": state["submissions"], "incomplete": list(state["incomplete"])}

    def _session_note(self, state):
        """What a report says when a session of the fake internet was seen beside this recording, or "" when none
        was (the spec's Goal 6, retracted by Measurement 3: the recording is allowed during one and is **not** the
        cross-check it was planned to be - ``SESSION_RAN`` says which and why). Beyond
        ``MAX_SESSIONS_NAMED`` the rest are counted rather than dropped: a note that named some of them and said
        nothing of the others would read as the whole list."""
        seen = state["sessions"]
        if not seen:
            return ""
        named = ", ".join("%s (%s)" % (s["id"], s["mode"] or "mode unknown") for s in seen[:MAX_SESSIONS_NAMED])
        if len(seen) > MAX_SESSIONS_NAMED:
            named += " and %d more" % (len(seen) - MAX_SESSIONS_NAMED)
        return SESSION_RAN % (named, REPORT_MODE)

    def _report_of(self, path, submission, marks, own, note):
        """The report of one capture file, the way a session makes its own.

        ``submission`` is the row whose window the file holds, or None for the whole adapter; ``own`` is TDC's own
        processes, ``note`` what a session beside the recording adds, ``marks`` the recording (``_marks``).

        The analysis is called as ``net_runner`` calls it and never as ``POST /api/network/import`` does, which
        passes no ``attribute``, no ``classify`` and no ``own_hosts``: the operator's browser is on the host and
        talks to the guest over the very adapter being recorded, and the ``POST /api/submit`` carries the sample's
        own bytes across the wire, so without TDC's own traffic set aside the sample would be in its own report as
        a file that crossed the wire. ``classify`` is a ``net_session.Traffic`` and not a ``net_session.Session``
        because a recording has no lifetime, no deadline and no quiet end to keep - the classification is all of a
        session that applies here.

        **And the other half of the classification comes with it**: ``Traffic.summarise`` and
        ``net_session.traffic_incomplete``, which are what makes a report say what it *could not* attribute. This
        matters more here than it does for a session: a recording passes no ``reader`` to the attribution, so no
        process is named for any connection of it and nearly every event is set aside. Without the summary and
        its reasons an empty ``evidence_findings`` would read as "nothing was found on the wire", when what
        happened is that nothing could be shown to be the sample's. The events themselves are already
        ``report["events"]``, so the copy ``summarise`` hands back with them is dropped, as ``net_runner`` drops
        it. What is said of the summary, and in whose words, is ``_traffic_words``.

        Three of the arguments a session passes are not passed, each for a reason of this module's own:

          * ``extra_events`` - no server of ours decrypted anything here; what went over the wire went over it in
            the form it had on the wire.
          * ``resolvers`` - a recording has no DNS server of its own to vouch for. The answers in an adapter
            capture came from the machine's real resolvers, which only the baseline knows.
          * ``guest_ip`` (to both hooks) - this module knows no one address of this machine to call the guest's.
            The capture chooses no adapter (``--comp nics`` records every network card and is passed none, the
            spec's withdrawn decision 3), so naming an address here would claim a choice that is not made. What
            it costs is named rather than hidden: ``_connection_key``'s swap for a connection one of our servers
            dialled never happens (none did, in an adapter capture), and this machine's own addresses stay among
            the indicators, where they are the near end of every conversation in the file rather than a finding
            about the sample.

        The attribution gets no log either: nothing here calls its ``ask``, the only half of it that writes one,
        because no server of ours accepted any connection of an adapter capture.
        """
        sample = submission["filename"] if submission is not None else ""
        attribution = net_session.Attribution(self.ops, own_pids=[os.getpid()])
        traffic = net_session.Traffic(sample=sample, own=own, own_hosts=self.own_hosts)
        # the tree note is the provider's to write, and here there is no provider: a recording looks for no tree,
        # and saying so in this module's words keeps ``NO_TREE``'s "given to the session" out of a report that has
        # no session. It changes no classification: with no member of a tree, the names that count as the
        # sample's are the sample's own name, which is what the Traffic already had.
        traffic.set_tree(None, error=NO_TREE_HERE)
        report = net_analyze.analyze_pcap(path, rules=self.rules, baseline=self.baseline, process=sample,
                                          mode=REPORT_MODE, attribute=attribution.apply,
                                          classify=traffic.classify_events)
        # classify_missing False: a classification that failed inside the analysis left its events scored, and the
        # summary counts them as scored and as ``unclassified`` rather than deciding them a second time (what the
        # report then says of them is ``_traffic_words``' own branch, not the counts of the ordinary sentence)
        summary = traffic.summarise(report.get("events") or [], classify_missing=False)
        summary.pop("events", None)
        said, reasons = self._traffic_words(summary, submission)
        marked = copy.deepcopy(marks)
        if submission is not None:
            marked["submissions"] = [copy.deepcopy(submission)]
        marked["traffic"] = summary
        marked["incomplete"] = marked["incomplete"] + reasons
        report["id"] = uuid.uuid4().hex
        report["filename"] = os.path.basename(path)
        # only a window belongs to a sample; the whole adapter belongs to none of them, and a report of it must
        # never be read as one sample's (``_net_report_for_sample`` takes the newest report of a sha256)
        report["sample_sha256"] = (submission["sha256"] or None) if submission is not None else None
        report["recording"] = marked
        _add_note(report, said)                 # what was scored and what was set aside
        _add_note(report, note)
        # the recording's reasons beside the analysis's own, for the stored copy; every reader recomputes this
        # list, and ``memory_evidence.network_incomplete`` reads ``report["recording"]["incomplete"]`` for them
        report["incomplete"] = list(report.get("incomplete") or []) + list(marked["incomplete"])
        return report

    def _traffic_words(self, summary, submission):
        """What a report says of what it scored and what it set aside, and the summary's own reasons put into this
        module's words: ``(note, reasons)``, with ``summary["unattributed"]["reasons"]`` replaced in place.

        A session's own sentences for the report of one submission's window, because they are exact there - that
        file is one submission's, and an event in it is that sample's or is not - and this module's own for the
        report of the whole adapter, which names no sample at all (``ADAPTER_TRAFFIC``, ``ADAPTER_UNATTRIBUTED``).
        The reasons of the window's report point at their own section (``section="recording"``).

        **A classification that failed has its own branch in both**, the session's inside ``_traffic_note`` and
        this module's as ``ADAPTER_TRAFFIC_UNCLASSIFIED`` and ``ADAPTER_UNCLASSIFIED``: every event is then scored
        and ``set_aside`` is all-zero because nothing was decided, so the counts of the ordinary sentence would
        read as three absences this recording never measured and its one named rule as the reason they were
        scored. The window's report of the same run says it in the session's words, which are exact for it.

        The reasons the attribution gave for the events it could name no process for are replaced by this
        module's (``NO_PROCESS_HERE``) in both: they are written about a session, and a reader of a report that
        has just named a session in ``SESSION_RAN`` would read them as statements about *that* session, of which
        they are false.
        """
        without = summary["unattributed"]["without_process"]
        summary["unattributed"]["reasons"] = [{"reason": NO_PROCESS_HERE, "events": without}] if without else []
        if submission is not None:
            return summary["note"], net_session.traffic_incomplete(summary, section="recording")
        reasons = [ADAPTER_UNATTRIBUTED % without] if without else []
        unclassified = summary.get("unclassified") or 0
        if unclassified:
            return ADAPTER_TRAFFIC_UNCLASSIFIED % unclassified, [ADAPTER_UNCLASSIFIED % unclassified] + reasons
        set_aside = summary["set_aside"]
        note = ADAPTER_TRAFFIC % (summary["scored"], sum(set_aside.values()), set_aside.get(net_session.OWN, 0),
                                  set_aside.get(net_session.HOUSEKEEPING, 0),
                                  set_aside.get(net_session.UNATTRIBUTED_TRAFFIC, 0))
        return note, reasons

    def _write_state(self, state):
        """``recording.json``: the recording as it ended, so its folder says for itself what it holds."""
        document = copy.deepcopy(state)
        document["lead_s"] = LEAD_S
        document["cap_s"] = self.cap_s
        _write_json(os.path.join(state["dir"], STATE_NAME), document)

    def _prune(self, current):
        """Keep the newest ``keep`` recording folders, and only as many of them as ``budget_bytes`` holds **counted
        together, the newest included** (the pattern of ``net_runner._prune``, with a byte budget of its own: a
        recording folder measured 2.8 MB for a quiet 41.6 s and 29 MB for a minute through the button, and is the
        one of the two the count of folders cannot bound - see ``BUDGET_BYTES``).

        The recording that was just made is charged to the budget first (``used``) and is never removed; everything
        older has to fit beside it. A folder that is not a recording's is never touched. A folder a web UI that
        died left is pruned like any other: it is the recovery that names it, and a leftover nothing ever removed
        would fill the disk the button must not fill.
        """
        if not os.path.isdir(self.root):
            return
        folders = [os.path.join(self.root, name) for name in os.listdir(self.root) if _FOLDER.fullmatch(name)]
        folders = sorted((f for f in folders if os.path.isdir(f) and f != current),
                         key=os.path.getmtime, reverse=True)
        used = _folder_bytes(current) if current else 0
        full = False
        for n, old in enumerate(folders):
            size = _folder_bytes(old)
            if full or n >= max(0, self.keep - 1) or used + size > self.budget_bytes:
                full = True             # and nothing older than the first that did not fit is kept either
                shutil.rmtree(old, ignore_errors=True)
                net_runner._say("[network] recording folder %s removed: %d recording(s) and %d byte(s) are kept"
                                % (os.path.basename(old), self.keep, self.budget_bytes))
                continue
            used += size
