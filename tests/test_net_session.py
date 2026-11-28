"""The lifetime of a fake-internet session (webui/net_session.py): the start budget, the quiet end and its floor, the
extension when a beacon's interval is seen, the hard cap, the operator's stop and extension, and the reasons a report
is incomplete.

Everything runs on an injected clock; nothing here sleeps, opens a socket or starts a thread of its own except the one
test that calls a single ``Session`` from several threads at once.
"""

import os
import threading

import pytest

import net_pcap
import net_session
import net_system


class Clock:
    def __init__(self, now=0.0):
        self.now = now

    def __call__(self):
        return self.now


def _own_pid():
    return os.getpid()


def _session(now=0.0, sample="", tree=None, ops=None, name_for=None):
    """A session on an injected clock. ``sample`` is the sample's process name; ``tree`` its process tree as a provider
    gives it at the stop, or a set of names (members known only by name). TDC's own processes are found as at a start,
    on a fake machine (``ops``) whose table names no listener unless it is given one."""
    clock = Clock(now)
    own = net_session.own_processes(ops if ops is not None else net_system.FakeSystemOps())
    s = net_session.Session(net_pcap.SessionContext(), clock=clock, sample=sample, own=own, name_for=name_for)
    if tree is not None:
        s.set_tree(tree if isinstance(tree, dict) else {"members": [{"process": name} for name in sorted(tree)]})
    s.clock = clock
    return s


def test_a_quiet_session_ends_after_the_quiet_window_but_not_before_the_floor():
    s = _session(now=0.0)
    assert s.should_end(now=89.0)[0] is False
    assert s.should_end(now=91.0)[0] is True
    assert s.should_end(now=91.0)[1] == net_session.END_QUIET


def test_an_event_resets_the_quiet_window():
    s = _session(now=0.0)
    s.note_event(50.0)
    s.note_event(60.0)
    s.note_event(80.0)
    assert s.should_end(now=130.0)[0] is False
    assert s.should_end(now=145.0)[0] is True


def test_a_detected_interval_extends_to_four_intervals_plus_a_buffer():
    s = _session(now=0.0)
    s.note_interval(300.0)
    assert s.deadline >= 4 * 300.0
    assert s.log[-1]["reason"].startswith("interval")


def test_the_hard_cap_wins_over_every_extension():
    s = _session(now=0.0)
    s.note_interval(3600.0)
    assert s.deadline <= net_session.HARD_CAP_S


def test_the_operator_can_extend_and_stop_at_any_time():
    s = _session(now=0.0)
    s.extend(120.0, "operator")
    assert s.log[-1]["reason"] == "operator"
    s.stop("operator")
    assert s.should_end(now=0.0)[0] is True


def test_isolation_that_stopped_holding_marks_the_report_incomplete():   # Review Focus 5
    s = _session(now=0.0)
    s.note_isolation_lost(42.0, "rule TDC-NET-ISOLATE is gone")
    assert any("isolation" in r for r in s.incomplete())


def test_the_constants_are_the_specs():
    assert net_session.START_BUDGET_S == 300
    assert net_session.QUIET_S == 60
    assert net_session.QUIET_EARLIEST_S == 90
    assert net_session.HARD_CAP_S == 1800
    assert net_session.MIN_INTERVALS == 4
    assert net_session.INTERVAL_BUFFER_S == 60


def test_a_new_session_has_the_start_budget_and_reports_it_as_remaining():
    s = _session(now=1000.0)
    assert s.deadline == 1300.0
    assert s.remaining == 300.0
    s.clock.now = 1100.0
    assert s.remaining == 200.0


def test_remaining_never_goes_negative():
    s = _session(now=0.0)
    s.clock.now = 5000.0
    assert s.remaining == 0.0
    s.stop("operator")
    assert s.remaining == 0.0


def test_the_budget_ends_a_session_that_keeps_talking():
    s = _session(now=0.0)
    for t in range(0, 360, 10):
        s.note_event(float(t))
    assert s.should_end(now=359.0)[0] is False
    assert s.should_end(now=360.0) == (True, net_session.END_BUDGET)


def test_the_hard_cap_ends_a_session_whatever_the_deadline():
    s = _session(now=0.0)
    s.note_interval(3600.0)
    s.note_event(1799.0)
    assert s.should_end(now=1799.0)[0] is False
    assert s.should_end(now=1800.0) == (True, net_session.END_HARD_CAP)


def test_the_quiet_window_is_measured_from_the_last_event_not_the_first():
    s = _session(now=0.0)
    s.note_event(10.0)
    s.note_event(40.0)
    s.note_event(20.0)
    s.note_event(0.0)
    s.note_event(30.0)
    assert s.should_end(now=99.0)[0] is False
    assert s.should_end(now=100.0) == (True, net_session.END_QUIET)


def test_should_end_without_now_reads_the_injected_clock():
    s = _session(now=0.0)
    assert s.should_end()[0] is False
    s.clock.now = 100.0
    assert s.should_end() == (True, net_session.END_QUIET)


def test_a_noted_interval_widens_the_quiet_window_to_two_intervals():   # Ruling 142
    s = _session(now=0.0)
    assert s.quiet_window == net_session.QUIET_S
    s.note_event(10.0)
    s.note_event(20.0)
    s.note_interval(300.0)
    assert s.quiet_window == 600.0
    assert s.should_end(now=500.0)[0] is False
    assert s.should_end(now=619.0)[0] is False
    assert s.should_end(now=620.0) == (True, net_session.END_QUIET)


def test_a_short_interval_leaves_the_quiet_window_at_its_floor():
    s = _session(now=0.0)
    s.note_interval(10.0)
    assert s.quiet_window == net_session.QUIET_S


def test_the_extension_counts_from_the_first_event_not_from_the_detection():   # Ruling 143
    s = _session(now=0.0)
    s.note_event(20.0)
    s.note_event(320.0)
    s.note_event(620.0)
    s.clock.now = 620.0
    s.note_interval(300.0)
    assert s.deadline == 20.0 + 4 * 300.0 + net_session.INTERVAL_BUFFER_S


def test_without_an_event_the_extension_counts_from_now():
    s = _session(now=0.0)
    s.clock.now = 50.0
    s.note_interval(100.0)
    assert s.deadline == max(300.0, 50.0 + 400.0 + 60.0)


def test_an_interval_that_needs_less_than_the_deadline_does_not_shorten_it():
    s = _session(now=0.0)
    s.extend(1000.0, "operator")
    before = s.deadline
    n = len(s.log)
    s.note_interval(10.0)
    assert s.deadline == before
    assert len(s.log) == n


def test_a_smaller_interval_after_a_larger_one_changes_nothing():
    s = _session(now=0.0)
    s.note_event(0.0)
    s.note_interval(300.0)
    deadline, window, n = s.deadline, s.quiet_window, len(s.log)
    s.note_interval(100.0)
    assert (s.deadline, s.quiet_window, len(s.log)) == (deadline, window, n)


def test_an_interval_extension_is_logged_with_its_numbers():
    s = _session(now=0.0)
    s.note_event(0.0)
    s.clock.now = 5.0
    s.note_interval(200.0)
    entry = s.log[-1]
    assert entry["ts"] == 5.0
    assert entry["reason"].startswith("interval")
    assert entry["deadline"] == 4 * 200.0 + 60.0
    assert entry["seconds"] == entry["deadline"] - 360.0


def test_a_capped_interval_extension_says_so():
    s = _session(now=0.0)
    s.note_interval(3600.0)
    assert s.deadline == net_session.HARD_CAP_S
    assert s.log[-1]["capped"] is True


@pytest.mark.parametrize("bad", [0, 0.0, -1, -5.5, float("nan"), float("inf"), True, "60", None])
def test_a_useless_interval_is_a_value_error(bad):
    s = _session(now=0.0)
    with pytest.raises(ValueError):
        s.note_interval(bad)


@pytest.mark.parametrize("bad", [0, 0.0, -1, -5.5, float("nan"), float("inf"), True, "60", None])
def test_a_useless_extension_is_a_value_error(bad):
    s = _session(now=0.0)
    with pytest.raises(ValueError):
        s.extend(bad, "operator")
    assert s.log == []


def test_extend_returns_the_seconds_granted_and_moves_the_deadline():
    s = _session(now=0.0)
    assert s.extend(120.0, "operator") == 120.0
    assert s.deadline == 420.0
    entry = s.log[-1]
    assert entry["seconds"] == 120.0 and entry["deadline"] == 420.0 and entry["capped"] is False


def test_extend_stops_at_the_hard_cap_and_returns_what_it_granted():   # Ruling 144
    s = _session(now=0.0)
    s.extend(1000.0, "operator")
    granted = s.extend(1000.0, "operator again")
    assert granted == 500.0
    assert s.deadline == net_session.HARD_CAP_S
    assert s.log[-1]["capped"] is True
    assert s.log[-1]["seconds"] == 500.0


def test_extend_at_the_cap_grants_nothing_and_logs_it():
    s = _session(now=0.0)
    s.extend(5000.0, "operator")
    assert s.extend(60.0, "operator") == 0.0
    assert s.deadline == net_session.HARD_CAP_S
    assert s.log[-1]["seconds"] == 0.0 and s.log[-1]["capped"] is True


def test_extend_after_the_deadline_counts_from_now_as_long_as_the_session_runs():
    s = _session(now=0.0)
    s.note_event(0.0)
    s.clock.now = 400.0
    assert s.extend(100.0, "operator") == 100.0
    assert s.deadline == 500.0


def test_the_log_is_a_copy():
    s = _session(now=0.0)
    s.extend(10.0, "operator")
    s.log.append({"ts": 0})
    s.log[0]["reason"] = "changed"
    assert len(s.log) == 1
    assert s.log[0]["reason"] == "operator"


def test_every_log_entry_has_the_four_fields():
    s = _session(now=0.0)
    s.extend(10.0, "operator")
    s.note_interval(100.0)
    for entry in s.log:
        assert {"ts", "reason", "seconds", "deadline"} <= set(entry)


def test_a_stop_is_sticky_and_names_the_operator():
    s = _session(now=0.0)
    s.stop("operator")
    assert s.should_end(now=1.0) == (True, net_session.END_OPERATOR)
    assert s.should_end(now=1.0) == (True, net_session.END_OPERATOR)
    s.extend(500.0, "operator")
    s.note_event(2.0)
    assert s.should_end(now=2.0) == (True, net_session.END_OPERATOR)


def test_events_intervals_and_extensions_after_a_stop_change_nothing():
    s = _session(now=0.0)
    s.stop("operator")
    state = s.state()
    s.note_event(5.0)
    s.note_interval(300.0)
    assert s.extend(100.0, "operator") == 0.0
    assert s.state() == state


def test_the_first_stop_reason_stays():
    s = _session(now=0.0)
    s.stop("operator")
    s.stop("something else")
    assert s.state()["end_reason"] == net_session.END_OPERATOR
    assert s.state()["stop_reason"] == "operator"


def test_a_noted_event_with_a_useless_timestamp_is_a_value_error():
    s = _session(now=0.0)
    for bad in (float("nan"), float("inf"), None, "5", True):
        with pytest.raises(ValueError):
            s.note_event(bad)


def test_incomplete_is_empty_for_a_session_whose_isolation_held():
    assert _session(now=0.0).incomplete() == []


def test_isolation_lost_names_the_reason_and_is_listed_once_per_reason():
    s = _session(now=10.0)
    s.note_isolation_lost(42.0, "rule TDC-NET-ISOLATE is gone")
    s.note_isolation_lost(50.0, "rule TDC-NET-ISOLATE is gone")
    s.note_isolation_lost(60.0, "adapter changed")
    reasons = s.incomplete()
    assert len(reasons) == 2
    assert all("isolation" in r for r in reasons)
    assert "rule TDC-NET-ISOLATE is gone" in reasons[0]
    assert "adapter changed" in reasons[1]


def test_the_time_of_a_lost_isolation_is_when_it_was_found_lost_not_when_it_was_lost():
    """Final review M2: the time is the noticing one's (the stop's, when only the end check saw it)."""
    s = _session(now=10.0)
    s.note_isolation_lost(42.0, "rule TDC-NET-ISOLATE is gone")
    assert s.incomplete() == ["isolation found lost 32 s into the session: rule TDC-NET-ISOLATE is gone"]


def test_incomplete_returns_a_copy():
    s = _session(now=0.0)
    s.note_isolation_lost(1.0, "gone")
    s.incomplete().append("x")
    assert len(s.incomplete()) == 1


def test_isolation_lost_after_a_stop_is_still_recorded():
    s = _session(now=0.0)
    s.stop("operator")
    s.note_isolation_lost(5.0, "gone")
    assert s.incomplete()


def test_state_has_what_the_status_route_shows():
    s = _session(now=100.0)
    s.note_event(120.0)
    s.note_interval(50.0)
    s.note_isolation_lost(130.0, "gone")
    s.clock.now = 150.0
    st = s.state()
    assert st["started"] == 100.0
    assert st["deadline"] == s.deadline
    assert st["remaining"] == s.remaining
    assert st["quiet_s"] == s.quiet_window
    assert st["interval_s"] == 50.0
    assert st["first_event"] == 120.0 and st["last_event"] == 120.0
    assert st["hard_cap_at"] == 100.0 + net_session.HARD_CAP_S
    assert st["log"] == s.log
    assert st["incomplete"] == s.incomplete()
    assert st["ended"] is False and st["end_reason"] is None


def test_state_says_when_and_why_the_session_ended():
    s = _session(now=0.0)
    s.clock.now = 100.0
    st = s.state()
    assert st["ended"] is True and st["end_reason"] == net_session.END_QUIET


def test_a_session_started_late_counts_everything_from_its_own_start():
    s = _session(now=5000.0)
    assert s.should_end(now=5089.0)[0] is False
    assert s.should_end(now=5091.0) == (True, net_session.END_QUIET)
    s.note_interval(3600.0)
    assert s.deadline == 5000.0 + net_session.HARD_CAP_S


def test_the_context_is_kept_for_the_runner():
    ctx = net_pcap.SessionContext()
    assert net_session.Session(ctx, clock=Clock()).ctx is ctx


def test_the_default_clock_is_the_wall_clock():
    s = net_session.Session(net_pcap.SessionContext())
    assert 0 < s.remaining <= net_session.START_BUDGET_S


def test_several_threads_calling_one_session_keep_it_consistent():   # Ruling 145
    s = _session(now=0.0)
    errors = []

    def worker(n):
        try:
            for i in range(200):
                s.note_event(float(i))
                s.extend(1.0, "t%d" % n)
                s.note_interval(1.0 + (i % 7))
                s.should_end()
                s.state()
                s.incomplete()
                s.note_isolation_lost(float(i), "r%d" % (i % 3))
        except Exception as e:   # pragma: no cover - a failure is the assertion below
            errors.append(e)

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert s.deadline <= net_session.HARD_CAP_S
    granted = sum(e["seconds"] for e in s.log)
    assert s.deadline == pytest.approx(net_session.START_BUDGET_S + granted)
    assert len(s.incomplete()) == 3


# Ruling 148: what the quiet end does depends on how much the session has seen.

def _beacon(s, period, start, count, tell_after=None, latency=0.0, jitter=0.0):
    """Feeds a beacon's real events the way Task 11's loop would. Every check-in comes ``period * (1 + jitter) +
    latency`` after the one before (the worst case: jitter and latency never cancel). The session is polled just
    before each event as well as just after it, since a deadline that has passed by the time a check-in arrives is the
    failure that matters. ``tell_after`` is the number of events after which the detector calls note_interval with
    the gap it measured. Returns the (time, ended) polls."""
    gap = period * (1.0 + jitter) + latency
    polls = []
    for n in range(count):
        t = start + n * gap
        s.clock.now = t - 0.001
        polls.append((t - 0.001, s.should_end()[0]))
        s.clock.now = t
        s.note_event(t)
        if tell_after is not None and n + 1 == tell_after:
            s.note_interval(gap)
        polls.append((t, s.should_end()[0]))
    return polls


def test_a_sample_silent_from_the_start_ends_at_ninety_seconds():
    s = _session(now=0.0)
    assert s.should_end(now=89.0) == (False, None)
    assert s.should_end(now=90.0) == (True, net_session.END_QUIET)


def test_one_contact_then_silence_runs_to_first_plus_the_start_budget_and_the_buffer():
    s = _session(now=0.0)
    s.note_event(20.0)
    assert s.deadline == 20.0 + 300.0 + net_session.INTERVAL_BUFFER_S
    assert s.log[-1]["reason"] == "first contact"
    assert s.log[-1]["seconds"] == 80.0
    assert s.should_end(now=200.0) == (False, None)
    assert s.should_end(now=379.0) == (False, None)
    assert s.should_end(now=380.0) == (True, net_session.END_BUDGET)


def test_a_first_contact_that_the_deadline_already_covers_is_not_an_extension():
    s = _session(now=0.0)
    s.extend(200.0, "operator")
    s.note_event(0.0)
    assert s.deadline == 500.0
    assert [e["reason"] for e in s.log] == ["operator"]


def test_a_first_contact_late_in_the_run_is_capped_by_the_hard_cap():
    s = _session(now=0.0)
    s.note_event(1700.0)
    assert s.deadline == net_session.HARD_CAP_S
    assert s.log[-1]["capped"] is True
    assert s.should_end(now=1799.0) == (False, None)
    assert s.should_end(now=1800.0) == (True, net_session.END_HARD_CAP)


def test_the_quiet_window_of_two_events_is_two_gaps_wide():
    s = _session(now=0.0)
    s.note_event(20.0)
    s.note_event(320.0)
    assert s.quiet_window == 600.0
    s.note_event(320.0 + 30.0)
    assert s.quiet_window == 600.0


def test_a_300_second_beacon_gets_its_check_ins_once_the_detector_has_its_third_event():
    s = _session(now=0.0)
    polls = _beacon(s, 300.0, 20.0, 5, tell_after=3)
    assert all(not ended for _, ended in polls)
    assert s.deadline == 20.0 + 4 * 300.0 + net_session.INTERVAL_BUFFER_S
    assert s.should_end(now=1279.0) == (False, None)


def test_a_300_second_beacon_that_stops_ends_two_missed_check_ins_later_or_at_the_deadline():
    s = _session(now=0.0)
    _beacon(s, 300.0, 20.0, 4, tell_after=3)   # last check-in at 920
    assert s.deadline == 1280.0
    assert s.should_end(now=1279.0) == (False, None)
    assert s.should_end(now=1280.0) == (True, net_session.END_BUDGET)
    t = _session(now=0.0)
    _beacon(t, 300.0, 20.0, 3, tell_after=3)   # stops after 620; quiet window 600
    assert t.should_end(now=1219.0)[0] is False
    assert t.should_end(now=1220.0) == (True, net_session.END_QUIET)


def test_a_300_second_beacon_survives_between_its_first_check_ins_before_any_interval_is_noted():
    s = _session(now=0.0)
    s.clock.now = 20.0
    s.note_event(20.0)
    assert s.should_end(now=319.0)[0] is False
    s.clock.now = 320.0
    s.note_event(320.0)
    assert s.should_end(now=320.0) == (False, None)
    assert s.should_end(now=619.0) == (False, None)


def test_a_65_second_beacon_never_told_its_interval_survives_to_its_budget():
    s = _session(now=0.0)
    polls = _beacon(s, 65.0, 0.0, 4)   # 0, 65, 130, 195
    assert all(not ended for _, ended in polls)
    assert s.should_end(now=145.0)[0] is False
    assert s.should_end(now=299.0)[0] is False


def test_a_60_second_beacon_with_a_second_of_jitter_survives_past_140_seconds():
    s = _session(now=0.0)
    for t in (10.0, 71.0, 131.0):
        s.clock.now = t
        s.note_event(t)
    assert s.should_end(now=140.0)[0] is False
    assert s.should_end(now=250.0)[0] is False


def test_the_hard_cap_still_wins_for_a_beacon_that_never_stops():
    s = _session(now=0.0)
    _beacon(s, 300.0, 20.0, 6, tell_after=3)   # the interval's deadline, 1280, has passed by the last event
    s.extend(5000.0, "operator", operator=True)
    assert s.deadline == net_session.HARD_CAP_S
    assert s.should_end(now=1799.0)[0] is False
    assert s.should_end(now=1800.0) == (True, net_session.END_HARD_CAP)


def test_a_short_gap_does_not_push_the_deadline_so_a_chatty_sample_still_meets_its_budget():
    s = _session(now=0.0)
    for t in (0.0, 10.0, 20.0, 30.0):
        s.note_event(t)
    assert s.deadline == 360.0
    assert [e["reason"] for e in s.log] == ["first contact"]


def test_once_an_interval_is_noted_the_gap_rule_stands_down():
    s = _session(now=0.0)
    s.note_event(0.0)
    s.note_event(100.0)
    s.note_interval(100.0)
    n = len(s.log)
    s.note_event(200.0)
    assert len(s.log) == n


# Ruling 146: the operator's extension suspends the quiet end.

def test_an_operator_extension_suspends_the_quiet_end_until_the_new_deadline():
    s = _session(now=0.0)
    s.clock.now = 30.0
    assert s.extend(600.0, "operator", operator=True) == 600.0
    assert s.deadline == 900.0
    assert s.should_end(now=90.0) == (False, None)
    assert s.should_end(now=500.0) == (False, None)
    assert s.should_end(now=899.0) == (False, None)
    assert s.should_end(now=900.0) == (True, net_session.END_BUDGET)
    assert s.log[-1]["operator"] is True
    assert s.state()["quiet_suspended_until"] == 900.0


def test_an_extension_that_is_not_the_operators_leaves_the_quiet_end_alone():
    s = _session(now=0.0)
    s.extend(600.0, "operator")
    assert s.log[-1]["operator"] is False
    assert s.should_end(now=90.0) == (True, net_session.END_QUIET)


def test_stop_ends_a_session_whose_quiet_end_the_operator_suspended():
    s = _session(now=0.0)
    s.extend(600.0, "operator", operator=True)
    s.stop("operator")
    assert s.should_end(now=10.0) == (True, net_session.END_OPERATOR)


def test_an_operator_extension_at_the_cap_still_suspends_to_the_cap():
    s = _session(now=0.0)
    s.extend(5000.0, "operator", operator=True)
    assert s.deadline == net_session.HARD_CAP_S
    assert s.should_end(now=1000.0) == (False, None)
    assert s.should_end(now=1800.0) == (True, net_session.END_HARD_CAP)


def test_the_quiet_end_is_back_after_the_operators_deadline_when_an_interval_pushes_it_on():
    s = _session(now=0.0)
    s.note_event(0.0)
    s.note_event(10.0)
    s.extend(100.0, "operator", operator=True)   # deadline 460, suspended until 460
    s.note_interval(150.0)                       # deadline 0 + 600 + 60 = 660, quiet window 300
    assert s.deadline == 660.0
    assert s.should_end(now=459.0) == (False, None)
    assert s.should_end(now=460.0) == (True, net_session.END_QUIET)


# Ruling 151: after one contact the deadline leaves room for a beacon's jitter.

@pytest.mark.parametrize("latency,jitter", [(0.0, 0.0), (0.5, 0.0), (0.0, 0.2), (0.5, 0.19)])
def test_a_300_second_beacon_with_latency_and_jitter_reaches_four_check_ins(latency, jitter):
    s = _session(now=0.0)
    polls = _beacon(s, 300.0, 20.0, 4, tell_after=3, latency=latency, jitter=jitter)
    assert len(polls) == 8
    assert all(not ended for _, ended in polls)
    assert s.state()["events"] == 4


def test_the_second_check_in_of_a_beacon_one_second_late_is_not_too_late():
    s = _session(now=0.0)
    s.note_event(20.0)
    s.clock.now = 320.5
    assert s.should_end() == (False, None)
    s.note_event(320.5)
    assert s.should_end() == (False, None)


def test_the_second_check_in_359_seconds_after_the_first_is_still_in_time():
    s = _session(now=0.0)
    s.note_event(20.0)
    assert s.should_end(now=20.0 + 359.0) == (False, None)


def test_a_gap_of_more_than_361_seconds_after_one_contact_ends_at_the_deadline():   # the documented limit
    s = _session(now=0.0)
    s.note_event(20.0)
    assert s.should_end(now=381.0) == (True, net_session.END_BUDGET)


def test_the_operator_can_reach_a_beacon_beyond_the_automatic_limit():
    s = _session(now=0.0)
    s.note_event(20.0)
    s.extend(300.0, "operator", operator=True)
    assert s.should_end(now=381.0) == (False, None)
    s.note_event(481.0)
    assert s.should_end(now=481.0) == (False, None)


# --- whose traffic it is (Task 16, Ruling 165) ---------------------------------------------------------------------

def test_the_web_ui_talking_to_itself_is_classified_as_own():
    s = _session()
    assert s.classify({"process": "python.exe", "pid": _own_pid(), "dest": "127.0.0.1"}) == "own"


def test_the_connectivity_check_of_windows_is_housekeeping():
    s = _session()
    assert s.classify({"dest": "www.msftconnecttest.com", "process": "svchost.exe"}) == "housekeeping"


def test_the_sample_and_a_process_it_injected_are_both_the_sample():
    s = _session(sample="x.exe", tree={"x.exe", "explorer.exe"})
    assert s.classify({"process": "explorer.exe"}) == "sample"


def test_an_event_without_a_process_is_unattributed_not_the_sample():
    assert _session().classify({"dest": "c2.evil"}) == "unattributed"


def test_only_sample_events_are_scored_and_the_rest_stay_in_the_report():
    s = _session(sample="x.exe", tree={"x.exe"})
    report = s.summarise([{"process": "x.exe", "dest": "c2.evil", "type": "http"},
                          {"process": "svchost.exe", "dest": "www.msftconnecttest.com", "type": "http"}])
    assert report["scored"] == 1
    assert report["set_aside"]["housekeeping"] == 1
    assert len(report["events"]) == 2


def _tree(*members):
    return {"members": [dict(zip(("pid", "process", "why"), m)) for m in members]}


def test_own_is_decided_by_the_pid_never_by_the_name_so_a_sample_named_python_stays_the_sample():
    s = _session(sample="python.exe", tree=_tree((4242, "python.exe", "sample")))
    assert s.classify({"pid": 4242, "process": "python.exe", "dest": "c2.evil"}) == "sample"
    assert s.classify({"pid": _own_pid(), "process": "python.exe", "dest": "127.0.0.1"}) == "own"
    other = _session()
    assert other.classify({"pid": 4243, "process": "python.exe", "dest": "c2.evil"}) == "unattributed"


def test_a_host_process_the_sample_injected_is_the_sample_by_its_pid_and_not_every_process_of_its_name():
    s = _session(sample="x.exe", tree=_tree((500, "x.exe", "sample"), (900, "explorer.exe", "injected")))
    assert s.classify({"pid": 900, "process": "explorer.exe", "dest": "c2.evil"}) == "sample"
    assert s.classify({"pid": 901, "process": "explorer.exe", "dest": "c2.evil"}) == "unattributed"


def test_a_process_named_like_the_sample_outside_a_known_tree_is_not_the_sample():
    # Ruling 168: a copy is the provider's to find by its hash; a name makes no member of a tree that is known
    s = _session(sample="svchost.exe", tree=_tree((500, "svchost.exe", "sample")))
    assert s.classify({"pid": 777, "process": "SVCHOST.EXE", "dest": "c2.evil"}) == "unattributed"
    assert s.classify({"pid": 500, "process": "svchost.exe", "dest": "c2.evil"}) == "sample"


def test_a_tree_known_only_by_names_still_matches_by_name_and_is_not_complete():
    s = _session(sample="x.exe", tree={"x.exe"})
    assert s.classify({"pid": 777, "process": "x.exe", "dest": "c2.evil"}) == "sample"
    assert s.summarise([])["tree"]["complete"] is False


def test_a_housekeeping_destination_asked_by_the_sample_is_the_sample():
    s = _session(sample="x.exe", tree=_tree((500, "x.exe", "sample")))
    assert s.classify({"pid": 500, "process": "x.exe", "dest": "www.msftconnecttest.com"}) == "sample"


def test_housekeeping_is_matched_on_label_boundaries_not_on_a_substring():
    s = _session()
    assert s.classify({"pid": 900, "process": "svchost.exe", "dest": "evilmsftconnecttest.com"}) == "unattributed"
    assert s.classify({"pid": 900, "process": "svchost.exe", "dest": "c2.evil",
                       "sni": "settings-win.data.microsoft.com"}) == "housekeeping"


def test_a_housekeeping_destination_without_a_process_is_housekeeping_and_makes_nothing_incomplete():
    # Ruling 167: NCSI has no owner the table names; it is not a reason the report is incomplete
    s = _session(sample="x.exe", tree=_tree((500, "x.exe", "sample")))
    event = {"dest": "www.msftconnecttest.com", "type": "http", "pid": None, "process": "",
             "attribution_reason": "the TCP table had no row"}
    assert s.classify(event) == "housekeeping"
    summary = s.summarise([event, {"dest": "c2.evil", "type": "http", "pid": None, "process": "",
                                   "attribution_reason": "the TCP table had no row"}])
    assert summary["set_aside"]["housekeeping"] == 1 and summary["unattributed"]["without_process"] == 1
    assert "1 event(s)" in net_session.unattributed_incomplete(summary)
    assert net_session.traffic_incomplete(summary) == [net_session.unattributed_incomplete(summary)]


def test_the_hosts_tdc_itself_contacts_are_housekeeping_without_a_process_and_the_samples_with_one():
    hosts = net_session.hosts_of("https://api.github.com", "https://download.sysinternals.com/files/Sysmon.zip",
                                 "https://raw.githubusercontent.com/a/b/master/c.xml")
    assert hosts == ("api.github.com", "download.sysinternals.com", "raw.githubusercontent.com")
    clock = Clock(0.0)
    s = net_session.Session(net_pcap.SessionContext(), clock=clock, sample="x.exe",
                            own=net_session.own_processes(net_system.FakeSystemOps()), own_hosts=hosts)
    s.set_tree(_tree((500, "x.exe", "sample")))
    lookup = {"type": "dns", "dest": "api.github.com", "pid": None, "process": "",
              "attribution_reason": net_session.DNS_CLIENT}
    assert s.classify(lookup) == "housekeeping"
    assert "TDC" in s.traffic._decide(lookup)[1]
    assert s.classify({"type": "http", "dest": "raw.githubusercontent.com", "pid": None, "process": ""}) == \
        "housekeeping"
    assert s.classify({"type": "http", "dest": "evilapi.github.com.c2", "pid": None, "process": ""}) == \
        "unattributed"
    assert s.classify({"type": "http", "dest": "api.github.com", "pid": 500, "process": "x.exe"}) == "sample"
    summary = s.summarise([dict(lookup)])
    assert net_session.traffic_incomplete(summary) == []


def test_an_unknown_tree_with_events_of_other_processes_set_aside_makes_the_report_incomplete():
    events = [{"type": "conn", "dest": "198.18.0.4", "pid": 950, "process": "rundll32.exe"},
              {"type": "http", "dest": "c2.evil", "pid": 950, "process": "rundll32.exe"}]
    unknown = _session(sample="x.exe", tree={"members": [], "note": "no process of the sample started"})
    [reason] = net_session.traffic_incomplete(unknown.summarise([dict(e) for e in events]))
    assert "2 event(s)" in reason and "tree" in reason and "no process of the sample started" in reason
    cut = _session(sample="x.exe", tree=dict(_tree((500, "x.exe", "sample")), complete=False,
                                             note="the Sysmon read was cut at 5000 records"))
    [reason] = net_session.traffic_incomplete(cut.summarise([dict(e) for e in events]))
    assert "2 event(s)" in reason and "cut at 5000" in reason
    known = _session(sample="x.exe", tree=_tree((500, "x.exe", "sample")))
    summary = known.summarise([dict(e) for e in events])
    assert summary["tree"]["complete"] is True and net_session.traffic_incomplete(summary) == []
    assert net_session.traffic_incomplete(unknown.summarise([])) == []


def test_tdcs_own_services_are_found_by_the_owners_of_their_listening_ports():
    ops = net_system.FakeSystemOps(listeners=[("0.0.0.0", 8080, 3100), ("0.0.0.0", 1337, 3200),
                                                  ("0.0.0.0", 445, 4), ("0.0.0.0", 8000, None)])
    own = net_session.own_processes(ops)
    assert set(own["pids"]) == {os.getpid(), 3100, 3200}
    by_port = {entry["port"]: entry for entry in own["services"]}
    assert by_port[8080]["pid"] == 3100 and by_port[8080]["role"]
    assert by_port[8000]["pid"] is None and "no owner" in by_port[8000]["found"]
    assert by_port[9000]["pid"] is None and "not listening" in by_port[9000]["found"]
    assert {entry["port"] for entry in net_session.OWN_SERVICES} >= {9000, 8000, 8080, 1337}
    s = _session(ops=ops)
    assert s.classify({"pid": 3100, "process": "DetonatorAgent.exe", "dest": "c2.evil"}) == "own"
    assert s.classify({"pid": 4, "process": "System", "dest": "c2.evil"}) == "unattributed"


def test_a_table_that_cannot_be_read_at_the_start_still_knows_this_program_and_says_what_it_missed():
    ops = net_system.FakeSystemOps(fail={"tcp_listeners": net_system.SystemOpsError("table gone")})
    own = net_session.own_processes(ops)
    assert own["pids"] == [os.getpid()]
    assert "table gone" in own["error"]


def test_the_events_of_one_connection_share_a_housekeeping_name_and_a_conn_to_its_address_is_housekeeping():
    s = _session(sample="x.exe", tree=_tree((500, "x.exe", "sample")))
    ends = ("tcp", ("192.168.64.4", 49300), ("198.18.0.9", 80))
    conn = {"type": "conn", "dest": "198.18.0.9", "pid": 900, "process": "svchost.exe"}
    http = {"type": "http", "dest": "www.msftconnecttest.com", "pid": 900, "process": "svchost.exe"}
    other = {"type": "conn", "dest": "198.18.0.10", "pid": 900, "process": "svchost.exe"}
    events = [conn, http, other]
    where = {id(conn): ends, id(http): ends, id(other): ("tcp", ("192.168.64.4", 49301), ("198.18.0.10", 80))}
    s.classify_events(events, lambda e: where.get(id(e)))
    assert [e["origin"] for e in events] == ["housekeeping", "housekeeping", "unattributed"]
    assert "svchost.exe" in other["origin_reason"] and "tree" in other["origin_reason"]


def test_an_address_of_a_housekeeping_name_is_housekeeping_by_the_diverters_name_for_it():
    names = {"198.18.0.9": "time.windows.com"}
    s = _session(name_for=names.get)
    assert s.classify({"type": "conn", "dest": "198.18.0.9", "pid": 900, "process": "svchost.exe"}) == "housekeeping"


def test_a_lookup_through_the_dns_client_counts_for_the_sample_unless_it_is_housekeeping():
    s = _session(sample="x.exe", tree=_tree((500, "x.exe", "sample")))
    lookup = {"type": "dns", "dest": "kq3x9.evil", "pid": None, "process": "", "attribution": "none",
              "attribution_reason": net_session.DNS_CLIENT}
    assert s.classify(lookup) == "sample"
    assert s.classify(dict(lookup, dest="www.msftconnecttest.com")) == "housekeeping"


def test_the_summary_says_how_many_were_not_scored_and_why():
    s = _session(sample="x.exe", tree=_tree((500, "x.exe", "sample")))
    report = s.summarise([
        {"type": "http", "dest": "c2.evil", "pid": 500, "process": "x.exe"},
        {"type": "http", "dest": "c2.evil", "pid": None, "process": "", "attribution": "none",
         "attribution_reason": "the TCP table had no row; Sysmon logged no connection"},
        {"type": "conn", "dest": "198.18.0.4", "pid": 950, "process": "brave.exe"},
        {"type": "http", "dest": "127.0.0.1", "pid": _own_pid(), "process": "python.exe"},
    ])
    assert report["scored"] == 1
    assert report["set_aside"] == {"own": 1, "housekeeping": 0, "unattributed": 2}
    unattributed = report["unattributed"]
    assert unattributed["without_process"] == 1 and unattributed["outside_tree"] == 1
    assert unattributed["reasons"][0]["events"] == 1 and "no row" in unattributed["reasons"][0]["reason"]
    assert unattributed["processes"] == [{"pid": 950, "process": "brave.exe", "events": 1}]
    assert "3 event(s)" in report["note"] and "not scored" in report["note"]
    assert "1 without a process" in report["note"]
    assert [e["origin"] for e in report["events"]] == ["sample", "unattributed", "unattributed", "own"]


def test_a_tree_that_could_not_be_read_leaves_the_sample_known_by_its_name_and_says_so():
    s = _session(sample="x.exe")
    s.set_tree(None, error="Sysmon is not running")
    assert s.classify({"pid": 500, "process": "x.exe", "dest": "c2.evil"}) == "sample"
    tree = s.summarise([])["tree"]
    assert tree["error"] == "Sysmon is not running" and tree["members"] == []
    assert "x.exe" in tree["note"]


# --- the runner: a session wired end to end (webui/net_runner.py, re-exported here) ----------------------------------

import net_analyze  # noqa: E402
import net_system  # noqa: E402

_RUNNERS = []


def _runner(tmp_path, ops=None, **kw):
    """A runner on a fake machine (adapter 7, strict like Windows) whose artifacts, adapter note and CA note are
    under ``tmp_path``; what it stores is kept in ``r.stored``. Every runner made here is stopped after its test, so
    that no capture file is left open."""
    stored = []
    kw.setdefault("artifact_root", str(tmp_path / "network"))
    kw.setdefault("state_path", str(tmp_path / "session_adapter.json"))
    kw.setdefault("ca_state_path", str(tmp_path / "session_ca.json"))
    kw.setdefault("store", stored.append)
    kw.setdefault("network", None)              # no sockets: tests/test_net_listen.py passes its own
    r = net_session.SessionRunner(ops=ops if ops is not None else net_system.FakeSystemOps(), index=7, **kw)
    r.stored = stored
    _RUNNERS.append(r)
    return r


@pytest.fixture(autouse=True)
def _stop_what_is_left():
    yield
    while _RUNNERS:
        r = _RUNNERS.pop()
        if r.status()["running"]:
            r.stop()


def test_a_session_produces_a_report_that_carries_the_mode_and_the_artifacts(tmp_path):
    r = _runner(tmp_path)
    r.start(mode="isolated", process="x.exe", sha256="ab" * 32, passthrough=[])
    r.servers["http"].handle(b"GET /gate.php HTTP/1.1\r\nHost: c2.evil\r\n\r\n",
                             ("198.18.1.1", 80), ("10.0.2.15", 49200))
    out = r.stop()
    assert out["report"]["mode"] == "isolated"
    for name in ("capture.pcap", "events.json", "report.json", "session.log"):
        assert (tmp_path / out["dir"] / name).exists()
    assert out["report"]["event_summary"].get("http") == 1


def test_stopping_mid_exchange_still_takes_everything_back(tmp_path):   # Review Focus 3
    r = _runner(tmp_path)
    r.start(mode="isolated", process="x.exe", sha256="", passthrough=[])
    r.address_for("c2.evil")
    r.servers["http"].begin_exchange()         # left open on purpose
    out = r.stop()
    assert out["cleanup"]["addresses_left"] == 0
    assert out["cleanup"]["ca_removed"] is True
    assert out["cleanup"]["firewall_removed"] is True
    assert net_analyze.analyze_pcap(str(tmp_path / out["dir"] / "capture.pcap"))["errors"] == []


def test_a_second_start_is_refused_while_one_runs(tmp_path):
    r = _runner(tmp_path)
    r.start(mode="isolated", process="", sha256="", passthrough=[])
    with pytest.raises(net_session.SessionBusy):
        r.start(mode="isolated", process="", sha256="", passthrough=[])
