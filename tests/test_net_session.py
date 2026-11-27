"""The lifetime of a fake-internet session (webui/net_session.py): the start budget, the quiet end and its floor, the
extension when a beacon's interval is seen, the hard cap, the operator's stop and extension, and the reasons a report
is incomplete.

Everything runs on an injected clock; nothing here sleeps, opens a socket or starts a thread of its own except the one
test that calls a single ``Session`` from several threads at once.
"""

import threading

import pytest

import net_pcap
import net_session


class Clock:
    def __init__(self, now=0.0):
        self.now = now

    def __call__(self):
        return self.now


def _session(now=0.0):
    clock = Clock(now)
    s = net_session.Session(net_pcap.SessionContext(), clock=clock)
    s.clock = clock
    return s


def test_a_quiet_session_ends_after_the_quiet_window_but_not_before_the_floor():
    s = _session(now=0.0)
    assert s.should_end(now=89.0)[0] is False
    assert s.should_end(now=91.0)[0] is True
    assert s.should_end(now=91.0)[1] == net_session.END_QUIET


def test_an_event_resets_the_quiet_window():
    s = _session(now=0.0)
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
    for t in range(10, 300, 10):
        s.note_event(float(t))
    assert s.should_end(now=299.0)[0] is False
    assert s.should_end(now=300.0) == (True, net_session.END_BUDGET)


def test_the_hard_cap_ends_a_session_whatever_the_deadline():
    s = _session(now=0.0)
    s.note_interval(3600.0)
    s.note_event(1799.0)
    assert s.should_end(now=1799.0)[0] is False
    assert s.should_end(now=1800.0) == (True, net_session.END_HARD_CAP)


def test_the_quiet_window_is_measured_from_the_last_event_not_the_first():
    s = _session(now=0.0)
    s.note_event(10.0)
    s.note_event(100.0)
    s.note_event(50.0)
    assert s.should_end(now=159.0)[0] is False
    assert s.should_end(now=160.0) == (True, net_session.END_QUIET)


def test_should_end_without_now_reads_the_injected_clock():
    s = _session(now=0.0)
    assert s.should_end()[0] is False
    s.clock.now = 100.0
    assert s.should_end() == (True, net_session.END_QUIET)


def test_a_noted_interval_widens_the_quiet_window_to_two_intervals():   # Ruling 142
    s = _session(now=0.0)
    assert s.quiet_window == net_session.QUIET_S
    s.note_event(10.0)
    s.note_interval(300.0)
    assert s.quiet_window == 600.0
    assert s.should_end(now=500.0)[0] is False
    assert s.should_end(now=609.0)[0] is False
    assert s.should_end(now=610.0) == (True, net_session.END_QUIET)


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
    assert entry["seconds"] == entry["deadline"] - 300.0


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
