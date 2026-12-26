"""Unit tests verifying HLC monotonicity, cross-host happens-before, and drift bounds."""

import pytest

from services.common.hlc import HlcClock, HlcDriftError, HlcTimestamp


def test_local_events_strictly_monotonic_even_when_wall_clock_stalls() -> None:
    """Logical counter must advance when physical wall clock does not move forward."""
    wall_time = 1_000_000
    clock = HlcClock("host-a", "boot-1", clock_fn=lambda: wall_time)

    t1 = clock.now()
    t2 = clock.now()
    t3 = clock.now()

    assert t1 < t2 < t3
    assert t1.causal_tuple() == (1_000_000, 0)
    assert t2.causal_tuple() == (1_000_000, 1)
    assert t3.causal_tuple() == (1_000_000, 2)


def test_local_clock_resets_logical_counter_when_wall_clock_advances() -> None:
    """Logical counter resets to 0 when physical time moves strictly forward."""
    wall = [1_000_000]
    clock = HlcClock("host-a", "boot-1", clock_fn=lambda: wall[0])

    t1 = clock.now()
    t2 = clock.now()
    wall[0] = 1_000_500
    t3 = clock.now()

    assert t1 < t2 < t3
    assert t3.causal_tuple() == (1_000_500, 0)


def test_cross_host_happens_before_under_reverse_clock_skew() -> None:
    """Receiver behind sender in wall time must still produce HLC(send) < HLC(receive)."""
    sender = HlcClock("host-sender", "boot-s", clock_fn=lambda: 5_000_000_000)
    receiver = HlcClock("host-recv", "boot-r", clock_fn=lambda: 4_000_000_000)

    sent_ts = sender.now()
    recv_ts = receiver.receive(sent_ts)

    assert sent_ts < recv_ts
    assert recv_ts.physical_time_ns == 5_000_000_000
    assert recv_ts.logical_counter == 1


def test_receive_equal_physical_time_advances_max_logical_counter() -> None:
    """When local and remote physical times tie, lc becomes max(lc_local, lc_remote) + 1."""
    clock_a = HlcClock("host-a", "boot-a", clock_fn=lambda: 2_000_000)
    clock_b = HlcClock("host-b", "boot-b", clock_fn=lambda: 2_000_000)

    clock_a.now()  # (2_000_000, 0)
    a2 = clock_a.now()  # (2_000_000, 1)

    b1 = clock_b.now()  # (2_000_000, 0)
    b2 = clock_b.receive(a2)

    assert a2 < b2
    assert b1 < b2
    assert b2.causal_tuple() == (2_000_000, 2)


def test_receive_rejects_excessive_future_drift_against_clock_poisoning() -> None:
    """Remote timestamps beyond max_drift_ns must raise HlcDriftError."""
    receiver = HlcClock("host-r", "boot-r", clock_fn=lambda: 1_000_000, max_drift_ns=5_000)
    poisoned = HlcTimestamp(
        physical_time_ns=1_010_000,
        logical_counter=0,
        boot_id="boot-x",
        host_uuid="host-x",
    )

    with pytest.raises(HlcDriftError):
        receiver.receive(poisoned)
