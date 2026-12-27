"""Tests proving out-of-order multi-host telemetry aligns to strict HLC causal order."""

from services.common.event import OcsfClass, SentinelEvent, Severity
from services.common.hlc import HlcClock
from services.ingestion.aligner import HlcEventAligner, sort_events_causally


def _make_event(event_id: str, hlc: object) -> SentinelEvent:
    return SentinelEvent(
        event_id=event_id,
        ocsf_class=OcsfClass.PROCESS_ACTIVITY,
        severity=Severity.LOW,
        hlc=hlc,
    )


def test_out_of_order_multi_host_stream_aligns_causally() -> None:
    """Out-of-order arrival across 3 hosts must emit in strict HLC happens-before order."""
    host_a = HlcClock("host-a", "boot-a", clock_fn=lambda: 10_000)
    host_b = HlcClock("host-b", "boot-b", clock_fn=lambda: 9_000)  # lagging wall clock
    host_c = HlcClock("host-c", "boot-c", clock_fn=lambda: 8_500)  # even further behind

    # Causal chain: A spawns -> triggers B -> triggers C
    ts_a = host_a.now()
    ts_b = host_b.receive(ts_a)
    ts_c = host_c.receive(ts_b)

    e_a = _make_event("evt-a", ts_a)
    e_b = _make_event("evt-b", ts_b)
    e_c = _make_event("evt-c", ts_c)

    aligner = HlcEventAligner()
    # Deliver completely backwards: C, then A, then B
    assert aligner.ingest(e_c) is True
    assert aligner.ingest(e_a) is True
    assert aligner.ingest(e_b) is True
    assert aligner.pending_count == 3

    # Advance watermark to include A and B, leaving C buffered
    batch1 = aligner.advance_watermark(ts_b.physical_time_ns, ts_b.logical_counter)
    assert [e.event_id for e in batch1] == ["evt-a", "evt-b"]
    assert aligner.pending_count == 1

    batch2 = aligner.flush_all()
    assert [e.event_id for e in batch2] == ["evt-c"]
    assert aligner.pending_count == 0


def test_aligner_deduplicates_replayed_event_ids() -> None:
    """Duplicate event_id deliveries from at-least-once Kafka/Redpanda must be ignored."""
    clock = HlcClock("host-a", "boot-a", clock_fn=lambda: 5_000)
    event = _make_event("evt-dup", clock.now())

    aligner = HlcEventAligner()
    assert aligner.ingest(event) is True
    assert aligner.ingest(event) is False
    assert aligner.pending_count == 1


def test_sort_events_causally_breaks_concurrent_ties_deterministically() -> None:
    """Concurrent events with identical (pt, lc) sort deterministically by host_uuid."""
    clock_b = HlcClock("host-b", "boot-b", clock_fn=lambda: 7_000)
    clock_a = HlcClock("host-a", "boot-a", clock_fn=lambda: 7_000)

    e_b = _make_event("evt-1", clock_b.now())
    e_a = _make_event("evt-2", clock_a.now())

    ordered = sort_events_causally([e_b, e_a])
    assert [e.hlc.host_uuid for e in ordered] == ["host-a", "host-b"]
