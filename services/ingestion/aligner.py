"""Out-of-order HLC event aligner and watermark buffer for Tier 1 ingestion."""

from __future__ import annotations

from collections.abc import Iterable

from services.common.event import SentinelEvent


def causal_sort_key(event: SentinelEvent) -> tuple[int, int, str, str]:
    """Return a deterministic total-order sort key preserving HLC happens-before."""
    return (
        event.hlc.physical_time_ns,
        event.hlc.logical_counter,
        event.hlc.host_uuid,
        event.event_id,
    )


def sort_events_causally(events: Iterable[SentinelEvent]) -> list[SentinelEvent]:
    """Sort an arbitrary iterable of events into deterministic HLC causal order."""
    return sorted(events, key=causal_sort_key)


class HlcEventAligner:
    """Buffers out-of-order multi-host events, deduplicates by event_id, and flushes by HLC watermark."""

    def __init__(self) -> None:
        self._buffer: list[SentinelEvent] = []
        self._seen_event_ids: set[str] = set()

    @property
    def pending_count(self) -> int:
        """Return the number of buffered events waiting to be emitted."""
        return len(self._buffer)

    def ingest(self, event: SentinelEvent) -> bool:
        """Buffer an event; return False if its event_id was already ingested."""
        if event.event_id in self._seen_event_ids:
            return False
        self._seen_event_ids.add(event.event_id)
        self._buffer.append(event)
        return True

    def advance_watermark(self, watermark_pt_ns: int, watermark_lc: int = 0) -> list[SentinelEvent]:
        """Emit all buffered events with HLC <= (watermark_pt_ns, watermark_lc) in causal order."""
        cutoff = (watermark_pt_ns, watermark_lc)
        ready: list[SentinelEvent] = []
        remaining: list[SentinelEvent] = []

        for event in self._buffer:
            if event.hlc.causal_tuple() <= cutoff:
                ready.append(event)
            else:
                remaining.append(event)

        self._buffer = remaining
        return sort_events_causally(ready)

    def flush_all(self) -> list[SentinelEvent]:
        """Emit all remaining buffered events in deterministic causal order."""
        drained = sort_events_causally(self._buffer)
        self._buffer.clear()
        return drained
