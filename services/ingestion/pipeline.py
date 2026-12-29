"""Tier 1 ingestion pipeline combining HLC alignment, enrichment, and C2 beaconing checks."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field, replace

from services.common.event import SentinelEvent, Severity
from services.ingestion.aligner import HlcEventAligner
from services.ingestion.enricher import TelemetryEnricher
from services.ingestion.network_ja4 import detect_beaconing_periodicity


@dataclass(slots=True)
class IngestionStats:
    """Cumulative metrics for the Tier 1 ingestion pipeline."""

    ingested: int = 0
    duplicates_dropped: int = 0
    emitted: int = 0
    beacons_detected: int = 0
    ioc_hits: int = 0


@dataclass(slots=True)
class IngestionPipeline:
    """Stateful Tier 1 pipeline: deduplicate -> HLC align -> enrich -> C2 periodicity check."""

    aligner: HlcEventAligner = field(default_factory=HlcEventAligner)
    enricher: TelemetryEnricher = field(default_factory=TelemetryEnricher)
    stats: IngestionStats = field(default_factory=IngestionStats)
    _flow_timestamps: dict[tuple[str, str, int], list[int]] = field(
        default_factory=lambda: defaultdict(list)
    )

    def submit(self, event: SentinelEvent) -> bool:
        """Ingest a single OCSF/HLC event into the watermark buffer."""
        self.stats.ingested += 1
        accepted = self.aligner.ingest(event)
        if not accepted:
            self.stats.duplicates_dropped += 1
        return accepted

    def _process_batch(self, events: list[SentinelEvent]) -> list[SentinelEvent]:
        processed: list[SentinelEvent] = []
        for raw_event in events:
            enriched = self.enricher.enrich(raw_event)
            if "ioc_matches" in enriched.attributes:
                self.stats.ioc_hits += 1

            if enriched.dst_endpoint is not None and enriched.dst_endpoint.ip:
                flow_key = (
                    enriched.hlc.host_uuid,
                    enriched.dst_endpoint.ip,
                    enriched.dst_endpoint.port,
                )
                history = self._flow_timestamps[flow_key]
                history.append(enriched.hlc.physical_time_ns)
                is_beacon, cv = detect_beaconing_periodicity(history)
                if is_beacon:
                    self.stats.beacons_detected += 1
                    attrs = dict(enriched.attributes)
                    attrs["beaconing_detected"] = "true"
                    attrs["beaconing_cv"] = f"{cv:.4f}"
                    severity = max(enriched.severity, Severity.HIGH)
                    enriched = replace(enriched, severity=severity, attributes=attrs)

            processed.append(enriched)
            self.stats.emitted += 1
        return processed

    def advance_watermark(self, watermark_pt_ns: int, watermark_lc: int = 0) -> list[SentinelEvent]:
        """Flush events up to the HLC watermark, enrich, and return in causal order."""
        return self._process_batch(self.aligner.advance_watermark(watermark_pt_ns, watermark_lc))

    def flush(self) -> list[SentinelEvent]:
        """Flush all remaining buffered events through enrichment and periodicity checks."""
        return self._process_batch(self.aligner.flush_all())
