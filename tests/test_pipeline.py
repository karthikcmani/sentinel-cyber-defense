"""End-to-end tests for the Tier 1 IngestionPipeline."""

from services.common.event import NetworkEndpoint, OcsfClass, SentinelEvent, Severity
from services.common.hlc import HlcClock
from services.ingestion.enricher import AssetCriticality, AssetRecord, IoCFeed, TelemetryEnricher
from services.ingestion.pipeline import IngestionPipeline


def test_pipeline_aligns_enriches_and_detects_periodic_c2_beaconing() -> None:
    """Out-of-order periodic beacons must be aligned, deduplicated, and flagged HIGH."""
    now_ns = [1_000_000_000]
    clock = HlcClock("ws-01", "boot-1", clock_fn=lambda: now_ns[0])

    events: list[SentinelEvent] = []
    for idx in range(5):
        now_ns[0] = (idx + 1) * 10_000_000_000
        events.append(
            SentinelEvent(
                event_id=f"beacon-{idx}",
                ocsf_class=OcsfClass.NETWORK_ACTIVITY,
                severity=Severity.INFORMATIONAL,
                hlc=clock.now(),
                dst_endpoint=NetworkEndpoint(ip="203.0.113.55", port=443),
            )
        )

    pipeline = IngestionPipeline(
        enricher=TelemetryEnricher(
            assets={"ws-01": AssetRecord("ws-01", AssetCriticality.MEDIUM)},
            ioc_feed=IoCFeed(malicious_ips={"203.0.113.55"}),
        )
    )

    # Submit out of order + 1 duplicate
    for ev in [events[3], events[0], events[4], events[1], events[2], events[2]]:
        pipeline.submit(ev)

    emitted = pipeline.flush()
    assert [e.event_id for e in emitted] == [f"beacon-{i}" for i in range(5)]
    assert pipeline.stats.ingested == 6
    assert pipeline.stats.duplicates_dropped == 1
    assert pipeline.stats.emitted == 5
    assert pipeline.stats.ioc_hits == 5
    assert pipeline.stats.beacons_detected >= 1
    assert emitted[-1].attributes["beaconing_detected"] == "true"
    assert emitted[-1].severity == Severity.HIGH
