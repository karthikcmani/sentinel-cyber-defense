"""Tests for Tier 1 AssetCriticality & IoC TelemetryEnricher."""

from services.common.event import NetworkEndpoint, OcsfClass, SentinelEvent, Severity
from services.common.hlc import HlcClock
from services.ingestion.enricher import (
    AssetCriticality,
    AssetRecord,
    IoCFeed,
    TelemetryEnricher,
)


def test_enricher_escalates_critical_asset_ioc_match() -> None:
    """IoC match on a CRITICAL asset escalates severity to CRITICAL and tags attributes."""
    clock = HlcClock("db-prod-01", "boot-1", clock_fn=lambda: 10_000)
    event = SentinelEvent(
        event_id="evt-ioc-1",
        ocsf_class=OcsfClass.NETWORK_ACTIVITY,
        severity=Severity.LOW,
        hlc=clock.now(),
        dst_endpoint=NetworkEndpoint(
            ip="198.51.100.42",
            port=443,
            ja4_fingerprint="t13d0304h2_abcdef123456_123456abcdef",
        ),
    )

    enricher = TelemetryEnricher(
        assets={
            "db-prod-01": AssetRecord("db-prod-01", AssetCriticality.CRITICAL, role="database"),
        },
        ioc_feed=IoCFeed(
            malicious_ips={"198.51.100.42"},
            malicious_ja4={"t13d0304h2_abcdef123456_123456abcdef"},
        ),
    )

    enriched = enricher.enrich(event)
    assert enriched.severity == Severity.CRITICAL
    assert enriched.attributes["asset_criticality"] == "CRITICAL"
    assert enriched.attributes["asset_role"] == "database"
    assert "ip:198.51.100.42" in enriched.attributes["ioc_matches"]
    assert "ja4:t13d0304h2_abcdef123456_123456abcdef" in enriched.attributes["ioc_matches"]
    # Original event remains immutable
    assert event.severity == Severity.LOW


def test_enricher_flags_doh_connections_to_medium() -> None:
    """DNS-over-HTTPS traffic is tagged and escalated to at least MEDIUM."""
    clock = HlcClock("ws-01", "boot-2", clock_fn=lambda: 20_000)
    event = SentinelEvent(
        event_id="evt-doh-1",
        ocsf_class=OcsfClass.NETWORK_ACTIVITY,
        severity=Severity.INFORMATIONAL,
        hlc=clock.now(),
        dst_endpoint=NetworkEndpoint(ip="1.1.1.1", port=443),
    )

    enriched = TelemetryEnricher().enrich(event)
    assert enriched.attributes["doh_detected"] == "true"
    assert enriched.severity == Severity.MEDIUM
