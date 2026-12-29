"""Asset criticality and IoC enrichment for normalized OCSF/HLC events (Tier 1)."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import IntEnum

from services.common.event import SentinelEvent, Severity
from services.ingestion.network_ja4 import is_doh_connection


class AssetCriticality(IntEnum):
    """Business criticality tier of a monitored host or subnet."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass(frozen=True, slots=True)
class AssetRecord:
    """Metadata describing a monitored asset."""

    host_uuid: str
    criticality: AssetCriticality
    role: str = "workstation"


@dataclass(slots=True)
class IoCFeed:
    """Threat intelligence indicators checked during Tier 1 ingestion."""

    malicious_ips: set[str] = field(default_factory=set)
    malicious_ja4: set[str] = field(default_factory=set)
    malicious_sha256: set[str] = field(default_factory=set)


class TelemetryEnricher:
    """Enriches SentinelEvents with asset criticality, IoC matches, and DoH flags."""

    def __init__(
        self,
        assets: dict[str, AssetRecord] | None = None,
        ioc_feed: IoCFeed | None = None,
    ) -> None:
        self._assets = assets or {}
        self._ioc = ioc_feed or IoCFeed()

    def enrich(self, event: SentinelEvent) -> SentinelEvent:
        """Return a new SentinelEvent with enrichment tags and escalated severity if matched."""
        attrs = dict(event.attributes)
        severity = event.severity
        ioc_hits: list[str] = []

        asset = self._assets.get(event.hlc.host_uuid)
        if asset is not None:
            attrs["asset_criticality"] = asset.criticality.name
            attrs["asset_role"] = asset.role
        else:
            attrs.setdefault("asset_criticality", AssetCriticality.LOW.name)

        if event.dst_endpoint is not None:
            dst = event.dst_endpoint
            if dst.ip in self._ioc.malicious_ips:
                ioc_hits.append(f"ip:{dst.ip}")
            if dst.ja4_fingerprint and dst.ja4_fingerprint in self._ioc.malicious_ja4:
                ioc_hits.append(f"ja4:{dst.ja4_fingerprint}")
            sni = attrs.get("tls_sni", "")
            if is_doh_connection(dst.ip, dst.port, sni):
                attrs["doh_detected"] = "true"
                if severity < Severity.MEDIUM:
                    severity = Severity.MEDIUM

        if (
            event.sha256_payload_hash
            and event.sha256_payload_hash.lower() in self._ioc.malicious_sha256
        ):
            ioc_hits.append(f"sha256:{event.sha256_payload_hash.lower()}")

        if ioc_hits:
            attrs["ioc_matches"] = ",".join(ioc_hits)
            severity = Severity.CRITICAL if asset and asset.criticality >= AssetCriticality.HIGH else Severity.HIGH

        return replace(event, severity=severity, attributes=attrs)
