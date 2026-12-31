"""Leakage-audited sliding-window behavioral feature extractor (Tier 2)."""

from __future__ import annotations

import math
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from typing import Any

from services.common.event import SentinelEvent

# Columns known to cause dataset leakage in UNSW-NB15 / CICIDS2017 benchmarks.
LEAKAGE_COLUMNS = frozenset(
    {
        "flow_id",
        "src_ip",
        "dst_ip",
        "srcip",
        "dstip",
        "src_port",
        "dst_port",
        "sport",
        "dsport",
        "timestamp",
        "stime",
        "ltime",
    }
)

_STANDARD_PORTS = frozenset({0, 53, 80, 443, 5173, 8000})
_LOCAL_LOOPBACK_IPS = frozenset({"", "0.0.0.0", "127.0.0.1", "::", "::1", "*"})

FEATURE_NAMES: tuple[str, ...] = (
    "event_count",
    "unique_dst_ip_count",
    "unique_dst_port_count",
    "non_standard_port_ratio",
    "mean_severity",
    "max_severity",
    "doh_hit_count",
    "ioc_hit_count",
    "beacon_hit_count",
    "cmd_shannon_entropy",
)


def audit_and_strip_leakage(record: dict[str, Any]) -> dict[str, Any]:
    """Remove raw IP, port, flow-ID, and timestamp leakage columns from a tabular record."""
    return {k: v for k, v in record.items() if k.lower() not in LEAKAGE_COLUMNS}


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits/char (high values indicate obfuscation/encoding)."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


@dataclass(frozen=True, slots=True)
class BehavioralFeatureVector:
    """Fixed-order numeric feature vector free of IP/port/timestamp leakage."""

    event_count: float
    unique_dst_ip_count: float
    unique_dst_port_count: float
    non_standard_port_ratio: float
    mean_severity: float
    max_severity: float
    doh_hit_count: float
    ioc_hit_count: float
    beacon_hit_count: float
    cmd_shannon_entropy: float

    def to_tuple(self) -> tuple[float, ...]:
        """Return features in canonical FEATURE_NAMES order."""
        return (
            self.event_count,
            self.unique_dst_ip_count,
            self.unique_dst_port_count,
            self.non_standard_port_ratio,
            self.mean_severity,
            self.max_severity,
            self.doh_hit_count,
            self.ioc_hit_count,
            self.beacon_hit_count,
            self.cmd_shannon_entropy,
        )

    def to_dict(self) -> dict[str, float]:
        """Return a feature-name -> value mapping."""
        return dict(zip(FEATURE_NAMES, self.to_tuple(), strict=True))


class SlidingWindowFeatureExtractor:
    """Extracts per-host behavioral features over a sliding HLC physical-time window."""

    def __init__(self, window_ns: int = 60_000_000_000) -> None:
        if window_ns <= 0:
            raise ValueError("window_ns must be positive")
        self._window_ns = window_ns
        self._windows: dict[str, deque[SentinelEvent]] = defaultdict(deque)

    def update(self, event: SentinelEvent) -> BehavioralFeatureVector:
        """Add an event to its host's sliding window and return the updated feature vector."""
        host = event.hlc.host_uuid
        window = self._windows[host]
        window.append(event)

        cutoff = event.hlc.physical_time_ns - self._window_ns
        while window and window[0].hlc.physical_time_ns < cutoff:
            window.popleft()

        return self._compute_features(window)

    @staticmethod
    def _compute_features(window: deque[SentinelEvent]) -> BehavioralFeatureVector:
        n = len(window)
        dst_ips: set[str] = set()
        dst_ports: set[int] = set()
        non_std_ports = 0
        severities: list[int] = []
        doh_hits = 0
        ioc_hits = 0
        beacon_hits = 0
        entropies: list[float] = []

        for ev in window:
            severities.append(int(ev.severity))
            if ev.dst_endpoint is not None:
                if ev.dst_endpoint.ip:
                    dst_ips.add(ev.dst_endpoint.ip)
                dst_ports.add(ev.dst_endpoint.port)
                is_external = ev.dst_endpoint.ip not in _LOCAL_LOOPBACK_IPS
                if is_external and ev.dst_endpoint.port not in _STANDARD_PORTS:
                    non_std_ports += 1
            if ev.attributes.get("doh_detected") == "true":
                doh_hits += 1
            if "ioc_matches" in ev.attributes:
                ioc_hits += 1
            if ev.attributes.get("beaconing_detected") == "true":
                beacon_hits += 1
            if ev.actor and ev.actor.command_line:
                entropies.append(shannon_entropy(ev.actor.command_line))

        return BehavioralFeatureVector(
            event_count=float(n),
            unique_dst_ip_count=float(len(dst_ips)),
            unique_dst_port_count=float(len(dst_ports)),
            non_standard_port_ratio=non_std_ports / n if n else 0.0,
            mean_severity=sum(severities) / n if n else 0.0,
            max_severity=float(max(severities)) if severities else 0.0,
            doh_hit_count=float(doh_hits),
            ioc_hit_count=float(ioc_hits),
            beacon_hit_count=float(beacon_hits),
            cmd_shannon_entropy=max(entropies) if entropies else 0.0,
        )
