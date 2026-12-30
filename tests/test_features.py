"""Tests for leakage-audited tabular stripping and sliding-window behavioral features."""

from services.analytics.features import (
    FEATURE_NAMES,
    SlidingWindowFeatureExtractor,
    audit_and_strip_leakage,
    shannon_entropy,
)
from services.common.event import Actor, NetworkEndpoint, OcsfClass, SentinelEvent, Severity
from services.common.hlc import HlcClock


def test_audit_and_strip_leakage_removes_ip_port_and_timestamps() -> None:
    """Dataset records must have raw IP, port, flow_id, and timestamp columns stripped."""
    raw = {
        "flow_id": "10.0.0.1-198.51.100.1-443",
        "src_ip": "10.0.0.1",
        "dst_port": 443,
        "Timestamp": "2026-12-25 10:00:00",
        "pkt_len_mean": 512.4,
        "flow_bytes_per_s": 1024.0,
    }
    cleaned = audit_and_strip_leakage(raw)
    assert cleaned == {"pkt_len_mean": 512.4, "flow_bytes_per_s": 1024.0}


def test_sliding_window_evicts_expired_events_and_scores_entropy() -> None:
    """Sliding window evicts old events and computes high entropy for encoded commands."""
    now_ns = [10_000_000_000]
    clock = HlcClock("ws-01", "boot-1", clock_fn=lambda: now_ns[0])
    extractor = SlidingWindowFeatureExtractor(window_ns=30_000_000_000)

    e1 = SentinelEvent(
        event_id="e1",
        ocsf_class=OcsfClass.NETWORK_ACTIVITY,
        severity=Severity.INFORMATIONAL,
        hlc=clock.now(),
        dst_endpoint=NetworkEndpoint(ip="93.184.216.34", port=443),
    )
    vec1 = extractor.update(e1)
    assert vec1.event_count == 1.0
    assert len(vec1.to_tuple()) == len(FEATURE_NAMES)

    # Advance 40s (> 30s window) -> e1 must be evicted
    now_ns[0] = 50_000_000_000
    e2 = SentinelEvent(
        event_id="e2",
        ocsf_class=OcsfClass.PROCESS_ACTIVITY,
        severity=Severity.HIGH,
        hlc=clock.now(),
        actor=Actor(
            pid=4120,
            process_name="powershell.exe",
            command_line="SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACk=",
        ),
        dst_endpoint=NetworkEndpoint(ip="198.51.100.42", port=4444),
        attributes={"ioc_matches": "ip:198.51.100.42"},
    )
    vec2 = extractor.update(e2)
    assert vec2.event_count == 1.0
    assert vec2.non_standard_port_ratio == 1.0
    assert vec2.ioc_hit_count == 1.0
    assert vec2.cmd_shannon_entropy > shannon_entropy("ls -la")
