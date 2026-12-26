"""Unit tests for canonical OCSF v1.3+ SentinelEvent validation and serialization."""

import pytest

from services.common.event import (
    Actor,
    EventValidationError,
    NetworkEndpoint,
    OcsfClass,
    SentinelEvent,
    Severity,
)
from services.common.hlc import HlcClock


def _sample_hlc() -> object:
    return HlcClock("host-1", "boot-1", clock_fn=lambda: 1_000_000).now()


def test_valid_sentinel_event_creation_and_serialization() -> None:
    """Valid OCSF/HLC event serializes cleanly with integer enum codes."""
    hlc = _sample_hlc()
    event = SentinelEvent(
        event_id="evt-001",
        ocsf_class=OcsfClass.NETWORK_ACTIVITY,
        severity=Severity.MEDIUM,
        hlc=hlc,
        monotonic_raw_ns=42_000,
        actor=Actor(user_name="svc_app", pid=1234, process_name="curl"),
        src_endpoint=NetworkEndpoint(ip="10.0.0.5", port=51234),
        dst_endpoint=NetworkEndpoint(ip="198.51.100.10", port=443, ja4_fingerprint="t13d1516h2_8daaf6152771_e5627efa2ab1"),
        sha256_payload_hash="a" * 64,
        attributes={"sensor": "zeek-ja4"},
    )

    payload = event.to_dict()
    assert payload["event_id"] == "evt-001"
    assert payload["ocsf_class"] == 4001
    assert payload["severity"] == 3
    assert payload["hlc"]["host_uuid"] == "host-1"
    assert payload["dst_endpoint"]["port"] == 443


def test_rejects_unspecified_ocsf_class_or_empty_event_id() -> None:
    """Events missing an ID or OCSF class must fail validation."""
    hlc = _sample_hlc()

    with pytest.raises(EventValidationError):
        SentinelEvent(
            event_id="   ",
            ocsf_class=OcsfClass.PROCESS_ACTIVITY,
            severity=Severity.LOW,
            hlc=hlc,
        )

    with pytest.raises(EventValidationError):
        SentinelEvent(
            event_id="evt-002",
            ocsf_class=OcsfClass.UNSPECIFIED,
            severity=Severity.LOW,
            hlc=hlc,
        )


def test_rejects_invalid_port_pid_and_sha256() -> None:
    """Invalid port, negative PID, or malformed SHA-256 hash must raise EventValidationError."""
    hlc = _sample_hlc()

    with pytest.raises(EventValidationError):
        NetworkEndpoint(ip="10.0.0.1", port=70000)

    with pytest.raises(EventValidationError):
        Actor(pid=-1)

    with pytest.raises(EventValidationError):
        SentinelEvent(
            event_id="evt-003",
            ocsf_class=OcsfClass.FILE_ACTIVITY,
            severity=Severity.HIGH,
            hlc=hlc,
            sha256_payload_hash="not-a-valid-sha256",
        )
