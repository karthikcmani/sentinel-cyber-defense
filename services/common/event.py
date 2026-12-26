"""Canonical Python OCSF v1.3+ event model and validator matching sentinel_event.proto."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Any

from services.common.hlc import HlcTimestamp

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class EventValidationError(ValueError):
    """Raised when a telemetry event violates the canonical OCSF/HLC contract."""


class OcsfClass(IntEnum):
    """Canonical OCSF v1.3+ event class UIDs."""

    UNSPECIFIED = 0
    FILE_ACTIVITY = 1001
    PROCESS_ACTIVITY = 1007
    DETECTION_FINDING = 2004
    AUTHENTICATION = 3002
    NETWORK_ACTIVITY = 4001


class Severity(IntEnum):
    """Normalized OCSF severity levels."""

    UNSPECIFIED = 0
    INFORMATIONAL = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5


@dataclass(frozen=True, slots=True)
class Actor:
    """Process and user principal identity for W3C-PROV entity resolution."""

    user_name: str = ""
    principal_id: str = ""
    process_guid: str = ""
    pid: int = 0
    process_name: str = ""
    command_line: str = ""

    def __post_init__(self) -> None:
        if self.pid < 0:
            raise EventValidationError("actor.pid must be non-negative")


@dataclass(frozen=True, slots=True)
class NetworkEndpoint:
    """Network socket endpoint with optional JA4/JA4+ fingerprint."""

    ip: str = ""
    port: int = 0
    ja4_fingerprint: str = ""

    def __post_init__(self) -> None:
        if not (0 <= self.port <= 65535):
            raise EventValidationError("network_endpoint.port must be between 0 and 65535")


@dataclass(frozen=True, slots=True)
class SentinelEvent:
    """Validated canonical telemetry event ingested across Tier 1 -> Tier 4."""

    event_id: str
    ocsf_class: OcsfClass
    severity: Severity
    hlc: HlcTimestamp
    monotonic_raw_ns: int = 0
    actor: Actor | None = None
    src_endpoint: NetworkEndpoint | None = None
    dst_endpoint: NetworkEndpoint | None = None
    file_path: str = ""
    sha256_payload_hash: str = ""
    attributes: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.event_id.strip():
            raise EventValidationError("event_id must be non-empty")
        if self.ocsf_class == OcsfClass.UNSPECIFIED:
            raise EventValidationError("ocsf_class must not be UNSPECIFIED")
        if self.monotonic_raw_ns < 0:
            raise EventValidationError("monotonic_raw_ns must be non-negative")
        if self.sha256_payload_hash and not _SHA256_RE.match(self.sha256_payload_hash):
            raise EventValidationError("sha256_payload_hash must be a 64-character hex digest")

    def to_dict(self) -> dict[str, Any]:
        """Serialize the event into a JSON-compatible dictionary."""
        data = asdict(self)
        data["ocsf_class"] = int(self.ocsf_class)
        data["severity"] = int(self.severity)
        return data
