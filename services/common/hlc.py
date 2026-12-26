"""Hybrid Logical Clock (HLC) implementation for causal ordering across distributed hosts."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass

DEFAULT_MAX_DRIFT_NS = 60_000_000_000  # 60 seconds


class HlcDriftError(ValueError):
    """Raised when a remote HLC timestamp exceeds the allowed physical clock drift."""


@dataclass(frozen=True, slots=True)
class HlcTimestamp:
    """Immutable Hybrid Logical Clock timestamp matching sentinel_event.proto."""

    physical_time_ns: int
    logical_counter: int
    boot_id: str
    host_uuid: str

    def causal_tuple(self) -> tuple[int, int]:
        """Return the (physical_time_ns, logical_counter) pair used for causal ordering."""
        return (self.physical_time_ns, self.logical_counter)

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, HlcTimestamp):
            return NotImplemented
        return self.causal_tuple() < other.causal_tuple()


class HlcClock:
    """Thread-unsafe per-node Hybrid Logical Clock (Kulkarni et al., 2014)."""

    def __init__(
        self,
        host_uuid: str,
        boot_id: str,
        *,
        clock_fn: Callable[[], int] = time.time_ns,
        max_drift_ns: int = DEFAULT_MAX_DRIFT_NS,
    ) -> None:
        if not host_uuid or not boot_id:
            raise ValueError("host_uuid and boot_id must be non-empty")
        if max_drift_ns < 0:
            raise ValueError("max_drift_ns must be non-negative")
        self.host_uuid = host_uuid
        self.boot_id = boot_id
        self._clock_fn = clock_fn
        self._max_drift_ns = max_drift_ns
        self._pt = 0
        self._lc = 0

    def now(self) -> HlcTimestamp:
        """Advance and return an HLC timestamp for a local event."""
        pt_wall = self._clock_fn()
        if pt_wall > self._pt:
            self._pt = pt_wall
            self._lc = 0
        else:
            self._lc += 1
        return HlcTimestamp(self._pt, self._lc, self.boot_id, self.host_uuid)

    def receive(self, remote: HlcTimestamp) -> HlcTimestamp:
        """Merge a remote HLC timestamp on message receipt, preserving happens-before."""
        pt_wall = self._clock_fn()
        if remote.physical_time_ns - pt_wall > self._max_drift_ns:
            raise HlcDriftError(
                f"Remote HLC physical_time_ns exceeds max_drift_ns ({self._max_drift_ns} ns)"
            )

        pt_prev = self._pt
        pt_next = max(pt_prev, remote.physical_time_ns, pt_wall)

        if pt_next == pt_prev == remote.physical_time_ns:
            lc_next = max(self._lc, remote.logical_counter) + 1
        elif pt_next == pt_prev:
            lc_next = self._lc + 1
        elif pt_next == remote.physical_time_ns:
            lc_next = remote.logical_counter + 1
        else:
            lc_next = 0

        self._pt = pt_next
        self._lc = lc_next
        return HlcTimestamp(self._pt, self._lc, self.boot_id, self.host_uuid)
