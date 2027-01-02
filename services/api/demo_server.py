"""Local HTTP API server exposing real Windows host telemetry in OCSF v1.3+ / HLC format."""

from __future__ import annotations

import csv
import io
import json
import socket
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from services.analytics.conformal import InductiveConformalCalibrator
from services.analytics.detector import BehavioralAnomalyDetector
from services.analytics.features import BehavioralFeatureVector, SlidingWindowFeatureExtractor
from services.common.event import (
    Actor,
    NetworkEndpoint,
    OcsfClass,
    SentinelEvent,
    Severity,
)
from services.common.hlc import HlcClock
from services.ingestion.pipeline import IngestionPipeline
from services.ingestion.windows_edr import build_process_events, collect_live_windows_processes

_COMMON_SAFE_PORTS = {53, 80, 443, 5173, 8000}


def _build_live_detector() -> tuple[BehavioralAnomalyDetector, InductiveConformalCalibrator]:
    """Fit a baseline detector and conformal calibrator over normal host windows."""
    benign_baseline = [
        BehavioralFeatureVector(
            event_count=float(15 + (i * 2) % 50),
            unique_dst_ip_count=float(4 + (i % 20)),
            unique_dst_port_count=float(2 + (i % 14)),
            non_standard_port_ratio=0.0,
            mean_severity=1.0,
            max_severity=1.0,
            doh_hit_count=0.0,
            ioc_hit_count=0.0,
            beacon_hit_count=0.0,
            cmd_shannon_entropy=0.0,
        )
        for i in range(25)
    ]
    detector = BehavioralAnomalyDetector()
    detector.fit(benign_baseline)
    calibrator = InductiveConformalCalibrator([detector.score(v).score for v in benign_baseline])
    return detector, calibrator


_LIVE_DETECTOR, _LIVE_CALIBRATOR = _build_live_detector()


def _split_host_port(endpoint: str) -> tuple[str, int]:
    """Split IPv4 or bracketed IPv6 endpoint string into (ip, port)."""
    if endpoint.startswith("[") and "]:" in endpoint:
        host, port_str = endpoint.rsplit("]:", 1)
        return host[1:], int(port_str)
    if ":" in endpoint:
        host, port_str = endpoint.rsplit(":", 1)
        if port_str.isdigit():
            return host, int(port_str)
    return endpoint, 0


def parse_tasklist_csv(raw_csv: str) -> dict[int, str]:
    """Parse `tasklist /FO CSV /NH` output into a {pid: process_name} map."""
    pid_map: dict[int, str] = {}
    reader = csv.reader(io.StringIO(raw_csv))
    for row in reader:
        if len(row) >= 2 and row[1].strip().isdigit():
            pid_map[int(row[1].strip())] = row[0].strip()
    return pid_map


def parse_netstat_output(
    raw_netstat: str,
    pid_map: dict[int, str],
    host_name: str,
    *,
    limit: int = 50,
) -> list[SentinelEvent]:
    """Convert raw `netstat -ano` lines into validated OCSF/HLC SentinelEvents."""
    clock = HlcClock(host_name, "live-windows-host")
    established: list[SentinelEvent] = []
    other: list[SentinelEvent] = []

    for idx, line in enumerate(raw_netstat.splitlines()):
        parts = line.split()
        if len(parts) < 4 or parts[0] not in {"TCP", "UDP"}:
            continue

        proto = parts[0]
        local_ip, local_port = _split_host_port(parts[1])
        remote_raw = parts[2]
        state = parts[3] if proto == "TCP" and len(parts) >= 5 else "STATELESS"
        pid_token = parts[-1]
        if not pid_token.isdigit():
            continue

        pid = int(pid_token)
        remote_ip, remote_port = _split_host_port(remote_raw)
        is_external = remote_ip not in {"0.0.0.0", "127.0.0.1", "::", "::1", "*"}

        if is_external and remote_port not in _COMMON_SAFE_PORTS and state == "ESTABLISHED":
            severity = Severity.MEDIUM
        else:
            severity = Severity.INFORMATIONAL

        event = SentinelEvent(
            event_id=f"live-{idx}",
            ocsf_class=OcsfClass.NETWORK_ACTIVITY,
            severity=severity,
            hlc=clock.now(),
            actor=Actor(pid=pid, process_name=pid_map.get(pid, f"pid-{pid}")),
            src_endpoint=NetworkEndpoint(ip=local_ip, port=local_port),
            dst_endpoint=NetworkEndpoint(ip=remote_ip, port=remote_port),
            attributes={"protocol": proto, "state": state},
        )
        if state == "ESTABLISHED":
            established.append(event)
        else:
            other.append(event)

    established.sort(key=lambda e: int(e.severity), reverse=True)
    return (established + other)[:limit]


def collect_live_windows_telemetry(limit: int = 50) -> dict[str, Any]:
    """Capture live active connections and process names from the local Windows host."""
    host_name = socket.gethostname() or "local-host"
    netstat_proc = subprocess.run(
        ["netstat", "-ano"],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    tasklist_proc = subprocess.run(
        ["tasklist", "/FO", "CSV", "/NH"],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    pid_map = parse_tasklist_csv(tasklist_proc.stdout)
    raw_net_events = parse_netstat_output(netstat_proc.stdout, pid_map, host_name, limit=limit)

    external_pids = {
        ev.actor.pid
        for ev in raw_net_events
        if ev.actor is not None
        and ev.dst_endpoint is not None
        and ev.dst_endpoint.ip not in {"0.0.0.0", "127.0.0.1", "::", "::1", "*"}
        and ev.attributes.get("state") == "ESTABLISHED"
    }
    raw_processes = collect_live_windows_processes()
    proc_events = build_process_events(
        raw_processes,
        host_name,
        external_pids=external_pids,
        limit=30,
    )

    pipeline = IngestionPipeline()
    for ev in raw_net_events:
        pipeline.submit(ev)
    events = pipeline.flush()

    extractor = SlidingWindowFeatureExtractor()
    latest_vec: BehavioralFeatureVector | None = None
    for ev in events + proc_events:
        latest_vec = extractor.update(ev)

    if latest_vec is not None:
        assessment = _LIVE_DETECTOR.score(latest_vec)
        decision = _LIVE_CALIBRATOR.evaluate(assessment.score, alpha=0.05)
        analytics = {
            "anomaly_score": round(assessment.score, 4),
            "conformal_p_value": round(decision.p_value, 4),
            "is_anomalous": decision.is_anomaly,
            "top_contributors": [
                {"feature": name, "z_score": val} for name, val in assessment.top_contributors
            ],
        }
    else:
        analytics = {
            "anomaly_score": 0.0,
            "conformal_p_value": 1.0,
            "is_anomalous": False,
            "top_contributors": [],
        }

    flagged = [e for e in events + proc_events if e.severity >= Severity.MEDIUM]

    return {
        "host": host_name,
        "total_captured": len(events),
        "processes_scanned": len(raw_processes),
        "flagged_count": len(flagged),
        "analytics": analytics,
        "events": [e.to_dict() for e in events],
        "process_events": [e.to_dict() for e in proc_events],
    }


class DemoApiHandler(BaseHTTPRequestHandler):
    """HTTP request handler exposing /api/health and /api/live-telemetry with CORS."""

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self) -> None:
        """Handle browser CORS preflight requests."""
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self) -> None:
        """Handle health check and live host telemetry requests."""
        if self.path == "/api/health":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "service": "sentinel-live-api",
                    "host": socket.gethostname() or "local-host",
                },
            )
            return
        if self.path == "/api/live-telemetry":
            self._send_json(200, collect_live_windows_telemetry())
            return
        self._send_json(404, {"error": "not_found"})

    def log_message(self, format: str, *args: object) -> None:
        """Silence default stderr access logs during tests."""


def create_server(host: str = "127.0.0.1", port: int = 8000) -> ThreadingHTTPServer:
    """Create a configured ThreadingHTTPServer instance."""
    return ThreadingHTTPServer((host, port), DemoApiHandler)


if __name__ == "__main__":
    server = create_server()
    print("SENTINEL Live Telemetry API listening on http://127.0.0.1:8000")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()
