"""Tests for the SENTINEL live Windows telemetry HTTP server."""

import json
import threading
import urllib.request

from services.api.demo_server import (
    create_server,
    parse_netstat_output,
    parse_tasklist_csv,
)


def test_parse_netstat_and_tasklist_into_ocsf_events() -> None:
    """Live netstat + tasklist output converts into validated OCSF/HLC events."""
    csv_sample = '"chrome.exe","4120","Console","1","120,000 K"\n"python.exe","9900","Console","1","45,000 K"\n'
    netstat_sample = (
        "  TCP    10.0.0.5:51234      142.250.190.46:443     ESTABLISHED     4120\n"
        "  TCP    10.0.0.5:51299      198.51.100.42:4444     ESTABLISHED     9900\n"
    )

    pid_map = parse_tasklist_csv(csv_sample)
    events = parse_netstat_output(netstat_sample, pid_map, "laptop-karthik")

    assert len(events) == 2
    assert events[0].actor is not None
    assert events[0].actor.process_name == "python.exe"
    assert events[0].severity == 3  # MEDIUM (external non-standard port, sorted first)
    assert events[1].actor is not None
    assert events[1].actor.process_name == "chrome.exe"
    assert events[1].severity == 1  # INFORMATIONAL (HTTPS 443)
    assert events[1].hlc < events[0].hlc


def test_demo_http_server_health_and_live_telemetry_endpoints() -> None:
    """HTTP server responds cleanly on /api/health and /api/live-telemetry."""
    server = create_server(host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health") as resp:
            assert resp.status == 200
            health = json.loads(resp.read().decode("utf-8"))
            assert health["status"] == "ok"

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/live-telemetry") as resp:
            assert resp.status == 200
            live = json.loads(resp.read().decode("utf-8"))
            assert "host" in live
            assert isinstance(live["events"], list)
            assert isinstance(live["process_events"], list)
            assert "processes_scanned" in live
            assert "analytics" in live
            assert "conformal_p_value" in live["analytics"]
            assert "anomaly_score" in live["analytics"]
    finally:
        server.shutdown()
        server.server_close()
