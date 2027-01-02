"""Tests for Windows Process Lineage & Command-Line EDR Sensor."""

import json

from services.common.event import Severity
from services.ingestion.windows_edr import (
    build_process_events,
    parse_cim_processes_json,
)


def test_edr_detects_encoded_powershell_spawned_by_browser_with_external_socket() -> None:
    """Browser spawning encoded PowerShell with an external socket must be flagged HIGH."""
    sample = json.dumps(
        [
            {
                "ProcessId": 1000,
                "ParentProcessId": 4,
                "Name": "msedge.exe",
                "ExecutablePath": r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                "CommandLine": "msedge.exe",
            },
            {
                "ProcessId": 4120,
                "ParentProcessId": 1000,
                "Name": "powershell.exe",
                "ExecutablePath": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "CommandLine": "powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIAApAA==",
            },
        ]
    )

    records = parse_cim_processes_json(sample)
    events = build_process_events(records, "DESKTOP-TEST", external_pids={4120})

    top = events[0]
    assert top.actor is not None
    assert top.actor.process_name == "powershell.exe"
    assert top.severity == Severity.HIGH
    assert top.attributes["parent_name"] == "msedge.exe"
    assert "T1059.001" in top.attributes["mitre_techniques"]
    assert "T1059" in top.attributes["mitre_techniques"]
    assert "T1071" in top.attributes["mitre_techniques"]


def test_edr_flags_staging_path_and_keeps_normal_system_processes_info() -> None:
    """Temp-folder binaries trigger T1036 MEDIUM; normal system binaries stay INFO."""
    sample = json.dumps(
        [
            {
                "ProcessId": 500,
                "ParentProcessId": 4,
                "Name": "svchost.exe",
                "ExecutablePath": r"C:\Windows\System32\svchost.exe",
                "CommandLine": r"C:\Windows\System32\svchost.exe -k netsvcs",
            },
            {
                "ProcessId": 7777,
                "ParentProcessId": 500,
                "Name": "updater.exe",
                "ExecutablePath": r"C:\Users\Public\updater.exe",
                "CommandLine": r"C:\Users\Public\updater.exe",
            },
        ]
    )

    records = parse_cim_processes_json(sample)
    events = build_process_events(records, "DESKTOP-TEST")

    assert events[0].actor is not None
    assert events[0].actor.process_name == "updater.exe"
    assert events[0].severity == Severity.MEDIUM
    assert "T1036" in events[0].attributes["mitre_techniques"]

    assert events[1].actor is not None
    assert events[1].actor.process_name == "svchost.exe"
    assert events[1].severity == Severity.INFORMATIONAL
