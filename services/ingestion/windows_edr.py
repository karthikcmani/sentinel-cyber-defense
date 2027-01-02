"""Windows Process Lineage & Command-Line EDR Sensor with MITRE ATT&CK heuristics."""

from __future__ import annotations

import json
import re
import subprocess
from dataclasses import dataclass
from typing import Any

from services.common.event import Actor, OcsfClass, SentinelEvent, Severity
from services.common.hlc import HlcClock

_SUSPICIOUS_CMD_PATTERNS: tuple[tuple[re.Pattern[str], str, str, Severity], ...] = (
    (
        re.compile(r"(?i)(?:-enc(?:odedcommand)?\s+[a-z0-9+/=]{16,}|frombase64string|iex\s*\(|invoke-expression)"),
        "T1059.001",
        "Obfuscated or encoded PowerShell execution",
        Severity.HIGH,
    ),
    (
        re.compile(r"(?i)\b(?:certutil|bitsadmin)\b.*(?:-urlcache|-transfer|http)"),
        "T1105",
        "LOLBin remote payload download",
        Severity.HIGH,
    ),
    (
        re.compile(r"(?i)\b(?:mshta|regsvr32|rundll32)\b.*(?:http|javascript:|vbscript:|scrobj)"),
        "T1218",
        "Signed binary proxy execution",
        Severity.HIGH,
    ),
)

_RISKY_PARENTS = frozenset(
    {
        "winword.exe",
        "excel.exe",
        "powerpnt.exe",
        "outlook.exe",
        "msedge.exe",
        "chrome.exe",
        "firefox.exe",
    }
)
_SHELL_CHILDREN = frozenset({"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe"})
_STAGING_PATH_RE = re.compile(r"(?i)\\(?:users\\public|windows\\temp|appdata\\local\\temp)\\")


@dataclass(frozen=True, slots=True)
class ProcessRecord:
    """Normalized live Windows process snapshot record."""

    pid: int
    ppid: int
    name: str
    executable_path: str
    command_line: str


def parse_cim_processes_json(raw_json: str) -> list[ProcessRecord]:
    """Parse `Get-CimInstance Win32_Process | ConvertTo-Json` output into ProcessRecords."""
    stripped = raw_json.strip()
    if not stripped:
        return []
    parsed: Any = json.loads(stripped)
    items = parsed if isinstance(parsed, list) else [parsed]

    records: list[ProcessRecord] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        pid = int(item.get("ProcessId") or 0)
        ppid = int(item.get("ParentProcessId") or 0)
        name = str(item.get("Name") or f"pid-{pid}").strip()
        exe_path = str(item.get("ExecutablePath") or "").strip()
        cmd_line = str(item.get("CommandLine") or "").strip()
        if pid > 0:
            records.append(
                ProcessRecord(
                    pid=pid,
                    ppid=ppid,
                    name=name,
                    executable_path=exe_path,
                    command_line=cmd_line,
                )
            )
    return records


def evaluate_process_edr(
    proc: ProcessRecord,
    parent_name: str,
    *,
    has_external_socket: bool = False,
) -> tuple[Severity, list[str], list[str]]:
    """Evaluate a process for MITRE ATT&CK behavioral indicators."""
    severity = Severity.INFORMATIONAL
    techniques: list[str] = []
    reasons: list[str] = []

    for pattern, mitre_id, desc, rule_sev in _SUSPICIOUS_CMD_PATTERNS:
        if pattern.search(proc.command_line):
            techniques.append(mitre_id)
            reasons.append(desc)
            severity = max(severity, rule_sev)

    if parent_name.lower() in _RISKY_PARENTS and proc.name.lower() in _SHELL_CHILDREN:
        techniques.append("T1059")
        reasons.append(f"Suspicious parent-child spawn ({parent_name} -> {proc.name})")
        severity = max(severity, Severity.HIGH)

    if proc.executable_path and _STAGING_PATH_RE.search(proc.executable_path):
        techniques.append("T1036")
        reasons.append("Process executing from temp/public staging path")
        severity = max(severity, Severity.MEDIUM)

    if has_external_socket and proc.name.lower() in _SHELL_CHILDREN:
        techniques.append("T1071")
        reasons.append("Command shell holding active external network socket")
        severity = max(severity, Severity.HIGH)

    return severity, techniques, reasons


def build_process_events(
    processes: list[ProcessRecord],
    host_name: str,
    *,
    external_pids: set[int] | None = None,
    limit: int = 30,
) -> list[SentinelEvent]:
    """Convert live ProcessRecords into OCSF PROCESS_ACTIVITY SentinelEvents with lineage."""
    clock = HlcClock(host_name, "live-windows-edr")
    by_pid = {p.pid: p for p in processes}
    ext_pids = external_pids or set()
    events: list[SentinelEvent] = []

    for proc in processes:
        parent = by_pid.get(proc.ppid)
        parent_name = parent.name if parent else f"pid-{proc.ppid}"
        sev, techniques, reasons = evaluate_process_edr(
            proc,
            parent_name,
            has_external_socket=proc.pid in ext_pids,
        )
        attrs: dict[str, str] = {
            "parent_pid": str(proc.ppid),
            "parent_name": parent_name,
            "has_external_socket": str(proc.pid in ext_pids).lower(),
        }
        if techniques:
            attrs["mitre_techniques"] = ",".join(dict.fromkeys(techniques))
        if reasons:
            attrs["edr_reasons"] = "; ".join(reasons)

        events.append(
            SentinelEvent(
                event_id=f"proc-{proc.pid}",
                ocsf_class=OcsfClass.PROCESS_ACTIVITY,
                severity=sev,
                hlc=clock.now(),
                actor=Actor(
                    pid=proc.pid,
                    process_name=proc.name,
                    command_line=proc.command_line or proc.executable_path,
                ),
                file_path=proc.executable_path,
                attributes=attrs,
            )
        )

    # Prioritize suspicious findings and processes with external sockets or command lines
    events.sort(
        key=lambda e: (
            int(e.severity),
            1 if e.attributes.get("has_external_socket") == "true" else 0,
            1 if (e.actor and e.actor.command_line) else 0,
        ),
        reverse=True,
    )
    return events[:limit]


def collect_live_windows_processes() -> list[ProcessRecord]:
    """Query live Windows processes with parent PID and full command lines via CIM."""
    cmd = (
        "Get-CimInstance Win32_Process | "
        "Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine | "
        "ConvertTo-Json -Compress"
    )
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-Command", cmd],
        capture_output=True,
        text=True,
        timeout=8,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return []
    return parse_cim_processes_json(proc.stdout)
