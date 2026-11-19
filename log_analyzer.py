#!/usr/bin/env python3
"""
Log Analysis and Attack Timeline
Beginner-friendly CSV-based security log analyzer.
Uses only the Python standard library.
"""
from __future__ import annotations

import argparse
import csv
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Any

TIME_FORMATS = (
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%dT%H:%M:%SZ",
)

REQUIRED_COLUMNS = {"timestamp", "source_ip", "username", "event_type", "status"}

def parse_timestamp(value: str) -> datetime:
    value = (value or "").strip()
    for fmt in TIME_FORMATS:
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            pass
    raise ValueError(f"Unsupported timestamp: {value!r}")

def load_logs(path: Path) -> List[Dict[str, Any]]:
    """Load and validate a CSV file. Invalid rows are skipped with a warning."""
    if not path.exists():
        raise FileNotFoundError(f"Log file not found: {path}")
    events = []
    with path.open("r", newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        columns = set(reader.fieldnames or [])
        missing = REQUIRED_COLUMNS - columns
        if missing:
            raise ValueError("CSV is missing required columns: " + ", ".join(sorted(missing)))
        for line_number, row in enumerate(reader, start=2):
            try:
                event = {k: (v or "").strip() for k, v in row.items()}
                event["parsed_time"] = parse_timestamp(event["timestamp"])
                event["bytes_out"] = int(event.get("bytes_out") or 0)
                event["line_number"] = line_number
                events.append(event)
            except (ValueError, TypeError) as exc:
                print(f"[!] Skipping CSV line {line_number}: {exc}")
    return sorted(events, key=lambda item: item["parsed_time"])

def add_finding(findings: List[Dict[str, Any]], event: Dict[str, Any],
                severity: str, rule: str, details: str) -> None:
    findings.append({
        "timestamp": event["parsed_time"].strftime("%Y-%m-%d %H:%M:%S"),
        "severity": severity,
        "rule": rule,
        "source_ip": event.get("source_ip", ""),
        "username": event.get("username", ""),
        "event_type": event.get("event_type", ""),
        "details": details,
        "source_line": event.get("line_number", ""),
    })

def detect_threats(events: List[Dict[str, Any]], threshold: int = 5,
                   window_minutes: int = 10, outbound_threshold: int = 1_000_000
                   ) -> List[Dict[str, Any]]:
    """Apply transparent, configurable beginner-level detection rules."""
    findings: List[Dict[str, Any]] = []
    failures_by_ip = defaultdict(list)

    for event in events:
        event_type = event["event_type"].lower()
        status = event["status"].lower()

        if status in {"failed", "failure", "denied"} or event_type in {
            "login_failed", "failed_login", "authentication_failure"
        }:
            failures_by_ip[event["source_ip"]].append(event)

        if event_type in {"privilege_escalation", "privilege_change", "admin_granted"}:
            add_finding(findings, event, "HIGH", "Privilege escalation",
                        "A privilege-related event was recorded; verify whether it was authorized.")

        if event_type in {"file_access", "sensitive_file_access"} and status in {"success", "allowed"}:
            add_finding(findings, event, "MEDIUM", "Sensitive file access",
                        "A successful file-access event occurred; confirm the user had a business need.")

        if event["bytes_out"] >= outbound_threshold:
            add_finding(findings, event, "HIGH", "Large outbound transfer",
                        f"Outbound transfer of {event['bytes_out']:,} bytes exceeded the configured threshold.")

        if event_type in {"malware_detected", "malware_alert"}:
            add_finding(findings, event, "CRITICAL", "Malware alert",
                        "A malware-related event was logged; investigate the host and alert source.")

    # Brute-force heuristic: threshold failures from one IP inside any rolling window.
    window = timedelta(minutes=window_minutes)
    for ip, failures in failures_by_ip.items():
        failures.sort(key=lambda e: e["parsed_time"])
        left = 0
        for right, current in enumerate(failures):
            while failures[left]["parsed_time"] < current["parsed_time"] - window:
                left += 1
            count = right - left + 1
            if count >= threshold:
                add_finding(findings, current, "HIGH", "Possible brute-force activity",
                            f"{count} failed authentication attempts from {ip} within {window_minutes} minutes.")
                break

    # A successful login shortly after repeated failures from the same IP.
    for ip, failures in failures_by_ip.items():
        for event in events:
            if event["source_ip"] != ip:
                continue
            if event["status"].lower() not in {"success", "allowed"} and event["event_type"].lower() not in {
                "login_success", "successful_login"
            }:
                continue
            recent = [f for f in failures if timedelta(0) <= event["parsed_time"] - f["parsed_time"] <= window]
            if len(recent) >= threshold:
                add_finding(findings, event, "HIGH", "Successful login after repeated failures",
                            f"Successful activity from {ip} followed {len(recent)} failed attempts within {window_minutes} minutes.")
                break

    return sorted(findings, key=lambda f: (f["timestamp"], f["severity"]))

def write_csv(path: Path, rows: List[Dict[str, Any]], fields: List[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

def build_timeline(events: List[Dict[str, Any]], findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Merge raw events and detection findings into one chronological view."""
    timeline = []
    for e in events:
        timeline.append({
            "timestamp": e["parsed_time"].strftime("%Y-%m-%d %H:%M:%S"),
            "record_type": "LOG_EVENT",
            "severity": "INFO",
            "source_ip": e["source_ip"],
            "username": e["username"],
            "event": e["event_type"],
            "details": f"status={e['status']}; bytes_out={e['bytes_out']}; host={e.get('hostname', '')}",
        })
    for f in findings:
        timeline.append({
            "timestamp": f["timestamp"],
            "record_type": "DETECTION",
            "severity": f["severity"],
            "source_ip": f["source_ip"],
            "username": f["username"],
            "event": f["rule"],
            "details": f["details"],
        })
    return sorted(timeline, key=lambda x: (x["timestamp"], x["record_type"]))

def write_report(path: Path, events: List[Dict[str, Any]], findings: List[Dict[str, Any]]) -> None:
    counts = defaultdict(int)
    for finding in findings:
        counts[finding["severity"]] += 1
    lines = [
        "LOG ANALYSIS AND ATTACK TIMELINE - INVESTIGATION REPORT",
        "=" * 58,
        f"Events analyzed: {len(events)}",
        f"Potential findings: {len(findings)}",
        "",
        "FINDINGS BY SEVERITY",
        "-" * 20,
    ]
    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        lines.append(f"{severity}: {counts[severity]}")
    lines += ["", "DETECTION DETAILS", "-" * 20]
    if not findings:
        lines.append("No configured detection rules were triggered.")
    for i, f in enumerate(findings, 1):
        lines += [
            f"{i}. [{f['severity']}] {f['rule']}",
            f"   Time: {f['timestamp']} | IP: {f['source_ip']} | User: {f['username']}",
            f"   Details: {f['details']}",
            "",
        ]
    lines += [
        "ANALYST NOTES",
        "-" * 20,
        "These are rule-based leads, not confirmed incidents.",
        "Validate timestamps, source IP ownership, account legitimacy, and host context.",
        "Preserve original logs and escalate critical/high findings according to your process.",
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8")

def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze CSV security logs and build an attack timeline.")
    parser.add_argument("--input", default="logs/sample_logs.csv", help="Input CSV log path")
    parser.add_argument("--output-dir", default="output", help="Directory for generated reports")
    parser.add_argument("--threshold", type=int, default=5, help="Failed logins needed for brute-force alert")
    parser.add_argument("--window", type=int, default=10, help="Detection window in minutes")
    parser.add_argument("--outbound-threshold", type=int, default=1_000_000,
                        help="Flag bytes_out at or above this value")
    args = parser.parse_args()

    events = load_logs(Path(args.input))
    findings = detect_threats(events, args.threshold, args.window, args.outbound_threshold)
    timeline = build_timeline(events, findings)
    out = Path(args.output_dir)
    write_csv(out / "attack_timeline.csv", timeline,
              ["timestamp", "record_type", "severity", "source_ip", "username", "event", "details"])
    write_csv(out / "suspicious_events.csv", findings,
              ["timestamp", "severity", "rule", "source_ip", "username", "event_type", "details", "source_line"])
    write_report(out / "incident_report.txt", events, findings)

    print(f"[+] Analyzed {len(events)} log events.")
    print(f"[+] Generated {len(findings)} potential findings.")
    print(f"[+] Reports saved in: {out.resolve()}")

if __name__ == "__main__":
    main()
