from __future__ import annotations
from dataclasses import dataclass
from typing import Dict, List, Tuple
import re


@dataclass
class ThreatFinding:
    name: str
    details: str
    severity: str  # Low / Medium / High


FAILED_LOGIN_PATTERN = re.compile(r"FAILED LOGIN.*?(?P<ip>\b\d{1,3}(?:\.\d{1,3}){3}\b)")


def detect_failed_logins(log_path: str, threshold: int = 5) -> Tuple[Dict[str, int], List[ThreatFinding]]:
    """
    Detect repeated failed login attempts from a simple log file.
    Expected line example:
        FAILED LOGIN user1 192.168.1.10
    """
    ip_counts: Dict[str, int] = {}
    findings: List[ThreatFinding] = []

    try:
        with open(log_path, "r", encoding="utf-8") as f:
            for line in f:
                match = FAILED_LOGIN_PATTERN.search(line)
                if match:
                    ip = match.group("ip")
                    ip_counts[ip] = ip_counts.get(ip, 0) + 1
    except FileNotFoundError:
        findings.append(
            ThreatFinding(
                name="Log file missing",
                details=f"Could not find log file at: {log_path}. Threat detection skipped.",
                severity="Low",
            )
        )
        return {}, findings

    suspicious = {ip: c for ip, c in ip_counts.items() if c >= threshold}
    for ip, count in suspicious.items():
        sev = "High" if count >= threshold * 2 else "Medium"
        findings.append(
            ThreatFinding(
                name="Repeated failed login attempts",
                details=f"IP {ip} has {count} failed login attempts (threshold={threshold}).",
                severity=sev,
            )
        )

    return suspicious, findings