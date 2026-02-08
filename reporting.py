from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import List

from scanner import PortScanResult
from detection import ThreatFinding


@dataclass
class Report:
    title: str
    created_at: str
    lines: List[str]

    def to_text(self) -> str:
        return "\n".join(self.lines) + "\n"


def _risk_explanation_for_port(port: int) -> str:
    """
    Educational explanations: simple and readable.
    """
    common = {
        21: "FTP can expose credentials if misconfigured and is often targeted.",
        22: "SSH is safe when configured well, but weak passwords allow brute-force attacks.",
        23: "Telnet is insecure because it sends data in plain text.",
        80: "HTTP services can be vulnerable if not patched or configured securely.",
        443: "HTTPS is common, but the service behind it can still have vulnerabilities.",
        445: "SMB is frequently targeted; exposure increases risk of exploitation.",
        3389: "RDP exposure can enable brute-force or credential attacks.",
    }
    return common.get(port, "Open ports can increase attack surface if services are misconfigured or outdated.")


def build_report(
    scan: PortScanResult,
    threat_findings: List[ThreatFinding],
    suspicious_ips: dict,
) -> Report:
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines: List[str] = []

    lines.append("========== CYBERSECURITY MVP REPORT ==========")
    lines.append(f"Created: {ts}")
    lines.append("")
    lines.append("1) Vulnerability Scanning (Open Port Scan)")
    lines.append(f"Target: {scan.target}")
    lines.append(f"Ports scanned: {', '.join(map(str, scan.ports_scanned))}")

    if scan.open_ports:
        lines.append("Open ports detected:")
        for p in scan.open_ports:
            lines.append(f" - Port {p} OPEN → { _risk_explanation_for_port(p) }")
    else:
        lines.append("No open ports detected in the scanned list.")

    lines.append("")
    lines.append("2) Threat Detection (Rule-based Log Analysis)")

    if threat_findings:
        for f in threat_findings:
            lines.append(f" - [{f.severity}] {f.name}: {f.details}")
    else:
        lines.append("No suspicious activity detected based on current rules.")

    if suspicious_ips:
        lines.append("")
        lines.append("Suspicious IP summary:")
        for ip, count in suspicious_ips.items():
            lines.append(f" - {ip}: {count} failed attempts")

    lines.append("")
    lines.append("3) Notes (Educational)")
    lines.append("This MVP demonstrates basic security concepts. It is not a full enterprise security product.")
    lines.append("================================================")

    return Report(
        title="Cybersecurity MVP Report",
        created_at=ts,
        lines=lines,
    )


def save_report(report: Report, output_dir: str = "reports") -> Path:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    filename = f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    path = out / filename
    path.write_text(report.to_text(), encoding="utf-8")
    return path