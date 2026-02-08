from __future__ import annotations
import argparse

from scanner import scan_ports, default_common_ports
from detection import detect_failed_logins
from reporting import build_report, save_report


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Cybersecurity MVP: Vulnerability Scanning & Threat Detection (Educational)."
    )

    parser.add_argument(
        "--target",
        default="127.0.0.1",
        help="Target IP/hostname to scan (default: 127.0.0.1). Only scan systems you own/have permission to test.",
    )

    parser.add_argument(
        "--ports",
        default="",
        help="Comma-separated ports to scan (e.g., 22,80,443). If excluded, scans a default set.",
    )

    parser.add_argument(
        "--log",
        default="sample_logs.txt",
        help="Path to a log file for threat detection (default: sample_logs.txt).",
    )

    parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="Failed login threshold to flag suspicious activity (default: 5).",
    )

    return parser.parse_args()


def main() -> None:
    args = parse_args()

    # Ports
    if args.ports.strip():
        ports = [int(p.strip()) for p in args.ports.split(",") if p.strip()]
    else:
        ports = default_common_ports()

    # Scan + Detect
    scan_result = scan_ports(args.target, ports)
    suspicious_ips, threat_findings = detect_failed_logins(args.log, threshold=args.threshold)

    # Report
    report = build_report(scan_result, threat_findings, suspicious_ips)
    print(report.to_text())

    saved_path = save_report(report)
    print(f"[+] Report saved to: {saved_path}")


if __name__ == "__main__":
    main()