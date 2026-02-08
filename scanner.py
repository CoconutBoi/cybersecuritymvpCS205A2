from __future__ import annotations
import socket
from dataclasses import dataclass
from typing import Iterable, List


@dataclass
class PortScanResult:
    target: str
    ports_scanned: List[int]
    open_ports: List[int]


def scan_ports(target: str, ports: Iterable[int], timeout_sec: float = 0.6) -> PortScanResult:
    """
    Very simple TCP connect scan. Educational use only.
    Scans the given ports and returns which ones are open.
    """
    ports_list = list(dict.fromkeys(int(p) for p in ports))  # unique, preserve order
    open_ports: List[int] = []

    for port in ports_list:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout_sec)
                result = sock.connect_ex((target, port))
                if result == 0:
                    open_ports.append(port)
        except Exception:
            # Keep it beginner-friendly: ignore low-level errors
            continue

    return PortScanResult(target=target, ports_scanned=ports_list, open_ports=open_ports)


def default_common_ports() -> List[int]:
    """
    Small set of common ports for an MVP demonstration.
    """
    return [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3389]
