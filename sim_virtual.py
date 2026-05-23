from __future__ import annotations

from typing import Any, Dict

from sim_core import now_utc_iso


def build_virtual_network() -> Dict[str, Any]:
    """
    Create a small "virtual network" as a nested dictionary.
    No real IPs or requests are used; everything is simulated.
    """
    return {
        "subnets": {
            "dmz": {"cidr": "10.0.10.0/24", "description": "Public-facing services"},
            "internal": {"cidr": "10.0.20.0/24", "description": "Internal servers"},
            "endpoint": {"cidr": "10.0.30.0/24", "description": "User endpoints"},
        },
        "systems": {
            "web-1": {
                "role": "Web Server",
                "subnet": "dmz",
                "ip": "10.0.10.10",
                "isolated": False,
                "os": {"name": "Linux", "version": "Ubuntu 22.04 (sim)"},
                "patch_level": {"score": 62, "last_patch_utc": now_utc_iso()},
                "capacity_rps": 1400,
                "services": {
                    80: {"name": "HTTP", "banner": "Apache/2.4 (sim)", "exposure": "internet"},
                    443: {"name": "HTTPS", "banner": "nginx/1.26 (sim)", "exposure": "internet"},
                    3306: {"name": "MySQL", "banner": "MySQL 8.0 (sim)", "exposure": "internal"},
                },
                "vulnerabilities": [
                    {"id": "CVE-SIM-2026-0101", "name": "Outdated plugin", "severity": 6, "type": "web"},
                    {"id": "CVE-SIM-2026-0102", "name": "Weak admin password", "severity": 8, "type": "credential"},
                ],
                "accounts": {
                    "admin": "admin123",
                    "dev": "devpass",
                },
                "database": {
                    "users": [
                        {"id": 1, "username": "alice", "role": "user"},
                        {"id": 2, "username": "bob", "role": "user"},
                        {"id": 3, "username": "ciso", "role": "admin"},
                    ],
                    "notes": [
                        {"id": 101, "title": "Welcome", "content": "Hello COMP9001"},
                        {"id": 102, "title": "Policy", "content": "Use strong passwords"},
                    ],
                },
            },
            "db-1": {
                "role": "Database Server",
                "subnet": "internal",
                "ip": "10.0.20.20",
                "isolated": False,
                "os": {"name": "Linux", "version": "Debian 12 (sim)"},
                "patch_level": {"score": 74, "last_patch_utc": now_utc_iso()},
                "capacity_rps": 900,
                "services": {
                    5432: {"name": "PostgreSQL", "banner": "PostgreSQL 16 (sim)", "exposure": "internal"},
                    22: {"name": "SSH", "banner": "OpenSSH_9.7 (sim)", "exposure": "internal"},
                },
                "vulnerabilities": [
                    {"id": "CVE-SIM-2026-0201", "name": "Misconfigured backup account", "severity": 7, "type": "credential"},
                ],
                "accounts": {
                    "postgres": "postgres",
                    "backup": "backup2026",
                },
                "database": {
                    "secrets": [
                        {"id": 9001, "secret": "flag{simulation_only}"},
                    ]
                },
            },
            "user-pc-1": {
                "role": "Employee Laptop",
                "subnet": "endpoint",
                "ip": "10.0.30.33",
                "isolated": False,
                "os": {"name": "Windows", "version": "Windows 11 (sim)"},
                "patch_level": {"score": 55, "last_patch_utc": now_utc_iso()},
                "capacity_rps": 300,
                "services": {
                    445: {"name": "SMB", "banner": "SMBv3 (sim)", "exposure": "internal"},
                    139: {"name": "NetBIOS", "banner": "NetBIOS (sim)", "exposure": "internal"},
                },
                "vulnerabilities": [
                    {"id": "CVE-SIM-2026-0301", "name": "Legacy file sharing enabled", "severity": 5, "type": "endpoint"},
                ],
                "accounts": {
                    "kelly": "password1",
                    "guest": "guest",
                },
                "database": {},
            },
        },
        "topology": {
            "links": [
                {"src": "internet", "dst": "web-1"},
                {"src": "web-1", "dst": "db-1"},
                {"src": "user-pc-1", "dst": "web-1"},
            ]
        },
    }


def init_runtime_state(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """
    Runtime state includes volatile counters such as brute-force attempts and DDoS load.
    This is kept separate from config because it changes frequently.
    """
    _ = cfg
    return {
        "bruteforce": {
            "counters": {},
        },
        "ddos": {
            "current_rps": {},
        },
        "risk": {
            "last_level": "LOW",
            "last_score": 0,
        },
        "siem": {
            "alerts": [],
            "incidents": [],
        },
        "ids": {
            "scan_window": {},
            "bruteforce_window": {},
            "ddos_window": {},
        },
        "metrics": {
            "hosts": {},
        },
        "meta": {
            "session_started_utc": now_utc_iso(),
        },
    }
