from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Tuple

# File paths (local persistence)
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(SCRIPT_DIR, "sim_config.json")
LOG_PATH = os.path.join(SCRIPT_DIR, "sim_attack_defense_logs.jsonl")

# Utilities: time + formatting
def now_utc_iso() -> str:
    """Return current time in ISO-8601 UTC format."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def human_ts(iso_ts: str) -> str:
    """Convert an ISO timestamp to a shorter local display string."""
    try:
        dt = datetime.fromisoformat(iso_ts.replace("Z", "+00:00"))
        return dt.astimezone().strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return iso_ts


def clamp(n: int, lo: int, hi: int) -> int:
    return max(lo, min(hi, n))

# Logger: JSON Lines (append-only)
@dataclass(frozen=True)
class LogEvent:
    ts: str
    category: str  # "ATTACK" | "DEFENSE" | "SYSTEM"
    event_type: str
    actor: str
    target: str
    outcome: str  # "SUCCESS" | "FAIL" | "BLOCKED" | "INFO"
    severity: int  # 1..10
    details: Dict[str, Any]


def append_log(event: LogEvent) -> None:
    """Append one log event to the JSONL log file."""
    record = {
        "ts": event.ts,
        "category": event.category,
        "event_type": event.event_type,
        "actor": event.actor,
        "target": event.target,
        "outcome": event.outcome,
        "severity": clamp(int(event.severity), 1, 10),
        "details": event.details,
    }
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
    except OSError as e:
        print(f"[WARN] Could not write log file: {e}")


def read_logs(max_lines: int = 200) -> List[Dict[str, Any]]:
    """Read up to max_lines most recent records from the JSONL log file."""
    if not os.path.exists(LOG_PATH):
        return []

    try:
        with open(LOG_PATH, "r", encoding="utf-8") as f:
            lines = f.readlines()
    except OSError:
        return []

    lines = lines[-max_lines:]
    out: List[Dict[str, Any]] = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out

# Configuration persistence
def default_config() -> Dict[str, Any]:
    """
    Security configuration for defenses.

    Stored as a nested dictionary to demonstrate advanced data structures:
    - config["defense"]["firewall"]["enabled"]
    - config["defense"]["firewall"]["blocked_ports"]
    - config["defense"]["bruteforce"]["enabled"], etc.
    """
    return {
        "defense": {
            "firewall": {
                "enabled": True,
                "blocked_ports": [23, 3389],  # example: Telnet, RDP
                "blocked_sources": [],
            },
            "bruteforce": {
                "enabled": True,
                "max_attempts": 5,
                "lockout_seconds": 45,
            },
            "ids": {
                "enabled": True,
                "window_minutes": 2,
                "scan_threshold": 25,
                "bruteforce_threshold": 10,
                "ddos_threshold": 3,
                "auto_block_sources": True,
            },
            "waf": {
                "enabled": True,
                "block_suspicious": True,
            },
            "ddos_mitigation": {
                "enabled": True,
                "rate_limit_rps": 1200,
                "auto_scale": True,
                "max_scale_factor": 2.5,
                "decay_factor": 0.55,
            },
            "account_policy": {
                "mfa_enabled": False,
                "min_length": 8,
                "require_digit": True,
                "require_upper": False,
            },
            "logging": {
                "enabled": True,
            },
        },
        "simulation": {
            "ddos": {
                "max_capacity_rps": 1200,  # virtual service "capacity" (requests per second)
            }
        },
        "meta": {
            "created_utc": now_utc_iso(),
            "updated_utc": now_utc_iso(),
            "version": "2.0",
        },
    }


def _merge_defaults(dst: Any, src: Any) -> Any:
    if isinstance(dst, dict) and isinstance(src, dict):
        for k, v in src.items():
            if k not in dst:
                dst[k] = v
            else:
                dst[k] = _merge_defaults(dst[k], v)
        return dst
    return dst


def normalize_config(cfg: Dict[str, Any]) -> Dict[str, Any]:
    defaults = default_config()
    return _merge_defaults(cfg, defaults)


def load_config() -> Dict[str, Any]:
    """Load config from disk, otherwise create default."""
    if not os.path.exists(CONFIG_PATH):
        cfg = default_config()
        save_config(cfg)
        return cfg
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        if not isinstance(cfg, dict):
            raise ValueError("Config file root is not a dict")
        cfg = normalize_config(cfg)
        return cfg
    except Exception:
        cfg = default_config()
        save_config(cfg)
        return cfg


def save_config(cfg: Dict[str, Any]) -> None:
    """Save config to disk."""
    cfg.setdefault("meta", {})
    cfg["meta"]["updated_utc"] = now_utc_iso()
    try:
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2, ensure_ascii=False)
    except OSError as e:
        print(f"[WARN] Could not write config file: {e}")

# Risk scoring
def compute_risk_from_logs(logs: List[Dict[str, Any]]) -> Tuple[int, str]:
    """
    Compute risk score using recent logs:
    - Only considers events in the last 15 minutes (based on timestamps in logs).
    - Uses severity weights and outcomes to determine a score.
    - Maps score to risk levels for display.
    """
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=15)
    score = 0

    for r in logs:
        ts = r.get("ts", "")
        try:
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except Exception:
            continue
        if dt < cutoff:
            continue

        severity = clamp(int(r.get("severity", 1)), 1, 10)
        outcome = str(r.get("outcome", "INFO")).upper()
        category = str(r.get("category", "SYSTEM")).upper()

        multiplier = 1
        if category == "ATTACK":
            if outcome == "SUCCESS":
                multiplier = 3
            elif outcome == "BLOCKED":
                multiplier = 1
            else:
                multiplier = 2
        elif category == "DEFENSE":
            multiplier = -1

        score += severity * multiplier

    score = max(0, score)
    if score >= 120:
        level = "CRITICAL"
    elif score >= 70:
        level = "HIGH"
    elif score >= 30:
        level = "MEDIUM"
    else:
        level = "LOW"
    return score, level


def update_risk_state(state: Dict[str, Any]) -> None:
    logs = read_logs(max_lines=500)
    score, level = compute_risk_from_logs(logs)
    state["risk"]["last_score"] = score
    state["risk"]["last_level"] = level


def export_risk_report(state: Dict[str, Any]) -> str:
    """
    Export a short risk report to a local JSON file for submission evidence.
    Returns the created report path (or empty string on failure).
    """
    update_risk_state(state)
    report_path = os.path.join(SCRIPT_DIR, "sim_risk_report.json")
    report = {
        "generated_utc": now_utc_iso(),
        "risk_score": state["risk"]["last_score"],
        "risk_level": state["risk"]["last_level"],
        "log_file": os.path.basename(LOG_PATH),
        "config_file": os.path.basename(CONFIG_PATH),
        "notes": "Report generated from last 15 minutes of simulated events.",
    }
    try:
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        append_log(
            LogEvent(
                ts=now_utc_iso(),
                category="SYSTEM",
                event_type="EXPORT_RISK_REPORT",
                actor="user",
                target="system",
                outcome="INFO",
                severity=1,
                details={"report_path": report_path},
            )
        )
        return report_path
    except OSError as e:
        print(f"\n[WARN] Could not export risk report: {e}\n")
        return ""
