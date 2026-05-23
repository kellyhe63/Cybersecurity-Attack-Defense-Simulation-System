from __future__ import annotations

import random
import string
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional, Tuple

from sim_core import LogEvent, append_log, clamp, now_utc_iso


def firewall_allows(cfg: Dict[str, Any], port: int) -> bool:
    fw = cfg.get("defense", {}).get("firewall", {})
    enabled = bool(fw.get("enabled", True))
    blocked_ports = set(int(p) for p in fw.get("blocked_ports", []))
    if not enabled:
        return True
    return port not in blocked_ports


def bruteforce_is_locked(cfg: Dict[str, Any], state: Dict[str, Any], target: str, username: str) -> Tuple[bool, Optional[str]]:
    bf_cfg = cfg.get("defense", {}).get("bruteforce", {})
    if not bool(bf_cfg.get("enabled", True)):
        return False, None

    key = f"{target}::{username}"
    entry = state["bruteforce"]["counters"].get(key)
    if not entry:
        return False, None

    locked_until = entry.get("locked_until_utc")
    if not locked_until:
        return False, None

    try:
        until_dt = datetime.fromisoformat(locked_until.replace("Z", "+00:00"))
    except Exception:
        return False, None

    if datetime.now(timezone.utc) < until_dt:
        return True, locked_until
    return False, None


def bruteforce_record_attempt(cfg: Dict[str, Any], state: Dict[str, Any], target: str, username: str) -> Dict[str, Any]:
    """
    Update brute-force counters and apply lockout if needed.
    Returns the updated entry.
    """
    bf_cfg = cfg.get("defense", {}).get("bruteforce", {})
    enabled = bool(bf_cfg.get("enabled", True))
    max_attempts = int(bf_cfg.get("max_attempts", 5))
    lockout_seconds = int(bf_cfg.get("lockout_seconds", 45))

    key = f"{target}::{username}"
    entry = state["bruteforce"]["counters"].setdefault(key, {"attempts": 0, "locked_until_utc": None})

    if not enabled:
        return entry

    entry["attempts"] = int(entry.get("attempts", 0)) + 1
    if entry["attempts"] >= max_attempts:
        locked_until = datetime.now(timezone.utc) + timedelta(seconds=lockout_seconds)
        entry["locked_until_utc"] = locked_until.isoformat(timespec="seconds")
        entry["attempts"] = 0
    return entry


def set_firewall_enabled(cfg: Dict[str, Any], enabled: bool) -> None:
    cfg.setdefault("defense", {}).setdefault("firewall", {})
    cfg["defense"]["firewall"]["enabled"] = bool(enabled)
    append_log(
        LogEvent(
            ts=now_utc_iso(),
            category="DEFENSE",
            event_type="FIREWALL_TOGGLE",
            actor="user",
            target="system",
            outcome="INFO",
            severity=1,
            details={"enabled": bool(enabled)},
        )
    )


def block_port(cfg: Dict[str, Any], port: int) -> None:
    cfg.setdefault("defense", {}).setdefault("firewall", {})
    ports = cfg["defense"]["firewall"].setdefault("blocked_ports", [])
    if int(port) not in ports:
        ports.append(int(port))
        ports.sort()
    append_log(
        LogEvent(
            ts=now_utc_iso(),
            category="DEFENSE",
            event_type="BLOCK_PORT",
            actor="user",
            target="firewall",
            outcome="INFO",
            severity=1,
            details={"port": int(port)},
        )
    )


def unblock_port(cfg: Dict[str, Any], port: int) -> None:
    ports = cfg.get("defense", {}).get("firewall", {}).get("blocked_ports", [])
    if int(port) in ports:
        ports[:] = [p for p in ports if int(p) != int(port)]
    append_log(
        LogEvent(
            ts=now_utc_iso(),
            category="DEFENSE",
            event_type="UNBLOCK_PORT",
            actor="user",
            target="firewall",
            outcome="INFO",
            severity=1,
            details={"port": int(port)},
        )
    )


def configure_bruteforce(cfg: Dict[str, Any], enabled: bool, max_attempts: int, lockout_seconds: int) -> None:
    cfg.setdefault("defense", {}).setdefault("bruteforce", {})
    cfg["defense"]["bruteforce"]["enabled"] = bool(enabled)
    cfg["defense"]["bruteforce"]["max_attempts"] = clamp(int(max_attempts), 1, 20)
    cfg["defense"]["bruteforce"]["lockout_seconds"] = clamp(int(lockout_seconds), 5, 600)
    append_log(
        LogEvent(
            ts=now_utc_iso(),
            category="DEFENSE",
            event_type="BRUTE_FORCE_CONFIG",
            actor="user",
            target="system",
            outcome="INFO",
            severity=1,
            details={
                "enabled": bool(enabled),
                "max_attempts": cfg["defense"]["bruteforce"]["max_attempts"],
                "lockout_seconds": cfg["defense"]["bruteforce"]["lockout_seconds"],
            },
        )
    )


def isolate_host(network: Dict[str, Any], host: str, isolated: bool) -> bool:
    systems = network.get("systems", {})
    if host not in systems:
        return False
    systems[host]["isolated"] = bool(isolated)
    append_log(
        LogEvent(
            ts=now_utc_iso(),
            category="DEFENSE",
            event_type="ISOLATE_HOST" if isolated else "RESTORE_HOST",
            actor="user",
            target=host,
            outcome="INFO",
            severity=2,
            details={"isolated": bool(isolated)},
        )
    )
    return True


def patch_host(network: Dict[str, Any], host: str) -> bool:
    systems = network.get("systems", {})
    if host not in systems:
        return False
    patch = systems[host].setdefault("patch_level", {})
    score = int(patch.get("score", 50))
    patch["score"] = clamp(score + random.randint(10, 25), 0, 100)
    patch["last_patch_utc"] = now_utc_iso()
    vulns = systems[host].get("vulnerabilities", [])
    remaining = []
    for v in vulns:
        try:
            sev = int(v.get("severity", 5))
        except Exception:
            sev = 5
        if sev >= 7 and random.random() < 0.7:
            continue
        remaining.append(v)
    systems[host]["vulnerabilities"] = remaining
    append_log(
        LogEvent(
            ts=now_utc_iso(),
            category="DEFENSE",
            event_type="PATCH_HOST",
            actor="user",
            target=host,
            outcome="INFO",
            severity=2,
            details={"new_patch_score": patch["score"], "vuln_count": len(remaining)},
        )
    )
    return True


def rotate_passwords(network: Dict[str, Any], host: str, *, min_len: int = 10) -> bool:
    systems = network.get("systems", {})
    if host not in systems:
        return False
    accounts = systems[host].get("accounts", {})
    if not isinstance(accounts, dict) or not accounts:
        return False

    alphabet = string.ascii_letters + string.digits
    new_pw: Dict[str, str] = {}
    for user in list(accounts.keys()):
        length = max(int(min_len), 10)
        pw = "".join(random.choice(alphabet) for _ in range(length))
        accounts[user] = pw
        new_pw[user] = "*" * length

    append_log(
        LogEvent(
            ts=now_utc_iso(),
            category="DEFENSE",
            event_type="ROTATE_PASSWORDS",
            actor="user",
            target=host,
            outcome="INFO",
            severity=2,
            details={"accounts_updated": list(new_pw.keys())},
        )
    )
    return True
