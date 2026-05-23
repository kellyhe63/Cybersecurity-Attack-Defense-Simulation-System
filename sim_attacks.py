from __future__ import annotations

from typing import Any, Dict, List, Optional

from sim_core import LogEvent, append_log, clamp, human_ts, now_utc_iso
from sim_defenses import bruteforce_is_locked, bruteforce_record_attempt, firewall_allows
from sim_engine import firewall_source_allows, ids_evaluate_and_respond, new_correlation_id, record_ids_signal


def simulate_port_scan(
    cfg: Dict[str, Any],
    network: Dict[str, Any],
    attacker: str,
    target: str,
    ports: List[int],
    *,
    state: Optional[Dict[str, Any]] = None,
    source_ip: str = "203.0.113.10",
    scan_style: str = "aggressive",
    correlation_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Simulate a port scan by checking virtual services.
    Firewall blocks "dangerous ports" if enabled.
    """
    systems = network["systems"]
    if target not in systems:
        return {"ok": False, "error": f"Unknown target: {target}"}

    correlation_id = correlation_id or new_correlation_id()
    if bool(systems[target].get("isolated", False)):
        append_log(
            LogEvent(
                ts=now_utc_iso(),
                category="DEFENSE",
                event_type="HOST_ISOLATION_BLOCK",
                actor="ir",
                target=target,
                outcome="BLOCKED",
                severity=2,
                details={"correlation_id": correlation_id, "source_ip": source_ip},
            )
        )
        return {"ok": True, "open_ports": [], "blocked_ports": ports[:], "closed_count": 0, "blocked_by_isolation": True, "correlation_id": correlation_id}
    if not firewall_source_allows(cfg, source_ip):
        append_log(
            LogEvent(
                ts=now_utc_iso(),
                category="ATTACK",
                event_type="PORT_SCAN",
                actor=attacker,
                target=target,
                outcome="BLOCKED",
                severity=3,
                details={"source_ip": source_ip, "correlation_id": correlation_id, "reason": "Source blocked by firewall"},
            )
        )
        return {"ok": True, "open_ports": [], "blocked_ports": ports[:], "closed_count": 0, "blocked_by_source": True}

    open_ports: List[int] = []
    blocked: List[int] = []
    closed: List[int] = []

    target_services = systems[target]["services"]
    for p in ports:
        if state is not None:
            record_ids_signal(state, signal="scan_window", key=source_ip)
        if not firewall_allows(cfg, p):
            blocked.append(p)
            continue
        if p in target_services:
            open_ports.append(p)
        else:
            closed.append(p)

    append_log(
        LogEvent(
            ts=now_utc_iso(),
            category="ATTACK",
            event_type="PORT_SCAN",
            actor=attacker,
            target=target,
            outcome="SUCCESS" if open_ports else ("BLOCKED" if blocked and not open_ports else "FAIL"),
            severity=3 if open_ports else 2,
            details={
                "source_ip": source_ip,
                "scan_style": scan_style,
                "correlation_id": correlation_id,
                "ports_scanned": ports,
                "open_ports": open_ports,
                "closed_ports": closed[:10],
                "blocked_ports": blocked,
            },
        )
    )

    if state is not None:
        ids_evaluate_and_respond(cfg, state)

    return {
        "ok": True,
        "open_ports": open_ports,
        "blocked_ports": blocked,
        "closed_count": len(closed),
        "correlation_id": correlation_id,
    }


def simulate_bruteforce(
    cfg: Dict[str, Any],
    state: Dict[str, Any],
    network: Dict[str, Any],
    attacker: str,
    target: str,
    username: str,
    wordlist: List[str],
    *,
    source_ip: str = "198.51.100.77",
    correlation_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Simulate brute-force password guessing against a virtual account store.
    Brute-force protection can lock the account temporarily.
    """
    systems = network["systems"]
    if target not in systems:
        return {"ok": False, "error": f"Unknown target: {target}"}

    correlation_id = correlation_id or new_correlation_id()
    if bool(systems[target].get("isolated", False)):
        append_log(
            LogEvent(
                ts=now_utc_iso(),
                category="DEFENSE",
                event_type="HOST_ISOLATION_BLOCK",
                actor="ir",
                target=target,
                outcome="BLOCKED",
                severity=2,
                details={"correlation_id": correlation_id, "source_ip": source_ip, "username": username},
            )
        )
        return {"ok": True, "success": False, "reason": "Target host is isolated (incident response).", "correlation_id": correlation_id}
    if not firewall_source_allows(cfg, source_ip):
        append_log(
            LogEvent(
                ts=now_utc_iso(),
                category="ATTACK",
                event_type="BRUTE_FORCE",
                actor=attacker,
                target=target,
                outcome="BLOCKED",
                severity=5,
                details={"username": username, "source_ip": source_ip, "correlation_id": correlation_id, "reason": "Source blocked by firewall"},
            )
        )
        return {"ok": True, "success": False, "reason": "Source blocked by firewall", "correlation_id": correlation_id}

    accounts = systems[target]["accounts"]
    if username not in accounts:
        append_log(
            LogEvent(
                ts=now_utc_iso(),
                category="ATTACK",
                event_type="BRUTE_FORCE",
                actor=attacker,
                target=target,
                outcome="FAIL",
                severity=4,
                details={"username": username, "reason": "Unknown username", "source_ip": source_ip, "correlation_id": correlation_id},
            )
        )
        return {"ok": True, "success": False, "reason": "Unknown username"}

    locked, until = bruteforce_is_locked(cfg, state, target, username)
    if locked:
        append_log(
            LogEvent(
                ts=now_utc_iso(),
                category="DEFENSE",
                event_type="BRUTE_FORCE_LOCKOUT",
                actor="system",
                target=target,
                outcome="BLOCKED",
                severity=2,
                details={"username": username, "locked_until_utc": until},
            )
        )
        return {"ok": True, "success": False, "reason": f"Account locked until {human_ts(until or '')}"}

    real_pw = accounts[username]
    attempts = 0
    for guess in wordlist:
        attempts += 1
        record_ids_signal(state, signal="bruteforce_window", key=source_ip)
        if guess == real_pw:
            append_log(
                LogEvent(
                    ts=now_utc_iso(),
                    category="ATTACK",
                    event_type="BRUTE_FORCE",
                    actor=attacker,
                    target=target,
                    outcome="SUCCESS",
                    severity=8,
                    details={"username": username, "attempts": attempts, "password_found": True, "source_ip": source_ip, "correlation_id": correlation_id},
                )
            )
            ids_evaluate_and_respond(cfg, state)
            return {"ok": True, "success": True, "attempts": attempts, "password": guess}

        entry = bruteforce_record_attempt(cfg, state, target, username)
        if entry.get("locked_until_utc"):
            append_log(
                LogEvent(
                    ts=now_utc_iso(),
                    category="DEFENSE",
                    event_type="BRUTE_FORCE_LOCKOUT",
                    actor="system",
                    target=target,
                    outcome="BLOCKED",
                    severity=3,
                    details={"username": username, "locked_until_utc": entry["locked_until_utc"]},
                )
            )
            append_log(
                LogEvent(
                    ts=now_utc_iso(),
                    category="ATTACK",
                    event_type="BRUTE_FORCE",
                    actor=attacker,
                    target=target,
                    outcome="BLOCKED",
                    severity=6,
                    details={"username": username, "attempts_before_lockout": attempts, "source_ip": source_ip, "correlation_id": correlation_id},
                )
            )
            ids_evaluate_and_respond(cfg, state)
            return {"ok": True, "success": False, "attempts": attempts, "reason": "Locked by protection"}

    append_log(
        LogEvent(
            ts=now_utc_iso(),
            category="ATTACK",
            event_type="BRUTE_FORCE",
            actor=attacker,
            target=target,
            outcome="FAIL",
            severity=5,
            details={"username": username, "attempts": attempts, "password_found": False, "source_ip": source_ip, "correlation_id": correlation_id},
        )
    )
    ids_evaluate_and_respond(cfg, state)
    return {"ok": True, "success": False, "attempts": attempts, "reason": "Wordlist exhausted"}


def simulate_ddos(
    cfg: Dict[str, Any],
    state: Dict[str, Any],
    attacker: str,
    target: str,
    duration_seconds: int,
    intensity_rps: int,
    *,
    network: Optional[Dict[str, Any]] = None,
    source_ip: str = "203.0.113.200",
    correlation_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Simulate a DDoS by increasing virtual "requests per second" (RPS) for a target.
    No traffic is generated; the numbers are only used for risk scoring and status.
    """
    duration_seconds = clamp(duration_seconds, 1, 60)
    intensity_rps = clamp(intensity_rps, 10, 10000)

    correlation_id = correlation_id or new_correlation_id()
    if network is not None:
        systems = network.get("systems", {})
        if bool(systems.get(target, {}).get("isolated", False)):
            append_log(
                LogEvent(
                    ts=now_utc_iso(),
                    category="DEFENSE",
                    event_type="HOST_ISOLATION_BLOCK",
                    actor="ir",
                    target=target,
                    outcome="BLOCKED",
                    severity=2,
                    details={"correlation_id": correlation_id, "source_ip": source_ip},
                )
            )
            return {"ok": True, "capacity_rps": 0, "peak_rps": 0, "overwhelmed": False, "new_rps": int(state["ddos"]["current_rps"].get(target, 0)), "correlation_id": correlation_id}
    if not firewall_source_allows(cfg, source_ip):
        append_log(
            LogEvent(
                ts=now_utc_iso(),
                category="ATTACK",
                event_type="DDOS",
                actor=attacker,
                target=target,
                outcome="BLOCKED",
                severity=5,
                details={"duration_seconds": duration_seconds, "intensity_rps": intensity_rps, "source_ip": source_ip, "correlation_id": correlation_id},
            )
        )
        return {"ok": True, "capacity_rps": 0, "peak_rps": 0, "overwhelmed": False, "new_rps": int(state["ddos"]["current_rps"].get(target, 0))}

    capacity = int(cfg.get("simulation", {}).get("ddos", {}).get("max_capacity_rps", 1200))

    mitigation = cfg.get("defense", {}).get("ddos_mitigation", {})
    effective_rps = intensity_rps
    effective_capacity = float(capacity)
    if bool(mitigation.get("enabled", True)):
        effective_rps = min(intensity_rps, int(mitigation.get("rate_limit_rps", capacity)))
        if bool(mitigation.get("auto_scale", True)):
            max_scale = float(mitigation.get("max_scale_factor", 2.5))
            scale = 1.0
            if capacity > 0 and intensity_rps > capacity:
                scale = min(max_scale, 1.0 + ((intensity_rps / float(capacity)) - 1.0) * 0.8)
            effective_capacity = float(capacity) * scale

    current = int(state["ddos"]["current_rps"].get(target, 0))
    peak = max(current, current + effective_rps)
    state["ddos"]["current_rps"][target] = current + effective_rps
    record_ids_signal(state, signal="ddos_window", key=source_ip)

    overwhelmed = peak > effective_capacity
    outcome = "SUCCESS" if overwhelmed else "FAIL"
    severity = 7 if overwhelmed else 4

    append_log(
        LogEvent(
            ts=now_utc_iso(),
            category="ATTACK",
            event_type="DDOS",
            actor=attacker,
            target=target,
            outcome=outcome,
            severity=severity,
            details={
                "duration_seconds": duration_seconds,
                "intensity_rps": intensity_rps,
                "effective_rps": effective_rps,
                "capacity_rps": capacity,
                "effective_capacity_rps": int(effective_capacity),
                "overwhelmed": overwhelmed,
                "source_ip": source_ip,
                "correlation_id": correlation_id,
                "mitigation_enabled": bool(mitigation.get("enabled", True)),
            },
        )
    )
    ids_evaluate_and_respond(cfg, state)

    return {
        "ok": True,
        "capacity_rps": capacity,
        "peak_rps": peak,
        "overwhelmed": overwhelmed,
        "new_rps": int(state["ddos"]["current_rps"][target]),
        "effective_rps": effective_rps,
        "effective_capacity_rps": int(effective_capacity),
        "correlation_id": correlation_id,
    }


def simulate_sql_injection(
    cfg: Dict[str, Any],
    network: Dict[str, Any],
    attacker: str,
    target: str,
    input_value: str,
    *,
    source_ip: str = "198.51.100.23",
    correlation_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Simulate SQL injection by classifying the input and demonstrating outcomes.

    This function does NOT run SQL. It only illustrates:
    - Vulnerable query construction (string concatenation)
    - Safe parameterized query (conceptual)
    - Example impact: authentication bypass / data exposure
    """
    systems = network["systems"]
    if target not in systems:
        return {"ok": False, "error": f"Unknown target: {target}"}

    correlation_id = correlation_id or new_correlation_id()
    if bool(systems[target].get("isolated", False)):
        append_log(
            LogEvent(
                ts=now_utc_iso(),
                category="DEFENSE",
                event_type="HOST_ISOLATION_BLOCK",
                actor="ir",
                target=target,
                outcome="BLOCKED",
                severity=2,
                details={"correlation_id": correlation_id, "source_ip": source_ip},
            )
        )
        return {"ok": True, "suspicious": False, "impact": "Target host is isolated (incident response).", "vulnerable_query_example": "", "safe_query_example": "", "exposed_rows_preview": [], "correlation_id": correlation_id}
    if not firewall_source_allows(cfg, source_ip):
        append_log(
            LogEvent(
                ts=now_utc_iso(),
                category="ATTACK",
                event_type="SQL_INJECTION",
                actor=attacker,
                target=target,
                outcome="BLOCKED",
                severity=6,
                details={"input_value": input_value, "source_ip": source_ip, "correlation_id": correlation_id, "reason": "Source blocked by firewall"},
            )
        )
        return {"ok": True, "suspicious": False, "impact": "Blocked by firewall source rule.", "vulnerable_query_example": "", "safe_query_example": "", "exposed_rows_preview": [], "correlation_id": correlation_id}

    lowered = input_value.lower()
    suspicious_markers = ["' or '1'='1", "\" or \"1\"=\"1", " union ", "--", ";", "/*", "*/", "xp_"]
    suspicious = any(m in lowered for m in suspicious_markers)

    vulnerable_query = "SELECT * FROM users WHERE username = '" + input_value + "';"
    safe_query = "SELECT * FROM users WHERE username = ?;  (parameterized)"

    waf = cfg.get("defense", {}).get("waf", {})
    waf_enabled = bool(waf.get("enabled", True))
    waf_block = bool(waf.get("block_suspicious", True))

    if waf_enabled and waf_block and suspicious:
        append_log(
            LogEvent(
                ts=now_utc_iso(),
                category="DEFENSE",
                event_type="WAF_BLOCK",
                actor="waf",
                target=target,
                outcome="BLOCKED",
                severity=4,
                details={"source_ip": source_ip, "correlation_id": correlation_id, "pattern_detected": True},
            )
        )
        append_log(
            LogEvent(
                ts=now_utc_iso(),
                category="ATTACK",
                event_type="SQL_INJECTION",
                actor=attacker,
                target=target,
                outcome="BLOCKED",
                severity=6,
                details={"input_value": input_value, "suspicious": True, "source_ip": source_ip, "correlation_id": correlation_id, "blocked_by": "waf"},
            )
        )
        return {
            "ok": True,
            "suspicious": True,
            "impact": "Blocked by WAF (simulation).",
            "vulnerable_query_example": vulnerable_query,
            "safe_query_example": safe_query,
            "exposed_rows_preview": [],
            "correlation_id": correlation_id,
        }

    if suspicious:
        exposed = systems[target].get("database", {}).get("users", [])[:]
        outcome = "SUCCESS"
        severity = 9
        result = {
            "ok": True,
            "suspicious": True,
            "impact": "Simulated authentication bypass / data exposure (if vulnerable).",
            "vulnerable_query_example": vulnerable_query,
            "safe_query_example": safe_query,
            "exposed_rows_preview": exposed[:3],
            "correlation_id": correlation_id,
        }
    else:
        outcome = "FAIL"
        severity = 3
        result = {
            "ok": True,
            "suspicious": False,
            "impact": "No injection pattern detected in input.",
            "vulnerable_query_example": vulnerable_query,
            "safe_query_example": safe_query,
            "exposed_rows_preview": [],
            "correlation_id": correlation_id,
        }

    append_log(
        LogEvent(
            ts=now_utc_iso(),
            category="ATTACK",
            event_type="SQL_INJECTION",
            actor=attacker,
            target=target,
            outcome=outcome,
            severity=severity,
            details={
                "input_value": input_value,
                "suspicious": suspicious,
                "vulnerable_query_example": vulnerable_query,
                "source_ip": source_ip,
                "correlation_id": correlation_id,
            },
        )
    )

    return result
