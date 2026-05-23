from __future__ import annotations

import random
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from sim_core import LogEvent, append_log, clamp, now_utc_iso


def new_correlation_id() -> str:
    return uuid.uuid4().hex[:12]


def ensure_state_containers(state: Dict[str, Any]) -> None:
    state.setdefault("siem", {})
    state["siem"].setdefault("alerts", [])
    state["siem"].setdefault("incidents", [])
    state.setdefault("ids", {})
    state["ids"].setdefault("scan_window", {})
    state["ids"].setdefault("bruteforce_window", {})
    state["ids"].setdefault("ddos_window", {})
    state.setdefault("metrics", {})
    state["metrics"].setdefault("hosts", {})


def _utc_dt() -> datetime:
    return datetime.now(timezone.utc)


def _prune_window(window: Dict[str, List[str]], minutes: int) -> None:
    cutoff = _utc_dt() - timedelta(minutes=minutes)
    for k in list(window.keys()):
        ts_list = window.get(k) or []
        kept: List[str] = []
        for ts in ts_list:
            try:
                dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            except Exception:
                continue
            if dt >= cutoff:
                kept.append(ts)
        if kept:
            window[k] = kept
        else:
            window.pop(k, None)


def add_alert(
    state: Dict[str, Any],
    *,
    alert_type: str,
    severity: int,
    title: str,
    src: str,
    dst: str,
    correlation_id: str,
    details: Dict[str, Any],
) -> None:
    ensure_state_containers(state)
    alert = {
        "ts": now_utc_iso(),
        "alert_type": alert_type,
        "severity": clamp(int(severity), 1, 10),
        "title": title,
        "src": src,
        "dst": dst,
        "correlation_id": correlation_id,
        "details": details,
    }
    state["siem"]["alerts"].append(alert)
    state["siem"]["alerts"] = state["siem"]["alerts"][-500:]


def record_ids_signal(state: Dict[str, Any], signal: str, key: str) -> None:
    ensure_state_containers(state)
    window = state["ids"].setdefault(signal, {})
    window.setdefault(key, [])
    window[key].append(now_utc_iso())
    window[key] = window[key][-200:]


def ids_evaluate_and_respond(cfg: Dict[str, Any], state: Dict[str, Any]) -> List[Dict[str, Any]]:
    ensure_state_containers(state)
    ids_cfg = cfg.get("defense", {}).get("ids", {})
    if not bool(ids_cfg.get("enabled", True)):
        return []

    _prune_window(state["ids"]["scan_window"], minutes=int(ids_cfg.get("window_minutes", 2)))
    _prune_window(state["ids"]["bruteforce_window"], minutes=int(ids_cfg.get("window_minutes", 2)))
    _prune_window(state["ids"]["ddos_window"], minutes=int(ids_cfg.get("window_minutes", 2)))

    actions: List[Dict[str, Any]] = []
    scan_thr = int(ids_cfg.get("scan_threshold", 25))
    bf_thr = int(ids_cfg.get("bruteforce_threshold", 10))
    ddos_thr = int(ids_cfg.get("ddos_threshold", 3))
    auto_block = bool(ids_cfg.get("auto_block_sources", True))

    for src, events in list(state["ids"]["scan_window"].items()):
        if len(events) >= scan_thr:
            actions.append({"action": "ALERT", "type": "PORT_SCAN_DETECTED", "src": src, "count": len(events)})
            if auto_block:
                actions.append({"action": "BLOCK_SOURCE", "src": src, "reason": "Port scan threshold exceeded"})
            state["ids"]["scan_window"].pop(src, None)

    for src, events in list(state["ids"]["bruteforce_window"].items()):
        if len(events) >= bf_thr:
            actions.append({"action": "ALERT", "type": "BRUTE_FORCE_DETECTED", "src": src, "count": len(events)})
            if auto_block:
                actions.append({"action": "BLOCK_SOURCE", "src": src, "reason": "Brute force threshold exceeded"})
            state["ids"]["bruteforce_window"].pop(src, None)

    for src, events in list(state["ids"]["ddos_window"].items()):
        if len(events) >= ddos_thr:
            actions.append({"action": "ALERT", "type": "DDOS_PATTERN_DETECTED", "src": src, "count": len(events)})
            if auto_block:
                actions.append({"action": "BLOCK_SOURCE", "src": src, "reason": "DDoS pattern threshold exceeded"})
            state["ids"]["ddos_window"].pop(src, None)

    fw = cfg.get("defense", {}).get("firewall", {})
    fw.setdefault("blocked_sources", [])
    blocked_sources = set(str(x) for x in fw.get("blocked_sources", []))

    for a in actions:
        if a["action"] == "BLOCK_SOURCE":
            src = a["src"]
            if src not in blocked_sources:
                fw["blocked_sources"].append(src)
                blocked_sources.add(src)
                append_log(
                    LogEvent(
                        ts=now_utc_iso(),
                        category="DEFENSE",
                        event_type="IDS_AUTO_BLOCK",
                        actor="ids",
                        target="firewall",
                        outcome="INFO",
                        severity=2,
                        details={"src": src, "reason": a.get("reason", "")},
                    )
                )

        if a["action"] == "ALERT":
            cid = new_correlation_id()
            add_alert(
                state,
                alert_type=a["type"],
                severity=7,
                title=a["type"].replace("_", " ").title(),
                src=a["src"],
                dst="multiple",
                correlation_id=cid,
                details={"count": a.get("count", 0)},
            )
            append_log(
                LogEvent(
                    ts=now_utc_iso(),
                    category="SYSTEM",
                    event_type="IDS_ALERT",
                    actor="ids",
                    target="siem",
                    outcome="INFO",
                    severity=3,
                    details={"alert_type": a["type"], "src": a["src"], "count": a.get("count", 0), "correlation_id": cid},
                )
            )

    return actions


def firewall_source_allows(cfg: Dict[str, Any], source: str) -> bool:
    fw = cfg.get("defense", {}).get("firewall", {})
    if not bool(fw.get("enabled", True)):
        return True
    blocked_sources = set(str(x) for x in fw.get("blocked_sources", []))
    return source not in blocked_sources


def get_host_metrics(state: Dict[str, Any], host: str) -> Dict[str, Any]:
    ensure_state_containers(state)
    hosts = state["metrics"]["hosts"]
    if host not in hosts:
        hosts[host] = {
            "cpu_pct": random.randint(5, 15),
            "mem_pct": random.randint(20, 35),
            "service_health": 100,
            "bandwidth_util_pct": random.randint(1, 10),
            "last_updated_utc": now_utc_iso(),
        }
    return hosts[host]


def tick_metrics(cfg: Dict[str, Any], state: Dict[str, Any], network: Dict[str, Any]) -> None:
    ensure_state_containers(state)
    ddos = state.get("ddos", {}).get("current_rps", {})
    capacity_default = int(cfg.get("simulation", {}).get("ddos", {}).get("max_capacity_rps", 1200))

    for host in network.get("systems", {}).keys():
        m = get_host_metrics(state, host)
        current_rps = int(ddos.get(host, 0))
        capacity = int(network["systems"][host].get("capacity_rps", capacity_default))

        overload_ratio = 0.0
        if capacity > 0:
            overload_ratio = max(0.0, (current_rps - capacity) / float(capacity))

        cpu = int(m.get("cpu_pct", 10))
        bw = int(m.get("bandwidth_util_pct", 10))

        cpu = clamp(int(cpu + overload_ratio * 60 + random.randint(-2, 2)), 1, 100)
        bw = clamp(int(bw + overload_ratio * 70 + random.randint(-2, 2)), 1, 100)

        health = int(m.get("service_health", 100))
        if overload_ratio > 0:
            health = clamp(int(health - overload_ratio * 35 - random.randint(0, 3)), 0, 100)
        else:
            health = clamp(int(health + random.randint(0, 2)), 0, 100)

        m["cpu_pct"] = cpu
        m["bandwidth_util_pct"] = bw
        m["service_health"] = health
        m["last_updated_utc"] = now_utc_iso()

    mitigation = cfg.get("defense", {}).get("ddos_mitigation", {})
    if bool(mitigation.get("enabled", True)):
        decay = float(mitigation.get("decay_factor", 0.55))
    else:
        decay = 0.65

    for host in list(ddos.keys()):
        ddos[host] = max(0, int(ddos[host] * decay))

