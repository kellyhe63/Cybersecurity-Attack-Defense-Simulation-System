from __future__ import annotations

import random
import sys
from typing import Any, Dict, List, Optional

from sim_attacks import simulate_bruteforce, simulate_ddos, simulate_port_scan, simulate_sql_injection
from sim_core import export_risk_report, human_ts, load_config, read_logs, save_config, update_risk_state
from sim_defenses import block_port, configure_bruteforce, set_firewall_enabled, unblock_port
from sim_virtual import build_virtual_network, init_runtime_state


# Console input helpers
def prompt_str(prompt: str, *, allow_empty: bool = False) -> str:
    """Read a non-empty string (unless allow_empty is True)."""
    while True:
        try:
            s = input(prompt).strip()
        except (EOFError, KeyboardInterrupt):
            print("\nInput cancelled.")
            return ""

        if s or allow_empty:
            return s
        print("Please enter a value.")


def prompt_int(prompt: str, *, lo: Optional[int] = None, hi: Optional[int] = None) -> Optional[int]:
    """Read an integer with optional bounds; returns None if user cancels."""
    while True:
        s = prompt_str(prompt, allow_empty=True)
        if s == "":
            return None
        try:
            n = int(s)
        except ValueError:
            print("Invalid integer. Try again.")
            continue
        if lo is not None and n < lo:
            print(f"Value must be >= {lo}.")
            continue
        if hi is not None and n > hi:
            print(f"Value must be <= {hi}.")
            continue
        return n


def prompt_choice(prompt: str, options: List[str]) -> Optional[str]:
    """Let user choose from numbered options; returns selected option or None."""
    if not options:
        return None
    while True:
        print(prompt)
        for i, opt in enumerate(options, start=1):
            print(f"  {i}. {opt}")
        n = prompt_int("Select number (Enter to cancel): ", lo=1, hi=len(options))
        if n is None:
            return None
        return options[n - 1]

# Status and reporting
def print_banner() -> None:
    print("=" * 70)
    print("Cybersecurity Attack & Defense Simulation System (OFFLINE, SAFE)")
    print("COMP9001 Final Project - Pure Python (built-in modules only)")
    print("=" * 70)
    print("This is a simulation. No real network actions are performed.\n")


def show_system_status(cfg: Dict[str, Any], state: Dict[str, Any], network: Dict[str, Any]) -> None:
    update_risk_state(state)
    fw = cfg.get("defense", {}).get("firewall", {})
    bf = cfg.get("defense", {}).get("bruteforce", {})
    dd = state.get("ddos", {}).get("current_rps", {})

    print("\n--- System Status ---")
    print(f"Risk Level: {state['risk']['last_level']} (score={state['risk']['last_score']})")
    print(f"Firewall: {'ON' if fw.get('enabled', True) else 'OFF'}")
    print(f"Blocked Ports: {sorted(set(int(p) for p in fw.get('blocked_ports', [])))}")
    print(
        "Brute Force Protection: "
        + ("ON" if bf.get("enabled", True) else "OFF")
        + f"  (max_attempts={bf.get('max_attempts', 5)}, lockout={bf.get('lockout_seconds', 45)}s)"
    )

    print("\nVirtual Network:")
    for name, sysinfo in network["systems"].items():
        ports = sorted(int(p) for p in sysinfo["services"].keys())
        rps = int(dd.get(name, 0))
        print(f"- {name} ({sysinfo.get('role', 'Unknown')}): open_ports={ports}  ddos_rps={rps}")
    print()


def show_logs_tail(lines: int = 15) -> None:
    logs = read_logs(max_lines=max(50, lines))
    tail = logs[-lines:]
    if not tail:
        print("\n(No logs yet.)\n")
        return

    print("\n--- Recent Logs ---")
    for r in tail:
        ts = human_ts(str(r.get("ts", "")))
        cat = str(r.get("category", "SYSTEM"))
        et = str(r.get("event_type", "EVENT"))
        actor = str(r.get("actor", "unknown"))
        target = str(r.get("target", "unknown"))
        outcome = str(r.get("outcome", "INFO"))
        sev = str(r.get("severity", ""))
        print(f"{ts}  [{cat}] {et}  actor={actor} target={target} outcome={outcome} sev={sev}")
    print()

# Menu actions
def action_port_scan(cfg: Dict[str, Any], network: Dict[str, Any]) -> None:
    attacker = prompt_str("Attacker name (e.g., red-team): ") or "red-team"
    target = prompt_choice("Select target system:", list(network["systems"].keys()))
    if not target:
        return

    mode = prompt_choice("Port scan mode:", ["Quick scan (common ports)", "Custom ports"])
    if not mode:
        return

    if mode.startswith("Quick"):
        ports = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306, 3389, 5432, 6379]
    else:
        raw = prompt_str("Enter ports (comma-separated, e.g., 22,80,443): ")
        ports = []
        for part in raw.split(","):
            part = part.strip()
            if not part:
                continue
            try:
                p = int(part)
            except ValueError:
                continue
            if 1 <= p <= 65535:
                ports.append(p)
        ports = sorted(set(ports))
        if not ports:
            print("No valid ports provided.\n")
            return

    result = simulate_port_scan(cfg, network, attacker, target, ports)
    if not result.get("ok"):
        print(f"Error: {result.get('error')}\n")
        return

    print("\n--- Port Scan Result (SIMULATED) ---")
    print(f"Target: {target}")
    print(f"Open ports: {result['open_ports']}")
    print(f"Blocked by firewall: {result['blocked_ports']}")
    print(f"Closed ports (count): {result['closed_count']}\n")


def action_bruteforce(cfg: Dict[str, Any], state: Dict[str, Any], network: Dict[str, Any]) -> None:
    attacker = prompt_str("Attacker name (e.g., botnet-1): ") or "botnet-1"
    target = prompt_choice("Select target system:", list(network["systems"].keys()))
    if not target:
        return

    usernames = sorted(list(network["systems"][target]["accounts"].keys()))
    username = prompt_choice("Select username:", usernames + ["(custom)"])
    if not username:
        return
    if username == "(custom)":
        username = prompt_str("Enter username: ")
        if not username:
            return

    preset = prompt_choice("Choose wordlist:", ["Tiny common list", "Randomized list (demo)", "Custom (comma-separated)"])
    if not preset:
        return

    if preset.startswith("Tiny"):
        wordlist = ["123456", "password", "admin", "qwerty", "letmein", "password1", "admin123", "guest", "devpass"]
    elif preset.startswith("Randomized"):
        base = ["spring", "summer", "autumn", "winter", "welcome", "comp9001", "secure", "login", "pass", "admin"]
        wordlist = []
        for _ in range(18):
            wordlist.append(random.choice(base) + str(random.randint(0, 999)))
        wordlist += ["password1", "admin123", "backup2026"]
        random.shuffle(wordlist)
    else:
        raw = prompt_str("Enter guesses (comma-separated): ")
        wordlist = [w.strip() for w in raw.split(",") if w.strip()]
        if not wordlist:
            print("No guesses provided.\n")
            return

    result = simulate_bruteforce(cfg, state, network, attacker, target, username, wordlist)
    if not result.get("ok"):
        print(f"Error: {result.get('error')}\n")
        return

    print("\n--- Brute Force Result (SIMULATED) ---")
    print(f"Target: {target}  Username: {username}")
    if result.get("success"):
        print(f"Outcome: SUCCESS (password found in {result.get('attempts')} attempts)")
        print(f"Recovered password (simulated): {result.get('password')}")
    else:
        print(f"Outcome: FAIL/BLOCKED  Reason: {result.get('reason')}")
        if "attempts" in result:
            print(f"Attempts: {result.get('attempts')}")
    print()


def action_ddos(cfg: Dict[str, Any], state: Dict[str, Any], network: Dict[str, Any]) -> None:
    attacker = prompt_str("Attacker name (e.g., ddos-botnet): ") or "ddos-botnet"
    target = prompt_choice("Select target system:", list(network["systems"].keys()))
    if not target:
        return

    duration = prompt_int("Duration seconds (1-60): ", lo=1, hi=60)
    if duration is None:
        return
    intensity = prompt_int("Intensity RPS (10-10000): ", lo=10, hi=10000)
    if intensity is None:
        return

    result = simulate_ddos(cfg, state, attacker, target, duration, intensity)
    print("\n--- DDoS Result (SIMULATED) ---")
    print(f"Target: {target}")
    print(f"Capacity: {result['capacity_rps']} rps")
    print(f"Peak load: {result['peak_rps']} rps")
    print(f"Service overwhelmed: {'YES' if result['overwhelmed'] else 'NO'}")
    print(f"Current load after decay: {result['new_rps']} rps\n")


def action_sql_injection(cfg: Dict[str, Any], network: Dict[str, Any]) -> None:
    attacker = prompt_str("Attacker name (e.g., web-attacker): ") or "web-attacker"
    target = prompt_choice("Select target system:", list(network["systems"].keys()))
    if not target:
        return

    print("\nExample injection input for demo:")
    print("  ' OR '1'='1")
    print("  alice' UNION SELECT * FROM secrets --\n")

    input_value = prompt_str("Enter a username input value: ")
    if not input_value:
        return

    result = simulate_sql_injection(cfg, network, attacker, target, input_value)
    if not result.get("ok"):
        print(f"Error: {result.get('error')}\n")
        return

    print("\n--- SQL Injection Result (SIMULATED) ---")
    print(f"Suspicious pattern detected: {'YES' if result['suspicious'] else 'NO'}")
    print(f"Impact: {result['impact']}")
    print("\nVulnerable query example (DO NOT USE IN REAL SYSTEMS):")
    print(result["vulnerable_query_example"])
    print("\nSafe query example:")
    print(result["safe_query_example"])
    if result["exposed_rows_preview"]:
        print("\nExposed rows preview (simulated):")
        for row in result["exposed_rows_preview"]:
            print(f"  {row}")
    print()


def action_toggle_firewall(cfg: Dict[str, Any]) -> None:
    current = bool(cfg.get("defense", {}).get("firewall", {}).get("enabled", True))
    set_firewall_enabled(cfg, not current)
    print(f"\nFirewall is now {'ON' if not current else 'OFF'}.\n")


def action_manage_ports(cfg: Dict[str, Any]) -> None:
    fw = cfg.get("defense", {}).get("firewall", {})
    blocked = sorted(set(int(p) for p in fw.get("blocked_ports", [])))
    print(f"\nCurrent blocked ports: {blocked}\n")

    choice = prompt_choice("Port management:", ["Block a port", "Unblock a port"])
    if not choice:
        return

    port = prompt_int("Enter port number (1-65535): ", lo=1, hi=65535)
    if port is None:
        return

    if choice.startswith("Block"):
        block_port(cfg, port)
        print(f"\nPort {port} blocked.\n")
    else:
        unblock_port(cfg, port)
        print(f"\nPort {port} unblocked.\n")


def action_configure_bruteforce(cfg: Dict[str, Any]) -> None:
    bf = cfg.get("defense", {}).get("bruteforce", {})
    print("\n--- Brute Force Protection Settings ---")
    print(f"Enabled: {bf.get('enabled', True)}")
    print(f"Max attempts: {bf.get('max_attempts', 5)}")
    print(f"Lockout seconds: {bf.get('lockout_seconds', 45)}\n")

    enabled_choice = prompt_choice("Enable protection?", ["Yes", "No"])
    if not enabled_choice:
        return
    enabled = enabled_choice == "Yes"

    max_attempts = prompt_int("Max attempts before lockout (1-20): ", lo=1, hi=20)
    if max_attempts is None:
        return
    lockout = prompt_int("Lockout duration seconds (5-600): ", lo=5, hi=600)
    if lockout is None:
        return

    configure_bruteforce(cfg, enabled, max_attempts, lockout)
    print("\nBrute force protection updated.\n")

# Main program loop
def main() -> int:
    print_banner()

    cfg = load_config()
    state = init_runtime_state(cfg)
    network = build_virtual_network()

    menu = [
        "View system status",
        "Simulate attack: Port scanning",
        "Simulate attack: Brute force password cracking",
        "Simulate attack: DDoS traffic attack",
        "Simulate attack: Simple SQL injection",
        "Defense: Toggle firewall ON/OFF",
        "Defense: Block/Unblock dangerous port",
        "Defense: Configure brute force protection",
        "View recent logs",
        "Export risk report (JSON)",
        "Save config and exit",
    ]

    while True:
        update_risk_state(state)
        print("=== Main Menu ===")
        print(f"Current risk: {state['risk']['last_level']} (score={state['risk']['last_score']})")
        for i, item in enumerate(menu, start=1):
            print(f"{i}. {item}")

        choice = prompt_int("Select option: ", lo=1, hi=len(menu))
        if choice is None:
            print("\nExiting (no selection). Saving config.\n")
            save_config(cfg)
            return 0

        if choice == 1:
            show_system_status(cfg, state, network)
        elif choice == 2:
            action_port_scan(cfg, network)
        elif choice == 3:
            action_bruteforce(cfg, state, network)
        elif choice == 4:
            action_ddos(cfg, state, network)
        elif choice == 5:
            action_sql_injection(cfg, network)
        elif choice == 6:
            action_toggle_firewall(cfg)
            save_config(cfg)
        elif choice == 7:
            action_manage_ports(cfg)
            save_config(cfg)
        elif choice == 8:
            action_configure_bruteforce(cfg)
            save_config(cfg)
        elif choice == 9:
            lines = prompt_int("How many lines to show? (5-50): ", lo=5, hi=50)
            if lines is None:
                continue
            show_logs_tail(lines=lines)
        elif choice == 10:
            report_path = export_risk_report(state)
            if report_path:
                print(f"\nRisk report exported: {report_path}\n")
        elif choice == 11:
            print("\nSaving config and exiting...\n")
            save_config(cfg)
            return 0


if __name__ == "__main__":
    if "--console" in sys.argv:
        raise SystemExit(main())
    try:
        from sim_gui import run_gui

        run_gui()
    except ModuleNotFoundError as e:
        print("GUI startup failed: Missing Tkinter-related modules (your Python may not include tkinter/_tkinter).")
        print(f"wrong information: {e}")
        print("\nOptional Solutions:")
        print("- macOS (python.org package): Tkinter is pre-installed. Use /usr/local/bin/python3.")
        print("- Homebrew Python: May require installing tk support (the Python installed via brew usually works; if not, please check Tcl/Tk).")
        print("- Use CLI version: python3 cybersecurity_simulator.py --console")
        raise SystemExit(1)
    except Exception as e:
        print("GUI failed to start. Please run in terminal for full error details.")
        print("  python3 cybersecurity_simulator.py")
        print(f"\nwrong information: {e}")
        print("\nUse CLI version: python3 cybersecurity_simulator.py --console")
        raise SystemExit(1)
