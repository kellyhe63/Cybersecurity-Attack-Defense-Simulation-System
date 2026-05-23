from __future__ import annotations

import tkinter as tk
from tkinter import messagebox, ttk
from tkinter.scrolledtext import ScrolledText
from typing import Any, Dict, List, Optional, Tuple

from sim_attacks import simulate_bruteforce, simulate_ddos, simulate_port_scan, simulate_sql_injection
from sim_core import export_risk_report, human_ts, load_config, read_logs, save_config, update_risk_state
from sim_defenses import block_port, configure_bruteforce, isolate_host, patch_host, rotate_passwords, set_firewall_enabled, unblock_port
from sim_engine import get_host_metrics, tick_metrics
from sim_virtual import build_virtual_network, init_runtime_state


def _safe_int(value: str, default: int) -> int:
    try:
        return int(value.strip())
    except Exception:
        return default


def _parse_ports_csv(s: str) -> List[int]:
    ports: List[int] = []
    for part in s.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            p = int(part)
        except ValueError:
            continue
        if 1 <= p <= 65535:
            ports.append(p)
    return sorted(set(ports))


class SimulatorGUI:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Cybersecurity Attack & Defense Simulation System (OFFLINE)")
        self.root.geometry("1020x680")
        self.root.minsize(940, 620)

        self.cfg = load_config()
        self.state = init_runtime_state(self.cfg)
        self.network = build_virtual_network()

        self.system_names = list(self.network["systems"].keys())
        self.selected_host: str = self.system_names[0] if self.system_names else ""

        self._build_style()
        self._build_layout()
        self.refresh_all()
        self._start_engine_loop()

    def _build_style(self) -> None:
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure("Title.TLabel", font=("Helvetica", 16, "bold"))
        style.configure("Subtitle.TLabel", font=("Helvetica", 11))
        style.configure("Danger.TLabel", foreground="#b00020", font=("Helvetica", 11, "bold"))
        style.configure("Ok.TLabel", foreground="#0b6b0b", font=("Helvetica", 11, "bold"))

    def _build_layout(self) -> None:
        header = ttk.Frame(self.root, padding=12)
        header.pack(fill="x")

        ttk.Label(header, text="Cybersecurity Attack & Defense Simulation", style="Title.TLabel").pack(anchor="w")
        ttk.Label(
            header,
            text="Offline simulation only. No real network requests. Pure Python built-in modules.",
            style="Subtitle.TLabel",
        ).pack(anchor="w", pady=(4, 0))

        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=12, pady=12)

        self.tab_dashboard = ttk.Frame(self.notebook)
        self.tab_topology = ttk.Frame(self.notebook)
        self.tab_attacks = ttk.Frame(self.notebook)
        self.tab_defenses = ttk.Frame(self.notebook)
        self.tab_siem = ttk.Frame(self.notebook)
        self.tab_scenarios = ttk.Frame(self.notebook)
        self.tab_logs = ttk.Frame(self.notebook)

        self.notebook.add(self.tab_dashboard, text="Dashboard")
        self.notebook.add(self.tab_topology, text="Topology")
        self.notebook.add(self.tab_attacks, text="Attacks")
        self.notebook.add(self.tab_defenses, text="Defenses")
        self.notebook.add(self.tab_siem, text="SIEM")
        self.notebook.add(self.tab_scenarios, text="Scenarios")
        self.notebook.add(self.tab_logs, text="Logs")

        self._build_dashboard_tab()
        self._build_topology_tab()
        self._build_attacks_tab()
        self._build_defenses_tab()
        self._build_siem_tab()
        self._build_scenarios_tab()
        self._build_logs_tab()

    def _start_engine_loop(self) -> None:
        def _tick() -> None:
            try:
                tick_metrics(self.cfg, self.state, self.network)
                self._refresh_topology_metrics()
                self._refresh_siem_alerts()
                self.refresh_all()
            finally:
                self.root.after(900, _tick)

        self.root.after(900, _tick)

    def _build_dashboard_tab(self) -> None:
        outer = ttk.Frame(self.tab_dashboard, padding=10)
        outer.pack(fill="both", expand=True)

        top = ttk.Frame(outer)
        top.pack(fill="x")

        self.risk_label = ttk.Label(top, text="Risk: -")
        self.risk_label.pack(side="left")

        ttk.Button(top, text="Refresh", command=self.refresh_all).pack(side="right")

        mid = ttk.Frame(outer)
        mid.pack(fill="both", expand=True, pady=(10, 0))

        self.status_text = ScrolledText(mid, height=18, wrap="word")
        self.status_text.pack(fill="both", expand=True)
        self.status_text.configure(state="disabled")

    def _build_topology_tab(self) -> None:
        outer = ttk.Frame(self.tab_topology, padding=10)
        outer.pack(fill="both", expand=True)

        top = ttk.Frame(outer)
        top.pack(fill="x")

        self.topology_title = ttk.Label(top, text="Selected host: -", style="Subtitle.TLabel")
        self.topology_title.pack(side="left")
        ttk.Button(top, text="Refresh", command=self._redraw_topology).pack(side="right")

        pane = ttk.Panedwindow(outer, orient="horizontal")
        pane.pack(fill="both", expand=True, pady=(10, 0))

        left = ttk.Frame(pane)
        right = ttk.Frame(pane, padding=(10, 0, 0, 0))
        pane.add(left, weight=3)
        pane.add(right, weight=2)

        self.topology_canvas = tk.Canvas(left, background="#0f172a", highlightthickness=0)
        self.topology_canvas.pack(fill="both", expand=True)
        self.topology_canvas.bind("<Button-1>", self._on_topology_click)

        info = ttk.Labelframe(right, text="Host Metrics", padding=10)
        info.pack(fill="both", expand=True)

        self.metric_labels: Dict[str, ttk.Label] = {}
        for i, key in enumerate(["ip", "role", "subnet", "os", "patch_score"]):
            ttk.Label(info, text=key + ":").grid(row=i, column=0, sticky="w", pady=(0, 6))
            lbl = ttk.Label(info, text="-")
            lbl.grid(row=i, column=1, sticky="w", pady=(0, 6))
            self.metric_labels[key] = lbl

        ttk.Separator(info).grid(row=5, column=0, columnspan=2, sticky="ew", pady=(6, 10))

        self.pb_health = ttk.Progressbar(info, maximum=100)
        self.pb_cpu = ttk.Progressbar(info, maximum=100)
        self.pb_bw = ttk.Progressbar(info, maximum=100)

        ttk.Label(info, text="service_health:").grid(row=6, column=0, sticky="w", pady=(0, 6))
        self.pb_health.grid(row=6, column=1, sticky="ew", pady=(0, 6))
        ttk.Label(info, text="cpu_pct:").grid(row=7, column=0, sticky="w", pady=(0, 6))
        self.pb_cpu.grid(row=7, column=1, sticky="ew", pady=(0, 6))
        ttk.Label(info, text="bandwidth_util:").grid(row=8, column=0, sticky="w")
        self.pb_bw.grid(row=8, column=1, sticky="ew")

        ttk.Separator(info).grid(row=9, column=0, columnspan=2, sticky="ew", pady=(10, 10))

        actions = ttk.Labelframe(info, text="Incident Response Actions", padding=8)
        actions.grid(row=10, column=0, columnspan=2, sticky="ew")
        actions.columnconfigure(0, weight=1)
        actions.columnconfigure(1, weight=1)

        ttk.Button(actions, text="Isolate host", command=self.ir_isolate_selected).grid(row=0, column=0, sticky="ew", padx=(0, 6))
        ttk.Button(actions, text="Restore host", command=self.ir_restore_selected).grid(row=0, column=1, sticky="ew")
        ttk.Button(actions, text="Apply patch", command=self.ir_patch_selected).grid(row=1, column=0, sticky="ew", padx=(0, 6), pady=(8, 0))
        ttk.Button(actions, text="Rotate passwords", command=self.ir_rotate_passwords_selected).grid(row=1, column=1, sticky="ew", pady=(8, 0))

        info.columnconfigure(1, weight=1)

        self._topology_nodes: Dict[str, Tuple[int, int, int]] = {}
        self._redraw_topology()

    def _redraw_topology(self) -> None:
        c = self.topology_canvas
        c.delete("all")
        self._topology_nodes.clear()

        w = max(600, int(c.winfo_width() or 900))
        h = max(420, int(c.winfo_height() or 520))

        bands = [
            ("DMZ", 0, int(h * 0.33), "#111827"),
            ("INTERNAL", int(h * 0.33), int(h * 0.66), "#0b1220"),
            ("ENDPOINT", int(h * 0.66), h, "#09111f"),
        ]
        for name, y0, y1, color in bands:
            c.create_rectangle(0, y0, w, y1, fill=color, outline="")
            c.create_text(12, y0 + 14, anchor="w", fill="#94a3b8", text=name, font=("Helvetica", 11, "bold"))

        placement = {
            "dmz": (int(w * 0.28), int(h * 0.18)),
            "internal": (int(w * 0.55), int(h * 0.5)),
            "endpoint": (int(w * 0.28), int(h * 0.82)),
        }

        links = self.network.get("topology", {}).get("links", [])
        for link in links:
            src = str(link.get("src"))
            dst = str(link.get("dst"))
            if src == "internet":
                continue
            if src not in self.network["systems"] or dst not in self.network["systems"]:
                continue
            x1, y1 = placement.get(self.network["systems"][src].get("subnet", ""), (100, 100))
            x2, y2 = placement.get(self.network["systems"][dst].get("subnet", ""), (200, 200))
            c.create_line(x1, y1, x2, y2, fill="#334155", width=2)

        for host, info in self.network["systems"].items():
            subnet = str(info.get("subnet", "internal"))
            x, y = placement.get(subnet, (int(w * 0.5), int(h * 0.5)))
            jitter_x = (hash(host) % 80) - 40
            jitter_y = ((hash(host[::-1]) % 60) - 30)
            x += jitter_x
            y += jitter_y

            m = get_host_metrics(self.state, host)
            health = int(m.get("service_health", 100))
            if bool(info.get("isolated", False)):
                fill = "#64748b"
            else:
                fill = "#16a34a" if health >= 80 else ("#f59e0b" if health >= 45 else "#dc2626")

            r = 22
            node_id = c.create_oval(x - r, y - r, x + r, y + r, fill=fill, outline="#0f172a", width=2)
            c.create_text(x, y + 36, text=host, fill="#e2e8f0", font=("Helvetica", 10, "bold"))
            self._topology_nodes[host] = (x, y, node_id)

        if self.selected_host:
            self._highlight_selected_host()

    def _highlight_selected_host(self) -> None:
        c = self.topology_canvas
        for host, (x, y, _nid) in self._topology_nodes.items():
            if host == self.selected_host:
                c.create_oval(x - 28, y - 28, x + 28, y + 28, outline="#38bdf8", width=2)
                break

    def _on_topology_click(self, event: tk.Event) -> None:
        x = int(event.x)
        y = int(event.y)
        best: Optional[Tuple[str, int]] = None
        for host, (hx, hy, _nid) in self._topology_nodes.items():
            d2 = (hx - x) * (hx - x) + (hy - y) * (hy - y)
            if best is None or d2 < best[1]:
                best = (host, d2)
        if best and best[1] <= 45 * 45:
            self.selected_host = best[0]
            self._apply_selected_host_to_controls()
            self._refresh_topology_metrics()
            self._redraw_topology()

    def _apply_selected_host_to_controls(self) -> None:
        if not self.selected_host:
            return
        for cb in [getattr(self, "ps_target", None), getattr(self, "bf_target", None), getattr(self, "dd_target", None), getattr(self, "si_target", None)]:
            if cb is None:
                continue
            try:
                cb.set(self.selected_host)
            except Exception:
                pass
        try:
            self._refresh_bf_usernames()
        except Exception:
            pass

    def _refresh_topology_metrics(self) -> None:
        if not hasattr(self, "topology_title"):
            return
        host = self.selected_host
        if not host or host not in self.network["systems"]:
            self.topology_title.configure(text="Selected host: -")
            return

        info = self.network["systems"][host]
        self.topology_title.configure(text=f"Selected host: {host}")
        self.metric_labels["ip"].configure(text=str(info.get("ip", "-")))
        self.metric_labels["role"].configure(text=str(info.get("role", "-")))
        self.metric_labels["subnet"].configure(text=str(info.get("subnet", "-")))
        osinfo = info.get("os", {}) or {}
        self.metric_labels["os"].configure(text=f"{osinfo.get('name', '-')}, {osinfo.get('version', '-')}")
        patch = info.get("patch_level", {}) or {}
        self.metric_labels["patch_score"].configure(text=str(patch.get("score", "-")))

        m = get_host_metrics(self.state, host)
        self.pb_health["value"] = int(m.get("service_health", 100))
        self.pb_cpu["value"] = int(m.get("cpu_pct", 0))
        self.pb_bw["value"] = int(m.get("bandwidth_util_pct", 0))

    def _build_attacks_tab(self) -> None:
        outer = ttk.Frame(self.tab_attacks, padding=10)
        outer.pack(fill="both", expand=True)

        pane = ttk.Panedwindow(outer, orient="horizontal")
        pane.pack(fill="both", expand=True)

        left = ttk.Frame(pane, padding=(0, 0, 10, 0))
        right = ttk.Frame(pane)
        pane.add(left, weight=3)
        pane.add(right, weight=2)

        self.attack_output = ScrolledText(right, wrap="word")
        self.attack_output.pack(fill="both", expand=True)

        self.attack_tabs = ttk.Notebook(left)
        self.attack_tabs.pack(fill="both", expand=True)

        self._attack_portscan_tab = ttk.Frame(self.attack_tabs, padding=10)
        self._attack_bruteforce_tab = ttk.Frame(self.attack_tabs, padding=10)
        self._attack_ddos_tab = ttk.Frame(self.attack_tabs, padding=10)
        self._attack_sqli_tab = ttk.Frame(self.attack_tabs, padding=10)

        self.attack_tabs.add(self._attack_portscan_tab, text="Port Scan")
        self.attack_tabs.add(self._attack_bruteforce_tab, text="Brute Force")
        self.attack_tabs.add(self._attack_ddos_tab, text="DDoS")
        self.attack_tabs.add(self._attack_sqli_tab, text="SQL Injection")

        self._build_attack_portscan()
        self._build_attack_bruteforce()
        self._build_attack_ddos()
        self._build_attack_sqli()

    def _build_siem_tab(self) -> None:
        outer = ttk.Frame(self.tab_siem, padding=10)
        outer.pack(fill="both", expand=True)

        top = ttk.Frame(outer)
        top.pack(fill="x")
        ttk.Button(top, text="Refresh", command=self._refresh_siem_alerts).pack(side="left")
        ttk.Button(top, text="Clear alerts (session)", command=self._clear_siem_alerts).pack(side="left", padx=(10, 0))

        pane = ttk.Panedwindow(outer, orient="horizontal")
        pane.pack(fill="both", expand=True, pady=(10, 0))

        left = ttk.Frame(pane)
        right = ttk.Frame(pane, padding=(10, 0, 0, 0))
        pane.add(left, weight=3)
        pane.add(right, weight=2)

        columns = ("ts", "alert_type", "severity", "src", "dst", "correlation_id", "title")
        self.alert_tree = ttk.Treeview(left, columns=columns, show="headings", height=14)
        for c in columns:
            self.alert_tree.heading(c, text=c)
            self.alert_tree.column(c, width=140, anchor="w")
        self.alert_tree.column("ts", width=170)
        self.alert_tree.column("severity", width=70, anchor="center")
        self.alert_tree.column("title", width=220)
        self.alert_tree.pack(fill="both", expand=True)

        chart_box = ttk.Labelframe(right, text="Alert Summary", padding=10)
        chart_box.pack(fill="both", expand=True)
        self.alert_chart = tk.Canvas(chart_box, background="#0b1220", highlightthickness=0, height=260)
        self.alert_chart.pack(fill="x")
        self.alert_stats = ScrolledText(chart_box, height=10, wrap="word")
        self.alert_stats.pack(fill="both", expand=True, pady=(10, 0))

    def _build_scenarios_tab(self) -> None:
        outer = ttk.Frame(self.tab_scenarios, padding=10)
        outer.pack(fill="both", expand=True)

        top = ttk.Frame(outer)
        top.pack(fill="x")
        ttk.Label(top, text="Scenario runner executes a safe offline chain for demo.").pack(side="left")
        ttk.Button(top, text="Run selected scenario", command=self._run_selected_scenario).pack(side="right")

        pane = ttk.Panedwindow(outer, orient="horizontal")
        pane.pack(fill="both", expand=True, pady=(10, 0))

        left = ttk.Frame(pane)
        right = ttk.Frame(pane, padding=(10, 0, 0, 0))
        pane.add(left, weight=2)
        pane.add(right, weight=3)

        self.scenario_list = tk.Listbox(left, height=10)
        self.scenario_list.pack(fill="both", expand=True)
        for name in [
            "External recon -> IDS alert -> auto-block source",
            "SQLi attempt -> WAF blocks -> SIEM alert",
            "Botnet DDoS -> mitigation autoscale -> service stabilizes",
        ]:
            self.scenario_list.insert("end", name)
        self.scenario_list.selection_set(0)

        self.scenario_output = ScrolledText(right, wrap="word")
        self.scenario_output.pack(fill="both", expand=True)

    def _clear_siem_alerts(self) -> None:
        self.state.setdefault("siem", {}).setdefault("alerts", [])
        self.state["siem"]["alerts"].clear()
        self._refresh_siem_alerts()

    def _refresh_siem_alerts(self) -> None:
        if not hasattr(self, "alert_tree"):
            return
        alerts = self.state.get("siem", {}).get("alerts", [])[-200:]
        for i in self.alert_tree.get_children():
            self.alert_tree.delete(i)
        for idx, a in enumerate(alerts, start=1):
            values = (
                human_ts(str(a.get("ts", ""))),
                str(a.get("alert_type", "")),
                str(a.get("severity", "")),
                str(a.get("src", "")),
                str(a.get("dst", "")),
                str(a.get("correlation_id", "")),
                str(a.get("title", "")),
            )
            self.alert_tree.insert("", "end", iid=str(idx), values=values)
        self._draw_alert_chart(alerts)

    def _draw_alert_chart(self, alerts: List[Dict[str, Any]]) -> None:
        c = self.alert_chart
        c.delete("all")
        w = int(c.winfo_width() or 380)
        h = int(c.winfo_height() or 260)
        c.create_rectangle(0, 0, w, h, fill="#0b1220", outline="")

        counts: Dict[str, int] = {}
        max_sev = 0
        for a in alerts:
            t = str(a.get("alert_type", "OTHER"))
            counts[t] = counts.get(t, 0) + 1
            try:
                max_sev = max(max_sev, int(a.get("severity", 0)))
            except Exception:
                pass

        top_types = sorted(counts.items(), key=lambda kv: kv[1], reverse=True)[:5]
        if not top_types:
            c.create_text(12, 12, anchor="nw", fill="#94a3b8", text="No alerts in session.")
            self.alert_stats.delete("1.0", "end")
            self.alert_stats.insert("end", "No alerts.\n")
            return

        bar_w = max(30, int((w - 40) / max(1, len(top_types))))
        max_count = max(v for _k, v in top_types)
        for i, (k, v) in enumerate(top_types):
            x0 = 20 + i * bar_w
            x1 = x0 + bar_w - 10
            bh = int((h - 60) * (v / float(max_count)))
            y0 = h - 30 - bh
            y1 = h - 30
            c.create_rectangle(x0, y0, x1, y1, fill="#38bdf8", outline="")
            c.create_text((x0 + x1) // 2, h - 18, text=k[:10], fill="#e2e8f0", font=("Helvetica", 9))
            c.create_text((x0 + x1) // 2, y0 - 10, text=str(v), fill="#e2e8f0", font=("Helvetica", 9, "bold"))

        lines = []
        lines.append(f"Total alerts (session): {len(alerts)}")
        lines.append(f"Max severity (session): {max_sev}")
        lines.append("")
        for k, v in top_types:
            lines.append(f"{k}: {v}")
        self.alert_stats.delete("1.0", "end")
        self.alert_stats.insert("end", "\n".join(lines) + "\n")

    def _run_selected_scenario(self) -> None:
        idxs = self.scenario_list.curselection()
        if not idxs:
            return
        name = self.scenario_list.get(idxs[0])
        self.scenario_output.insert("end", f"\n=== Running: {name} ===\n")
        self.scenario_output.see("end")

        if name.startswith("External recon"):
            self._scenario_external_recon()
        elif name.startswith("SQLi"):
            self._scenario_sqli_waf()
        else:
            self._scenario_ddos_mitigation()

    def _scenario_external_recon(self) -> None:
        self.ps_attacker.delete(0, "end")
        self.ps_attacker.insert(0, "red-team")
        self.ps_target.set("web-1")
        self.ps_mode.set("Custom ports")
        self.ps_ports.delete(0, "end")
        self.ps_ports.insert(0, ",".join(str(p) for p in range(1, 61)))
        self.ps_source_ip.delete(0, "end")
        self.ps_source_ip.insert(0, "203.0.113.10")
        self.run_port_scan()
        self.scenario_output.insert("end", "Port scan executed. IDS may generate alert + auto-block depending on thresholds.\n")
        self.scenario_output.see("end")

    def _scenario_sqli_waf(self) -> None:
        self.si_attacker.delete(0, "end")
        self.si_attacker.insert(0, "web-attacker")
        self.si_target.set("web-1")
        self.si_source_ip.delete(0, "end")
        self.si_source_ip.insert(0, "198.51.100.23")
        self.si_input.delete(0, "end")
        self.si_input.insert(0, "alice' UNION SELECT * FROM secrets --")
        self.run_sqli()
        self.scenario_output.insert("end", "SQL injection pattern submitted. WAF should block if enabled.\n")
        self.scenario_output.see("end")

    def _scenario_ddos_mitigation(self) -> None:
        self.dd_attacker.delete(0, "end")
        self.dd_attacker.insert(0, "ddos-botnet")
        self.dd_target.set("web-1")
        self.dd_source_ip.delete(0, "end")
        self.dd_source_ip.insert(0, "203.0.113.200")
        self.dd_duration.set("15")
        self.dd_intensity.set("6000")
        self.run_ddos()
        self.scenario_output.insert("end", "DDoS executed. Mitigation may rate-limit/autoscale depending on config.\n")
        self.scenario_output.see("end")

    def _build_attack_portscan(self) -> None:
        f = self._attack_portscan_tab

        ttk.Label(f, text="Attacker name:").grid(row=0, column=0, sticky="w")
        self.ps_attacker = ttk.Entry(f)
        self.ps_attacker.insert(0, "red-team")
        self.ps_attacker.grid(row=0, column=1, sticky="ew", padx=(8, 0))

        ttk.Label(f, text="Source IP:").grid(row=1, column=0, sticky="w", pady=(8, 0))
        self.ps_source_ip = ttk.Entry(f)
        self.ps_source_ip.insert(0, "203.0.113.10")
        self.ps_source_ip.grid(row=1, column=1, sticky="ew", padx=(8, 0), pady=(8, 0))

        ttk.Label(f, text="Target:").grid(row=2, column=0, sticky="w", pady=(8, 0))
        self.ps_target = ttk.Combobox(f, values=self.system_names, state="readonly")
        self.ps_target.current(0)
        self.ps_target.grid(row=2, column=1, sticky="ew", padx=(8, 0), pady=(8, 0))

        ttk.Label(f, text="Scan style:").grid(row=3, column=0, sticky="w", pady=(8, 0))
        self.ps_style = ttk.Combobox(f, values=["aggressive", "stealth"], state="readonly")
        self.ps_style.current(0)
        self.ps_style.grid(row=3, column=1, sticky="ew", padx=(8, 0), pady=(8, 0))

        ttk.Label(f, text="Mode:").grid(row=4, column=0, sticky="w", pady=(8, 0))
        self.ps_mode = ttk.Combobox(f, values=["Quick scan (common ports)", "Custom ports"], state="readonly")
        self.ps_mode.current(0)
        self.ps_mode.grid(row=4, column=1, sticky="ew", padx=(8, 0), pady=(8, 0))

        ttk.Label(f, text="Custom ports (CSV):").grid(row=5, column=0, sticky="w", pady=(8, 0))
        self.ps_ports = ttk.Entry(f)
        self.ps_ports.insert(0, "22,80,443,3306,3389")
        self.ps_ports.grid(row=5, column=1, sticky="ew", padx=(8, 0), pady=(8, 0))

        ttk.Button(f, text="Run Port Scan (Simulated)", command=self.run_port_scan).grid(row=6, column=0, columnspan=2, sticky="ew", pady=(14, 0))

        f.columnconfigure(1, weight=1)

    def _build_attack_bruteforce(self) -> None:
        f = self._attack_bruteforce_tab

        ttk.Label(f, text="Attacker name:").grid(row=0, column=0, sticky="w")
        self.bf_attacker = ttk.Entry(f)
        self.bf_attacker.insert(0, "botnet-1")
        self.bf_attacker.grid(row=0, column=1, sticky="ew", padx=(8, 0))

        ttk.Label(f, text="Source IP:").grid(row=1, column=0, sticky="w", pady=(8, 0))
        self.bf_source_ip = ttk.Entry(f)
        self.bf_source_ip.insert(0, "198.51.100.77")
        self.bf_source_ip.grid(row=1, column=1, sticky="ew", padx=(8, 0), pady=(8, 0))

        ttk.Label(f, text="Target:").grid(row=2, column=0, sticky="w", pady=(8, 0))
        self.bf_target = ttk.Combobox(f, values=self.system_names, state="readonly")
        self.bf_target.current(0)
        self.bf_target.grid(row=2, column=1, sticky="ew", padx=(8, 0), pady=(8, 0))
        self.bf_target.bind("<<ComboboxSelected>>", lambda _e: self._refresh_bf_usernames())

        ttk.Label(f, text="Username:").grid(row=3, column=0, sticky="w", pady=(8, 0))
        self.bf_username = ttk.Combobox(f, values=[], state="readonly")
        self.bf_username.grid(row=3, column=1, sticky="ew", padx=(8, 0), pady=(8, 0))

        ttk.Label(f, text="Wordlist preset:").grid(row=4, column=0, sticky="w", pady=(8, 0))
        self.bf_wordlist = ttk.Combobox(
            f,
            values=["Tiny common list", "Randomized list (demo)", "Custom (comma-separated)"],
            state="readonly",
        )
        self.bf_wordlist.current(0)
        self.bf_wordlist.grid(row=4, column=1, sticky="ew", padx=(8, 0), pady=(8, 0))

        ttk.Label(f, text="Custom guesses (CSV):").grid(row=5, column=0, sticky="w", pady=(8, 0))
        self.bf_custom = ttk.Entry(f)
        self.bf_custom.insert(0, "password,admin,admin123")
        self.bf_custom.grid(row=5, column=1, sticky="ew", padx=(8, 0), pady=(8, 0))

        ttk.Button(f, text="Run Brute Force (Simulated)", command=self.run_bruteforce).grid(row=6, column=0, columnspan=2, sticky="ew", pady=(14, 0))

        f.columnconfigure(1, weight=1)
        self._refresh_bf_usernames()

    def _build_attack_ddos(self) -> None:
        f = self._attack_ddos_tab

        ttk.Label(f, text="Attacker name:").grid(row=0, column=0, sticky="w")
        self.dd_attacker = ttk.Entry(f)
        self.dd_attacker.insert(0, "ddos-botnet")
        self.dd_attacker.grid(row=0, column=1, sticky="ew", padx=(8, 0))

        ttk.Label(f, text="Source IP:").grid(row=1, column=0, sticky="w", pady=(8, 0))
        self.dd_source_ip = ttk.Entry(f)
        self.dd_source_ip.insert(0, "203.0.113.200")
        self.dd_source_ip.grid(row=1, column=1, sticky="ew", padx=(8, 0), pady=(8, 0))

        ttk.Label(f, text="Target:").grid(row=2, column=0, sticky="w", pady=(8, 0))
        self.dd_target = ttk.Combobox(f, values=self.system_names, state="readonly")
        self.dd_target.current(0)
        self.dd_target.grid(row=2, column=1, sticky="ew", padx=(8, 0), pady=(8, 0))

        ttk.Label(f, text="Duration (sec):").grid(row=3, column=0, sticky="w", pady=(8, 0))
        self.dd_duration = ttk.Spinbox(f, from_=1, to=60)
        self.dd_duration.set("10")
        self.dd_duration.grid(row=3, column=1, sticky="ew", padx=(8, 0), pady=(8, 0))

        ttk.Label(f, text="Intensity (RPS):").grid(row=4, column=0, sticky="w", pady=(8, 0))
        self.dd_intensity = ttk.Spinbox(f, from_=10, to=10000, increment=10)
        self.dd_intensity.set("1500")
        self.dd_intensity.grid(row=4, column=1, sticky="ew", padx=(8, 0), pady=(8, 0))

        ttk.Button(f, text="Run DDoS (Simulated)", command=self.run_ddos).grid(row=5, column=0, columnspan=2, sticky="ew", pady=(14, 0))

        f.columnconfigure(1, weight=1)

    def _build_attack_sqli(self) -> None:
        f = self._attack_sqli_tab

        ttk.Label(f, text="Attacker name:").grid(row=0, column=0, sticky="w")
        self.si_attacker = ttk.Entry(f)
        self.si_attacker.insert(0, "web-attacker")
        self.si_attacker.grid(row=0, column=1, sticky="ew", padx=(8, 0))

        ttk.Label(f, text="Source IP:").grid(row=1, column=0, sticky="w", pady=(8, 0))
        self.si_source_ip = ttk.Entry(f)
        self.si_source_ip.insert(0, "198.51.100.23")
        self.si_source_ip.grid(row=1, column=1, sticky="ew", padx=(8, 0), pady=(8, 0))

        ttk.Label(f, text="Target:").grid(row=2, column=0, sticky="w", pady=(8, 0))
        self.si_target = ttk.Combobox(f, values=self.system_names, state="readonly")
        self.si_target.current(0)
        self.si_target.grid(row=2, column=1, sticky="ew", padx=(8, 0), pady=(8, 0))

        ttk.Label(f, text="Input value:").grid(row=3, column=0, sticky="w", pady=(8, 0))
        self.si_input = ttk.Entry(f)
        self.si_input.insert(0, "' OR '1'='1")
        self.si_input.grid(row=3, column=1, sticky="ew", padx=(8, 0), pady=(8, 0))

        hint = ttk.Label(f, text="Tip: try  alice' UNION SELECT * FROM secrets --")
        hint.grid(row=4, column=0, columnspan=2, sticky="w", pady=(8, 0))

        ttk.Button(f, text="Run SQL Injection (Simulated)", command=self.run_sqli).grid(row=5, column=0, columnspan=2, sticky="ew", pady=(14, 0))

        f.columnconfigure(1, weight=1)

    def _build_defenses_tab(self) -> None:
        outer = ttk.Frame(self.tab_defenses, padding=10)
        outer.pack(fill="both", expand=True)

        grid = ttk.Frame(outer)
        grid.pack(fill="both", expand=True)

        firewall_box = ttk.Labelframe(grid, text="Firewall", padding=10)
        bf_box = ttk.Labelframe(grid, text="Brute Force Protection", padding=10)
        firewall_box.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        bf_box.grid(row=0, column=1, sticky="nsew")

        grid.columnconfigure(0, weight=1)
        grid.columnconfigure(1, weight=1)
        grid.rowconfigure(0, weight=1)
        grid.rowconfigure(1, weight=1)

        self.fw_enabled_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(firewall_box, text="Enable firewall", variable=self.fw_enabled_var, command=self.apply_firewall_toggle).pack(anchor="w")

        ports_frame = ttk.Frame(firewall_box)
        ports_frame.pack(fill="both", expand=True, pady=(10, 0))

        ttk.Label(ports_frame, text="Blocked ports:").grid(row=0, column=0, sticky="w")
        self.blocked_ports_list = tk.Listbox(ports_frame, height=8)
        self.blocked_ports_list.grid(row=1, column=0, sticky="nsew", pady=(6, 0))

        buttons = ttk.Frame(ports_frame)
        buttons.grid(row=1, column=1, sticky="ns", padx=(10, 0), pady=(6, 0))

        ttk.Button(buttons, text="Block...", command=self.block_port_dialog).pack(fill="x")
        ttk.Button(buttons, text="Unblock selected", command=self.unblock_selected_port).pack(fill="x", pady=(8, 0))

        ports_frame.columnconfigure(0, weight=1)
        ports_frame.rowconfigure(1, weight=1)

        self.bf_enabled_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(bf_box, text="Enable protection", variable=self.bf_enabled_var).grid(row=0, column=0, columnspan=2, sticky="w")

        ttk.Label(bf_box, text="Max attempts:").grid(row=1, column=0, sticky="w", pady=(10, 0))
        self.bf_max_attempts = ttk.Spinbox(bf_box, from_=1, to=20)
        self.bf_max_attempts.grid(row=1, column=1, sticky="ew", pady=(10, 0))

        ttk.Label(bf_box, text="Lockout seconds:").grid(row=2, column=0, sticky="w", pady=(8, 0))
        self.bf_lockout = ttk.Spinbox(bf_box, from_=5, to=600, increment=5)
        self.bf_lockout.grid(row=2, column=1, sticky="ew", pady=(8, 0))

        ttk.Button(bf_box, text="Apply brute force settings", command=self.apply_bruteforce_settings).grid(row=3, column=0, columnspan=2, sticky="ew", pady=(14, 0))
        bf_box.columnconfigure(1, weight=1)

        adv = ttk.Labelframe(grid, text="Advanced Defenses (IDS / WAF / DDoS Mitigation)", padding=10)
        adv.grid(row=1, column=0, columnspan=2, sticky="nsew", pady=(10, 0))
        adv.columnconfigure(1, weight=1)
        adv.columnconfigure(3, weight=1)

        self.ids_enabled_var = tk.BooleanVar(value=True)
        self.ids_autoblock_var = tk.BooleanVar(value=True)
        self.waf_enabled_var = tk.BooleanVar(value=True)
        self.waf_block_var = tk.BooleanVar(value=True)
        self.ddm_enabled_var = tk.BooleanVar(value=True)
        self.ddm_autoscale_var = tk.BooleanVar(value=True)

        ttk.Checkbutton(adv, text="Enable IDS", variable=self.ids_enabled_var).grid(row=0, column=0, sticky="w")
        ttk.Checkbutton(adv, text="Auto-block sources", variable=self.ids_autoblock_var).grid(row=0, column=1, sticky="w")
        ttk.Checkbutton(adv, text="Enable WAF", variable=self.waf_enabled_var).grid(row=0, column=2, sticky="w")
        ttk.Checkbutton(adv, text="Block suspicious", variable=self.waf_block_var).grid(row=0, column=3, sticky="w")

        ttk.Label(adv, text="Scan threshold:").grid(row=1, column=0, sticky="w", pady=(8, 0))
        self.ids_scan_thr = ttk.Spinbox(adv, from_=5, to=200, increment=5)
        self.ids_scan_thr.grid(row=1, column=1, sticky="ew", pady=(8, 0))
        ttk.Label(adv, text="Brute threshold:").grid(row=1, column=2, sticky="w", pady=(8, 0))
        self.ids_bf_thr = ttk.Spinbox(adv, from_=3, to=200, increment=1)
        self.ids_bf_thr.grid(row=1, column=3, sticky="ew", pady=(8, 0))

        ttk.Label(adv, text="DDoS threshold:").grid(row=2, column=0, sticky="w", pady=(8, 0))
        self.ids_ddos_thr = ttk.Spinbox(adv, from_=1, to=20, increment=1)
        self.ids_ddos_thr.grid(row=2, column=1, sticky="ew", pady=(8, 0))
        ttk.Label(adv, text="DDoS rate limit (rps):").grid(row=2, column=2, sticky="w", pady=(8, 0))
        self.ddm_rate = ttk.Spinbox(adv, from_=100, to=10000, increment=100)
        self.ddm_rate.grid(row=2, column=3, sticky="ew", pady=(8, 0))

        ttk.Checkbutton(adv, text="Enable DDoS mitigation", variable=self.ddm_enabled_var).grid(row=3, column=0, sticky="w", pady=(8, 0))
        ttk.Checkbutton(adv, text="Auto-scale capacity", variable=self.ddm_autoscale_var).grid(row=3, column=1, sticky="w", pady=(8, 0))
        ttk.Label(adv, text="Max scale factor:").grid(row=3, column=2, sticky="w", pady=(8, 0))
        self.ddm_max_scale = ttk.Spinbox(adv, from_=1.0, to=5.0, increment=0.1)
        self.ddm_max_scale.grid(row=3, column=3, sticky="ew", pady=(8, 0))

        ttk.Label(adv, text="Blocked sources:").grid(row=4, column=0, sticky="w", pady=(10, 0))
        self.blocked_sources_list = tk.Listbox(adv, height=5)
        self.blocked_sources_list.grid(row=5, column=0, columnspan=3, sticky="nsew", pady=(6, 0))
        adv.rowconfigure(5, weight=1)

        bs_btns = ttk.Frame(adv)
        bs_btns.grid(row=5, column=3, sticky="ns", padx=(10, 0), pady=(6, 0))
        ttk.Button(bs_btns, text="Add...", command=self.add_blocked_source_dialog).pack(fill="x")
        ttk.Button(bs_btns, text="Remove selected", command=self.remove_selected_blocked_source).pack(fill="x", pady=(8, 0))

        ttk.Button(adv, text="Apply advanced settings", command=self.apply_advanced_defenses).grid(row=6, column=0, columnspan=4, sticky="ew", pady=(12, 0))

    def _build_logs_tab(self) -> None:
        outer = ttk.Frame(self.tab_logs, padding=10)
        outer.pack(fill="both", expand=True)

        top = ttk.Frame(outer)
        top.pack(fill="x")

        ttk.Button(top, text="Refresh logs", command=self.refresh_logs).pack(side="left")
        ttk.Button(top, text="Export risk report", command=self.gui_export_risk_report).pack(side="left", padx=(10, 0))
        ttk.Button(top, text="Refresh all", command=self.refresh_all).pack(side="right")

        columns = ("ts", "category", "event_type", "actor", "target", "outcome", "severity")
        self.log_tree = ttk.Treeview(outer, columns=columns, show="headings", height=14)
        for c in columns:
            self.log_tree.heading(c, text=c)
            self.log_tree.column(c, width=120 if c != "event_type" else 150, anchor="w")
        self.log_tree.column("ts", width=170)
        self.log_tree.column("severity", width=70, anchor="center")
        self.log_tree.pack(fill="both", expand=True, pady=(10, 0))
        self.log_tree.bind("<<TreeviewSelect>>", lambda _e: self._show_selected_log_details())

        self.log_details = ScrolledText(outer, height=8, wrap="word")
        self.log_details.pack(fill="both", expand=False, pady=(10, 0))

    def _write_attack_output(self, text: str) -> None:
        self.attack_output.insert("end", text + "\n")
        self.attack_output.see("end")

    def _refresh_bf_usernames(self) -> None:
        target = self.bf_target.get() or (self.system_names[0] if self.system_names else "")
        usernames = []
        if target and target in self.network["systems"]:
            usernames = sorted(list(self.network["systems"][target]["accounts"].keys()))
        if not usernames:
            usernames = ["(none)"]
        self.bf_username.configure(values=usernames)
        self.bf_username.current(0)

    def refresh_all(self) -> None:
        update_risk_state(self.state)
        level = self.state["risk"]["last_level"]
        score = self.state["risk"]["last_score"]

        if level in {"HIGH", "CRITICAL"}:
            self.risk_label.configure(text=f"Risk: {level} (score={score})", style="Danger.TLabel")
        else:
            self.risk_label.configure(text=f"Risk: {level} (score={score})", style="Ok.TLabel")

        fw = self.cfg.get("defense", {}).get("firewall", {})
        bf = self.cfg.get("defense", {}).get("bruteforce", {})
        dd = self.state.get("ddos", {}).get("current_rps", {})

        lines: List[str] = []
        lines.append("=== Defense Status ===")
        lines.append(f"Firewall: {'ON' if fw.get('enabled', True) else 'OFF'}")
        lines.append(f"Blocked Ports: {sorted(set(int(p) for p in fw.get('blocked_ports', [])))}")
        lines.append(
            "Brute Force Protection: "
            + ("ON" if bf.get('enabled', True) else "OFF")
            + f"  (max_attempts={bf.get('max_attempts', 5)}, lockout={bf.get('lockout_seconds', 45)}s)"
        )
        lines.append("")
        lines.append("=== Virtual Network ===")
        for name, sysinfo in self.network["systems"].items():
            ports = sorted(int(p) for p in sysinfo["services"].keys())
            rps = int(dd.get(name, 0))
            lines.append(f"- {name} ({sysinfo.get('role', 'Unknown')}): open_ports={ports}  ddos_rps={rps}")

        self.status_text.configure(state="normal")
        self.status_text.delete("1.0", "end")
        self.status_text.insert("end", "\n".join(lines))
        self.status_text.configure(state="disabled")

        self.fw_enabled_var.set(bool(fw.get("enabled", True)))
        self.bf_enabled_var.set(bool(bf.get("enabled", True)))
        self.bf_max_attempts.set(str(int(bf.get("max_attempts", 5))))
        self.bf_lockout.set(str(int(bf.get("lockout_seconds", 45))))

        ids = self.cfg.get("defense", {}).get("ids", {})
        waf = self.cfg.get("defense", {}).get("waf", {})
        ddm = self.cfg.get("defense", {}).get("ddos_mitigation", {})
        if hasattr(self, "ids_enabled_var"):
            self.ids_enabled_var.set(bool(ids.get("enabled", True)))
            self.ids_autoblock_var.set(bool(ids.get("auto_block_sources", True)))
            self.ids_scan_thr.set(str(int(ids.get("scan_threshold", 25))))
            self.ids_bf_thr.set(str(int(ids.get("bruteforce_threshold", 10))))
            self.ids_ddos_thr.set(str(int(ids.get("ddos_threshold", 3))))
            self.waf_enabled_var.set(bool(waf.get("enabled", True)))
            self.waf_block_var.set(bool(waf.get("block_suspicious", True)))
            self.ddm_enabled_var.set(bool(ddm.get("enabled", True)))
            self.ddm_autoscale_var.set(bool(ddm.get("auto_scale", True)))
            self.ddm_rate.set(str(int(ddm.get("rate_limit_rps", 1200))))
            self.ddm_max_scale.set(str(float(ddm.get("max_scale_factor", 2.5))))

        self._refresh_blocked_ports_list()
        self._refresh_blocked_sources_list()

    def _refresh_blocked_ports_list(self) -> None:
        self.blocked_ports_list.delete(0, "end")
        fw = self.cfg.get("defense", {}).get("firewall", {})
        blocked = sorted(set(int(p) for p in fw.get("blocked_ports", [])))
        for p in blocked:
            self.blocked_ports_list.insert("end", str(p))

    def _refresh_blocked_sources_list(self) -> None:
        if not hasattr(self, "blocked_sources_list"):
            return
        self.blocked_sources_list.delete(0, "end")
        fw = self.cfg.get("defense", {}).get("firewall", {})
        blocked = sorted(set(str(x) for x in fw.get("blocked_sources", [])))
        for s in blocked:
            self.blocked_sources_list.insert("end", s)

    def refresh_logs(self) -> None:
        logs = read_logs(max_lines=300)
        for i in self.log_tree.get_children():
            self.log_tree.delete(i)
        for idx, r in enumerate(logs[-200:], start=1):
            ts = human_ts(str(r.get("ts", "")))
            values = (
                ts,
                str(r.get("category", "")),
                str(r.get("event_type", "")),
                str(r.get("actor", "")),
                str(r.get("target", "")),
                str(r.get("outcome", "")),
                str(r.get("severity", "")),
            )
            self.log_tree.insert("", "end", iid=str(idx), values=values)
        self.log_details.delete("1.0", "end")

    def _show_selected_log_details(self) -> None:
        sel = self.log_tree.selection()
        if not sel:
            return
        iid = sel[0]
        row = self.log_tree.item(iid, "values")
        self.log_details.delete("1.0", "end")
        self.log_details.insert("end", " | ".join(row))

    def run_port_scan(self) -> None:
        try:
            attacker = self.ps_attacker.get().strip() or "red-team"
            source_ip = self.ps_source_ip.get().strip() or "203.0.113.10"
            target = self.ps_target.get().strip()
            scan_style = self.ps_style.get().strip() or "aggressive"
            mode = self.ps_mode.get().strip()

            if mode.startswith("Quick"):
                ports = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306, 3389, 5432, 6379]
            else:
                ports = _parse_ports_csv(self.ps_ports.get())
                if not ports:
                    messagebox.showwarning("Input", "Please provide valid custom ports (CSV).")
                    return

            result = simulate_port_scan(self.cfg, self.network, attacker, target, ports, state=self.state, source_ip=source_ip, scan_style=scan_style)
            if not result.get("ok"):
                messagebox.showerror("Error", str(result.get("error")))
                return

            self._write_attack_output("=== Port Scan (SIMULATED) ===")
            self._write_attack_output(f"Source: {source_ip}  Target: {target}  CID: {result.get('correlation_id','')}")
            self._write_attack_output(f"Open ports: {result['open_ports']}")
            self._write_attack_output(f"Blocked by firewall: {result['blocked_ports']}")
            self._write_attack_output(f"Closed ports (count): {result['closed_count']}")
            self._write_attack_output("")
            self.refresh_all()
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def run_bruteforce(self) -> None:
        try:
            attacker = self.bf_attacker.get().strip() or "botnet-1"
            source_ip = self.bf_source_ip.get().strip() or "198.51.100.77"
            target = self.bf_target.get().strip()
            username = self.bf_username.get().strip()
            preset = self.bf_wordlist.get().strip()

            if preset.startswith("Tiny"):
                wordlist = ["123456", "password", "admin", "qwerty", "letmein", "password1", "admin123", "guest", "devpass"]
            elif preset.startswith("Randomized"):
                import random

                base = ["spring", "summer", "autumn", "winter", "welcome", "comp9001", "secure", "login", "pass", "admin"]
                wordlist = [random.choice(base) + str(random.randint(0, 999)) for _ in range(18)]
                wordlist += ["password1", "admin123", "backup2026"]
                random.shuffle(wordlist)
            else:
                wordlist = [w.strip() for w in self.bf_custom.get().split(",") if w.strip()]
                if not wordlist:
                    messagebox.showwarning("Input", "Please provide custom guesses (CSV).")
                    return

            result = simulate_bruteforce(self.cfg, self.state, self.network, attacker, target, username, wordlist, source_ip=source_ip)
            if not result.get("ok"):
                messagebox.showerror("Error", str(result.get("error")))
                return

            self._write_attack_output("=== Brute Force (SIMULATED) ===")
            self._write_attack_output(f"Source: {source_ip}  Target: {target}  Username: {username}  CID: {result.get('correlation_id','')}")
            if result.get("success"):
                self._write_attack_output(f"Outcome: SUCCESS (attempts={result.get('attempts')})")
                self._write_attack_output(f"Recovered password (simulated): {result.get('password')}")
            else:
                self._write_attack_output(f"Outcome: FAIL/BLOCKED  Reason: {result.get('reason')}")
                if "attempts" in result:
                    self._write_attack_output(f"Attempts: {result.get('attempts')}")
            self._write_attack_output("")
            self.refresh_all()
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def run_ddos(self) -> None:
        try:
            attacker = self.dd_attacker.get().strip() or "ddos-botnet"
            source_ip = self.dd_source_ip.get().strip() or "203.0.113.200"
            target = self.dd_target.get().strip()
            duration = _safe_int(str(self.dd_duration.get()), 10)
            intensity = _safe_int(str(self.dd_intensity.get()), 1500)

            result = simulate_ddos(self.cfg, self.state, attacker, target, duration, intensity, network=self.network, source_ip=source_ip)
            self._write_attack_output("=== DDoS (SIMULATED) ===")
            self._write_attack_output(f"Source: {source_ip}  Target: {target}  CID: {result.get('correlation_id','')}")
            self._write_attack_output(f"Capacity: {result['capacity_rps']} rps (effective={result.get('effective_capacity_rps','-')})")
            self._write_attack_output(f"Peak load: {result['peak_rps']} rps")
            self._write_attack_output(f"Service overwhelmed: {'YES' if result['overwhelmed'] else 'NO'}")
            self._write_attack_output(f"Current load: {result['new_rps']} rps (effective_rps={result.get('effective_rps','-')})")
            self._write_attack_output("")
            self.refresh_all()
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def run_sqli(self) -> None:
        try:
            attacker = self.si_attacker.get().strip() or "web-attacker"
            source_ip = self.si_source_ip.get().strip() or "198.51.100.23"
            target = self.si_target.get().strip()
            input_value = self.si_input.get()
            if not input_value.strip():
                messagebox.showwarning("Input", "Please provide an input value.")
                return

            result = simulate_sql_injection(self.cfg, self.network, attacker, target, input_value, source_ip=source_ip)
            if not result.get("ok"):
                messagebox.showerror("Error", str(result.get("error")))
                return

            self._write_attack_output("=== SQL Injection (SIMULATED) ===")
            self._write_attack_output(f"Source: {source_ip}  Target: {target}  CID: {result.get('correlation_id','')}")
            self._write_attack_output(f"Suspicious pattern detected: {'YES' if result['suspicious'] else 'NO'}")
            self._write_attack_output(f"Impact: {result['impact']}")
            self._write_attack_output("Vulnerable query example (NOT executed):")
            self._write_attack_output(result["vulnerable_query_example"])
            self._write_attack_output("Safe query example:")
            self._write_attack_output(result["safe_query_example"])
            if result["exposed_rows_preview"]:
                self._write_attack_output("Exposed rows preview (simulated):")
                for row in result["exposed_rows_preview"]:
                    self._write_attack_output(f"  {row}")
            self._write_attack_output("")
            self.refresh_all()
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def apply_firewall_toggle(self) -> None:
        try:
            enabled = bool(self.fw_enabled_var.get())
            set_firewall_enabled(self.cfg, enabled)
            save_config(self.cfg)
            self.refresh_all()
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def block_port_dialog(self) -> None:
        dialog = tk.Toplevel(self.root)
        dialog.title("Block a port")
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.resizable(False, False)

        ttk.Label(dialog, text="Enter port (1-65535):").grid(row=0, column=0, padx=10, pady=(10, 0), sticky="w")
        port_entry = ttk.Entry(dialog)
        port_entry.grid(row=1, column=0, padx=10, pady=(6, 0), sticky="ew")
        port_entry.insert(0, "3389")

        def on_ok() -> None:
            port = _safe_int(port_entry.get(), -1)
            if not (1 <= port <= 65535):
                messagebox.showwarning("Input", "Invalid port.", parent=dialog)
                return
            block_port(self.cfg, port)
            save_config(self.cfg)
            dialog.destroy()
            self.refresh_all()

        btns = ttk.Frame(dialog)
        btns.grid(row=2, column=0, padx=10, pady=10, sticky="ew")
        ttk.Button(btns, text="Block", command=on_ok).pack(side="left")
        ttk.Button(btns, text="Cancel", command=dialog.destroy).pack(side="right")

        dialog.columnconfigure(0, weight=1)

    def add_blocked_source_dialog(self) -> None:
        dialog = tk.Toplevel(self.root)
        dialog.title("Block a source IP")
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.resizable(False, False)

        ttk.Label(dialog, text="Enter source (e.g., 203.0.113.10):").grid(row=0, column=0, padx=10, pady=(10, 0), sticky="w")
        entry = ttk.Entry(dialog)
        entry.grid(row=1, column=0, padx=10, pady=(6, 0), sticky="ew")
        entry.insert(0, "203.0.113.10")

        def on_ok() -> None:
            val = entry.get().strip()
            if not val:
                return
            fw = self.cfg.setdefault("defense", {}).setdefault("firewall", {})
            fw.setdefault("blocked_sources", [])
            if val not in fw["blocked_sources"]:
                fw["blocked_sources"].append(val)
            save_config(self.cfg)
            dialog.destroy()
            self.refresh_all()

        btns = ttk.Frame(dialog)
        btns.grid(row=2, column=0, padx=10, pady=10, sticky="ew")
        ttk.Button(btns, text="Block", command=on_ok).pack(side="left")
        ttk.Button(btns, text="Cancel", command=dialog.destroy).pack(side="right")

        dialog.columnconfigure(0, weight=1)

    def remove_selected_blocked_source(self) -> None:
        if not hasattr(self, "blocked_sources_list"):
            return
        sel = self.blocked_sources_list.curselection()
        if not sel:
            return
        value = str(self.blocked_sources_list.get(sel[0]))
        fw = self.cfg.get("defense", {}).get("firewall", {})
        blocked = fw.get("blocked_sources", [])
        fw["blocked_sources"] = [x for x in blocked if str(x) != value]
        save_config(self.cfg)
        self.refresh_all()

    def apply_advanced_defenses(self) -> None:
        self.cfg.setdefault("defense", {})
        ids = self.cfg["defense"].setdefault("ids", {})
        waf = self.cfg["defense"].setdefault("waf", {})
        ddm = self.cfg["defense"].setdefault("ddos_mitigation", {})

        ids["enabled"] = bool(self.ids_enabled_var.get())
        ids["auto_block_sources"] = bool(self.ids_autoblock_var.get())
        ids["scan_threshold"] = _safe_int(str(self.ids_scan_thr.get()), 25)
        ids["bruteforce_threshold"] = _safe_int(str(self.ids_bf_thr.get()), 10)
        ids["ddos_threshold"] = _safe_int(str(self.ids_ddos_thr.get()), 3)

        waf["enabled"] = bool(self.waf_enabled_var.get())
        waf["block_suspicious"] = bool(self.waf_block_var.get())

        ddm["enabled"] = bool(self.ddm_enabled_var.get())
        ddm["auto_scale"] = bool(self.ddm_autoscale_var.get())
        ddm["rate_limit_rps"] = _safe_int(str(self.ddm_rate.get()), 1200)
        try:
            ddm["max_scale_factor"] = float(str(self.ddm_max_scale.get()))
        except Exception:
            ddm["max_scale_factor"] = 2.5

        save_config(self.cfg)
        self.refresh_all()

    def ir_isolate_selected(self) -> None:
        host = self.selected_host
        if not host:
            return
        ok = isolate_host(self.network, host, True)
        if not ok:
            return
        self._write_attack_output(f"=== IR ===\nHost isolated: {host}\n")
        self._redraw_topology()
        self._refresh_topology_metrics()

    def ir_restore_selected(self) -> None:
        host = self.selected_host
        if not host:
            return
        ok = isolate_host(self.network, host, False)
        if not ok:
            return
        self._write_attack_output(f"=== IR ===\nHost restored: {host}\n")
        self._redraw_topology()
        self._refresh_topology_metrics()

    def ir_patch_selected(self) -> None:
        host = self.selected_host
        if not host:
            return
        ok = patch_host(self.network, host)
        if not ok:
            return
        self._write_attack_output(f"=== IR ===\nPatch applied: {host}\n")
        self.refresh_all()
        self._redraw_topology()

    def ir_rotate_passwords_selected(self) -> None:
        host = self.selected_host
        if not host:
            return
        ok = rotate_passwords(self.network, host, min_len=12)
        if not ok:
            messagebox.showwarning("IR", "No accounts found to rotate on this host.")
            return
        self._write_attack_output(f"=== IR ===\nPasswords rotated: {host}\n")
        self.refresh_all()

    def unblock_selected_port(self) -> None:
        try:
            sel = self.blocked_ports_list.curselection()
            if not sel:
                return
            value = self.blocked_ports_list.get(sel[0])
            port = _safe_int(str(value), -1)
            if port < 0:
                return
            unblock_port(self.cfg, port)
            save_config(self.cfg)
            self.refresh_all()
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def apply_bruteforce_settings(self) -> None:
        try:
            enabled = bool(self.bf_enabled_var.get())
            max_attempts = _safe_int(str(self.bf_max_attempts.get()), 5)
            lockout = _safe_int(str(self.bf_lockout.get()), 45)
            configure_bruteforce(self.cfg, enabled, max_attempts, lockout)
            save_config(self.cfg)
            self.refresh_all()
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def gui_export_risk_report(self) -> None:
        try:
            path = export_risk_report(self.state)
            if not path:
                return
            messagebox.showinfo("Export", f"Risk report exported:\n{path}")
            self.refresh_all()
        except Exception as e:
            messagebox.showerror("Error", str(e))


def run_gui() -> None:
    try:
        root = tk.Tk()
    except Exception as e:
        print("Cannot create graphics window. Possible reasons: missing Tk support or no graphical display available in current environment.")
        print(f"wrong information: {e}")
        raise

    def _handle_tk_exception(exc: Exception) -> None:
        try:
            messagebox.showerror("Unhandled error", str(exc))
        except Exception:
            print(f"Unhandled GUI error: {exc}")

    def _report_callback_exception(_self: Any, _exc: type, value: BaseException, _tb: Any) -> None:
        if isinstance(value, Exception):
            _handle_tk_exception(value)
        else:
            print(value)

    root.report_callback_exception = _report_callback_exception  # type: ignore[attr-defined]
    SimulatorGUI(root)
    root.mainloop()
