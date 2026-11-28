"""Live watcher daemon for ShadowAudit.

Scans the host periodically and fires alerts when new shadow-AI findings
are detected. Can run as a foreground daemon or one-shot check.
"""
from __future__ import annotations

import signal
import socket
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..aibom import generate_aibom
from ..alerts import AlertConfig, AlertEngine, _finding_key
from ..policy import Policy, default_stoplist, load_inventory
from ..reporting import build_results, upload_audit_drop, write_json
from .cve_monitor import CVEMonitor
from .extension_monitor import ExtensionAndEnvMonitor
from .local_ai_monitor import LocalAIMonitor
from .mcp_monitor import MCPMonitor
from .process_monitor import ProcessMonitor

OUT_DIR = Path("audit_output")
DASH_DIR = Path("dashboard")


class LiveWatcher:
    """Periodic scanner that fires alerts on new findings and optionally reports to a Central Console."""

    def __init__(
        self,
        interval_seconds: int = 300,
        alert_config: Optional[AlertConfig] = None,
        output_dir: Optional[Path] = None,
        dashboard_dir: Optional[Path] = None,
        console_url: Optional[str] = None,
        console_token: Optional[str] = None,
        write_dashboard: bool = True,
    ):
        self.interval = interval_seconds
        self.alert_engine = AlertEngine(alert_config or AlertConfig())
        self.output_dir = output_dir or OUT_DIR
        self.dashboard_dir = dashboard_dir or DASH_DIR
        self.console_url = (console_url or "").strip().rstrip("/") or None
        self.console_token = (console_token or "").strip()
        self.write_dashboard = write_dashboard
        self.host = socket.gethostname()
        self._running = False
        # Track what we've already seen to detect *new* findings
        self._seen_keys: set = set()

    # -- Public API ----------------------------------------------------------

    def scan_once(self) -> Dict[str, Any]:
        """Run a full multi-surface scan, save results, fire alerts, and optionally push to console."""
        policy = Policy.load()
        inventory = load_inventory()
        company = inventory.get("company", "Unnamed org")
        approved_names = [a.get("name", "") for a in policy.approved]

        proc_findings = ProcessMonitor(
            stoplist=default_stoplist(policy, inventory),
            policy=policy,
        ).scan()
        mcp_servers, mcp_findings = MCPMonitor(approved_servers=approved_names).scan()
        local_services, local_findings = LocalAIMonitor(approved_tools=approved_names).scan()
        extensions, ext_findings = ExtensionAndEnvMonitor(approved_extensions=approved_names).scan()
        cve_assets = CVEMonitor().scan(mcp_servers=mcp_servers)

        all_findings = proc_findings + mcp_findings + local_findings + ext_findings
        results = build_results(
            all_findings,
            company=company,
            host=self.host,
        )
        results["cve_inventory"] = [a.to_dict() for a in cve_assets]
        results["aibom"] = generate_aibom(
            company=company,
            host=self.host,
            mcp_servers=mcp_servers,
            local_services=local_services,
            browser_extensions=extensions,
            process_findings=proc_findings,
            software_assets=cve_assets,
        )

        # Persist
        self.output_dir.mkdir(parents=True, exist_ok=True)
        write_json(results, self.output_dir / "audit_results.json")
        if self.write_dashboard:
            self.dashboard_dir.mkdir(parents=True, exist_ok=True)
            write_json(results, self.dashboard_dir / "audit_results.json")

        # Optional push to Central Console Appliance (/api/drop)
        if self.console_url:
            try:
                status_code, _ = upload_audit_drop(
                    self.console_url,
                    results,
                    token=self.console_token,
                )
                print(f"[watcher] Reported scan to {self.console_url}/api/drop (HTTP {status_code})", flush=True)
            except Exception as exc:
                print(f"[watcher] Console report failed (will retry next cycle): {exc}", flush=True)

        # Determine which findings are brand-new
        new_findings = []
        for f in all_findings:
            key = _finding_key(f)
            if key not in self._seen_keys:
                self._seen_keys.add(key)
                new_findings.append(f)

        # Fire alerts only for new
        if new_findings:
            self.alert_engine.fire(new_findings, source_host=self.host)

        return results

    def run_forever(self) -> None:
        """Block and scan on interval until SIGINT/SIGTERM."""
        self._running = True
        print(f"[watcher] Live watcher started on {self.host} (interval={self.interval}s)")
        print(f"[watcher] Press Ctrl+C to stop.")

        def _stop(signum, frame):
            print("\n[watcher] Stopping…")
            self._running = False

        signal.signal(signal.SIGINT, _stop)
        signal.signal(signal.SIGTERM, _stop)

        while self._running:
            try:
                ts = datetime.now(timezone.utc).isoformat()
                results = self.scan_once()
                s = results.get("summary", {})
                print(f"[watcher] {ts}  findings={s.get('total_findings',0)} "
                      f"(high={s.get('high',0)} medium={s.get('medium',0)} low={s.get('low',0)})")
            except Exception as exc:
                print(f"[watcher] scan error: {exc}")
            if self._running:
                time.sleep(self.interval)
        print("[watcher] Stopped.")

    def stop(self) -> None:
        self._running = False
