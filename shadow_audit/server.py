"""ShadowAudit Enterprise Appliance Web Server.

Provides a self-hosted central console for Sysadmins:
- Serves the interactive web dashboard (http://<host>:8080).
- REST API for silent workstation drops (POST /api/drop from Intune/Jamf/Ansible).
- Interactive on-demand consolidation & AXIOM triage API.
- Live compliance certificate & AI-BOM export.
"""
from __future__ import annotations

import json
import logging
import os
import sys
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlparse

from .consolidator import consolidate_fleet_audits, render_fleet_compliance_markdown
from .disposition import DEFAULT_STORE, DispositionStore
from .triage.consolidator import consolidate_fleet_triage
from .triage.gate import evaluate_fleet_readiness

logger = logging.getLogger("shadow_audit_server")

DEFAULT_PORT = 8080
DEFAULT_HOST = "0.0.0.0"
AUDIT_DROPS_DIR = Path("fleet_audits")
OUTPUT_DIR = Path("audit_output")
DASHBOARD_DIR = Path("dashboard")


class ShadowAuditServerHandler(SimpleHTTPRequestHandler):
    """HTTP request handler for central appliance dashboard and workstation ingestion."""

    server_version = "ShadowAuditAppliance/2.0"

    def __init__(self, *args, directory=None, **kwargs):
        # Base static directory defaults to dashboard
        super().__init__(*args, directory=str(DASHBOARD_DIR.resolve()), **kwargs)

    def log_message(self, format: str, *args: Any) -> None:
        sys.stderr.write(f"[{self.log_date_time_string()}] {format % args}\n")

    def _send_json_response(self, data: Any, status: int = HTTPStatus.OK) -> None:
        payload = json.dumps(data, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.end_headers()
        self.wfile.write(payload)

    def do_OPTIONS(self) -> None:
        """Handle CORS pre-flight requests."""
        self.send_response(HTTPStatus.NO_CONTENT)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.end_headers()

    def do_GET(self) -> None:
        """Handles web dashboard requests and REST API queries."""
        parsed_url = urlparse(self.path)
        path = parsed_url.path

        if path in ("/", "/index.html"):
            index_path = DASHBOARD_DIR / "index.html"
            if index_path.exists():
                content = index_path.read_bytes()
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                self.wfile.write(content)
                return

        # API: Fleet Overview & Statistics
        if path == "/api/status":
            drops = list(AUDIT_DROPS_DIR.glob("*.json")) if AUDIT_DROPS_DIR.exists() else []
            self._send_json_response({
                "service": "ShadowAudit Central Governance Appliance",
                "version": "2.0.0",
                "status": "ONLINE",
                "drops_received": len(drops),
                "drop_directory": str(AUDIT_DROPS_DIR.resolve()),
                "endpoints": [p.stem.replace("audit_", "") for p in drops],
            })
            return

        # API: AXIOM Triage Queue
        if path == "/api/queue":
            q_file = OUTPUT_DIR / "analyst_queue.json"
            if not q_file.exists():
                q_file = DASHBOARD_DIR / "analyst_queue.json"
            if q_file.exists():
                try:
                    data = json.loads(q_file.read_text(encoding="utf-8"))
                    self._send_json_response(data)
                    return
                except Exception:
                    pass
            self._send_json_response({"error": "No queue generated yet. Run consolidation with triage."}, status=HTTPStatus.NOT_FOUND)
            return

        # API: AXIOM Training Readiness Meter
        if path == "/api/readiness":
            drops = list(AUDIT_DROPS_DIR.glob("*.json")) if AUDIT_DROPS_DIR.exists() else []
            audits = []
            for d in drops:
                try:
                    audits.append(json.loads(d.read_text(encoding="utf-8")))
                except Exception:
                    pass
            store = DispositionStore(DEFAULT_STORE)
            report = evaluate_fleet_readiness(store, consolidated_audits=audits)
            self._send_json_response(report.to_dict())
            return

        # API: Fleet Compliance Certificate
        if path == "/api/certificate":
            cert_file = OUTPUT_DIR / "fleet_compliance_certificate.json"
            if cert_file.exists():
                try:
                    data = json.loads(cert_file.read_text(encoding="utf-8"))
                    self._send_json_response(data)
                    return
                except Exception:
                    pass
            self._send_json_response({"error": "Fleet certificate not yet consolidated."}, status=HTTPStatus.NOT_FOUND)
            return

        # Fallback to static file serving from dashboard directory
        super().do_GET()

    def do_POST(self) -> None:
        """Handles workstation audit packet drops and admin triggers."""
        parsed_url = urlparse(self.path)
        path = parsed_url.path

        # 1. Workstation Drop Ingestion: POST /api/drop
        if path in ("/api/drop", "/api/v1/audits/drop"):
            content_length = int(self.headers.get("Content-Length", 0))
            if content_length <= 0:
                self._send_json_response({"error": "Missing request body"}, status=HTTPStatus.BAD_REQUEST)
                return

            try:
                body = self.rfile.read(content_length)
                data = json.loads(body.decode("utf-8"))
            except Exception as e:
                self._send_json_response({"error": f"Malformed JSON: {e}"}, status=HTTPStatus.BAD_REQUEST)
                return

            host = str(data.get("host") or data.get("company") or "unknown-host").replace("/", "_").replace("\\", "_")
            AUDIT_DROPS_DIR.mkdir(parents=True, exist_ok=True)
            drop_path = AUDIT_DROPS_DIR / f"audit_{host}.json"
            drop_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

            findings = data.get("findings") or []
            self._send_json_response({
                "status": "ACCEPTED",
                "host": host,
                "findings_recorded": len(findings),
                "drop_file": str(drop_path.name),
            }, status=HTTPStatus.CREATED)
            return

        # 2. Trigger Fleet Consolidation: POST /api/consolidate
        if path == "/api/consolidate":
            drops = sorted(list(AUDIT_DROPS_DIR.glob("*.json"))) if AUDIT_DROPS_DIR.exists() else []
            if not drops:
                self._send_json_response({"error": "No audit drops found in fleet_audits/"}, status=HTTPStatus.NOT_FOUND)
                return

            OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
            DASHBOARD_DIR.mkdir(parents=True, exist_ok=True)

            # Consolidate compliance certificate & AI-BOM
            fleet_data = consolidate_fleet_audits(
                audit_files=drops,
                company_name="Acme Enterprise",
            )

            # Consolidate AXIOM triage queue
            triage_res = consolidate_fleet_triage(
                audit_files=drops,
                out_dir=OUTPUT_DIR,
                force_triage=True,
            )

            # Sync files to dashboard folder for zero-latency UI rendering
            cert_json = OUTPUT_DIR / "fleet_compliance_certificate.json"
            cert_json.write_text(json.dumps(fleet_data, indent=2), encoding="utf-8")
            (DASHBOARD_DIR / "audit_results.json").write_text(json.dumps(fleet_data, indent=2), encoding="utf-8")
            
            queue_json = OUTPUT_DIR / "analyst_queue.json"
            if queue_json.exists():
                (DASHBOARD_DIR / "analyst_queue.json").write_text(queue_json.read_text(encoding="utf-8"), encoding="utf-8")

            self._send_json_response({
                "status": "SUCCESS",
                "hosts_consolidated": fleet_data["fleet_attestation"]["hosts_count"],
                "compliance_status": fleet_data["fleet_attestation"]["status"],
                "sha256_seal": fleet_data["fleet_attestation"]["sha256_fleet_seal"],
                "triage": triage_res,
            })
            return

        self._send_json_response({"error": "Endpoint not found"}, status=HTTPStatus.NOT_FOUND)


def run_server(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    drop_dir: Optional[Path] = None,
) -> None:
    """Starts the ShadowAudit central management server."""
    global AUDIT_DROPS_DIR
    if drop_dir:
        AUDIT_DROPS_DIR = Path(drop_dir)
    AUDIT_DROPS_DIR.mkdir(parents=True, exist_ok=True)
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    DASHBOARD_DIR.mkdir(parents=True, exist_ok=True)

    server_address = (host, port)
    httpd = ThreadingHTTPServer(server_address, ShadowAuditServerHandler)
    
    print("==================================================================")
    print("  🛡️  ShadowAudit Central Governance & AXIOM Appliance Server")
    print(f"  • Console Web UI:      http://{host}:{port}/")
    print(f"  • Workstation Drop:    POST http://{host}:{port}/api/drop")
    print(f"  • Ingest Directory:    {AUDIT_DROPS_DIR.resolve()}")
    print("  • Air-Gapped Mode:     100% Offline (Zero Data Egress)")
    print("==================================================================")
    print("Press Ctrl+C to stop server.\n")

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping ShadowAudit server...")
        httpd.server_close()
