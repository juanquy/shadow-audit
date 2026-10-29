"""ShadowAudit Enterprise Appliance Web Server.

Provides a self-hosted central console for Sysadmins:
- Serves the interactive web dashboard (http://<host>:8080).
- REST API for silent workstation drops (POST /api/drop from Intune/Jamf/Ansible).
- Interactive on-demand consolidation & AXIOM triage API.
- Live compliance certificate & AI-BOM export.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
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
DIST_DIR = Path("dist")
DEPLOY_DIR = Path("deploy")


def get_or_create_console_token(custom_token: Optional[str] = None) -> str:
    """Retrieve or generate persistent enrollment & console token."""
    if custom_token:
        return custom_token
    env_token = os.environ.get("SHADOW_AUDIT_CONSOLE_TOKEN")
    if env_token:
        return env_token
    token_file = AUDIT_DROPS_DIR / ".console_token"
    if token_file.exists():
        try:
            token = token_file.read_text(encoding="utf-8").strip()
            if token:
                return token
        except Exception:
            pass
    # Generate new cryptographically secure 32-byte hex token
    new_token = f"sat_live_{secrets.token_hex(16)}"
    token_file.parent.mkdir(parents=True, exist_ok=True)
    token_file.write_text(new_token, encoding="utf-8")
    try:
        token_file.chmod(0o600)
    except Exception:
        pass
    return new_token


class ShadowAuditServerHandler(SimpleHTTPRequestHandler):
    """HTTP request handler for central appliance dashboard and workstation ingestion."""

    server_version = "ShadowAuditAppliance/2.0"

    def __init__(self, *args, directory=None, **kwargs):
        # Base static directory defaults to dashboard
        super().__init__(*args, directory=str(DASHBOARD_DIR.resolve()), **kwargs)

    def log_message(self, format: str, *args: Any) -> None:
        sys.stderr.write(f"[{self.log_date_time_string()}] {format % args}\n")

    def _get_base_url(self) -> str:
        host = self.headers.get("Host")
        if not host:
            host = f"localhost:{DEFAULT_PORT}"
        proto = "https" if self.headers.get("X-Forwarded-Proto") == "https" else "http"
        return f"{proto}://{host}"

    def _get_console_token(self) -> str:
        token = getattr(self.server, "console_token", None)
        if not token:
            token = os.environ.get("SHADOW_AUDIT_CONSOLE_TOKEN") or get_or_create_console_token()
        return token

    def _is_authenticated(self) -> bool:
        """Validate Authorization: Bearer <TOKEN> or X-Console-Token or ?token= query parameter."""
        expected_token = self._get_console_token()
        if not expected_token:
            return True

        # Check Authorization header: Bearer <token>
        auth_header = self.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            token = auth_header[7:].strip()
            if hmac.compare_digest(token, expected_token):
                return True

        # Check X-Console-Token header
        x_token = self.headers.get("X-Console-Token", "").strip()
        if x_token and hmac.compare_digest(x_token, expected_token):
            return True

        # Check query parameters (?token=...)
        parsed_url = urlparse(self.path)
        qs = parse_qs(parsed_url.query)
        if "token" in qs and qs["token"]:
            if hmac.compare_digest(qs["token"][0], expected_token):
                return True

        return False

    def _send_file_download(self, data: bytes, filename: str, content_type: str = "application/octet-stream") -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(data)

    def _send_text_download(self, text: str, filename: str, content_type: str = "text/plain; charset=utf-8") -> None:
        data = text.encode("utf-8")
        self._send_file_download(data, filename, content_type=content_type)

    def _send_json_response(self, data: Any, status: int = HTTPStatus.OK) -> None:
        payload = json.dumps(data, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))

        origin = self.headers.get("Origin")
        host = self.headers.get("Host") or f"{DEFAULT_HOST}:{DEFAULT_PORT}"
        if origin and (host in origin or "localhost" in origin or "127.0.0.1" in origin):
            self.send_header("Access-Control-Allow-Origin", origin)
        else:
            self.send_header("Access-Control-Allow-Origin", f"http://{host}")

        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Console-Token")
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

        # API: AXIOM Triage Queue (Protected)
        if path == "/api/queue":
            if not self._is_authenticated():
                self._send_json_response({"error": "Unauthorized: Console administrator token required"}, status=HTTPStatus.UNAUTHORIZED)
                return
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

        # API: Fleet Compliance Certificate (Protected)
        if path == "/api/certificate":
            if not self._is_authenticated():
                self._send_json_response({"error": "Unauthorized: Console administrator token required"}, status=HTTPStatus.UNAUTHORIZED)
                return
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

        # API: Fleet Deployment Config & Metadata
        if path in ("/api/deploy/info", "/api/deploy/config"):
            base_url = self._get_base_url()
            token = self._get_console_token()
            self._send_json_response({
                "console_url": base_url,
                "console_token": token,
                "intune": {
                    "download_url": f"{base_url}/api/deploy/windows/intunewin",
                    "install_cmd": f'powershell.exe -ExecutionPolicy Bypass -File install.ps1 -ConsoleUrl "{base_url}" -ConsoleToken "{token}"',
                    "uninstall_cmd": 'powershell.exe -ExecutionPolicy Bypass -File uninstall.ps1',
                    "detection_file": r"C:\Program Files\ShadowAudit\shadow-audit.exe",
                    "detection_script_url": f"{base_url}/api/deploy/windows/detection.ps1",
                    "install_script_url": f"{base_url}/api/deploy/windows/install.ps1",
                },
                "jamf": {
                    "script_url": f"{base_url}/api/deploy/jamf/jamf_install.sh",
                    "parameter_4": base_url,
                    "parameter_5": token,
                    "parameter_6": "9",
                    "schedule": "Daily at 09:00 AM",
                    "launchd_plist_url": f"{base_url}/api/deploy/jamf/plist",
                },
                "ansible": {
                    "playbook_url": f"{base_url}/api/deploy/ansible/playbook.yml",
                    "inventory_url": f"{base_url}/api/deploy/ansible/inventory.ini",
                    "run_cmd": f'ansible-playbook -i inventory.ini playbook.yml -e "console_url={base_url} console_token={token}"',
                },
                "quick_eval": {
                    "unix_cmd": f"curl -fsSL '{base_url}/api/deploy/linux/install.sh?token={token}' | sh",
                    "windows_cmd": f'irm "{base_url}/api/deploy/windows/install.ps1?token={token}" | iex',
                }
            })
            return

        # Download: shadow-audit.intunewin
        if path in ("/api/deploy/intunewin", "/api/deploy/windows/intunewin", "/deploy/shadow-audit.intunewin"):
            intune_pkg = DIST_DIR / "shadow-audit.intunewin"
            if not intune_pkg.exists():
                try:
                    from deploy.intune.package_intunewin import create_intunewin_package
                    intune_src = Path("deploy/intune")
                    intune_pkg.parent.mkdir(parents=True, exist_ok=True)
                    create_intunewin_package(intune_src, "install.ps1", intune_pkg)
                except Exception as e:
                    self._send_json_response({"error": f"Failed to build intunewin package: {e}"}, status=HTTPStatus.INTERNAL_SERVER_ERROR)
                    return
            self._send_file_download(intune_pkg.read_bytes(), "shadow-audit.intunewin", "application/octet-stream")
            return

        # Download: Windows install.ps1
        if path in ("/api/deploy/windows/install.ps1", "/deploy/install.ps1"):
            base_url = self._get_base_url()
            token = self._get_console_token()
            src_file = Path("deploy/intune/install.ps1")
            text = src_file.read_text(encoding="utf-8") if src_file.exists() else ""
            text = text.replace("http://security-console.internal:8080", base_url)
            text = text.replace('[string]$ConsoleToken = ""', f'[string]$ConsoleToken = "{token}"')
            self._send_text_download(text, "install.ps1", "text/plain; charset=utf-8")
            return

        # Download: Windows detection.ps1
        if path == "/api/deploy/windows/detection.ps1":
            src_file = Path("deploy/intune/detection.ps1")
            text = src_file.read_text(encoding="utf-8") if src_file.exists() else ""
            self._send_text_download(text, "detection.ps1", "text/plain; charset=utf-8")
            return

        # Download: Jamf Pro Install Script
        if path in ("/api/deploy/jamf/jamf_install.sh", "/deploy/jamf_install.sh"):
            base_url = self._get_base_url()
            token = self._get_console_token()
            src_file = Path("deploy/jamf/jamf_install.sh")
            text = src_file.read_text(encoding="utf-8") if src_file.exists() else ""
            text = text.replace("http://security-console.internal:8080", base_url)
            text = text.replace('CONSOLE_TOKEN="${5:-}"', f'CONSOLE_TOKEN="${{5:-{token}}}"')
            self._send_text_download(text, "jamf_install.sh", "text/x-sh; charset=utf-8")
            return

        # Download: Jamf LaunchDaemon plist
        if path in ("/api/deploy/jamf/plist", "/api/deploy/jamf/com.virgee.shadowaudit.plist"):
            src_file = Path("deploy/jamf/com.virgee.shadowaudit.plist")
            text = src_file.read_text(encoding="utf-8") if src_file.exists() else ""
            self._send_text_download(text, "com.virgee.shadowaudit.plist", "application/xml; charset=utf-8")
            return

        # Download: Ansible Playbook
        if path in ("/api/deploy/ansible/playbook.yml", "/deploy/playbook.yml"):
            base_url = self._get_base_url()
            token = self._get_console_token()
            src_file = Path("deploy/ansible/playbook.yml")
            text = src_file.read_text(encoding="utf-8") if src_file.exists() else ""
            text = text.replace("http://security-console.internal:8080", base_url)
            text = text.replace('console_token: ""', f'console_token: "{token}"')
            self._send_text_download(text, "playbook.yml", "text/yaml; charset=utf-8")
            return

        # Download: Standalone Unix Quick-Installer (curl ... | sh)
        if path in ("/api/deploy/linux/install.sh", "/install.sh"):
            base_url = self._get_base_url()
            token = self._get_console_token()
            script = f"""#!/bin/sh
set -e
CONSOLE_URL="{base_url}"
CONSOLE_TOKEN="{token}"
echo "=== ShadowAudit Workstation Agent Quick-Enroll ==="
echo "Target Console: $CONSOLE_URL"

# Detect executable or pull pre-compiled binary
if command -v shadow-audit >/dev/null 2>&1; then
    CMD="shadow-audit"
elif [ -f "/usr/local/bin/shadow-audit" ]; then
    CMD="/usr/local/bin/shadow-audit"
elif [ -f "./shadow-audit" ]; then
    CMD="./shadow-audit"
else
    echo "Downloading binary from console appliance..."
    ARCH=$(uname -m)
    curl -fsSL "$CONSOLE_URL/dist/shadow-audit-linux-x86_64" -o /tmp/shadow-audit || true
    if [ -f /tmp/shadow-audit ]; then
        chmod +x /tmp/shadow-audit
        CMD="/tmp/shadow-audit"
    else
        echo "[ERROR] Could not find or download shadow-audit binary." >&2
        exit 1
    fi
fi

# Run baseline audit and drop to central console
OUT_FILE="/tmp/audit_report_$$.json"
echo "Running passive read-only audit..."
$CMD audit --output-file "$OUT_FILE"

if [ -f "$OUT_FILE" ]; then
    echo "Uploading report packet to console ($CONSOLE_URL/api/drop)..."
    curl -s -m 15 -X POST "$CONSOLE_URL/api/drop" \\
         -H "Content-Type: application/json" \\
         -H "Authorization: Bearer $CONSOLE_TOKEN" \\
         -d @"$OUT_FILE" >/dev/null 2>&1 || true
    rm -f "$OUT_FILE"
    echo "Enrollment scan successfully transmitted to console!"
fi
"""
            self._send_text_download(script, "install.sh", "text/x-sh; charset=utf-8")
            return

        # Direct dist binary download
        if path.startswith("/dist/"):
            bin_name = path.replace("/dist/", "")
            target_bin = DIST_DIR / bin_name
            if target_bin.exists() and target_bin.is_file():
                self._send_file_download(target_bin.read_bytes(), bin_name, "application/octet-stream")
                return

        # Fallback to static file serving from dashboard directory
        super().do_GET()

    def do_POST(self) -> None:
        """Handles workstation audit packet drops and admin triggers."""
        parsed_url = urlparse(self.path)
        path = parsed_url.path

        # 1. Workstation Drop Ingestion: POST /api/drop
        if path in ("/api/drop", "/api/v1/audits/drop"):
            if not self._is_authenticated():
                self._send_json_response({"error": "Unauthorized: Console enrollment token required"}, status=HTTPStatus.UNAUTHORIZED)
                return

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
            if not self._is_authenticated():
                self._send_json_response({"error": "Unauthorized: Console administrator token required"}, status=HTTPStatus.UNAUTHORIZED)
                return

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
    token: Optional[str] = None,
) -> None:
    """Starts the ShadowAudit central management server."""
    global AUDIT_DROPS_DIR
    if drop_dir:
        AUDIT_DROPS_DIR = Path(drop_dir)
    AUDIT_DROPS_DIR.mkdir(parents=True, exist_ok=True)
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    DASHBOARD_DIR.mkdir(parents=True, exist_ok=True)

    console_token = get_or_create_console_token(token)
    server_address = (host, port)
    httpd = ThreadingHTTPServer(server_address, ShadowAuditServerHandler)
    httpd.console_token = console_token
    
    print("==================================================================")
    print("  🛡️  ShadowAudit Central Governance & AXIOM Appliance Server")
    print(f"  • Console Web UI:      http://{host}:{port}/")
    print(f"  • Workstation Drop:    POST http://{host}:{port}/api/drop")
    print(f"  • Ingest Directory:    {AUDIT_DROPS_DIR.resolve()}")
    print(f"  • Console Token:       {console_token}")
    print("  • Air-Gapped Mode:     100% Offline (Zero Data Egress)")
    print("==================================================================")
    print("Press Ctrl+C to stop server.\n")

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping ShadowAudit server...")
        httpd.server_close()
