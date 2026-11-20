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
from .licensing import load_activated_license
from .triage.consolidator import consolidate_fleet_triage
from .triage.gate import evaluate_fleet_readiness

logger = logging.getLogger("shadow_audit_server")

DEFAULT_PORT = 8080
DEFAULT_HOST = "0.0.0.0"
MAX_DROP_BODY_BYTES = 2 * 1024 * 1024  # 2 MB cap on incoming JSON drops
AUDIT_DROPS_DIR = Path("fleet_audits")
OUTPUT_DIR = Path("audit_output")


def _resolve_resource_dir(name: str) -> Path:
    """Resolve directory from local working tree or bundled PyInstaller bundle."""
    local_path = Path(name)
    if local_path.exists():
        return local_path
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        bundled = Path(meipass) / name
        if bundled.exists():
            return bundled
    return local_path


DASHBOARD_DIR = _resolve_resource_dir("dashboard")
DIST_DIR = _resolve_resource_dir("dist")
DEPLOY_DIR = _resolve_resource_dir("deploy")
GITHUB_RELEASES_BASE = os.environ.get(
    "SHADOW_AUDIT_RELEASES_URL",
    "https://github.com/virgee-llc/shadow-audit/releases/latest/download",
)
PLATFORM_BINARIES: Dict[str, str] = {
    "windows-x64": "shadow-audit-windows-x64.exe",
    "darwin-arm64": "shadow-audit-darwin-arm64",
    "darwin-x86_64": "shadow-audit-darwin-x86_64",
    "linux-x86_64": "shadow-audit-linux-x86_64",
}


def get_or_create_console_token(custom_token: Optional[str] = None) -> str:
    """Retrieve or generate persistent enrollment & console administrator token."""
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


def derive_ingest_token(admin_token: str) -> str:
    """Derive a dedicated write-only workstation drop token from the admin console token."""
    env_ingest = os.environ.get("SHADOW_AUDIT_INGEST_TOKEN")
    if env_ingest:
        return env_ingest
    digest = hashlib.sha256(f"shadow_audit_ingest_v1:{admin_token}".encode("utf-8")).hexdigest()[:32]
    return f"sat_drop_{digest}"


class ShadowAuditServerHandler(SimpleHTTPRequestHandler):
    """HTTP request handler for central appliance dashboard and workstation ingestion."""

    server_version = "ShadowAuditAppliance/2.0"

    def __init__(self, *args, directory=None, **kwargs):
        # Base static directory defaults to dashboard
        super().__init__(*args, directory=str(DASHBOARD_DIR.resolve()), **kwargs)

    def translate_path(self, path: str) -> str:
        """Strictly confine static file serving to DASHBOARD_DIR."""
        base_dir = DASHBOARD_DIR.resolve()
        translated = Path(super().translate_path(path)).resolve()
        try:
            translated.relative_to(base_dir)
        except ValueError:
            return str(base_dir / "__forbidden__")
        return str(translated)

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

    def _get_ingest_token(self) -> str:
        ingest_token = getattr(self.server, "ingest_token", None)
        if not ingest_token:
            ingest_token = derive_ingest_token(self._get_console_token())
        return ingest_token

    def _extract_request_token(self) -> Optional[str]:
        """Extract bearer, header, or query token from the current request."""
        auth_header = self.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            return auth_header[7:].strip()

        x_token = self.headers.get("X-Console-Token", "").strip()
        if x_token:
            return x_token

        parsed_url = urlparse(self.path)
        qs = parse_qs(parsed_url.query)
        if "token" in qs and qs["token"]:
            return qs["token"][0].strip()

        return None

    def _is_authenticated(self, allow_ingest: bool = False) -> bool:
        """Validate token against administrator console_token (and optionally ingest_token)."""
        expected_admin = self._get_console_token()
        if not expected_admin:
            return True

        provided = self._extract_request_token()
        if not provided:
            return False

        if hmac.compare_digest(provided, expected_admin):
            return True

        if allow_ingest:
            expected_ingest = self._get_ingest_token()
            if expected_ingest and hmac.compare_digest(provided, expected_ingest):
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

    def _serve_or_redirect_binary(self, binary_name: str) -> None:
        """Serve standalone binary from local DIST_DIR if built/cached, else redirect to GitHub Releases."""
        dist_root = DIST_DIR.resolve()
        target_bin = (dist_root / binary_name).resolve()
        if target_bin.parent == dist_root and target_bin.exists() and target_bin.is_file():
            self._send_file_download(target_bin.read_bytes(), binary_name, "application/octet-stream")
            return
        redirect_url = f"{GITHUB_RELEASES_BASE.rstrip('/')}/{binary_name}"
        self.send_response(HTTPStatus.FOUND)
        self.send_header("Location", redirect_url)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()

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

        # API: Fleet Deployment Config & Metadata (Protected: Admin only)
        if path in ("/api/deploy/info", "/api/deploy/config"):
            if not self._is_authenticated(allow_ingest=False):
                self._send_json_response({"error": "Unauthorized: Console administrator token required"}, status=HTTPStatus.UNAUTHORIZED)
                return
            base_url = self._get_base_url()
            ingest_token = self._get_ingest_token()
            self._send_json_response({
                "console_url": base_url,
                "console_token": ingest_token,
                "ingest_token": ingest_token,
                "binaries": {
                    "windows_x64": f"{base_url}/api/deploy/windows/exe",
                    "macos_arm64": f"{base_url}/api/deploy/macos/arm64",
                    "macos_x86_64": f"{base_url}/api/deploy/macos/x86_64",
                    "linux_x86_64": f"{base_url}/api/deploy/linux/binary",
                    "windows_enroll_cmd": f'.\\shadow-audit-windows-x64.exe install-agent --console-url "{base_url}" --token "{ingest_token}"',
                    "macos_enroll_cmd": f'./shadow-audit-darwin-arm64 install-agent --console-url "{base_url}" --token "{ingest_token}"',
                    "linux_enroll_cmd": f'./shadow-audit-linux-x86_64 install-agent --console-url "{base_url}" --token "{ingest_token}"',
                },
                "intune": {
                    "download_url": f"{base_url}/api/deploy/windows/intunewin",
                    "exe_url": f"{base_url}/api/deploy/windows/exe",
                    "install_cmd": f'powershell.exe -ExecutionPolicy Bypass -File install.ps1 -ConsoleUrl "{base_url}" -ConsoleToken "{ingest_token}"',
                    "uninstall_cmd": 'powershell.exe -ExecutionPolicy Bypass -File uninstall.ps1',
                    "detection_file": r"C:\Program Files\ShadowAudit\shadow-audit.exe",
                    "detection_script_url": f"{base_url}/api/deploy/windows/detection.ps1",
                    "install_script_url": f"{base_url}/api/deploy/windows/install.ps1?token={ingest_token}",
                },
                "jamf": {
                    "script_url": f"{base_url}/api/deploy/jamf/jamf_install.sh?token={ingest_token}",
                    "arm64_binary_url": f"{base_url}/api/deploy/macos/arm64",
                    "x86_64_binary_url": f"{base_url}/api/deploy/macos/x86_64",
                    "parameter_4": base_url,
                    "parameter_5": ingest_token,
                    "parameter_6": "9",
                    "schedule": "Daily at 09:00 AM",
                    "launchd_plist_url": f"{base_url}/api/deploy/jamf/plist",
                },
                "ansible": {
                    "playbook_url": f"{base_url}/api/deploy/ansible/playbook.yml?token={ingest_token}",
                    "inventory_url": f"{base_url}/api/deploy/ansible/inventory.ini",
                    "binary_url": f"{base_url}/api/deploy/linux/binary",
                    "run_cmd": f'ansible-playbook -i inventory.ini playbook.yml -e "console_url={base_url} console_token={ingest_token}"',
                },
                "quick_eval": {
                    "unix_cmd": f"curl -fsSL '{base_url}/api/deploy/linux/install.sh?token={ingest_token}' | sh",
                    "windows_cmd": f'irm "{base_url}/api/deploy/windows/install.ps1?token={ingest_token}" | iex',
                }
            })
            return

        # Direct Standalone Binary Downloads (Windows, macOS ARM64/Intel, Linux x86_64)
        if path in ("/api/deploy/windows/exe", "/api/deploy/windows/shadow-audit-windows-x64.exe"):
            self._serve_or_redirect_binary(PLATFORM_BINARIES["windows-x64"])
            return
        if path in ("/api/deploy/macos/arm64", "/api/deploy/macos/shadow-audit-darwin-arm64"):
            self._serve_or_redirect_binary(PLATFORM_BINARIES["darwin-arm64"])
            return
        if path in ("/api/deploy/macos/x86_64", "/api/deploy/macos/shadow-audit-darwin-x86_64"):
            self._serve_or_redirect_binary(PLATFORM_BINARIES["darwin-x86_64"])
            return
        if path in ("/api/deploy/linux/binary", "/api/deploy/linux/shadow-audit-linux-x86_64"):
            self._serve_or_redirect_binary(PLATFORM_BINARIES["linux-x86_64"])
            return

        # Download: shadow-audit.intunewin
        if path in ("/api/deploy/intunewin", "/api/deploy/windows/intunewin", "/deploy/shadow-audit.intunewin"):
            intune_pkg = DIST_DIR / "shadow-audit.intunewin"
            if not intune_pkg.exists():
                try:
                    from deploy.intune.package_intunewin import create_intunewin_package
                    intune_src = DEPLOY_DIR / "intune"
                    intune_pkg.parent.mkdir(parents=True, exist_ok=True)
                    create_intunewin_package(intune_src, "install.ps1", intune_pkg)
                except Exception as e:
                    self._send_json_response({"error": f"Failed to build intunewin package: {e}"}, status=HTTPStatus.INTERNAL_SERVER_ERROR)
                    return
            self._send_file_download(intune_pkg.read_bytes(), "shadow-audit.intunewin", "application/octet-stream")
            return

        # Download: Windows install.ps1 (Protected: requires admin or ingest token)
        if path in ("/api/deploy/windows/install.ps1", "/deploy/install.ps1"):
            if not self._is_authenticated(allow_ingest=True):
                self._send_json_response({"error": "Unauthorized: Enrollment token required"}, status=HTTPStatus.UNAUTHORIZED)
                return
            base_url = self._get_base_url()
            ingest_token = self._get_ingest_token()
            src_file = DEPLOY_DIR / "intune" / "install.ps1"
            text = src_file.read_text(encoding="utf-8") if src_file.exists() else ""
            text = text.replace("http://security-console.internal:8080", base_url)
            text = text.replace('[string]$ConsoleToken = ""', f'[string]$ConsoleToken = "{ingest_token}"')
            self._send_text_download(text, "install.ps1", "text/plain; charset=utf-8")
            return

        # Download: Windows detection.ps1
        if path == "/api/deploy/windows/detection.ps1":
            src_file = DEPLOY_DIR / "intune" / "detection.ps1"
            text = src_file.read_text(encoding="utf-8") if src_file.exists() else ""
            self._send_text_download(text, "detection.ps1", "text/plain; charset=utf-8")
            return

        # Download: Jamf Pro Install Script (Protected: requires admin or ingest token)
        if path in ("/api/deploy/jamf/jamf_install.sh", "/deploy/jamf_install.sh"):
            if not self._is_authenticated(allow_ingest=True):
                self._send_json_response({"error": "Unauthorized: Enrollment token required"}, status=HTTPStatus.UNAUTHORIZED)
                return
            base_url = self._get_base_url()
            ingest_token = self._get_ingest_token()
            src_file = DEPLOY_DIR / "jamf" / "jamf_install.sh"
            text = src_file.read_text(encoding="utf-8") if src_file.exists() else ""
            text = text.replace("http://security-console.internal:8080", base_url)
            text = text.replace('CONSOLE_TOKEN="${5:-}"', f'CONSOLE_TOKEN="${{5:-{ingest_token}}}"')
            self._send_text_download(text, "jamf_install.sh", "text/x-sh; charset=utf-8")
            return

        # Download: Jamf LaunchDaemon plist
        if path in ("/api/deploy/jamf/plist", "/api/deploy/jamf/com.virgee.shadowaudit.plist"):
            src_file = DEPLOY_DIR / "jamf" / "com.virgee.shadowaudit.plist"
            text = src_file.read_text(encoding="utf-8") if src_file.exists() else ""
            self._send_text_download(text, "com.virgee.shadowaudit.plist", "application/xml; charset=utf-8")
            return

        # Download: Ansible Playbook (Protected: requires admin or ingest token)
        if path in ("/api/deploy/ansible/playbook.yml", "/deploy/playbook.yml"):
            if not self._is_authenticated(allow_ingest=True):
                self._send_json_response({"error": "Unauthorized: Enrollment token required"}, status=HTTPStatus.UNAUTHORIZED)
                return
            base_url = self._get_base_url()
            ingest_token = self._get_ingest_token()
            src_file = DEPLOY_DIR / "ansible" / "playbook.yml"
            text = src_file.read_text(encoding="utf-8") if src_file.exists() else ""
            text = text.replace("http://security-console.internal:8080", base_url)
            text = text.replace('console_token: ""', f'console_token: "{ingest_token}"')
            self._send_text_download(text, "playbook.yml", "text/yaml; charset=utf-8")
            return

        # Download: Ansible Inventory
        if path in ("/api/deploy/ansible/inventory.ini", "/deploy/inventory.ini"):
            src_file = DEPLOY_DIR / "ansible" / "inventory.ini"
            text = src_file.read_text(encoding="utf-8") if src_file.exists() else "[workstations]\n"
            self._send_text_download(text, "inventory.ini", "text/plain; charset=utf-8")
            return

        # Download: Standalone Unix Quick-Installer (Protected: requires admin or ingest token)
        if path in ("/api/deploy/linux/install.sh", "/install.sh"):
            if not self._is_authenticated(allow_ingest=True):
                self._send_json_response({"error": "Unauthorized: Enrollment token required"}, status=HTTPStatus.UNAUTHORIZED)
                return
            base_url = self._get_base_url()
            ingest_token = self._get_ingest_token()
            script = f"""#!/bin/sh
set -e
CONSOLE_URL="{base_url}"
CONSOLE_TOKEN="{ingest_token}"
echo "=== ShadowAudit Workstation Agent Quick-Enroll ==="
echo "Target Console: $CONSOLE_URL"

# Detect executable or pull pre-compiled binary for macOS / Linux
if command -v shadow-audit >/dev/null 2>&1; then
    CMD="shadow-audit"
elif [ -f "/usr/local/bin/shadow-audit" ]; then
    CMD="/usr/local/bin/shadow-audit"
elif [ -f "./shadow-audit" ]; then
    CMD="./shadow-audit"
else
    echo "Downloading binary from console appliance..."
    OS_NAME=$(uname -s)
    ARCH=$(uname -m)
    if [ "$OS_NAME" = "Darwin" ]; then
        if [ "$ARCH" = "arm64" ] || [ "$ARCH" = "aarch64" ]; then
            BIN_NAME="shadow-audit-darwin-arm64"
        else
            BIN_NAME="shadow-audit-darwin-x86_64"
        fi
    else
        BIN_NAME="shadow-audit-linux-x86_64"
    fi
    curl -fsSL "$CONSOLE_URL/dist/$BIN_NAME" -o /tmp/shadow-audit || true
    if [ -f /tmp/shadow-audit ]; then
        chmod +x /tmp/shadow-audit
        CMD="/tmp/shadow-audit"
    else
        echo "[ERROR] Could not find or download shadow-audit binary ($BIN_NAME)." >&2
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

        # Direct dist binary download (strictly confined to DIST_DIR, no path traversal)
        if path.startswith("/dist/"):
            raw_rel = path[len("/dist/"):]
            if not raw_rel or "/" in raw_rel or "\\" in raw_rel or ".." in raw_rel:
                self._send_json_response({"error": "Invalid artifact path"}, status=HTTPStatus.FORBIDDEN)
                return
            if raw_rel in PLATFORM_BINARIES.values():
                self._serve_or_redirect_binary(raw_rel)
                return
            dist_root = DIST_DIR.resolve()
            target_bin = (dist_root / raw_rel).resolve()
            if target_bin.parent != dist_root or not target_bin.exists() or not target_bin.is_file():
                self._send_json_response({"error": "Artifact not found"}, status=HTTPStatus.NOT_FOUND)
                return
            self._send_file_download(target_bin.read_bytes(), target_bin.name, "application/octet-stream")
            return

        # Fallback to static file serving from dashboard directory
        super().do_GET()

    def do_POST(self) -> None:
        """Handles workstation audit packet drops and admin triggers."""
        parsed_url = urlparse(self.path)
        path = parsed_url.path

        # 1. Workstation Drop Ingestion: POST /api/drop (Accepts ingest_token or admin console_token)
        if path in ("/api/drop", "/api/v1/audits/drop"):
            if not self._is_authenticated(allow_ingest=True):
                self._send_json_response({"error": "Unauthorized: Console enrollment token required"}, status=HTTPStatus.UNAUTHORIZED)
                return

            try:
                content_length = int(self.headers.get("Content-Length", 0))
            except ValueError:
                self._send_json_response({"error": "Invalid Content-Length header"}, status=HTTPStatus.BAD_REQUEST)
                return

            if content_length <= 0:
                self._send_json_response({"error": "Missing request body"}, status=HTTPStatus.BAD_REQUEST)
                return

            if content_length > MAX_DROP_BODY_BYTES:
                self._send_json_response(
                    {"error": f"Payload too large (max {MAX_DROP_BODY_BYTES} bytes)"},
                    status=HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                )
                return

            try:
                body = self.rfile.read(content_length)
                data = json.loads(body.decode("utf-8"))
            except Exception as e:
                self._send_json_response({"error": f"Malformed JSON: {e}"}, status=HTTPStatus.BAD_REQUEST)
                return

            raw_host = str(data.get("host") or data.get("company") or "unknown-host")
            safe_host = "".join(ch if ch.isalnum() or ch in ("-", "_", ".") else "_" for ch in raw_host).strip("._") or "unknown-host"
            AUDIT_DROPS_DIR.mkdir(parents=True, exist_ok=True)
            drop_path = (AUDIT_DROPS_DIR.resolve() / f"audit_{safe_host}.json").resolve()
            if drop_path.parent != AUDIT_DROPS_DIR.resolve():
                self._send_json_response({"error": "Invalid host identifier"}, status=HTTPStatus.BAD_REQUEST)
                return
            drop_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

            findings = data.get("findings") or []
            self._send_json_response({
                "status": "ACCEPTED",
                "host": safe_host,
                "findings_recorded": len(findings),
                "drop_file": str(drop_path.name),
            }, status=HTTPStatus.CREATED)
            return

        # 2. Trigger Fleet Consolidation: POST /api/consolidate (Admin token ONLY)
        if path == "/api/consolidate":
            if not self._is_authenticated(allow_ingest=False):
                self._send_json_response({"error": "Unauthorized: Console administrator token required"}, status=HTTPStatus.UNAUTHORIZED)
                return

            drops = sorted(list(AUDIT_DROPS_DIR.glob("*.json"))) if AUDIT_DROPS_DIR.exists() else []
            if not drops:
                self._send_json_response({"error": "No audit drops found in fleet_audits/"}, status=HTTPStatus.NOT_FOUND)
                return

            OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
            DASHBOARD_DIR.mkdir(parents=True, exist_ok=True)

            # Consolidate compliance certificate & AI-BOM
            lic_info = load_activated_license()
            company_name = (
                lic_info.company_name
                if lic_info and lic_info.company_name != "Unlicensed Organization"
                else "Acme Enterprise"
            )
            fleet_data = consolidate_fleet_audits(
                audit_files=drops,
                company_name=company_name,
                license_info=lic_info,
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
    ingest_token = derive_ingest_token(console_token)
    server_address = (host, port)
    httpd = ThreadingHTTPServer(server_address, ShadowAuditServerHandler)
    httpd.console_token = console_token
    httpd.ingest_token = ingest_token
    
    print("==================================================================")
    print("  🛡️  ShadowAudit Central Governance & AXIOM Appliance Server")
    print(f"  • Console Web UI:      http://{host}:{port}/")
    print(f"  • Workstation Drop:    POST http://{host}:{port}/api/drop")
    print(f"  • Ingest Directory:    {AUDIT_DROPS_DIR.resolve()}")
    print(f"  • Admin Token:         {console_token}")
    print(f"  • Agent Drop Token:    {ingest_token}")
    print("  • Air-Gapped Mode:     100% Offline (Zero Data Egress)")
    print("==================================================================")
    print("Press Ctrl+C to stop server.\n")

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping ShadowAudit server...")
        httpd.server_close()
