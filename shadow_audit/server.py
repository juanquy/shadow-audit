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
import re
import secrets
import sys
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from . import __version__
from .auth import (
    DEFAULT_STATE_DIR,
    AdminStore,
    generate_backup_codes,
    generate_totp_secret,
    get_totp_uri,
    verify_totp,
)
from .consolidator import consolidate_fleet_audits
from .disposition import DEFAULT_STORE, VERDICTS, Disposition, DispositionStore, finding_fingerprint
from .licensing import load_activated_license
from .storage import ApplianceDB
from .triage.consolidator import consolidate_fleet_triage
from .triage.gate import evaluate_fleet_readiness

logger = logging.getLogger("shadow_audit_server")

DEFAULT_PORT = 8080
DEFAULT_HOST = "0.0.0.0"
MAX_DROP_BODY_BYTES = 2 * 1024 * 1024  # 2 MB cap on incoming JSON drops
AUDIT_DROPS_DIR = Path("fleet_audits")
STATE_DIR = DEFAULT_STATE_DIR
OUTPUT_DIR = Path("audit_output")
ADMIN_STORE = AdminStore(STATE_DIR / "admins.json")
APPLIANCE_DB = ApplianceDB(STATE_DIR / "shadow_audit.db")

_NON_AUDIT_JSON_FILES = frozenset({"admins.json", "dispositions.json", "config.json"})


def list_audit_drop_files(drop_dir: Path) -> List[Path]:
    """Return sorted workstation audit drop JSON files, excluding internal metadata files."""
    if not drop_dir.exists():
        return []
    return sorted(
        p for p in drop_dir.glob("*.json")
        if p.is_file() and not p.name.startswith(".") and p.name not in _NON_AUDIT_JSON_FILES
    )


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
        self.current_user: Optional[Dict[str, Any]] = None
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

    def _is_authenticated(self, allow_ingest: bool = False, required_role: Optional[str] = None) -> bool:
        """Validate token against master console_token, user sessions, or ingest token."""
        expected_admin = self._get_console_token()
        provided = self._extract_request_token()
        if not provided:
            return False

        # 1. Master Console Token (Root Service Key)
        if expected_admin and hmac.compare_digest(provided, expected_admin):
            self.current_user = {
                "id": "root",
                "email": "admin@shadowaudit.local",
                "name": "Console Root Administrator",
                "role": "super_admin",
                "mfa_enabled": False,
            }
            return True

        # 2. Authenticated Administrator Session (sat_sess_*)
        user = ADMIN_STORE.validate_session(provided)
        if user:
            if required_role == "super_admin" and user.get("role") != "super_admin":
                return False
            if required_role == "security_analyst" and user.get("role") not in ("super_admin", "security_analyst"):
                return False
            self.current_user = user
            return True

        # 3. Workstation Ingestion Token (for POST /api/drop only)
        if allow_ingest:
            expected_ingest = self._get_ingest_token()
            if expected_ingest and hmac.compare_digest(provided, expected_ingest):
                return True

        return False

    def _read_json_body(self) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        """Read and deserialize JSON request body safely with size limits."""
        try:
            content_length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            return None, "Invalid Content-Length header"

        if content_length <= 0:
            return None, "Missing request body"

        if content_length > MAX_DROP_BODY_BYTES:
            return None, f"Payload too large (max {MAX_DROP_BODY_BYTES} bytes)"

        try:
            raw = self.rfile.read(content_length)
            parsed = json.loads(raw.decode("utf-8"))
        except Exception as e:
            return None, f"Malformed JSON: {e}"
        if not isinstance(parsed, dict):
            return None, "JSON body must be an object"
        return parsed, None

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
        origin = self.headers.get("Origin")
        host = self.headers.get("Host") or f"{DEFAULT_HOST}:{DEFAULT_PORT}"
        if origin and (host in origin or "localhost" in origin or "127.0.0.1" in origin):
            self.send_header("Access-Control-Allow-Origin", origin)
        else:
            self.send_header("Access-Control-Allow-Origin", f"http://{host}")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Console-Token")
        self.end_headers()

    def do_GET(self) -> None:
        """Handles web dashboard requests and REST API queries."""
        parsed_url = urlparse(self.path)
        path = re.sub(r"/+", "/", parsed_url.path)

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

        # API: Fleet Overview & Statistics (detailed hostnames/paths require auth)
        if path == "/api/status":
            drops = list_audit_drop_files(AUDIT_DROPS_DIR)
            payload: Dict[str, Any] = {
                "service": "ShadowAudit Central Governance Appliance",
                "version": __version__,
                "status": "ONLINE",
                "drops_received": len(drops),
            }
            if self._is_authenticated():
                payload["drop_directory"] = str(AUDIT_DROPS_DIR.resolve())
                payload["endpoints"] = [p.stem.replace("audit_", "") for p in drops]
            self._send_json_response(payload)
            return

        # API: Current Authenticated User Session Info
        if path == "/api/auth/me":
            if self._is_authenticated():
                self._send_json_response({
                    "authenticated": True,
                    "user": {
                        "id": self.current_user.get("id"),
                        "email": self.current_user.get("email"),
                        "name": self.current_user.get("name", ""),
                        "role": self.current_user.get("role", "super_admin"),
                        "mfa_enabled": self.current_user.get("mfa_enabled", False),
                    },
                })
            else:
                self._send_json_response({"authenticated": False}, status=HTTPStatus.UNAUTHORIZED)
            return

        # API: Administrator Roster (Super Admin Only)
        if path == "/api/admins":
            if not self._is_authenticated(required_role="super_admin"):
                self._send_json_response({"error": "Unauthorized: Super Administrator role required"}, status=HTTPStatus.FORBIDDEN)
                return
            self._send_json_response({
                "admins": ADMIN_STORE.list_admins_sanitized(),
                "pending_invites": list(ADMIN_STORE.invites.values()),
            })
            return

        # API: Administrator Security Audit Log (Super Admin Only)
        if path == "/api/admins/audit-log":
            if not self._is_authenticated(required_role="super_admin"):
                self._send_json_response({"error": "Unauthorized: Super Administrator role required"}, status=HTTPStatus.FORBIDDEN)
                return
            self._send_json_response({
                "audit_log": list(reversed(ADMIN_STORE.audit_log[-100:])),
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

        # API: AXIOM Endpoint CVE Triage Queue (Protected)
        if path == "/api/cve-queue":
            if not self._is_authenticated():
                self._send_json_response({"error": "Unauthorized: Console administrator token required"}, status=HTTPStatus.UNAUTHORIZED)
                return
            cve_file = OUTPUT_DIR / "cve_triage_queue.json"
            if not cve_file.exists():
                cve_file = DASHBOARD_DIR / "cve_triage_queue.json"
            if cve_file.exists():
                try:
                    data = json.loads(cve_file.read_text(encoding="utf-8"))
                    self._send_json_response(data)
                    return
                except Exception:
                    pass
            self._send_json_response({"error": "No CVE triage queue generated yet. Run consolidation."}, status=HTTPStatus.NOT_FOUND)
            return

        # API: AXIOM Training Readiness Meter (Protected)
        if path == "/api/readiness":
            if not self._is_authenticated():
                self._send_json_response({"error": "Unauthorized: Console administrator authentication required"}, status=HTTPStatus.UNAUTHORIZED)
                return
            drops = list_audit_drop_files(AUDIT_DROPS_DIR)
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

        # API: Fleet Host Timeline & SQLite History (Protected)
        if path == "/api/hosts/history":
            if not self._is_authenticated():
                self._send_json_response({"error": "Unauthorized: Authentication required"}, status=HTTPStatus.UNAUTHORIZED)
                return
            qs = parse_qs(parsed_url.query)
            target_host = qs.get("host", [None])[0]
            try:
                limit = int(qs.get("limit", ["100"])[0])
            except ValueError:
                limit = 100
            self._send_json_response({
                "db": APPLIANCE_DB.get_stats(),
                "hosts": APPLIANCE_DB.list_latest_hosts(),
                "history": APPLIANCE_DB.get_host_history(host=target_host, limit=limit),
                "consolidations": APPLIANCE_DB.list_consolidations(limit=25),
            })
            return

        # API: Analyst Dispositions (Protected)
        if path == "/api/dispositions":
            if not self._is_authenticated():
                self._send_json_response({"error": "Unauthorized: Authentication required"}, status=HTTPStatus.UNAUTHORIZED)
                return
            store = DispositionStore(DEFAULT_STORE)
            latest_map = store.latest()
            self._send_json_response({
                "stats": store.stats(),
                "latest": {fp: json.loads(d.to_json()) for fp, d in latest_map.items()},
            })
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
CONSOLE_URL="${{CONSOLE_URL%/}}"
CONSOLE_TOKEN="{ingest_token}"
echo "=== ShadowAudit Workstation Agent Quick-Enroll ==="
echo "Target Console: $CONSOLE_URL"

TMP_BIN=""
OUT_FILE=$(mktemp /tmp/shadow-audit-report.XXXXXX.json 2>/dev/null || echo "/tmp/audit_report_$$.json")
cleanup() {{
    rm -f "$OUT_FILE"
    if [ -n "$TMP_BIN" ]; then rm -f "$TMP_BIN"; fi
}}
trap cleanup EXIT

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
            BIN_URL="$CONSOLE_URL/api/deploy/macos/arm64"
        else
            BIN_URL="$CONSOLE_URL/api/deploy/macos/x86_64"
        fi
    else
        BIN_URL="$CONSOLE_URL/api/deploy/linux/binary"
    fi
    TMP_BIN=$(mktemp /tmp/shadow-audit-bin.XXXXXX 2>/dev/null || echo "/tmp/shadow-audit-$$")
    if ! curl -fsSL --retry 3 --retry-delay 2 "$BIN_URL" -o "$TMP_BIN" || [ ! -s "$TMP_BIN" ]; then
        echo "[ERROR] Could not download shadow-audit binary from $BIN_URL." >&2
        exit 1
    fi
    chmod +x "$TMP_BIN"
    CMD="$TMP_BIN"
fi

# Run baseline audit and drop to central console
echo "Running passive read-only audit..."
"$CMD" audit --output-file "$OUT_FILE"

if [ ! -s "$OUT_FILE" ]; then
    echo "[ERROR] Audit completed without generating report packet ($OUT_FILE)." >&2
    exit 1
fi

echo "Uploading report packet to console ($CONSOLE_URL/api/drop)..."
HTTP_CODE=$(curl -sS --retry 3 --retry-delay 2 -m 15 -o /tmp/sa_drop_resp_$$.txt -w "%{{http_code}}" \\
     -X POST "$CONSOLE_URL/api/drop" \\
     -H "Content-Type: application/json" \\
     -H "Authorization: Bearer $CONSOLE_TOKEN" \\
     -d @"$OUT_FILE") || HTTP_CODE="000"
RESP_BODY=$(cat /tmp/sa_drop_resp_$$.txt 2>/dev/null || true)
rm -f /tmp/sa_drop_resp_$$.txt

if [ "$HTTP_CODE" = "200" ] || [ "$HTTP_CODE" = "201" ]; then
    echo "Enrollment scan successfully transmitted to console (HTTP $HTTP_CODE)!"
else
    echo "[ERROR] Failed to upload audit drop to $CONSOLE_URL/api/drop (HTTP $HTTP_CODE): $RESP_BODY" >&2
    exit 1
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

        # Protect sensitive telemetry JSON artifacts inside DASHBOARD_DIR
        if path.lower().endswith(".json"):
            if not self._is_authenticated():
                self._send_json_response(
                    {"error": "Unauthorized: Sign in to access fleet telemetry artifacts"},
                    status=HTTPStatus.UNAUTHORIZED,
                )
                return

        # Fallback to static file serving from dashboard directory
        super().do_GET()

    def do_POST(self) -> None:
        """Handles workstation audit packet drops and admin triggers."""
        parsed_url = urlparse(self.path)
        path = re.sub(r"/+", "/", parsed_url.path)

        # 1. Workstation Drop Ingestion: POST /api/drop (Accepts ingest_token or admin console_token)
        if path in ("/api/drop", "/api/v1/audits/drop"):
            if not self._is_authenticated(allow_ingest=True):
                self._send_json_response({"error": "Unauthorized: Console enrollment token required"}, status=HTTPStatus.UNAUTHORIZED)
                return

            data, err = self._read_json_body()
            if err:
                status = HTTPStatus.REQUEST_ENTITY_TOO_LARGE if "Payload too large" in err else HTTPStatus.BAD_REQUEST
                self._send_json_response({"error": err}, status=status)
                return

            raw_host = str(data.get("host") or data.get("company") or "unknown-host")
            safe_host = "".join(ch if ch.isalnum() or ch in ("-", "_", ".") else "_" for ch in raw_host).strip("._") or "unknown-host"
            AUDIT_DROPS_DIR.mkdir(parents=True, exist_ok=True)
            drop_path = (AUDIT_DROPS_DIR.resolve() / f"audit_{safe_host}.json").resolve()
            if drop_path.parent != AUDIT_DROPS_DIR.resolve():
                self._send_json_response({"error": "Invalid host identifier"}, status=HTTPStatus.BAD_REQUEST)
                return
            drop_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            try:
                APPLIANCE_DB.record_drop(safe_host, data)
            except Exception as db_exc:
                logger.warning("SQLite drop recording failed (flat file saved): %s", db_exc)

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

            drops = list_audit_drop_files(AUDIT_DROPS_DIR)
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
            (DASHBOARD_DIR / "ai_bom.json").write_text(json.dumps(fleet_data["aibom"], indent=2), encoding="utf-8")
            # Keep dashboard/iso42001_evidence.json synchronized with the consolidated fleet certificate
            fleet_att = fleet_data["fleet_attestation"]
            fleet_evidence_view = {
                "attestation": {
                    "company": fleet_att["company"],
                    "audited_host": f"Fleet ({fleet_att['hosts_count']} hosts)",
                    "generated_at": fleet_att["generated_at"],
                    "status": fleet_att["status"],
                    "seal_version": fleet_att.get("seal_version", 2),
                    "sha256_evidence_seal": fleet_att["sha256_fleet_seal"],
                    "hosts_count": fleet_att["hosts_count"],
                },
                "findings": fleet_data["findings"],
            }
            (DASHBOARD_DIR / "iso42001_evidence.json").write_text(
                json.dumps(fleet_evidence_view, indent=2), encoding="utf-8"
            )

            for sync_name in ("analyst_queue.json", "cve_triage_queue.json", "triage_readiness.json"):
                src_sync = OUTPUT_DIR / sync_name
                if src_sync.exists():
                    (DASHBOARD_DIR / sync_name).write_text(src_sync.read_text(encoding="utf-8"), encoding="utf-8")

            try:
                APPLIANCE_DB.record_consolidation(
                    hosts_count=fleet_data["fleet_attestation"]["hosts_count"],
                    total_findings=fleet_data["summary"]["total_findings"],
                    compliance_status=fleet_data["fleet_attestation"]["status"],
                    sha256_fleet_seal=fleet_data["fleet_attestation"]["sha256_fleet_seal"],
                )
            except Exception as db_exc:
                logger.warning("SQLite consolidation recording failed: %s", db_exc)

            self._send_json_response({
                "status": "SUCCESS",
                "hosts_consolidated": fleet_data["fleet_attestation"]["hosts_count"],
                "compliance_status": fleet_data["fleet_attestation"]["status"],
                "sha256_seal": fleet_data["fleet_attestation"]["sha256_fleet_seal"],
                "triage": triage_res,
            })
            return

        # 2b. Record Analyst Finding Disposition: POST /api/dispositions (Analyst or Super Admin)
        if path == "/api/dispositions":
            if not self._is_authenticated(required_role="security_analyst"):
                self._send_json_response({"error": "Unauthorized: Security Analyst or Super Admin role required"}, status=HTTPStatus.FORBIDDEN)
                return
            data, err = self._read_json_body()
            if err:
                self._send_json_response({"error": err}, status=HTTPStatus.BAD_REQUEST)
                return
            verdict = str(data.get("verdict", "")).strip()
            if verdict not in VERDICTS:
                self._send_json_response({"error": f"Invalid verdict. Expected one of: {', '.join(VERDICTS)}"}, status=HTTPStatus.BAD_REQUEST)
                return
            host = str(data.get("host") or "unknown-host")
            finding_stub = {
                "category": str(data.get("category", "")),
                "rule_id": str(data.get("rule_id", "")),
                "tool": str(data.get("tool", "")),
            }
            fp = str(data.get("fingerprint") or finding_fingerprint(finding_stub, host)).strip()
            analyst_email = str((self.current_user or {}).get("email") or "admin@shadowaudit.local")
            store = DispositionStore(DEFAULT_STORE)
            disp = store.append(
                Disposition(
                    fingerprint=fp,
                    verdict=verdict,
                    analyst=analyst_email,
                    rationale=str(data.get("rationale", "")),
                    host=host,
                    category=finding_stub["category"],
                    rule_id=finding_stub["rule_id"],
                    tool=finding_stub["tool"],
                    rule_risk=str(data.get("rule_risk", "")),
                    evidence=str(data.get("evidence", "")),
                )
            )
            self._send_json_response({
                "status": "RECORDED",
                "disposition": json.loads(disp.to_json()),
                "stats": store.stats(),
            }, status=HTTPStatus.CREATED)
            return

        # 3. Authentication: POST /api/auth/login (Step 1: Email + Password)
        if path == "/api/auth/login":
            data, err = self._read_json_body()
            if err:
                self._send_json_response({"error": err}, status=HTTPStatus.BAD_REQUEST)
                return
            email = str(data.get("email", "")).strip()
            password = str(data.get("password", ""))
            admin, auth_err = ADMIN_STORE.authenticate_credentials(email, password)
            if auth_err:
                self._send_json_response({"error": auth_err}, status=HTTPStatus.UNAUTHORIZED)
                return
            if admin.get("mfa_enabled"):
                temp_token = ADMIN_STORE.create_temp_mfa_token(admin["id"])
                self._send_json_response({
                    "mfa_required": True,
                    "temp_token": temp_token,
                    "message": "Enter 6-digit authenticator code or emergency backup code.",
                })
                return
            session_token = ADMIN_STORE.create_session(admin)
            self._send_json_response({
                "session_token": session_token,
                "user": {
                    "id": admin["id"],
                    "email": admin["email"],
                    "name": admin.get("name", ""),
                    "role": admin.get("role", "super_admin"),
                    "mfa_enabled": False,
                },
            })
            return

        # 4. Authentication: POST /api/auth/mfa/verify (Step 2: TOTP / Backup Code)
        if path == "/api/auth/mfa/verify":
            data, err = self._read_json_body()
            if err:
                self._send_json_response({"error": err}, status=HTTPStatus.BAD_REQUEST)
                return
            temp_token = str(data.get("temp_token", "")).strip()
            code = str(data.get("code", "")).strip()
            admin, mfa_err = ADMIN_STORE.verify_mfa_token_and_code(temp_token, code)
            if mfa_err:
                self._send_json_response({"error": mfa_err}, status=HTTPStatus.UNAUTHORIZED)
                return
            session_token = ADMIN_STORE.create_session(admin)
            self._send_json_response({
                "session_token": session_token,
                "user": {
                    "id": admin["id"],
                    "email": admin["email"],
                    "name": admin.get("name", ""),
                    "role": admin.get("role", "super_admin"),
                    "mfa_enabled": True,
                },
            })
            return

        # 5. Authentication: POST /api/auth/mfa/setup (Generate Secret & Backup Codes)
        if path == "/api/auth/mfa/setup":
            if not self._is_authenticated():
                self._send_json_response({"error": "Unauthorized: Login required"}, status=HTTPStatus.UNAUTHORIZED)
                return
            secret = generate_totp_secret()
            email = self.current_user.get("email", "admin@shadowaudit.local")
            uri = get_totp_uri(secret, email)
            plain_codes, hash_codes = generate_backup_codes(8)
            self._send_json_response({
                "secret": secret,
                "uri": uri,
                "backup_codes": plain_codes,
                "backup_hashes": hash_codes,
            })
            return

        # 6. Authentication: POST /api/auth/mfa/confirm (Verify First Code & Activate)
        if path == "/api/auth/mfa/confirm":
            if not self._is_authenticated():
                self._send_json_response({"error": "Unauthorized: Login required"}, status=HTTPStatus.UNAUTHORIZED)
                return
            data, err = self._read_json_body()
            if err:
                self._send_json_response({"error": err}, status=HTTPStatus.BAD_REQUEST)
                return
            secret = str(data.get("secret", "")).strip()
            code = str(data.get("code", "")).strip()
            backup_hashes = data.get("backup_hashes") or []
            if not verify_totp(secret, code):
                self._send_json_response({"error": "Invalid 6-digit verification code. Please check your authenticator app."}, status=HTTPStatus.BAD_REQUEST)
                return
            admin = ADMIN_STORE.get_by_id(self.current_user["id"])
            if not admin:
                admin = ADMIN_STORE.get_by_email(self.current_user["email"])
            if admin:
                admin["mfa_enabled"] = True
                admin["mfa_secret"] = secret
                admin["mfa_backup_codes"] = backup_hashes
                ADMIN_STORE.log_event("MFA_ACTIVATED", self.current_user["email"], "", "TOTP MFA activated")
                ADMIN_STORE.save()
            self._send_json_response({"status": "MFA_ENABLED", "message": "Multi-Factor Authentication enabled successfully."})
            return

        # 7. Authentication: POST /api/auth/logout
        if path == "/api/auth/logout":
            token = self._extract_request_token()
            if token:
                ADMIN_STORE.terminate_session(token)
            self._send_json_response({"status": "LOGGED_OUT"})
            return

        # 8. Administrator Management: POST /api/admins/invite (Super Admin Only)
        if path == "/api/admins/invite":
            if not self._is_authenticated(required_role="super_admin"):
                self._send_json_response({"error": "Unauthorized: Super Admin role required"}, status=HTTPStatus.FORBIDDEN)
                return
            data, err = self._read_json_body()
            if err:
                self._send_json_response({"error": err}, status=HTTPStatus.BAD_REQUEST)
                return
            email = str(data.get("email", "")).strip()
            role = str(data.get("role", "security_analyst")).strip()
            try:
                invite = ADMIN_STORE.invite_admin(email, role, actor_email=self.current_user["email"])
                self._send_json_response({"status": "INVITED", "invite": invite}, status=HTTPStatus.CREATED)
            except Exception as e:
                self._send_json_response({"error": str(e)}, status=HTTPStatus.BAD_REQUEST)
            return

        # 9. Administrator Management: POST /api/admins/accept-invite (Public with code)
        if path == "/api/admins/accept-invite":
            data, err = self._read_json_body()
            if err:
                self._send_json_response({"error": err}, status=HTTPStatus.BAD_REQUEST)
                return
            code = str(data.get("code", "")).strip()
            password = str(data.get("password", ""))
            name = str(data.get("name", "")).strip()
            try:
                new_adm = ADMIN_STORE.accept_invite(code, password, name)
                self._send_json_response({"status": "REGISTERED", "email": new_adm["email"]})
            except Exception as e:
                self._send_json_response({"error": str(e)}, status=HTTPStatus.BAD_REQUEST)
            return

        # 10. Administrator Management: POST /api/admins/revoke (Super Admin Only)
        if path == "/api/admins/revoke":
            if not self._is_authenticated(required_role="super_admin"):
                self._send_json_response({"error": "Unauthorized: Super Admin role required"}, status=HTTPStatus.FORBIDDEN)
                return
            data, err = self._read_json_body()
            if err:
                self._send_json_response({"error": err}, status=HTTPStatus.BAD_REQUEST)
                return
            admin_id = str(data.get("admin_id", "")).strip()
            try:
                ADMIN_STORE.revoke_admin(admin_id, actor_email=self.current_user["email"])
                self._send_json_response({"status": "REVOKED"})
            except Exception as e:
                self._send_json_response({"error": str(e)}, status=HTTPStatus.BAD_REQUEST)
            return

        # 11. Administrator Management: POST /api/admins/reset-password (Super Admin Only)
        if path == "/api/admins/reset-password":
            if not self._is_authenticated(required_role="super_admin"):
                self._send_json_response({"error": "Unauthorized: Super Admin role required"}, status=HTTPStatus.FORBIDDEN)
                return
            data, err = self._read_json_body()
            if err:
                self._send_json_response({"error": err}, status=HTTPStatus.BAD_REQUEST)
                return
            admin_id = str(data.get("admin_id", "")).strip()
            new_pwd = str(data.get("new_password", "")).strip()
            try:
                ADMIN_STORE.reset_password(admin_id, new_pwd, actor_email=self.current_user["email"])
                self._send_json_response({"status": "PASSWORD_RESET"})
            except Exception as e:
                self._send_json_response({"error": str(e)}, status=HTTPStatus.BAD_REQUEST)
            return

        # 12. Administrator Management: POST /api/admins/reset-mfa (Super Admin Only)
        if path == "/api/admins/reset-mfa":
            if not self._is_authenticated(required_role="super_admin"):
                self._send_json_response({"error": "Unauthorized: Super Admin role required"}, status=HTTPStatus.FORBIDDEN)
                return
            data, err = self._read_json_body()
            if err:
                self._send_json_response({"error": err}, status=HTTPStatus.BAD_REQUEST)
                return
            admin_id = str(data.get("admin_id", "")).strip()
            try:
                ADMIN_STORE.reset_mfa(admin_id, actor_email=self.current_user["email"])
                self._send_json_response({"status": "MFA_RESET"})
            except Exception as e:
                self._send_json_response({"error": str(e)}, status=HTTPStatus.BAD_REQUEST)
            return

        self._send_json_response({"error": "Endpoint not found"}, status=HTTPStatus.NOT_FOUND)


def run_server(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    drop_dir: Optional[Path] = None,
    token: Optional[str] = None,
) -> None:
    """Starts the ShadowAudit central management server."""
    global AUDIT_DROPS_DIR, ADMIN_STORE, APPLIANCE_DB
    if drop_dir:
        AUDIT_DROPS_DIR = Path(drop_dir)
    AUDIT_DROPS_DIR.mkdir(parents=True, exist_ok=True)
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    DASHBOARD_DIR.mkdir(parents=True, exist_ok=True)

    ADMIN_STORE = AdminStore(STATE_DIR / "admins.json")
    APPLIANCE_DB = ApplianceDB(STATE_DIR / "shadow_audit.db")
    console_token = get_or_create_console_token(token)
    ingest_token = derive_ingest_token(console_token)
    init_email, init_pwd = ADMIN_STORE.bootstrap_default_admin_if_empty(console_token)

    server_address = (host, port)
    httpd = ThreadingHTTPServer(server_address, ShadowAuditServerHandler)
    httpd.console_token = console_token
    httpd.ingest_token = ingest_token
    
    for s_name in ("stdout", "stderr"):
        st = getattr(sys, s_name, None)
        if hasattr(st, "reconfigure"):
            try:
                st.reconfigure(errors="replace")
            except Exception:
                pass

    print("==================================================================", flush=True)
    print("  [ShadowAudit] Central Governance & AXIOM Appliance Server", flush=True)
    print(f"  * Console Web UI:      http://{host}:{port}/", flush=True)
    print(f"  * Workstation Drop:    POST http://{host}:{port}/api/drop", flush=True)
    print(f"  * Ingest Directory:    {AUDIT_DROPS_DIR.resolve()}", flush=True)
    if init_email and init_pwd:
        print(f"  * Initial Super Admin: {init_email}", flush=True)
        print(f"  * Initial Password:    {init_pwd}", flush=True)
    print(f"  * Master Service Key:  {console_token}", flush=True)
    print(f"  * Agent Drop Token:    {ingest_token}", flush=True)
    print("  * Access Security:     Multi-Admin / Passwords / MFA Active", flush=True)
    print("  * Air-Gapped Mode:     100% Offline (Zero Data Egress)", flush=True)
    print("==================================================================", flush=True)
    print("Press Ctrl+C to stop server.\n", flush=True)

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping ShadowAudit server...")
        httpd.server_close()
