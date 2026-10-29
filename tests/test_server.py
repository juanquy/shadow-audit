"""Tests for ShadowAudit Central Appliance Web Server and Drop API."""
from __future__ import annotations

import json
import threading
import time
import urllib.request
import urllib.error
from http.server import ThreadingHTTPServer
from pathlib import Path

from shadow_audit.server import ShadowAuditServerHandler


def test_server_api_endpoints(tmp_path):
    drop_dir = tmp_path / "fleet_audits"
    drop_dir.mkdir(parents=True, exist_ok=True)

    # Configure server handler paths
    import shadow_audit.server as srv
    srv.AUDIT_DROPS_DIR = drop_dir
    srv.OUTPUT_DIR = tmp_path / "audit_output"
    srv.DASHBOARD_DIR = tmp_path / "dashboard"
    srv.OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    srv.DASHBOARD_DIR.mkdir(parents=True, exist_ok=True)

    # Create dummy index.html in dashboard
    (srv.DASHBOARD_DIR / "index.html").write_text("<h1>Dashboard Test</h1>", encoding="utf-8")

    server = ThreadingHTTPServer(("127.0.0.1", 0), ShadowAuditServerHandler)
    port = server.server_port

    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()

    time.sleep(0.1)
    base_url = f"http://127.0.0.1:{port}"

    try:
        # 1. Test GET /index.html
        with urllib.request.urlopen(f"{base_url}/index.html") as resp:
            assert resp.status == 200
            content = resp.read().decode("utf-8")
            assert "Dashboard Test" in content

        # 2. Test GET /api/status
        with urllib.request.urlopen(f"{base_url}/api/status") as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode("utf-8"))
            assert data["status"] == "ONLINE"
            assert data["drops_received"] == 0

        # 3. Test POST /api/drop (Workstation submitting audit)
        audit_payload = {
            "host": "dev-macbook-pro",
            "company": "Acme Inc",
            "findings": [
                {
                    "category": "mcp",
                    "rule_id": "MCP-UNPINNED-PACKAGE",
                    "tool": "filesystem",
                    "evidence": "npx -y @modelcontextprotocol/server-filesystem@latest",
                    "risk": "medium",
                }
            ],
        }
        req = urllib.request.Request(
            f"{base_url}/api/drop",
            data=json.dumps(audit_payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 201
            res_data = json.loads(resp.read().decode("utf-8"))
            assert res_data["status"] == "ACCEPTED"
            assert res_data["host"] == "dev-macbook-pro"

        # Verify drop file on disk
        drop_file = drop_dir / "audit_dev-macbook-pro.json"
        assert drop_file.exists()

        # 4. Test POST /api/consolidate (Sysadmin triggers fleet consolidation)
        req_cons = urllib.request.Request(
            f"{base_url}/api/consolidate",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_cons) as resp:
            assert resp.status == 200
            cons_data = json.loads(resp.read().decode("utf-8"))
            assert cons_data["status"] == "SUCCESS"
            assert cons_data["hosts_consolidated"] == 1
            assert cons_data["sha256_seal"] is not None

        # 5. Test GET /api/deploy/info
        with urllib.request.urlopen(f"{base_url}/api/deploy/info") as resp:
            assert resp.status == 200
            deploy_data = json.loads(resp.read().decode("utf-8"))
            assert deploy_data["console_url"] == base_url
            assert "powershell.exe" in deploy_data["intune"]["install_cmd"]
            assert base_url in deploy_data["intune"]["install_cmd"]
            assert base_url in deploy_data["jamf"]["parameter_4"]
            assert "ansible-playbook" in deploy_data["ansible"]["run_cmd"]

        # 6. Test GET /api/deploy/jamf/jamf_install.sh
        with urllib.request.urlopen(f"{base_url}/api/deploy/jamf/jamf_install.sh") as resp:
            assert resp.status == 200
            sh_content = resp.read().decode("utf-8")
            assert base_url in sh_content
            assert "ShadowAudit" in sh_content

        # 7. Test GET /api/deploy/windows/intunewin
        with urllib.request.urlopen(f"{base_url}/api/deploy/windows/intunewin") as resp:
            assert resp.status == 200
            intunewin_bytes = resp.read()
            assert len(intunewin_bytes) > 0

    finally:
        server.shutdown()
        server.server_close()
