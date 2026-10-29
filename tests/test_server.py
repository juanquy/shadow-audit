"""Tests for ShadowAudit Central Appliance Web Server and Drop API."""
from __future__ import annotations

import json
import threading
import time
import urllib.request
import urllib.error
import pytest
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

    test_token = "sat_live_testsecrettoken1234567890"
    server = ThreadingHTTPServer(("127.0.0.1", 0), ShadowAuditServerHandler)
    server.console_token = test_token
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

        # 2. Test GET /api/status (Public health endpoint)
        with urllib.request.urlopen(f"{base_url}/api/status") as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode("utf-8"))
            assert data["status"] == "ONLINE"
            assert data["drops_received"] == 0

        # 3. Security: Test unauthenticated POST /api/drop rejection (HTTP 401)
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
        unauth_req = urllib.request.Request(
            f"{base_url}/api/drop",
            data=json.dumps(audit_payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(unauth_req)
        assert exc_info.value.code == 401

        # 4. Security: Test unauthenticated POST /api/consolidate rejection (HTTP 401)
        unauth_cons = urllib.request.Request(
            f"{base_url}/api/consolidate",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(unauth_cons)
        assert exc_info.value.code == 401

        # 5. Security: Test unauthenticated GET /api/queue rejection (HTTP 401)
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"{base_url}/api/queue")
        assert exc_info.value.code == 401

        # 6. Test Authenticated POST /api/drop (Bearer token)
        auth_req = urllib.request.Request(
            f"{base_url}/api/drop",
            data=json.dumps(audit_payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {test_token}",
            },
            method="POST",
        )
        with urllib.request.urlopen(auth_req) as resp:
            assert resp.status == 201
            res_data = json.loads(resp.read().decode("utf-8"))
            assert res_data["status"] == "ACCEPTED"
            assert res_data["host"] == "dev-macbook-pro"

        # Verify drop file on disk
        drop_file = drop_dir / "audit_dev-macbook-pro.json"
        assert drop_file.exists()

        # 7. Test Authenticated POST /api/consolidate (X-Console-Token header)
        auth_cons = urllib.request.Request(
            f"{base_url}/api/consolidate",
            data=b"{}",
            headers={
                "Content-Type": "application/json",
                "X-Console-Token": test_token,
            },
            method="POST",
        )
        with urllib.request.urlopen(auth_cons) as resp:
            assert resp.status == 200
            cons_data = json.loads(resp.read().decode("utf-8"))
            assert cons_data["status"] == "SUCCESS"
            assert cons_data["hosts_consolidated"] == 1
            assert cons_data["sha256_seal"] is not None

        # 8. Test Authenticated GET /api/certificate (?token= query param)
        with urllib.request.urlopen(f"{base_url}/api/certificate?token={test_token}") as resp:
            assert resp.status == 200
            cert_data = json.loads(resp.read().decode("utf-8"))
            assert cert_data["fleet_attestation"]["hosts_count"] == 1

        # 9. Test GET /api/deploy/info (Contains embedded token & enrollment commands)
        with urllib.request.urlopen(f"{base_url}/api/deploy/info") as resp:
            assert resp.status == 200
            deploy_data = json.loads(resp.read().decode("utf-8"))
            assert deploy_data["console_url"] == base_url
            assert deploy_data["console_token"] == test_token
            assert test_token in deploy_data["intune"]["install_cmd"]
            assert test_token in deploy_data["jamf"]["parameter_5"]
            assert test_token in deploy_data["ansible"]["run_cmd"]

        # 10. Test GET /api/deploy/jamf/jamf_install.sh (Token injected into script)
        with urllib.request.urlopen(f"{base_url}/api/deploy/jamf/jamf_install.sh") as resp:
            assert resp.status == 200
            sh_content = resp.read().decode("utf-8")
            assert base_url in sh_content
            assert test_token in sh_content

        # 11. Test GET /api/deploy/linux/install.sh (Token injected into quick-install script)
        with urllib.request.urlopen(f"{base_url}/api/deploy/linux/install.sh") as resp:
            assert resp.status == 200
            install_sh = resp.read().decode("utf-8")
            assert f'CONSOLE_TOKEN="{test_token}"' in install_sh
            assert 'Authorization: Bearer $CONSOLE_TOKEN' in install_sh

        # 12. Test GET /api/deploy/windows/intunewin
        with urllib.request.urlopen(f"{base_url}/api/deploy/windows/intunewin") as resp:
            assert resp.status == 200
            intunewin_bytes = resp.read()
            assert len(intunewin_bytes) > 0

    finally:
        server.shutdown()
        server.server_close()
