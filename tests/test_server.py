"""Tests for ShadowAudit Central Appliance Web Server and Drop API."""
from __future__ import annotations

import http.client
import json
import threading
import time
import urllib.request
import urllib.error
import pytest
from http.server import ThreadingHTTPServer
from pathlib import Path

from shadow_audit.server import ShadowAuditServerHandler, derive_ingest_token


def test_server_api_endpoints(tmp_path):
    drop_dir = tmp_path / "fleet_audits"
    drop_dir.mkdir(parents=True, exist_ok=True)

    # Configure server handler paths
    import shadow_audit.server as srv
    srv.AUDIT_DROPS_DIR = drop_dir
    srv.OUTPUT_DIR = tmp_path / "audit_output"
    srv.DASHBOARD_DIR = tmp_path / "dashboard"
    srv.DIST_DIR = tmp_path / "dist"
    srv.OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    srv.DASHBOARD_DIR.mkdir(parents=True, exist_ok=True)
    srv.DIST_DIR.mkdir(parents=True, exist_ok=True)

    # Create dummy index.html in dashboard and a sensitive file outside dist/dashboard
    (srv.DASHBOARD_DIR / "index.html").write_text("<h1>Dashboard Test</h1>", encoding="utf-8")
    (srv.DIST_DIR / "shadow-audit-linux-x86_64").write_bytes(b"ELF-binary-stub")
    secret_outside = tmp_path / "keep-local.txt"
    secret_outside.write_text("TOP_SECRET_DO_NOT_LEAK", encoding="utf-8")

    test_token = "sat_live_testsecrettoken1234567890"
    ingest_token = derive_ingest_token(test_token)
    server = ThreadingHTTPServer(("127.0.0.1", 0), ShadowAuditServerHandler)
    server.console_token = test_token
    server.ingest_token = ingest_token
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

        # 5. Security: Test unauthenticated GET /api/queue & /api/deploy/* rejection (HTTP 401)
        for protected_path in (
            "/api/queue",
            "/api/deploy/info",
            "/api/deploy/windows/install.ps1",
            "/api/deploy/jamf/jamf_install.sh",
            "/api/deploy/ansible/playbook.yml",
            "/api/deploy/linux/install.sh",
        ):
            with pytest.raises(urllib.error.HTTPError) as exc_info:
                urllib.request.urlopen(f"{base_url}{protected_path}")
            assert exc_info.value.code == 401

        # 5b. Security: Path traversal attempt via raw HTTP client (/dist/../keep-local.txt) must be blocked
        conn = http.client.HTTPConnection("127.0.0.1", port)
        conn.request("GET", "/dist/../keep-local.txt")
        trav_resp = conn.getresponse()
        trav_body = trav_resp.read().decode("utf-8", errors="ignore")
        conn.close()
        assert trav_resp.status in (403, 404)
        assert "TOP_SECRET_DO_NOT_LEAK" not in trav_body

        # Valid binary inside /dist/ still downloads cleanly
        with urllib.request.urlopen(f"{base_url}/dist/shadow-audit-linux-x86_64") as resp:
            assert resp.status == 200
            assert resp.read() == b"ELF-binary-stub"

        # 6. Test Authenticated POST /api/drop using dedicated ingest_token (Bearer token)
        auth_req = urllib.request.Request(
            f"{base_url}/api/drop",
            data=json.dumps(audit_payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {ingest_token}",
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

        # 6b. Security: Ingest token CANNOT call admin endpoints (/api/consolidate, /api/queue, /api/certificate)
        ingest_cons = urllib.request.Request(
            f"{base_url}/api/consolidate",
            data=b"{}",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {ingest_token}",
            },
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(ingest_cons)
        assert exc_info.value.code == 401

        # 7. Test Authenticated POST /api/consolidate (X-Console-Token header with admin token)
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

        # 9. Test Authenticated GET /api/deploy/info (Returns write-only ingest_token for scripts, never raw admin token)
        with urllib.request.urlopen(f"{base_url}/api/deploy/info?token={test_token}") as resp:
            assert resp.status == 200
            deploy_data = json.loads(resp.read().decode("utf-8"))
            assert deploy_data["console_url"] == base_url
            assert deploy_data["console_token"] == ingest_token
            assert ingest_token in deploy_data["intune"]["install_cmd"]
            assert ingest_token in deploy_data["jamf"]["parameter_5"]
            assert ingest_token in deploy_data["ansible"]["run_cmd"]
            assert test_token not in json.dumps(deploy_data)

        # 10. Test GET /api/deploy/jamf/jamf_install.sh (Ingest token injected into script)
        with urllib.request.urlopen(f"{base_url}/api/deploy/jamf/jamf_install.sh?token={ingest_token}") as resp:
            assert resp.status == 200
            sh_content = resp.read().decode("utf-8")
            assert base_url in sh_content
            assert ingest_token in sh_content
            assert test_token not in sh_content

        # 11. Test GET /api/deploy/linux/install.sh (Ingest token injected into quick-install script)
        with urllib.request.urlopen(f"{base_url}/api/deploy/linux/install.sh?token={ingest_token}") as resp:
            assert resp.status == 200
            install_sh = resp.read().decode("utf-8")
            assert f'CONSOLE_TOKEN="{ingest_token}"' in install_sh
            assert 'Authorization: Bearer $CONSOLE_TOKEN' in install_sh

        # 12. Test GET /api/deploy/windows/intunewin
        with urllib.request.urlopen(f"{base_url}/api/deploy/windows/intunewin") as resp:
            assert resp.status == 200
            intunewin_bytes = resp.read()
            assert len(intunewin_bytes) > 0

    finally:
        server.shutdown()
        server.server_close()


def test_audit_output_file_and_multi_host_drop(tmp_path, monkeypatch):
    """End-to-end verification: CLI `audit --output-file` writes `host` and does not collide on console drops."""
    from shadow_audit import cli
    import shadow_audit.server as srv

    drop_dir = tmp_path / "fleet_audits"
    out_dir = tmp_path / "audit_output"
    dash_dir = tmp_path / "dashboard"
    drop_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    dash_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setattr(cli, "OUT_DIR", out_dir)
    monkeypatch.setattr(cli, "DASH_DIR", dash_dir)
    srv.AUDIT_DROPS_DIR = drop_dir
    srv.OUTPUT_DIR = out_dir
    srv.DASHBOARD_DIR = dash_dir

    # Run `shadow-audit audit --output-file` as host-alpha
    custom_out_1 = tmp_path / "custom_host1.json"
    monkeypatch.setattr("socket.gethostname", lambda: "laptop-alpha-01")
    rc1 = cli.main(["audit", "--output-file", str(custom_out_1)])
    assert rc1 == 0
    assert custom_out_1.exists()
    pkt1 = json.loads(custom_out_1.read_text(encoding="utf-8"))
    assert pkt1["host"] == "laptop-alpha-01"
    assert "aibom" in pkt1

    # Run `shadow-audit audit --output-file` as host-beta
    custom_out_2 = tmp_path / "custom_host2.json"
    monkeypatch.setattr("socket.gethostname", lambda: "laptop-beta-02")
    rc2 = cli.main(["audit", "--output-file", str(custom_out_2)])
    assert rc2 == 0
    pkt2 = json.loads(custom_out_2.read_text(encoding="utf-8"))
    assert pkt2["host"] == "laptop-beta-02"

    # Drop both packets to the server and consolidate
    admin_tok = "sat_live_e2e_admin_tok"
    ingest_tok = derive_ingest_token(admin_tok)
    server = ThreadingHTTPServer(("127.0.0.1", 0), ShadowAuditServerHandler)
    server.console_token = admin_tok
    server.ingest_token = ingest_tok
    port = server.server_port
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    base_url = f"http://127.0.0.1:{port}"

    try:
        for pkt_path in (custom_out_1, custom_out_2):
            req = urllib.request.Request(
                f"{base_url}/api/drop",
                data=pkt_path.read_bytes(),
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {ingest_tok}",
                },
                method="POST",
            )
            with urllib.request.urlopen(req) as resp:
                assert resp.status == 201

        cons_req = urllib.request.Request(
            f"{base_url}/api/consolidate",
            data=b"{}",
            headers={"X-Console-Token": admin_tok},
            method="POST",
        )
        with urllib.request.urlopen(cons_req) as resp:
            assert resp.status == 200
            cons_res = json.loads(resp.read().decode("utf-8"))
            assert cons_res["hosts_consolidated"] == 2
    finally:
        server.shutdown()
        server.server_close()


def test_standalone_binary_downloads_and_install_agent(tmp_path, monkeypatch):
    """Verify Option 3: standalone binary downloads for Windows/macOS/Linux and `install-agent` enrollment."""
    from shadow_audit import cli
    import shadow_audit.server as srv

    drop_dir = tmp_path / "fleet_audits"
    out_dir = tmp_path / "audit_output"
    dash_dir = tmp_path / "dashboard"
    dist_dir = tmp_path / "dist"
    drop_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    dash_dir.mkdir(parents=True, exist_ok=True)
    dist_dir.mkdir(parents=True, exist_ok=True)

    # Create a mock local Linux binary in dist_dir; leave Windows/macOS absent to verify 302 redirect fallback
    linux_bin = dist_dir / "shadow-audit-linux-x86_64"
    linux_bin.write_bytes(b"ELF_MOCK_BINARY")

    monkeypatch.setattr(cli, "OUT_DIR", out_dir)
    monkeypatch.setattr(cli, "DASH_DIR", dash_dir)
    monkeypatch.setattr(srv, "AUDIT_DROPS_DIR", drop_dir)
    monkeypatch.setattr(srv, "OUTPUT_DIR", out_dir)
    monkeypatch.setattr(srv, "DASHBOARD_DIR", dash_dir)
    monkeypatch.setattr(srv, "DIST_DIR", dist_dir)

    admin_tok = "sat_live_bin_admin"
    ingest_tok = derive_ingest_token(admin_tok)
    server = ThreadingHTTPServer(("127.0.0.1", 0), ShadowAuditServerHandler)
    server.console_token = admin_tok
    server.ingest_token = ingest_tok
    port = server.server_port
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    base_url = f"http://127.0.0.1:{port}"

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    no_redirect_opener = urllib.request.build_opener(NoRedirect)

    try:
        # 1. Local Linux binary in dist/ is served directly (200 OK)
        with urllib.request.urlopen(f"{base_url}/api/deploy/linux/binary") as resp:
            assert resp.status == 200
            assert resp.read() == b"ELF_MOCK_BINARY"

        # 2. Missing cross-OS binaries (Windows .exe, macOS arm64, macOS x86_64) redirect (302) to GitHub Releases
        for route, expected_bin in (
            ("/api/deploy/windows/exe", "shadow-audit-windows-x64.exe"),
            ("/api/deploy/macos/arm64", "shadow-audit-darwin-arm64"),
            ("/api/deploy/macos/x86_64", "shadow-audit-darwin-x86_64"),
        ):
            with pytest.raises(urllib.error.HTTPError) as exc_info:
                no_redirect_opener.open(f"{base_url}{route}")
            assert exc_info.value.code == 302
            assert exc_info.value.headers["Location"].endswith(f"/{expected_bin}")

        # 3. If Windows .exe is placed in dist/, it is served directly (200 OK)
        win_bin = dist_dir / "shadow-audit-windows-x64.exe"
        win_bin.write_bytes(b"MZ_MOCK_WINDOWS_EXE")
        with urllib.request.urlopen(f"{base_url}/api/deploy/windows/exe") as resp:
            assert resp.status == 200
            assert resp.read() == b"MZ_MOCK_WINDOWS_EXE"

        # 4. Test `shadow-audit install-agent --console-url <url> --token <ingest_tok>`
        monkeypatch.setattr("socket.gethostname", lambda: "smb-win-workstation-01")
        rc = cli.main([
            "install-agent",
            "--console-url", base_url,
            "--token", ingest_tok,
            "--out-dir", str(out_dir),
        ])
        assert rc == 0
        dropped_file = drop_dir / "audit_smb-win-workstation-01.json"
        assert dropped_file.exists()
        dropped_data = json.loads(dropped_file.read_text(encoding="utf-8"))
        assert dropped_data["host"] == "smb-win-workstation-01"

        # 5. Test zero-arg execution (double-click standalone binary behavior)
        rc_noarg = cli.main([])
        assert rc_noarg == 0
        assert (out_dir / "audit_results.json").exists()
    finally:
        server.shutdown()
        server.server_close()
