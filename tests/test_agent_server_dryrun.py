"""Regression tests for server <-> agent connection, reporting, and installer fixes."""
from __future__ import annotations

import http.server
import json
import os
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

from shadow_audit import server as sa_server
from shadow_audit.auth import AdminStore
from shadow_audit.monitors.live_watcher import LiveWatcher
from shadow_audit.monitors.user_homes import discover_user_homes
from shadow_audit.reporting import upload_audit_drop
from shadow_audit.storage import ApplianceDB


def _http_raw(url: str, method: str = "GET", body: bytes | None = None, token: str | None = None):
    headers = {}
    if body is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8", errors="replace")


def _setup_test_server(tmp_path, monkeypatch):
    drops_dir = tmp_path / "fleet_audits"
    out_dir = tmp_path / "audit_output"
    dash_dir = tmp_path / "dashboard"
    state_dir = tmp_path / "appliance_state"
    for d in (drops_dir, out_dir, dash_dir, state_dir):
        d.mkdir(parents=True, exist_ok=True)
    (dash_dir / "index.html").write_text("<html></html>", encoding="utf-8")
    # Seed a stale single-host iso42001_evidence.json to ensure consolidation replaces it
    (dash_dir / "iso42001_evidence.json").write_text(
        json.dumps({"attestation": {"audited_host": "stale-host", "sha256_evidence_seal": "0" * 64}, "findings": []}),
        encoding="utf-8",
    )

    admin_store = AdminStore(state_dir / "admins.json")
    admin_store.bootstrap_default_admin_if_empty("master-token-dryrun")
    db = ApplianceDB(state_dir / "shadow_audit.db")

    monkeypatch.setattr(sa_server, "AUDIT_DROPS_DIR", drops_dir)
    monkeypatch.setattr(sa_server, "OUTPUT_DIR", out_dir)
    monkeypatch.setattr(sa_server, "DASHBOARD_DIR", dash_dir)
    monkeypatch.setattr(sa_server, "STATE_DIR", state_dir)
    monkeypatch.setattr(sa_server, "ADMIN_STORE", admin_store)
    monkeypatch.setattr(sa_server, "APPLIANCE_DB", db)

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), sa_server.ShadowAuditServerHandler)
    httpd.console_token = "master-token-dryrun"
    httpd.ingest_token = sa_server.derive_ingest_token("master-token-dryrun")
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd, f"http://127.0.0.1:{port}", dash_dir


def test_server_normalizes_double_slash_rejects_non_dict_and_syncs_evidence(tmp_path, monkeypatch):
    httpd, base, dash_dir = _setup_test_server(tmp_path, monkeypatch)
    try:
        # 1. Trailing-slash double-slash URL `//api/drop` must normalize cleanly (201)
        pkt = {
            "host": "double-slash-host",
            "company": "DryRun LLC",
            "generated_at": "2026-11-27T21:00:00Z",
            "summary": {"total_findings": 1, "high": 1, "medium": 0, "low": 0},
            "findings": [{"category": "mcp", "rule_id": "MCP-001", "tool": "fs-mcp", "risk": "high", "evidence": "/tmp"}],
        }
        code, body = _http_raw(f"{base}//api/drop", "POST", json.dumps(pkt).encode(), token=httpd.ingest_token)
        assert code == 201, f"Expected 201 for //api/drop, got {code}: {body}"

        # 2. Non-object JSON body (`[]`) must return 400 Bad Request, never 500
        code, body = _http_raw(f"{base}/api/drop", "POST", b"[]", token=httpd.ingest_token)
        assert code == 400
        assert "object" in body.lower()

        # 3. Consolidation must replace stale dashboard/iso42001_evidence.json with fleet attestation
        code, body = _http_raw(f"{base}/api/consolidate", "POST", token=httpd.console_token)
        assert code == 200
        cons = json.loads(body)
        synced_ev = json.loads((dash_dir / "iso42001_evidence.json").read_text(encoding="utf-8"))
        assert synced_ev["attestation"]["sha256_evidence_seal"] == cons["sha256_seal"]
        assert synced_ev["attestation"]["hosts_count"] == 1
        assert len(synced_ev["findings"]) == 1

        # 4. Linux install.sh must check HTTP status and NOT blindly echo success on failure
        code, sh_script = _http_raw(f"{base}/api/deploy/linux/install.sh?token={httpd.ingest_token}")
        assert code == 200
        assert 'HTTP_CODE=' in sh_script
        assert 'mktemp' in sh_script
        assert 'CONSOLE_URL="${CONSOLE_URL%/}"' in sh_script

        # 5. Windows install.ps1 must support `irm | iex` (null MyCommand.Path + exe download fallback)
        code, ps_script = _http_raw(f"{base}/api/deploy/windows/install.ps1?token={httpd.ingest_token}")
        assert code == 200
        assert "/api/deploy/windows/exe" in ps_script
        assert "TrimEnd(\"/\")" in ps_script
        assert "agent.log" in ps_script
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_audit_output_file_does_not_pollute_cwd_and_supports_direct_upload(tmp_path, monkeypatch):
    httpd, base, _ = _setup_test_server(tmp_path, monkeypatch)
    isolated_cwd = tmp_path / "ro_cwd"
    isolated_cwd.mkdir()
    out_file = tmp_path / "packet.json"
    env = os.environ.copy()
    env["PYTHONPATH"] = str(Path.cwd())
    try:
        res = subprocess.run(
            [
                sys.executable, "-m", "shadow_audit", "audit",
                "--output-file", str(out_file),
                "--console-url", f"{base}/",  # intentional trailing slash
                "--token", httpd.ingest_token,
            ],
            cwd=str(isolated_cwd),
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert res.returncode == 0, f"stderr: {res.stderr}"
        assert out_file.exists()
        # CWD must remain completely untouched (no ./audit_output or ./dashboard created!)
        assert list(isolated_cwd.iterdir()) == []
        # Upload succeeded
        code, hist_raw = _http_raw(f"{base}/api/hosts/history", token=httpd.console_token)
        assert code == 200
        hist = json.loads(hist_raw)
        assert hist["db"]["total_drops_recorded"] == 1
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_live_watcher_reports_to_console_and_upload_retries(tmp_path, monkeypatch):
    httpd, base, _ = _setup_test_server(tmp_path, monkeypatch)
    try:
        watcher = LiveWatcher(
            interval_seconds=60,
            output_dir=tmp_path / "watcher_out",
            dashboard_dir=tmp_path / "watcher_dash",
            console_url=f"{base}/",
            console_token=httpd.ingest_token,
            write_dashboard=False,
        )
        results = watcher.scan_once()
        assert "aibom" in results
        assert not (tmp_path / "watcher_dash").exists()

        code, hist_raw = _http_raw(f"{base}/api/hosts/history", token=httpd.console_token)
        assert code == 200
        assert json.loads(hist_raw)["db"]["total_drops_recorded"] == 1

        # Verify upload_audit_drop fails fast on 401 without retrying
        try:
            upload_audit_drop(base, results, token="bad_token", retries=3, backoff_seconds=0.01)
            assert False, "Expected HTTPError on bad token"
        except urllib.error.HTTPError as exc:
            assert exc.code == 401
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_discover_user_homes_enumerates_multiple_users_when_elevated(tmp_path, monkeypatch):
    fake_root = tmp_path / "Users"
    (fake_root / "alice").mkdir(parents=True)
    (fake_root / "bob").mkdir(parents=True)
    (fake_root / "Public").mkdir(parents=True)
    (fake_root / "Shared").mkdir(parents=True)
    monkeypatch.setenv("SHADOW_AUDIT_SCAN_ALL_USERS", "1")

    homes = discover_user_homes(extra_roots=[fake_root])
    names = {p.name for p in homes}
    assert "alice" in names
    assert "bob" in names
    assert "Public" not in names
    assert "Shared" not in names


def test_cli_and_alerts_strict_cp1252_windows_safety(tmp_path, monkeypatch):
    """Simulate Windows non-UTF8 cp1252 pipe (errors='strict') so UnicodeEncodeError can never regress."""
    import io
    from shadow_audit.alerts import AlertConfig, AlertEngine
    from shadow_audit.cli import build_parser

    httpd, base, _ = _setup_test_server(tmp_path, monkeypatch)
    raw_buf = io.BytesIO()
    strict_cp1252 = io.TextIOWrapper(raw_buf, encoding="cp1252", errors="strict")
    monkeypatch.setattr(sys, "stdout", strict_cp1252)
    monkeypatch.setattr(sys, "stderr", strict_cp1252)

    try:
        parser = build_parser()
        # 1. `audit --output-file --console-url` on strict cp1252
        out_f = tmp_path / "win_cp1252_pkt.json"
        a1 = parser.parse_args(["audit", "--output-file", str(out_f), "--console-url", base, "--token", httpd.ingest_token])
        a1.func(a1)
        strict_cp1252.flush()

        # 2. `triage status` progress bar & unlocked features on strict cp1252
        a2 = parser.parse_args(["triage", "status", "--store", str(tmp_path / "empty.jsonl")])
        a2.func(a2)
        strict_cp1252.flush()

        # 3. `AlertEngine` stdout alert on strict cp1252
        eng = AlertEngine(AlertConfig())
        eng.fire([{"tool": "cursor", "risk": "high", "evidence": r"C:\Program Files\cursor\Cursor.exe"}], source_host="win11-host")
        strict_cp1252.flush()
    finally:
        httpd.shutdown()
        httpd.server_close()
