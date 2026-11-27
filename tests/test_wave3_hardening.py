"""Wave 3 production hardening regression tests:
- Smart HTTP fingerprinting on generic local AI ports (8080/8000)
- Process executable matching & self-process exclusion
- Multi-profile Chromium & Firefox extension scanning
- Zero-dependency SQLite WAL storage engine (concurrency & history)
- Appliance REST APIs: /api/hosts/history, /api/dispositions (RBAC), /api/consolidate ai_bom sync
"""
from __future__ import annotations

import http.server
import json
import sqlite3
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from shadow_audit import server as sa_server
from shadow_audit.auth import AdminStore
from shadow_audit.monitors.extension_monitor import ExtensionAndEnvMonitor
from shadow_audit.monitors.local_ai_monitor import LocalAIMonitor
from shadow_audit.monitors.process_monitor import ProcessMonitor, _matches_process_keyword
from shadow_audit.storage import ApplianceDB


# ---------------------------------------------------------------------------
# 1. LocalAIMonitor HTTP Fingerprinting
# ---------------------------------------------------------------------------
def _start_mock_http_server(handler_cls):
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd, port


def test_local_ai_monitor_ignores_non_ai_and_self_http_servers():
    class NonAiHandler(http.server.BaseHTTPRequestHandler):
        server_version = "ShadowAudit/2.0"

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body>ShadowAudit Central Governance Console</body></html>")

        def log_message(self, format, *args):
            pass

    httpd, port = _start_mock_http_server(NonAiHandler)
    try:
        assert LocalAIMonitor._verify_ai_http_endpoint(port) is False
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_local_ai_monitor_fingerprints_openai_compatible_server():
    class OpenAiLikeHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/v1/models":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"object": "list", "data": [{"id": "llama-3.1-8b"}]}).encode())
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, format, *args):
            pass

    httpd, port = _start_mock_http_server(OpenAiLikeHandler)
    try:
        assert LocalAIMonitor._verify_ai_http_endpoint(port) is True
    finally:
        httpd.shutdown()
        httpd.server_close()


# ---------------------------------------------------------------------------
# 2. ProcessMonitor Executable Matching & Self-Process Exclusion
# ---------------------------------------------------------------------------
def test_process_monitor_excludes_self_and_coincidental_paths():
    # Self-process invocations must never trigger false positives
    assert _matches_process_keyword("python3 -m shadow_audit watch --ollama", "ollama") is False
    assert _matches_process_keyword("/usr/local/bin/shadow-audit-linux-x86_64 audit", "cursor") is False

    # Coincidental parent directory names must not trigger false positives
    assert _matches_process_keyword("/home/dev/cursor-icons/cat /etc/hosts", "cursor") is False
    assert _matches_process_keyword("/opt/claude-docs-backup/rsync -a . /tmp", "claude") is False

    # Genuine AI process invocations must match
    assert _matches_process_keyword("/usr/bin/cursor --folder /workspace", "cursor") is True
    assert _matches_process_keyword("ollama serve", "ollama") is True
    assert _matches_process_keyword("/opt/bin/claude --print", "claude") is True


def test_process_monitor_scan_filters_correctly():
    monitor = ProcessMonitor()
    fake_lines = [
        "python3 -m shadow_audit serve --port 8080",
        "/home/dev/cursor-themes/grep foo bar",
        "/usr/bin/cursor --no-sandbox",
    ]
    findings = monitor.scan(sample_lines=fake_lines)
    assert len(findings) == 1
    assert findings[0]["tool"] == "cursor"
    assert "/usr/bin/cursor" in findings[0]["evidence"]


# ---------------------------------------------------------------------------
# 3. Multi-Profile Chromium & Firefox Extension Scanning
# ---------------------------------------------------------------------------
def test_extension_monitor_scans_multiple_chromium_profiles_and_firefox(tmp_path, monkeypatch):
    # Setup fake Chromium User Data with Default + Profile 1
    prof_default = tmp_path / "chrome" / "Default" / "Extensions" / "aaaa1111" / "1.0.0"
    prof_work = tmp_path / "chrome" / "Profile 1" / "Extensions" / "bbbb2222" / "2.0.0"
    prof_default.mkdir(parents=True)
    prof_work.mkdir(parents=True)
    (prof_default / "manifest.json").write_text(json.dumps({"name": "ChatGPT Sidebar Assistant", "version": "1.0.0"}), encoding="utf-8")
    (prof_work / "manifest.json").write_text(json.dumps({"name": "Claude Code Copilot", "version": "2.0.0"}), encoding="utf-8")

    # Setup fake Firefox profile with one active AI addon and one disabled AI addon
    ff_profile = tmp_path / "firefox" / "abc123.default-release"
    ff_profile.mkdir(parents=True)
    ff_ext_json = ff_profile / "extensions.json"
    ff_ext_json.write_text(
        json.dumps({
            "addons": [
                {
                    "id": "perplexity-helper@example.org",
                    "type": "extension",
                    "active": True,
                    "version": "1.2.0",
                    "defaultLocale": {"name": "Perplexity AI Helper"},
                },
                {
                    "id": "disabled-copilot@example.org",
                    "type": "extension",
                    "active": False,
                    "version": "0.9.0",
                    "defaultLocale": {"name": "GitHub Copilot Disabled"},
                },
            ]
        }),
        encoding="utf-8",
    )

    monitor = ExtensionAndEnvMonitor()
    monkeypatch.setattr(
        monitor,
        "_get_extension_dirs",
        lambda: [
            ("Google Chrome", tmp_path / "chrome" / "Default" / "Extensions"),
            ("Google Chrome (Profile 1)", tmp_path / "chrome" / "Profile 1" / "Extensions"),
        ],
    )
    monkeypatch.setattr(
        monitor,
        "_get_firefox_extension_files",
        lambda: [ff_ext_json],
    )
    monkeypatch.setattr(monitor, "scan_env_secrets", lambda: [])

    exts, findings = monitor.scan()
    assert len(exts) == 3
    tools = {f["tool"] for f in findings}
    assert any("ChatGPT Sidebar" in t for t in tools)
    assert any("Claude Code Copilot" in t for t in tools)
    assert any("Perplexity AI Helper" in t for t in tools)
    assert not any("Disabled" in t for t in tools)


# ---------------------------------------------------------------------------
# 4. ApplianceDB SQLite WAL Storage & Multi-Threaded Concurrency
# ---------------------------------------------------------------------------
def test_appliance_db_wal_history_and_concurrency(tmp_path):
    db_path = tmp_path / "shadow_audit.db"
    db = ApplianceDB(db_path)

    # Verify WAL journal mode is active
    with sqlite3.connect(str(db_path)) as conn:
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
    assert str(mode).lower() == "wal"

    errors = []

    def worker(idx: int):
        try:
            for round_i in range(5):
                db.record_drop(
                    f"host-{idx}",
                    {
                        "company": "Acme",
                        "generated_at": f"2026-11-27T00:0{round_i}:00Z",
                        "summary": {"total_findings": round_i + 1, "high": 1, "medium": round_i},
                        "findings": [{"rule_id": "MCP-001", "tool": "Test", "risk": "high"}],
                    },
                )
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    stats = db.get_stats()
    assert stats["unique_hosts"] == 8
    assert stats["total_drops_recorded"] == 40

    latest = db.list_latest_hosts()
    assert len(latest) == 8
    assert all(h["findings_count"] == 5 for h in latest)

    hist_host0 = db.get_host_history(host="host-0", limit=10)
    assert len(hist_host0) == 5

    db.record_consolidation(8, 40, "NON_COMPLIANT", "a" * 64)
    runs = db.list_consolidations(limit=5)
    assert len(runs) == 1
    assert runs[0]["hosts_count"] == 8
    assert runs[0]["sha256_fleet_seal"] == "a" * 64


# ---------------------------------------------------------------------------
# 5. Server APIs: /api/hosts/history, /api/dispositions (RBAC), /api/consolidate
# ---------------------------------------------------------------------------
def _http_json(url: str, method: str = "GET", payload=None, token: str | None = None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def test_server_history_dispositions_rbac_and_consolidate_bom_sync(tmp_path, monkeypatch):
    drops_dir = tmp_path / "fleet_audits"
    out_dir = tmp_path / "audit_output"
    dash_dir = tmp_path / "dashboard"
    state_dir = tmp_path / "appliance_state"
    for d in (drops_dir, out_dir, dash_dir, state_dir):
        d.mkdir(parents=True, exist_ok=True)
    (dash_dir / "index.html").write_text("<html></html>", encoding="utf-8")

    admin_store = AdminStore(state_dir / "admins.json")
    admin_store.bootstrap_default_admin_if_empty("master-token-xyz")
    # Create an auditor user and a security_analyst user
    aud_inv = admin_store.invite_admin("auditor@corp.local", "auditor", actor_email="admin@shadowaudit.local")
    aud_adm = admin_store.accept_invite(aud_inv["code"], "AuditorPass123!", "Compliance Auditor")
    aud_token = admin_store.create_session(aud_adm)

    ana_inv = admin_store.invite_admin("analyst@corp.local", "security_analyst", actor_email="admin@shadowaudit.local")
    ana_adm = admin_store.accept_invite(ana_inv["code"], "AnalystPass123!", "Sec Analyst")
    ana_token = admin_store.create_session(ana_adm)

    db = ApplianceDB(state_dir / "shadow_audit.db")
    disp_file = out_dir / "dispositions.jsonl"

    monkeypatch.setattr(sa_server, "AUDIT_DROPS_DIR", drops_dir)
    monkeypatch.setattr(sa_server, "OUTPUT_DIR", out_dir)
    monkeypatch.setattr(sa_server, "DASHBOARD_DIR", dash_dir)
    monkeypatch.setattr(sa_server, "STATE_DIR", state_dir)
    monkeypatch.setattr(sa_server, "ADMIN_STORE", admin_store)
    monkeypatch.setattr(sa_server, "APPLIANCE_DB", db)
    monkeypatch.setattr(sa_server, "DEFAULT_STORE", disp_file)

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), sa_server.ShadowAuditServerHandler)
    httpd.console_token = "master-token-xyz"
    httpd.ingest_token = sa_server.derive_ingest_token("master-token-xyz")
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()

    try:
        base = f"http://127.0.0.1:{port}"

        # Unauthenticated history request -> 401
        status, _ = _http_json(f"{base}/api/hosts/history")
        assert status == 401

        # Drop telemetry from an endpoint
        drop_payload = {
            "host": "eng-laptop-01",
            "company": "Acme Corp",
            "generated_at": "2026-11-27T12:00:00Z",
            "summary": {"total_findings": 1, "high": 1, "medium": 0, "low": 0},
            "findings": [
                {
                    "category": "mcp",
                    "rule_id": "MCP-001",
                    "tool": "filesystem-mcp",
                    "risk": "high",
                    "evidence": "/home/dev/.cursor/mcp.json",
                }
            ],
        }
        status, drop_resp = _http_json(f"{base}/api/drop", method="POST", payload=drop_payload, token=httpd.ingest_token)
        assert status == 201
        assert drop_resp["host"] == "eng-laptop-01"

        # Consolidate fleet -> updates dashboard/ai_bom.json and records SQLite consolidation
        status, cons_resp = _http_json(f"{base}/api/consolidate", method="POST", token="master-token-xyz")
        assert status == 200
        assert cons_resp["hosts_consolidated"] == 1
        assert (dash_dir / "ai_bom.json").exists()

        # Check SQLite host history via API
        status, hist = _http_json(f"{base}/api/hosts/history", token=aud_token)
        assert status == 200
        assert hist["db"]["unique_hosts"] == 1
        assert len(hist["history"]) == 1
        assert len(hist["consolidations"]) == 1

        # RBAC: Auditor cannot POST dispositions -> 403
        disp_body = {
            "verdict": "accepted_risk",
            "host": "eng-laptop-01",
            "category": "mcp",
            "rule_id": "MCP-001",
            "tool": "filesystem-mcp",
            "rule_risk": "high",
            "rationale": "Approved sandboxed dev tool",
        }
        status, _ = _http_json(f"{base}/api/dispositions", method="POST", payload=disp_body, token=aud_token)
        assert status == 403

        # Security Analyst can POST dispositions -> 201
        status, saved = _http_json(f"{base}/api/dispositions", method="POST", payload=disp_body, token=ana_token)
        assert status == 201
        assert saved["status"] == "RECORDED"
        assert saved["disposition"]["analyst"] == "analyst@corp.local"
        assert saved["disposition"]["verdict"] == "accepted_risk"

        # GET /api/dispositions returns the recorded verdict
        status, fetched = _http_json(f"{base}/api/dispositions", token=aud_token)
        assert status == 200
        assert len(fetched["latest"]) == 1
    finally:
        httpd.shutdown()
        httpd.server_close()
