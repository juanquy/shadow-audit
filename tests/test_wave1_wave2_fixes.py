"""Regression tests for Wave 1 & Wave 2 deep code review fixes."""
from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

import shadow_audit.server as srv
from shadow_audit import __version__
from shadow_audit.alerts import AlertConfig, AlertEngine, AlertRule
from shadow_audit.auth import AdminStore
from shadow_audit.consolidator import consolidate_fleet_audits
from shadow_audit.licensing import LicenseInfo
from shadow_audit.monitors.mcp_monitor import MCPMonitor
from shadow_audit.server import ShadowAuditServerHandler, derive_ingest_token
from shadow_audit.triage.features import FourStreamFeatures, extract_four_stream_features
from shadow_audit.triage.neural_core import SlotAttentionTriageModel
from shadow_audit.triage.train import train_model


def test_mcp_scoped_unpinned_and_no_substring_false_positives(tmp_path: Path):
    """Unpinned scoped npm packages must be caught; 'sh' inside paths/names must NOT false-positive."""
    cfg_path = tmp_path / "mcp.json"
    cfg_path.write_text(
        json.dumps(
            {
                "mcpServers": {
                    # Unpinned scoped npm package (previously bypassed because @scope has '@')
                    # Path contains 'sh' ('sharon', 'dashboard') - must NOT trigger MCP-HIGH-PRIVILEGE-TOOL
                    "dashboard-fs": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-filesystem", "/Users/sharon/dashboard"],
                    },
                    # Properly pinned scoped package with Windows path containing ':'
                    "pinned-win-fs": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-filesystem@1.2.3", r"C:\Users\sharon\project"],
                    },
                    # True high-privilege shell server
                    "real-shell": {
                        "command": "/bin/bash",
                        "args": ["-c", "id"],
                    },
                }
            }
        ),
        encoding="utf-8",
    )

    mon = MCPMonitor(workspace_root=tmp_path, approved_servers=["dashboard-fs", "pinned-win-fs", "real-shell"])
    servers, findings = mon.scan(sample_configs=[("Cursor", cfg_path)])
    assert len(servers) == 3

    by_tool = {}
    for f in findings:
        by_tool.setdefault(f["tool"], set()).add(f["rule_id"])

    assert "MCP-UNPINNED-PACKAGE" in by_tool.get("MCP: dashboard-fs (Cursor)", set())
    assert "MCP-HIGH-PRIVILEGE-TOOL" not in by_tool.get("MCP: dashboard-fs (Cursor)", set())

    # Pinned scoped package with Windows ':' path must have ZERO findings when approved
    assert "MCP: pinned-win-fs (Cursor)" not in by_tool

    # Real shell must still be flagged
    assert "MCP-HIGH-PRIVILEGE-TOOL" in by_tool.get("MCP: real-shell (Cursor)", set())


def test_fleet_consolidator_determinism_dedup_and_lic001_math(tmp_path: Path):
    """Fleet seal must be deterministic, admins.json ignored, duplicate hosts deduped, and LIC-001 counted."""
    # Fake admins.json accidentally sitting in drops folder must be ignored
    (tmp_path / "admins.json").write_text(json.dumps({"admins": {"a": {}}}), encoding="utf-8")

    # Older and newer drops for the exact same host
    old_drop = tmp_path / "audit_alpha_old.json"
    old_drop.write_text(
        json.dumps(
            {
                "host": "host-alpha",
                "generated_at": "2026-10-01T00:00:00+00:00",
                "findings": [
                    {"tool": "old-tool", "risk": "high", "rule_id": "LOCAL-AI-PORT", "evidence": "old"}
                ],
            }
        ),
        encoding="utf-8",
    )
    new_drop = tmp_path / "audit_alpha_new.json"
    new_drop.write_text(
        json.dumps(
            {
                "host": "host-alpha",
                "generated_at": "2026-11-01T00:00:00+00:00",
                "findings": [
                    {"tool": "new-tool", "risk": "medium", "rule_id": "LOCAL-AI-CLI", "evidence": "new"}
                ],
                "aibom": {"components": [{"bom-ref": "c1", "name": "Comp 1"}]},
            }
        ),
        encoding="utf-8",
    )

    # Second host so total unique hosts = 2, exceeding a 1-seat test license
    host2_drop = tmp_path / "audit_beta.json"
    host2_drop.write_text(
        json.dumps(
            {
                "host": "host-beta",
                "generated_at": "2026-11-01T00:00:00+00:00",
                "findings": [],
            }
        ),
        encoding="utf-8",
    )

    files = [tmp_path / "admins.json", old_drop, new_drop, host2_drop]
    lic = LicenseInfo("lic_1", "DetermCo", "startup", 1, "2030-01-01T00:00:00Z", True, "Active")

    run1 = consolidate_fleet_audits(files, company_name="DetermCo", license_info=lic)
    time.sleep(0.01)
    run2 = consolidate_fleet_audits(files, company_name="DetermCo", license_info=lic)

    # 1. admins.json excluded and host-alpha deduplicated -> exactly 2 hosts
    assert run1["fleet_attestation"]["hosts_count"] == 2
    assert run1["fleet_attestation"]["hosts_audited"] == ["host-alpha", "host-beta"]

    # 2. Only newer drop's finding kept + LIC-001 -> total_findings == high + medium + low == 2
    s = run1["summary"]
    assert s["total_findings"] == 2
    assert s["high"] == 1
    assert s["medium"] == 1
    assert s["low"] == 0
    assert s["total_findings"] == s["high"] + s["medium"] + s["low"]

    # 3. Canonical determinism (seal_version 2 & UUIDv5 AI-BOM serial identical across runs)
    assert run1["fleet_attestation"]["seal_version"] == 2
    assert run1["fleet_attestation"]["sha256_fleet_seal"] == run2["fleet_attestation"]["sha256_fleet_seal"]
    assert run1["fleet_attestation"]["aibom_reference"] == run2["fleet_attestation"]["aibom_reference"]


def test_server_protects_static_json_and_readiness(tmp_path: Path):
    """Static dashboard JSON files and /api/readiness must require auth; /api/status hides paths."""
    drop_dir = tmp_path / "fleet_audits"
    state_dir = tmp_path / "appliance_state"
    dash_dir = tmp_path / "dashboard"
    drop_dir.mkdir()
    state_dir.mkdir()
    dash_dir.mkdir()

    (dash_dir / "audit_results.json").write_text(json.dumps({"host": "secret-laptop", "findings": []}), encoding="utf-8")
    (dash_dir / "index.html").write_text("<h1>OK</h1>", encoding="utf-8")

    srv.AUDIT_DROPS_DIR = drop_dir
    srv.STATE_DIR = state_dir
    srv.DASHBOARD_DIR = dash_dir
    srv.ADMIN_STORE = AdminStore(state_dir / "admins.json")

    admin_tok = "sat_live_wave1_test_token"
    server = ThreadingHTTPServer(("127.0.0.1", 0), ShadowAuditServerHandler)
    server.console_token = admin_tok
    server.ingest_token = derive_ingest_token(admin_tok)
    port = server.server_port
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{port}"

    try:
        # Unauthenticated static JSON blocked
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(f"{base}/audit_results.json")
        assert exc.value.code == 401

        # Unauthenticated /api/readiness blocked
        with pytest.raises(urllib.error.HTTPError) as exc2:
            urllib.request.urlopen(f"{base}/api/readiness")
        assert exc2.value.code == 401

        # Unauthenticated /api/status hides endpoints & drop_directory
        with urllib.request.urlopen(f"{base}/api/status") as resp:
            status_pub = json.loads(resp.read().decode("utf-8"))
            assert status_pub["version"] == __version__
            assert "endpoints" not in status_pub
            assert "drop_directory" not in status_pub

        # Authenticated static JSON succeeds
        req = urllib.request.Request(
            f"{base}/audit_results.json",
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200
            assert json.loads(resp.read().decode("utf-8"))["host"] == "secret-laptop"
    finally:
        server.shutdown()
        server.server_close()


def test_auth_rate_limiting_and_thread_safety(tmp_path: Path):
    """Brute-force failures lock out after 5 attempts; concurrent saves do not corrupt admins.json."""
    store = AdminStore(tmp_path / "admins.json")
    email, pwd = store.bootstrap_default_admin_if_empty("sat_live_tok")

    for _ in range(5):
        adm, err = store.authenticate_credentials(email, "wrong-password")
        assert adm is None
        assert err == "Invalid email or password"

    # 6th attempt triggers lockout even with correct password
    adm, err = store.authenticate_credentials(email, pwd)
    assert adm is None
    assert "Too many failed login attempts" in err

    # Concurrent session creation & event logging must not raise or corrupt JSON
    errors = []

    def worker(i: int):
        try:
            store.log_event("TEST_CONCURRENT", f"actor-{i}", "", f"msg-{i}")
        except Exception as e:
            errors.append(e)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(10)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()

    assert not errors
    reloaded = json.loads((tmp_path / "admins.json").read_text(encoding="utf-8"))
    assert len(reloaded["audit_log"]) >= 10


def test_neural_core_exact_backprop_decreases_loss(tmp_path: Path):
    """Exact cross-entropy gradients must monotonically reduce loss on separable clean/threat data."""
    clean = FourStreamFeatures(
        host="clean",
        mcp_vector=[0.05] * 8,
        local_ai_vector=[0.0] * 8,
        ext_vector=[0.0] * 8,
        proc_vector=[0.0] * 8,
        summary_counts={"total_findings": 1},
    )
    threat = FourStreamFeatures(
        host="threat",
        mcp_vector=[0.9] * 8,
        local_ai_vector=[0.8] * 8,
        ext_vector=[0.7] * 8,
        proc_vector=[0.8] * 8,
        summary_counts={"total_findings": 8},
    )
    res = train_model([clean, threat], [0, 1], epochs=25, lr=0.1, weights_out=tmp_path / "w.json")
    assert res["final_loss"] < res["initial_loss"]
    assert res["accuracy"] == 1.0


def test_features_single_pass_and_deterministic_blake2b_tokens():
    """Verify fixed lowercase checks, category mappings, and deterministic token hashing."""
    audit = {
        "host": "dev-1",
        "findings": [
            {"category": "mcp", "rule_id": "MCP-UNPINNED-PACKAGE", "tool": "bash-helper", "evidence": "npx pkg@latest", "risk": "high"},
            {"category": "environment", "rule_id": "ENV-AI-API-KEY", "tool": "API Secret: OPENAI_API_KEY", "evidence": "OPENAI_API_KEY=sk-12...34", "risk": "high"},
            {"category": "process", "rule_id": "PROCESS-SHADOW-AI", "tool": "claude", "evidence": "claude daemon", "risk": "high"},
        ],
    }
    f1 = extract_four_stream_features(audit)
    f2 = extract_four_stream_features(audit)
    # custom_server_count (index 5) must be > 0 now that lowercase 'bash'/'npx' check works
    assert f1.mcp_vector[5] > 0.0
    assert f1.ext_vector[2] == 1.0
    assert f1.proc_vector[0] > 0.0
    assert f1.to_token_ids(vocab_size=1000, max_seq_len=16) == f2.to_token_ids(vocab_size=1000, max_seq_len=16)


def test_alerts_empty_findings_does_not_trigger_global_cooldown():
    """Calling fire([]) must not silence a subsequent high-severity alert."""
    cfg = AlertConfig(
        global_cooldown_seconds=3600,
        rules=[AlertRule(min_risk="high", channels=["stdout"], cooldown_seconds=1)],
    )
    engine = AlertEngine(cfg)
    assert engine.fire([], source_host="box", now=1000.0) == {}
    counts = engine.fire(
        [{"tool": "chatgpt", "risk": "high", "evidence": "running"}],
        source_host="box",
        now=1001.0,
    )
    assert counts == {"stdout": 1}


def test_pyinstaller_spec_excludes_cloudflare_and_includes_lazy_modules():
    """Verify shadow_audit.spec never ships vendor cloudflare worker and includes lazy modules."""
    spec_text = Path("shadow_audit.spec").read_text(encoding="utf-8")
    assert "'deploy', 'cloudflare'" not in spec_text
    assert "(os.path.join(ROOT_DIR, 'deploy'), 'deploy')" not in spec_text
    for mod in ("shadow_audit.server", "shadow_audit.auth", "shadow_audit.monitors.live_watcher", "shadow_audit.triage.neural_core"):
        assert f"'{mod}'" in spec_text
