"""Tests for offline licensing and multi-workstation fleet consolidation."""
import json
from pathlib import Path

from shadow_audit.consolidator import consolidate_fleet_audits, render_fleet_compliance_markdown
from shadow_audit.licensing import generate_license_key, verify_license_key


def test_offline_license_generation_and_verification():
    key = generate_license_key(
        company_name="Acme Health AI",
        tier="growth",
        seat_limit=100,
        expires_at_iso="2030-01-01T00:00:00Z",
    )
    assert key.startswith("SA1.")

    info = verify_license_key(key)
    assert info.is_valid is True
    assert info.company_name == "Acme Health AI"
    assert info.tier == "growth"
    assert info.seat_limit == 100

    # Tampered key should fail
    tampered = key[:-4] + "ABCD"
    bad_info = verify_license_key(tampered)
    assert bad_info.is_valid is False
    assert "tampered" in bad_info.status_message.lower()


def test_fleet_consolidation(tmp_path):
    # Mock two workstation audit files
    w1 = tmp_path / "audit_dev1.json"
    w1.write_text(json.dumps({
        "host": "dev-laptop-alice",
        "findings": [
            {
                "tool": "MCP: bash-tool",
                "risk": "high",
                "rule_id": "MCP-HIGH-PRIVILEGE-TOOL",
                "evidence": "bash command execution exposed to agent",
            }
        ],
        "aibom": {
            "components": [
                {"name": "MCP Server: bash-tool", "type": "application", "bom-ref": "mcp:cursor:bash-tool"}
            ]
        }
    }), encoding="utf-8")

    w2 = tmp_path / "audit_dev2.json"
    w2.write_text(json.dumps({
        "host": "dev-laptop-bob",
        "findings": [
            {
                "tool": "Ollama Server",
                "risk": "high",
                "rule_id": "LOCAL-AI-PORT",
                "evidence": "port 11434 active",
            }
        ],
        "aibom": {
            "components": [
                {"name": "Ollama Server", "type": "machine-learning-model", "bom-ref": "local-ai:port:ollama-server"}
            ]
        }
    }), encoding="utf-8")

    fleet = consolidate_fleet_audits([w1, w2], company_name="FinTech Corp")

    att = fleet["fleet_attestation"]
    s = fleet["summary"]

    assert att["hosts_count"] == 2
    assert "dev-laptop-alice" in att["hosts_audited"]
    assert "dev-laptop-bob" in att["hosts_audited"]
    assert s["total_findings"] == 2
    assert s["high"] == 2
    assert s["total_components"] == 2
    assert len(att["sha256_fleet_seal"]) == 64

    md = render_fleet_compliance_markdown(fleet)
    assert "Master Fleet ISO/IEC 42001" in md
    assert "FinTech Corp" in md
    assert "dev-laptop-alice" in md
    assert "dev-laptop-bob" in md
