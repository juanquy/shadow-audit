"""Tests for offline licensing and multi-workstation fleet consolidation."""
import json
from pathlib import Path

from shadow_audit.consolidator import consolidate_fleet_audits, render_fleet_compliance_markdown
from shadow_audit.licensing import generate_license_key, verify_license_key


def test_offline_license_generation_and_verification():
    # 1. Test SA2 (Ed25519 asymmetric default)
    key_sa2 = generate_license_key(
        company_name="Acme Health AI",
        tier="growth",
        seat_limit=100,
        expires_at_iso="2030-01-01T00:00:00Z",
    )
    assert key_sa2.startswith("SA2.")

    info_sa2 = verify_license_key(key_sa2)
    assert info_sa2.is_valid is True
    assert info_sa2.company_name == "Acme Health AI"
    assert info_sa2.tier == "growth"
    assert info_sa2.seat_limit == 100
    assert info_sa2.key_version == "SA2"
    assert info_sa2.algorithm == "ed25519"

    # Tampered SA2 key should fail
    tampered_sa2 = key_sa2[:-4] + "ABCD"
    bad_sa2 = verify_license_key(tampered_sa2)
    assert bad_sa2.is_valid is False
    assert "tampered" in bad_sa2.status_message.lower()

    # Expired SA2 key should fail
    expired_sa2 = generate_license_key(
        company_name="Acme Health AI",
        expires_at_iso="2020-01-01T00:00:00Z",
    )
    exp_info = verify_license_key(expired_sa2)
    assert exp_info.is_valid is False
    assert "expired" in exp_info.status_message.lower()

    # 2. Test SA1 (HMAC backwards compatibility)
    key_sa1 = generate_license_key(
        company_name="Legacy Corp",
        tier="startup",
        seat_limit=25,
        expires_at_iso="2030-01-01T00:00:00Z",
        version="SA1",
    )
    assert key_sa1.startswith("SA1.")

    info_sa1 = verify_license_key(key_sa1)
    assert info_sa1.is_valid is True
    assert info_sa1.company_name == "Legacy Corp"
    assert info_sa1.tier == "startup"
    assert info_sa1.seat_limit == 25
    assert info_sa1.key_version == "SA1"
    assert info_sa1.algorithm == "hmac-sha256"

    # Tampered SA1 key should fail
    tampered_sa1 = key_sa1[:-4] + "WXYZ"
    bad_sa1 = verify_license_key(tampered_sa1)
    assert bad_sa1.is_valid is False
    assert "tampered" in bad_sa1.status_message.lower()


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


def test_ed25519_custom_keypair_isolation():
    """Verify that an arbitrary independent Ed25519 keypair can sign and verify."""
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.hazmat.primitives import serialization
    import base64

    custom_priv = ed25519.Ed25519PrivateKey.generate()
    custom_pub = custom_priv.public_key()

    priv_b64 = base64.urlsafe_b64encode(
        custom_priv.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
    ).decode("utf-8")

    pub_b64 = base64.urlsafe_b64encode(
        custom_pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    ).decode("utf-8")

    key = generate_license_key(
        company_name="Isolated Corp",
        tier="partner",
        seat_limit=999,
        private_key=priv_b64,
        version="SA2",
    )

    # Verifying with matching custom pubkey succeeds
    valid_info = verify_license_key(key, public_key=pub_b64)
    assert valid_info.is_valid is True
    assert valid_info.company_name == "Isolated Corp"
    assert valid_info.tier == "partner"
    assert valid_info.seat_limit == 999

    # Verifying with default vendor pubkey fails because keys don't match
    mismatch_info = verify_license_key(key)
    assert mismatch_info.is_valid is False
    assert "tampered" in mismatch_info.status_message.lower()


def test_cli_license_subcommands(capsys):
    """Verify CLI license create and verify commands for SA2 and SA1."""
    import argparse
    from shadow_audit.cli import cmd_license

    # 1. CLI create SA2
    args_create_sa2 = argparse.Namespace(
        action="create",
        company="CLI Test Org",
        tier="growth",
        seats=50,
        expires="2035-12-31T23:59:59Z",
        version="SA2",
    )
    cmd_license(args_create_sa2)
    captured = capsys.readouterr().out
    assert "Generated Offline License Key for 'CLI Test Org':" in captured
    assert "SA2." in captured
    key_line = [line for line in captured.splitlines() if line.startswith("SA2.")][0]

    # 2. CLI verify SA2
    args_verify_sa2 = argparse.Namespace(
        action="verify",
        key=key_line,
    )
    cmd_license(args_verify_sa2)
    captured_verify = capsys.readouterr().out
    assert "Company:     CLI Test Org" in captured_verify
    assert "Format:      SA2 (ed25519)" in captured_verify
    assert "Status:      VALID" in captured_verify

    # 3. CLI create SA1
    args_create_sa1 = argparse.Namespace(
        action="create",
        company="CLI Legacy Org",
        tier="startup",
        seats=10,
        expires="2035-12-31T23:59:59Z",
        version="SA1",
    )
    cmd_license(args_create_sa1)
    captured_sa1 = capsys.readouterr().out
    assert "SA1." in captured_sa1
    key_line_sa1 = [line for line in captured_sa1.splitlines() if line.startswith("SA1.")][0]

    # 4. CLI verify SA1
    args_verify_sa1 = argparse.Namespace(
        action="verify",
        key=key_line_sa1,
    )
    cmd_license(args_verify_sa1)
    captured_verify_sa1 = capsys.readouterr().out
    assert "Company:     CLI Legacy Org" in captured_verify_sa1
    assert "Format:      SA1 (hmac-sha256)" in captured_verify_sa1
    assert "Status:      VALID" in captured_verify_sa1

