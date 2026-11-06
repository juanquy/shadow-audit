"""Tests for offline licensing and multi-workstation fleet consolidation."""
import base64
import hashlib
import hmac
import json
from pathlib import Path

import pytest

from shadow_audit.consolidator import consolidate_fleet_audits, render_fleet_compliance_markdown
from shadow_audit.licensing import generate_license_key, sign_ed25519, verify_license_key

from conftest import make_keypair

# Private half of the retired keypair that was committed to git before 2026-11-06.
# It is public knowledge now, so it must never validate a license again.
_COMPROMISED_OLD_PRIVKEY = "gq_Qj9EjeSJq6dbg5NaZp5BbYPzJ7c2feCGULFiMRoA="


def test_offline_license_generation_and_verification(vendor_keypair):
    key_sa2 = generate_license_key(
        company_name="Acme Health AI",
        tier="growth",
        seat_limit=100,
        expires_at_iso="2030-01-01T00:00:00Z",
        private_key=vendor_keypair.private_b64,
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
    bad_sa2 = verify_license_key(key_sa2[:-4] + "ABCD")
    assert bad_sa2.is_valid is False
    assert "tampered" in bad_sa2.status_message.lower()

    # Expired SA2 key should fail
    expired_sa2 = generate_license_key(
        company_name="Acme Health AI",
        expires_at_iso="2020-01-01T00:00:00Z",
        private_key=vendor_keypair.private_b64,
    )
    exp_info = verify_license_key(expired_sa2)
    assert exp_info.is_valid is False
    assert "expired" in exp_info.status_message.lower()


# ------------------------------------------------------------------------------------
# Forgery regression tests (each reproduces a bypass found in the 2026-11-06 review)
# ------------------------------------------------------------------------------------

def test_generation_refuses_without_private_key(monkeypatch):
    """There must be no built-in fallback signing key."""
    monkeypatch.delenv("SHADOW_AUDIT_LICENSE_PRIVKEY", raising=False)
    with pytest.raises(RuntimeError, match="signing key"):
        generate_license_key(company_name="Freeloader", tier="enterprise", seat_limit=100000)


def test_license_signed_with_compromised_old_key_is_rejected():
    payload = json.dumps(
        {"company": "Forger", "exp": "2099-01-01T00:00:00Z", "lic_id": "lic_x", "seats": 100000, "tier": "enterprise"},
        separators=(",", ":"), sort_keys=True,
    )
    b64 = base64.urlsafe_b64encode(payload.encode()).decode()
    forged = f"SA2.{b64}.{sign_ed25519(f'SA2.{b64}'.encode(), _COMPROMISED_OLD_PRIVKEY)}"

    info = verify_license_key(forged)
    assert info.is_valid is False
    assert "revoked" in info.status_message.lower()


def test_public_key_env_override_is_ignored(monkeypatch):
    """Setting SHADOW_AUDIT_LICENSE_PUBKEY to an attacker key must not make their licenses valid."""
    attacker = make_keypair()
    monkeypatch.setenv("SHADOW_AUDIT_LICENSE_PUBKEY", attacker.public_b64)
    forged = generate_license_key("Forger", "enterprise", 100000, "2099-01-01T00:00:00Z",
                                  private_key=attacker.private_b64)
    assert verify_license_key(forged).is_valid is False


def test_sa1_hmac_licenses_are_rejected():
    """SA1's shared secret shipped in every client, so SA1 tokens must never validate."""
    old_secret = "shadowaudit-airgapped-license-v1-seal-2026"
    payload = base64.urlsafe_b64encode(
        json.dumps({"company": "Forger", "exp": "2099-01-01T00:00:00Z", "seats": 100000, "tier": "enterprise"}).encode()
    ).decode()
    sig = base64.urlsafe_b64encode(hmac.new(old_secret.encode(), payload.encode(), hashlib.sha256).digest()).decode()
    info = verify_license_key(f"SA1.{payload}.{sig}")
    assert info.is_valid is False
    assert "sa1" in info.status_message.lower()


def test_customer_cli_cannot_create_licenses():
    from shadow_audit.cli import build_parser

    with pytest.raises(SystemExit):
        build_parser().parse_args(["license", "create", "--company", "X", "--tier", "enterprise"])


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
    """A license signed by an independent keypair verifies only against that keypair."""
    custom = make_keypair()
    key = generate_license_key(
        company_name="Isolated Corp",
        tier="partner",
        seat_limit=999,
        private_key=custom.private_b64,
    )

    # Verifying with matching custom pubkey succeeds
    valid_info = verify_license_key(key, public_key=custom.public_b64)
    assert valid_info.is_valid is True
    assert valid_info.company_name == "Isolated Corp"
    assert valid_info.tier == "partner"
    assert valid_info.seat_limit == 999

    # Verifying with the embedded vendor pubkey fails because keys don't match
    mismatch_info = verify_license_key(key)
    assert mismatch_info.is_valid is False
    assert "tampered" in mismatch_info.status_message.lower()


def test_cli_license_verify(capsys, vendor_keypair):
    """Customer CLI verifies vendor-issued SA2 licenses."""
    import argparse
    from shadow_audit.cli import cmd_license

    key = generate_license_key("CLI Test Org", "growth", 50, "2035-12-31T23:59:59Z",
                               private_key=vendor_keypair.private_b64)
    cmd_license(argparse.Namespace(action="verify", key=key))
    out = capsys.readouterr().out
    assert "Company:     CLI Test Org" in out
    assert "Format:      SA2 (ed25519)" in out
    assert "Status:      VALID" in out


def test_vendor_issue_script(capsys, vendor_keypair, monkeypatch):
    """scripts/issue_license.py issues keys that verify against the embedded public key."""
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "issue_license", Path(__file__).resolve().parent.parent / "scripts" / "issue_license.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    assert mod.main(["--company", "Partner Co", "--tier", "partner", "--seats", "10"]) == 2  # no key

    monkeypatch.setenv("SHADOW_AUDIT_LICENSE_PRIVKEY", vendor_keypair.private_b64)
    capsys.readouterr()
    assert mod.main(["--company", "Partner Co", "--tier", "partner", "--seats", "10"]) == 0
    key = capsys.readouterr().out.strip().splitlines()[0]
    assert verify_license_key(key).is_valid is True

