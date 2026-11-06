"""Tests for Commercial License Enforcement: Seat Limits and Strict Mode."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from shadow_audit.consolidator import consolidate_fleet_audits
from shadow_audit.licensing import LicenseInfo, generate_license_key, verify_license_key


def _create_mock_drop(path: Path, host: str) -> Path:
    drop = {
        "host": host,
        "company": "Acme Corp",
        "findings": [
            {
                "category": "processes",
                "tool": "ollama",
                "risk": "medium",
                "rule_id": "PROC-001",
                "evidence": "ollama serve running on port 11434",
            }
        ],
        "system_summary": {"os": "Linux", "total_findings": 1},
    }
    path.write_text(json.dumps(drop, indent=2), encoding="utf-8")
    return path


def test_soft_seat_limit_enforcement(tmp_path: Path):
    """When host count exceeds seat limit in soft mode, flag NON-COMPLIANT and add LIC-001 finding."""
    # Create 6 drops
    drops = []
    for i in range(6):
        p = tmp_path / f"audit_host_{i}.json"
        _create_mock_drop(p, f"workstation-{i}")
        drops.append(p)

    # License authorized for 5 seats (e.g. community default or 5-seat startup)
    lic = LicenseInfo(
        license_id="lic_test_123",
        company_name="Acme Corp",
        tier="startup",
        seat_limit=5,
        expires_at="2028-01-01T00:00:00Z",
        is_valid=True,
        status_message="Active Startup License",
    )

    res = consolidate_fleet_audits(
        audit_files=drops,
        company_name="Acme Corp",
        license_info=lic,
        strict_licensing=False,
    )

    att = res["fleet_attestation"]
    assert att["hosts_count"] == 6
    assert "NON-COMPLIANT (EXCEEDED LICENSE SEAT LIMIT" in att["status"]
    assert att["license"]["status"] == "Exceeded Seat Limit"

    # Verify LIC-001 finding is injected
    lic_findings = [f for f in res["findings"] if f.get("rule_id") == "LIC-001"]
    assert len(lic_findings) == 1
    assert "exceeding authorized seat limit of 5" in lic_findings[0]["evidence"]


def test_strict_seat_limit_enforcement_raises_permission_error(tmp_path: Path):
    """When host count exceeds seat limit with strict_licensing=True, raise PermissionError."""
    drops = []
    for i in range(10):
        p = tmp_path / f"audit_host_{i}.json"
        _create_mock_drop(p, f"workstation-{i}")
        drops.append(p)

    lic = LicenseInfo(
        license_id="lic_test_456",
        company_name="Acme Corp",
        tier="startup",
        seat_limit=5,
        expires_at="2028-01-01T00:00:00Z",
        is_valid=True,
        status_message="Active Startup License",
    )

    with pytest.raises(PermissionError) as exc_info:
        consolidate_fleet_audits(
            audit_files=drops,
            company_name="Acme Corp",
            license_info=lic,
            strict_licensing=True,
        )
    assert "exceed authorized seat limit of 5" in str(exc_info.value)


def test_enterprise_tier_keygen_and_verification(vendor_keypair):
    """Verify enterprise tier license generation and parsing."""
    key = generate_license_key(
        company_name="Global Enterprise Inc",
        tier="enterprise",
        seat_limit=1000,
        expires_at_iso="2029-12-31T23:59:59Z",
        private_key=vendor_keypair.private_b64,
    )
    info = verify_license_key(key)
    assert info.is_valid is True
    assert info.tier == "enterprise"
    assert info.seat_limit == 1000
    assert info.company_name == "Global Enterprise Inc"
