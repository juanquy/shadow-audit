"""Tests for Story 4.1: Standalone Single-Binary Execution and Packaging SLAs.

Asserts:
1. Binary size is strictly under 35 MB (NFR-COMPAT-02).
2. Binary executes standalone within the 3.0-second SLA (NFR-PERF-01).
3. Produces all valid audit, AI-BOM, and ISO 42001 compliance artifacts.
4. Offline Ed25519 licensing commands work standalone inside the binary.
"""
from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path

import pytest

BINARY_DIR = Path(__file__).resolve().parent.parent / "dist"
LINUX_BINARY = BINARY_DIR / "shadow-audit-linux-x86_64"

# Find any compiled binary in dist/
CANDIDATE_BINARIES = list(BINARY_DIR.glob("shadow-audit-*")) if BINARY_DIR.exists() else []
STANDALONE_BINARY = CANDIDATE_BINARIES[0] if CANDIDATE_BINARIES else LINUX_BINARY


@pytest.fixture(scope="module")
def binary_path():
    if not STANDALONE_BINARY.exists():
        pytest.skip(f"Compiled binary not found at {STANDALONE_BINARY}. Run scripts/build_binaries.sh first.")
    return STANDALONE_BINARY


def test_binary_size_under_35mb(binary_path):
    """NFR-COMPAT-02 & Story 4.1 AC: Standalone binary must be under 35 MB."""
    size_bytes = binary_path.stat().st_size
    max_bytes = 35 * 1024 * 1024  # 35 MB
    size_mb = size_bytes / (1024 * 1024)

    assert size_bytes < max_bytes, f"Binary size ({size_mb:.2f} MB) exceeds maximum 35 MB limit"
    assert size_bytes > 1 * 1024 * 1024, "Binary size too small; expected non-trivial executable"


def test_binary_audit_execution_and_latency(binary_path, tmp_path):
    """NFR-PERF-01 & Story 4.1 AC: Runs audit standalone within 3.0s SLA and produces valid artifacts."""
    start_time = time.perf_counter()
    proc = subprocess.run(
        [str(binary_path), "audit"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=10,
    )
    elapsed = time.perf_counter() - start_time

    assert proc.returncode == 0, f"Binary audit failed with stderr: {proc.stderr}"
    assert elapsed < 3.0, f"Binary audit execution took {elapsed:.2f}s, exceeding 3.0s SLA"

    # Verify generated artifacts in cwd
    out_dir = tmp_path / "audit_output"
    assert (out_dir / "audit_results.json").exists()
    assert (out_dir / "ai_bom.json").exists()
    assert (out_dir / "iso42001_evidence.json").exists()
    assert (out_dir / "iso42001_evidence.md").exists()

    # Validate compliance evidence from compiled binary
    comp = json.loads((out_dir / "iso42001_evidence.json").read_text(encoding="utf-8"))
    att = comp["attestation"]
    assert att["seal_version"] == 2
    assert len(att["sha256_evidence_seal"]) == 64
    assert att["status"] in ["COMPLIANT", "NON-COMPLIANT (EVIDENCE OF SHADOW AI DETECTED)"]

    # Validate CycloneDX AI-BOM from compiled binary
    bom = json.loads((out_dir / "ai_bom.json").read_text(encoding="utf-8"))
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.5"
    assert bom["serialNumber"].startswith("urn:uuid:")


def test_binary_aibom_and_compliance_subcommands(binary_path, tmp_path):
    """Verify standalone aibom and compliance subcommands run cleanly."""
    bom_path = tmp_path / "custom_aibom.json"
    proc_bom = subprocess.run(
        [str(binary_path), "aibom", "--out", str(bom_path)],
        capture_output=True,
        text=True,
    )
    assert proc_bom.returncode == 0
    assert bom_path.exists()

    comp_dir = tmp_path / "comp_out"
    proc_comp = subprocess.run(
        [str(binary_path), "compliance", "--out-dir", str(comp_dir)],
        capture_output=True,
        text=True,
    )
    assert proc_comp.returncode == 0
    assert (comp_dir / "iso42001_evidence.json").exists()
    assert (comp_dir / "iso42001_evidence.md").exists()


def test_binary_offline_licensing(binary_path):
    """The shipped binary can verify licenses but can never mint or accept forged ones."""
    # 1. License issuance must not exist in the customer binary
    proc_create = subprocess.run(
        [str(binary_path), "license", "create", "--company", "Freeloader", "--tier", "enterprise"],
        capture_output=True,
        text=True,
    )
    assert proc_create.returncode != 0
    assert "SA2." not in proc_create.stdout

    # 2. A license signed with the compromised pre-rotation key must be rejected
    import base64
    import json as _json
    from shadow_audit.licensing import sign_ed25519

    payload = base64.urlsafe_b64encode(_json.dumps(
        {"company": "Forger", "exp": "2099-01-01T00:00:00Z", "lic_id": "lic_x", "seats": 100000, "tier": "enterprise"},
        separators=(",", ":"), sort_keys=True,
    ).encode()).decode()
    forged = f"SA2.{payload}.{sign_ed25519(f'SA2.{payload}'.encode(), 'gq_Qj9EjeSJq6dbg5NaZp5BbYPzJ7c2feCGULFiMRoA=')}"

    proc_verify = subprocess.run(
        [str(binary_path), "license", "verify", "--key", forged],
        capture_output=True,
        text=True,
    )
    assert proc_verify.returncode == 0
    assert "Status:      INVALID" in proc_verify.stdout
    assert "revoked" in proc_verify.stdout.lower()


def test_binary_peak_memory_rss_under_60mb(binary_path, tmp_path):
    """NFR-PERF-02: Peak RAM footprint during workstation audit must be under 60 MB."""
    import sys

    # Measure isolated peak RSS using a fresh sub-process so pytest's cumulative process history is isolated
    res_code = f"""
import resource, subprocess, sys
p = subprocess.run([{repr(str(binary_path))}, 'audit'], capture_output=True)
rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
print(f"PEAK_KB:{{rss}}")
sys.exit(p.returncode)
"""
    proc = subprocess.run([sys.executable, "-c", res_code], cwd=tmp_path, capture_output=True, text=True)
    assert proc.returncode == 0, f"Subprocess failed with stderr: {proc.stderr}"

    peak_mb = None
    for line in proc.stdout.splitlines():
        if line.startswith("PEAK_KB:"):
            peak_mb = float(line.split(":")[1]) / 1024.0
            break

    assert peak_mb is not None, f"Could not determine peak RSS from output: {proc.stdout}"
    assert peak_mb < 60.0, f"Peak memory usage ({peak_mb:.2f} MB) exceeded 60 MB limit (NFR-PERF-02)"
    assert peak_mb > 5.0, f"Peak memory usage ({peak_mb:.2f} MB) suspiciously low"
