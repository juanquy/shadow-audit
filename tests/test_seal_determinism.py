"""Regression tests for Work Order 01: Evidence Seal & AI-BOM Determinism.

Verifies:
1. Two consecutive compliance runs on an unchanged host produce an identical sha256_evidence_seal.
2. Two consecutive AI-BOM runs produce byte-identical JSON.
3. generated_at / metadata.timestamp still appear in the emitted documents.
4. seal_version: 2 is present in the attestation.
5. Order-canonical sorting of findings prevents monitor ordering drift.
6. Deliberate changes to host state (adding findings or components) DOES change both the serial and the seal.
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from typing import Any, Dict

import pytest

from shadow_audit.aibom import generate_aibom
from shadow_audit.cli import cmd_aibom, cmd_compliance, execute_full_audit
from shadow_audit.compliance import build_compliance_evidence, render_compliance_markdown
from shadow_audit.monitors.mcp_monitor import MCPServerEntry
from shadow_audit.policy import Policy


@pytest.fixture
def sample_components():
    mcp = [
        MCPServerEntry(
            client="Cursor",
            config_path="/home/dev/.cursor/mcp.json",
            name="filesystem-server",
            command="npx",
            args=["-y", "@modelcontextprotocol/server-filesystem@1.0.0"],
            env_keys=["AUTH_KEY"],
            is_approved=True,
        )
    ]
    proc = [
        {
            "tool": "ollama",
            "risk": "medium",
            "evidence": "Listening on port 11434",
        }
    ]
    return mcp, proc


@pytest.fixture
def sample_findings():
    return [
        {
            "tool": "MCP: root-shell",
            "risk": "high",
            "rule_id": "MCP-HIGH-PRIVILEGE-TOOL",
            "evidence": "bash command execution exposed to agent",
        },
        {
            "tool": "Cursor MCP",
            "risk": "medium",
            "rule_id": "MCP-UNPINNED-PACKAGE",
            "evidence": "Unpinned package: @modelcontextprotocol/server@latest",
        },
    ]


def test_consecutive_compliance_runs_produce_identical_seal(sample_findings):
    """AC 1, 3, 4: Unchanged host produces identical seal, retains generated_at, has seal_version: 2."""
    aibom_data = {"serialNumber": "urn:uuid:a3b8c0e2-6f14-4d89-9a25-8e7c1f03d5b7"}

    run1 = build_compliance_evidence("Acme Corp", "dev-workstation-1", sample_findings, aibom_data)
    time.sleep(0.005)  # Ensure wall-clock ticks forward
    run2 = build_compliance_evidence("Acme Corp", "dev-workstation-1", sample_findings, aibom_data)

    # 1. Identical seal
    seal1 = run1["attestation"]["sha256_evidence_seal"]
    seal2 = run2["attestation"]["sha256_evidence_seal"]
    assert seal1 == seal2, f"Expected identical seal, got {seal1} != {seal2}"

    # 3. generated_at still present in the unsigned envelope
    assert "generated_at" in run1["attestation"]
    assert "generated_at" in run2["attestation"]
    assert len(run1["attestation"]["generated_at"]) > 0

    # 4. seal_version: 2 present in attestation and rendered markdown
    assert run1["attestation"]["seal_version"] == 2
    assert run2["attestation"]["seal_version"] == 2

    md = render_compliance_markdown(run1)
    assert "**Seal Version:** 2" in md
    assert seal1 in md


def test_consecutive_aibom_runs_produce_byte_identical_json(sample_components):
    """AC 2, 3: Two consecutive AI-BOM runs produce byte-identical JSON and retain metadata.timestamp."""
    mcp, proc = sample_components

    bom1 = generate_aibom(
        company="Acme Corp",
        host="dev-workstation-1",
        mcp_servers=mcp,
        local_services=[],
        browser_extensions=[],
        process_findings=proc,
    )
    time.sleep(0.005)
    bom2 = generate_aibom(
        company="Acme Corp",
        host="dev-workstation-1",
        mcp_servers=mcp,
        local_services=[],
        browser_extensions=[],
        process_findings=proc,
    )

    # 2. Byte-identical JSON serialization
    json1 = json.dumps(bom1, sort_keys=True, indent=2)
    json2 = json.dumps(bom2, sort_keys=True, indent=2)
    assert json1 == json2, "AI-BOM output JSON was not byte-identical across consecutive runs"

    # Serial number is deterministic UUIDv5 URN
    assert bom1["serialNumber"] == bom2["serialNumber"]
    assert bom1["serialNumber"].startswith("urn:uuid:")

    # 3. metadata.timestamp still appears in emitted document
    assert "metadata" in bom1
    assert "timestamp" in bom1["metadata"]
    assert len(bom1["metadata"]["timestamp"]) > 0


def test_findings_summary_order_insensitivity(sample_findings):
    """AC 5 & Section 3.3: Findings order does not alter the seal (canonical sort by rule_id, tool, risk)."""
    aibom_data = {"serialNumber": "urn:uuid:test"}
    findings_forward = list(sample_findings)
    findings_reversed = list(reversed(sample_findings))

    ev1 = build_compliance_evidence("Acme Corp", "dev-box", findings_forward, aibom_data)
    ev2 = build_compliance_evidence("Acme Corp", "dev-box", findings_reversed, aibom_data)

    assert ev1["attestation"]["sha256_evidence_seal"] == ev2["attestation"]["sha256_evidence_seal"]


def test_deliberate_change_changes_serial_and_seal(sample_components, sample_findings):
    """AC 6: A deliberate change to host state (finding or component fixture) DOES change serial and seal."""
    mcp, proc = sample_components

    base_bom = generate_aibom("Acme Corp", "dev-box", mcp, [], [], proc)
    base_evidence = build_compliance_evidence("Acme Corp", "dev-box", sample_findings, base_bom)

    # 1. Deliberate change: add new finding
    added_finding = {
        "tool": "OpenAI API Key",
        "risk": "high",
        "rule_id": "ENV-AI-API-KEY",
        "evidence": "Found OPENAI_API_KEY in environment",
    }
    findings_with_added = sample_findings + [added_finding]
    evidence_with_added = build_compliance_evidence("Acme Corp", "dev-box", findings_with_added, base_bom)

    assert base_evidence["attestation"]["sha256_evidence_seal"] != evidence_with_added["attestation"]["sha256_evidence_seal"], (
        "Adding a finding must change the evidence seal!"
    )

    # 2. Deliberate change: add new component
    added_proc = [
        {"tool": "ollama", "risk": "medium", "evidence": "Listening on port 11434"},
        {"tool": "vllm", "risk": "high", "evidence": "Listening on port 8000"},
    ]
    bom_with_added = generate_aibom("Acme Corp", "dev-box", mcp, [], [], added_proc)

    assert base_bom["serialNumber"] != bom_with_added["serialNumber"], (
        "Adding a component must change the AI-BOM serial number!"
    )


def test_full_audit_pipeline_determinism(tmp_path, monkeypatch):
    """End-to-end integration test asserting CLI compliance and aibom commands produce deterministic output."""
    policy = Policy.load()
    inventory = {"company": "Determinism Corp"}

    # Run execute_full_audit twice
    res1, bom1, comp1 = execute_full_audit(policy, inventory)
    time.sleep(0.01)
    res2, bom2, comp2 = execute_full_audit(policy, inventory)

    assert comp1["attestation"]["sha256_evidence_seal"] == comp2["attestation"]["sha256_evidence_seal"]
    assert comp1["attestation"]["seal_version"] == 2
    assert json.dumps(bom1, sort_keys=True) == json.dumps(bom2, sort_keys=True)

    # Run cmd_aibom twice and compare output files
    out_dir = tmp_path / "audit_test"
    out_dir.mkdir()
    bom_file_1 = out_dir / "bom1.json"
    bom_file_2 = out_dir / "bom2.json"

    cmd_aibom(argparse.Namespace(out=str(bom_file_1)))
    time.sleep(0.01)
    cmd_aibom(argparse.Namespace(out=str(bom_file_2)))

    assert bom_file_1.read_bytes() == bom_file_2.read_bytes(), "cmd_aibom did not produce byte-identical files"

    # Run cmd_compliance twice to different dirs
    dir_a = tmp_path / "run_a"
    dir_b = tmp_path / "run_b"
    cmd_compliance(argparse.Namespace(out_dir=str(dir_a)))
    time.sleep(0.01)
    cmd_compliance(argparse.Namespace(out_dir=str(dir_b)))

    comp_a = json.loads((dir_a / "iso42001_evidence.json").read_text(encoding="utf-8"))
    comp_b = json.loads((dir_b / "iso42001_evidence.json").read_text(encoding="utf-8"))

    assert comp_a["attestation"]["sha256_evidence_seal"] == comp_b["attestation"]["sha256_evidence_seal"]
    assert comp_a["attestation"]["seal_version"] == 2
    assert (dir_a / "iso42001_evidence.md").exists()
    assert "**Seal Version:** 2" in (dir_a / "iso42001_evidence.md").read_text(encoding="utf-8")
