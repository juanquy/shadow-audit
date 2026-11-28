"""Tests for Phase 2: AXIOM CPU & GPU Adjudication Engine."""
from __future__ import annotations

import json
from pathlib import Path

from shadow_audit.aibom import generate_aibom
from shadow_audit.compliance import build_compliance_evidence
from shadow_audit.triage.engine import AxiomTriageEngine
from shadow_audit.triage.features import extract_four_stream_features
from shadow_audit.triage.model import TriageQueue


def test_axiom_engine_initialization_and_provenance():
    engine = AxiomTriageEngine()
    assert engine.model_sha256 is not None
    assert len(engine.model_sha256) == 16
    assert engine.execution_provider in ("cuda", "mps", "cpu", "cpu-simd", "neural-slot-simd", "axiom-http-onnx", "axiom-http-pytorch")


def test_axiom_engine_clean_endpoint():
    engine = AxiomTriageEngine()
    clean_audit = {
        "host": "clean-laptop-01",
        "findings": [],
    }
    feats = extract_four_stream_features(clean_audit)
    item = engine.adjudicate(feats)

    assert item.host == "clean-laptop-01"
    assert item.verdict in ("MONITOR", "CLEAN")
    assert item.escalation_score < 0.25
    assert "normal operation" in item.forensic_explanation.lower()
    assert abs(sum(item.attention_weights.values()) - 1.0) < 1e-4


def test_axiom_engine_multi_stream_escalation():
    engine = AxiomTriageEngine()
    high_threat_audit = {
        "host": "compromised-dev-box",
        "findings": [
            # Stream 0: MCP high priv + plaintext secret
            {
                "category": "mcp",
                "rule_id": "MCP-HIGH-PRIVILEGE-TOOL",
                "tool": "root-bash",
                "evidence": "bash -c whoami",
                "risk": "critical",
            },
            {
                "category": "mcp",
                "rule_id": "MCP-PLAINTEXT-SECRET-ENV",
                "tool": "mcp-server",
                "evidence": "OPENAI_API_KEY=sk-proj-9847298374982374982374928374",
                "risk": "high",
            },
            # Stream 2: Browser extension unmanaged key
            {
                "category": "env_var",
                "rule_id": "ENV-UNMANAGED-API-KEY",
                "tool": "OPENAI_API_KEY",
                "evidence": "sk-proj-9847298374982374982374928374",
                "risk": "critical",
            },
            # Stream 3: Active stoplist agent
            {
                "category": "process",
                "rule_id": "PROC-STOPLIST-AGENT",
                "tool": "openclaw",
                "evidence": "openclaw autonomous agent active daemon",
                "risk": "high",
            },
        ],
    }

    feats = extract_four_stream_features(high_threat_audit)
    item = engine.adjudicate(feats)

    assert item.host == "compromised-dev-box"
    assert item.verdict == "ESCALATED"
    assert item.escalation_score >= 0.50
    assert item.corroboration_score > 0.0
    # Top stream should be MCP or Extensions
    assert item.top_stream in ("mcp", "extensions", "processes")
    assert "MULTI-STREAM ESCALATION" in item.forensic_explanation


def test_axiom_batch_adjudication_and_queue_sorting(tmp_path):
    engine = AxiomTriageEngine()

    audits = [
        {
            "host": "host-clean",
            "findings": [],
        },
        {
            "host": "host-medium",
            "findings": [
                {
                    "category": "local_ai",
                    "rule_id": "LOCAL-AI-PORT",
                    "tool": "Ollama Server",
                    "evidence": "Active listening port 11434 on 127.0.0.1:11434",
                    "risk": "medium",
                }
            ],
        },
        {
            "host": "host-critical",
            "findings": [
                {
                    "category": "mcp",
                    "rule_id": "MCP-HIGH-PRIVILEGE-TOOL",
                    "tool": "root-shell",
                    "evidence": "bash -c rm -rf",
                    "risk": "critical",
                },
                {
                    "category": "browser_extension",
                    "rule_id": "EXT-AI-UNKNOWN",
                    "tool": "Monica AI",
                    "evidence": "Extension ID: kldepnlclodngpbeojjdmogeffhdbfde",
                    "risk": "high",
                },
            ],
        },
    ]

    queue = engine.adjudicate_batch(audits)

    assert queue.total_endpoints == 3
    assert len(queue.items) == 3
    # Sorted descending by escalation score
    assert queue.items[0].host == "host-critical"
    assert queue.items[0].escalation_score >= queue.items[1].escalation_score
    assert queue.items[1].escalation_score >= queue.items[2].escalation_score

    # Save to disk
    out_file = tmp_path / "analyst_queue.json"
    queue.save(out_file)
    assert out_file.exists()

    data = json.loads(out_file.read_text(encoding="utf-8"))
    assert data["schema_version"] == 1
    assert data["summary"]["total_endpoints"] == 3
    assert len(data["items"]) == 3


def test_axiom_cpu_simd_fallback():
    # Force cpu-simd fallback
    engine = AxiomTriageEngine(force_provider="cpu-simd")
    assert engine.execution_provider == "cpu-simd"

    audit = {
        "host": "simd-host",
        "findings": [
            {
                "category": "mcp",
                "rule_id": "MCP-UNPINNED-PACKAGE",
                "tool": "filesystem",
                "evidence": "unpinned package",
                "risk": "medium",
            }
        ],
    }

    feats = extract_four_stream_features(audit)
    item = engine.adjudicate(feats)

    assert item.host == "simd-host"
    assert 0.0 <= item.escalation_score <= 1.0
    assert abs(sum(item.attention_weights.values()) - 1.0) < 1e-4


def test_triage_zero_impact_on_iso42001_compliance_seal():
    """CRITICAL INVARIANT: Running triage must never alter ISO 42001 evidence seal."""
    findings = [
        {
            "category": "mcp",
            "rule_id": "MCP-UNPINNED-PACKAGE",
            "tool": "filesystem",
            "evidence": "npx -y @modelcontextprotocol/server-filesystem@latest",
            "risk": "medium",
        }
    ]

    evidence_baseline = build_compliance_evidence(
        company="Acme Corp",
        host="dev-01",
        all_findings=findings,
        aibom_data={},
    )
    seal_baseline = evidence_baseline["attestation"]["sha256_evidence_seal"]

    # Run AXIOM Triage Engine over same data
    engine = AxiomTriageEngine()
    audit_data = {"host": "dev-01", "company": "Acme Corp", "findings": findings}
    queue = engine.adjudicate_batch([audit_data])
    assert len(queue.items) == 1

    # Recalculate compliance evidence
    evidence_after = build_compliance_evidence(
        company="Acme Corp",
        host="dev-01",
        all_findings=findings,
        aibom_data={},
    )
    seal_after = evidence_after["attestation"]["sha256_evidence_seal"]

    # Seals MUST be byte-identical
    assert seal_baseline == seal_after
