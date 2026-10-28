"""Tests for Phase 1: AXIOM Feature Harvester & Readiness Gate."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from shadow_audit.disposition import Disposition, DispositionStore
from shadow_audit.triage.features import (
    FourStreamFeatures,
    calculate_shannon_entropy,
    extract_four_stream_features,
)
from shadow_audit.triage.gate import ReadinessGate, evaluate_fleet_readiness


def test_shannon_entropy_calculation():
    # Empty string
    assert calculate_shannon_entropy("") == 0.0
    # Single character repetition (low entropy)
    assert calculate_shannon_entropy("aaaaaaaa") == 0.0
    # Predictable pattern
    low_ent = calculate_shannon_entropy("abcabcabc")
    # High-entropy cryptographic token
    high_ent = calculate_shannon_entropy("sk-proj-9xL2kM90QwE8R7tY1uI3oP5aS7dF9gH")
    assert high_ent > low_ent
    assert high_ent > 4.0


def test_four_stream_feature_extraction():
    audit_data = {
        "host": "dev-workstation-42",
        "findings": [
            # Stream 0: MCP
            {
                "category": "mcp",
                "rule_id": "MCP-UNPINNED-PACKAGE",
                "tool": "filesystem",
                "evidence": "npx -y @modelcontextprotocol/server-filesystem@latest",
                "risk": "medium",
            },
            {
                "category": "mcp",
                "rule_id": "MCP-HIGH-PRIVILEGE-TOOL",
                "tool": "root-shell",
                "evidence": "bash -c whoami",
                "risk": "high",
            },
            {
                "category": "mcp",
                "rule_id": "MCP-PLAINTEXT-SECRET-ENV",
                "tool": "custom-mcp",
                "evidence": "OPENAI_API_KEY=sk-proj-8394875928374982374982374",
                "risk": "critical",
            },
            # Stream 1: Local AI
            {
                "category": "local_ai",
                "rule_id": "LOCAL-AI-PORT",
                "tool": "Ollama Server",
                "evidence": "Active listening port 11434 on http://127.0.0.1:11434",
                "risk": "high",
            },
            {
                "category": "local_ai",
                "rule_id": "LOCAL-AI-CLI",
                "tool": "Aider AI",
                "evidence": "Binary installed at /usr/local/bin/aider",
                "risk": "medium",
            },
            # Stream 2: Extensions
            {
                "category": "browser_extension",
                "rule_id": "EXT-AI-UNKNOWN",
                "tool": "Monica - Your AI Copilot",
                "evidence": "Extension ID: kldepnlclodngpbeojjdmogeffhdbfde",
                "risk": "high",
            },
            {
                "category": "env_var",
                "rule_id": "ENV-UNMANAGED-API-KEY",
                "tool": "OPENAI_API_KEY",
                "evidence": "sk-proj-1234567890abcdef1234567890abcdef",
                "risk": "critical",
            },
            # Stream 3: Processes
            {
                "category": "process",
                "rule_id": "PROC-STOPLIST-AGENT",
                "tool": "openclaw",
                "evidence": "Active daemon process with high memory",
                "risk": "high",
            },
        ],
    }

    features = extract_four_stream_features(audit_data)

    assert features.host == "dev-workstation-42"
    # Vectors must each have length 8
    assert len(features.mcp_vector) == 8
    assert len(features.local_ai_vector) == 8
    assert len(features.ext_vector) == 8
    assert len(features.proc_vector) == 8

    # All values in [0.0, 1.0]
    for row in features.to_matrix():
        for val in row:
            assert 0.0 <= val <= 1.0

    # Flat vector must be 32 elements
    flat = features.to_flat_vector()
    assert len(flat) == 32

    # High priv MCP and Ollama should be activated
    assert features.mcp_vector[1] > 0.0  # high_priv_count
    assert features.local_ai_vector[1] == 1.0  # standard_port_ollama
    assert features.ext_vector[2] == 1.0  # key_scan_openai
    assert features.proc_vector[0] > 0.0  # stoplist_match_count

    # Token sequences for CTM SensoryEncoders
    tokens = features.to_token_ids(vocab_size=1000, max_seq_len=32)
    assert len(tokens) == 4  # 4 streams
    for stream_tokens in tokens:
        assert len(stream_tokens) == 32
        assert stream_tokens[0] == 1  # BOS
        assert 2 in stream_tokens     # EOS present


def test_readiness_gate_empty_store(tmp_path):
    store_file = tmp_path / "dispositions.jsonl"
    store = DispositionStore(store_file)

    report = evaluate_fleet_readiness(store, consolidated_audits=[])
    assert not report.is_ready
    assert report.readiness_score == 0.0
    assert report.endpoints_count == 0
    assert report.dispositions_count == 0
    assert len(report.reasons) > 0


def test_readiness_gate_partial_readiness(tmp_path):
    store_file = tmp_path / "dispositions.jsonl"
    store = DispositionStore(store_file)

    # Record 100 dispositions from 50 hosts
    now = datetime.now(timezone.utc)
    for i in range(100):
        host = f"host-{i % 50}"
        verdict = "true_violation" if i % 2 == 0 else "accepted_risk"
        store.append(
            Disposition(
                fingerprint=f"fp-{i}",
                verdict=verdict,
                analyst="sec-analyst",
                host=host,
                decided_at=(now - timedelta(days=i % 10)).isoformat(),
            )
        )

    gate = ReadinessGate(min_endpoints=500, min_dispositions=2000, min_timespan_days=14)
    report = gate.evaluate(store)

    assert not report.is_ready
    assert 0.0 < report.readiness_score < 1.0
    assert report.endpoints_count == 50
    assert report.dispositions_count == 100
    assert "Fleet threshold not met" in " ".join(report.reasons)


def test_readiness_gate_fully_satisfied(tmp_path):
    store_file = tmp_path / "dispositions.jsonl"
    store = DispositionStore(store_file)

    now = datetime.now(timezone.utc)
    start_time = now - timedelta(days=20)

    # 550 hosts, 2100 dispositions, 30% true violations (healthy balance), 20 days span
    records = []
    for i in range(2100):
        host = f"host-{i % 550}"
        verdict = "true_violation" if (i % 3 == 0) else "accepted_risk"
        # Spread timestamps over 20 days
        ts = start_time + timedelta(days=(i * 20 / 2100))
        d = Disposition(
            fingerprint=f"fp-{i}",
            verdict=verdict,
            analyst="sec-analyst",
            host=host,
            decided_at=ts.isoformat(),
        )
        records.append(d)

    # Bulk write to jsonl
    with open(store_file, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r.__dict__) + "\n")

    gate = ReadinessGate(
        min_endpoints=500,
        min_dispositions=2000,
        min_minority_ratio=0.15,
        min_timespan_days=14,
    )
    report = gate.evaluate(store)

    assert report.is_ready
    assert report.readiness_score >= 1.0
    assert report.endpoints_count >= 500
    assert report.dispositions_count >= 2000
    assert report.minority_ratio >= 0.15
    assert report.timespan_days >= 14
    assert "AXIOM Multi-Stream Fleet Triage" in report.unlocked_features
