"""Tests for Phase 3: Fleet Consolidator Integration and CLI Triage Commands."""
from __future__ import annotations

import json
from pathlib import Path

from shadow_audit.cli import build_parser, main
from shadow_audit.triage.consolidator import consolidate_fleet_triage


def test_consolidate_fleet_with_triage_pending(tmp_path):
    audit1 = tmp_path / "audit_w1.json"
    audit1.write_text(
        json.dumps({
            "host": "w1",
            "findings": [
                {
                    "category": "mcp",
                    "rule_id": "MCP-UNPINNED-PACKAGE",
                    "tool": "filesystem",
                    "evidence": "npx -y @modelcontextprotocol/server-filesystem@latest",
                    "risk": "medium",
                }
            ],
        }),
        encoding="utf-8",
    )

    # Explicit force_triage=False checks the custom retraining gate (500 hosts / 2k dispositions)
    disp_file = tmp_path / "dispositions.jsonl"
    out_dir = tmp_path / "out"

    triage_data = consolidate_fleet_triage(
        [audit1],
        disposition_store_path=disp_file,
        out_dir=out_dir,
        force_triage=False,
    )

    assert triage_data["status"] == "READINESS_PENDING"
    assert triage_data["is_ready"] is False
    assert triage_data["inference_ready"] is True
    assert triage_data["training_ready"] is False
    assert (out_dir / "triage_readiness.json").exists()

    # Default Day-1 behavior runs pre-trained dual-model inference immediately on all tiers
    day1_out = tmp_path / "day1_out"
    day1_data = consolidate_fleet_triage(
        [audit1],
        disposition_store_path=disp_file,
        out_dir=day1_out,
    )
    assert day1_data["status"] == "ACTIVE"
    assert (day1_out / "analyst_queue.json").exists()
    assert (day1_out / "cve_triage_queue.json").exists()


def test_consolidate_fleet_with_forced_triage_generates_queue(tmp_path):
    audit1 = tmp_path / "audit_w1.json"
    audit1.write_text(
        json.dumps({
            "host": "dev-laptop-01",
            "findings": [
                {
                    "category": "mcp",
                    "rule_id": "MCP-HIGH-PRIVILEGE-TOOL",
                    "tool": "root-shell",
                    "evidence": "bash -c whoami",
                    "risk": "critical",
                },
                {
                    "category": "env_var",
                    "rule_id": "ENV-UNMANAGED-API-KEY",
                    "tool": "OPENAI_API_KEY",
                    "evidence": "sk-proj-1234567890abcdef",
                    "risk": "critical",
                },
            ],
        }),
        encoding="utf-8",
    )

    out_dir = tmp_path / "out"
    triage_data = consolidate_fleet_triage(
        [audit1],
        force_triage=True,
        out_dir=out_dir,
    )

    assert triage_data["status"] == "ACTIVE"
    assert (out_dir / "analyst_queue.json").exists()

    queue_data = json.loads((out_dir / "analyst_queue.json").read_text(encoding="utf-8"))
    assert queue_data["summary"]["total_endpoints"] == 1
    assert queue_data["items"][0]["host"] == "dev-laptop-01"
    assert queue_data["items"][0]["verdict"] in ("ESCALATED", "NEEDS_REVIEW")


def test_cli_triage_status_and_queue(tmp_path, capsys):
    parser = build_parser()
    
    # 1. Test triage status
    args_stat = parser.parse_args(["triage", "status", "--store", str(tmp_path / "empty.jsonl")])
    args_stat.func(args_stat)
    captured = capsys.readouterr().out
    assert "AXIOM Fleet Triage Readiness Meter" in captured
    assert "Overall Readiness:" in captured

    # 2. Test triage queue on a sample file
    q_file = tmp_path / "analyst_queue.json"
    q_content = {
        "schema_version": 1,
        "generated_at": "2026-10-28T12:00:00Z",
        "model_metadata": {
            "version": "axiom-ctm-v1.0",
            "model_sha256": "abcd1234efgh5678",
            "execution_provider": "cuda",
        },
        "summary": {
            "total_endpoints": 1,
            "escalated": 1,
            "needs_review": 0,
            "clean": 0,
        },
        "items": [
            {
                "host": "box-99",
                "escalation_score": 0.85,
                "verdict": "ESCALATED",
                "attention_weights": {"mcp": 0.6, "local_ai": 0.1, "extensions": 0.2, "processes": 0.1},
                "forensic_explanation": "MULTI-STREAM ESCALATION: High MCP risk corroborated by browser tokens.",
            }
        ],
    }
    q_file.write_text(json.dumps(q_content), encoding="utf-8")

    args_q = parser.parse_args(["triage", "queue", "--path", str(q_file)])
    args_q.func(args_q)
    captured_q = capsys.readouterr().out
    assert "AXIOM Prioritized Analyst Queue" in captured_q
    assert "box-99" in captured_q
    assert "ESCALATED" in captured_q
