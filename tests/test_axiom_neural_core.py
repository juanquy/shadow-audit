"""Tests for AXIOM Neural Core, Slot-Attention Adjudication, and Local Training Pipeline."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from shadow_audit.triage.features import FourStreamFeatures
from shadow_audit.triage.neural_core import SlotAttentionTriageModel
from shadow_audit.triage.engine import AxiomTriageEngine
from shadow_audit.triage.train import train_model


def _make_features(host: str, mcp: float = 0.0, local_ai: float = 0.0, ext: float = 0.0, proc: float = 0.0, findings_count: int = 1) -> FourStreamFeatures:
    return FourStreamFeatures(
        host=host,
        mcp_vector=[mcp] * 8,
        local_ai_vector=[local_ai] * 8,
        ext_vector=[ext] * 8,
        proc_vector=[proc] * 8,
        summary_counts={"total_findings": findings_count},
    )


def test_slot_attention_forward_and_dynamic_salience():
    """Verify that SlotAttentionTriageModel runs forward pass and produces dynamic salience."""
    model = SlotAttentionTriageModel()

    clean_feat = _make_features("clean-host", mcp=0.0, local_ai=0.0, ext=0.0, proc=0.0, findings_count=0)
    prob_clean, sal_clean, stream_w_clean = model.forward(clean_feat)
    assert prob_clean == 0.0
    assert sal_clean == [0.0, 0.0, 0.0, 0.0]

    # High MCP threat host
    mcp_feat = _make_features("mcp-threat", mcp=0.85, local_ai=0.05, ext=0.0, proc=0.0, findings_count=2)
    prob_mcp, sal_mcp, stream_w_mcp = model.forward(mcp_feat)
    assert prob_mcp > 0.3
    # Salience must be dynamic and sum to 1.0
    assert len(sal_mcp) == 4
    assert pytest.approx(sum(sal_mcp), abs=1e-3) == 1.0
    assert sal_mcp != [0.25, 0.25, 0.25, 0.25], "Salience must be dynamically computed, not fixed [0.25]*4"

    # Multi-stream corroborating threat (Local AI + Browser Ext secret)
    multi_feat = _make_features("multi-threat", mcp=0.1, local_ai=0.75, ext=0.75, proc=0.1, findings_count=4)
    prob_multi, sal_multi, stream_w_multi = model.forward(multi_feat)
    assert prob_multi > prob_clean
    assert pytest.approx(sum(sal_multi), abs=1e-3) == 1.0


def test_axiom_engine_adjudicate_without_hardcoded_paths():
    """Verify that AxiomTriageEngine uses portable neural core without crashing or failing."""
    engine = AxiomTriageEngine()
    assert engine.execution_provider in ("neural-slot-simd", "cuda", "mps", "cpu")

    high_risk_feat = _make_features("dev-threat", mcp=0.8, local_ai=0.6, ext=0.1, proc=0.5, findings_count=3)
    item = engine.adjudicate(high_risk_feat)

    assert item.host == "dev-threat"
    assert item.verdict in ("ESCALATED", "NEEDS_REVIEW")
    assert item.escalation_score > 0.4
    assert item.slot_salience != [0.25, 0.25, 0.25, 0.25]
    assert len(item.slot_salience) == 4
    assert "MULTI-STREAM" in item.forensic_explanation or "PRIMARY" in item.forensic_explanation


def test_local_retraining_pipeline(tmp_path: Path):
    """Verify that train_model optimizes weights and produces valid checkpoint JSON."""
    features_list = [
        _make_features("host-clean-1", mcp=0.0, local_ai=0.0, ext=0.0, proc=0.0, findings_count=0),
        _make_features("host-clean-2", mcp=0.02, local_ai=0.0, ext=0.0, proc=0.0, findings_count=1),
        _make_features("host-escalated-1", mcp=0.9, local_ai=0.7, ext=0.8, proc=0.6, findings_count=5),
        _make_features("host-escalated-2", mcp=0.8, local_ai=0.85, ext=0.1, proc=0.4, findings_count=4),
    ]
    labels = [0, 0, 1, 1]

    out_weights = tmp_path / "trained_axiom_weights.json"
    res = train_model(features_list, labels, epochs=10, lr=0.05, weights_out=out_weights)

    assert res["status"] == "SUCCESS"
    assert res["samples_trained"] == 4
    assert res["epochs_run"] == 10
    assert out_weights.exists()

    # Load trained model back and verify
    loaded_model = SlotAttentionTriageModel.load(out_weights)
    prob_esc, _, _ = loaded_model.forward(features_list[2])
    prob_cln, _, _ = loaded_model.forward(features_list[0])
    assert prob_esc > prob_cln
