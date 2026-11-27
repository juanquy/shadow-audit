"""AXIOM Enterprise Adjudication Engine.

Provides dual-execution (GPU CUDA/MPS + CPU fallback) multi-stream triage
for enterprise fleet consolidation. Evaluates corroboration across the four
workstation monitors:
1. Stream 0: MCP Servers
2. Stream 1: Local AI Runtimes
3. Stream 2: Browser AI Extensions & Secrets
4. Stream 3: Active Processes & Daemons
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from .features import FourStreamFeatures, extract_four_stream_features
from .model import TriageItem, TriageQueue
from .neural_core import SlotAttentionTriageModel

# Default candidate search paths for AXIOM-Engine
DEFAULT_AXIOM_PATHS = [
    os.environ.get("AXIOM_MODEL_PATH", ""),
    str(Path(__file__).parent / "weights"),
    str(Path.home() / ".axiom-cisa-scanner"),
]


def _try_import_axiom_engine() -> Tuple[Any, Any, str]:
    """Attempts to discover and import axiom_engine with hardware acceleration detection."""
    # Add candidate paths to sys.path if found
    for p in DEFAULT_AXIOM_PATHS:
        if p and os.path.isdir(p) and p not in sys.path:
            sys.path.insert(0, p)

    try:
        import torch
        import axiom_engine
        from axiom_engine import CTMConfig, CTMEngine

        if torch.cuda.is_available():
            provider = "cuda"
        elif hasattr(torch.backends, "mps") and torch.backends.mps.is_available():
            provider = "mps"
        else:
            provider = "cpu"

        return axiom_engine, (CTMConfig, CTMEngine, torch), provider
    except Exception:
        return None, None, "neural-slot-simd"


def _generate_forensic_explanation(
    host: str,
    stream_weights: Dict[str, float],
    features: FourStreamFeatures,
    corroboration: float,
    score: float,
) -> str:
    """Synthesizes human-readable forensic justification from stream attention flows."""
    sorted_streams = sorted(stream_weights.items(), key=lambda kv: kv[1], reverse=True)
    top_stream, top_weight = sorted_streams[0]
    second_stream, second_weight = sorted_streams[1]

    if score < 0.25:
        return "Baseline normal operation: No multi-stream threat corroboration detected."

    stream_labels = {
        "mcp": "MCP Server configuration",
        "local_ai": "Local AI runtime / inference ports",
        "extensions": "Browser AI extensions & unmanaged secrets",
        "processes": "Background process / agent stoplist",
    }

    # Identify primary corroborating conditions
    indicators = []
    if features.mcp_vector[1] > 0.0 or features.mcp_vector[2] > 0.0:
        indicators.append("unpinned/high-privilege MCP tool execution")
    if features.local_ai_vector[0] > 0.0:
        indicators.append("active shadow LLM listening port")
    if features.ext_vector[2] > 0.0 or features.ext_vector[3] > 0.0 or features.ext_vector[4] > 0.0:
        indicators.append("exposed AI provider API key")
    if features.proc_vector[0] > 0.0:
        indicators.append("running unapproved agentic process")

    if corroboration >= 0.5 and len(indicators) >= 2:
        return (
            f"MULTI-STREAM ESCALATION ({top_stream.upper()} {top_weight:.0%} + {second_stream.upper()} {second_weight:.0%}): "
            f"Corroborating indicators detected across {stream_labels[top_stream]} and {stream_labels[second_stream]} "
            f"({'; '.join(indicators[:2])})."
        )
    elif top_weight >= 0.5:
        return (
            f"PRIMARY CONCERN ({top_stream.upper()} {top_weight:.0%}): "
            f"Elevated risk concentrated in {stream_labels[top_stream]}. "
            f"Secondary streams remain below threshold."
        )
    else:
        return (
            f"MODERATE SURVEILLANCE ({top_weight:.0%}): "
            f"Dispersed low-level signals detected without decisive multi-stream convergence."
        )


class AxiomTriageEngine:
    """Continuous Thought Machine (CTM) multi-stream triage adjudication runner."""

    MODEL_VERSION = "axiom-ctm-v1.0"

    def __init__(
        self,
        checkpoint_path: Optional[str] = None,
        force_provider: Optional[str] = None,
    ):
        self.checkpoint_path = checkpoint_path
        self.axiom_mod, self.torch_bundle, detected_provider = _try_import_axiom_engine()
        self.execution_provider = force_provider or detected_provider
        self.ctm_model = None

        # Embedded standalone slot-attention neural core
        self.neural_core = SlotAttentionTriageModel()
        weights_cand = checkpoint_path or "audit_output/axiom_weights.json"
        if os.path.exists(weights_cand):
            try:
                self.neural_core = SlotAttentionTriageModel.load(weights_cand)
            except Exception:
                pass

        if self.axiom_mod and self.torch_bundle and self.execution_provider in ("cuda", "mps", "cpu"):
            CTMConfig, CTMEngine, torch = self.torch_bundle
            dev_str = self.execution_provider
            self.device = torch.device(dev_str)
            cfg = CTMConfig(
                num_parallel_encoders=4,
                hidden_dim=64,
                num_slots=4,
                num_heads=4,
                output_dim=2,
                vocab_size=1000,
                max_seq_len=64,
            )
            self.ctm_model = CTMEngine(cfg).to(self.device)
            self.ctm_model.eval()

        self._model_sha256 = self._compute_provenance_hash()

    def _compute_provenance_hash(self) -> str:
        """Computes deterministic model provenance hash for audit traceability."""
        src = f"{self.MODEL_VERSION}:{self.execution_provider}"
        if self.checkpoint_path and os.path.exists(self.checkpoint_path):
            try:
                with open(self.checkpoint_path, "rb") as f:
                    src += ":" + hashlib.sha256(f.read(4096)).hexdigest()
            except Exception:
                pass
        return hashlib.sha256(src.encode("utf-8")).hexdigest()[:16]

    @property
    def model_sha256(self) -> str:
        return self._model_sha256

    def adjudicate(self, features: FourStreamFeatures) -> TriageItem:
        """Evaluates a single workstation's 4-stream features and produces a TriageItem."""
        # Calculate stream magnitudes from extracted normalized vectors
        mcp_mag = sum(features.mcp_vector) / max(1, len(features.mcp_vector))
        local_mag = sum(features.local_ai_vector) / max(1, len(features.local_ai_vector))
        ext_mag = sum(features.ext_vector) / max(1, len(features.ext_vector))
        proc_mag = sum(features.proc_vector) / max(1, len(features.proc_vector))

        raw_mags = [mcp_mag, local_mag, ext_mag, proc_mag]
        stream_keys = ["mcp", "local_ai", "extensions", "processes"]

        # Multi-stream corroboration: how many streams exceed 0.10 normalized magnitude
        active_streams = sum(1 for m in raw_mags if m >= 0.10)
        corroboration_score = min(1.0, (active_streams - 1) / 2.0) if active_streams > 1 else 0.0

        # Run through CTM Engine if active
        if self.ctm_model is not None and self.torch_bundle:
            _, _, torch = self.torch_bundle
            token_ids = features.to_token_ids(vocab_size=1000, max_seq_len=32)
            stream_tensors = [
                torch.tensor([t], dtype=torch.long, device=self.device)
                for t in token_ids
            ]
            goal_tokens = torch.tensor([[1, 2, 3, 4]], dtype=torch.long, device=self.device)

            with torch.no_grad():
                out = self.ctm_model(stream_tensors, goal_tokens=goal_tokens)
                probs = torch.softmax(out["prediction"], dim=-1)[0]
                model_escalation = float(probs[1].item())
                
                # Slot salience
                if "final_salience" in out and out["final_salience"] is not None:
                    salience = [float(s.item()) for s in out["final_salience"][0].flatten()]
                else:
                    salience = [0.25] * 4

            # Corroborate model score with feature vector magnitude and multi-stream bonus
            vector_max = max(raw_mags) if raw_mags else 0.0
            vector_mean = sum(raw_mags) / 4.0
            corrob_bonus = corroboration_score * 0.25
            escalation_score = min(1.0, (model_escalation * 0.35) + (vector_max * 0.45) + (vector_mean * 0.20) + corrob_bonus)
        else:
            # Standalone Slot-Attention neural core execution
            neural_esc, salience, neural_stream_weights = self.neural_core.forward(features)
            vector_max = max(raw_mags) if raw_mags else 0.0
            vector_mean = sum(raw_mags) / 4.0
            corrob_bonus = corroboration_score * 0.25
            escalation_score = min(1.0, (neural_esc * 0.40) + (vector_max * 0.40) + (vector_mean * 0.20) + corrob_bonus)

        # Blend neural stream weights with normalized feature magnitudes
        exp_mags = [math.exp(m * 3.0) for m in raw_mags]
        sum_exp = sum(exp_mags) or 1.0
        mag_weights = {stream_keys[i]: (exp_mags[i] / sum_exp) for i in range(4)}
        if self.ctm_model is None:
            blended = {
                k: 0.65 * mag_weights[k] + 0.35 * neural_stream_weights.get(k, 0.25)
                for k in stream_keys
            }
            b_sum = sum(blended.values()) or 1.0
            attention_weights = {k: v / b_sum for k, v in blended.items()}
        else:
            attention_weights = mag_weights

        total_findings = features.summary_counts.get("total_findings", 0)

        # Base case: Workstations with zero findings are mathematically clean
        if total_findings == 0:
            escalation_score = 0.0
            corroboration_score = 0.0
            verdict = "CLEAN"
            salience = [0.0, 0.0, 0.0, 0.0]
        else:
            # Verdict assignment: multi-stream corroboration lowers single-point threshold
            if escalation_score >= 0.55 or (escalation_score >= 0.40 and corroboration_score >= 0.5):
                verdict = "ESCALATED"
            elif escalation_score >= 0.25:
                verdict = "NEEDS_REVIEW"
            elif escalation_score >= 0.10:
                verdict = "MONITOR"
            else:
                verdict = "CLEAN"

        top_stream = max(attention_weights.items(), key=lambda kv: kv[1])[0]
        explanation = _generate_forensic_explanation(
            host=features.host,
            stream_weights=attention_weights,
            features=features,
            corroboration=corroboration_score,
            score=escalation_score,
        )

        return TriageItem(
            host=features.host,
            escalation_score=escalation_score,
            verdict=verdict,
            attention_weights=attention_weights,
            top_stream=top_stream,
            corroboration_score=corroboration_score,
            slot_salience=salience[:4],
            forensic_explanation=explanation,
            summary_counts=features.summary_counts,
            finding_count=total_findings,
        )

    def adjudicate_batch(
        self, audits: List[Dict[str, Any]]
    ) -> TriageQueue:
        """Consolidates and prioritizes a fleet of workstation audit records."""
        now = datetime.now(timezone.utc).isoformat()
        items: List[TriageItem] = []

        for audit in audits:
            feats = extract_four_stream_features(audit)
            item = self.adjudicate(feats)
            items.append(item)

        # Sort queue by escalation score descending (highest priority threats first)
        items.sort(key=lambda x: x.escalation_score, reverse=True)

        escalated_count = sum(1 for item in items if item.verdict == "ESCALATED")
        needs_review_count = sum(1 for item in items if item.verdict == "NEEDS_REVIEW")
        clean_count = sum(1 for item in items if item.verdict in ("MONITOR", "CLEAN"))

        return TriageQueue(
            generated_at=now,
            model_version=self.MODEL_VERSION,
            model_sha256=self.model_sha256,
            execution_provider=self.execution_provider,
            total_endpoints=len(items),
            escalated_count=escalated_count,
            needs_review_count=needs_review_count,
            clean_count=clean_count,
            items=items,
        )
