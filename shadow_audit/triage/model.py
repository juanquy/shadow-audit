"""Data structures and schemas for AXIOM Dual-Model Triage (Shadow AI + Endpoint CVE)."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Union


@dataclass
class TriageItem:
    """Prioritized Shadow AI & MCP triage verdict and forensic explanation for one endpoint."""

    host: str
    escalation_score: float  # [0.0, 1.0]
    verdict: str             # "ESCALATED", "NEEDS_REVIEW", "MONITOR", "CLEAN"
    attention_weights: Dict[str, float]  # Stream attention: mcp, local_ai, extensions, processes
    top_stream: str
    corroboration_score: float  # Multi-stream corroboration factor [0.0, 1.0]
    slot_salience: List[float]  # Salience activations for bound memory slots
    forensic_explanation: str
    summary_counts: Dict[str, int] = field(default_factory=dict)
    finding_count: int = 0
    # Calibrated confidence, split-conformal abstention, and slot-space OOD telemetry
    confidence: float = 1.0
    abstain: bool = False
    decision_reason: str = "ACCEPT_SINGLETON_SET"
    prediction_set: List[str] = field(default_factory=list)
    is_ood: bool = False
    ood_score: float = 0.0
    ood_threshold: float = 1.5

    def to_dict(self) -> Dict[str, Any]:
        return {
            "host": self.host,
            "escalation_score": round(self.escalation_score, 4),
            "verdict": self.verdict,
            "confidence": round(self.confidence, 4),
            "abstain": bool(self.abstain),
            "decision_reason": self.decision_reason,
            "prediction_set": list(self.prediction_set),
            "is_ood": bool(self.is_ood),
            "ood_score": round(self.ood_score, 4),
            "ood_threshold": round(self.ood_threshold, 4),
            "attention_weights": {k: round(v, 4) for k, v in self.attention_weights.items()},
            "top_stream": self.top_stream,
            "corroboration_score": round(self.corroboration_score, 4),
            "slot_salience": [round(s, 4) for s in self.slot_salience],
            "forensic_explanation": self.forensic_explanation,
            "summary_counts": self.summary_counts,
            "finding_count": self.finding_count,
        }


@dataclass
class TriageQueue:
    """Prioritized operational analyst queue produced by AXIOM Shadow AI triage."""

    generated_at: str
    model_version: str
    model_sha256: str
    execution_provider: str  # "axiom-http-onnx", "cuda", "mps", "cpu", or "neural-slot-simd"
    total_endpoints: int
    escalated_count: int
    needs_review_count: int
    clean_count: int
    items: List[TriageItem] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        abstentions = sum(1 for item in self.items if item.abstain)
        ood_flags = sum(1 for item in self.items if item.is_ood)
        return {
            "schema_version": 1,
            "generated_at": self.generated_at,
            "model_metadata": {
                "version": self.model_version,
                "model_sha256": self.model_sha256,
                "execution_provider": self.execution_provider,
            },
            "summary": {
                "total_endpoints": self.total_endpoints,
                "escalated": self.escalated_count,
                "needs_review": self.needs_review_count,
                "clean": self.clean_count,
                "abstentions": abstentions,
                "ood_flags": ood_flags,
            },
            "items": [item.to_dict() for item in self.items],
        }

    def save(self, path: Union[Path, str]) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")
        return target


@dataclass
class CVETriageItem:
    """Adjudicated CVE active-exploitation triage item produced by AXIOM `cve_triage`."""

    host: str
    cve_id: str
    vendor: str
    product: str
    version: str
    port: int
    label: str               # "ACTIVE_BREACH" | "BENIGN"
    verdict: str             # "ACTIVE_BREACH" | "MANUAL_REVIEW" | "BENIGN"
    confidence: float
    active_breach_prob: float
    abstain: bool
    decision_reason: str
    prediction_set: List[str]
    is_ood: bool
    ood_score: float
    ood_threshold: float
    forensic_summary: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "host": self.host,
            "cve_id": self.cve_id,
            "vendor": self.vendor,
            "product": self.product,
            "version": self.version,
            "port": self.port,
            "label": self.label,
            "verdict": self.verdict,
            "confidence": round(self.confidence, 4),
            "active_breach_prob": round(self.active_breach_prob, 4),
            "abstain": bool(self.abstain),
            "decision_reason": self.decision_reason,
            "prediction_set": list(self.prediction_set),
            "is_ood": bool(self.is_ood),
            "ood_score": round(self.ood_score, 4),
            "ood_threshold": round(self.ood_threshold, 4),
            "forensic_summary": self.forensic_summary,
        }


@dataclass
class CVETriageQueue:
    """Prioritized operational CVE triage queue (`cve_triage_queue.json`)."""

    generated_at: str
    model_version: str
    model_sha256: str
    execution_provider: str
    total_candidates: int
    active_breach_count: int
    manual_review_count: int
    benign_count: int
    abstentions_count: int
    ood_flags_count: int
    items: List[CVETriageItem] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": 1,
            "generated_at": self.generated_at,
            "model_metadata": {
                "version": self.model_version,
                "model_sha256": self.model_sha256,
                "execution_provider": self.execution_provider,
            },
            "summary": {
                "total_candidates": self.total_candidates,
                "active_breach": self.active_breach_count,
                "manual_review": self.manual_review_count,
                "benign": self.benign_count,
                "abstentions": self.abstentions_count,
                "ood_flags": self.ood_flags_count,
            },
            "items": [item.to_dict() for item in self.items],
        }

    def save(self, path: Union[Path, str]) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")
        return target
