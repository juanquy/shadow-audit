"""Data structures and schemas for AXIOM Enterprise Multi-Stream Fleet Triage."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Union


@dataclass
class TriageItem:
    """Prioritized triage verdict and forensic explanation for one endpoint."""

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

    def to_dict(self) -> Dict[str, Any]:
        return {
            "host": self.host,
            "escalation_score": round(self.escalation_score, 4),
            "verdict": self.verdict,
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
    """Prioritized operational analyst queue produced by AXIOM fleet consolidation."""

    generated_at: str
    model_version: str
    model_sha256: str
    execution_provider: str  # "cuda", "mps", "cpu", or "cpu-simd"
    total_endpoints: int
    escalated_count: int
    needs_review_count: int
    clean_count: int
    items: List[TriageItem] = field(default_factory=list)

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
                "total_endpoints": self.total_endpoints,
                "escalated": self.escalated_count,
                "needs_review": self.needs_review_count,
                "clean": self.clean_count,
            },
            "items": [item.to_dict() for item in self.items],
        }

    def save(self, path: Union[Path, str]) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")
        return target
