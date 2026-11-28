"""AXIOM Training & Fleet Triage Readiness Gate.

Enforces the mathematical gating criteria before enabling machine-learned
triage on enterprise consolidation nodes:
- Endpoint threshold: >= 500 unique consolidated workstations
- Disposition threshold: >= 2,000 human analyst decisions
- Class balance: Minority class >= 15% (prevents trivial/degenerate classifier)
- Collection timespan: >= 14 historical days

Prevents alert triage degradation by ensuring the local AXIOM model only trains
and activates on statistically robust operational evidence.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from shadow_audit.disposition import DispositionStore, VERDICTS, DECIDED_VERDICTS


@dataclass
class ReadinessReport:
    """Readiness assessment separating day-1 pre-trained inference from custom local retraining."""

    is_ready: bool
    readiness_score: float
    endpoints_count: int
    required_endpoints: int
    dispositions_count: int
    required_dispositions: int
    minority_ratio: float
    required_minority_ratio: float
    timespan_days: float
    required_timespan_days: int
    class_distribution: Dict[str, int]
    reasons: List[str]
    unlocked_features: List[str] = field(default_factory=list)
    inference_ready: bool = True
    training_ready: Optional[bool] = None

    def __post_init__(self) -> None:
        if self.training_ready is None:
            self.training_ready = self.is_ready

    def to_dict(self) -> Dict[str, Any]:
        return {
            "is_ready": self.is_ready,
            "inference_ready": self.inference_ready,
            "training_ready": bool(self.training_ready),
            "readiness_score": round(self.readiness_score, 4),
            "endpoints": {
                "current": self.endpoints_count,
                "required": self.required_endpoints,
                "satisfied": self.endpoints_count >= self.required_endpoints,
            },
            "dispositions": {
                "current": self.dispositions_count,
                "required": self.required_dispositions,
                "satisfied": self.dispositions_count >= self.required_dispositions,
            },
            "class_balance": {
                "minority_ratio": round(self.minority_ratio, 4),
                "required_ratio": self.required_minority_ratio,
                "distribution": self.class_distribution,
                "satisfied": self.minority_ratio >= self.required_minority_ratio,
            },
            "timespan": {
                "current_days": round(self.timespan_days, 1),
                "required_days": self.required_timespan_days,
                "satisfied": self.timespan_days >= self.required_timespan_days,
            },
            "reasons": self.reasons,
            "unlocked_features": self.unlocked_features,
        }


class ReadinessGate:
    """Evaluates fleet telemetry against enterprise triage activation criteria."""

    DEFAULT_MIN_ENDPOINTS = 500
    DEFAULT_MIN_DISPOSITIONS = 2000
    DEFAULT_MIN_MINORITY_RATIO = 0.15
    DEFAULT_MIN_TIMESPAN_DAYS = 14

    def __init__(
        self,
        min_endpoints: int = DEFAULT_MIN_ENDPOINTS,
        min_dispositions: int = DEFAULT_MIN_DISPOSITIONS,
        min_minority_ratio: float = DEFAULT_MIN_MINORITY_RATIO,
        min_timespan_days: int = DEFAULT_MIN_TIMESPAN_DAYS,
    ):
        self.min_endpoints = min_endpoints
        self.min_dispositions = min_dispositions
        self.min_minority_ratio = min_minority_ratio
        self.min_timespan_days = min_timespan_days

    def evaluate(
        self,
        disposition_store: Union[DispositionStore, Path, str],
        consolidated_audits: Optional[List[Dict[str, Any]]] = None,
        endpoints_count_override: Optional[int] = None,
    ) -> ReadinessReport:
        """Evaluates disposition store and consolidated fleet audits for readiness."""
        if not isinstance(disposition_store, DispositionStore):
            store = DispositionStore(Path(disposition_store))
        else:
            store = disposition_store

        all_dispositions = store.load()
        decided = [d for d in all_dispositions if d.is_decided]

        # 1. Endpoint Count
        if endpoints_count_override is not None:
            endpoints_count = endpoints_count_override
        elif consolidated_audits is not None:
            hosts = set()
            for a in consolidated_audits:
                h = a.get("host") or a.get("company")
                if h:
                    hosts.add(h)
            endpoints_count = len(hosts)
        else:
            # Fall back to unique hosts recorded in disposition decisions
            hosts = {d.host for d in all_dispositions if d.host}
            endpoints_count = len(hosts)

        # 2. Class Balance
        # Binary target: True Violations (1) vs Benign/Accepted (0)
        positives = sum(1 for d in decided if d.verdict == "true_violation")
        negatives = sum(
            1 for d in decided if d.verdict in ("false_positive", "accepted_risk")
        )
        total_decided = len(decided)

        if total_decided > 0:
            minority_count = min(positives, negatives)
            minority_ratio = minority_count / total_decided
        else:
            minority_ratio = 0.0

        distribution = {
            "true_violation": positives,
            "accepted_risk": sum(
                1 for d in decided if d.verdict == "accepted_risk"
            ),
            "false_positive": sum(
                1 for d in decided if d.verdict == "false_positive"
            ),
            "needs_info": sum(
                1 for d in all_dispositions if d.verdict == "needs_info"
            ),
        }

        # 3. Timespan calculation
        timestamps: List[datetime] = []
        for d in all_dispositions:
            if d.decided_at:
                try:
                    dt = datetime.fromisoformat(d.decided_at)
                    timestamps.append(dt)
                except (ValueError, TypeError):
                    continue

        if len(timestamps) >= 2:
            earliest = min(timestamps)
            latest = max(timestamps)
            delta = latest - earliest
            timespan_days = delta.total_seconds() / 86400.0
        else:
            timespan_days = 0.0

        # 4. Gating rules validation
        reasons: List[str] = []
        is_ready = True

        if endpoints_count < self.min_endpoints:
            is_ready = False
            reasons.append(
                f"Fleet threshold not met: {endpoints_count}/{self.min_endpoints} endpoints consolidated."
            )
        else:
            reasons.append(
                f"Fleet threshold satisfied: {endpoints_count} endpoints consolidated."
            )

        if total_decided < self.min_dispositions:
            is_ready = False
            reasons.append(
                f"Human disposition threshold not met: {total_decided}/{self.min_dispositions} decisions recorded."
            )
        else:
            reasons.append(
                f"Disposition threshold satisfied: {total_decided} decisions recorded."
            )

        if minority_ratio < self.min_minority_ratio and total_decided > 0:
            is_ready = False
            reasons.append(
                f"Class balance insufficient: minority ratio is {minority_ratio:.1%} (minimum {self.min_minority_ratio:.1%})."
            )
        elif total_decided > 0:
            reasons.append(
                f"Class balance healthy: minority ratio is {minority_ratio:.1%}."
            )
        else:
            is_ready = False
            reasons.append("No decided dispositions available for class balance evaluation.")

        if timespan_days < self.min_timespan_days and total_decided > 0:
            is_ready = False
            reasons.append(
                f"Data timespan insufficient: {timespan_days:.1f}/{self.min_timespan_days} days collected."
            )
        elif timespan_days >= self.min_timespan_days:
            reasons.append(
                f"Data collection timespan satisfied: {timespan_days:.1f} days."
            )

        # 5. Mathematical Readiness Score
        if is_ready:
            score = 1.0
        else:
            host_factor = min(1.0, endpoints_count / max(1, self.min_endpoints)) * 0.4
            disp_factor = min(1.0, total_decided / max(1, self.min_dispositions)) * 0.4
            target_balance = max(0.3, self.min_minority_ratio)
            balance_factor = min(1.0, minority_ratio / target_balance) * 0.2
            score = min(0.99, host_factor + disp_factor + balance_factor)

        unlocked = [
            "Deterministic Rule Discovery",
            "CycloneDX AI-BOM",
            "ISO 42001 Cryptographic Seal (v2)",
            "AXIOM Multi-Stream Fleet Triage",
            "AXIOM Pre-Trained Dual-Model Triage (Shadow AI + Endpoint CVE — All Tiers)",
            "Attribution Explainability Visualizer",
        ]
        if is_ready:
            unlocked.extend([
                "Custom On-Premise AXIOM Retraining (BYOD)",
                "Hardware-Accelerated Slot-Attention Fine-Tuning (GPU/CPU)",
            ])

        return ReadinessReport(
            is_ready=is_ready,
            readiness_score=score,
            endpoints_count=endpoints_count,
            required_endpoints=self.min_endpoints,
            dispositions_count=total_decided,
            required_dispositions=self.min_dispositions,
            minority_ratio=minority_ratio,
            required_minority_ratio=self.min_minority_ratio,
            timespan_days=timespan_days,
            required_timespan_days=self.min_timespan_days,
            class_distribution=distribution,
            reasons=reasons,
            unlocked_features=unlocked,
            inference_ready=True,
            training_ready=is_ready,
        )


def evaluate_fleet_readiness(
    disposition_store: Union[DispositionStore, Path, str],
    consolidated_audits: Optional[List[Dict[str, Any]]] = None,
    **kwargs: Any,
) -> ReadinessReport:
    """Convenience helper to evaluate fleet readiness."""
    gate = ReadinessGate(**kwargs)
    return gate.evaluate(disposition_store, consolidated_audits)
