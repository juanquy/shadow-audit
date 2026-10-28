"""AXIOM Enterprise Multi-Stream Fleet Triage subsystem.

Provides:
- 4-stream feature extraction from workstation audits (MCP, Local AI, Extensions, Processes).
- Training and enablement readiness gatekeeper.
- Dual-execution (GPU CUDA/MPS + CPU SIMD fallback) CTM adjudication engine.
- Prioritized analyst queue generation (analyst_queue.json).
"""
from __future__ import annotations

from .features import (
    FourStreamFeatures,
    extract_four_stream_features,
    calculate_shannon_entropy,
)
from .gate import (
    ReadinessGate,
    ReadinessReport,
    evaluate_fleet_readiness,
)
from .model import (
    TriageItem,
    TriageQueue,
)
from .engine import (
    AxiomTriageEngine,
)
from .consolidator import (
    consolidate_fleet_triage,
)

__all__ = [
    "FourStreamFeatures",
    "extract_four_stream_features",
    "calculate_shannon_entropy",
    "ReadinessGate",
    "ReadinessReport",
    "evaluate_fleet_readiness",
    "TriageItem",
    "TriageQueue",
    "AxiomTriageEngine",
    "consolidate_fleet_triage",
]
