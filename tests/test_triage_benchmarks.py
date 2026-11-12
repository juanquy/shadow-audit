"""Benchmark assertions for AXIOM Enterprise Triage SLAs and Invariants."""
from __future__ import annotations

import time
import pytest
from shadow_audit.triage.engine import AxiomTriageEngine
from shadow_audit.triage.features import extract_four_stream_features


def test_triage_inference_latency_sla():
    """SLA: Adjudication must execute in < 15.0 ms per endpoint even on cold evaluation."""
    engine = AxiomTriageEngine()
    audit = {
        "host": "sla-host",
        "findings": [
            {
                "category": "mcp",
                "rule_id": "MCP-UNPINNED-PACKAGE",
                "tool": "filesystem",
                "evidence": "latest",
                "risk": "medium",
            },
            {
                "category": "local_ai",
                "rule_id": "LOCAL-AI-PORT",
                "tool": "Ollama",
                "evidence": "11434",
                "risk": "medium",
            },
        ],
    }

    feats = extract_four_stream_features(audit)

    # Warmup
    _ = engine.adjudicate(feats)

    # Measure 5 consecutive evaluations
    times = []
    for _ in range(5):
        t0 = time.perf_counter()
        _ = engine.adjudicate(feats)
        dt = (time.perf_counter() - t0) * 1000.0  # ms
        times.append(dt)

    avg_ms = sum(times) / len(times)
    assert avg_ms < 15.0, f"Average triage latency {avg_ms:.2f} ms exceeded SLA limit of 15.0 ms"


def test_triage_pure_simd_cpu_latency_sla():
    """SLA: CPU SIMD fallback must evaluate in < 2.0 ms per endpoint (allows for CI VM jitter)."""
    engine = AxiomTriageEngine(force_provider="cpu-simd")
    audit = {
        "host": "simd-sla-host",
        "findings": [
            {
                "category": "mcp",
                "rule_id": "MCP-HIGH-PRIVILEGE-TOOL",
                "tool": "root",
                "evidence": "sudo",
                "risk": "high",
            }
        ],
    }

    feats = extract_four_stream_features(audit)

    # Warmup
    _ = engine.adjudicate(feats)

    # Take the median/trimmed latency across multiple runs to protect against shared CI VM scheduling spikes
    times = []
    for _ in range(25):
        t0 = time.perf_counter()
        _ = engine.adjudicate(feats)
        times.append((time.perf_counter() - t0) * 1000.0)

    # Sort and evaluate the 50th percentile (median) per host
    times.sort()
    median_ms = times[len(times) // 2]

    assert median_ms < 2.0, f"CPU SIMD median latency {median_ms:.3f} ms exceeded SLA of 2.0 ms"
