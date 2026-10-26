"""Tests for the analyst disposition store."""
from __future__ import annotations

import json

import pytest

from shadow_audit.disposition import (
    Disposition,
    DispositionStore,
    finding_fingerprint,
    pending_findings,
)

FINDING = {
    "category": "mcp",
    "tool": "MCP: preferences (Claude Desktop)",
    "risk": "medium",
    "rule_id": "MCP-UNAPPROVED-SERVER",
    "evidence": "MCP server 'preferences' is not in company approved list.",
    "detected_at": "2026-10-22T19:05:05.582431+00:00",
}


def _d(fp="abc123", verdict="true_violation", risk="high", **kw):
    base = dict(fingerprint=fp, verdict=verdict, analyst="tester", rule_risk=risk)
    base.update(kw)
    return Disposition(**base)


# -- fingerprinting ------------------------------------------------------------------

def test_fingerprint_is_stable_across_runs():
    """detected_at changes every audit; the fingerprint must not."""
    later = {**FINDING, "detected_at": "2026-12-01T00:00:00+00:00"}
    assert finding_fingerprint(FINDING, "host-a") == finding_fingerprint(later, "host-a")


def test_fingerprint_ignores_volatile_evidence():
    """Evidence may embed pids or temp paths; those must not orphan a disposition."""
    noisy = {**FINDING, "evidence": "pid 48213 /tmp/xyz-9f2/config.json"}
    assert finding_fingerprint(FINDING, "host-a") == finding_fingerprint(noisy, "host-a")


def test_fingerprint_separates_hosts_and_rules():
    assert finding_fingerprint(FINDING, "host-a") != finding_fingerprint(FINDING, "host-b")
    other = {**FINDING, "rule_id": "MCP-PLAINTEXT-SECRET"}
    assert finding_fingerprint(FINDING, "host-a") != finding_fingerprint(other, "host-a")


# -- validation ----------------------------------------------------------------------

def test_unknown_verdict_rejected():
    with pytest.raises(ValueError):
        _d(verdict="probably_fine")


def test_unattributed_disposition_rejected():
    with pytest.raises(ValueError):
        Disposition(fingerprint="abc", verdict="true_violation", analyst="")


# -- store semantics -----------------------------------------------------------------

def test_append_only_history_is_preserved(tmp_path):
    store = DispositionStore(tmp_path / "d.jsonl")
    store.append(_d(verdict="true_violation"))
    store.append(_d(verdict="false_positive"))

    assert len(store.load()) == 2, "history must survive a re-decision"
    assert store.latest_for("abc123").verdict == "false_positive", "last write wins"
    assert len(store.history_for("abc123")) == 2


def test_corrupt_line_is_skipped_not_fatal(tmp_path):
    path = tmp_path / "d.jsonl"
    store = DispositionStore(path)
    store.append(_d())
    with path.open("a", encoding="utf-8") as fh:
        fh.write("{ this is not json\n")
    assert len(store.load()) == 1


def test_missing_store_is_empty_not_an_error(tmp_path):
    assert DispositionStore(tmp_path / "absent.jsonl").load() == []


def test_pending_excludes_dispositioned_findings(tmp_path):
    store = DispositionStore(tmp_path / "d.jsonl")
    assert len(pending_findings([FINDING], "host-a", store)) == 1

    store.append(_d(fp=finding_fingerprint(FINDING, "host-a")))
    assert pending_findings([FINDING], "host-a", store) == []


# -- the gate metric -----------------------------------------------------------------

def test_disagreement_detected_both_directions():
    # rule says act, analyst says no
    assert _d(verdict="false_positive", risk="high").disagrees_with_rule
    assert _d(verdict="accepted_risk", risk="medium").disagrees_with_rule
    # rule says ignore, analyst says act
    assert _d(verdict="true_violation", risk="low").disagrees_with_rule
    # agreement
    assert not _d(verdict="true_violation", risk="high").disagrees_with_rule
    assert not _d(verdict="false_positive", risk="low").disagrees_with_rule


def test_needs_info_is_not_a_judgement():
    """Parking a finding must not count as agreement or disagreement."""
    d = _d(verdict="needs_info", risk="high")
    assert not d.is_decided
    assert not d.disagrees_with_rule


def test_stats_excludes_needs_info_from_rate(tmp_path):
    store = DispositionStore(tmp_path / "d.jsonl")
    store.append(_d(fp="a", verdict="true_violation", risk="high"))   # agree
    store.append(_d(fp="b", verdict="false_positive", risk="high"))   # disagree
    store.append(_d(fp="c", verdict="needs_info", risk="high"))       # neither

    st = store.stats()
    assert st["decided"] == 2
    assert st["disagreements"] == 1
    assert st["disagreement_rate"] == 0.5


def test_stats_refuses_to_conclude_on_small_samples(tmp_path):
    store = DispositionStore(tmp_path / "d.jsonl")
    store.append(_d(fp="a", verdict="false_positive", risk="high"))
    assert "Too few" in store.stats()["interpretation"]


def test_stats_empty_store_concludes_nothing(tmp_path):
    st = DispositionStore(tmp_path / "d.jsonl").stats()
    assert st["disagreement_rate"] is None
    assert "Nothing can be concluded" in st["interpretation"]


# -- training export -----------------------------------------------------------------

def test_export_skips_undecided_hosts(tmp_path):
    store = DispositionStore(tmp_path / "d.jsonl")
    audit = {"host": "host-a", "findings": [FINDING]}
    assert store.export_training_rows([audit]) == []

    store.append(_d(fp=finding_fingerprint(FINDING, "host-a"), verdict="needs_info"))
    assert store.export_training_rows([audit]) == [], "needs_info is not a label"


def test_export_emits_streams_and_label(tmp_path):
    store = DispositionStore(tmp_path / "d.jsonl")
    local_ai = {**FINDING, "category": "local_ai", "rule_id": "OLLAMA-PORT", "tool": "Ollama"}
    audit = {"host": "host-a", "findings": [FINDING, local_ai]}
    store.append(_d(fp=finding_fingerprint(FINDING, "host-a"), verdict="true_violation"))

    rows = store.export_training_rows([audit])
    assert len(rows) == 1
    row = rows[0]
    assert row["label"] == 1
    assert set(row["streams"]) == {"mcp", "local_ai"}, "one stream per monitor surface"
    assert row["n_findings"] == 2 and row["n_decided"] == 1


def test_export_label_zero_when_nothing_escalates(tmp_path):
    store = DispositionStore(tmp_path / "d.jsonl")
    audit = {"host": "host-a", "findings": [FINDING]}
    store.append(_d(fp=finding_fingerprint(FINDING, "host-a"), verdict="false_positive"))
    assert store.export_training_rows([audit])[0]["label"] == 0


# -- invariant guard -----------------------------------------------------------------

def test_compliance_path_never_imports_dispositions():
    """Invariant 3: a disposition must never reach the SHA-256 evidence seal."""
    from pathlib import Path as P

    pkg = P(__file__).resolve().parent.parent / "shadow_audit"
    for module in ("compliance.py", "aibom.py", "reporting.py", "consolidator.py"):
        src = (pkg / module).read_text(encoding="utf-8")
        assert "disposition" not in src.lower(), (
            f"{module} references dispositions; this would couple analyst decisions "
            "to the compliance seal and break Canonical Determinism"
        )
