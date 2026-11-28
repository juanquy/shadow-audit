"""Analyst disposition store: the human verdict on a finding.

ShadowAudit's scanners say *what is on the host*. A disposition records what an analyst
*decided about it* — true violation, accepted risk, or false positive.

Two reasons this exists:

1. **Operational.** It lets findings already reviewed be suppressed from the queue on
   subsequent runs without editing policy, and it preserves who decided what and why.
2. **Measurement.** The disagreement rate between analyst verdicts and rule-assigned
   severity is the evidence for whether the severity rubric is good enough. See
   ``docs/architecture/axiom-triage-layer-proposal.md`` §7 — that number is the gate on
   whether a trained triage model is worth building at all.

Architectural invariants (``docs/architecture/architecture-design.md`` §1):

- **Zero Data Egress** — purely local file I/O, no network.
- **Read-Only Inspection** — writes only to the disposition store; never touches the host.
- **Canonical Determinism** — the store is a *separate artifact*. It is never merged into
  ``audit_results.json``, ``ai_bom.json`` or the ISO 42001 evidence pack, and it is never
  an input to the SHA-256 seal. A disposition can therefore never change the compliance
  digest for an unchanged host, which would break auditability across reporting periods.
- **Decoupled** — append-only JSONL, so workstation and consolidation stores concatenate
  without a merge step or shared infrastructure.

The store is append-only: a re-decision adds a record rather than overwriting one, so the
full decision history survives for audit. ``latest_for`` resolves current state.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

SCHEMA_VERSION = 1

DEFAULT_STORE = Path("audit_output") / "dispositions.jsonl"

#: Analyst verdicts. ``needs_info`` parks a finding without asserting a judgement, so it
#: is deliberately excluded from both training export and the disagreement metric.
VERDICTS = ("true_violation", "accepted_risk", "false_positive", "needs_info")

#: Verdicts that represent a settled judgement and may be used as training labels.
DECIDED_VERDICTS = ("true_violation", "accepted_risk", "false_positive")

#: Rule-assigned severities that imply "a human should act on this".
ESCALATING_RISKS = ("high", "medium")


def finding_fingerprint(finding: Dict[str, Any], host: str) -> str:
    """Stable identifier for a finding across repeated audits of the same host.

    Findings carry no id, and ``detected_at`` changes on every run, so a disposition
    cannot bind to the finding object itself. The fingerprint is taken over the fields
    that identify *the condition* rather than *the observation*:

        host | category | rule_id | tool

    ``evidence`` is deliberately excluded: it may embed volatile detail (pids, temp
    paths, timestamps) that would change the fingerprint without the underlying condition
    changing, orphaning the disposition. It is stored alongside the record for context.

    Returns the first 16 hex characters of the SHA-256 — 64 bits, which is ample for
    per-host finding counts in the tens and keeps the value readable on a terminal.
    """
    canonical = "|".join(
        str(part)
        for part in (
            host,
            finding.get("category", ""),
            finding.get("rule_id", ""),
            finding.get("tool", ""),
        )
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


@dataclass
class Disposition:
    """One analyst decision about one finding on one host."""

    fingerprint: str
    verdict: str
    analyst: str
    rationale: str = ""
    decided_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    # Context captured at decision time so the record stands alone for an auditor and
    # remains interpretable if policy or severity later change.
    host: str = ""
    category: str = ""
    rule_id: str = ""
    tool: str = ""
    rule_risk: str = ""
    evidence: str = ""
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.verdict not in VERDICTS:
            raise ValueError(
                f"unknown verdict {self.verdict!r}; expected one of {', '.join(VERDICTS)}"
            )
        if not self.analyst:
            raise ValueError("analyst is required: an unattributed disposition is not evidence")

    def to_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True)

    @property
    def is_decided(self) -> bool:
        return self.verdict in DECIDED_VERDICTS

    @property
    def analyst_escalates(self) -> bool:
        """Did the analyst conclude this needed action?"""
        return self.verdict == "true_violation"

    @property
    def rule_escalates(self) -> bool:
        """Did the rule-assigned severity imply it needed action?"""
        return self.rule_risk in ESCALATING_RISKS

    @property
    def disagrees_with_rule(self) -> bool:
        """True when analyst and rule reach opposite conclusions about acting.

        Only meaningful for decided verdicts; ``needs_info`` is not a judgement.
        """
        if not self.is_decided:
            return False
        return self.analyst_escalates != self.rule_escalates


class DispositionStore:
    """Append-only JSONL store of analyst decisions."""

    def __init__(self, path: Path | str = DEFAULT_STORE) -> None:
        self.path = Path(path)

    # -- persistence ----------------------------------------------------------------

    def append(self, disposition: Disposition) -> Disposition:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(disposition.to_json() + "\n")
        return disposition

    def load(self) -> List[Disposition]:
        """All records in write order. Malformed lines are skipped, not fatal.

        A corrupt line must never block an audit; the store is operational data, not
        compliance evidence.
        """
        if not self.path.exists():
            return []
        out: List[Disposition] = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                payload = json.loads(line)
                payload.pop("schema_version", None)
                out.append(Disposition(**payload, schema_version=SCHEMA_VERSION))
            except (json.JSONDecodeError, TypeError, ValueError):
                continue
        return out

    # -- queries --------------------------------------------------------------------

    def latest(self) -> Dict[str, Disposition]:
        """Current disposition per fingerprint. Last write wins; history is retained."""
        current: Dict[str, Disposition] = {}
        for d in self.load():
            current[d.fingerprint] = d
        return current

    def latest_for(self, fingerprint: str) -> Optional[Disposition]:
        return self.latest().get(fingerprint)

    def history_for(self, fingerprint: str) -> List[Disposition]:
        return [d for d in self.load() if d.fingerprint == fingerprint]

    # -- the gate metric ------------------------------------------------------------

    def stats(self) -> Dict[str, Any]:
        """Counts by verdict, plus the analyst-versus-rule disagreement rate.

        The disagreement rate is the decision input for whether a trained triage layer is
        worth building (proposal §7). Low disagreement means the severity rubric already
        captures analyst judgement and a model would add risk without adding signal.
        """
        all_records = self.load()
        latest_map: Dict[str, Disposition] = {}
        for d in all_records:
            latest_map[d.fingerprint] = d
        current = list(latest_map.values())
        by_verdict = {v: sum(1 for d in current if d.verdict == v) for v in VERDICTS}
        decided = [d for d in current if d.is_decided]
        disagreements = [d for d in decided if d.disagrees_with_rule]

        rate = (len(disagreements) / len(decided)) if decided else None
        return {
            "total_records": len(all_records),
            "unique_findings": len(current),
            "by_verdict": by_verdict,
            "decided": len(decided),
            "disagreements": len(disagreements),
            "disagreement_rate": rate,
            "interpretation": _interpret(rate, len(decided)),
        }

    # -- training export ------------------------------------------------------------

    def export_training_rows(
        self, audits: Iterable[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """Join dispositions to audit results, emitting one labelled row per host.

        Each row carries the four monitor surfaces as separate text streams — the input
        shape a multi-stream model expects — with the label derived from the analyst
        verdict. Hosts with no decided disposition are skipped: an unlabelled row is not
        training data.

        This produces the dataset; it does not train anything and imports no ML
        dependency.
        """
        current = self.latest()
        rows: List[Dict[str, Any]] = []

        for audit in audits:
            findings = audit.get("findings", []) or []
            host = audit.get("host") or audit.get("company") or ""
            if not host:
                continue

            decided = [
                current[fp]
                for fp in (finding_fingerprint(f, host) for f in findings)
                if fp in current and current[fp].is_decided
            ]
            if not decided:
                continue

            streams: Dict[str, List[str]] = {}
            for f in findings:
                cat = str(f.get("category", "other"))
                streams.setdefault(cat, []).append(
                    f"{f.get('rule_id', '')} {f.get('tool', '')} {f.get('evidence', '')}".strip()
                )

            streams_joined = {k: " ".join(v) for k, v in sorted(streams.items())}
            ext_parts = [
                streams_joined.get(k, "")
                for k in ("browser_extension", "environment", "env_var", "extensions")
                if streams_joined.get(k)
            ]
            proc_parts = [
                streams_joined.get(k, "")
                for k in ("process", "processes")
                if streams_joined.get(k)
            ]
            rows.append(
                {
                    "host": host,
                    "streams": streams_joined,
                    "mcp_stream": streams_joined.get("mcp") or "clean",
                    "local_ai_stream": streams_joined.get("local_ai") or "clean",
                    "extensions_stream": " ".join(ext_parts) if ext_parts else "clean",
                    "processes_stream": " ".join(proc_parts) if proc_parts else "clean",
                    "label": 1 if any(d.analyst_escalates for d in decided) else 0,
                    "n_findings": len(findings),
                    "n_decided": len(decided),
                    "verdicts": sorted({d.verdict for d in decided}),
                }
            )
        return rows


def _interpret(rate: Optional[float], n_decided: int) -> str:
    """Plain-language read of the gate metric. Thresholds from proposal §7."""
    if rate is None:
        return "No decided dispositions yet. Nothing can be concluded."
    if n_decided < 50:
        return (
            f"Only {n_decided} decided dispositions. Too few to act on; "
            "collect more before drawing a conclusion."
        )
    if rate < 0.10:
        return (
            "Low disagreement: the severity rubric already matches analyst judgement. "
            "A trained triage layer is unlikely to pay for itself — improve the rubric instead."
        )
    if rate > 0.25:
        return (
            "High disagreement: rules are not capturing what analysts actually decide. "
            "This is the condition under which a trained triage layer is worth evaluating."
        )
    return (
        "Moderate disagreement. Inconclusive — keep collecting, and check whether "
        "disagreement concentrates in particular rule_ids before considering a model."
    )


def pending_findings(
    findings: List[Dict[str, Any]], host: str, store: DispositionStore
) -> List[Dict[str, Any]]:
    """Findings with no current disposition, each annotated with its fingerprint."""
    current = store.latest()
    out = []
    for f in findings:
        fp = finding_fingerprint(f, host)
        if fp not in current:
            out.append({**f, "fingerprint": fp})
    return out
