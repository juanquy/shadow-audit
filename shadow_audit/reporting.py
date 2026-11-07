"""Audit result serialization: JSON + CSV + human-readable summary."""
from __future__ import annotations

import csv
import json
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

RISK_ORDER = {"high": 0, "medium": 1, "low": 2}


def risk_of(entry: Dict[str, Any]) -> str:
    return str(entry.get("risk", "medium"))


def build_results(
    findings: List[Dict[str, Any]],
    company: str = "Unnamed org",
    host: Optional[str] = None,
) -> Dict[str, Any]:
    high = sum(1 for f in findings if risk_of(f) == "high")
    medium = sum(1 for f in findings if risk_of(f) == "medium")
    low = sum(1 for f in findings if risk_of(f) == "low")
    return {
        "host": host or socket.gethostname(),
        "company": company,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total_findings": len(findings),
            "high": high,
            "medium": medium,
            "low": low,
        },
        "findings": findings,
    }


def write_json(results: Dict[str, Any], path: Path) -> Path:
    path.write_text(json.dumps(results, indent=2, default=str), encoding="utf-8")
    return path


def write_csv(results: Dict[str, Any], path: Path) -> Path:
    fields = ["tool", "risk", "evidence", "detected_at", "note"]
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for f in sorted(results["findings"],
                        key=lambda x: RISK_ORDER.get(risk_of(x), 9)):
            writer.writerow(f)
    return path


def render_report(results: Dict[str, Any]) -> str:
    s = results.get("summary", {})
    lines = [
        "ShadowAudit report",
        f"  Org:        {results.get('company', '?')}",
        f"  Generated:  {results.get('generated_at', '?')}",
        "",
        f"  Findings:   {s.get('total_findings', 0)} "
        f"(high={s.get('high', 0)}, medium={s.get('medium', 0)}, low={s.get('low', 0)})",
        "",
        "  Detail:",
    ]
    if not results.get("findings"):
        lines.append("    (none — no unapproved tools detected)")
    for f in results["findings"]:
        lines.append(
            f"    [{risk_of(f).upper():>6}] {f.get('tool', '?')}  ({f.get('evidence', '')})"
        )
    return "\n".join(lines)
