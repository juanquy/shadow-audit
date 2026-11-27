"""Audit result serialization: JSON + CSV + human-readable summary."""
from __future__ import annotations

import csv
import json
import socket
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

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


def upload_audit_drop(
    console_url: str,
    results: Dict[str, Any],
    token: str = "",
    timeout: int = 20,
    retries: int = 3,
    backoff_seconds: float = 0.5,
) -> Tuple[int, Dict[str, Any]]:
    """POST an audit packet to `<console_url>/api/drop` with retries on transient errors.

    Retries network errors (`URLError`) and 5xx responses with exponential backoff.
    4xx authentication/validation errors fail immediately without pointless retries.
    """
    base = console_url.strip().rstrip("/")
    if not base:
        raise ValueError("console_url must not be empty")
    drop_endpoint = f"{base}/api/drop"
    payload_bytes = json.dumps(results, default=str).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "ShadowAudit-Agent/2.0",
    }
    clean_token = (token or "").strip()
    if clean_token:
        headers["Authorization"] = f"Bearer {clean_token}"

    attempts = max(1, int(retries))
    last_exc: Optional[Exception] = None
    for attempt in range(1, attempts + 1):
        req = urllib.request.Request(drop_endpoint, data=payload_bytes, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                try:
                    parsed = json.loads(raw) if raw else {}
                except Exception:
                    parsed = {"raw": raw}
                return resp.status, parsed if isinstance(parsed, dict) else {"data": parsed}
        except urllib.error.HTTPError as exc:
            # Do not retry 4xx client/auth errors
            if exc.code < 500 or attempt == attempts:
                raise
            last_exc = exc
        except Exception as exc:
            if attempt == attempts:
                raise
            last_exc = exc
        if backoff_seconds > 0:
            time.sleep(backoff_seconds * (2 ** (attempt - 1)))

    if last_exc:
        raise last_exc
    raise RuntimeError(f"Failed to upload audit drop to {drop_endpoint}")
