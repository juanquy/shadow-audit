"""Fleet triage consolidator: decouples operational dual-model triage from the compliance seal.

Separation invariant: Triage decisions, analyst queues (`analyst_queue.json` &
`cve_triage_queue.json`), and ML outputs are strictly operational artifacts.
They run across ALL tiers alongside fleet consolidation without touching the
canonical evidence payload or SHA-256 compliance seal (`seal_version: 2`).
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from shadow_audit.disposition import DEFAULT_STORE, DispositionStore
from .engine import AxiomTriageEngine
from .gate import evaluate_fleet_readiness


def consolidate_fleet_triage(
    audit_files: List[Path],
    out_dir: Optional[Union[Path, str]] = None,
    disposition_store_path: Optional[Union[Path, str]] = None,
    force_triage: bool = True,
    server_url: Optional[str] = None,
    api_key: Optional[str] = None,
) -> Dict[str, Any]:
    """Runs AXIOM dual-model triage (`shadow_audit` + `cve_triage`) across workstation audit drops.

    Pre-trained inference runs immediately on Day 1 across all license tiers (`force_triage=True`
    by default). Passing `force_triage=False` explicitly checks the custom retraining gate
    (`>= 500` endpoints / `>= 2,000` dispositions) before executing local fine-tuned triage.
    """
    workstation_audits: List[Dict[str, Any]] = []

    for path in audit_files:
        if path.name.startswith(".") or path.name == "admins.json":
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                continue
            host = data.get("host") or path.stem.replace("audit_", "")
            record = dict(data)
            record["host"] = host
            workstation_audits.append(record)
        except Exception:
            continue

    if out_dir:
        Path(out_dir).mkdir(parents=True, exist_ok=True)

    disp_path = Path(disposition_store_path) if disposition_store_path else DEFAULT_STORE
    disp_store = DispositionStore(disp_path)
    readiness = evaluate_fleet_readiness(
        disposition_store=disp_store,
        consolidated_audits=workstation_audits,
    )

    if out_dir:
        readiness_file = Path(out_dir) / "triage_readiness.json"
        readiness_file.write_text(
            json.dumps(readiness.to_dict(), indent=2), encoding="utf-8"
        )

    if readiness.is_ready or force_triage:
        engine = AxiomTriageEngine(server_url=server_url, api_key=api_key)
        queue = engine.adjudicate_batch(workstation_audits)
        cve_queue = engine.adjudicate_cve_batch(workstation_audits)

        if out_dir:
            queue.save(Path(out_dir) / "analyst_queue.json")
            cve_queue.save(Path(out_dir) / "cve_triage_queue.json")

        return {
            "status": "ACTIVE",
            "is_ready": readiness.is_ready,
            "inference_ready": readiness.inference_ready,
            "training_ready": readiness.training_ready,
            "readiness_score": readiness.readiness_score,
            "execution_provider": queue.execution_provider,
            "cve_execution_provider": cve_queue.execution_provider,
            "escalated_count": queue.escalated_count,
            "needs_review_count": queue.needs_review_count,
            "clean_count": queue.clean_count,
            "queue_summary": queue.to_dict()["summary"],
            "cve_summary": cve_queue.to_dict()["summary"],
        }

    return {
        "status": "READINESS_PENDING",
        "is_ready": False,
        "inference_ready": readiness.inference_ready,
        "training_ready": False,
        "readiness_score": readiness.readiness_score,
        "reasons": readiness.reasons,
        "unlocked_features": readiness.unlocked_features,
    }
