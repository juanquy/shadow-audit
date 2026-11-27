"""AXIOM Local Retraining Pipeline.

Trains the Slot-Attention multi-stream triage model using human analyst dispositions
stored in `audit_output/dispositions.jsonl`. Fulfills the ISO 42001 and AXIOM spec
mandate for continuous, local-only learning from analyst oversight.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..disposition import DEFAULT_STORE, DispositionStore
from .features import FourStreamFeatures, extract_four_stream_features
from .neural_core import SlotAttentionTriageModel


def load_training_data_from_store(
    store_path: Path,
    drops_dir: Optional[Path] = None,
) -> Tuple[List[FourStreamFeatures], List[int]]:
    """Loads audit drops and joins them with human analyst dispositions to produce labelled feature tensors."""
    store = DispositionStore(store_path)
    drops_path = drops_dir or Path("fleet_audits")
    
    audits: List[Dict[str, Any]] = []
    if drops_path.exists():
        for p in sorted(drops_path.glob("*.json")):
            if p.name.startswith(".") or p.name == "admins.json":
                continue
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                audits.append(data)
            except Exception:
                pass

    # Also check default single audit output
    single_audit = Path("audit_output/audit_results.json")
    if single_audit.exists():
        try:
            audits.append(json.loads(single_audit.read_text(encoding="utf-8")))
        except Exception:
            pass

    current = store.latest()
    features_list: List[FourStreamFeatures] = []
    labels: List[int] = []

    for audit in audits:
        host = str(audit.get("host") or audit.get("company") or "")
        findings = audit.get("findings", []) or []
        if not host:
            continue

        # Check if any finding on this host has an analyst disposition
        decided = [
            current[f_fp]
            for f_fp in current
            if current[f_fp].host == host and current[f_fp].is_decided
        ]
        if not decided:
            # If no finding-level match by host, check by fingerprint
            for f in findings:
                from ..disposition import finding_fingerprint
                fp = finding_fingerprint(f, host)
                if fp in current and current[fp].is_decided:
                    decided.append(current[fp])

        if not decided:
            continue

        # Extract 4-stream features
        feats = extract_four_stream_features(audit)
        # Label: 1 if analyst escalated any finding, else 0
        label = 1 if any(d.analyst_escalates for d in decided) else 0

        features_list.append(feats)
        labels.append(label)

    return features_list, labels


def train_model(
    features_list: List[FourStreamFeatures],
    labels: List[int],
    epochs: int = 15,
    lr: float = 0.05,
    weights_out: Optional[Path] = None,
) -> Dict[str, Any]:
    """Trains or fine-tunes SlotAttentionTriageModel on labelled endpoint features."""
    if not features_list:
        return {
            "status": "SKIPPED",
            "message": "No labelled training samples found. Record analyst dispositions first.",
            "epochs_run": 0,
        }

    model = SlotAttentionTriageModel()

    initial_loss = 0.0
    final_loss = 0.0
    history = []

    for epoch in range(1, epochs + 1):
        loss = model.train_step(features_list, labels, lr=lr)
        history.append({"epoch": epoch, "loss": float(loss)})
        if epoch == 1:
            initial_loss = loss
        final_loss = loss

    # Calculate final accuracy
    correct = 0
    for feat, y in zip(features_list, labels):
        prob, _, _ = model.forward(feat)
        pred = 1 if prob >= 0.5 else 0
        if pred == y:
            correct += 1
    accuracy = correct / max(1, len(labels))

    out_file = weights_out or Path("audit_output/axiom_weights.json")
    model.save(out_file)

    return {
        "status": "SUCCESS",
        "samples_trained": len(labels),
        "class_balance_escalated": sum(labels),
        "class_balance_clean": len(labels) - sum(labels),
        "epochs_run": epochs,
        "initial_loss": float(initial_loss),
        "final_loss": float(final_loss),
        "accuracy": float(accuracy),
        "weights_saved_to": str(out_file),
        "history": history,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="shadow-audit triage train", description="Train AXIOM slot-attention triage model")
    parser.add_argument("--store", default=str(DEFAULT_STORE), help="Path to dispositions.jsonl")
    parser.add_argument("--drops-dir", default="fleet_audits", help="Directory of workstation JSON drops")
    parser.add_argument("--epochs", type=int, default=15, help="Number of training epochs (default: 15)")
    parser.add_argument("--lr", type=float, default=0.05, help="Learning rate (default: 0.05)")
    parser.add_argument("--out", default="audit_output/axiom_weights.json", help="Path to output weights JSON")
    args = parser.parse_args(argv)

    print("=== AXIOM Enterprise Triage: Local Retraining Pipeline ===")
    print(f"Store:      {args.store}")
    print(f"Audit Drops:{args.drops_dir}")
    print(f"Epochs:     {args.epochs} | Learning Rate: {args.lr}")

    features_list, labels = load_training_data_from_store(Path(args.store), Path(args.drops_dir))
    if not features_list:
        print("\n[INFO] No labelled samples discovered from human dispositions.")
        print("To generate training labels:")
        print("  1. Run `shadow_audit disposition list`")
        print("  2. Record analyst decisions via `shadow_audit disposition set --fingerprint <FP> --verdict true_violation --analyst <YOU>`")
        print("  3. Re-run `shadow_audit triage train`")
        return 0

    print(f"Discovered {len(features_list)} labelled endpoints ({sum(labels)} escalated, {len(labels) - sum(labels)} clean).")
    res = train_model(features_list, labels, epochs=args.epochs, lr=args.lr, weights_out=Path(args.out))

    print(f"\nTraining Complete: {res['status']}")
    print(f"  Final Loss:     {res['final_loss']:.4f} (from {res['initial_loss']:.4f})")
    print(f"  Train Accuracy: {res['accuracy']:.1%}")
    print(f"  Saved Weights:  {res['weights_saved_to']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
