"""AXIOM Dual-Model Adjudication Engine (Shadow AI + Endpoint CVE across All Tiers).

Supports three air-gapped execution paths with automatic graceful fallback:
1. Local HTTP Sidecar (`provider="axiom-http"` via `AXIOM_SERVER_URL`, stdlib `urllib.request`):
   - Calls `POST /v1/models/shadow_audit/predict/batch` -> `analyst_queue.json`
   - Calls `POST /v1/models/cve_triage/predict/batch`   -> `cve_triage_queue.json`
   - Preserves calibrated confidence, split-conformal `abstain`, and slot-space `is_ood`.
2. Direct Python `axiom_engine` import (`cuda`, `mps`, `cpu`) if installed in-process.
3. Zero-dependency `neural-slot-simd` CPU fallback (embedded in `< 15 MB` standalone binary).
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..monitors.cve_monitor import OfflineKEVMatcher
from .features import FourStreamFeatures, extract_four_stream_features
from .model import CVETriageItem, CVETriageQueue, TriageItem, TriageQueue
from .neural_core import SlotAttentionTriageModel

DEFAULT_AXIOM_PATHS = [
    os.environ.get("AXIOM_MODEL_PATH", ""),
    str(Path(__file__).parent / "weights"),
    str(Path.home() / ".axiom-cisa-scanner"),
]


class AxiomHttpClient:
    """Zero-dependency stdlib HTTP client for the air-gapped `axiom-engine serve` sidecar."""

    def __init__(
        self,
        base_url: str,
        api_key: Optional[str] = None,
        timeout: float = 5.0,
        max_batch_size: int = 128,
    ):
        self.base_url = base_url.strip().rstrip("/")
        self.api_key = (api_key or "").strip() or None
        self.timeout = timeout
        self.max_batch_size = max(1, min(128, int(max_batch_size)))

    def _headers(self) -> Dict[str, str]:
        hdrs = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "ShadowAudit-Appliance/2.0",
        }
        if self.api_key:
            hdrs["X-API-Key"] = self.api_key
            hdrs["Authorization"] = f"Bearer {self.api_key}"
        return hdrs

    def check_ready(self) -> Tuple[bool, List[str]]:
        """Probe `GET /readyz` and return `(is_ready, loaded_model_names)`."""
        if not self.base_url:
            return False, []
        req = urllib.request.Request(f"{self.base_url}/readyz", headers=self._headers(), method="GET")
        try:
            with urllib.request.urlopen(req, timeout=min(1.5, self.timeout)) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return bool(data.get("ready")), list(data.get("loaded_models") or [])
        except Exception:
            return False, []

    def get_models_metadata(self) -> Dict[str, Dict[str, Any]]:
        """Fetch `GET /v1/models` keyed by model name."""
        if not self.base_url:
            return {}
        req = urllib.request.Request(f"{self.base_url}/v1/models", headers=self._headers(), method="GET")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return {
                    str(m.get("name")): m
                    for m in (data.get("models") or [])
                    if isinstance(m, dict) and m.get("name")
                }
        except Exception:
            return {}

    def predict_batch(
        self, model_name: str, records: List[Dict[str, Any]]
    ) -> Tuple[List[Dict[str, Any]], str]:
        """Call `POST /v1/models/{model_name}/predict/batch` in chunks up to `max_batch_size`."""
        if not records:
            return [], "onnx"
        all_results: List[Dict[str, Any]] = []
        backend = "onnx"
        url = f"{self.base_url}/v1/models/{model_name}/predict/batch"

        for start in range(0, len(records), self.max_batch_size):
            chunk = records[start : start + self.max_batch_size]
            body = json.dumps({"records": chunk}).encode("utf-8")
            req = urllib.request.Request(url, data=body, headers=self._headers(), method="POST")
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
                backend = str(payload.get("backend") or backend)
                batch_res = payload.get("results")
                if not isinstance(batch_res, list) or len(batch_res) != len(chunk):
                    raise RuntimeError(f"Unexpected AXIOM batch response shape from {url}")
                all_results.extend(batch_res)

        return all_results, backend


def _try_import_axiom_engine() -> Tuple[Any, Any, str]:
    """Attempts to discover and import axiom_engine in-process if available."""
    for p in DEFAULT_AXIOM_PATHS:
        if p and os.path.isdir(p) and p not in sys.path:
            sys.path.insert(0, p)

    try:
        import torch
        import axiom_engine
        from axiom_engine import CTMConfig, CTMEngine

        if torch.cuda.is_available():
            provider = "cuda"
        elif hasattr(torch.backends, "mps") and torch.backends.mps.is_available():
            provider = "mps"
        else:
            provider = "cpu"

        return axiom_engine, (CTMConfig, CTMEngine, torch), provider
    except Exception:
        return None, None, "neural-slot-simd"


def _build_shadow_audit_stream_record(audit: Dict[str, Any]) -> Dict[str, str]:
    """Serialize a workstation audit into 4 stream text columns for AXIOM `shadow_audit` bundle."""
    buckets: Dict[str, List[str]] = {
        "mcp_stream": [],
        "local_ai_stream": [],
        "extensions_stream": [],
        "processes_stream": [],
    }
    for f in audit.get("findings") or []:
        if not isinstance(f, dict):
            continue
        cat = str(f.get("category") or "").lower()
        text = f"{f.get('rule_id', '')} {f.get('tool', '')} {f.get('evidence', '')}".strip()
        if not text:
            continue
        if cat == "mcp":
            buckets["mcp_stream"].append(text)
        elif cat == "local_ai":
            buckets["local_ai_stream"].append(text)
        elif cat in ("browser_extension", "environment", "env_var", "extensions"):
            buckets["extensions_stream"].append(text)
        else:
            buckets["processes_stream"].append(text)

    return {k: (" ; ".join(v)[:4096] if v else "clean") for k, v in buckets.items()}


def _generate_forensic_explanation(
    host: str,
    stream_weights: Dict[str, float],
    features: FourStreamFeatures,
    corroboration: float,
    score: float,
    abstain: bool = False,
    is_ood: bool = False,
    decision_reason: str = "ACCEPT_SINGLETON_SET",
) -> str:
    """Synthesizes human-readable forensic justification from stream attention flows & conformal/OOD flags."""
    prefix = ""
    if is_ood:
        prefix = f"[NOVEL / OOD TELEMETRY — {decision_reason}] "
    elif abstain:
        prefix = f"[CONFORMAL ABSTENTION — {decision_reason}] "

    sorted_streams = sorted(stream_weights.items(), key=lambda kv: kv[1], reverse=True)
    top_stream, top_weight = sorted_streams[0]
    second_stream, second_weight = sorted_streams[1]

    if score < 0.25 and not abstain and not is_ood:
        return "Baseline normal operation: No multi-stream threat corroboration detected."

    stream_labels = {
        "mcp": "MCP Server configuration",
        "local_ai": "Local AI runtime / inference ports",
        "extensions": "Browser AI extensions & unmanaged secrets",
        "processes": "Background process / agent stoplist",
    }

    indicators = []
    if features.mcp_vector[1] > 0.0 or features.mcp_vector[2] > 0.0:
        indicators.append("unpinned/high-privilege MCP tool execution")
    if features.local_ai_vector[0] > 0.0:
        indicators.append("active shadow LLM listening port")
    if features.ext_vector[2] > 0.0 or features.ext_vector[3] > 0.0 or features.ext_vector[4] > 0.0:
        indicators.append("exposed AI provider API key")
    if features.proc_vector[0] > 0.0:
        indicators.append("running unapproved agentic process")

    if corroboration >= 0.5 and len(indicators) >= 2:
        return (
            f"{prefix}MULTI-STREAM ESCALATION ({top_stream.upper()} {top_weight:.0%} + {second_stream.upper()} {second_weight:.0%}): "
            f"Corroborating indicators detected across {stream_labels[top_stream]} and {stream_labels[second_stream]} "
            f"({'; '.join(indicators[:2])})."
        )
    elif top_weight >= 0.5:
        return (
            f"{prefix}PRIMARY CONCERN ({top_stream.upper()} {top_weight:.0%}): "
            f"Elevated risk concentrated in {stream_labels[top_stream]}. "
            f"Secondary streams remain below threshold."
        )
    else:
        return (
            f"{prefix}MODERATE SURVEILLANCE ({top_weight:.0%}): "
            f"Dispersed signals routed for analyst review."
        )


class AxiomTriageEngine:
    """Dual-Model Continuous Thought Machine (CTM) triage adjudication runner."""

    MODEL_VERSION = "axiom-ctm-v1.0"

    def __init__(
        self,
        checkpoint_path: Optional[str] = None,
        force_provider: Optional[str] = None,
        server_url: Optional[str] = None,
        api_key: Optional[str] = None,
        shadow_model_name: Optional[str] = None,
        cve_model_name: Optional[str] = None,
    ):
        self.checkpoint_path = checkpoint_path
        self.shadow_model_name = shadow_model_name or os.environ.get("AXIOM_SHADOW_MODEL", "shadow_audit")
        self.cve_model_name = cve_model_name or os.environ.get("AXIOM_CVE_MODEL", "cve_triage")

        resolved_url = (
            server_url
            if server_url is not None
            else os.environ.get("AXIOM_SERVER_URL", "").strip()
        )
        resolved_key = api_key if api_key is not None else os.environ.get("AXIOM_API_KEY", "").strip()
        self.http_client: Optional[AxiomHttpClient] = (
            AxiomHttpClient(resolved_url, api_key=resolved_key) if resolved_url else None
        )
        self.remote_models: Dict[str, Dict[str, Any]] = {}
        self.sidecar_ready = False

        if self.http_client and force_provider not in ("cpu-simd", "neural-slot-simd"):
            ready, _ = self.http_client.check_ready()
            if ready:
                self.sidecar_ready = True
                self.remote_models = self.http_client.get_models_metadata()

        self.axiom_mod, self.torch_bundle, detected_provider = _try_import_axiom_engine()
        if force_provider:
            self.execution_provider = force_provider
        elif self.sidecar_ready and self.shadow_model_name in self.remote_models:
            backend = self.remote_models[self.shadow_model_name].get("backend", "onnx")
            self.execution_provider = f"axiom-http-{backend}"
        else:
            self.execution_provider = detected_provider

        self.ctm_model = None
        self.neural_core = SlotAttentionTriageModel()
        weights_cand = checkpoint_path or "audit_output/axiom_weights.json"
        if os.path.exists(weights_cand):
            try:
                self.neural_core = SlotAttentionTriageModel.load(weights_cand)
            except Exception:
                pass

        if self.axiom_mod and self.torch_bundle and self.execution_provider in ("cuda", "mps", "cpu"):
            CTMConfig, CTMEngine, torch = self.torch_bundle
            self.device = torch.device(self.execution_provider)
            cfg = CTMConfig(
                num_parallel_encoders=4,
                hidden_dim=64,
                num_slots=4,
                num_heads=4,
                output_dim=2,
                vocab_size=1000,
                max_seq_len=64,
            )
            self.ctm_model = CTMEngine(cfg).to(self.device)
            self.ctm_model.eval()

        self._model_sha256 = self._compute_provenance_hash()

    def _compute_provenance_hash(self) -> str:
        """Computes deterministic model provenance hash for audit traceability."""
        if self.shadow_model_name in self.remote_models:
            meta = self.remote_models[self.shadow_model_name]
            remote_sha = meta.get("onnx_sha256_prefix") or meta.get("weights_sha256_prefix")
            if remote_sha:
                return str(remote_sha)[:16].ljust(16, "0")
        src = f"{self.MODEL_VERSION}:{self.execution_provider}"
        if self.checkpoint_path and os.path.exists(self.checkpoint_path):
            try:
                with open(self.checkpoint_path, "rb") as f:
                    src += ":" + hashlib.sha256(f.read(4096)).hexdigest()
            except Exception:
                pass
        return hashlib.sha256(src.encode("utf-8")).hexdigest()[:16]

    @property
    def model_sha256(self) -> str:
        return self._model_sha256

    def _apply_conformal_and_ood_verdict(
        self,
        base_verdict: str,
        escalation_score: float,
        abstain: bool,
        is_ood: bool,
    ) -> str:
        """Mandatory routing: never auto-dismiss conformal abstentions or OOD telemetry as CLEAN."""
        if is_ood:
            return "ESCALATED" if escalation_score >= 0.65 else "NEEDS_REVIEW"
        if abstain and base_verdict in ("CLEAN", "MONITOR"):
            return "NEEDS_REVIEW"
        return base_verdict

    def adjudicate(
        self,
        features: FourStreamFeatures,
        remote_pred: Optional[Dict[str, Any]] = None,
    ) -> TriageItem:
        """Evaluates a single workstation's 4-stream features (with optional sidecar prediction)."""
        mcp_mag = sum(features.mcp_vector) / max(1, len(features.mcp_vector))
        local_mag = sum(features.local_ai_vector) / max(1, len(features.local_ai_vector))
        ext_mag = sum(features.ext_vector) / max(1, len(features.ext_vector))
        proc_mag = sum(features.proc_vector) / max(1, len(features.proc_vector))

        raw_mags = [mcp_mag, local_mag, ext_mag, proc_mag]
        stream_keys = ["mcp", "local_ai", "extensions", "processes"]

        active_streams = sum(1 for m in raw_mags if m >= 0.10)
        corroboration_score = min(1.0, (active_streams - 1) / 2.0) if active_streams > 1 else 0.0

        abstain = False
        decision_reason = "ACCEPT_SINGLETON_SET"
        prediction_set: List[str] = []
        is_ood = False
        ood_score = round(sum(raw_mags), 4)
        ood_threshold = 3.2

        if remote_pred is not None:
            probs = remote_pred.get("probabilities") or {}
            # Support binary labels ("1"/"ESCALATED"/"ACTIVE_BREACH") or direct confidence
            esc_prob = None
            for pos_key in ("ESCALATED", "1", "true_violation", "ACTIVE_BREACH"):
                if pos_key in probs:
                    esc_prob = float(probs[pos_key])
                    break
            if esc_prob is None:
                lbl = str(remote_pred.get("label", "")).upper()
                conf = float(remote_pred.get("confidence", 0.5))
                esc_prob = conf if lbl in ("ESCALATED", "1", "TRUE_VIOLATION", "ACTIVE_BREACH") else (1.0 - conf)

            escalation_score = max(0.0, min(1.0, esc_prob))
            confidence = float(remote_pred.get("confidence", max(escalation_score, 1.0 - escalation_score)))
            abstain = bool(remote_pred.get("abstain", False))
            decision_reason = str(remote_pred.get("decision_reason") or "ACCEPT_SINGLETON_SET")
            prediction_set = [str(x) for x in (remote_pred.get("prediction_set") or [])]
            is_ood = bool(remote_pred.get("is_ood", False))
            ood_score = float(remote_pred.get("ood_score", ood_score))
            ood_threshold = float(remote_pred.get("ood_threshold", ood_threshold))
            _, salience, neural_stream_weights = self.neural_core.forward(features)
        elif self.ctm_model is not None and self.torch_bundle:
            _, _, torch = self.torch_bundle
            token_ids = features.to_token_ids(vocab_size=1000, max_seq_len=32)
            stream_tensors = [
                torch.tensor([t], dtype=torch.long, device=self.device)
                for t in token_ids
            ]
            goal_tokens = torch.tensor([[1, 2, 3, 4]], dtype=torch.long, device=self.device)

            with torch.no_grad():
                out = self.ctm_model(stream_tensors, goal_tokens=goal_tokens)
                probs = torch.softmax(out["prediction"], dim=-1)[0]
                model_escalation = float(probs[1].item())
                if "final_salience" in out and out["final_salience"] is not None:
                    salience = [float(s.item()) for s in out["final_salience"][0].flatten()]
                else:
                    salience = [0.25] * 4

            vector_max = max(raw_mags) if raw_mags else 0.0
            vector_mean = sum(raw_mags) / 4.0
            corrob_bonus = corroboration_score * 0.25
            escalation_score = min(1.0, (model_escalation * 0.35) + (vector_max * 0.45) + (vector_mean * 0.20) + corrob_bonus)
            confidence = max(escalation_score, 1.0 - escalation_score)
            neural_stream_weights = {}
        else:
            neural_esc, salience, neural_stream_weights = self.neural_core.forward(features)
            vector_max = max(raw_mags) if raw_mags else 0.0
            vector_mean = sum(raw_mags) / 4.0
            corrob_bonus = corroboration_score * 0.25
            escalation_score = min(1.0, (neural_esc * 0.40) + (vector_max * 0.40) + (vector_mean * 0.20) + corrob_bonus)
            confidence = max(escalation_score, 1.0 - escalation_score)
            # Local conformal-style borderline band [0.45, 0.55) when findings exist
            if 0.45 <= escalation_score < 0.55 and features.summary_counts.get("total_findings", 0) > 0:
                abstain = True
                decision_reason = "ABSTAIN_AMBIGUOUS_SET_SIZE_2"
                prediction_set = ["ESCALATED", "CLEAN"]

        exp_mags = [math.exp(m * 3.0) for m in raw_mags]
        sum_exp = sum(exp_mags) or 1.0
        mag_weights = {stream_keys[i]: (exp_mags[i] / sum_exp) for i in range(4)}
        if neural_stream_weights:
            blended = {
                k: 0.65 * mag_weights[k] + 0.35 * neural_stream_weights.get(k, 0.25)
                for k in stream_keys
            }
            b_sum = sum(blended.values()) or 1.0
            attention_weights = {k: v / b_sum for k, v in blended.items()}
        else:
            attention_weights = mag_weights

        total_findings = features.summary_counts.get("total_findings", 0)

        if total_findings == 0 and remote_pred is None:
            escalation_score = 0.0
            corroboration_score = 0.0
            verdict = "CLEAN"
            confidence = 1.0
            abstain = False
            is_ood = False
            decision_reason = "ACCEPT_SINGLETON_SET"
            prediction_set = ["CLEAN"]
            salience = [0.0, 0.0, 0.0, 0.0]
        else:
            if escalation_score >= 0.55 or (escalation_score >= 0.40 and corroboration_score >= 0.5):
                base_verdict = "ESCALATED"
            elif escalation_score >= 0.25:
                base_verdict = "NEEDS_REVIEW"
            elif escalation_score >= 0.10:
                base_verdict = "MONITOR"
            else:
                base_verdict = "CLEAN"
            verdict = self._apply_conformal_and_ood_verdict(base_verdict, escalation_score, abstain, is_ood)
            if not prediction_set:
                prediction_set = [verdict]

        top_stream = max(attention_weights.items(), key=lambda kv: kv[1])[0]
        explanation = _generate_forensic_explanation(
            host=features.host,
            stream_weights=attention_weights,
            features=features,
            corroboration=corroboration_score,
            score=escalation_score,
            abstain=abstain,
            is_ood=is_ood,
            decision_reason=decision_reason,
        )

        return TriageItem(
            host=features.host,
            escalation_score=escalation_score,
            verdict=verdict,
            attention_weights=attention_weights,
            top_stream=top_stream,
            corroboration_score=corroboration_score,
            slot_salience=salience[:4],
            forensic_explanation=explanation,
            summary_counts=features.summary_counts,
            finding_count=total_findings,
            confidence=confidence,
            abstain=abstain,
            decision_reason=decision_reason,
            prediction_set=prediction_set,
            is_ood=is_ood,
            ood_score=ood_score,
            ood_threshold=ood_threshold,
        )

    def adjudicate_batch(self, audits: List[Dict[str, Any]]) -> TriageQueue:
        """Consolidates and prioritizes a fleet of workstation Shadow AI audit records."""
        now = datetime.now(timezone.utc).isoformat()
        remote_preds: Optional[List[Dict[str, Any]]] = None
        provider_used = self.execution_provider

        if (
            self.http_client is not None
            and self.execution_provider not in ("cpu-simd", "neural-slot-simd")
            and audits
        ):
            try:
                records = [_build_shadow_audit_stream_record(a) for a in audits]
                remote_preds, backend = self.http_client.predict_batch(self.shadow_model_name, records)
                provider_used = f"axiom-http-{backend}"
            except Exception:
                # Graceful fallback to embedded neural-slot-simd when sidecar is unreachable or model absent
                remote_preds = None
                if provider_used.startswith("axiom-http"):
                    provider_used = "neural-slot-simd"

        items: List[TriageItem] = []
        for idx, audit in enumerate(audits):
            feats = extract_four_stream_features(audit)
            r_pred = remote_preds[idx] if remote_preds is not None else None
            items.append(self.adjudicate(feats, remote_pred=r_pred))

        items.sort(key=lambda x: (x.is_ood, x.escalation_score), reverse=True)

        escalated_count = sum(1 for item in items if item.verdict == "ESCALATED")
        needs_review_count = sum(1 for item in items if item.verdict == "NEEDS_REVIEW")
        clean_count = sum(1 for item in items if item.verdict in ("MONITOR", "CLEAN"))

        return TriageQueue(
            generated_at=now,
            model_version=self.MODEL_VERSION,
            model_sha256=self.model_sha256,
            execution_provider=provider_used,
            total_endpoints=len(items),
            escalated_count=escalated_count,
            needs_review_count=needs_review_count,
            clean_count=clean_count,
            items=items,
        )

    def adjudicate_cve_batch(
        self,
        audits: List[Dict[str, Any]],
        kev_matcher: Optional[OfflineKEVMatcher] = None,
    ) -> CVETriageQueue:
        """Matches endpoint software versions against offline CISA KEV and runs `cve_triage`."""
        now = datetime.now(timezone.utc).isoformat()
        matcher = kev_matcher or OfflineKEVMatcher()
        candidates = matcher.build_cve_triage_candidates(audits)

        cve_sha = self.model_sha256
        if self.cve_model_name in self.remote_models:
            meta = self.remote_models[self.cve_model_name]
            r_sha = meta.get("onnx_sha256_prefix") or meta.get("weights_sha256_prefix")
            if r_sha:
                cve_sha = str(r_sha)[:16].ljust(16, "0")

        if not candidates:
            provider_str = (
                f"axiom-http-{self.remote_models[self.cve_model_name].get('backend', 'onnx')}"
                if self.cve_model_name in self.remote_models
                else "kev-local-fallback"
            )
            return CVETriageQueue(
                generated_at=now,
                model_version=f"{self.MODEL_VERSION}:{self.cve_model_name}",
                model_sha256=cve_sha,
                execution_provider=provider_str,
                total_candidates=0,
                active_breach_count=0,
                manual_review_count=0,
                benign_count=0,
                abstentions_count=0,
                ood_flags_count=0,
                items=[],
            )

        remote_preds: Optional[List[Dict[str, Any]]] = None
        provider_used = "kev-local-fallback"
        if self.http_client is not None and self.execution_provider not in ("cpu-simd", "neural-slot-simd"):
            try:
                records = [c["record"] for c in candidates]
                remote_preds, backend = self.http_client.predict_batch(self.cve_model_name, records)
                provider_used = f"axiom-http-{backend}"
            except Exception:
                remote_preds = None

        items: List[CVETriageItem] = []
        for idx, cand in enumerate(candidates):
            r_pred = remote_preds[idx] if remote_preds is not None else None
            port = int(cand.get("port") or 0)
            telem = str(cand["record"].get("telemetry") or "")

            if r_pred is not None:
                probs = r_pred.get("probabilities") or {}
                breach_prob = float(probs.get("ACTIVE_BREACH", 0.0))
                raw_label = str(r_pred.get("label") or ("ACTIVE_BREACH" if breach_prob >= 0.5 else "BENIGN"))
                confidence = float(r_pred.get("confidence", max(breach_prob, 1.0 - breach_prob)))
                abstain = bool(r_pred.get("abstain", False))
                decision_reason = str(r_pred.get("decision_reason") or "ACCEPT_SINGLETON_SET")
                pred_set = [str(x) for x in (r_pred.get("prediction_set") or [raw_label])]
                is_ood = bool(r_pred.get("is_ood", False))
                ood_score = float(r_pred.get("ood_score", 0.0))
                ood_threshold = float(r_pred.get("ood_threshold", 1.3376))
            else:
                # Deterministic local fallback when AXIOM sidecar is offline
                has_suspicious_payload = any(
                    sig in telem.lower()
                    for sig in ("jndi:", "ognl", "../", "; ", "| sh", "cmd.exe", "/bin/sh", "exploit", "active local tcp")
                )
                breach_prob = 0.78 if (port > 0 and has_suspicious_payload) else (0.48 if port > 0 else 0.18)
                raw_label = "ACTIVE_BREACH" if breach_prob >= 0.55 else "BENIGN"
                confidence = max(breach_prob, 1.0 - breach_prob)
                abstain = 0.42 <= breach_prob < 0.58
                decision_reason = "ABSTAIN_AMBIGUOUS_SET_SIZE_2" if abstain else "ACCEPT_SINGLETON_SET"
                pred_set = ["ACTIVE_BREACH", "BENIGN"] if abstain else [raw_label]
                is_ood = False
                ood_score = 0.25
                ood_threshold = 1.3376

            # Mandatory abstention & OOD routing: never silently dismiss
            if is_ood or abstain:
                verdict = "MANUAL_REVIEW"
            elif raw_label == "ACTIVE_BREACH":
                verdict = "ACTIVE_BREACH"
            else:
                verdict = "BENIGN"

            badge = (
                f"[OOD DRIFT: {decision_reason}] "
                if is_ood
                else (f"[CONFORMAL ABSTAIN: {decision_reason}] " if abstain else "")
            )
            summary = (
                f"{badge}{cand['cve_id']} on {cand['vendor']} {cand['product']} {cand['version']} "
                f"(port={port or 'local'}) -> {verdict} (P(breach)={breach_prob:.1%}, conf={confidence:.1%})."
            )
            items.append(
                CVETriageItem(
                    host=cand["host"],
                    cve_id=cand["cve_id"],
                    vendor=cand["vendor"],
                    product=cand["product"],
                    version=cand["version"],
                    port=port,
                    label=raw_label,
                    verdict=verdict,
                    confidence=confidence,
                    active_breach_prob=breach_prob,
                    abstain=abstain,
                    decision_reason=decision_reason,
                    prediction_set=pred_set,
                    is_ood=is_ood,
                    ood_score=ood_score,
                    ood_threshold=ood_threshold,
                    forensic_summary=summary,
                )
            )

        items.sort(key=lambda x: (x.verdict == "ACTIVE_BREACH", x.is_ood, x.abstain, x.active_breach_prob), reverse=True)

        return CVETriageQueue(
            generated_at=now,
            model_version=f"{self.MODEL_VERSION}:{self.cve_model_name}",
            model_sha256=cve_sha,
            execution_provider=provider_used,
            total_candidates=len(items),
            active_breach_count=sum(1 for i in items if i.verdict == "ACTIVE_BREACH"),
            manual_review_count=sum(1 for i in items if i.verdict == "MANUAL_REVIEW"),
            benign_count=sum(1 for i in items if i.verdict == "BENIGN"),
            abstentions_count=sum(1 for i in items if i.abstain),
            ood_flags_count=sum(1 for i in items if i.is_ood),
            items=items,
        )
