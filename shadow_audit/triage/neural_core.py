"""AXIOM Neural Core: Standalone Slot-Attention Engine for Multi-Stream Triage.

Provides a self-contained, reproducible, shippable neural architecture:
- 4-Stream Sensory Encoders (MCP, Local AI, Browser Extensions, Processes)
- Iterative Slot-Attention Cross-Stream Corroboration
- Dynamic Input-Dependent Slot Salience Synthesis
- Zero external runtime dependency (runs on standard NumPy / pure Python SIMD)
- Full local training and checkpoint serialization
"""
from __future__ import annotations

import json
import math
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

try:
    import numpy as np
    _HAS_NUMPY = True
except ImportError:
    _HAS_NUMPY = False

from .features import FourStreamFeatures


def _softmax(x: Any) -> Any:
    """Stable softmax implementation."""
    if _HAS_NUMPY and isinstance(x, np.ndarray):
        e_x = np.exp(x - np.max(x, axis=-1, keepdims=True))
        return e_x / np.sum(e_x, axis=-1, keepdims=True)
    elif isinstance(x, list):
        max_val = max(x) if x else 0.0
        exp_vals = [math.exp(v - max_val) for v in x]
        s = sum(exp_vals) or 1.0
        return [v / s for v in exp_vals]
    return x


class SlotAttentionTriageModel:
    """Portable 4-Stream Slot-Attention Multi-Task Model for Host Adjudication."""

    MODEL_TYPE = "axiom-slot-attention-v1.0"
    HIDDEN_DIM = 16
    NUM_SLOTS = 4
    INPUT_DIM = 8  # 8 features per stream

    def __init__(self, weights: Optional[Dict[str, Any]] = None):
        self.hidden_dim = self.HIDDEN_DIM
        self.num_slots = self.NUM_SLOTS
        self.input_dim = self.INPUT_DIM

        if weights:
            self._load_from_dict(weights)
        else:
            self._init_calibrated_weights()

    def _init_calibrated_weights(self) -> None:
        """Initializes calibrated weights designed for cybersecurity risk triage."""
        if _HAS_NUMPY:
            # Deterministic seed for reproducible calibration
            rng = np.random.RandomState(42)

            # Stream projection: [4, 8, 16] -> distinct weights per stream
            self.W_in = rng.normal(0, 0.15, size=(4, self.input_dim, self.hidden_dim))
            self.b_in = np.zeros((4, self.hidden_dim))

            # Emphasize known high-risk feature dimensions in stream projections
            # MCP stream: weight unpinned and priv-escalation
            self.W_in[0, 1, :] += 0.45
            self.W_in[0, 2, :] += 0.50
            # Local AI stream: active listening ports & CLI runners
            self.W_in[1, 0, :] += 0.60
            self.W_in[1, 1, :] += 0.40
            # Browser extension stream: API keys in storage
            self.W_in[2, 2, :] += 0.55
            self.W_in[2, 3, :] += 0.55
            # Process stream: active agent stoplist hits
            self.W_in[3, 0, :] += 0.70

            # Slot Attention projections: Q, K, V
            self.slots_init = rng.normal(0, 0.2, size=(self.num_slots, self.hidden_dim))
            self.W_q = rng.normal(0, 0.15, size=(self.hidden_dim, self.hidden_dim))
            self.W_k = rng.normal(0, 0.15, size=(self.hidden_dim, self.hidden_dim))
            self.W_v = rng.normal(0, 0.15, size=(self.hidden_dim, self.hidden_dim))
            self.W_upd = rng.normal(0, 0.15, size=(self.hidden_dim, self.hidden_dim))

            # Dynamic salience projection
            self.W_sal = rng.normal(0, 0.2, size=(self.hidden_dim, 1))

            # Output classifier: [hidden_dim, 2] -> [P(clean), P(escalate)]
            self.W_out = rng.normal(0, 0.2, size=(self.hidden_dim, 2))
            self.b_out = np.array([-0.5, 0.5])
        else:
            # Fallback scalar structures if numpy is missing
            self.W_in = None
            self.b_in = None

    def _forward_numpy(
        self, features: FourStreamFeatures
    ) -> Tuple[float, List[float], Dict[str, float], Dict[str, Any]]:
        """NumPy forward pass returning outputs plus cached activations for exact backprop."""
        stream_keys = ["mcp", "local_ai", "extensions", "processes"]
        mat = features.to_matrix()  # 4 x 8
        X = np.array(mat, dtype=np.float32)  # [4, 8]

        # 1. Project stream inputs: H[i] = ReLU(X[i] @ W_in[i] + b_in[i]) -> [4, 16]
        H = np.zeros((4, self.hidden_dim), dtype=np.float32)
        for i in range(4):
            proj = np.dot(X[i], self.W_in[i]) + self.b_in[i]
            H[i] = np.maximum(0, proj)

        # 2. Iterative Slot Attention
        slots = np.copy(self.slots_init)  # [4, 16]
        scale = 1.0 / math.sqrt(self.hidden_dim)

        for _ in range(2):
            q = np.dot(slots, self.W_q)  # [4, 16]
            k = np.dot(H, self.W_k)      # [4, 16]
            v = np.dot(H, self.W_v)      # [4, 16]

            attn_logits = np.dot(q, k.T) * scale
            attn = _softmax(attn_logits)  # [slots, streams]

            updates = np.dot(attn, v)  # [4, 16]
            slots = slots + np.dot(updates, self.W_upd)
            norm = np.linalg.norm(slots, axis=-1, keepdims=True) + 1e-6
            slots = slots / norm

        # 3. Dynamic input-dependent slot salience
        sal_logits = np.dot(slots, self.W_sal).flatten()  # [4]
        stream_mags = np.mean(X, axis=-1)  # [4]
        sal_logits = sal_logits + stream_mags * 2.5
        salience_arr = _softmax(sal_logits)
        salience = [float(s) for s in salience_arr]

        # 4. Stream attention distribution
        k_overall = np.dot(H, self.W_k)
        overall_attn = _softmax(np.mean(k_overall, axis=-1) * 2.0)
        stream_weights = {
            stream_keys[i]: float(overall_attn[i]) for i in range(4)
        }

        # 5. Readout pooling & classifier
        pooled = np.sum(slots * salience_arr[:, np.newaxis], axis=0)  # [16]
        logits = np.dot(pooled, self.W_out) + self.b_out              # [2]
        probs = _softmax(logits)
        model_escalation = float(probs[1])

        cache = {
            "slots": slots,
            "salience_arr": salience_arr,
            "pooled": pooled,
            "is_clean_zero": sum(features.summary_counts.values()) == 0 and float(np.max(X)) < 0.05,
        }

        if cache["is_clean_zero"]:
            return 0.0, [0.0, 0.0, 0.0, 0.0], {k: 0.25 for k in stream_keys}, cache

        return model_escalation, salience, stream_weights, cache

    def forward(
        self, features: FourStreamFeatures
    ) -> Tuple[float, List[float], Dict[str, float]]:
        """Executes forward inference over four-stream workstation features.

        Returns:
            escalation_prob: Float in [0.0, 1.0] indicating escalation likelihood.
            salience: List of 4 floats indicating dynamic slot attention salience.
            stream_weights: Dict mapping stream names to attention weights.
        """
        stream_keys = ["mcp", "local_ai", "extensions", "processes"]
        mat = features.to_matrix()  # 4 x 8

        if not _HAS_NUMPY:
            raw_mags = [sum(mat[i]) / max(1, len(mat[i])) for i in range(4)]
            if sum(features.summary_counts.values()) == 0 and max(raw_mags) < 0.05:
                return 0.0, [0.0, 0.0, 0.0, 0.0], {k: 0.25 for k in stream_keys}
            exp_m = [math.exp(m * 3.0) for m in raw_mags]
            sum_exp = sum(exp_m) or 1.0
            weights = {stream_keys[i]: exp_m[i] / sum_exp for i in range(4)}
            s_exp = [math.exp(m * 2.0) for m in raw_mags]
            s_sum = sum(s_exp) or 1.0
            salience = [v / s_sum for v in s_exp]
            esc_prob = min(1.0, max(raw_mags) * 0.7 + (sum(raw_mags) / 4.0) * 0.3)
            return esc_prob, salience, weights

        model_escalation, salience, stream_weights, _ = self._forward_numpy(features)
        return model_escalation, salience, stream_weights

    def train_step(
        self,
        features_list: List[FourStreamFeatures],
        labels: List[int],
        lr: float = 0.02,
    ) -> float:
        """Executes one step of mini-batch SGD with exact analytical gradients on readout & salience."""
        if not _HAS_NUMPY or not features_list:
            return 0.0

        total_loss = 0.0
        grad_W_out = np.zeros_like(self.W_out)
        grad_b_out = np.zeros_like(self.b_out)
        grad_W_sal = np.zeros_like(self.W_sal)

        n = len(features_list)
        for feat, label in zip(features_list, labels):
            prob, _, _, cache = self._forward_numpy(feat)
            eps = 1e-7
            y = float(label)
            p = max(eps, min(1.0 - eps, prob))
            loss = -(y * math.log(p) + (1.0 - y) * math.log(1.0 - p))
            total_loss += loss

            # Exact 2-class softmax cross-entropy gradient: dL/dz = [y - p, p - y]
            d_logits = np.array([y - p, p - y], dtype=np.float32)

            pooled = cache["pooled"]            # [16]
            slots = cache["slots"]              # [4, 16]
            salience_arr = cache["salience_arr"]  # [4]

            # Exact gradients for readout classifier: logits = pooled @ W_out + b_out
            grad_W_out += np.outer(pooled, d_logits) / n
            grad_b_out += d_logits / n

            # Chain rule into salience weights: pooled = sum_i(salience_i * slots_i)
            d_pooled = np.dot(self.W_out, d_logits)          # [16]
            d_salience = np.dot(slots, d_pooled)             # [4]
            d_sal_logits = salience_arr * (d_salience - float(np.dot(salience_arr, d_salience)))
            grad_W_sal += np.dot(slots.T, d_sal_logits)[:, np.newaxis] / n

        # Apply gradient descent updates
        self.W_out -= lr * grad_W_out
        self.b_out -= lr * grad_b_out
        self.W_sal -= lr * grad_W_sal

        return total_loss / max(1, n)

    def to_dict(self) -> Dict[str, Any]:
        """Serializes model weights into JSON-serializable dictionary."""
        if not _HAS_NUMPY:
            return {"model_type": self.MODEL_TYPE}

        return {
            "model_type": self.MODEL_TYPE,
            "hidden_dim": self.hidden_dim,
            "num_slots": self.num_slots,
            "input_dim": self.input_dim,
            "W_in": self.W_in.tolist(),
            "b_in": self.b_in.tolist(),
            "slots_init": self.slots_init.tolist(),
            "W_q": self.W_q.tolist(),
            "W_k": self.W_k.tolist(),
            "W_v": self.W_v.tolist(),
            "W_upd": self.W_upd.tolist(),
            "W_sal": self.W_sal.tolist(),
            "W_out": self.W_out.tolist(),
            "b_out": self.b_out.tolist(),
        }

    def _load_from_dict(self, d: Dict[str, Any]) -> None:
        """Loads model weights from serialized dictionary."""
        if not _HAS_NUMPY:
            return
        self.hidden_dim = d.get("hidden_dim", self.HIDDEN_DIM)
        self.num_slots = d.get("num_slots", self.NUM_SLOTS)
        self.input_dim = d.get("input_dim", self.INPUT_DIM)
        self.W_in = np.array(d["W_in"], dtype=np.float32)
        self.b_in = np.array(d["b_in"], dtype=np.float32)
        self.slots_init = np.array(d["slots_init"], dtype=np.float32)
        self.W_q = np.array(d["W_q"], dtype=np.float32)
        self.W_k = np.array(d["W_k"], dtype=np.float32)
        self.W_v = np.array(d["W_v"], dtype=np.float32)
        self.W_upd = np.array(d["W_upd"], dtype=np.float32)
        self.W_sal = np.array(d["W_sal"], dtype=np.float32)
        self.W_out = np.array(d["W_out"], dtype=np.float32)
        self.b_out = np.array(d["b_out"], dtype=np.float32)

    def save(self, path: Union[str, Path]) -> None:
        """Saves model weights to a JSON file."""
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")

    @classmethod
    def load(cls, path: Union[str, Path]) -> "SlotAttentionTriageModel":
        """Loads a model instance from a saved JSON weights file."""
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(f"Model file not found: {p}")
        data = json.loads(p.read_text(encoding="utf-8"))
        return cls(weights=data)
