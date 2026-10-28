"""Four-Stream Feature Harvester for AXIOM Enterprise Triage.

Extracts normalized 32-dimensional feature tensors and discrete token streams
from ShadowAudit workstation findings across the four primary observation surfaces:
1. Stream 0: MCP Servers (permissions, unpinned packages, plaintext tokens)
2. Stream 1: Local AI (listening inference ports, CLI agents, model weight caches)
3. Stream 2: Extensions & Secrets (browser AI extensions, unmanaged API tokens)
4. Stream 3: Processes (running stoplist agents, high-severity background daemons)
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


def calculate_shannon_entropy(data: str | bytes) -> float:
    """Calculates Shannon entropy in bits per character/byte.
    
    Used to detect high-entropy API secrets, tokens, and packed configurations.
    """
    if not data:
        return 0.0
    if isinstance(data, str):
        data = data.encode("utf-8", errors="ignore")
    length = len(data)
    if length == 0:
        return 0.0

    freqs: Dict[int, int] = {}
    for b in data:
        freqs[b] = freqs.get(b, 0) + 1

    entropy = 0.0
    for count in freqs.values():
        p = count / length
        entropy -= p * math.log2(p)
    return float(entropy)


@dataclass
class FourStreamFeatures:
    """Normalized multi-stream features for one audited workstation."""

    host: str
    mcp_vector: List[float]       # 8 floats [0.0, 1.0]
    local_ai_vector: List[float]  # 8 floats [0.0, 1.0]
    ext_vector: List[float]       # 8 floats [0.0, 1.0]
    proc_vector: List[float]      # 8 floats [0.0, 1.0]
    stream_texts: Dict[str, List[str]] = field(default_factory=dict)
    summary_counts: Dict[str, int] = field(default_factory=dict)

    def to_matrix(self) -> List[List[float]]:
        """Returns 4 x 8 matrix suitable for multi-stream tensor construction."""
        return [
            list(self.mcp_vector),
            list(self.local_ai_vector),
            list(self.ext_vector),
            list(self.proc_vector),
        ]

    def to_flat_vector(self) -> List[float]:
        """Returns flattened 32-dimensional feature vector."""
        return (
            list(self.mcp_vector)
            + list(self.local_ai_vector)
            + list(self.ext_vector)
            + list(self.proc_vector)
        )

    def to_token_ids(
        self, vocab_size: int = 1000, max_seq_len: int = 64
    ) -> List[List[int]]:
        """Converts raw text streams into discrete token sequences for CTM SensoryEncoders.
        
        Uses deterministic hashing over token words when external BPE tokenizer is not active.
        """
        out_streams: List[List[int]] = []
        keys = ["mcp", "local_ai", "extensions", "processes"]

        for key in keys:
            texts = self.stream_texts.get(key, [])
            combined_text = " ".join(texts).strip()
            if not combined_text:
                # Pad with BOS/EOS or zero token
                tokens = [1, 2]
            else:
                words = combined_text.split()
                # Deterministic hash tokenization into vocab range [3, vocab_size - 1]
                tokens = [1]  # BOS
                for w in words[: max_seq_len - 2]:
                    h = abs(hash(w)) % (vocab_size - 4) + 3
                    tokens.append(h)
                tokens.append(2)  # EOS

            # Pad or truncate to max_seq_len
            if len(tokens) < max_seq_len:
                tokens = tokens + [0] * (max_seq_len - len(tokens))
            else:
                tokens = tokens[:max_seq_len]
            out_streams.append(tokens)

        return out_streams

    def to_dict(self) -> Dict[str, Any]:
        return {
            "host": self.host,
            "mcp_vector": [round(x, 4) for x in self.mcp_vector],
            "local_ai_vector": [round(x, 4) for x in self.local_ai_vector],
            "ext_vector": [round(x, 4) for x in self.ext_vector],
            "proc_vector": [round(x, 4) for x in self.proc_vector],
            "flat_vector": [round(x, 4) for x in self.to_flat_vector()],
            "summary_counts": self.summary_counts,
        }


def _clamp(val: float, low: float = 0.0, high: float = 1.0) -> float:
    return max(low, min(high, val))


def extract_four_stream_features(audit_data: Dict[str, Any]) -> FourStreamFeatures:
    """Extracts 4-stream features from an audit result payload.
    
    Accepts standard audit_results.json dictionaries or consolidated audit records.
    """
    host = str(audit_data.get("host") or audit_data.get("company") or "unknown-host")
    findings = audit_data.get("findings") or []

    # Stream text collectors for CTM SensoryEncoders
    stream_texts: Dict[str, List[str]] = {
        "mcp": [],
        "local_ai": [],
        "extensions": [],
        "processes": [],
    }

    # --- 1. Stream 0: MCP Server Signals ---
    unpinned_count = 0
    high_priv_count = 0
    plaintext_secret_count = 0
    unapproved_server_count = 0
    custom_server_count = 0
    total_mcp_servers = 0
    max_mcp_entropy = 0.0

    # Inspect findings tagged with category 'mcp' or 'mcp_server'
    for f in findings:
        cat = str(f.get("category", "")).lower()
        rule = str(f.get("rule_id", "")).upper()
        tool = str(f.get("tool", ""))
        evidence = str(f.get("evidence", ""))

        if cat in ("mcp", "mcp_server") or rule.startswith("MCP-"):
            stream_texts["mcp"].append(f"{rule} {tool} {evidence}".strip())
            total_mcp_servers += 1
            if "UNPINNED" in rule:
                unpinned_count += 1
            if "HIGH-PRIVILEGE" in rule or "ROOT" in rule or "ADMIN" in evidence.upper():
                high_priv_count += 1
            if "SECRET" in rule or "TOKEN" in rule or "KEY" in rule:
                plaintext_secret_count += 1
                ent = calculate_shannon_entropy(evidence)
                if ent > max_mcp_entropy:
                    max_mcp_entropy = ent
            if "UNAPPROVED" in rule:
                unapproved_server_count += 1
            if "CUSTOM" in rule or "BASH" in tool.lower() or "NPX" in evidence.lower():
                custom_server_count += 1

    root_tool_ratio = (
        (high_priv_count / total_mcp_servers) if total_mcp_servers > 0 else 0.0
    )
    # Shannon entropy normalized: typical high-entropy secrets are ~4.5 - 5.5 bits/char
    normalized_entropy = _clamp(max_mcp_entropy / 5.5)

    mcp_vector = [
        _clamp(unpinned_count / 4.0),
        _clamp(high_priv_count / 3.0),
        _clamp(plaintext_secret_count / 4.0),
        _clamp(unapproved_server_count / 4.0),
        _clamp(root_tool_ratio),
        _clamp(custom_server_count / 4.0),
        _clamp(total_mcp_servers / 8.0),
        normalized_entropy,
    ]

    # --- 2. Stream 1: Local AI Signals ---
    active_ports_count = 0
    ollama_active = 0.0
    vllm_active = 0.0
    custom_ports = 0
    cli_agent_count = 0
    cache_count = 0
    unapproved_local_ai = 0

    for f in findings:
        cat = str(f.get("category", "")).lower()
        rule = str(f.get("rule_id", "")).upper()
        tool = str(f.get("tool", "")).lower()
        evidence = str(f.get("evidence", "")).lower()

        if cat == "local_ai" or rule.startswith("LOCAL-AI-"):
            stream_texts["local_ai"].append(f"{rule} {tool} {evidence}".strip())
            if "PORT" in rule:
                active_ports_count += 1
                if "11434" in evidence or "ollama" in tool:
                    ollama_active = 1.0
                elif "8000" in evidence or "8080" in evidence or "vllm" in tool:
                    vllm_active = 1.0
                else:
                    custom_ports += 1
            if "CLI" in rule:
                cli_agent_count += 1
            if "CACHE" in rule or "WEIGHTS" in evidence or "HUB" in evidence:
                cache_count += 1
            unapproved_local_ai += 1

    local_ai_vector = [
        _clamp(active_ports_count / 3.0),
        ollama_active,
        vllm_active,
        _clamp(custom_ports / 2.0),
        _clamp(cli_agent_count / 4.0),
        _clamp(cache_count / 3.0),
        _clamp(cache_count / 3.0),  # weight directories
        _clamp(unapproved_local_ai / 5.0),
    ]

    # --- 3. Stream 2: Extensions & Secrets Signals ---
    shadow_ext_count = 0
    high_risk_ext = 0
    key_openai = 0.0
    key_anthropic = 0.0
    key_gemini = 0.0
    total_ext = 0
    profiles_audited = 1  # baseline default profile
    permission_score = 0.0

    for f in findings:
        cat = str(f.get("category", "")).lower()
        rule = str(f.get("rule_id", "")).upper()
        tool = str(f.get("tool", "")).lower()
        evidence = str(f.get("evidence", "")).lower()

        if (
            cat in ("extension", "browser_extension", "api_key", "secret", "env_var")
            or rule.startswith("EXT-")
            or rule.startswith("ENV-")
        ):
            stream_texts["extensions"].append(f"{rule} {tool} {evidence}".strip())
            total_ext += 1
            if "EXT-" in rule or cat in ("extension", "browser_extension"):
                shadow_ext_count += 1
                if f.get("risk") in ("high", "critical"):
                    high_risk_ext += 1
                    permission_score += 0.4
            if "OPENAI" in rule or "sk-" in evidence or "openai" in tool:
                key_openai = 1.0
                permission_score += 0.5
            if "ANTHROPIC" in rule or "sk-ant" in evidence or "anthropic" in tool:
                key_anthropic = 1.0
                permission_score += 0.5
            if "GEMINI" in rule or "gemini" in tool:
                key_gemini = 1.0
                permission_score += 0.4

    ext_vector = [
        _clamp(shadow_ext_count / 4.0),
        _clamp(high_risk_ext / 2.0),
        key_openai,
        key_anthropic,
        key_gemini,
        _clamp(total_ext / 6.0),
        _clamp(profiles_audited / 3.0),
        _clamp(permission_score),
    ]

    # --- 4. Stream 3: Processes & Daemons Signals ---
    stoplist_count = 0
    high_sev_proc = 0
    daemon_count = 0
    background_agent = 0.0
    policy_exception = 0.0

    for f in findings:
        cat = str(f.get("category", "")).lower()
        rule = str(f.get("rule_id", "")).upper()
        tool = str(f.get("tool", "")).lower()
        evidence = str(f.get("evidence", "")).lower()

        if cat in ("process", "daemon", "agent", "runtime") or rule.startswith("PROC-"):
            stream_texts["processes"].append(f"{rule} {tool} {evidence}".strip())
            stoplist_count += 1
            if f.get("risk") in ("high", "critical"):
                high_sev_proc += 1
            if "daemon" in evidence or "systemd" in evidence or "service" in evidence:
                daemon_count += 1
            if any(agent in tool for agent in ["aider", "claw", "cline", "claude", "goose"]):
                background_agent = 1.0
            if "EXCEPTION" in rule or "VIOLATION" in rule:
                policy_exception = 1.0

    proc_vector = [
        _clamp(stoplist_count / 4.0),
        _clamp(high_sev_proc / 2.0),
        _clamp(daemon_count / 3.0),
        _clamp(high_sev_proc / 3.0),  # duration / severity score
        background_agent,
        _clamp(high_sev_proc * 0.25),  # estimated memory pressure
        _clamp((stoplist_count + daemon_count) / 6.0),  # network / socket activity
        policy_exception,
    ]

    summary_counts = {
        "mcp_findings": total_mcp_servers,
        "local_ai_findings": unapproved_local_ai,
        "extension_findings": total_ext,
        "process_findings": stoplist_count,
        "total_findings": len(findings),
    }

    return FourStreamFeatures(
        host=host,
        mcp_vector=mcp_vector,
        local_ai_vector=local_ai_vector,
        ext_vector=ext_vector,
        proc_vector=proc_vector,
        stream_texts=stream_texts,
        summary_counts=summary_counts,
    )
