"""Local AI model runtimes and CLI agent scanner.

Detects:
- Listening ports for local inference (Ollama 11434, LM Studio 1234, LocalAI 8080, vLLM 8000)
- Installed or active CLI AI agents (Aider, Claude Code, Goose, OpenClaw, Codex, Cline)
- Local weights / model cache indicators in user directory
"""
from __future__ import annotations

import json
import shutil
import socket
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .user_homes import discover_user_homes

# Known default ports used by local LLM servers:
# (port, label, endpoint, requires_http_fingerprint)
# Generic ports (8080, 8000) require a lightweight local HTTP AI fingerprint check
# so non-AI services (ShadowAudit appliance, Tomcat, Jenkins, Vite) never false-positive.
KNOWN_LOCAL_LLM_PORTS = [
    (11434, "Ollama Server", "http://127.0.0.1:11434", False),
    (1234, "LM Studio Local Server", "http://127.0.0.1:1234", False),
    (8080, "LocalAI / llama.cpp Server", "http://127.0.0.1:8080", True),
    (8000, "vLLM / Text-Gen Endpoint", "http://127.0.0.1:8000", True),
]

# AI inference signature tokens checked only on localhost HTTP responses for generic ports
_AI_HTTP_PATHS = ("/v1/models", "/api/tags", "/props")
_AI_RESPONSE_MARKERS = (
    '"object":"list"',
    '"object": "list"',
    '"models"',
    "llama.cpp",
    "localai",
    "ollama",
    "vllm",
    "lm studio",
    "text-generation",
)

# Known AI coding and autonomous agents on developer workstations
KNOWN_AGENT_BINARIES = [
    ("claude", "Claude Code CLI Agent"),
    ("aider", "Aider AI Pair Programmer"),
    ("goose", "Block Goose AI Agent"),
    ("openclaw", "OpenClaw / Claw Autonomous Agent"),
    ("codex", "Codex CLI Tool"),
    ("ollama", "Ollama CLI / Daemon"),
]


@dataclass
class LocalAIService:
    service_type: str  # "port" | "cli" | "cache"
    name: str
    details: str
    risk: str
    is_approved: bool = False


class LocalAIMonitor:
    """Discovers locally hosted models and CLI AI agents."""

    def __init__(self, approved_tools: Optional[List[str]] = None):
        self.approved_tools = [t.lower() for t in (approved_tools or [])]

    @staticmethod
    def _check_port(port: int, host: str = "127.0.0.1", timeout: float = 0.2) -> bool:
        """Check if a local TCP port is currently open and listening."""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                return s.connect_ex((host, port)) == 0
        except Exception:
            return False

    @staticmethod
    def _verify_ai_http_endpoint(port: int, host: str = "127.0.0.1", timeout: float = 0.25) -> bool:
        """Verify a generic localhost port (e.g. 8080/8000) is actually serving an AI inference API.

        Strict Zero-Egress: connects ONLY to loopback (127.0.0.1) with read-only GET requests.
        """
        for path in _AI_HTTP_PATHS:
            url = f"http://{host}:{port}{path}"
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "ShadowAudit-LocalProbe/2.0"}, method="GET")
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    server_hdr = (resp.headers.get("Server") or "").lower()
                    if "shadowaudit" in server_hdr:
                        return False
                    body = resp.read(2048).decode("utf-8", errors="ignore").lower()
                    if any(marker in body or marker in server_hdr for marker in _AI_RESPONSE_MARKERS):
                        return True
                    # Check JSON schema for OpenAI-compatible /v1/models response
                    try:
                        parsed = json.loads(body)
                        if isinstance(parsed, dict) and (
                            parsed.get("object") == "list" or "models" in parsed or "default_generation_settings" in parsed
                        ):
                            return True
                    except Exception:
                        pass
            except urllib.error.HTTPError as e:
                server_hdr = (e.headers.get("Server") or "").lower() if e.headers else ""
                if "shadowaudit" in server_hdr:
                    return False
                if any(marker in server_hdr for marker in ("llama.cpp", "ollama", "vllm", "localai")):
                    return True
            except Exception:
                continue
        return False

    def scan_ports(self) -> List[LocalAIService]:
        """Scan localhost for known inference ports, fingerprinting generic ports to avoid false positives."""
        found: List[LocalAIService] = []
        for port, label, endpoint, requires_fingerprint in KNOWN_LOCAL_LLM_PORTS:
            if not self._check_port(port):
                continue
            if requires_fingerprint and not self._verify_ai_http_endpoint(port):
                continue
            is_app = any(app in label.lower() for app in self.approved_tools)
            found.append(
                LocalAIService(
                    service_type="port",
                    name=label,
                    details=f"Active listening port {port} on {endpoint}",
                    risk="medium" if is_app else "high",
                    is_approved=is_app,
                )
            )
        return found

    def scan_binaries(self) -> List[LocalAIService]:
        """Check PATH for active agent CLIs."""
        found: List[LocalAIService] = []
        for binary_name, label in KNOWN_AGENT_BINARIES:
            resolved = shutil.which(binary_name)
            if resolved:
                is_app = any(app in binary_name.lower() or app in label.lower() for app in self.approved_tools)
                found.append(
                    LocalAIService(
                        service_type="cli",
                        name=label,
                        details=f"Binary installed at: {resolved}",
                        risk="low" if is_app else "medium",
                        is_approved=is_app,
                    )
                )
        return found

    def scan_caches(self) -> List[LocalAIService]:
        """Detect local model weights storage directories across active user homes."""
        found: List[LocalAIService] = []
        seen: set[Path] = set()
        for home in discover_user_homes():
            candidates = [
                (home / ".ollama" / "models", "Ollama Local Weights Directory"),
                (home / ".cache" / "lm-studio" / "models", "LM Studio Model Cache"),
                (home / ".cache" / "huggingface" / "hub", "Hugging Face Model Hub Cache"),
            ]
            for path, label in candidates:
                try:
                    if path.exists() and path.is_dir():
                        resolved = path.resolve()
                        if resolved in seen:
                            continue
                        seen.add(resolved)
                        is_app = any(app in label.lower() for app in self.approved_tools)
                        found.append(
                            LocalAIService(
                                service_type="cache",
                                name=label,
                                details=f"Model repository detected at: {path}",
                                risk="low" if is_app else "medium",
                                is_approved=is_app,
                            )
                        )
                except OSError:
                    continue
        return found

    def scan(self) -> tuple[List[LocalAIService], List[Dict[str, Any]]]:
        """Run complete local AI audit and return (services, findings)."""
        services = self.scan_ports() + self.scan_binaries() + self.scan_caches()
        findings: List[Dict[str, Any]] = []
        now = datetime.now(timezone.utc).isoformat()

        for s in services:
            if not s.is_approved:
                findings.append({
                    "category": "local_ai",
                    "tool": s.name,
                    "risk": s.risk,
                    "rule_id": f"LOCAL-AI-{s.service_type.upper()}",
                    "evidence": s.details,
                    "note": f"Unsanctioned local AI {s.service_type} discovered on endpoint.",
                    "detected_at": now,
                })

        return services, findings
