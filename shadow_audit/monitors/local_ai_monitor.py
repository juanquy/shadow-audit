"""Local AI model runtimes and CLI agent scanner.

Detects:
- Listening ports for local inference (Ollama 11434, LM Studio 1234, LocalAI 8080, vLLM 8000)
- Installed or active CLI AI agents (Aider, Claude Code, Goose, OpenClaw, Codex, Cline)
- Local weights / model cache indicators in user directory
"""
from __future__ import annotations

import os
import shutil
import socket
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

# Known default ports used by local LLM servers
KNOWN_LOCAL_LLM_PORTS = [
    (11434, "Ollama Server", "http://127.0.0.1:11434"),
    (1234, "LM Studio Local Server", "http://127.0.0.1:1234"),
    (8080, "LocalAI / llama.cpp Server", "http://127.0.0.1:8080"),
    (8000, "vLLM / Text-Gen Endpoint", "http://127.0.0.1:8000"),
]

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

    def scan_ports(self) -> List[LocalAIService]:
        """Scan localhost for known inference ports."""
        found: List[LocalAIService] = []
        for port, label, endpoint in KNOWN_LOCAL_LLM_PORTS:
            if self._check_port(port):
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
        """Detect local model weights storage directories."""
        home = Path.home()
        candidates = [
            (home / ".ollama" / "models", "Ollama Local Weights Directory"),
            (home / ".cache" / "lm-studio" / "models", "LM Studio Model Cache"),
            (home / ".cache" / "huggingface" / "hub", "Hugging Face Model Hub Cache"),
        ]
        found: List[LocalAIService] = []
        for path, label in candidates:
            if path.exists() and path.is_dir():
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
