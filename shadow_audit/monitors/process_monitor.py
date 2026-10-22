"""Cross-platform process monitor for ShadowAudit.

Scans running processes and flags any whose command line / exe name matches an
unapproved AI tool from the policy. `sample_lines` is an optional injection
point so tests can exercise the matcher without a live process table.
"""
from __future__ import annotations

import os
import subprocess
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

DEFAULT_STOPLIST = [
    "cursor", "chatgpt", "claude", "anthropic", "gemini", "perplexity",
    "bolt.new", "windsurf", "lovable",
]


class ProcessMonitor:
    """Finds shadow-AI processes on the host."""

    def __init__(self, stoplist: Optional[List[str]] = None, policy: Optional[Any] = None):
        self.stoplist = stoplist or DEFAULT_STOPLIST
        self.policy = policy

    def scan(self, sample_lines: Optional[List[str]] = None) -> List[Dict[str, Any]]:
        """Return a list of finding dicts.

        If sample_lines is provided it is used instead of the real process
        table (useful for tests and offline demo).
        """
        lines = sample_lines if sample_lines is not None else self._process_lines()
        findings: List[Dict[str, Any]] = []
        seen = set()
        for line in lines:
            lowered = line.lower()
            for keyword in self.stoplist:
                if keyword in lowered and keyword not in seen:
                    seen.add(keyword)
                    # Lookup policy metadata if available
                    risk = "medium"
                    note = "Unapproved AI process detected on host."
                    tool_name = keyword
                    if self.policy and hasattr(self.policy, "unapproved_matches"):
                        matches = self.policy.unapproved_matches(line)
                        if matches:
                            m = matches[0]
                            tool_name = m.get("name", keyword)
                            risk = m.get("risk", "medium")
                            note = m.get("note", note)

                    findings.append({
                        "category": "process",
                        "tool": tool_name,
                        "risk": risk,
                        "rule_id": "PROCESS-SHADOW-AI",
                        "evidence": line,
                        "note": note,
                        "detected_at": datetime.now(timezone.utc).isoformat(),
                    })
        return findings

    @staticmethod
    def _process_lines() -> List[str]:
        """Best-effort cross-platform snapshot of running command lines."""
        try:
            import psutil
        except ImportError:
            return _native_process_lines()

        lines: List[str] = []
        for proc in psutil.process_iter(["name", "cmdline"]):
            try:
                name = proc.info.get("name") or ""
                cmdline = proc.info.get("cmdline") or []
                lines.append(f"{name} {' '.join(cmdline)}".strip())
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return lines


def _native_process_lines() -> List[str]:
    """Crude fallback that works without psutil (POSIX/Windows)."""
    lines: List[str] = []
    try:
        if os.name == "posix":
            out = subprocess.run(
                ["ps", "axo", "comm="], capture_output=True, text=True,
                timeout=10, check=False,
            )
            lines = [l.strip() for l in out.stdout.splitlines() if l.strip()]
        else:
            out = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True,
                timeout=10, check=False,
            )
            lines = [line.split(",")[0].strip('"') for line in out.stdout.splitlines()]
    except (OSError, subprocess.SubprocessError):
        lines = []
    return lines
