"""Cross-platform process monitor for ShadowAudit.

Scans running processes and flags any whose command line / exe name matches an
unapproved AI tool from the policy. `sample_lines` is an optional injection
point so tests can exercise the matcher without a live process table.
"""
from __future__ import annotations

import os
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

DEFAULT_STOPLIST = [
    "cursor", "chatgpt", "claude", "anthropic", "gemini", "perplexity",
    "bolt.new", "windsurf", "lovable",
]

# Self-process signatures so ShadowAudit never flags its own scanner/server
_SELF_PROCESS_MARKERS = ("shadow-audit", "shadow_audit")


def _matches_process_keyword(line: str, keyword: str) -> bool:
    """Match keyword against process name or tokenized arguments without false-positiving on unrelated paths."""
    lowered = line.lower()
    kw = keyword.lower().strip()
    if not kw or kw not in lowered:
        return False
    # Exclude ShadowAudit's own binary/module execution
    if any(marker in lowered for marker in _SELF_PROCESS_MARKERS):
        return False
    # Domain-like keywords (e.g. 'bolt.new') match anywhere with non-alnum boundaries
    if "." in kw:
        return re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", lowered) is not None
    # Check executable basename and word-bounded tokens in command line
    tokens = lowered.split()
    for idx, tok in enumerate(tokens):
        clean_tok = tok.strip("\"'")
        base = Path(clean_tok).name
        if idx == 0 and (kw == base or kw in base):
            return True
        # Match standalone word or app bundle / executable name, avoiding coincidental parent directory names
        if re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", base):
            return True
        if idx > 0 and "/" not in clean_tok and "\\" not in clean_tok:
            if re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", clean_tok):
                return True
    return False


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
            for keyword in self.stoplist:
                if keyword not in seen and _matches_process_keyword(line, keyword):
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
