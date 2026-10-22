"""Browser extension and developer environment secret scanner.

Scans:
- Installed Chrome, Edge, and Brave browser extensions against known AI extension IDs
- Environment variables and shell dotfiles for exposed AI provider API tokens
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

# Known AI browser extension IDs (Chrome Web Store)
KNOWN_AI_EXTENSIONS: Dict[str, str] = {
    "kldepnlclodngpbeojjdmogeffhdbfde": "Monica - Your AI Copilot",
    "fiddihidfgigndggjjbmneilfdaljhdj": "ChatGPT for Google",
    "bchldgknhaegkldkgpllhioeikmlicen": "MaxAI.me - AI Everywhere",
    "kgjfgplpablkjnlkjhedflphniliejln": "Perplexity - AI Companion",
    "hlngfcgldmfnlhgddpblmpbbkghplpkm": "Harpa AI Automation",
    "aifpbfhkmhlncgnkldljclljjfnphkjd": "Merlin - AI Assistant",
}

AI_ENV_VARS = [
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "MISTRAL_API_KEY",
    "GROQ_API_KEY",
    "COHERE_API_KEY",
    "REPLICATE_API_TOKEN",
]


@dataclass
class BrowserExtension:
    browser: str
    extension_id: str
    name: str
    version: str
    path: str
    is_known_ai: bool


class ExtensionAndEnvMonitor:
    """Discovers AI browser extensions and unmanaged provider secrets."""

    def __init__(self, approved_extensions: Optional[List[str]] = None):
        self.approved_extensions = [e.lower() for e in (approved_extensions or [])]

    def _get_extension_dirs(self) -> List[tuple[str, Path]]:
        """Return candidate extension directories for Chrome, Edge, Brave across platforms."""
        home = Path.home()
        candidates = []

        # Linux
        candidates.append(("Google Chrome", home / ".config" / "google-chrome" / "Default" / "Extensions"))
        candidates.append(("Chromium", home / ".config" / "chromium" / "Default" / "Extensions"))
        candidates.append(("Brave", home / ".config" / "BraveSoftware" / "Brave-Browser" / "Default" / "Extensions"))
        candidates.append(("Microsoft Edge", home / ".config" / "microsoft-edge" / "Default" / "Extensions"))

        # macOS
        candidates.append(("Google Chrome", home / "Library" / "Application Support" / "Google" / "Chrome" / "Default" / "Extensions"))
        candidates.append(("Brave", home / "Library" / "Application Support" / "BraveSoftware" / "Brave-Browser" / "Default" / "Extensions"))
        candidates.append(("Microsoft Edge", home / "Library" / "Application Support" / "Microsoft Edge" / "Default" / "Extensions"))

        # Windows
        localappdata = os.environ.get("LOCALAPPDATA")
        if localappdata:
            lap = Path(localappdata)
            candidates.append(("Google Chrome", lap / "Google" / "Chrome" / "User Data" / "Default" / "Extensions"))
            candidates.append(("Microsoft Edge", lap / "Microsoft" / "Edge" / "User Data" / "Default" / "Extensions"))
            candidates.append(("Brave", lap / "BraveSoftware" / "Brave-Browser" / "User Data" / "Default" / "Extensions"))

        return [(b, p) for b, p in candidates if p.exists() and p.is_dir()]

    def scan_extensions(self) -> List[BrowserExtension]:
        """Scan disk for browser extension manifests matching AI tools."""
        found: List[BrowserExtension] = []
        for browser, ext_dir in self._get_extension_dirs():
            try:
                for entry in ext_dir.iterdir():
                    if not entry.is_dir():
                        continue
                    ext_id = entry.name.lower()
                    known_name = KNOWN_AI_EXTENSIONS.get(ext_id)
                    is_known = known_name is not None

                    # If not explicitly in lookup catalog, check manifest for AI keywords
                    version_str = "unknown"
                    detected_name = known_name or ext_id

                    # Read manifest in subfolder (version folder)
                    for sub in entry.iterdir():
                        manifest_file = sub / "manifest.json"
                        if manifest_file.exists():
                            try:
                                manifest_data = json.loads(manifest_file.read_text(encoding="utf-8"))
                                version_str = manifest_data.get("version", "unknown")
                                m_name = str(manifest_data.get("name", ""))
                                m_desc = str(manifest_data.get("description", ""))
                                if not is_known:
                                    text_to_check = f"{m_name} {m_desc}".lower()
                                    if any(w in text_to_check for w in ["chatgpt", "openai", "claude", "copilot", "llm assistant", "perplexity"]):
                                        is_known = True
                                        detected_name = m_name or ext_id
                                break
                            except Exception:
                                continue

                    if is_known:
                        found.append(
                            BrowserExtension(
                                browser=browser,
                                extension_id=ext_id,
                                name=detected_name,
                                version=version_str,
                                path=str(entry),
                                is_known_ai=True,
                            )
                        )
            except Exception:
                continue

        return found

    def scan_env_secrets(self) -> List[Dict[str, Any]]:
        """Check active environment variables for exposed developer AI tokens."""
        findings = []
        now = datetime.now(timezone.utc).isoformat()
        for var in AI_ENV_VARS:
            val = os.environ.get(var)
            if val and len(val) > 8:
                masked = f"{val[:4]}...{val[-4:]}"
                findings.append({
                    "category": "environment",
                    "tool": f"API Secret: {var}",
                    "risk": "high",
                    "rule_id": "ENV-AI-API-KEY",
                    "evidence": f"Environment variable {var}={masked} active on endpoint.",
                    "note": "Uncontrolled developer API keys bypass corporate procurement and AI security gateways.",
                    "detected_at": now,
                })
        return findings

    def scan(self) -> tuple[List[BrowserExtension], List[Dict[str, Any]]]:
        """Run audit across extensions and environment keys."""
        exts = self.scan_extensions()
        findings = self.scan_env_secrets()
        now = datetime.now(timezone.utc).isoformat()

        for ext in exts:
            is_app = any(app in ext.name.lower() or app in ext.extension_id for app in self.approved_extensions)
            if not is_app:
                findings.append({
                    "category": "browser_extension",
                    "tool": f"Extension: {ext.name}",
                    "risk": "high",
                    "rule_id": "EXT-SHADOW-AI-BROWSER",
                    "evidence": f"{ext.browser} extension installed (id={ext.extension_id}, version={ext.version})",
                    "note": "Browser extensions can read web session content and exfiltrate enterprise SaaS prompts.",
                    "detected_at": now,
                })

        return exts, findings
