"""Browser extension and developer environment secret scanner.

Scans:
- Installed Chrome, Edge, Chromium, and Brave browser extensions against known AI extension IDs
- Active environment variables for exposed AI provider API tokens
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .user_homes import discover_user_homes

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
        """Return candidate Chromium-family extension directories across ALL user homes & browser profiles."""
        browser_roots: List[tuple[str, Path]] = []
        for home in discover_user_homes():
            # Linux
            browser_roots.append(("Google Chrome", home / ".config" / "google-chrome"))
            browser_roots.append(("Chromium", home / ".config" / "chromium"))
            browser_roots.append(("Brave", home / ".config" / "BraveSoftware" / "Brave-Browser"))
            browser_roots.append(("Microsoft Edge", home / ".config" / "microsoft-edge"))
            # macOS
            browser_roots.append(("Google Chrome", home / "Library" / "Application Support" / "Google" / "Chrome"))
            browser_roots.append(("Brave", home / "Library" / "Application Support" / "BraveSoftware" / "Brave-Browser"))
            browser_roots.append(("Microsoft Edge", home / "Library" / "Application Support" / "Microsoft Edge"))
            # Windows per-user LocalAppData (supports SYSTEM elevated scans across C:\Users\*)
            win_lap = home / "AppData" / "Local"
            browser_roots.append(("Google Chrome", win_lap / "Google" / "Chrome" / "User Data"))
            browser_roots.append(("Microsoft Edge", win_lap / "Microsoft" / "Edge" / "User Data"))
            browser_roots.append(("Brave", win_lap / "BraveSoftware" / "Brave-Browser" / "User Data"))

        # Current process LOCALAPPDATA fallback (custom Windows profile paths)
        localappdata = os.environ.get("LOCALAPPDATA")
        if localappdata:
            lap = Path(localappdata)
            browser_roots.append(("Google Chrome", lap / "Google" / "Chrome" / "User Data"))
            browser_roots.append(("Microsoft Edge", lap / "Microsoft" / "Edge" / "User Data"))
            browser_roots.append(("Brave", lap / "BraveSoftware" / "Brave-Browser" / "User Data"))

        results: List[tuple[str, Path]] = []
        seen: set[Path] = set()
        for browser, root in browser_roots:
            if not (root.exists() and root.is_dir()):
                continue
            try:
                for profile_dir in sorted(root.iterdir()):
                    if not profile_dir.is_dir():
                        continue
                    if profile_dir.name == "Default" or profile_dir.name.startswith("Profile "):
                        ext_dir = profile_dir / "Extensions"
                        if ext_dir.exists() and ext_dir.is_dir():
                            resolved = ext_dir.resolve()
                            if resolved not in seen:
                                seen.add(resolved)
                                label = f"{browser} ({profile_dir.name})" if profile_dir.name != "Default" else browser
                                results.append((label, ext_dir))
            except OSError:
                continue

        return results

    def _get_firefox_extension_files(self) -> List[Path]:
        """Return Firefox extensions.json files across all user homes & profiles (Linux, macOS, Windows)."""
        roots: List[Path] = []
        for home in discover_user_homes():
            roots.append(home / ".mozilla" / "firefox")
            roots.append(home / "Library" / "Application Support" / "Firefox" / "Profiles")
            roots.append(home / "AppData" / "Roaming" / "Mozilla" / "Firefox" / "Profiles")
        appdata = os.environ.get("APPDATA")
        if appdata:
            roots.append(Path(appdata) / "Mozilla" / "Firefox" / "Profiles")

        files: List[Path] = []
        seen: set[Path] = set()
        for root in roots:
            if not (root.exists() and root.is_dir()):
                continue
            try:
                for prof in sorted(root.iterdir()):
                    ext_json = prof / "extensions.json"
                    if ext_json.exists() and ext_json.is_file():
                        resolved = ext_json.resolve()
                        if resolved not in seen:
                            seen.add(resolved)
                            files.append(ext_json)
            except OSError:
                continue
        return files

    def _scan_firefox_extensions(self, files: Optional[List[Path]] = None) -> List[BrowserExtension]:
        """Inspect Firefox extensions.json manifests for Shadow AI add-ons."""
        ai_keywords = ("chatgpt", "openai", "claude", "copilot", "llm assistant", "perplexity", "monica", "harpa", "merlin")
        found: List[BrowserExtension] = []
        for ext_file in (files if files is not None else self._get_firefox_extension_files()):
            try:
                data = json.loads(ext_file.read_text(encoding="utf-8"))
                addons = data.get("addons", []) if isinstance(data, dict) else []
                for addon in addons:
                    if not isinstance(addon, dict) or addon.get("type") != "extension":
                        continue
                    if addon.get("active") is False:
                        continue
                    addon_id = str(addon.get("id", "")).lower()
                    loc = addon.get("defaultLocale") or {}
                    name = str(loc.get("name") or addon.get("name") or addon_id)
                    desc = str(loc.get("description") or addon.get("description") or "")
                    text = f"{name} {desc} {addon_id}".lower()
                    if any(w in text for w in ai_keywords):
                        found.append(
                            BrowserExtension(
                                browser="Firefox",
                                extension_id=addon_id,
                                name=name,
                                version=str(addon.get("version", "unknown")),
                                path=str(ext_file),
                                is_known_ai=True,
                            )
                        )
            except Exception:
                continue
        return found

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

        found.extend(self._scan_firefox_extensions())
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
