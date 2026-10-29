"""Policy and inventory loading for ShadowAudit."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional

import yaml

CONFIG_POLICY = Path("config/policy.yaml")
CONFIG_INVENTORY = Path("inventory/tech_stack.yaml")


def resolve_bundled_path(rel_path: str | Path) -> Path:
    """Resolve configuration or template paths, supporting PyInstaller bundles and local checkouts."""
    p = Path(rel_path)
    if p.exists():
        return p
    # Check PyInstaller unpack dir (_MEIPASS)
    if hasattr(sys, "_MEIPASS"):
        meipass_p = Path(sys._MEIPASS) / p
        if meipass_p.exists():
            return meipass_p
    # Check relative to repository root
    repo_p = Path(__file__).resolve().parent.parent / p
    if repo_p.exists():
        return repo_p
    return p


# Default policy applied when the YAML file is missing (so `run` still works).
DEFAULT_POLICY: Dict[str, Any] = {
    "approved": [
        {
            "name": "GitHub Copilot (company license)",
            "process_words": ["copilot"],
            "urls": ["github.com/copilot"],
            "risk": "low",
            "note": "Company license",
        }
    ],
    "unapproved_ai": [
        {
            "name": "ChatGPT (consumer)",
            "process_words": ["chatgpt", "openai"],
            "urls": ["chat.openai.com"],
            "risk": "high",
            "note": "Personal account — possible data exfiltration",
        },
        {
            "name": "Claude / Anthropic",
            "process_words": ["claude", "anthropic"],
            "urls": ["claude.ai"],
            "risk": "high",
        },
        {
            "name": "Gemini (consumer)",
            "process_words": ["gemini"],
            "urls": ["gemini.google.com"],
            "risk": "medium",
        },
    ],
    "watch_endpoints": ["api.openai.com", "api.anthropic.com", "claude.ai"],
}


@dataclass
class Policy:
    approved: List[Dict[str, Any]]
    unapproved: List[Dict[str, Any]]
    watch_endpoints: List[str]
    triage_enabled: bool = False

    @classmethod
    def load(cls, path: Optional[Path] = None) -> "Policy":
        path = path or resolve_bundled_path(CONFIG_POLICY)
        if path.exists():
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        else:
            data = DEFAULT_POLICY
        return cls(
            approved=data.get("approved", []),
            unapproved=data.get("unapproved_ai", []),
            watch_endpoints=data.get("watch_endpoints", []),
            triage_enabled=bool(data.get("triage", {}).get("enabled", False)),
        )

    def approved_words(self) -> List[str]:
        words = [w for entry in self.approved for w in entry.get("process_words", [])]
        return list(dict.fromkeys(w for w in words if w))

    def unapproved_words(self) -> List[str]:
        words = [w for entry in self.unapproved for w in entry.get("process_words", [])]
        return list(dict.fromkeys(w for w in words if w))

    def unapproved_matches(self, text: str) -> List[Dict[str, Any]]:
        """Return unapproved entries whose process_words appear in `text`."""
        text_l = text.lower()
        hits = []
        for entry in self.unapproved:
            if any(w.lower() in text_l for w in entry.get("process_words", [])):
                hits.append(entry)
        return hits


def load_inventory(path: Optional[Path] = None) -> Dict[str, Any]:
    path = path or resolve_bundled_path(CONFIG_INVENTORY)
    if path.exists():
        return yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return {"company": "Unnamed org", "known_stack": [], "monitors": {}}


def default_stoplist(policy: Policy, inventory: Dict[str, Any]) -> List[str]:
    """Watch list used by `run`: unapproved words minus anything approved."""
    approved = {w.lower() for w in policy.approved_words()}
    return [w for w in policy.unapproved_words() if w.lower() not in approved]


def set_triage_policy(enabled: bool, path: Optional[Path] = None) -> Path:
    """Updates config/policy.yaml to enable or disable AXIOM enterprise triage."""
    target_path = path or resolve_bundled_path(CONFIG_POLICY)
    data: Dict[str, Any] = {}
    if target_path.exists():
        try:
            data = yaml.safe_load(target_path.read_text(encoding="utf-8")) or {}
        except Exception:
            pass
    if "triage" not in data or not isinstance(data["triage"], dict):
        data["triage"] = {}
    data["triage"]["enabled"] = enabled

    target_path.parent.mkdir(parents=True, exist_ok=True)
    target_path.write_text(yaml.dump(data, sort_keys=False, default_flow_style=False), encoding="utf-8")
    return target_path
