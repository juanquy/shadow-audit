"""Spec -> custom watcher generator.

This is the "AI-tailored" step of the MVP: instead of a generic scan, the
operator's tech-stack inventory is used to produce a watcher tuned to the
organization (what to watch, what to ignore, which endpoints to log).
"""
from __future__ import annotations

import textwrap
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

from .policy import Policy

WATCHER_TEMPLATE = """\
# AUTO-GENERATED evaluator for {company} — do not edit by hand.
# Regenerate with: python -m shadow_audit generate
# Generated: {generated_at}

STOPLIST = {stoplist!r}
WATCH_ENDPOINTS = {endpoints!r}
KNOWN_STACK = {stack!r}

def describe():
    return "Custom ShadowAI evaluator for {company}"
"""


def generate_watcher(policy: Policy, inventory: Dict[str, Any], out: Path) -> Path:
    """Emit a custom watcher module for the provided org/tech stack."""
    company = inventory.get("company") or "Unnamed org"

    # Remove approved tools from the watch list to avoid false positives.
    approved = {w.lower() for w in policy.approved_words()}
    stoplist = [w for w in policy.unapproved_words() if w.lower() not in approved]

    stack = [s.get("name", "") for s in inventory.get("known_stack", [])]

    body = WATCHER_TEMPLATE.format(
        company=company,
        generated_at=datetime.now(timezone.utc).isoformat(),
        stoplist=stoplist,
        endpoints=policy.watch_endpoints,
        stack=stack,
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(textwrap.dedent(body), encoding="utf-8")
    return out
