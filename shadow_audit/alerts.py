"""Real-time alert engine for ShadowAudit.

Supports Slack webhook, email (SMTP), and generic webhook channels.
Includes severity-based routing, cooldown/deduplication, and rate limiting
to avoid alert fatigue.
"""
from __future__ import annotations

import hashlib
import json
import smtplib
import time
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.mime.text import MIMEText
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import yaml


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class AlertRule:
    """When should an alert fire?"""
    min_risk: str = "medium"  # "low" | "medium" | "high"
    min_findings: int = 1     # fire only if this many new findings
    channels: List[str] = field(default_factory=lambda: ["stdout"])
    cooldown_seconds: int = 300  # don't re-alert on same finding within this window


@dataclass
class SlackConfig:
    webhook_url: str = ""


@dataclass
class EmailConfig:
    smtp_host: str = "localhost"
    smtp_port: int = 25
    use_tls: bool = False
    username: str = ""
    password: str = ""
    from_addr: str = "shadowaudit@localhost"
    to_addrs: List[str] = field(default_factory=list)


@dataclass
class WebhookConfig:
    url: str = ""
    headers: Dict[str, str] = field(default_factory=dict)


@dataclass
class AlertConfig:
    rules: List[AlertRule] = field(default_factory=lambda: [
        AlertRule(min_risk="high", channels=["slack", "email"], cooldown_seconds=60),
        AlertRule(min_risk="medium", channels=["slack"], cooldown_seconds=300),
        AlertRule(min_risk="low", channels=["stdout"], cooldown_seconds=3600),
    ])
    slack: SlackConfig = field(default_factory=SlackConfig)
    email: EmailConfig = field(default_factory=EmailConfig)
    webhook: WebhookConfig = field(default_factory=WebhookConfig)
    global_cooldown_seconds: int = 60  # minimum seconds between *any* alert

    @classmethod
    def load(cls, path: Optional[Path] = None) -> "AlertConfig":
        path = path or Path("config/alerts.yaml")
        if not path.exists():
            return cls()  # sensible defaults
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}

        rules = []
        for r in raw.get("rules", []):
            rules.append(AlertRule(
                min_risk=r.get("min_risk", "medium"),
                min_findings=r.get("min_findings", 1),
                channels=r.get("channels", ["stdout"]),
                cooldown_seconds=r.get("cooldown_seconds", 300),
            ))

        slack_raw = raw.get("slack", {})
        slack = SlackConfig(webhook_url=slack_raw.get("webhook_url", ""))

        email_raw = raw.get("email", {})
        email = EmailConfig(
            smtp_host=email_raw.get("smtp_host", "localhost"),
            smtp_port=email_raw.get("smtp_port", 25),
            use_tls=email_raw.get("use_tls", False),
            username=email_raw.get("username", ""),
            password=email_raw.get("password", ""),
            from_addr=email_raw.get("from_addr", "shadowaudit@localhost"),
            to_addrs=email_raw.get("to_addrs", []),
        )

        wh_raw = raw.get("webhook", {})
        webhook = WebhookConfig(
            url=wh_raw.get("url", ""),
            headers=wh_raw.get("headers", {}),
        )

        return cls(
            rules=rules,
            slack=slack,
            email=email,
            webhook=webhook,
            global_cooldown_seconds=raw.get("global_cooldown_seconds", 60),
        )


# ---------------------------------------------------------------------------
# Deduplication helper
# ---------------------------------------------------------------------------

def _finding_key(finding: Dict[str, Any]) -> str:
    """Stable hash of a finding for dedup."""
    raw = f"{finding.get('tool','')}|{finding.get('risk','')}|{finding.get('evidence','')[:120]}"
    return hashlib.sha256(raw.encode()).hexdigest()


# ---------------------------------------------------------------------------
# Alert engine
# ---------------------------------------------------------------------------

class AlertEngine:
    """Routes findings to configured channels with cooldown / dedup.

    Usage::

        engine = AlertEngine(AlertConfig.load())
        findings = monitor.scan()
        engine.fire(findings, source_host="laptop-42")
    """

    def __init__(self, config: AlertConfig):
        self._cfg = config
        self._recent: Dict[str, float] = {}   # finding_key -> last-alerted unix time
        self._last_global: float = -float("inf")
        # Channel dispatchers  (callable: list[dict], source_host -> bool)
        self._channels: Dict[str, Callable[[List[Dict[str, Any]], str], bool]] = {
            "stdout": self._send_stdout,
            "slack": self._send_slack,
            "email": self._send_email,
            "webhook": self._send_webhook,
        }

    # -- public API ----------------------------------------------------------

    def fire(
        self,
        findings: List[Dict[str, Any]],
        source_host: str = "unknown",
        now: Optional[float] = None,
    ) -> Dict[str, int]:
        """Route *new* findings to all matching channels. Returns per-channel counts."""
        t = now or time.time()

        # Enforce global cooldown
        if t - self._last_global < self._cfg.global_cooldown_seconds:
            return {}

        # Partition findings by highest-matching rule
        routed: Dict[str, List[Dict[str, Any]]] = {}  # channel -> findings
        for f in findings:
            key = _finding_key(f)
            risk = f.get("risk", "medium")
            rule = self._best_rule(risk, len(findings))
            if rule is None:
                continue
            # Cooldown per finding
            if key in self._recent and t - self._recent[key] < rule.cooldown_seconds:
                continue
            self._recent[key] = t
            for ch in rule.channels:
                routed.setdefault(ch, []).append(f)

        counts: Dict[str, int] = {}
        for channel, items in routed.items():
            handler = self._channels.get(channel)
            if handler and handler(items, source_host):
                counts[channel] = len(items)

        if counts:
            self._last_global = t

        return counts

    # -- internal ------------------------------------------------------------

    def _best_rule(self, risk: str, total_findings: int) -> Optional[AlertRule]:
        risk_order = {"low": 0, "medium": 1, "high": 2}
        candidate_risk = risk_order.get(risk, 0)
        best: Optional[AlertRule] = None
        best_risk = -1
        for rule in self._cfg.rules:
            rule_risk = risk_order.get(rule.min_risk, 0)
            if candidate_risk >= rule_risk and total_findings >= rule.min_findings:
                if rule_risk > best_risk:
                    best_risk = rule_risk
                    best = rule
        return best

    def _send_stdout(self, findings: List[Dict[str, Any]], source_host: str) -> bool:
        ts = datetime.now(timezone.utc).isoformat()
        print(f"\n=== ShadowAudit Alert [{ts}] host={source_host} ===")
        for f in findings:
            print(f"  [{f.get('risk','?').upper():>6}] {f.get('tool','?')}  -> {f.get('evidence','')}")
        print(f"  ({len(findings)} finding(s))\n")
        return True

    def _send_slack(self, findings: List[Dict[str, Any]], source_host: str) -> bool:
        url = self._cfg.slack.webhook_url
        if not url:
            return False
        color = "#ff5c5c" if any(f.get("risk") == "high" for f in findings) else "#ffc453"
        fields = [
            {"title": f.get("tool", "?"), "value": f.get("evidence", ""), "short": False}
            for f in findings[:10]
        ]
        payload = {
            "attachments": [{
                "fallback": f"ShadowAudit: {len(findings)} new finding(s) on {source_host}",
                "color": color,
                "title": f"ShadowAudit Alert — {source_host}",
                "text": f"{len(findings)} new shadow-AI finding(s) detected.",
                "fields": fields,
                "footer": "ShadowAudit",
                "ts": int(time.time()),
            }]
        }
        return _post_json(url, payload, {"Content-Type": "application/json"})

    def _send_email(self, findings: List[Dict[str, Any]], source_host: str) -> bool:
        cfg = self._cfg.email
        if not cfg.to_addrs:
            return False
        body_lines = [f"Host: {source_host}", f"Findings: {len(findings)}", ""]
        for f in findings:
            body_lines.append(f"[{f.get('risk','?').upper()}] {f.get('tool','?')} — {f.get('evidence','')}")
        body = "\n".join(body_lines)

        msg = MIMEText(body)
        msg["Subject"] = f"[ShadowAudit] {len(findings)} finding(s) on {source_host}"
        msg["From"] = cfg.from_addr
        msg["To"] = ", ".join(cfg.to_addrs)

        try:
            if cfg.use_tls:
                srv = smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=15)
                srv.starttls()
            else:
                srv = smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=15)
            if cfg.username:
                srv.login(cfg.username, cfg.password)
            srv.send_message(msg)
            srv.quit()
            return True
        except (OSError, smtplib.SMTPException) as exc:
            print(f"[alerts] SMTP send failed: {exc}")
            return False

    def _send_webhook(self, findings: List[Dict[str, Any]], source_host: str) -> bool:
        cfg = self._cfg.webhook
        if not cfg.url:
            return False
        payload = {
            "source": "ShadowAudit",
            "host": source_host,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "findings": findings,
        }
        return _post_json(cfg.url, payload, cfg.headers)

    def reset_cooldowns(self) -> None:
        """Clear all cooldown state (useful in tests or manual re-alert)."""
        self._recent.clear()
        self._last_global = -float("inf")


# ---------------------------------------------------------------------------
# Utility
# ---------------------------------------------------------------------------

def _post_json(url: str, data: dict, headers: Optional[Dict[str, str]] = None) -> bool:
    """Best-effort JSON POST using stdlib only (no requests dependency)."""
    headers = dict(headers or {})
    headers.setdefault("Content-Type", "application/json")
    body = json.dumps(data).encode("utf-8")
    try:
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=10) as resp:
            return 200 <= getattr(resp, "status", 200) < 400
    except Exception as exc:
        print(f"[alerts] POST to {url} failed: {exc}")
        return False
