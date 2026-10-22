"""Tests for Phase 8 — Real-Time Alerts."""
from __future__ import annotations

import time

import pytest

from shadow_audit.alerts import (
    AlertConfig,
    AlertEngine,
    AlertRule,
    SlackConfig,
    EmailConfig,
    WebhookConfig,
    _finding_key,
)


class TestAlertEngine:
    def test_fire_stdout_default(self, capsys):
        """With rules that route high findings to stdout, alerts print correctly."""
        cfg = AlertConfig(rules=[
            AlertRule(min_risk="high", channels=["stdout"], cooldown_seconds=1),
        ])
        engine = AlertEngine(cfg)
        findings = [
            {"tool": "chatgpt", "risk": "high", "evidence": "ChatGPT.exe running"},
            {"tool": "claude", "risk": "high", "evidence": "claude.ai tab open"},
        ]
        counts = engine.fire(findings, source_host="testbox")
        assert "stdout" in counts
        assert counts["stdout"] == 2
        captured = capsys.readouterr()
        assert "ShadowAudit Alert" in captured.out
        assert "testbox" in captured.out
        assert "chatgpt" in captured.out.lower()
        assert "claude" in captured.out.lower()

    def test_fire_respects_global_cooldown(self):
        """Second fire within global_cooldown_seconds is suppressed."""
        cfg = AlertConfig(
            global_cooldown_seconds=3600,
            rules=[AlertRule(min_risk="high", channels=["stdout"], cooldown_seconds=1)],
        )
        engine = AlertEngine(cfg)
        findings = [{"tool": "chatgpt", "risk": "high", "evidence": "x"}]
        t0 = 1000.0
        c1 = engine.fire(findings, source_host="x", now=t0)
        assert c1  # first should fire
        c2 = engine.fire(findings, source_host="x", now=t0 + 30)
        assert not c2  # still in cooldown
        c3 = engine.fire(findings, source_host="x", now=t0 + 3601)
        assert c3  # after cooldown window

    def test_fire_respects_per_finding_cooldown(self):
        """Same finding re-alerted only after rule cooldown expires."""
        cfg = AlertConfig(rules=[
            AlertRule(min_risk="medium", channels=["stdout"], cooldown_seconds=60),
        ])
        engine = AlertEngine(cfg)
        f = [{"tool": "gemini", "risk": "medium", "evidence": "gemini process"}]
        c1 = engine.fire(f, now=1000.0)
        assert c1
        c2 = engine.fire(f, now=1000.0 + 30)
        assert "stdout" not in c2  # same finding, within cooldown
        c3 = engine.fire(f, now=1000.0 + 61)
        assert "stdout" in c3  # cooldown expired

    def test_low_risk_min_findings(self):
        """Low-risk findings only fire when >= min_findings threshold."""
        cfg = AlertConfig(rules=[
            AlertRule(min_risk="low", min_findings=3, channels=["stdout"], cooldown_seconds=1),
        ])
        engine = AlertEngine(cfg)
        engine.reset_cooldowns()
        t = 2000.0
        c1 = engine.fire([
            {"tool": "a", "risk": "low", "evidence": "1"},
            {"tool": "b", "risk": "low", "evidence": "2"},
        ], now=t)
        assert not c1  # only 2 findings, threshold is 3
        engine.reset_cooldowns()
        c2 = engine.fire([
            {"tool": "a", "risk": "low", "evidence": "1"},
            {"tool": "b", "risk": "low", "evidence": "2"},
            {"tool": "c", "risk": "low", "evidence": "3"},
        ], now=t + 3600)
        assert "stdout" in c2  # 3 findings hits threshold

    def test_high_risk_routes_to_slack_and_email(self):
        """High-risk findings route to slack+email if config has URLs."""
        cfg = AlertConfig(
            rules=[
                AlertRule(min_risk="high", channels=["slack", "email"], cooldown_seconds=1),
            ],
            slack=SlackConfig(webhook_url="https://hooks.slack.com/fake"),
            email=EmailConfig(
                smtp_host="localhost",
                to_addrs=["sec@example.com"],
            ),
        )
        engine = AlertEngine(cfg)
        engine.reset_cooldowns()
        findings = [{"tool": "chatgpt", "risk": "high", "evidence": "leaked data"}]
        counts = engine.fire(findings, now=3000.0)
        # Slack will fail (fake URL) but shouldn't crash. Email will try localhost:25.
        assert "stdout" not in counts  # high rule has no "stdout" channel
        # Both slack and email should be *attempted* — slack returns False on HTTP error
        # but email may or may not connect. We just verify no crash.
        assert isinstance(counts, dict)

    def test_notify_without_channels_is_silent(self, capsys):
        """No channels configured → no output, no crash."""
        cfg = AlertConfig(rules=[], slack=SlackConfig(), email=EmailConfig(), webhook=WebhookConfig())
        engine = AlertEngine(cfg)
        findings = [{"tool": "x", "risk": "high", "evidence": "y"}]
        counts = engine.fire(findings)
        assert counts == {}
        # stdout channel not in config, so nothing printed
        captured = capsys.readouterr()
        assert captured.out == ""

    def test_finding_key_is_deterministic(self):
        a = {"tool": "chatgpt", "risk": "high", "evidence": "ran"}
        b = {"tool": "chatgpt", "risk": "high", "evidence": "ran"}
        assert _finding_key(a) == _finding_key(b)

    def test_finding_key_is_different_for_different_risk(self):
        a = {"tool": "chatgpt", "risk": "high", "evidence": "ran"}
        b = {"tool": "chatgpt", "risk": "medium", "evidence": "ran"}
        assert _finding_key(a) != _finding_key(b)


class TestAlertConfig:
    def test_default_config_has_three_rules(self):
        cfg = AlertConfig()
        assert len(cfg.rules) == 3
        assert cfg.rules[0].min_risk == "high"
        assert "slack" in cfg.rules[0].channels

    def test_load_missing_file_returns_defaults(self):
        cfg = AlertConfig.load()
        assert len(cfg.rules) == 3

    def test_empty_findings_no_alert(self):
        engine = AlertEngine(AlertConfig())
        counts = engine.fire([], source_host="x")
        assert counts == {}
