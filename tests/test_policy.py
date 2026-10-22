"""Unit tests for the ShadowAudit MVP (offline — no live process table)."""
from shadow_audit.monitors.process_monitor import ProcessMonitor
from shadow_audit.policy import Policy, default_stoplist, load_inventory


def make_policy():
    return Policy(
        approved=[{"name": "GitHub Copilot (company license)",
                   "process_words": ["copilot"], "risk": "low"}],
        unapproved=[
            {"name": "Claude / Anthropic", "process_words": ["claude", "anthropic"],
             "risk": "high"},
            {"name": "ChatGPT (consumer)", "process_words": ["chatgpt", "openai"],
             "risk": "high"},
        ],
        watch_endpoints=["api.anthropic.com"],
    )


def test_unapproved_matches_case_insensitive():
    policy = make_policy()
    matches = policy.unapproved_matches("ChatGPT entered via chatgpt.com")
    assert any(m["name"] == "ChatGPT (consumer)" for m in matches)


def test_default_stoplist_excludes_approved():
    policy = make_policy()
    stoplist = default_stoplist(policy, {})
    assert "chatgpt" in stoplist
    assert "copilot" not in stoplist


def test_scan_flags_shadow_tool_via_sample():
    monitor = ProcessMonitor(stoplist=["claude", "chatgpt"])
    findings = monitor.scan(sample_lines=["/usr/bin/chatgpt --session 42"])
    assert findings and findings[0]["tool"] == "chatgpt"


def test_scan_finds_nothing_clean():
    monitor = ProcessMonitor(stoplist=["claude", "chatgpt", "cursor"])
    findings = monitor.scan(sample_lines=["/usr/bin/firefox", "/usr/bin/python3"])
    assert findings == []
