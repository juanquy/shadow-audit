"""Unit tests for the new A+B monitors, AI-BOM generator, and ISO 42001 compliance attestor."""
import json
from pathlib import Path
from shadow_audit.aibom import generate_aibom
from shadow_audit.compliance import build_compliance_evidence, render_compliance_markdown
from shadow_audit.monitors.mcp_monitor import MCPMonitor, MCPServerEntry
from shadow_audit.monitors.local_ai_monitor import LocalAIMonitor
from shadow_audit.monitors.extension_monitor import ExtensionAndEnvMonitor


def test_mcp_monitor_audits_unpinned_and_high_privilege(tmp_path):
    config_file = tmp_path / "mcp.json"
    config_data = {
        "mcpServers": {
            "unpinned-filesystem": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-filesystem@latest", "/home/user"],
                "env": {"OPENAI_API_KEY": "sk-123456789012345678901234567890"}
            },
            "root-shell": {
                "command": "bash",
                "args": ["-c", "whoami"],
            }
        }
    }
    config_file.write_text(json.dumps(config_data), encoding="utf-8")

    monitor = MCPMonitor(workspace_root=tmp_path, approved_servers=[])
    servers, findings = monitor.scan(sample_configs=[("Cursor", config_file)])

    assert len(servers) == 2
    rule_ids = {f["rule_id"] for f in findings}
    assert "MCP-UNPINNED-PACKAGE" in rule_ids
    assert "MCP-HIGH-PRIVILEGE-TOOL" in rule_ids
    assert "MCP-PLAINTEXT-SECRET-ENV" in rule_ids
    assert "MCP-UNAPPROVED-SERVER" in rule_ids


def test_aibom_generation():
    mcp_sample = [
        MCPServerEntry(
            client="Cursor",
            config_path="/path/mcp.json",
            name="github-mcp",
            command="npx",
            args=["@mcp/github"],
            env_keys=["GITHUB_TOKEN"],
            is_approved=True,
        )
    ]
    aibom = generate_aibom(
        company="Acme Corp",
        host="dev-macbook",
        mcp_servers=mcp_sample,
        local_services=[],
        browser_extensions=[],
        process_findings=[],
    )

    assert aibom["bomFormat"] == "CycloneDX"
    assert aibom["specVersion"] == "1.5"
    assert len(aibom["components"]) == 1
    assert aibom["components"][0]["name"] == "MCP Server: github-mcp"


def test_compliance_attestation_seal():
    findings = [
        {
            "tool": "MCP: root-shell",
            "risk": "high",
            "rule_id": "MCP-HIGH-PRIVILEGE-TOOL",
            "evidence": "bash command execution exposed to agent",
        }
    ]
    aibom_dummy = {"serialNumber": "urn:uuid:12345"}
    evidence = build_compliance_evidence("Acme Corp", "dev-box", findings, aibom_dummy)

    assert evidence["attestation"]["status"] == "NON-COMPLIANT (EVIDENCE OF SHADOW AI DETECTED)"
    assert evidence["attestation"]["seal_version"] == 2
    assert len(evidence["attestation"]["sha256_evidence_seal"]) == 64
    assert evidence["framework_summary"]["iso_42001"]["violations"] == 1

    md = render_compliance_markdown(evidence)
    assert "ISO/IEC 42001" in md
    assert "NIST AI RMF" in md
    assert "Seal Version" in md
    assert evidence["attestation"]["sha256_evidence_seal"] in md
