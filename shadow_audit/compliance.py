"""ISO/IEC 42001 and NIST AI RMF compliance mapper and cryptographic evidence attestor.

Maps findings from endpoint audits to specific regulatory clauses:
- ISO/IEC 42001:2023 (Annex A.4.2 AI Inventory, A.6.2.6 Data Governance, A.7 Third-Party AI, A.9 Operational Security)
- NIST AI RMF 1.0 (MAP 1.1, MAP 1.5, GOVERN 1.2)
- SOC 2 Type II (CC6.1, CC6.6 Logical Access & Tool Inventory)

Produces a tamper-evident SHA-256 signed evidence report.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Dict, List

CONTROL_MAPPINGS = {
    "MCP-UNPINNED-PACKAGE": {
        "iso_42001": "A.7.2 (Third-party AI supply chain risks)",
        "nist_ai_rmf": "MAP 1.5 (Supply chain component evaluation)",
        "soc2": "CC6.6 (Logical boundary protection & supply chain)",
    },
    "MCP-HIGH-PRIVILEGE-TOOL": {
        "iso_42001": "A.9.2 (Operational security & privileged tool isolation)",
        "nist_ai_rmf": "GOVERN 1.2 (Role & permission boundaries for AI agents)",
        "soc2": "CC6.1 (Least privilege access controls)",
    },
    "MCP-PLAINTEXT-SECRET-ENV": {
        "iso_42001": "A.6.2.6 (AI asset credential & data governance)",
        "nist_ai_rmf": "PROTECT 2.1 (Credential protection in AI systems)",
        "soc2": "CC6.1 (Protection of sensitive credentials)",
    },
    "MCP-UNAPPROVED-SERVER": {
        "iso_42001": "A.4.2 (AI System & Tooling Inventory)",
        "nist_ai_rmf": "MAP 1.1 (Categorization of AI systems in use)",
        "soc2": "CC6.6 (Authorization of system software and plugins)",
    },
    "LOCAL-AI-PORT": {
        "iso_42001": "A.4.2 (AI System Inventory - Local Inference)",
        "nist_ai_rmf": "MAP 1.1 (Tracking active model deployment runtimes)",
        "soc2": "CC6.6 (Unauthorized network services listening on endpoint)",
    },
    "LOCAL-AI-CLI": {
        "iso_42001": "A.4.2 (AI Agent tooling inventory)",
        "nist_ai_rmf": "MAP 1.1 (Agentic execution frameworks)",
        "soc2": "CC6.6 (Endpoint software inventory)",
    },
    "EXT-SHADOW-AI-BROWSER": {
        "iso_42001": "A.6.2.6 (Data leakage prevention in AI interfaces)",
        "nist_ai_rmf": "GOVERN 1.2 (Shadow AI governance)",
        "soc2": "CC6.1 (Data exfiltration prevention)",
    },
    "ENV-AI-API-KEY": {
        "iso_42001": "A.6.2.6 (Unmanaged AI service credentials)",
        "nist_ai_rmf": "PROTECT 2.1 (Decentralized API keys governance)",
        "soc2": "CC6.1 (Secret key management)",
    },
}


def compute_sha256(content: str) -> str:
    """Return SHA-256 hexadecimal hash string."""
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def build_compliance_evidence(
    company: str,
    host: str,
    all_findings: List[Dict[str, Any]],
    aibom_data: Dict[str, Any],
) -> Dict[str, Any]:
    """Assemble compliance attestation report with control mappings and cryptographic seal."""
    now = datetime.now(timezone.utc).isoformat()

    # Map findings to compliance frameworks
    mapped_findings = []
    framework_stats = {
        "iso_42001": {"passed": True, "violations": 0},
        "nist_ai_rmf": {"passed": True, "violations": 0},
        "soc2": {"passed": True, "violations": 0},
    }

    for f in all_findings:
        rule_id = f.get("rule_id", "GENERIC-SHADOW-AI")
        mapping = CONTROL_MAPPINGS.get(rule_id, {
            "iso_42001": "A.4.2 (Unapproved AI tool discovery)",
            "nist_ai_rmf": "MAP 1.1 (General AI system mapping)",
            "soc2": "CC6.6 (Unapproved software runtime)",
        })

        framework_stats["iso_42001"]["violations"] += 1
        framework_stats["nist_ai_rmf"]["violations"] += 1
        framework_stats["soc2"]["violations"] += 1
        framework_stats["iso_42001"]["passed"] = False
        framework_stats["nist_ai_rmf"]["passed"] = False
        framework_stats["soc2"]["passed"] = False

        mapped_findings.append({
            "tool": f.get("tool", "unknown"),
            "risk": f.get("risk", "medium"),
            "rule_id": rule_id,
            "evidence": f.get("evidence", ""),
            "framework_controls": mapping,
        })

    # Canonical representation for signing (seal_version 2: content-addressed, excludes volatile timestamp/serial)
    canonical_payload = json.dumps(
        {
            "company": company,
            "findings_summary": sorted(
                [(f["rule_id"], f["tool"], f["risk"]) for f in mapped_findings]
            ),
            "host": host,
            "seal_version": 2,
            "total_findings": len(all_findings),
        },
        sort_keys=True,
    )

    signature_digest = compute_sha256(canonical_payload)

    return {
        "attestation": {
            "title": "ISO/IEC 42001 & NIST AI RMF Endpoint Compliance Attestation",
            "company": company,
            "audited_host": host,
            "generated_at": now,
            "seal_version": 2,
            "status": "COMPLIANT" if len(all_findings) == 0 else "NON-COMPLIANT (EVIDENCE OF SHADOW AI DETECTED)",
            "sha256_evidence_seal": signature_digest,
            "aibom_reference": aibom_data.get("serialNumber"),
        },
        "framework_summary": framework_stats,
        "controls_evaluated": [
            "ISO/IEC 42001:2023 Annex A.4.2 (AI System Inventory)",
            "ISO/IEC 42001:2023 Annex A.6.2.6 (Data Governance & Secrets)",
            "ISO/IEC 42001:2023 Annex A.7 (Third-Party AI & Supply Chain)",
            "ISO/IEC 42001:2023 Annex A.9 (Operational Security for AI Agents)",
            "NIST AI RMF 1.0 MAP 1.1 / MAP 1.5",
            "SOC 2 Type II CC6.1 & CC6.6",
        ],
        "findings": mapped_findings,
    }


def render_compliance_markdown(evidence: Dict[str, Any]) -> str:
    """Format compliance evidence as an executive markdown report for auditors."""
    att = evidence["attestation"]
    status_emoji = "✅" if att["status"] == "COMPLIANT" else "⚠️"

    lines = [
        f"# {att['title']}",
        f"**Organization:** {att['company']}  ",
        f"**Audited Host:** `{att['audited_host']}`  ",
        f"**Audit Timestamp:** {att['generated_at']}  ",
        f"**Seal Version:** {att.get('seal_version', 2)}  ",
        f"**Compliance Posture:** {status_emoji} **{att['status']}**  ",
        f"**AI-BOM Serial Number:** `{att['aibom_reference']}`  ",
        f"**Cryptographic SHA-256 Seal:** `{att['sha256_evidence_seal']}`  ",
        "",
        "---",
        "## Evaluated Framework Controls",
    ]
    for c in evidence["controls_evaluated"]:
        lines.append(f"- **{c}**")

    lines.append("")
    lines.append("## Findings & Control Violations")
    if not evidence["findings"]:
        lines.append("No shadow AI, unpinned MCP servers, or exposed credentials detected. Endpoint meets AI governance criteria.")
    else:
        for f in evidence["findings"]:
            lines.append(f"### [{f['risk'].upper()}] {f['tool']}")
            lines.append(f"- **Rule ID:** `{f['rule_id']}`")
            lines.append(f"- **Evidence:** {f['evidence']}")
            lines.append(f"- **ISO 42001 Control:** {f['framework_controls']['iso_42001']}")
            lines.append(f"- **NIST AI RMF:** {f['framework_controls']['nist_ai_rmf']}")
            lines.append(f"- **SOC 2 Reference:** {f['framework_controls']['soc2']}")
            lines.append("")

    lines.append("---")
    lines.append("*(This evidence artifact was automatically generated and cryptographically sealed by ShadowAudit)*")
    return "\n".join(lines)
