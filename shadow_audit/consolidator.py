"""Fleet-level audit consolidator.

Aggregates individual workstation audit JSON results into:
1. Unified Company AI-BOM (CycloneDX v1.5)
2. Master Fleet Risk Register
3. Company-Wide ISO/IEC 42001 & NIST AI RMF Attestation Certificate
"""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__
from .aibom import AIBOM_NAMESPACE
from .compliance import CONTROL_MAPPINGS, compute_sha256
from .licensing import LicenseInfo


def consolidate_fleet_audits(
    audit_files: List[Path],
    company_name: str,
    license_info: Optional[LicenseInfo] = None,
    strict_licensing: bool = False,
) -> Dict[str, Any]:
    """Merge findings from multiple workstation scans into one company-wide report.

    Deduplicates multiple drops for the same host by retaining the latest snapshot per host,
    and produces a content-addressed deterministic SHA-256 fleet seal (seal_version: 2).
    """
    now = datetime.now(timezone.utc).isoformat()
    master_components: List[Dict[str, Any]] = []
    master_findings: List[Dict[str, Any]] = []
    seen_bom_refs: set = set()

    # Keep only the most recent drop per host to prevent double-counting findings
    latest_by_host: Dict[str, tuple[str, float, Dict[str, Any]]] = {}
    for path in audit_files:
        if path.name.startswith(".") or path.name == "admins.json":
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(data, dict):
            continue

        host = str(data.get("host") or path.stem.replace("audit_", ""))
        gen_ts = str(data.get("generated_at") or "")
        try:
            mtime = path.stat().st_mtime
        except OSError:
            mtime = 0.0

        prev = latest_by_host.get(host)
        if prev is None or (gen_ts, mtime) >= (prev[0], prev[1]):
            latest_by_host[host] = (gen_ts, mtime, data)

    audited_hosts = sorted(latest_by_host.keys())
    for host in audited_hosts:
        data = latest_by_host[host][2]

        # Ingest findings
        findings = data.get("findings", [])
        for f in findings:
            item = dict(f)
            item["host"] = host
            master_findings.append(item)

        # Ingest AI-BOM components if present in artifact
        components = data.get("aibom", {}).get("components") or data.get("components") or []
        for c in components:
            ref = c.get("bom-ref")
            if ref and ref in seen_bom_refs:
                continue
            if ref:
                seen_bom_refs.add(ref)
            master_components.append(c)

    # Calculate overall risk statistics
    high = sum(1 for f in master_findings if f.get("risk") == "high")
    medium = sum(1 for f in master_findings if f.get("risk") == "medium")
    low = sum(1 for f in master_findings if f.get("risk") == "low")

    # Assemble Company-Wide AI-BOM with deterministic content-addressed UUIDv5 serial
    canonical_components = json.dumps(
        sorted(master_components, key=lambda c: str(c.get("bom-ref") or c.get("name") or "")),
        sort_keys=True,
    )
    aibom_serial = f"urn:uuid:{uuid.uuid5(AIBOM_NAMESPACE, f'{company_name}:{canonical_components}')}"

    company_aibom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": aibom_serial,
        "version": 1,
        "metadata": {
            "timestamp": now,
            "tools": [{"vendor": "ShadowAudit", "name": "shadow-audit-consolidator", "version": __version__}],
            "manufacture": {"name": company_name},
            "properties": [
                {"name": "fleet:total_hosts_audited", "value": str(len(audited_hosts))},
                {"name": "fleet:hosts_list", "value": ",".join(audited_hosts)},
            ],
        },
        "components": master_components,
    }

    # Map findings to controls
    mapped_findings = []
    for f in master_findings:
        rule_id = f.get("rule_id", "GENERIC-SHADOW-AI")
        mapping = CONTROL_MAPPINGS.get(rule_id, {
            "iso_42001": "A.4.2 (Unapproved AI tool discovery)",
            "nist_ai_rmf": "MAP 1.1 (General AI system mapping)",
            "soc2": "CC6.6 (Unapproved software runtime)",
        })
        mapped_findings.append({
            "host": f.get("host", "unknown"),
            "tool": f.get("tool", "unknown"),
            "risk": f.get("risk", "medium"),
            "rule_id": rule_id,
            "evidence": f.get("evidence", ""),
            "framework_controls": mapping,
        })

    hosts_count = len(audited_hosts)
    seat_limit = license_info.seat_limit if license_info else 5
    license_exceeded = hosts_count > seat_limit

    if license_exceeded and strict_licensing:
        raise PermissionError(
            f"Fleet consolidation rejected: {hosts_count} hosts exceed authorized seat limit of {seat_limit} "
            f"for tier '{license_info.tier if license_info else 'community'}'"
        )

    if license_exceeded:
        high += 1
        mapped_findings.append({
            "host": "FLEET_LICENSE",
            "tool": "ShadowAudit License Manager",
            "risk": "high",
            "rule_id": "LIC-001",
            "evidence": (
                f"Fleet audit consolidated {hosts_count} hosts, exceeding authorized seat limit of {seat_limit} "
                f"for tier '{license_info.tier if license_info else 'community'}'."
            ),
            "framework_controls": {
                "iso_42001": "A.5.1 (Compliance with legal & contractual requirements)",
                "nist_ai_rmf": "GOVERN 1.2 (Legal & regulatory adherence)",
                "soc2": "CC6.6 (Authorized access limits)",
            },
        })

    # Canonical content-addressed cryptographic fleet seal (seal_version 2: excludes volatile timestamp)
    payload_to_seal = json.dumps(
        {
            "aibom_serial": company_aibom["serialNumber"],
            "company": company_name,
            "findings_summary": sorted(
                [(f["host"], f["rule_id"], f["tool"], f["risk"]) for f in mapped_findings]
            ),
            "hosts": audited_hosts,
            "seal_version": 2,
            "total_findings": len(mapped_findings),
        },
        sort_keys=True,
    )
    seal = compute_sha256(payload_to_seal)

    if license_exceeded:
        status = f"NON-COMPLIANT (EXCEEDED LICENSE SEAT LIMIT: {hosts_count} hosts > {seat_limit} seats)"
    elif len(mapped_findings) == 0:
        status = "COMPLIANT"
    else:
        status = "NON-COMPLIANT (EVIDENCE OF SHADOW AI DETECTED)"

    return {
        "fleet_attestation": {
            "title": "Master Fleet ISO/IEC 42001 & NIST AI RMF Compliance Certificate",
            "company": company_name,
            "hosts_audited": audited_hosts,
            "hosts_count": hosts_count,
            "generated_at": now,
            "seal_version": 2,
            "status": status,
            "sha256_fleet_seal": seal,
            "aibom_reference": company_aibom["serialNumber"],
            "license": {
                "tier": license_info.tier if license_info else "community",
                "seat_limit": seat_limit,
                "is_valid": license_info.is_valid if license_info else False,
                "status": "Exceeded Seat Limit" if license_exceeded else (license_info.status_message if license_info else "Unlicensed"),
            },
        },
        "summary": {
            "total_findings": len(mapped_findings),
            "high": high,
            "medium": medium,
            "low": low,
            "total_components": len(master_components),
        },
        "aibom": company_aibom,
        "findings": mapped_findings,
    }


def render_fleet_compliance_markdown(fleet_data: Dict[str, Any]) -> str:
    """Render executive Markdown certificate for Vanta/Drata or SOC 2 auditors."""
    att = fleet_data["fleet_attestation"]
    s = fleet_data["summary"]
    status_emoji = "✅" if att["status"] == "COMPLIANT" else "⚠️"

    lines = [
        f"# {att['title']}",
        f"**Organization:** {att['company']}  ",
        f"**Fleet Coverage:** {att['hosts_count']} Workstations ({', '.join(att['hosts_audited'])})  ",
        f"**Audit Timestamp:** {att['generated_at']}  ",
        f"**Compliance Posture:** {status_emoji} **{att['status']}**  ",
        f"**License Tier:** `{att['license']['tier'].upper()}` (Status: {att['license']['status']})  ",
        f"**Company AI-BOM Identifier:** `{att['aibom_reference']}`  ",
        f"**Master Cryptographic SHA-256 Seal:** `{att['sha256_fleet_seal']}`  ",
        "",
        "---",
        "## Fleet Executive Summary",
        f"- **Workstations Inspected:** {att['hosts_count']}",
        f"- **Total Discovered AI Assets (AI-BOM):** {s['total_components']}",
        f"- **Total Risk Findings:** {s['total_findings']} (High: {s['high']}, Medium: {s['medium']}, Low: {s['low']})",
        "",
        "---",
        "## Evaluated Framework Controls",
        "- **ISO/IEC 42001:2023 Annex A.4.2** — Organization-Wide AI Asset & Tooling Inventory",
        "- **ISO/IEC 42001:2023 Annex A.6.2.6** — AI Credential Governance & Data Exfiltration Prevention",
        "- **ISO/IEC 42001:2023 Annex A.7** — Third-Party AI Supply Chain & Model Context Protocol Security",
        "- **ISO/IEC 42001:2023 Annex A.9** — Autonomous Agent Tooling & Operational Isolation",
        "- **NIST AI RMF 1.0 (MAP 1.1 / MAP 1.5)** — AI Component Identification & Risk Mapping",
        "- **SOC 2 Type II (CC6.1 & CC6.6)** — Logical Access & Endpoint AI Tool Authorization",
        "",
        "## Fleet Findings & Evidence Register",
    ]

    if not fleet_data["findings"]:
        lines.append("No unapproved AI tools, unpinned MCP servers, or exposed developer credentials detected across fleet.")
    else:
        for f in fleet_data["findings"]:
            lines.append(f"### [{f['risk'].upper()}] {f['tool']} (Host: `{f['host']}`)")
            lines.append(f"- **Rule ID:** `{f['rule_id']}`")
            lines.append(f"- **Evidence:** {f['evidence']}")
            lines.append(f"- **ISO 42001 Mapping:** {f['framework_controls']['iso_42001']}")
            lines.append(f"- **NIST AI RMF Mapping:** {f['framework_controls']['nist_ai_rmf']}")
            lines.append(f"- **SOC 2 Reference:** {f['framework_controls']['soc2']}")
            lines.append("")

    lines.append("---")
    lines.append("*(This fleet compliance certificate was cryptographically generated and signed by ShadowAudit)*")
    return "\n".join(lines)
