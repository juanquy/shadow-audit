"""AI Bill of Materials (AI-BOM) generator according to CycloneDX ML-BOM principles.

Generates a machine-readable JSON inventory of all AI models, MCP servers,
developer coding agents, and AI browser extensions detected on the endpoint.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List


def generate_aibom(
    company: str,
    host: str,
    mcp_servers: List[Any],
    local_services: List[Any],
    browser_extensions: List[Any],
    process_findings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Emit CycloneDX ML-BOM style JSON document for the endpoint."""
    now = datetime.now(timezone.utc).isoformat()
    serial_number = f"urn:uuid:{uuid.uuid4()}"

    components: List[Dict[str, Any]] = []

    # 1. MCP Server Components
    for s in mcp_servers:
        components.append({
            "type": "application",
            "bom-ref": f"mcp:{s.client.lower()}:{s.name.lower()}",
            "name": f"MCP Server: {s.name}",
            "group": f"MCP Client ({s.client})",
            "version": "local",
            "description": f"Command: {s.command} {' '.join(s.args)}",
            "properties": [
                {"name": "mcp:config_path", "value": s.config_path},
                {"name": "mcp:env_keys", "value": ",".join(s.env_keys)},
                {"name": "governance:approved", "value": str(s.is_approved).lower()},
            ],
        })

    # 2. Local AI Services & CLIs
    for ls in local_services:
        c_type = "machine-learning-model" if ls.service_type in ["port", "cache"] else "application"
        components.append({
            "type": c_type,
            "bom-ref": f"local-ai:{ls.service_type}:{ls.name.lower().replace(' ', '-')}",
            "name": ls.name,
            "group": "Local AI Runtime",
            "version": "local",
            "description": ls.details,
            "properties": [
                {"name": "service_type", "value": ls.service_type},
                {"name": "governance:approved", "value": str(ls.is_approved).lower()},
                {"name": "risk", "value": ls.risk},
            ],
        })

    # 3. Browser Extensions
    for ext in browser_extensions:
        components.append({
            "type": "application",
            "bom-ref": f"extension:{ext.browser.lower()}:{ext.extension_id}",
            "name": f"Browser AI: {ext.name}",
            "group": f"{ext.browser} Extension",
            "version": ext.version,
            "description": f"Extension ID: {ext.extension_id}",
            "properties": [
                {"name": "extension:path", "value": ext.path},
                {"name": "governance:known_ai", "value": str(ext.is_known_ai).lower()},
            ],
        })

    # 4. Running Process Tools
    for proc in process_findings:
        components.append({
            "type": "application",
            "bom-ref": f"process:{proc.get('tool','unknown').lower()}",
            "name": f"Process: {proc.get('tool', 'unknown')}",
            "group": "Active Process Table",
            "version": "runtime",
            "description": str(proc.get("evidence", "")),
            "properties": [
                {"name": "governance:risk", "value": str(proc.get("risk", "medium"))},
            ],
        })

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial_number,
        "version": 1,
        "metadata": {
            "timestamp": now,
            "tools": [
                {
                    "vendor": "ShadowAudit",
                    "name": "shadow-audit-engine",
                    "version": "0.2.0",
                }
            ],
            "component": {
                "type": "device",
                "name": host,
                "description": f"Endpoint host inventory for {company}",
            },
            "manufacture": {
                "name": company,
            },
        },
        "components": components,
    }
