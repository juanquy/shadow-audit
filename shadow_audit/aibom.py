"""AI Bill of Materials (AI-BOM) generator according to CycloneDX ML-BOM principles.

Generates a machine-readable JSON inventory of all AI models, MCP servers,
developer coding agents, and AI browser extensions detected on the endpoint.
"""
from __future__ import annotations

import json
import uuid
from typing import Any, Dict, List, Optional

from . import __version__

# Fixed namespace UUID for content-addressed AI-BOM serial generation (UUIDv5)
AIBOM_NAMESPACE = uuid.UUID("a3b8c0e2-6f14-4d89-9a25-8e7c1f03d5b7")
CANONICAL_AIBOM_TIMESTAMP = "2026-10-22T00:00:00Z"


def generate_aibom(
    company: str,
    host: str,
    mcp_servers: List[Any],
    local_services: List[Any],
    browser_extensions: List[Any],
    process_findings: List[Dict[str, Any]],
    timestamp: Optional[str] = None,
    software_assets: Optional[List[Any]] = None,
) -> Dict[str, Any]:
    """Emit CycloneDX ML-BOM style JSON document for the endpoint."""
    bom_timestamp = timestamp or CANONICAL_AIBOM_TIMESTAMP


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

    # 5. Optional Software & Runtime Version Assets (Read-Only CVE Inventory)
    if software_assets:
        sorted_assets = sorted(
            software_assets,
            key=lambda a: (
                str(getattr(a, "vendor", a.get("vendor", "")) if isinstance(a, dict) else getattr(a, "vendor", "")).lower(),
                str(getattr(a, "product", a.get("product", "")) if isinstance(a, dict) else getattr(a, "product", "")).lower(),
                str(getattr(a, "version", a.get("version", "")) if isinstance(a, dict) else getattr(a, "version", "")),
            ),
        )
        for asset in sorted_assets:
            vendor = str(asset.get("vendor", "") if isinstance(asset, dict) else getattr(asset, "vendor", ""))
            product = str(asset.get("product", "") if isinstance(asset, dict) else getattr(asset, "product", ""))
            version = str(asset.get("version", "") if isinstance(asset, dict) else getattr(asset, "version", ""))
            asset_type = str(asset.get("asset_type", "library") if isinstance(asset, dict) else getattr(asset, "asset_type", "library"))
            port = int(asset.get("listening_port", 0) if isinstance(asset, dict) else getattr(asset, "listening_port", 0))
            c_type = "library" if asset_type in ("python_lib", "mcp_package") else "application"
            slug = f"{vendor}:{product}:{version}".lower().replace(" ", "-")
            components.append({
                "type": c_type,
                "bom-ref": f"runtime:{slug}",
                "name": product,
                "group": vendor or "Endpoint Runtime",
                "version": version,
                "description": f"Read-only {asset_type} inventory ({vendor} {product} {version})",
                "properties": [
                    {"name": "runtime:asset_type", "value": asset_type},
                    {"name": "runtime:listening_port", "value": str(port)},
                ],
            })

    # Content-addressed serial number derived from canonical components
    canonical_components = json.dumps(components, sort_keys=True)
    serial_number = f"urn:uuid:{uuid.uuid5(AIBOM_NAMESPACE, canonical_components)}"

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial_number,
        "version": 1,
        "metadata": {
            "timestamp": bom_timestamp,
            "tools": [
                {
                    "vendor": "ShadowAudit",
                    "name": "shadow-audit-engine",
                    "version": __version__,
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
