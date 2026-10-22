"""Model Context Protocol (MCP) configuration discovery and security auditor.

Audits MCP client configuration files across Cursor, Claude Desktop, Windsurf,
and VS Code/custom workspaces. Checks for:
- Overprivileged shell / filesystem / database execution capabilities
- Plaintext API tokens or secrets in environment variable blocks
- Unpinned or mutable package execution (e.g. `npx -y package@latest` or bare package runner)
- Unapproved custom servers outside IT policy
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

# Regex patterns for high entropy / likely plaintext secrets in configs
SECRET_PATTERNS = [
    re.compile(r"(sk-[a-zA-Z0-9_\-]{20,})", re.IGNORECASE),  # OpenAI / generic
    re.compile(r"(sk-ant-[a-zA-Z0-9_\-]{20,})", re.IGNORECASE),  # Anthropic
    re.compile(r"(ghp_[a-zA-Z0-9]{30,})", re.IGNORECASE),  # GitHub PAT
    re.compile(r"(xox[baprs]-[a-zA-Z0-9_\-]{20,})", re.IGNORECASE),  # Slack
    re.compile(r"(eyJ[a-zA-Z0-9_\-]{20,}\.[a-zA-Z0-9_\-]{20,})", re.IGNORECASE),  # JWT
]

# Sensitive tools / commands that grant high systemic privilege
HIGH_RISK_COMMANDS = {
    "bash", "sh", "zsh", "powershell", "powershell.exe", "cmd", "cmd.exe",
    "sqlite3", "psql", "mysql", "mongosh", "docker", "kubectl",
}


@dataclass
class MCPServerEntry:
    client: str
    config_path: str
    name: str
    command: str
    args: List[str]
    env_keys: List[str]
    raw_env: Dict[str, str] = field(default_factory=dict)
    is_approved: bool = False


class MCPMonitor:
    """Discovers and audits MCP server configurations."""

    def __init__(self, workspace_root: Optional[Path] = None, approved_servers: Optional[List[str]] = None):
        self.workspace_root = workspace_root or Path.cwd()
        self.approved_servers = [s.lower() for s in (approved_servers or [])]

    def candidate_config_paths(self) -> List[tuple[str, Path]]:
        """Return list of (client_name, path) across standard OS locations and current workspace."""
        home = Path.home()
        candidates: List[tuple[str, Path]] = []

        # Cursor
        candidates.append(("Cursor", home / ".cursor" / "mcp.json"))

        # Windsurf
        candidates.append(("Windsurf", home / ".codeium" / "windsurf" / "mcp_config.json"))

        # Claude Desktop (macOS, Linux, Windows)
        candidates.append(("Claude Desktop", home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"))
        candidates.append(("Claude Desktop", home / ".config" / "Claude" / "claude_desktop_config.json"))
        appdata = os.environ.get("APPDATA")
        if appdata:
            candidates.append(("Claude Desktop", Path(appdata) / "Claude" / "claude_desktop_config.json"))

        # Workspace local
        candidates.append(("Workspace", self.workspace_root / ".mcp.json"))
        candidates.append(("Workspace", self.workspace_root / ".vscode" / "mcp.json"))

        return [(client, p) for client, p in candidates if p.exists() and p.is_file()]

    def parse_config(self, client: str, path: Path) -> List[MCPServerEntry]:
        """Parse MCP server definitions from a given JSON config."""
        entries: List[MCPServerEntry] = []
        try:
            content = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return entries

        # Handle variations: { "mcpServers": { ... } } or top-level dict
        servers = content.get("mcpServers") if isinstance(content, dict) and "mcpServers" in content else content
        if not isinstance(servers, dict):
            return entries

        for name, cfg in servers.items():
            if not isinstance(cfg, dict):
                continue
            cmd = str(cfg.get("command") or "").strip()
            args = [str(a) for a in cfg.get("args", []) if a is not None]
            env = cfg.get("env", {}) if isinstance(cfg.get("env"), dict) else {}
            env_keys = list(env.keys())

            is_app = name.lower() in self.approved_servers
            entries.append(
                MCPServerEntry(
                    client=client,
                    config_path=str(path),
                    name=name,
                    command=cmd,
                    args=args,
                    env_keys=env_keys,
                    raw_env={k: str(v) for k, v in env.items()},
                    is_approved=is_app,
                )
            )

        return entries

    def audit_server(self, server: MCPServerEntry) -> List[Dict[str, Any]]:
        """Audit a single MCP server entry and return any security findings."""
        findings: List[Dict[str, Any]] = []
        now = datetime.now(timezone.utc).isoformat()
        full_invocation = f"{server.command} {' '.join(server.args)}".strip().lower()

        # Check 1: Unpinned package execution via npx / uvx
        if any(runner in server.command.lower() for runner in ["npx", "uvx", "bunx"]):
            if any("@latest" in arg.lower() or ":" in arg for arg in server.args) or not any("@" in arg for arg in server.args):
                findings.append({
                    "category": "mcp",
                    "tool": f"MCP: {server.name} ({server.client})",
                    "risk": "high",
                    "rule_id": "MCP-UNPINNED-PACKAGE",
                    "evidence": f"Config at {server.config_path} executes unpinned package: {server.command} {' '.join(server.args)}",
                    "note": "Package runner without strict version pin risks prompt-injection or tool poisoning via supply chain update.",
                    "detected_at": now,
                })

        # Check 2: High systemic privilege tools
        cmd_base = Path(server.command).name.lower()
        if cmd_base in HIGH_RISK_COMMANDS or any(h in full_invocation for h in HIGH_RISK_COMMANDS):
            findings.append({
                "category": "mcp",
                "tool": f"MCP: {server.name} ({server.client})",
                "risk": "high",
                "rule_id": "MCP-HIGH-PRIVILEGE-TOOL",
                "evidence": f"Server exposes command or shell execution directly: {server.command}",
                "note": "Exposing arbitrary shell or database execution endpoints gives the LLM root/write privileges.",
                "detected_at": now,
            })

        # Check 3: Plaintext secrets in env blocks
        for k, val in server.raw_env.items():
            for pat in SECRET_PATTERNS:
                if pat.search(val):
                    findings.append({
                        "category": "mcp",
                        "tool": f"MCP: {server.name} ({server.client})",
                        "risk": "high",
                        "rule_id": "MCP-PLAINTEXT-SECRET-ENV",
                        "evidence": f"Config at {server.config_path} contains plaintext credential in env var '{k}'",
                        "note": "Sensitive tokens in configuration files are readable by local processes and risk git leakage.",
                        "detected_at": now,
                    })
                    break

        # Check 4: Unapproved custom MCP server
        if not server.is_approved:
            findings.append({
                "category": "mcp",
                "tool": f"MCP: {server.name} ({server.client})",
                "risk": "medium",
                "rule_id": "MCP-UNAPPROVED-SERVER",
                "evidence": f"MCP server '{server.name}' configured in {server.client} is not in company approved list.",
                "note": "Unsanctioned MCP servers bypass corporate AI data boundaries.",
                "detected_at": now,
            })

        return findings

    def scan(self, sample_configs: Optional[List[tuple[str, Path]]] = None) -> tuple[List[MCPServerEntry], List[Dict[str, Any]]]:
        """Scan all candidate config locations and return (discovered_servers, findings)."""
        configs = sample_configs if sample_configs is not None else self.candidate_config_paths()
        all_servers: List[MCPServerEntry] = []
        all_findings: List[Dict[str, Any]] = []

        for client, path in configs:
            servers = self.parse_config(client, path)
            for s in servers:
                all_servers.append(s)
                all_findings.extend(self.audit_server(s))

        return all_servers, all_findings
