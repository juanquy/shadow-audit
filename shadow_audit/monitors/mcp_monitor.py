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

from .user_homes import discover_user_homes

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

# Strict semver/version pin pattern for npm packages (handles @scope/pkg@1.2.3 and pkg@1.2.3)
_NPM_PINNED_RE = re.compile(r"^(?:@[^/\s]+/)?[^@\s]+@\d+(?:\.\d+)*(?:-[0-9A-Za-z.-]+)?$")
_UVX_PINNED_RE = re.compile(r"^[A-Za-z0-9_.-]+(?:==|@)\d+(?:\.\d+)*(?:[A-Za-z0-9.-]+)?$")
_MUTABLE_TAGS = ("@latest", "@next", "@canary", "@beta", "@alpha", ":latest")


def _extract_runner_package_arg(args: List[str]) -> Optional[str]:
    """Return the package specifier argument passed to npx/uvx/bunx (skipping CLI flags)."""
    skip_next = False
    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if arg in ("-p", "--package", "--from"):
            # Next arg IS the package name
            continue
        if arg in ("--prefix", "--cache", "--python", "-C"):
            skip_next = True
            continue
        if arg.startswith("-"):
            continue
        return arg
    return None


def _is_unpinned_runner_invocation(command: str, args: List[str]) -> bool:
    """Return True if an npx/uvx/bunx invocation runs an unpinned or mutable package."""
    cmd_lower = Path(command).name.lower()
    if cmd_lower not in ("npx", "npx.cmd", "uvx", "uvx.exe", "bunx", "bunx.exe"):
        return False

    pkg = _extract_runner_package_arg(args)
    if not pkg:
        return True

    pkg_lower = pkg.lower()
    if any(tag in pkg_lower for tag in _MUTABLE_TAGS):
        return True

    if cmd_lower.startswith("uvx"):
        return _UVX_PINNED_RE.match(pkg) is None
    return _NPM_PINNED_RE.match(pkg) is None


def _invokes_high_risk_command(command: str, args: List[str]) -> bool:
    """Token-aware check for high-privilege shells/CLIs (avoids false positives like 'sh' in 'dashboard')."""
    cmd_base = Path(command).name.lower()
    if cmd_base in HIGH_RISK_COMMANDS:
        return True
    for arg in args:
        token = arg.strip().strip("\"'")
        if not token:
            continue
        # Check exact executable basename (e.g., '/bin/bash', 'docker') without substring matching paths
        if Path(token).name.lower() in HIGH_RISK_COMMANDS and not token.startswith(("-", "@")):
            # Avoid matching generic directory names unless it's a direct executable path or bare command
            if "/" not in token and "\\" not in token:
                return True
            if token.startswith(("/bin/", "/usr/bin/", "/usr/local/bin/", "C:\\Windows\\System32\\")):
                return True
    return False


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
        """Return list of (client_name, path) across OS user homes and current workspace."""
        candidates: List[tuple[str, Path]] = []

        for home in discover_user_homes():
            # Cursor
            candidates.append(("Cursor", home / ".cursor" / "mcp.json"))
            # Windsurf
            candidates.append(("Windsurf", home / ".codeium" / "windsurf" / "mcp_config.json"))
            # Claude Desktop (macOS, Linux, Windows Roaming AppData)
            candidates.append(("Claude Desktop", home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"))
            candidates.append(("Claude Desktop", home / ".config" / "Claude" / "claude_desktop_config.json"))
            candidates.append(("Claude Desktop", home / "AppData" / "Roaming" / "Claude" / "claude_desktop_config.json"))

        appdata = os.environ.get("APPDATA")
        if appdata:
            candidates.append(("Claude Desktop", Path(appdata) / "Claude" / "claude_desktop_config.json"))

        # Workspace local
        candidates.append(("Workspace", self.workspace_root / ".mcp.json"))
        candidates.append(("Workspace", self.workspace_root / ".vscode" / "mcp.json"))

        deduped: List[tuple[str, Path]] = []
        seen: set[Path] = set()
        for client, p in candidates:
            try:
                if p.exists() and p.is_file():
                    resolved = p.resolve()
                    if resolved not in seen:
                        seen.add(resolved)
                        deduped.append((client, p))
            except OSError:
                continue
        return deduped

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

        # Check 1: Unpinned package execution via npx / uvx / bunx
        if _is_unpinned_runner_invocation(server.command, server.args):
            findings.append({
                "category": "mcp",
                "tool": f"MCP: {server.name} ({server.client})",
                "risk": "high",
                "rule_id": "MCP-UNPINNED-PACKAGE",
                "evidence": f"Config at {server.config_path} executes unpinned package: {server.command} {' '.join(server.args)}",
                "note": "Package runner without strict version pin risks prompt-injection or tool poisoning via supply chain update.",
                "detected_at": now,
            })

        # Check 2: High systemic privilege tools (token-aware, no naive substring matches)
        if _invokes_high_risk_command(server.command, server.args):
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
