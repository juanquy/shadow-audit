"""Cross-platform user home directory discovery for elevated MDM agents.

When ShadowAudit runs as a standard user, scans are scoped to `Path.home()`.
When deployed via enterprise MDM (Windows NT AUTHORITY\\SYSTEM, macOS LaunchDaemon
root, or Linux systemd root), `Path.home()` resolves to a system service profile
(`/root`, `/var/root`, or `C:\\Windows\\System32\\config\\systemprofile`), which
would miss developer MCP configs, browser profiles, and local model caches.

`discover_user_homes()` safely enumerates active interactive user home directories
when running elevated (or when `SHADOW_AUDIT_SCAN_ALL_USERS=1` is set).
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import List

_SKIP_USER_DIRS = frozenset({
    "shared",
    "guest",
    "public",
    "default",
    "default user",
    "all users",
    "lost+found",
    ".localized",
})


def is_running_elevated() -> bool:
    """Return True if executing as root (POSIX) or SYSTEM/service profile (Windows)."""
    if os.environ.get("SHADOW_AUDIT_SCAN_ALL_USERS", "").strip() in ("1", "true", "yes"):
        return True
    if hasattr(os, "geteuid"):
        try:
            if os.geteuid() == 0:
                return True
        except Exception:
            pass
    if os.name == "nt":
        home_lower = str(Path.home()).lower()
        if "systemprofile" in home_lower or "localservice" in home_lower or "networkservice" in home_lower:
            return True
    return False


def discover_user_homes(extra_roots: List[Path] | None = None) -> List[Path]:
    """Return deduplicated list of user home directories to inspect."""
    homes: List[Path] = []
    seen: set[Path] = set()

    def _add(p: Path) -> None:
        try:
            resolved = p.resolve()
        except OSError:
            return
        if resolved not in seen and resolved.exists() and resolved.is_dir():
            seen.add(resolved)
            homes.append(resolved)

    _add(Path.home())

    if not is_running_elevated() and not extra_roots:
        return homes

    roots = list(extra_roots) if extra_roots is not None else []
    if extra_roots is None:
        if os.name == "nt":
            sys_drive = os.environ.get("SystemDrive", "C:")
            roots.append(Path(f"{sys_drive}\\Users"))
        else:
            roots.extend([Path("/home"), Path("/Users")])

    for root in roots:
        if not (root.exists() and root.is_dir()):
            continue
        try:
            for entry in sorted(root.iterdir()):
                if entry.name.startswith(".") or entry.name.lower() in _SKIP_USER_DIRS:
                    continue
                if entry.is_dir() and not entry.is_symlink():
                    _add(entry)
        except OSError:
            continue

    return homes
