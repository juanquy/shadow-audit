"""Zero-dependency SQLite (WAL mode) persistence engine for ShadowAudit Central Appliance.

Provides ACID-compliant, thread-safe fleet drop history, host timeline tracking,
and consolidation audit records using Python's built-in sqlite3 module.
Operates 100% locally / air-gapped alongside flat audit drop files for CLI compatibility.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

DEFAULT_DB_PATH = Path("appliance_state") / "shadow_audit.db"


class ApplianceDB:
    """Thread-safe SQLite WAL storage backend for fleet telemetry and history."""

    def __init__(self, db_path: Optional[Path] = None) -> None:
        self.db_path = Path(db_path) if db_path else DEFAULT_DB_PATH
        self._lock = threading.RLock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._lock:
            with self._connect() as conn:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS host_drops (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        host TEXT NOT NULL,
                        company TEXT NOT NULL,
                        received_at TEXT NOT NULL,
                        generated_at TEXT NOT NULL,
                        findings_count INTEGER NOT NULL,
                        high_count INTEGER NOT NULL,
                        medium_count INTEGER NOT NULL,
                        low_count INTEGER NOT NULL,
                        payload_json TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_host_drops_host_time
                        ON host_drops(host, received_at DESC);

                    CREATE TABLE IF NOT EXISTS latest_hosts (
                        host TEXT PRIMARY KEY,
                        company TEXT NOT NULL,
                        last_seen_at TEXT NOT NULL,
                        findings_count INTEGER NOT NULL,
                        high_count INTEGER NOT NULL,
                        medium_count INTEGER NOT NULL,
                        low_count INTEGER NOT NULL,
                        payload_json TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS consolidation_runs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        consolidated_at TEXT NOT NULL,
                        hosts_count INTEGER NOT NULL,
                        total_findings INTEGER NOT NULL,
                        compliance_status TEXT NOT NULL,
                        sha256_fleet_seal TEXT NOT NULL
                    );
                    """
                )

    def record_drop(self, host: str, data: Dict[str, Any]) -> int:
        """Persist an incoming workstation audit drop in history and latest-state tables."""
        now = datetime.now(timezone.utc).isoformat()
        company = str(data.get("company") or "Unnamed org")
        generated_at = str(data.get("generated_at") or now)
        findings = data.get("findings") or []
        summary = data.get("summary") or {}
        findings_count = int(summary.get("total_findings", len(findings)))
        high_count = int(summary.get("high", sum(1 for f in findings if f.get("risk") == "high")))
        medium_count = int(summary.get("medium", sum(1 for f in findings if f.get("risk") == "medium")))
        low_count = int(summary.get("low", sum(1 for f in findings if f.get("risk") == "low")))
        payload_json = json.dumps(data, sort_keys=True)

        with self._lock:
            with self._connect() as conn:
                cur = conn.execute(
                    """
                    INSERT INTO host_drops
                        (host, company, received_at, generated_at, findings_count, high_count, medium_count, low_count, payload_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (host, company, now, generated_at, findings_count, high_count, medium_count, low_count, payload_json),
                )
                conn.execute(
                    """
                    INSERT INTO latest_hosts
                        (host, company, last_seen_at, findings_count, high_count, medium_count, low_count, payload_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(host) DO UPDATE SET
                        company = excluded.company,
                        last_seen_at = excluded.last_seen_at,
                        findings_count = excluded.findings_count,
                        high_count = excluded.high_count,
                        medium_count = excluded.medium_count,
                        low_count = excluded.low_count,
                        payload_json = excluded.payload_json
                    """,
                    (host, company, now, findings_count, high_count, medium_count, low_count, payload_json),
                )
                return int(cur.lastrowid or 0)

    def list_latest_hosts(self) -> List[Dict[str, Any]]:
        """Return latest summary record for every enrolled workstation."""
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    """
                    SELECT host, company, last_seen_at, findings_count, high_count, medium_count, low_count
                    FROM latest_hosts
                    ORDER BY high_count DESC, findings_count DESC, host ASC
                    """
                ).fetchall()
                return [dict(r) for r in rows]

    def get_host_history(self, host: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        """Return chronological drop history for a specific host or the entire fleet."""
        safe_limit = max(1, min(1000, int(limit)))
        with self._lock:
            with self._connect() as conn:
                if host:
                    rows = conn.execute(
                        """
                        SELECT id, host, company, received_at, generated_at, findings_count, high_count, medium_count, low_count
                        FROM host_drops
                        WHERE host = ?
                        ORDER BY id DESC
                        LIMIT ?
                        """,
                        (host, safe_limit),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        """
                        SELECT id, host, company, received_at, generated_at, findings_count, high_count, medium_count, low_count
                        FROM host_drops
                        ORDER BY id DESC
                        LIMIT ?
                        """,
                        (safe_limit,),
                    ).fetchall()
                return [dict(r) for r in rows]

    def record_consolidation(
        self,
        hosts_count: int,
        total_findings: int,
        compliance_status: str,
        sha256_fleet_seal: str,
    ) -> int:
        """Record a master fleet consolidation event and its deterministic SHA-256 seal."""
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            with self._connect() as conn:
                cur = conn.execute(
                    """
                    INSERT INTO consolidation_runs
                        (consolidated_at, hosts_count, total_findings, compliance_status, sha256_fleet_seal)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (now, hosts_count, total_findings, compliance_status, sha256_fleet_seal),
                )
                return int(cur.lastrowid or 0)

    def list_consolidations(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Return recent fleet consolidation seal runs."""
        safe_limit = max(1, min(500, int(limit)))
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    """
                    SELECT id, consolidated_at, hosts_count, total_findings, compliance_status, sha256_fleet_seal
                    FROM consolidation_runs
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (safe_limit,),
                ).fetchall()
                return [dict(r) for r in rows]

    def get_stats(self) -> Dict[str, Any]:
        """Return SQLite engine health and row statistics."""
        with self._lock:
            with self._connect() as conn:
                journal_mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
                unique_hosts = conn.execute("SELECT COUNT(*) FROM latest_hosts;").fetchone()[0]
                total_drops = conn.execute("SELECT COUNT(*) FROM host_drops;").fetchone()[0]
                total_runs = conn.execute("SELECT COUNT(*) FROM consolidation_runs;").fetchone()[0]
                return {
                    "engine": "sqlite3",
                    "journal_mode": str(journal_mode),
                    "db_path": str(self.db_path),
                    "unique_hosts": int(unique_hosts),
                    "total_drops_recorded": int(total_drops),
                    "total_consolidations": int(total_runs),
                }
