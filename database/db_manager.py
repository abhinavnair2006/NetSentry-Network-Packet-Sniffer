"""SQLite database manager for NetSentry sessions, packets, alerts, and analysis history."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence

from config.settings import DB_PATH
from core.packet_analyzer import PacketRecord
from core.threat_detector import ThreatAlert
from utils.helpers import now_utc_iso


class DatabaseManager:
    """Lightweight SQLite persistence layer for NetSentry."""

    def __init__(self, db_path: Path | str = DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_name TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    interface_or_file TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    packet_count INTEGER NOT NULL DEFAULT 0,
                    total_bytes INTEGER NOT NULL DEFAULT 0,
                    threat_score INTEGER NOT NULL DEFAULT 0,
                    risk_level TEXT NOT NULL DEFAULT 'Low',
                    is_simulated INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS packets (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id INTEGER,
                    packet_number INTEGER NOT NULL,
                    timestamp REAL NOT NULL,
                    timestamp_str TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT NOT NULL,
                    src_port INTEGER,
                    dst_port INTEGER,
                    protocol TEXT NOT NULL,
                    transport_protocol TEXT NOT NULL,
                    size INTEGER NOT NULL,
                    tcp_flags TEXT,
                    dns_query TEXT,
                    direction TEXT,
                    is_simulated INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY,
                    session_id INTEGER,
                    timestamp REAL NOT NULL,
                    timestamp_str TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    destination_ip TEXT NOT NULL,
                    alert_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    recommended_steps TEXT NOT NULL,
                    rule_key TEXT NOT NULL,
                    is_simulated INTEGER NOT NULL DEFAULT 0,
                    reviewed INTEGER NOT NULL DEFAULT 0,
                    reviewed_at TEXT,
                    notes TEXT DEFAULT '',
                    FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE SET NULL
                );

                CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
                CREATE INDEX IF NOT EXISTS idx_alerts_src_ip ON alerts(source_ip);
                CREATE INDEX IF NOT EXISTS idx_packets_session ON packets(session_id);
                """
            )

    def create_session(
        self,
        session_name: str,
        mode: str,
        interface_or_file: str,
        packet_count: int = 0,
        total_bytes: int = 0,
        threat_score: int = 0,
        risk_level: str = "Low",
        is_simulated: bool = False,
    ) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO sessions (
                    session_name, mode, interface_or_file, started_at,
                    packet_count, total_bytes, threat_score, risk_level, is_simulated
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_name,
                    mode,
                    interface_or_file,
                    now_utc_iso(),
                    packet_count,
                    total_bytes,
                    threat_score,
                    risk_level,
                    1 if is_simulated else 0,
                ),
            )
            return int(cur.lastrowid)

    def save_packets(self, session_id: int, packets: Sequence[PacketRecord], max_rows: int = 2000) -> int:
        """Persist up to max_rows packet metadata records for a session."""
        subset = packets[-max_rows:] if len(packets) > max_rows else packets
        rows = [
            (
                session_id,
                p.packet_number,
                p.timestamp,
                p.timestamp_str,
                p.src_ip,
                p.dst_ip,
                p.src_port,
                p.dst_port,
                p.protocol,
                p.transport_protocol,
                p.size,
                p.tcp_flags,
                p.dns_query,
                p.direction,
                1 if p.is_simulated else 0,
            )
            for p in subset
        ]
        with self._connect() as conn:
            conn.executemany(
                """
                INSERT INTO packets (
                    session_id, packet_number, timestamp, timestamp_str,
                    src_ip, dst_ip, src_port, dst_port, protocol,
                    transport_protocol, size, tcp_flags, dns_query, direction, is_simulated
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
        return len(rows)

    def upsert_alerts(self, alerts: Sequence[ThreatAlert], session_id: Optional[int] = None) -> int:
        """Insert new alerts while preserving existing reviewed status and notes."""
        if not alerts:
            return 0
        with self._connect() as conn:
            for alert in alerts:
                conn.execute(
                    """
                    INSERT INTO alerts (
                        alert_id, session_id, timestamp, timestamp_str,
                        source_ip, destination_ip, alert_type, severity,
                        reason, recommended_steps, rule_key, is_simulated, reviewed
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(alert_id) DO UPDATE SET
                        session_id = COALESCE(excluded.session_id, alerts.session_id),
                        timestamp = excluded.timestamp,
                        timestamp_str = excluded.timestamp_str,
                        reason = excluded.reason,
                        severity = excluded.severity
                    """,
                    (
                        alert.alert_id,
                        session_id,
                        alert.timestamp,
                        alert.timestamp_str,
                        alert.source_ip,
                        alert.destination_ip,
                        alert.alert_type,
                        alert.severity,
                        alert.reason,
                        alert.recommended_steps,
                        alert.rule_key,
                        1 if alert.is_simulated else 0,
                        1 if alert.reviewed else 0,
                    ),
                )
        return len(alerts)

    def get_alerts(
        self,
        severity: str = "All",
        ip_query: str = "",
        reviewed_filter: str = "All",
    ) -> List[Dict[str, Any]]:
        """Retrieve stored alerts with optional severity, IP, and review filters."""
        clauses = []
        params: List[Any] = []
        if severity and severity != "All":
            clauses.append("severity = ?")
            params.append(severity)
        if ip_query and ip_query.strip():
            like_q = f"%{ip_query.strip()}%"
            clauses.append("(source_ip LIKE ? OR destination_ip LIKE ?)")
            params.extend([like_q, like_q])
        if reviewed_filter == "Unreviewed":
            clauses.append("reviewed = 0")
        elif reviewed_filter == "Reviewed":
            clauses.append("reviewed = 1")

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM alerts {where_sql} ORDER BY timestamp DESC",
                params,
            ).fetchall()
            return [dict(r) for r in rows]

    def set_alert_reviewed(self, alert_id: str, reviewed: bool = True, notes: str = "") -> None:
        """Mark an alert as reviewed or unreviewed with optional analyst notes."""
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE alerts
                SET reviewed = ?, reviewed_at = ?, notes = CASE WHEN ? != '' THEN ? ELSE notes END
                WHERE alert_id = ?
                """,
                (1 if reviewed else 0, now_utc_iso() if reviewed else None, notes, notes, alert_id),
            )

    def delete_alert(self, alert_id: str) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM alerts WHERE alert_id = ?", (alert_id,))

    def clear_alerts(self) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM alerts")

    def get_sessions(self, limit: int = 25) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM sessions ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]
