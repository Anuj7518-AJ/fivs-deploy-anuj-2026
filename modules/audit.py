"""Security Audit Log module for File Integrity Verification System (FIVS)."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from database.database import db_session


def current_timestamp() -> str:
    """Return a clean ISO-like local timestamp string (YYYY-MM-DD HH:MM:SS)."""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def log_event(
    event_type: str,
    result: str,
    file_path: Optional[str] = None,
    previous_hash: Optional[str] = None,
    current_hash: Optional[str] = None,
    explanation: str = "",
    event_timestamp: Optional[str] = None,
    db_path: Optional[Union[str, Path]] = None,
) -> int:
    """Insert a security audit event into SQLite and return its event ID."""
    timestamp = event_timestamp or current_timestamp()
    with db_session(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO AuditLogs (
                event_type, file_path, previous_hash, current_hash,
                result, explanation, event_timestamp
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_type,
                file_path,
                previous_hash,
                current_hash,
                result,
                explanation,
                timestamp,
            ),
        )
        return int(cursor.lastrowid)


def get_audit_logs(
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    event_type: Optional[str] = None,
    file_query: Optional[str] = None,
    status_query: Optional[str] = None,
    limit: int = 500,
    db_path: Optional[Union[str, Path]] = None,
) -> List[Dict[str, Any]]:
    """Query audit log records with optional date, event type, file, and status filters."""
    clauses = ["1=1"]
    params: List[Any] = []

    if date_from:
        clauses.append("substr(event_timestamp, 1, 10) >= ?")
        params.append(date_from.strip())
    if date_to:
        clauses.append("substr(event_timestamp, 1, 10) <= ?")
        params.append(date_to.strip())
    if event_type and event_type.upper() != "ALL":
        clauses.append("event_type = ?")
        params.append(event_type.strip())
    if file_query:
        clauses.append("LOWER(COALESCE(file_path, '')) LIKE ?")
        params.append(f"%{file_query.strip().lower()}%")
    if status_query and status_query.upper() != "ALL":
        clauses.append("UPPER(result) LIKE ?")
        params.append(f"%{status_query.strip().upper()}%")

    where_sql = " AND ".join(clauses)
    params.append(max(1, min(limit, 5000)))

    with db_session(db_path) as conn:
        rows = conn.execute(
            f"""
            SELECT id, event_type, file_path, previous_hash, current_hash,
                   result, explanation, event_timestamp
            FROM AuditLogs
            WHERE {where_sql}
            ORDER BY id DESC
            LIMIT ?
            """,
            params,
        ).fetchall()
    return [dict(row) for row in rows]


def get_distinct_event_types(
    db_path: Optional[Union[str, Path]] = None,
) -> List[str]:
    """Return sorted distinct event types currently present in AuditLogs."""
    with db_session(db_path) as conn:
        rows = conn.execute(
            "SELECT DISTINCT event_type FROM AuditLogs ORDER BY event_type ASC"
        ).fetchall()
    return [row["event_type"] for row in rows]
