"""SQLite database initialization and connection management for FIVS."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Optional, Union

import config


def resolve_db_path(db_path: Optional[Union[str, Path]] = None) -> Path:
    """Resolve the database file path and ensure its parent directory exists."""
    path = Path(db_path) if db_path is not None else Path(config.DATABASE_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def get_connection(db_path: Optional[Union[str, Path]] = None) -> sqlite3.Connection:
    """Create a configured SQLite connection with foreign keys enabled."""
    resolved = resolve_db_path(db_path)
    conn = sqlite3.connect(str(resolved), timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


@contextmanager
def db_session(db_path: Optional[Union[str, Path]] = None) -> Iterator[sqlite3.Connection]:
    """Context manager yielding a SQLite connection with commit/rollback safety."""
    conn = get_connection(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Optional[Union[str, Path]] = None) -> Path:
    """Initialize all FIVS database tables and indexes if they do not exist."""
    resolved = resolve_db_path(db_path)
    with db_session(resolved) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS Baselines (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                baseline_name TEXT NOT NULL UNIQUE,
                root_directory TEXT NOT NULL,
                hash_algorithm TEXT NOT NULL DEFAULT 'SHA-256',
                scan_mode TEXT NOT NULL DEFAULT 'directory',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS BaselineFiles (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                baseline_id INTEGER NOT NULL,
                relative_path TEXT NOT NULL,
                file_name TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                modified_time TEXT NOT NULL,
                hash_value TEXT NOT NULL,
                FOREIGN KEY (baseline_id) REFERENCES Baselines(id) ON DELETE CASCADE,
                UNIQUE (baseline_id, relative_path)
            );

            CREATE TABLE IF NOT EXISTS VerificationRuns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                baseline_id INTEGER NOT NULL,
                scan_started_at TEXT NOT NULL,
                scan_completed_at TEXT NOT NULL,
                total_files INTEGER NOT NULL DEFAULT 0,
                unchanged_count INTEGER NOT NULL DEFAULT 0,
                modified_count INTEGER NOT NULL DEFAULT 0,
                missing_count INTEGER NOT NULL DEFAULT 0,
                new_file_count INTEGER NOT NULL DEFAULT 0,
                error_count INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (baseline_id) REFERENCES Baselines(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS VerificationResults (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                verification_run_id INTEGER NOT NULL,
                file_path TEXT NOT NULL,
                file_name TEXT NOT NULL DEFAULT '',
                baseline_hash TEXT,
                current_hash TEXT,
                baseline_size INTEGER,
                current_size INTEGER,
                baseline_modified_time TEXT,
                current_modified_time TEXT,
                integrity_status TEXT NOT NULL,
                review_status TEXT NOT NULL DEFAULT 'Pending Review',
                explanation TEXT NOT NULL DEFAULT '',
                verified_at TEXT NOT NULL,
                FOREIGN KEY (verification_run_id) REFERENCES VerificationRuns(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS AuditLogs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                file_path TEXT,
                previous_hash TEXT,
                current_hash TEXT,
                result TEXT NOT NULL,
                explanation TEXT NOT NULL DEFAULT '',
                event_timestamp TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_baseline_files_baseline_id
                ON BaselineFiles(baseline_id);

            CREATE INDEX IF NOT EXISTS idx_verification_runs_baseline_id
                ON VerificationRuns(baseline_id);

            CREATE INDEX IF NOT EXISTS idx_verification_results_run_id
                ON VerificationResults(verification_run_id);

            CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp
                ON AuditLogs(event_timestamp DESC);

            CREATE INDEX IF NOT EXISTS idx_audit_logs_event_type
                ON AuditLogs(event_type);
            """
        )
    return resolved
