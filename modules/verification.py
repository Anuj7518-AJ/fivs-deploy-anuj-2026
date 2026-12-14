"""File integrity verification, comparison review, and recommendation module for FIVS."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Union

import config
from database.database import db_session
from modules.audit import current_timestamp, log_event
from modules.baseline import get_baseline
from modules.hashing import (
    calculate_file_hash,
    collect_files_in_directory,
    format_timestamp,
    inspect_and_hash_file,
)


def generate_recommendations(run_data: Dict[str, Any]) -> Dict[str, Any]:
    """Generate actionable security recommendations and educational guidance from scan counts."""
    modified = int(run_data.get("modified_count", 0) or 0)
    missing = int(run_data.get("missing_count", 0) or 0)
    new_files = int(run_data.get("new_file_count", 0) or 0)
    errors = int(run_data.get("error_count", 0) or 0)
    unchanged = int(run_data.get("unchanged_count", 0) or 0)

    items: List[Dict[str, str]] = []

    if modified > 0:
        items.append(
            {
                "severity": "warning",
                "category": "Modified Files Detected",
                "message": (
                    "File contents have changed since the baseline was created. "
                    "Review whether the modification was expected. Note that a hash mismatch "
                    "indicates a change in file contents, not necessarily malicious activity."
                ),
            }
        )

    if missing > 0:
        items.append(
            {
                "severity": "danger",
                "category": "Missing Files Detected",
                "message": (
                    "One or more files recorded in the baseline could not be located. "
                    "Check whether they were intentionally moved, renamed, or deleted."
                ),
            }
        )

    if new_files > 0:
        items.append(
            {
                "severity": "info",
                "category": "New Files Detected",
                "message": (
                    "Files exist in the monitored directory that are not included in the selected baseline. "
                    "Review their purpose and update or recreate the baseline only after verification."
                ),
            }
        )

    if errors > 0:
        items.append(
            {
                "severity": "danger",
                "category": "Verification Access Errors",
                "message": (
                    "Some files could not be read or hashed due to permissions, file locks, or filesystem restrictions. "
                    "Verify access permissions or run the audit with appropriate authorized privileges."
                ),
            }
        )

    if modified == 0 and missing == 0 and new_files == 0 and errors == 0 and unchanged > 0:
        items.append(
            {
                "severity": "success",
                "category": "Integrity Verified",
                "message": "All successfully checked files match their recorded baseline hashes.",
            }
        )
    elif modified == 0 and missing == 0 and new_files == 0 and errors > 0 and unchanged > 0:
        items.append(
            {
                "severity": "info",
                "category": "Partial Match",
                "message": "All successfully readable baseline files match their recorded baseline hashes.",
            }
        )

    if modified == 0 and missing == 0 and new_files == 0 and errors == 0:
        overall_summary = "PASS — All monitored files match the trusted baseline."
    elif missing > 0 or errors > 0 or modified > 0:
        overall_summary = "ATTENTION REQUIRED — Integrity discrepancies or access errors were detected."
    else:
        overall_summary = "REVIEW ADVISED — New unbaselined files were detected."

    education = (
        "How SHA-256 & File Integrity Verification Work: SHA-256 produces a fixed 256-bit (64-hex-character) "
        "cryptographic digest uniquely representing a file's exact byte sequence. Even a single-bit change "
        "produces a completely different digest (the avalanche effect). By comparing current file digests "
        "against an immutable trusted baseline, security auditors can detect modifications, deletions, "
        "and newly introduced files without executing or altering the monitored files."
    )

    return {
        "overall_summary": overall_summary,
        "recommendations": items,
        "education": education,
    }


def run_verification(
    baseline_id: int,
    db_path: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Execute a live file integrity verification scan against a saved baseline."""
    baseline = get_baseline(baseline_id, db_path=db_path)
    if not baseline:
        raise ValueError(f"Baseline ID {baseline_id} not found.")

    algorithm = baseline["hash_algorithm"]
    root_dir = Path(baseline["root_directory"])
    scan_started_at = current_timestamp()

    log_event(
        event_type="Integrity scan started",
        result="STARTED",
        file_path=str(root_dir),
        explanation=f"Started integrity scan using baseline '{baseline['baseline_name']}' ({algorithm}).",
        event_timestamp=scan_started_at,
        db_path=db_path,
    )

    baseline_map: Dict[str, Dict[str, Any]] = {
        entry["relative_path"]: entry for entry in baseline["files"]
    }

    results_to_store: List[Dict[str, Any]] = []
    audit_events_to_log: List[Dict[str, Any]] = []
    recorded_abs_paths: set[str] = set()

    unchanged_count = 0
    modified_count = 0
    missing_count = 0
    new_file_count = 0
    error_count = 0

    for rel_path, bf in baseline_map.items():
        expected_path = root_dir / Path(*rel_path.split("/"))
        recorded_abs_paths.add(str(expected_path).lower())
        verified_at = current_timestamp()

        try:
            exists = expected_path.exists()
        except (PermissionError, OSError) as exc:
            error_count += 1
            err_msg = f"Filesystem access error checking '{expected_path}': {exc}"
            results_to_store.append(
                {
                    "file_path": str(expected_path),
                    "file_name": bf["file_name"],
                    "baseline_hash": bf["hash_value"],
                    "current_hash": None,
                    "baseline_size": bf["file_size"],
                    "current_size": None,
                    "baseline_modified_time": bf["modified_time"],
                    "current_modified_time": None,
                    "integrity_status": "ERROR",
                    "review_status": "Pending Review",
                    "explanation": err_msg,
                    "verified_at": verified_at,
                }
            )
            audit_events_to_log.append(
                {
                    "event_type": "Verification error",
                    "file_path": str(expected_path),
                    "previous_hash": bf["hash_value"],
                    "current_hash": None,
                    "result": "ERROR",
                    "explanation": err_msg,
                    "event_timestamp": verified_at,
                }
            )
            continue

        if not exists:
            missing_count += 1
            msg = "File recorded in baseline could not be found at its expected location."
            results_to_store.append(
                {
                    "file_path": str(expected_path),
                    "file_name": bf["file_name"],
                    "baseline_hash": bf["hash_value"],
                    "current_hash": None,
                    "baseline_size": bf["file_size"],
                    "current_size": None,
                    "baseline_modified_time": bf["modified_time"],
                    "current_modified_time": None,
                    "integrity_status": "MISSING",
                    "review_status": "Pending Review",
                    "explanation": msg,
                    "verified_at": verified_at,
                }
            )
            audit_events_to_log.append(
                {
                    "event_type": "File missing",
                    "file_path": str(expected_path),
                    "previous_hash": bf["hash_value"],
                    "current_hash": None,
                    "result": "MISSING",
                    "explanation": msg,
                    "event_timestamp": verified_at,
                }
            )
            continue

        try:
            if not expected_path.is_file():
                raise OSError(f"Expected a file, but found non-file entry at '{expected_path}'.")
            stat_info = expected_path.stat()
            current_hash = calculate_file_hash(expected_path, algorithm)
            current_size = int(stat_info.st_size)
            current_mtime = format_timestamp(stat_info.st_mtime)
        except (PermissionError, OSError) as exc:
            error_count += 1
            err_msg = f"Unable to read or hash file: {exc}"
            results_to_store.append(
                {
                    "file_path": str(expected_path),
                    "file_name": bf["file_name"],
                    "baseline_hash": bf["hash_value"],
                    "current_hash": None,
                    "baseline_size": bf["file_size"],
                    "current_size": None,
                    "baseline_modified_time": bf["modified_time"],
                    "current_modified_time": None,
                    "integrity_status": "ERROR",
                    "review_status": "Pending Review",
                    "explanation": err_msg,
                    "verified_at": verified_at,
                }
            )
            audit_events_to_log.append(
                {
                    "event_type": "Verification error",
                    "file_path": str(expected_path),
                    "previous_hash": bf["hash_value"],
                    "current_hash": None,
                    "result": "ERROR",
                    "explanation": err_msg,
                    "event_timestamp": verified_at,
                }
            )
            continue

        if current_hash == bf["hash_value"]:
            unchanged_count += 1
            results_to_store.append(
                {
                    "file_path": str(expected_path),
                    "file_name": bf["file_name"],
                    "baseline_hash": bf["hash_value"],
                    "current_hash": current_hash,
                    "baseline_size": bf["file_size"],
                    "current_size": current_size,
                    "baseline_modified_time": bf["modified_time"],
                    "current_modified_time": current_mtime,
                    "integrity_status": "UNCHANGED",
                    "review_status": "Reviewed",
                    "explanation": "File hash matches the trusted baseline.",
                    "verified_at": verified_at,
                }
            )
        else:
            modified_count += 1
            msg = (
                "File contents have changed since the baseline was created "
                "(hash mismatch does not necessarily indicate malicious tampering)."
            )
            results_to_store.append(
                {
                    "file_path": str(expected_path),
                    "file_name": bf["file_name"],
                    "baseline_hash": bf["hash_value"],
                    "current_hash": current_hash,
                    "baseline_size": bf["file_size"],
                    "current_size": current_size,
                    "baseline_modified_time": bf["modified_time"],
                    "current_modified_time": current_mtime,
                    "integrity_status": "MODIFIED",
                    "review_status": "Pending Review",
                    "explanation": msg,
                    "verified_at": verified_at,
                }
            )
            audit_events_to_log.append(
                {
                    "event_type": "File modification detected",
                    "file_path": str(expected_path),
                    "previous_hash": bf["hash_value"],
                    "current_hash": current_hash,
                    "result": "MODIFIED",
                    "explanation": msg,
                    "event_timestamp": verified_at,
                }
            )

    # Detect newly added files when monitoring a directory
    if baseline.get("scan_mode", "directory") == "directory":
        try:
            dir_exists = root_dir.exists() and root_dir.is_dir()
        except (PermissionError, OSError) as exc:
            dir_exists = False
            error_count += 1
            verified_at = current_timestamp()
            err_msg = f"Cannot scan root directory '{root_dir}': {exc}"
            results_to_store.append(
                {
                    "file_path": str(root_dir),
                    "file_name": root_dir.name,
                    "baseline_hash": None,
                    "current_hash": None,
                    "baseline_size": None,
                    "current_size": None,
                    "baseline_modified_time": None,
                    "current_modified_time": None,
                    "integrity_status": "ERROR",
                    "review_status": "Pending Review",
                    "explanation": err_msg,
                    "verified_at": verified_at,
                }
            )
            audit_events_to_log.append(
                {
                    "event_type": "Verification error",
                    "file_path": str(root_dir),
                    "previous_hash": None,
                    "current_hash": None,
                    "result": "ERROR",
                    "explanation": err_msg,
                    "event_timestamp": verified_at,
                }
            )

        if dir_exists:
            found_files, walk_errors = collect_files_in_directory(root_dir)
            for err_path, err_msg in walk_errors:
                if str(err_path).lower() in recorded_abs_paths:
                    continue
                error_count += 1
                verified_at = current_timestamp()
                results_to_store.append(
                    {
                        "file_path": str(err_path),
                        "file_name": err_path.name,
                        "baseline_hash": None,
                        "current_hash": None,
                        "baseline_size": None,
                        "current_size": None,
                        "baseline_modified_time": None,
                        "current_modified_time": None,
                        "integrity_status": "ERROR",
                        "review_status": "Pending Review",
                        "explanation": f"Directory traversal error: {err_msg}",
                        "verified_at": verified_at,
                    }
                )
                audit_events_to_log.append(
                    {
                        "event_type": "Verification error",
                        "file_path": str(err_path),
                        "previous_hash": None,
                        "current_hash": None,
                        "result": "ERROR",
                        "explanation": err_msg,
                        "event_timestamp": verified_at,
                    }
                )

            resolved_root = root_dir.resolve()
            for found_path in found_files:
                try:
                    rel_found = found_path.resolve().relative_to(resolved_root).as_posix()
                except ValueError:
                    rel_found = found_path.name

                if rel_found in baseline_map:
                    continue

                verified_at = current_timestamp()
                try:
                    info = inspect_and_hash_file(found_path, algorithm, root_directory=resolved_root)
                    new_file_count += 1
                    msg = "File exists in the monitored directory but was not included in the selected baseline."
                    results_to_store.append(
                        {
                            "file_path": str(found_path),
                            "file_name": info["file_name"],
                            "baseline_hash": None,
                            "current_hash": info["hash_value"],
                            "baseline_size": None,
                            "current_size": info["file_size"],
                            "baseline_modified_time": None,
                            "current_modified_time": info["modified_time"],
                            "integrity_status": "NEW FILE",
                            "review_status": "Pending Review",
                            "explanation": msg,
                            "verified_at": verified_at,
                        }
                    )
                    audit_events_to_log.append(
                        {
                            "event_type": "New file detected",
                            "file_path": str(found_path),
                            "previous_hash": None,
                            "current_hash": info["hash_value"],
                            "result": "NEW FILE",
                            "explanation": msg,
                            "event_timestamp": verified_at,
                        }
                    )
                except (PermissionError, OSError) as exc:
                    error_count += 1
                    err_msg = f"Unbaselined file could not be read or hashed: {exc}"
                    results_to_store.append(
                        {
                            "file_path": str(found_path),
                            "file_name": found_path.name,
                            "baseline_hash": None,
                            "current_hash": None,
                            "baseline_size": None,
                            "current_size": None,
                            "baseline_modified_time": None,
                            "current_modified_time": None,
                            "integrity_status": "ERROR",
                            "review_status": "Pending Review",
                            "explanation": err_msg,
                            "verified_at": verified_at,
                        }
                    )
                    audit_events_to_log.append(
                        {
                            "event_type": "Verification error",
                            "file_path": str(found_path),
                            "previous_hash": None,
                            "current_hash": None,
                            "result": "ERROR",
                            "explanation": err_msg,
                            "event_timestamp": verified_at,
                        }
                    )

    scan_completed_at = current_timestamp()
    total_files = len(results_to_store)

    with db_session(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO VerificationRuns (
                baseline_id, scan_started_at, scan_completed_at,
                total_files, unchanged_count, modified_count,
                missing_count, new_file_count, error_count
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                baseline_id,
                scan_started_at,
                scan_completed_at,
                total_files,
                unchanged_count,
                modified_count,
                missing_count,
                new_file_count,
                error_count,
            ),
        )
        run_id = int(cursor.lastrowid)

        for item in results_to_store:
            conn.execute(
                """
                INSERT INTO VerificationResults (
                    verification_run_id, file_path, file_name,
                    baseline_hash, current_hash,
                    baseline_size, current_size,
                    baseline_modified_time, current_modified_time,
                    integrity_status, review_status, explanation, verified_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    item["file_path"],
                    item["file_name"],
                    item["baseline_hash"],
                    item["current_hash"],
                    item["baseline_size"],
                    item["current_size"],
                    item["baseline_modified_time"],
                    item["current_modified_time"],
                    item["integrity_status"],
                    item["review_status"],
                    item["explanation"],
                    item["verified_at"],
                ),
            )

    for evt in audit_events_to_log:
        log_event(
            event_type=evt["event_type"],
            result=evt["result"],
            file_path=evt["file_path"],
            previous_hash=evt["previous_hash"],
            current_hash=evt["current_hash"],
            explanation=evt["explanation"],
            event_timestamp=evt["event_timestamp"],
            db_path=db_path,
        )

    summary_note = (
        f"Completed scan #{run_id} on '{baseline['baseline_name']}': "
        f"{unchanged_count} unchanged, {modified_count} modified, "
        f"{missing_count} missing, {new_file_count} new, {error_count} error(s)."
    )
    log_event(
        event_type="Integrity scan completed",
        result="COMPLETED",
        file_path=str(root_dir),
        explanation=summary_note,
        event_timestamp=scan_completed_at,
        db_path=db_path,
    )

    run_data = get_verification_run(run_id, db_path=db_path)
    assert run_data is not None
    return run_data


def get_verification_run(
    run_id: int,
    db_path: Optional[Union[str, Path]] = None,
) -> Optional[Dict[str, Any]]:
    """Fetch a verification run with baseline metadata, file results, and recommendations."""
    with db_session(db_path) as conn:
        run_row = conn.execute(
            """
            SELECT
                vr.*,
                b.baseline_name,
                b.root_directory,
                b.hash_algorithm,
                b.created_at AS baseline_created_at
            FROM VerificationRuns vr
            JOIN Baselines b ON b.id = vr.baseline_id
            WHERE vr.id = ?
            """,
            (run_id,),
        ).fetchone()
        if not run_row:
            return None

        result_rows = conn.execute(
            """
            SELECT *
            FROM VerificationResults
            WHERE verification_run_id = ?
            ORDER BY
                CASE integrity_status
                    WHEN 'ERROR' THEN 1
                    WHEN 'MODIFIED' THEN 2
                    WHEN 'MISSING' THEN 3
                    WHEN 'NEW FILE' THEN 4
                    ELSE 5
                END,
                file_path ASC
            """,
            (run_id,),
        ).fetchall()

    run_dict = dict(run_row)
    run_dict["results"] = [dict(r) for r in result_rows]
    run_dict["recommendations_bundle"] = generate_recommendations(run_dict)
    return run_dict


def list_verification_runs(
    baseline_id: Optional[int] = None,
    limit: int = 50,
    db_path: Optional[Union[str, Path]] = None,
) -> List[Dict[str, Any]]:
    """List verification runs ordered from newest to oldest."""
    with db_session(db_path) as conn:
        if baseline_id is not None:
            rows = conn.execute(
                """
                SELECT vr.*, b.baseline_name, b.root_directory, b.hash_algorithm
                FROM VerificationRuns vr
                JOIN Baselines b ON b.id = vr.baseline_id
                WHERE vr.baseline_id = ?
                ORDER BY vr.id DESC
                LIMIT ?
                """,
                (baseline_id, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT vr.*, b.baseline_name, b.root_directory, b.hash_algorithm
                FROM VerificationRuns vr
                JOIN Baselines b ON b.id = vr.baseline_id
                ORDER BY vr.id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
    return [dict(r) for r in rows]


def get_latest_verification_run(
    db_path: Optional[Union[str, Path]] = None,
) -> Optional[Dict[str, Any]]:
    """Return the most recent verification run with results, or None if none exist."""
    with db_session(db_path) as conn:
        row = conn.execute(
            "SELECT id FROM VerificationRuns ORDER BY id DESC LIMIT 1"
        ).fetchone()
    if not row:
        return None
    return get_verification_run(int(row["id"]), db_path=db_path)


def update_result_review(
    result_id: int,
    review_status: str,
    explanation: str = "",
    db_path: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Update the review status and analyst explanation for a verification result."""
    cleaned_status = (review_status or "").strip()
    if cleaned_status not in config.REVIEW_STATUSES:
        raise ValueError(
            f"Invalid review status '{review_status}'. Must be one of: {', '.join(config.REVIEW_STATUSES)}"
        )
    cleaned_explanation = (explanation or "").strip()

    with db_session(db_path) as conn:
        existing = conn.execute(
            "SELECT * FROM VerificationResults WHERE id = ?",
            (result_id,),
        ).fetchone()
        if not existing:
            raise ValueError(f"Verification result ID {result_id} not found.")

        conn.execute(
            """
            UPDATE VerificationResults
            SET review_status = ?, explanation = ?
            WHERE id = ?
            """,
            (cleaned_status, cleaned_explanation, result_id),
        )
        updated = conn.execute(
            "SELECT * FROM VerificationResults WHERE id = ?",
            (result_id,),
        ).fetchone()

    log_event(
        event_type="File change reviewed",
        result=cleaned_status,
        file_path=existing["file_path"],
        previous_hash=existing["baseline_hash"],
        current_hash=existing["current_hash"],
        explanation=cleaned_explanation or f"Marked as {cleaned_status}.",
        db_path=db_path,
    )

    assert updated is not None
    return dict(updated)
