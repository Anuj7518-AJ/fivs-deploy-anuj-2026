"""Baseline creation, management, export, and import module for FIVS."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Union

import config
from database.database import db_session
from modules.audit import current_timestamp, log_event
from modules.hashing import (
    collect_files_in_directory,
    inspect_and_hash_file,
    normalize_algorithm,
    validate_existing_path,
)


def _common_root_for_files(file_paths: Sequence[Path]) -> Path:
    """Compute a common parent directory for a non-empty list of file paths."""
    if len(file_paths) == 1:
        return file_paths[0].parent
    parents = [str(p.parent) for p in file_paths]
    try:
        common = Path(os.path.commonpath(parents))
        return common
    except ValueError:
        # Different Windows drives: fall back to first file's parent
        return file_paths[0].parent


def create_baseline(
    baseline_name: str,
    target_path: Optional[Union[str, Path]] = None,
    selected_files: Optional[Sequence[Union[str, Path]]] = None,
    algorithm: str = config.DEFAULT_HASH_ALGORITHM,
    db_path: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Create and persist a trusted file integrity baseline."""
    cleaned_name = (baseline_name or "").strip()
    if not cleaned_name:
        raise ValueError("Baseline name is required.")
    if len(cleaned_name) > 120:
        raise ValueError("Baseline name must be 120 characters or fewer.")

    normalized_algo = normalize_algorithm(algorithm)

    with db_session(db_path) as conn:
        existing = conn.execute(
            "SELECT id FROM Baselines WHERE LOWER(baseline_name) = LOWER(?)",
            (cleaned_name,),
        ).fetchone()
        if existing:
            raise ValueError(f"A baseline named '{cleaned_name}' already exists.")

    file_targets: List[Path] = []
    skipped_errors: List[Dict[str, str]] = []
    scan_mode = "directory"
    root_dir: Path

    if selected_files:
        validated_files: List[Path] = []
        for raw_file in selected_files:
            resolved = validate_existing_path(raw_file)
            if not resolved.is_file():
                raise ValueError(f"Selected path is not a file: {resolved}")
            validated_files.append(resolved)
        if not validated_files:
            raise ValueError("No files were selected for baseline creation.")

        if target_path:
            root_candidate = validate_existing_path(target_path)
            root_dir = root_candidate if root_candidate.is_dir() else root_candidate.parent
        else:
            root_dir = _common_root_for_files(validated_files)
        file_targets = validated_files
        scan_mode = "files"
    elif target_path:
        resolved_target = validate_existing_path(target_path)
        if resolved_target.is_dir():
            root_dir = resolved_target
            scan_mode = "directory"
            file_targets, walk_errors = collect_files_in_directory(root_dir)
            for err_path, err_msg in walk_errors:
                skipped_errors.append({"file_path": str(err_path), "error": err_msg})
        elif resolved_target.is_file():
            root_dir = resolved_target.parent
            scan_mode = "files"
            file_targets = [resolved_target]
        else:
            raise ValueError(f"Unsupported path type: {resolved_target}")
    else:
        raise ValueError("Provide a folder path or select files to create a baseline.")

    hashed_entries: List[Dict[str, Any]] = []
    for fpath in file_targets:
        try:
            entry = inspect_and_hash_file(fpath, normalized_algo, root_directory=root_dir)
            hashed_entries.append(entry)
        except (PermissionError, OSError, ValueError) as exc:
            skipped_errors.append({"file_path": str(fpath), "error": str(exc)})

    if not hashed_entries:
        detail = skipped_errors[0]["error"] if skipped_errors else "Directory contains no files."
        raise ValueError(f"No readable files could be baselined: {detail}")

    created_at = current_timestamp()
    with db_session(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO Baselines (baseline_name, root_directory, hash_algorithm, scan_mode, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (cleaned_name, str(root_dir), normalized_algo, scan_mode, created_at),
        )
        baseline_id = int(cursor.lastrowid)

        for entry in hashed_entries:
            conn.execute(
                """
                INSERT INTO BaselineFiles (
                    baseline_id, relative_path, file_name, file_size, modified_time, hash_value
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    baseline_id,
                    entry["relative_path"],
                    entry["file_name"],
                    entry["file_size"],
                    entry["modified_time"],
                    entry["hash_value"],
                ),
            )

    explanation = (
        f"Baseline '{cleaned_name}' created with {len(hashed_entries)} file(s) "
        f"using {normalized_algo}."
    )
    if skipped_errors:
        explanation += f" ({len(skipped_errors)} unreadable file(s) skipped.)"

    log_event(
        event_type="Baseline created",
        result="SUCCESS",
        file_path=str(root_dir),
        explanation=explanation,
        event_timestamp=created_at,
        db_path=db_path,
    )

    baseline = get_baseline(baseline_id, db_path=db_path)
    assert baseline is not None
    baseline["skipped_errors"] = skipped_errors
    return baseline


def list_baselines(db_path: Optional[Union[str, Path]] = None) -> List[Dict[str, Any]]:
    """Return all baselines with file counts and latest verification timestamps."""
    with db_session(db_path) as conn:
        rows = conn.execute(
            """
            SELECT
                b.id,
                b.baseline_name,
                b.root_directory,
                b.hash_algorithm,
                b.scan_mode,
                b.created_at,
                COUNT(DISTINCT bf.id) AS file_count,
                (
                    SELECT MAX(vr.scan_completed_at)
                    FROM VerificationRuns vr
                    WHERE vr.baseline_id = b.id
                ) AS last_verified_at
            FROM Baselines b
            LEFT JOIN BaselineFiles bf ON bf.baseline_id = b.id
            GROUP BY b.id
            ORDER BY b.id DESC
            """
        ).fetchall()
    return [dict(row) for row in rows]


def get_baseline(
    baseline_id: int,
    db_path: Optional[Union[str, Path]] = None,
) -> Optional[Dict[str, Any]]:
    """Fetch a single baseline and all of its recorded file entries."""
    with db_session(db_path) as conn:
        row = conn.execute(
            """
            SELECT id, baseline_name, root_directory, hash_algorithm, scan_mode, created_at
            FROM Baselines
            WHERE id = ?
            """,
            (baseline_id,),
        ).fetchone()
        if not row:
            return None
        files = conn.execute(
            """
            SELECT id, baseline_id, relative_path, file_name, file_size, modified_time, hash_value
            FROM BaselineFiles
            WHERE baseline_id = ?
            ORDER BY relative_path ASC
            """,
            (baseline_id,),
        ).fetchall()

    baseline = dict(row)
    baseline["files"] = [dict(f) for f in files]
    baseline["file_count"] = len(baseline["files"])
    return baseline


def rename_baseline(
    baseline_id: int,
    new_name: str,
    db_path: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Rename an existing baseline while preserving all recorded hashes."""
    cleaned = (new_name or "").strip()
    if not cleaned:
        raise ValueError("New baseline name cannot be empty.")
    if len(cleaned) > 120:
        raise ValueError("Baseline name must be 120 characters or fewer.")

    with db_session(db_path) as conn:
        current = conn.execute(
            "SELECT id, baseline_name, root_directory FROM Baselines WHERE id = ?",
            (baseline_id,),
        ).fetchone()
        if not current:
            raise ValueError(f"Baseline ID {baseline_id} not found.")

        conflict = conn.execute(
            "SELECT id FROM Baselines WHERE LOWER(baseline_name) = LOWER(?) AND id != ?",
            (cleaned, baseline_id),
        ).fetchone()
        if conflict:
            raise ValueError(f"A baseline named '{cleaned}' already exists.")

        conn.execute(
            "UPDATE Baselines SET baseline_name = ? WHERE id = ?",
            (cleaned, baseline_id),
        )

    log_event(
        event_type="Baseline renamed",
        result="SUCCESS",
        file_path=current["root_directory"],
        explanation=f"Baseline '{current['baseline_name']}' renamed to '{cleaned}'.",
        db_path=db_path,
    )

    updated = get_baseline(baseline_id, db_path=db_path)
    assert updated is not None
    return updated


def delete_baseline(
    baseline_id: int,
    db_path: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Delete a baseline and its associated file/verification records."""
    with db_session(db_path) as conn:
        existing = conn.execute(
            "SELECT id, baseline_name, root_directory FROM Baselines WHERE id = ?",
            (baseline_id,),
        ).fetchone()
        if not existing:
            raise ValueError(f"Baseline ID {baseline_id} not found.")

        conn.execute("DELETE FROM Baselines WHERE id = ?", (baseline_id,))

    log_event(
        event_type="Baseline deleted",
        result="SUCCESS",
        file_path=existing["root_directory"],
        explanation=f"Baseline '{existing['baseline_name']}' (ID {baseline_id}) deleted.",
        db_path=db_path,
    )
    return dict(existing)


def export_baseline_json(
    baseline_id: int,
    db_path: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Export a baseline and its file metadata/hashes as a JSON-serializable dictionary."""
    baseline = get_baseline(baseline_id, db_path=db_path)
    if not baseline:
        raise ValueError(f"Baseline ID {baseline_id} not found.")

    return {
        "schema_version": "1.0",
        "baseline_id": baseline["id"],
        "baseline_name": baseline["baseline_name"],
        "root_directory": baseline["root_directory"],
        "creation_date": baseline["created_at"],
        "hash_algorithm": baseline["hash_algorithm"],
        "scan_mode": baseline["scan_mode"],
        "files": [
            {
                "file_name": f["file_name"],
                "relative_file_path": f["relative_path"],
                "file_size": f["file_size"],
                "last_modified_time": f["modified_time"],
                "file_hash": f["hash_value"],
            }
            for f in baseline["files"]
        ],
    }


def import_baseline_json(
    payload: Union[str, Dict[str, Any]],
    baseline_name_override: Optional[str] = None,
    db_path: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Import a previously exported baseline JSON document into SQLite."""
    if isinstance(payload, str):
        try:
            data = json.loads(payload)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON baseline file: {exc}") from exc
    elif isinstance(payload, dict):
        data = payload
    else:
        raise ValueError("Baseline payload must be a JSON string or dictionary.")

    raw_name = (baseline_name_override or data.get("baseline_name") or "").strip()
    if not raw_name:
        raise ValueError("Imported baseline must include a baseline_name.")

    root_directory = str(data.get("root_directory") or "").strip()
    if not root_directory:
        raise ValueError("Imported baseline must include root_directory.")

    algorithm = normalize_algorithm(data.get("hash_algorithm") or config.DEFAULT_HASH_ALGORITHM)
    scan_mode = str(data.get("scan_mode") or "directory").strip().lower()
    if scan_mode not in ("directory", "files"):
        scan_mode = "directory"

    created_at = str(data.get("creation_date") or data.get("created_at") or current_timestamp())
    files = data.get("files")
    if not isinstance(files, list) or not files:
        raise ValueError("Imported baseline must contain a non-empty 'files' list.")

    parsed_files: List[Dict[str, Any]] = []
    seen_rel_paths: set[str] = set()
    for idx, item in enumerate(files):
        if not isinstance(item, dict):
            raise ValueError(f"Invalid file entry at index {idx}.")
        rel_path = str(
            item.get("relative_file_path") or item.get("relative_path") or ""
        ).strip()
        file_name = str(item.get("file_name") or Path(rel_path).name).strip()
        hash_value = str(item.get("file_hash") or item.get("hash_value") or "").strip().lower()
        mod_time = str(item.get("last_modified_time") or item.get("modified_time") or "")
        try:
            file_size = int(item.get("file_size", 0))
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid file_size for entry '{rel_path}': {exc}") from exc

        if not rel_path or not hash_value:
            raise ValueError(f"File entry at index {idx} is missing relative path or hash.")
        expected_len = 64 if algorithm == "SHA-256" else 128
        if len(hash_value) != expected_len or any(c not in "0123456789abcdef" for c in hash_value):
            raise ValueError(f"Invalid {algorithm} digest format for '{rel_path}'.")
        if rel_path in seen_rel_paths:
            continue
        seen_rel_paths.add(rel_path)

        parsed_files.append(
            {
                "relative_path": rel_path,
                "file_name": file_name,
                "file_size": file_size,
                "modified_time": mod_time,
                "hash_value": hash_value,
            }
        )

    with db_session(db_path) as conn:
        conflict = conn.execute(
            "SELECT id FROM Baselines WHERE LOWER(baseline_name) = LOWER(?)",
            (raw_name,),
        ).fetchone()
        if conflict:
            if baseline_name_override:
                raise ValueError(f"A baseline named '{raw_name}' already exists.")
            # Auto-disambiguate imported duplicate name
            raw_name = f"{raw_name} (Imported {current_timestamp().replace(':', '-')})"

        cursor = conn.execute(
            """
            INSERT INTO Baselines (baseline_name, root_directory, hash_algorithm, scan_mode, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (raw_name, root_directory, algorithm, scan_mode, created_at),
        )
        baseline_id = int(cursor.lastrowid)

        for entry in parsed_files:
            conn.execute(
                """
                INSERT INTO BaselineFiles (
                    baseline_id, relative_path, file_name, file_size, modified_time, hash_value
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    baseline_id,
                    entry["relative_path"],
                    entry["file_name"],
                    entry["file_size"],
                    entry["modified_time"],
                    entry["hash_value"],
                ),
            )

    log_event(
        event_type="Baseline imported",
        result="SUCCESS",
        file_path=root_directory,
        explanation=f"Imported baseline '{raw_name}' with {len(parsed_files)} file(s) ({algorithm}).",
        db_path=db_path,
    )

    imported = get_baseline(baseline_id, db_path=db_path)
    assert imported is not None
    return imported
