"""Cryptographic file hashing and safe filesystem inspection module for FIVS."""

from __future__ import annotations

import hashlib
import mimetypes
import os
from datetime import datetime
from pathlib import Path
from typing import Any, BinaryIO, Dict, Iterable, List, Optional, Tuple, Union

import config


class HashingError(Exception):
    """Raised when path validation or hashing encounters a controlled error."""


def normalize_algorithm(algorithm: Optional[str]) -> str:
    """Validate and normalize the cryptographic hash algorithm name."""
    if not algorithm:
        return config.DEFAULT_HASH_ALGORITHM
    cleaned = algorithm.strip().upper().replace("_", "-")
    if cleaned in ("SHA256", "SHA-256"):
        return "SHA-256"
    if cleaned in ("SHA512", "SHA-512"):
        return "SHA-512"
    raise ValueError(
        f"Unsupported hash algorithm '{algorithm}'. Supported: {', '.join(config.SUPPORTED_HASH_ALGORITHMS)}"
    )


def _create_hasher(algorithm: str) -> "hashlib._Hash":
    """Return a hashlib hash object for a validated algorithm."""
    normalized = normalize_algorithm(algorithm)
    if normalized == "SHA-256":
        return hashlib.sha256()
    return hashlib.sha512()


def validate_existing_path(target_path: Union[str, Path]) -> Path:
    """Validate that a user-supplied filesystem path is non-empty and exists."""
    if target_path is None or not str(target_path).strip():
        raise ValueError("Path cannot be empty.")
    raw = str(target_path).strip().strip('"').strip("'")
    if "\x00" in raw:
        raise ValueError("Path contains invalid null byte.")
    path = Path(raw).expanduser()
    try:
        resolved = path.resolve()
    except OSError as exc:
        raise ValueError(f"Invalid filesystem path '{raw}': {exc}") from exc
    if not resolved.exists():
        raise FileNotFoundError(f"Path does not exist: {resolved}")
    return resolved


def format_timestamp(epoch_seconds: float) -> str:
    """Format a POSIX timestamp into YYYY-MM-DD HH:MM:SS."""
    return datetime.fromtimestamp(epoch_seconds).strftime("%Y-%m-%d %H:%M:%S")


def format_file_size(size_bytes: int) -> str:
    """Return a human-readable size string."""
    size = float(size_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024.0 or unit == "TB":
            return f"{int(size)} B" if unit == "B" else f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{size_bytes} B"


def detect_file_type(path: Path) -> str:
    """Determine a descriptive file type label without executing the file."""
    mime, _ = mimetypes.guess_type(str(path))
    suffix = path.suffix.lower()
    if mime:
        return f"{mime} ({suffix})" if suffix else mime
    if suffix:
        return f"{suffix.lstrip('.').upper()} file ({suffix})"
    return "Binary / Extensionless file"


def calculate_stream_hash(
    stream: BinaryIO,
    algorithm: str = config.DEFAULT_HASH_ALGORITHM,
    chunk_size: int = config.HASH_CHUNK_SIZE,
) -> Tuple[str, int]:
    """Calculate cryptographic hash and total byte count from a binary stream in chunks."""
    hasher = _create_hasher(algorithm)
    total_bytes = 0
    while True:
        chunk = stream.read(chunk_size)
        if not chunk:
            break
        hasher.update(chunk)
        total_bytes += len(chunk)
    return hasher.hexdigest(), total_bytes


def calculate_file_hash(
    file_path: Union[str, Path],
    algorithm: str = config.DEFAULT_HASH_ALGORITHM,
    chunk_size: int = config.HASH_CHUNK_SIZE,
) -> str:
    """Calculate the cryptographic hash of a file using memory-efficient chunked reading."""
    normalized = normalize_algorithm(algorithm)
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")
    if not path.is_file():
        raise IsADirectoryError(f"Expected a file, got non-file path: {path}")

    hasher = _create_hasher(normalized)
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def inspect_and_hash_file(
    file_path: Union[str, Path],
    algorithm: str = config.DEFAULT_HASH_ALGORITHM,
    root_directory: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Read file metadata safely and compute its cryptographic hash without executing it."""
    normalized = normalize_algorithm(algorithm)
    path = validate_existing_path(file_path)
    if not path.is_file():
        raise ValueError(f"Target is not a regular file: {path}")

    stat_info = path.stat()
    digest = calculate_file_hash(path, normalized)

    rel_path = path.name
    if root_directory is not None:
        try:
            rel_path = path.resolve().relative_to(Path(root_directory).resolve()).as_posix()
        except ValueError:
            rel_path = str(path)

    return {
        "file_name": path.name,
        "file_path": str(path),
        "relative_path": rel_path,
        "file_size": int(stat_info.st_size),
        "file_size_human": format_file_size(int(stat_info.st_size)),
        "file_type": detect_file_type(path),
        "modified_time": format_timestamp(stat_info.st_mtime),
        "algorithm": normalized,
        "hash_value": digest,
        "status": "OK",
        "error": None,
    }


def collect_files_in_directory(directory_path: Union[str, Path]) -> Tuple[List[Path], List[Tuple[Path, str]]]:
    """Recursively enumerate regular files in a directory, recording any traversal errors."""
    root = validate_existing_path(directory_path)
    if not root.is_dir():
        raise ValueError(f"Target is not a directory: {root}")

    collected: List[Path] = []
    errors: List[Tuple[Path, str]] = []

    def _on_error(os_err: OSError) -> None:
        err_path = Path(os_err.filename) if os_err.filename else root
        errors.append((err_path, str(os_err)))

    for current_root, dirnames, filenames in os.walk(root, onerror=_on_error, followlinks=False):
        dirnames.sort()
        filenames.sort()
        current_dir = Path(current_root)
        for fname in filenames:
            candidate = current_dir / fname
            try:
                if candidate.is_file():
                    collected.append(candidate)
            except OSError as exc:
                errors.append((candidate, str(exc)))

    return collected, errors


def hash_multiple_targets(
    paths: Iterable[Union[str, Path]],
    algorithm: str = config.DEFAULT_HASH_ALGORITHM,
    recursive: bool = True,
) -> Dict[str, Any]:
    """Hash a collection of files and/or directories, isolating per-file errors cleanly."""
    normalized = normalize_algorithm(algorithm)
    results: List[Dict[str, Any]] = []
    errors: List[Dict[str, str]] = []
    seen: set[str] = set()

    for raw_target in paths:
        try:
            target = validate_existing_path(raw_target)
        except (ValueError, FileNotFoundError, OSError) as exc:
            errors.append({"file_path": str(raw_target), "error": str(exc)})
            continue

        if target.is_file():
            key = str(target).lower()
            if key in seen:
                continue
            seen.add(key)
            try:
                results.append(inspect_and_hash_file(target, normalized))
            except (PermissionError, OSError) as exc:
                errors.append({"file_path": str(target), "error": str(exc)})
        elif target.is_dir():
            if not recursive:
                entries = sorted(target.iterdir(), key=lambda p: p.name.lower())
                file_list = [p for p in entries if p.is_file()]
                walk_errors: List[Tuple[Path, str]] = []
            else:
                file_list, walk_errors = collect_files_in_directory(target)

            for err_path, err_msg in walk_errors:
                errors.append({"file_path": str(err_path), "error": err_msg})

            for fpath in file_list:
                key = str(fpath.resolve()).lower()
                if key in seen:
                    continue
                seen.add(key)
                try:
                    results.append(inspect_and_hash_file(fpath, normalized, root_directory=target))
                except (PermissionError, OSError) as exc:
                    errors.append({"file_path": str(fpath), "error": str(exc)})

    return {
        "algorithm": normalized,
        "total_hashed": len(results),
        "error_count": len(errors),
        "results": results,
        "errors": errors,
    }
