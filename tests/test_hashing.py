"""Tests for cryptographic file hashing and safe path validation."""

import hashlib
from pathlib import Path
import pytest

from modules.hashing import (
    calculate_file_hash,
    hash_multiple_targets,
    inspect_and_hash_file,
    normalize_algorithm,
    validate_existing_path,
)


def test_sha256_and_sha512_exact_digests(tmp_path: Path):
    sample = tmp_path / "payload.txt"
    data = b"FIVS cryptographic integrity check content\n"
    sample.write_bytes(data)

    assert calculate_file_hash(sample, "SHA-256") == hashlib.sha256(data).hexdigest()
    assert calculate_file_hash(sample, "SHA-512") == hashlib.sha512(data).hexdigest()


def test_chunked_large_file_hashing(tmp_path: Path):
    large_file = tmp_path / "large_blob.bin"
    # 250 KB (> 64 KB default chunk size)
    payload = (b"A1B2C3D4" * 32000)
    large_file.write_bytes(payload)

    digest = calculate_file_hash(large_file, "SHA-256", chunk_size=16384)
    assert digest == hashlib.sha256(payload).hexdigest()


def test_invalid_paths_and_algorithms_rejected(tmp_path: Path):
    with pytest.raises(ValueError):
        validate_existing_path("")
    with pytest.raises(FileNotFoundError):
        validate_existing_path(tmp_path / "does_not_exist.txt")
    with pytest.raises(ValueError):
        normalize_algorithm("MD5")


def test_inspect_and_recursive_directory_hashing(tmp_path: Path):
    sub = tmp_path / "nested"
    sub.mkdir()
    f1 = tmp_path / "root.txt"
    f2 = sub / "inner.txt"
    f1.write_text("root", encoding="utf-8")
    f2.write_text("inner", encoding="utf-8")

    meta = inspect_and_hash_file(f1, "SHA-256", root_directory=tmp_path)
    assert meta["file_name"] == "root.txt"
    assert meta["relative_path"] == "root.txt"
    assert meta["file_size"] == 4

    batch = hash_multiple_targets([tmp_path], algorithm="SHA-256", recursive=True)
    assert batch["total_hashed"] == 2
    assert batch["error_count"] == 0
    names = {item["file_name"] for item in batch["results"]}
    assert names == {"root.txt", "inner.txt"}
