"""Tests for baseline creation, persistence, export/import, and management."""

import json
from pathlib import Path
import pytest

from database.database import init_db
from modules.baseline import (
    create_baseline,
    delete_baseline,
    export_baseline_json,
    get_baseline,
    import_baseline_json,
    list_baselines,
    rename_baseline,
)


def test_baseline_create_export_rename_delete_import(tmp_path: Path):
    db_path = tmp_path / "test_fivs.db"
    init_db(db_path)

    monitored = tmp_path / "monitored"
    monitored.mkdir()
    (monitored / "alpha.txt").write_text("alpha-v1", encoding="utf-8")
    (monitored / "beta.txt").write_text("beta-v1", encoding="utf-8")

    created = create_baseline(
        baseline_name="Lab Baseline",
        target_path=monitored,
        algorithm="SHA-256",
        db_path=db_path,
    )
    assert created["baseline_name"] == "Lab Baseline"
    assert created["file_count"] == 2

    # Duplicate baseline names are rejected
    with pytest.raises(ValueError):
        create_baseline("Lab Baseline", target_path=monitored, db_path=db_path)

    # Rename works and persists
    renamed = rename_baseline(created["id"], "Lab Baseline Renamed", db_path=db_path)
    assert renamed["baseline_name"] == "Lab Baseline Renamed"

    # Export JSON
    exported = export_baseline_json(created["id"], db_path=db_path)
    assert exported["baseline_name"] == "Lab Baseline Renamed"
    assert len(exported["files"]) == 2
    exported_json = json.dumps(exported)

    # Delete baseline
    delete_baseline(created["id"], db_path=db_path)
    assert list_baselines(db_path=db_path) == []

    # Import back from JSON
    imported = import_baseline_json(exported_json, db_path=db_path)
    assert imported["baseline_name"] == "Lab Baseline Renamed"
    fetched = get_baseline(imported["id"], db_path=db_path)
    assert fetched is not None
    assert fetched["file_count"] == 2


def test_baseline_preserved_after_file_modification(tmp_path: Path):
    db_path = tmp_path / "test_fivs.db"
    init_db(db_path)

    target = tmp_path / "config.txt"
    target.write_text("original-config", encoding="utf-8")

    baseline = create_baseline("Config Snap", target_path=target, db_path=db_path)
    orig_hash = baseline["files"][0]["hash_value"]

    # Modify file on disk
    target.write_text("tampered-config", encoding="utf-8")

    reloaded = get_baseline(baseline["id"], db_path=db_path)
    assert reloaded is not None
    assert reloaded["files"][0]["hash_value"] == orig_hash
