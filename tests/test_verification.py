"""End-to-end automated tests for verification, restricted access errors, reports, and Flask API."""

import csv
import json
from pathlib import Path

from app import create_app
from database.database import init_db
from modules.audit import get_audit_logs
from modules.baseline import create_baseline
from modules.reporting import generate_csv_report, generate_json_report, generate_pdf_report
from modules.verification import run_verification, update_result_review


def test_1_unchanged_file(tmp_path: Path):
    """Test 1: Create a baseline for an unchanged file -> marked UNCHANGED."""
    db_path = tmp_path / "fivs.db"
    init_db(db_path)

    target = tmp_path / "unchanged.txt"
    target.write_text("trusted content", encoding="utf-8")

    baseline = create_baseline("Single Unchanged", target_path=target, db_path=db_path)
    run = run_verification(baseline["id"], db_path=db_path)

    assert run["total_files"] == 1
    assert run["unchanged_count"] == 1
    assert run["modified_count"] == 0
    assert run["results"][0]["integrity_status"] == "UNCHANGED"


def test_2_modified_file(tmp_path: Path):
    """Test 2: Modify a file after baseline creation -> marked MODIFIED."""
    db_path = tmp_path / "fivs.db"
    init_db(db_path)

    target = tmp_path / "config.txt"
    target.write_text("port=8080", encoding="utf-8")

    baseline = create_baseline("Modify Test", target_path=target, db_path=db_path)
    orig_hash = baseline["files"][0]["hash_value"]

    target.write_text("port=9090", encoding="utf-8")
    run = run_verification(baseline["id"], db_path=db_path)

    assert run["modified_count"] == 1
    result = run["results"][0]
    assert result["integrity_status"] == "MODIFIED"
    assert result["baseline_hash"] == orig_hash
    assert result["current_hash"] != orig_hash

    # Verify review workflow updates SQLite and audit log
    reviewed = update_result_review(
        result["id"],
        review_status="Expected Change",
        explanation="The file was intentionally updated during laboratory testing.",
        db_path=db_path,
    )
    assert reviewed["review_status"] == "Expected Change"
    logs = get_audit_logs(event_type="File change reviewed", db_path=db_path)
    assert len(logs) == 1


def test_3_deleted_file_marked_missing(tmp_path: Path):
    """Test 3: Delete a file after baseline creation -> marked MISSING."""
    db_path = tmp_path / "fivs.db"
    init_db(db_path)

    monitored = tmp_path / "folder"
    monitored.mkdir()
    victim = monitored / "secret.txt"
    victim.write_text("important data", encoding="utf-8")

    baseline = create_baseline("Delete Test", target_path=monitored, db_path=db_path)
    victim.unlink()

    run = run_verification(baseline["id"], db_path=db_path)
    assert run["missing_count"] == 1
    assert run["results"][0]["integrity_status"] == "MISSING"


def test_4_new_file_detected(tmp_path: Path):
    """Test 4: Add a new file to the monitored directory -> marked NEW FILE."""
    db_path = tmp_path / "fivs.db"
    init_db(db_path)

    monitored = tmp_path / "folder"
    monitored.mkdir()
    (monitored / "initial.txt").write_text("initial", encoding="utf-8")

    baseline = create_baseline("New File Test", target_path=monitored, db_path=db_path)
    (monitored / "unexpected_drop.txt").write_text("newly added", encoding="utf-8")

    run = run_verification(baseline["id"], db_path=db_path)
    assert run["unchanged_count"] == 1
    assert run["new_file_count"] == 1
    statuses = {r["file_name"]: r["integrity_status"] for r in run["results"]}
    assert statuses["unexpected_drop.txt"] == "NEW FILE"


def test_5_unchanged_directory(tmp_path: Path):
    """Test 5: Verify an unchanged directory -> all files match."""
    db_path = tmp_path / "fivs.db"
    init_db(db_path)

    monitored = tmp_path / "lab_dir"
    (monitored / "sub").mkdir(parents=True)
    (monitored / "a.txt").write_text("A", encoding="utf-8")
    (monitored / "b.txt").write_text("B", encoding="utf-8")
    (monitored / "sub" / "c.txt").write_text("C", encoding="utf-8")

    baseline = create_baseline("Dir Test", target_path=monitored, db_path=db_path)
    run = run_verification(baseline["id"], db_path=db_path)

    assert run["total_files"] == 3
    assert run["unchanged_count"] == 3
    assert run["modified_count"] == 0
    assert run["missing_count"] == 0
    assert run["new_file_count"] == 0
    assert run["error_count"] == 0


def test_6_restricted_access_handled_gracefully(tmp_path: Path, monkeypatch):
    """Test 6: Verify a file with restricted access -> gracefully reported as ERROR."""
    db_path = tmp_path / "fivs.db"
    init_db(db_path)

    monitored = tmp_path / "protected"
    monitored.mkdir()
    ok_file = monitored / "ok.txt"
    locked_file = monitored / "locked.txt"
    ok_file.write_text("accessible", encoding="utf-8")
    locked_file.write_text("restricted", encoding="utf-8")

    baseline = create_baseline("Access Test", target_path=monitored, db_path=db_path)

    from modules import verification as ver_mod

    real_calc = ver_mod.calculate_file_hash

    def fake_calc(file_path, algorithm="SHA-256", chunk_size=65536):
        if Path(file_path).name == "locked.txt":
            raise PermissionError("Access is denied")
        return real_calc(file_path, algorithm, chunk_size)

    monkeypatch.setattr(ver_mod, "calculate_file_hash", fake_calc)

    run = run_verification(baseline["id"], db_path=db_path)
    assert run["unchanged_count"] == 1
    assert run["error_count"] == 1
    statuses = {r["file_name"]: r["integrity_status"] for r in run["results"]}
    assert statuses["ok.txt"] == "UNCHANGED"
    assert statuses["locked.txt"] == "ERROR"


def test_7_export_verification_reports(tmp_path: Path):
    """Test 7: Export PDF, CSV, and JSON reports containing actual verification results."""
    db_path = tmp_path / "fivs.db"
    reports_dir = tmp_path / "reports"
    init_db(db_path)

    monitored = tmp_path / "rep_dir"
    monitored.mkdir()
    f1 = monitored / "config.txt"
    f1.write_text("v1", encoding="utf-8")

    baseline = create_baseline("Report Baseline", target_path=monitored, db_path=db_path)
    f1.write_text("v2", encoding="utf-8")
    run = run_verification(baseline["id"], db_path=db_path)

    pdf_path = generate_pdf_report(run["id"], reports_dir=reports_dir, db_path=db_path)
    csv_path = generate_csv_report(run["id"], reports_dir=reports_dir, db_path=db_path)
    json_path = generate_json_report(run["id"], reports_dir=reports_dir, db_path=db_path)

    assert pdf_path.exists()
    assert pdf_path.read_bytes().startswith(b"%PDF-")

    assert csv_path.exists()
    with csv_path.open("r", encoding="utf-8-sig") as handle:
        rows = list(csv.reader(handle))
    assert rows[0] == [
        "File Name",
        "File Path",
        "Baseline Hash",
        "Current Hash",
        "Integrity Status",
        "Review Status",
        "Verification Time",
        "Explanation",
    ]
    assert rows[1][0] == "config.txt"
    assert rows[1][4] == "MODIFIED"

    assert json_path.exists()
    parsed = json.loads(json_path.read_text(encoding="utf-8"))
    assert parsed["baseline"]["baseline_name"] == "Report Baseline"
    assert parsed["summary"]["modified_files"] == 1
    assert parsed["results"][0]["integrity_status"] == "MODIFIED"


def test_flask_endpoints_and_restart_persistence(tmp_path: Path):
    """Verify Flask web routes, APIs, and persistence across app restarts."""
    db_path = tmp_path / "persist.db"
    reports_dir = tmp_path / "rep"
    lab_dir = tmp_path / "lab"
    lab_dir.mkdir()
    (lab_dir / "one.txt").write_text("hello", encoding="utf-8")

    app1 = create_app({"TESTING": True, "DB_PATH": db_path, "REPORTS_DIR": reports_dir})
    client1 = app1.test_client()

    assert client1.get("/").status_code == 200
    assert client1.get("/hashing").status_code == 200
    assert client1.get("/baselines").status_code == 200
    assert client1.get("/verification").status_code == 200
    assert client1.get("/comparison").status_code == 200
    assert client1.get("/audit-logs").status_code == 200
    assert client1.get("/reports").status_code == 200

    # Create baseline via API
    resp = client1.post(
        "/api/baselines",
        json={"baseline_name": "Persist Test", "target_path": str(lab_dir), "algorithm": "SHA-256"},
    )
    assert resp.status_code == 201
    baseline_id = resp.get_json()["baseline"]["id"]

    # Simulate application restart with a fresh Flask instance pointing to same SQLite DB
    app2 = create_app({"TESTING": True, "DB_PATH": db_path, "REPORTS_DIR": reports_dir})
    client2 = app2.test_client()

    verify_resp = client2.post("/api/verify", json={"baseline_id": baseline_id})
    assert verify_resp.status_code == 200
    run_id = verify_resp.get_json()["verification_run"]["id"]

    rep_resp = client2.post("/api/reports/generate", json={"run_id": run_id, "format": "pdf"})
    assert rep_resp.status_code == 200
    dl_url = rep_resp.get_json()["download_url"]
    assert client2.get(dl_url).status_code == 200
