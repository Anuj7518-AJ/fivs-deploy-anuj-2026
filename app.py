"""Flask application entry point and API routes for File Integrity Verification System (FIVS)."""

from __future__ import annotations

import json
import os
import string
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from flask import (
    Flask,
    Response,
    jsonify,
    render_template,
    request,
    send_file,
)

import config
from database.database import db_session, init_db
from modules.audit import current_timestamp, get_audit_logs, get_distinct_event_types, log_event
from modules.baseline import (
    create_baseline,
    delete_baseline,
    export_baseline_json,
    get_baseline,
    import_baseline_json,
    list_baselines,
    rename_baseline,
)
from modules.hashing import (
    calculate_stream_hash,
    detect_file_type,
    format_file_size,
    format_timestamp,
    hash_multiple_targets,
    normalize_algorithm,
)
from modules.reporting import (
    generate_csv_report,
    generate_json_report,
    generate_pdf_report,
    list_generated_reports,
)
from modules.verification import (
    generate_recommendations,
    get_latest_verification_run,
    get_verification_run,
    list_verification_runs,
    run_verification,
    update_result_review,
)


def create_app(test_config: Optional[Dict[str, Any]] = None) -> Flask:
    """Application factory creating a configured Flask instance."""
    app = Flask(__name__)
    app.config["SECRET_KEY"] = config.SECRET_KEY
    app.config["DB_PATH"] = config.DATABASE_PATH
    app.config["REPORTS_DIR"] = config.REPORTS_DIR
    app.config["MAX_CONTENT_LENGTH"] = 512 * 1024 * 1024  # 512 MB upload cap

    if test_config:
        app.config.update(test_config)

    init_db(app.config["DB_PATH"])
    Path(app.config["REPORTS_DIR"]).mkdir(parents=True, exist_ok=True)

    def _db() -> Path:
        return Path(app.config["DB_PATH"])

    def _reports_dir() -> Path:
        return Path(app.config["REPORTS_DIR"])

    def _build_dashboard_context() -> Dict[str, Any]:
        baselines = list_baselines(db_path=_db())
        latest_run = get_latest_verification_run(db_path=_db())
        recent_runs = list_verification_runs(limit=10, db_path=_db())

        with db_session(_db()) as conn:
            recent_events = conn.execute(
                """
                SELECT id, event_type, file_path, previous_hash, current_hash,
                       result, explanation, event_timestamp
                FROM AuditLogs
                ORDER BY id DESC
                LIMIT 12
                """
            ).fetchall()

        if latest_run:
            summary = {
                "total_files": latest_run["total_files"],
                "verified_files": latest_run["unchanged_count"],
                "modified_files": latest_run["modified_count"],
                "missing_files": latest_run["missing_count"],
                "new_files": latest_run["new_file_count"],
                "error_files": latest_run["error_count"],
                "last_verification_time": latest_run["scan_completed_at"],
                "current_algorithm": latest_run["hash_algorithm"],
                "baseline_name": latest_run["baseline_name"],
                "baseline_created_at": latest_run["baseline_created_at"],
                "last_scan_date": latest_run["scan_completed_at"],
            }
            if (
                latest_run["modified_count"] > 0
                or latest_run["missing_count"] > 0
                or latest_run["error_count"] > 0
            ):
                monitoring_status = "Alert — Discrepancies Detected"
                monitoring_badge = "warning"
            elif latest_run["new_file_count"] > 0:
                monitoring_status = "Review — New Files Detected"
                monitoring_badge = "info"
            else:
                monitoring_status = "Verified — Integrity Intact"
                monitoring_badge = "success"
            recommendations_bundle = latest_run["recommendations_bundle"]
        else:
            latest_baseline = baselines[0] if baselines else None
            total_baselined = sum(b["file_count"] for b in baselines)
            summary = {
                "total_files": total_baselined,
                "verified_files": 0,
                "modified_files": 0,
                "missing_files": 0,
                "new_files": 0,
                "error_files": 0,
                "last_verification_time": "Not yet scanned",
                "current_algorithm": (
                    latest_baseline["hash_algorithm"]
                    if latest_baseline
                    else config.DEFAULT_HASH_ALGORITHM
                ),
                "baseline_name": (
                    latest_baseline["baseline_name"] if latest_baseline else "None"
                ),
                "baseline_created_at": (
                    latest_baseline["created_at"] if latest_baseline else "No baseline yet"
                ),
                "last_scan_date": "No verification run yet",
            }
            monitoring_status = (
                "Baseline Ready — Run Verification"
                if baselines
                else "Awaiting Baseline Creation"
            )
            monitoring_badge = "info" if baselines else "secondary"
            recommendations_bundle = generate_recommendations({})

        return {
            "summary": summary,
            "monitoring_status": monitoring_status,
            "monitoring_badge": monitoring_badge,
            "baselines": baselines,
            "latest_run": latest_run,
            "recent_runs": recent_runs,
            "recent_events": [dict(r) for r in recent_events],
            "recommendations_bundle": recommendations_bundle,
        }

    # ------------------------------------------------------------------
    # Page Routes
    # ------------------------------------------------------------------

    @app.route("/")
    def dashboard_page() -> str:
        ctx = _build_dashboard_context()
        return render_template("dashboard.html", active_page="dashboard", **ctx)

    @app.route("/hashing")
    def hashing_page() -> str:
        return render_template(
            "hashing.html",
            active_page="hashing",
            sample_dir=str(config.SAMPLE_FILES_DIR),
            default_algorithm=config.DEFAULT_HASH_ALGORITHM,
            algorithms=config.SUPPORTED_HASH_ALGORITHMS,
        )

    @app.route("/baselines")
    def baselines_page() -> str:
        baselines = list_baselines(db_path=_db())
        return render_template(
            "baselines.html",
            active_page="baselines",
            baselines=baselines,
            sample_dir=str(config.SAMPLE_FILES_DIR),
            algorithms=config.SUPPORTED_HASH_ALGORITHMS,
        )

    @app.route("/verification")
    def verification_page() -> str:
        baselines = list_baselines(db_path=_db())
        runs = list_verification_runs(limit=25, db_path=_db())
        run_id_arg = request.args.get("run_id", type=int)
        selected_run = (
            get_verification_run(run_id_arg, db_path=_db())
            if run_id_arg
            else get_latest_verification_run(db_path=_db())
        )
        return render_template(
            "verification.html",
            active_page="verification",
            baselines=baselines,
            runs=runs,
            selected_run=selected_run,
        )

    @app.route("/comparison")
    def comparison_page() -> str:
        runs = list_verification_runs(limit=30, db_path=_db())
        run_id_arg = request.args.get("run_id", type=int)
        status_filter = (request.args.get("status") or "ALL").strip().upper()
        selected_run = (
            get_verification_run(run_id_arg, db_path=_db())
            if run_id_arg
            else get_latest_verification_run(db_path=_db())
        )
        filtered_results: List[Dict[str, Any]] = []
        if selected_run:
            for item in selected_run["results"]:
                if status_filter == "ALL" or item["integrity_status"] == status_filter:
                    filtered_results.append(item)

        return render_template(
            "comparison.html",
            active_page="comparison",
            runs=runs,
            selected_run=selected_run,
            filtered_results=filtered_results,
            status_filter=status_filter,
            review_statuses=config.REVIEW_STATUSES,
            integrity_statuses=config.INTEGRITY_STATUSES,
        )

    @app.route("/audit-logs")
    def audit_logs_page() -> str:
        date_from = request.args.get("date_from", "").strip()
        date_to = request.args.get("date_to", "").strip()
        event_type = request.args.get("event_type", "ALL").strip()
        file_query = request.args.get("file_query", "").strip()
        status_query = request.args.get("status_query", "ALL").strip()

        logs = get_audit_logs(
            date_from=date_from or None,
            date_to=date_to or None,
            event_type=event_type or None,
            file_query=file_query or None,
            status_query=status_query or None,
            db_path=_db(),
        )
        event_types = get_distinct_event_types(db_path=_db())
        return render_template(
            "audit_logs.html",
            active_page="audit_logs",
            logs=logs,
            event_types=event_types,
            filters={
                "date_from": date_from,
                "date_to": date_to,
                "event_type": event_type,
                "file_query": file_query,
                "status_query": status_query,
            },
        )

    @app.route("/reports")
    def reports_page() -> str:
        runs = list_verification_runs(limit=30, db_path=_db())
        run_id_arg = request.args.get("run_id", type=int)
        selected_run = (
            get_verification_run(run_id_arg, db_path=_db())
            if run_id_arg
            else get_latest_verification_run(db_path=_db())
        )
        generated_reports = list_generated_reports(reports_dir=_reports_dir())
        return render_template(
            "reports.html",
            active_page="reports",
            runs=runs,
            selected_run=selected_run,
            generated_reports=generated_reports,
        )

    # ------------------------------------------------------------------
    # API Routes
    # ------------------------------------------------------------------

    @app.route("/api/dashboard", methods=["GET"])
    def api_dashboard():
        ctx = _build_dashboard_context()
        return jsonify(
            {
                "summary": ctx["summary"],
                "monitoring_status": ctx["monitoring_status"],
                "monitoring_badge": ctx["monitoring_badge"],
                "recent_events": ctx["recent_events"],
                "recommendations_bundle": ctx["recommendations_bundle"],
            }
        )

    @app.route("/api/browse", methods=["GET"])
    def api_browse():
        """Safe read-only local directory listing for the UI file/folder picker."""
        raw_path = request.args.get("path", "").strip()
        if not raw_path:
            target = config.BASE_DIR
        else:
            if "\x00" in raw_path:
                return jsonify({"error": "Invalid path."}), 400
            target = Path(raw_path).expanduser()

        try:
            resolved = target.resolve()
            if not resolved.exists():
                return jsonify({"error": f"Path does not exist: {resolved}"}), 404
            if resolved.is_file():
                resolved = resolved.parent
        except OSError as exc:
            return jsonify({"error": f"Unable to access path: {exc}"}), 400

        directories: List[Dict[str, str]] = []
        files: List[Dict[str, Any]] = []
        try:
            for entry in sorted(resolved.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
                try:
                    if entry.is_dir():
                        directories.append({"name": entry.name, "path": str(entry)})
                    elif entry.is_file():
                        st = entry.stat()
                        files.append(
                            {
                                "name": entry.name,
                                "path": str(entry),
                                "size": int(st.st_size),
                                "size_human": format_file_size(int(st.st_size)),
                                "modified_time": format_timestamp(st.st_mtime),
                            }
                        )
                except OSError:
                    continue
        except (PermissionError, OSError) as exc:
            return jsonify({"error": f"Permission denied or access error: {exc}"}), 403

        # Available Windows drive roots (or '/' on POSIX)
        roots: List[str] = []
        if os.name == "nt":
            for letter in string.ascii_uppercase:
                drive = f"{letter}:\\"
                if os.path.exists(drive):
                    roots.append(drive)
        else:
            roots.append("/")

        parent_path = str(resolved.parent) if resolved.parent != resolved else None
        return jsonify(
            {
                "current_path": str(resolved),
                "parent_path": parent_path,
                "sample_path": str(config.SAMPLE_FILES_DIR),
                "workspace_path": str(config.BASE_DIR),
                "roots": roots,
                "directories": directories,
                "files": files,
            }
        )

    @app.route("/api/hash", methods=["POST"])
    def api_hash():
        """Compute SHA-256 or SHA-512 hashes for local path(s) or uploaded file streams."""
        try:
            if request.content_type and "multipart/form-data" in request.content_type:
                algorithm = normalize_algorithm(request.form.get("algorithm"))
                uploaded_files = request.files.getlist("files")
                if not uploaded_files:
                    return jsonify({"error": "No uploaded files were provided."}), 400

                results: List[Dict[str, Any]] = []
                for fstorage in uploaded_files:
                    if not fstorage or not fstorage.filename:
                        continue
                    digest, size_bytes = calculate_stream_hash(fstorage.stream, algorithm)
                    safe_name = Path(fstorage.filename).name
                    now_str = current_timestamp()
                    entry = {
                        "file_name": safe_name,
                        "file_path": fstorage.filename,
                        "relative_path": fstorage.filename,
                        "file_size": size_bytes,
                        "file_size_human": format_file_size(size_bytes),
                        "file_type": detect_file_type(Path(safe_name)),
                        "modified_time": now_str,
                        "algorithm": algorithm,
                        "hash_value": digest,
                        "status": "OK",
                        "error": None,
                    }
                    results.append(entry)
                    log_event(
                        event_type="File hash calculated",
                        result="SUCCESS",
                        file_path=fstorage.filename,
                        current_hash=digest,
                        explanation=f"Calculated {algorithm} hash from uploaded file stream ({size_bytes} bytes).",
                        db_path=_db(),
                    )
                if not results:
                    return jsonify({"error": "No valid files found in upload."}), 400
                return jsonify(
                    {
                        "algorithm": algorithm,
                        "total_hashed": len(results),
                        "error_count": 0,
                        "results": results,
                        "errors": [],
                    }
                )

            payload = request.get_json(silent=True) or {}
            algorithm = normalize_algorithm(payload.get("algorithm"))
            recursive = bool(payload.get("recursive", True))
            paths = payload.get("paths")
            if isinstance(paths, str):
                paths = [paths]
            if not paths and payload.get("path"):
                paths = [payload.get("path")]
            if not paths or not isinstance(paths, list):
                return jsonify({"error": "Provide at least one file or directory path."}), 400

            output = hash_multiple_targets(paths, algorithm=algorithm, recursive=recursive)
            for item in output["results"]:
                log_event(
                    event_type="File hash calculated",
                    result="SUCCESS",
                    file_path=item["file_path"],
                    current_hash=item["hash_value"],
                    explanation=f"Calculated {algorithm} hash ({item['file_size_human']}).",
                    db_path=_db(),
                )
            for err in output["errors"]:
                log_event(
                    event_type="File hash calculated",
                    result="ERROR",
                    file_path=err["file_path"],
                    explanation=err["error"],
                    db_path=_db(),
                )
            if output["total_hashed"] == 0 and output["errors"]:
                return jsonify(output), 400
            return jsonify(output)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"Hashing failed: {exc}"}), 500

    @app.route("/api/baselines", methods=["GET"])
    def api_list_baselines():
        return jsonify({"baselines": list_baselines(db_path=_db())})

    @app.route("/api/baselines", methods=["POST"])
    def api_create_baseline():
        payload = request.get_json(silent=True) or {}
        try:
            baseline = create_baseline(
                baseline_name=payload.get("baseline_name", ""),
                target_path=payload.get("target_path"),
                selected_files=payload.get("selected_files"),
                algorithm=payload.get("algorithm", config.DEFAULT_HASH_ALGORITHM),
                db_path=_db(),
            )
            return jsonify({"baseline": baseline}), 201
        except (ValueError, FileNotFoundError) as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"Failed to create baseline: {exc}"}), 500

    @app.route("/api/baselines/<int:baseline_id>", methods=["GET"])
    def api_get_baseline(baseline_id: int):
        baseline = get_baseline(baseline_id, db_path=_db())
        if not baseline:
            return jsonify({"error": "Baseline not found."}), 404
        return jsonify({"baseline": baseline})

    @app.route("/api/baselines/<int:baseline_id>", methods=["PATCH"])
    def api_rename_baseline(baseline_id: int):
        payload = request.get_json(silent=True) or {}
        try:
            updated = rename_baseline(
                baseline_id=baseline_id,
                new_name=payload.get("baseline_name", ""),
                db_path=_db(),
            )
            return jsonify({"baseline": updated})
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/baselines/<int:baseline_id>", methods=["DELETE"])
    def api_delete_baseline(baseline_id: int):
        try:
            deleted = delete_baseline(baseline_id, db_path=_db())
            return jsonify({"deleted": deleted})
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 404

    @app.route("/api/baselines/<int:baseline_id>/export", methods=["GET"])
    def api_export_baseline(baseline_id: int):
        try:
            exported = export_baseline_json(baseline_id, db_path=_db())
            safe_name = "".join(
                ch if ch.isalnum() or ch in ("-", "_") else "_"
                for ch in exported["baseline_name"]
            ).strip("_") or f"baseline_{baseline_id}"
            return Response(
                json.dumps(exported, indent=2),
                mimetype="application/json",
                headers={
                    "Content-Disposition": f'attachment; filename="{safe_name}_baseline.json"'
                },
            )
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 404

    @app.route("/api/baselines/import", methods=["POST"])
    def api_import_baseline():
        try:
            override_name = None
            if request.content_type and "multipart/form-data" in request.content_type:
                uploaded = request.files.get("file")
                if not uploaded:
                    return jsonify({"error": "No baseline JSON file uploaded."}), 400
                override_name = (request.form.get("baseline_name") or "").strip() or None
                raw_text = uploaded.read().decode("utf-8")
                imported = import_baseline_json(
                    raw_text, baseline_name_override=override_name, db_path=_db()
                )
            else:
                payload = request.get_json(silent=True) or {}
                override_name = (payload.get("baseline_name_override") or "").strip() or None
                baseline_data = payload.get("baseline_data", payload)
                imported = import_baseline_json(
                    baseline_data, baseline_name_override=override_name, db_path=_db()
                )
            return jsonify({"baseline": imported}), 201
        except (ValueError, UnicodeDecodeError) as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"Failed to import baseline: {exc}"}), 500

    @app.route("/api/verify", methods=["POST"])
    def api_verify():
        payload = request.get_json(silent=True) or {}
        baseline_id = payload.get("baseline_id")
        try:
            baseline_id_int = int(baseline_id)
        except (TypeError, ValueError):
            return jsonify({"error": "Valid baseline_id is required."}), 400

        try:
            run_data = run_verification(baseline_id_int, db_path=_db())
            return jsonify({"verification_run": run_data})
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 404
        except Exception as exc:
            return jsonify({"error": f"Verification scan failed: {exc}"}), 500

    @app.route("/api/verification-runs/<int:run_id>", methods=["GET"])
    def api_get_verification_run(run_id: int):
        run_data = get_verification_run(run_id, db_path=_db())
        if not run_data:
            return jsonify({"error": "Verification run not found."}), 404
        return jsonify({"verification_run": run_data})

    @app.route("/api/results/<int:result_id>/review", methods=["PATCH"])
    def api_review_result(result_id: int):
        payload = request.get_json(silent=True) or {}
        try:
            updated = update_result_review(
                result_id=result_id,
                review_status=payload.get("review_status", ""),
                explanation=payload.get("explanation", ""),
                db_path=_db(),
            )
            return jsonify({"result": updated})
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/audit-logs", methods=["GET"])
    def api_audit_logs():
        logs = get_audit_logs(
            date_from=request.args.get("date_from") or None,
            date_to=request.args.get("date_to") or None,
            event_type=request.args.get("event_type") or None,
            file_query=request.args.get("file_query") or None,
            status_query=request.args.get("status_query") or None,
            limit=request.args.get("limit", default=500, type=int),
            db_path=_db(),
        )
        return jsonify({"logs": logs})

    @app.route("/api/reports/generate", methods=["POST"])
    def api_generate_report():
        payload = request.get_json(silent=True) or {}
        run_id = payload.get("run_id")
        fmt = (payload.get("format") or "pdf").strip().lower()
        try:
            run_id_int = int(run_id)
        except (TypeError, ValueError):
            return jsonify({"error": "Valid verification run_id is required."}), 400

        try:
            if fmt == "pdf":
                report_path = generate_pdf_report(
                    run_id_int, reports_dir=_reports_dir(), db_path=_db()
                )
            elif fmt == "csv":
                report_path = generate_csv_report(
                    run_id_int, reports_dir=_reports_dir(), db_path=_db()
                )
            elif fmt == "json":
                report_path = generate_json_report(
                    run_id_int, reports_dir=_reports_dir(), db_path=_db()
                )
            else:
                return jsonify({"error": "Unsupported report format. Use pdf, csv, or json."}), 400

            return jsonify(
                {
                    "file_name": report_path.name,
                    "format": fmt.upper(),
                    "download_url": f"/api/reports/download/{report_path.name}",
                }
            )
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 404
        except Exception as exc:
            return jsonify({"error": f"Failed to generate report: {exc}"}), 500

    @app.route("/api/reports/download/<path:filename>", methods=["GET"])
    def api_download_report(filename: str):
        safe_name = Path(filename).name
        target_dir = _reports_dir().resolve()
        candidate = (target_dir / safe_name).resolve()
        if candidate.parent != target_dir or not candidate.exists() or not candidate.is_file():
            return jsonify({"error": "Report file not found."}), 404
        return send_file(candidate, as_attachment=True, download_name=safe_name)

    return app


if __name__ == "__main__":
    application = create_app()
    application.run(host=config.HOST, port=config.PORT, debug=config.DEBUG)
