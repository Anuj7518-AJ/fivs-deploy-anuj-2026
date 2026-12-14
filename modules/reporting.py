"""PDF, CSV, and JSON verification report generation module for FIVS."""

from __future__ import annotations

import csv
import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from reportlab.lib import colors
from reportlab.lib.pagesizes import landscape, letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    HRFlowable,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

import config
from modules.audit import current_timestamp, log_event
from modules.verification import get_verification_run


def _safe_filename(text: str) -> str:
    """Sanitize a string for safe inclusion in a Windows filename."""
    cleaned = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in text)
    return cleaned.strip("_")[:48] or "report"


def _ensure_reports_dir(reports_dir: Optional[Union[str, Path]] = None) -> Path:
    """Resolve and create the target reports directory."""
    target = Path(reports_dir) if reports_dir is not None else Path(config.REPORTS_DIR)
    target.mkdir(parents=True, exist_ok=True)
    return target


def _chunk_hash(value: Optional[str], group: int = 16) -> str:
    """Break long hex digests with spaces/newlines so ReportLab wraps them cleanly."""
    if not value:
        return "N/A"
    return " ".join(value[i : i + group] for i in range(0, len(value), group))


def generate_json_report(
    run_id: int,
    reports_dir: Optional[Union[str, Path]] = None,
    db_path: Optional[Union[str, Path]] = None,
) -> Path:
    """Generate a structured JSON integrity verification report."""
    run = get_verification_run(run_id, db_path=db_path)
    if not run:
        raise ValueError(f"Verification run ID {run_id} not found.")

    out_dir = _ensure_reports_dir(reports_dir)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    fname = f"fivs_report_run{run_id}_{_safe_filename(run['baseline_name'])}_{stamp}.json"
    out_path = out_dir / fname

    rec_bundle = run["recommendations_bundle"]
    payload = {
        "project_title": "File Integrity Verification System (FIVS)",
        "report_generated_at": current_timestamp(),
        "verification_run_id": run["id"],
        "baseline": {
            "baseline_id": run["baseline_id"],
            "baseline_name": run["baseline_name"],
            "root_directory": run["root_directory"],
            "hash_algorithm": run["hash_algorithm"],
            "baseline_created_at": run["baseline_created_at"],
        },
        "scan_timing": {
            "scan_started_at": run["scan_started_at"],
            "scan_completed_at": run["scan_completed_at"],
        },
        "summary": {
            "total_files_checked": run["total_files"],
            "verified_unchanged": run["unchanged_count"],
            "modified_files": run["modified_count"],
            "missing_files": run["missing_count"],
            "newly_detected_files": run["new_file_count"],
            "verification_errors": run["error_count"],
            "final_integrity_summary": rec_bundle["overall_summary"],
        },
        "security_recommendations": rec_bundle["recommendations"],
        "security_interpretation": rec_bundle["education"],
        "results": [
            {
                "file_name": r["file_name"] or Path(r["file_path"]).name,
                "file_path": r["file_path"],
                "baseline_hash": r["baseline_hash"],
                "current_hash": r["current_hash"],
                "baseline_size": r["baseline_size"],
                "current_size": r["current_size"],
                "baseline_modified_time": r["baseline_modified_time"],
                "current_modified_time": r["current_modified_time"],
                "integrity_status": r["integrity_status"],
                "review_status": r["review_status"],
                "verification_time": r["verified_at"],
                "explanation": r["explanation"],
            }
            for r in run["results"]
        ],
    }

    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    log_event(
        event_type="Report generated",
        result="JSON",
        file_path=str(out_path),
        explanation=f"Generated JSON report for verification run #{run_id} ({run['baseline_name']}).",
        db_path=db_path,
    )
    return out_path


def generate_csv_report(
    run_id: int,
    reports_dir: Optional[Union[str, Path]] = None,
    db_path: Optional[Union[str, Path]] = None,
) -> Path:
    """Generate a CSV file-level verification report."""
    run = get_verification_run(run_id, db_path=db_path)
    if not run:
        raise ValueError(f"Verification run ID {run_id} not found.")

    out_dir = _ensure_reports_dir(reports_dir)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    fname = f"fivs_report_run{run_id}_{_safe_filename(run['baseline_name'])}_{stamp}.csv"
    out_path = out_dir / fname

    headers = [
        "File Name",
        "File Path",
        "Baseline Hash",
        "Current Hash",
        "Integrity Status",
        "Review Status",
        "Verification Time",
        "Explanation",
    ]

    with out_path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.writer(handle)
        writer.writerow(headers)
        for r in run["results"]:
            writer.writerow(
                [
                    r["file_name"] or Path(r["file_path"]).name,
                    r["file_path"],
                    r["baseline_hash"] or "N/A",
                    r["current_hash"] or "N/A",
                    r["integrity_status"],
                    r["review_status"],
                    r["verified_at"],
                    r["explanation"],
                ]
            )

    log_event(
        event_type="Report generated",
        result="CSV",
        file_path=str(out_path),
        explanation=f"Generated CSV report for verification run #{run_id} ({run['baseline_name']}).",
        db_path=db_path,
    )
    return out_path


def generate_pdf_report(
    run_id: int,
    reports_dir: Optional[Union[str, Path]] = None,
    db_path: Optional[Union[str, Path]] = None,
) -> Path:
    """Generate a professionally formatted PDF integrity verification report."""
    run = get_verification_run(run_id, db_path=db_path)
    if not run:
        raise ValueError(f"Verification run ID {run_id} not found.")

    out_dir = _ensure_reports_dir(reports_dir)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    fname = f"fivs_report_run{run_id}_{_safe_filename(run['baseline_name'])}_{stamp}.pdf"
    out_path = out_dir / fname

    generated_at = current_timestamp()
    rec_bundle = run["recommendations_bundle"]

    doc = SimpleDocTemplate(
        str(out_path),
        pagesize=landscape(letter),
        leftMargin=0.5 * inch,
        rightMargin=0.5 * inch,
        topMargin=0.5 * inch,
        bottomMargin=0.5 * inch,
        title=f"FIVS Verification Report - {run['baseline_name']}",
        author="File Integrity Verification System (FIVS)",
    )

    styles = getSampleStyleSheet()
    navy = colors.HexColor("#0f172a")
    slate = colors.HexColor("#1e293b")
    blue_accent = colors.HexColor("#2563eb")
    light_bg = colors.HexColor("#f8fafc")
    border_col = colors.HexColor("#cbd5e1")

    cover_title = ParagraphStyle(
        "CoverTitle",
        parent=styles["Title"],
        fontSize=24,
        leading=28,
        textColor=colors.white,
        alignment=0,
        spaceAfter=6,
    )
    cover_sub = ParagraphStyle(
        "CoverSub",
        parent=styles["Normal"],
        fontSize=11,
        leading=15,
        textColor=colors.HexColor("#cbd5e1"),
        alignment=0,
    )
    section_heading = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        fontSize=13,
        leading=17,
        textColor=navy,
        spaceBefore=10,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "BodyTextFIVS",
        parent=styles["Normal"],
        fontSize=9.5,
        leading=13.5,
        textColor=colors.HexColor("#1e293b"),
    )
    cell_style = ParagraphStyle(
        "CellText",
        parent=styles["Normal"],
        fontSize=7.5,
        leading=9.5,
        textColor=colors.HexColor("#0f172a"),
    )
    mono_cell = ParagraphStyle(
        "MonoCell",
        parent=styles["Normal"],
        fontName="Courier",
        fontSize=6.8,
        leading=8.5,
        textColor=colors.HexColor("#1e293b"),
    )

    elements: List[Any] = []

    # Cover Banner
    banner_table = Table(
        [
            [
                Paragraph("FILE INTEGRITY VERIFICATION SYSTEM (FIVS)", cover_title),
            ],
            [
                Paragraph(
                    "Cryptographic Baseline Audit &amp; Digital Forensics Verification Report",
                    cover_sub,
                ),
            ],
        ],
        colWidths=[10.0 * inch],
    )
    banner_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), navy),
                ("LEFTPADDING", (0, 0), (-1, -1), 18),
                ("RIGHTPADDING", (0, 0), (-1, -1), 18),
                ("TOPPADDING", (0, 0), (0, 0), 18),
                ("BOTTOMPADDING", (0, 1), (0, 1), 18),
                ("BOX", (0, 0), (-1, -1), 1.5, blue_accent),
            ]
        )
    )
    elements.append(banner_table)
    elements.append(Spacer(1, 0.18 * inch))

    # Metadata & Scan Details
    meta_rows = [
        ["Project Title", "File Integrity Verification System (FIVS)", "Report Generation Date", generated_at],
        ["Baseline Name", run["baseline_name"], "Hashing Algorithm", run["hash_algorithm"]],
        ["Monitored Root Path", Paragraph(run["root_directory"], cell_style), "Baseline Created At", run["baseline_created_at"]],
        ["Scan Started At", run["scan_started_at"], "Scan Completed At", run["scan_completed_at"]],
    ]
    meta_table = Table(meta_rows, colWidths=[1.6 * inch, 3.6 * inch, 1.8 * inch, 3.0 * inch])
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#e2e8f0")),
                ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#e2e8f0")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("TEXTCOLOR", (0, 0), (-1, -1), navy),
                ("GRID", (0, 0), (-1, -1), 0.5, border_col),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    elements.append(meta_table)
    elements.append(Spacer(1, 0.18 * inch))

    # Executive Summary Metrics
    elements.append(Paragraph("Executive Integrity Summary", section_heading))
    summary_data = [
        [
            "Total Files Checked",
            "Verified Files (Unchanged)",
            "Modified Files",
            "Missing Files",
            "Newly Detected Files",
            "Verification Errors",
        ],
        [
            str(run["total_files"]),
            str(run["unchanged_count"]),
            str(run["modified_count"]),
            str(run["missing_count"]),
            str(run["new_file_count"]),
            str(run["error_count"]),
        ],
    ]
    summary_table = Table(summary_data, colWidths=[1.66 * inch] * 6)
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), slate),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 8.5),
                ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 1), (-1, 1), 15),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TEXTCOLOR", (0, 1), (0, 1), navy),
                ("TEXTCOLOR", (1, 1), (1, 1), colors.HexColor("#15803d")),
                ("TEXTCOLOR", (2, 1), (2, 1), colors.HexColor("#b45309")),
                ("TEXTCOLOR", (3, 1), (3, 1), colors.HexColor("#b91c1c")),
                ("TEXTCOLOR", (4, 1), (4, 1), colors.HexColor("#1d4ed8")),
                ("TEXTCOLOR", (5, 1), (5, 1), colors.HexColor("#dc2626")),
                ("BACKGROUND", (0, 1), (-1, 1), light_bg),
                ("GRID", (0, 0), (-1, -1), 0.75, border_col),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )
    elements.append(summary_table)
    elements.append(Spacer(1, 0.14 * inch))

    # Final Integrity Summary Banner
    elements.append(Paragraph("Final Integrity Summary", section_heading))
    elements.append(Paragraph(f"<b>Assessment:</b> {rec_bundle['overall_summary']}", body_style))
    elements.append(Spacer(1, 0.1 * inch))

    # Security Interpretation & Recommendations
    elements.append(Paragraph("Security Interpretation", section_heading))
    elements.append(Paragraph(rec_bundle["education"], body_style))
    elements.append(Spacer(1, 0.1 * inch))

    elements.append(Paragraph("Security Recommendations", section_heading))
    for rec in rec_bundle["recommendations"]:
        elements.append(
            Paragraph(
                f"&#8226; <b>{rec['category']}:</b> {rec['message']}",
                body_style,
            )
        )
        elements.append(Spacer(1, 4))

    elements.append(PageBreak())

    # Detailed File Comparison Table
    elements.append(Paragraph("Detailed File Comparison Table", section_heading))
    elements.append(HRFlowable(width="100%", thickness=1, color=border_col))
    elements.append(Spacer(1, 6))

    table_header = [
        "File Name / Path",
        "Integrity Status",
        "Baseline Hash",
        "Current Hash",
        "Review Status",
        "Analyst Explanation",
    ]
    table_rows: List[List[Any]] = [table_header]

    for r in run["results"]:
        fname = r["file_name"] or Path(r["file_path"]).name
        file_cell = Paragraph(f"<b>{fname}</b><br/>{r['file_path']}", cell_style)
        status_cell = Paragraph(f"<b>{r['integrity_status']}</b>", cell_style)
        base_hash_cell = Paragraph(_chunk_hash(r["baseline_hash"]), mono_cell)
        curr_hash_cell = Paragraph(_chunk_hash(r["current_hash"]), mono_cell)
        review_cell = Paragraph(r["review_status"], cell_style)
        expl_cell = Paragraph(r["explanation"] or "—", cell_style)
        table_rows.append(
            [file_cell, status_cell, base_hash_cell, curr_hash_cell, review_cell, expl_cell]
        )

    col_widths = [2.0 * inch, 0.95 * inch, 2.15 * inch, 2.15 * inch, 1.0 * inch, 1.75 * inch]
    detail_table = Table(table_rows, colWidths=col_widths, repeatRows=1)

    status_bg = {
        "UNCHANGED": colors.HexColor("#dcfce7"),
        "MODIFIED": colors.HexColor("#fef3c7"),
        "MISSING": colors.HexColor("#fee2e2"),
        "NEW FILE": colors.HexColor("#dbeafe"),
        "ERROR": colors.HexColor("#fecaca"),
    }

    style_cmds: List[Any] = [
        ("BACKGROUND", (0, 0), (-1, 0), navy),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, 0), 8),
        ("ALIGN", (1, 0), (1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.5, border_col),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]

    for row_idx, r in enumerate(run["results"], start=1):
        bg = colors.white if row_idx % 2 == 1 else light_bg
        style_cmds.append(("BACKGROUND", (0, row_idx), (-1, row_idx), bg))
        badge_bg = status_bg.get(r["integrity_status"])
        if badge_bg:
            style_cmds.append(("BACKGROUND", (1, row_idx), (1, row_idx), badge_bg))

    detail_table.setStyle(TableStyle(style_cmds))
    elements.append(detail_table)

    doc.build(elements)

    log_event(
        event_type="Report generated",
        result="PDF",
        file_path=str(out_path),
        explanation=f"Generated PDF report for verification run #{run_id} ({run['baseline_name']}).",
        db_path=db_path,
    )
    return out_path


def list_generated_reports(
    reports_dir: Optional[Union[str, Path]] = None,
) -> List[Dict[str, Any]]:
    """List existing generated report files ordered from newest to oldest."""
    target = _ensure_reports_dir(reports_dir)
    items: List[Dict[str, Any]] = []
    for entry in target.iterdir():
        if entry.is_file() and entry.suffix.lower() in (".pdf", ".csv", ".json"):
            stat = entry.stat()
            items.append(
                {
                    "file_name": entry.name,
                    "format": entry.suffix.lstrip(".").upper(),
                    "size_bytes": int(stat.st_size),
                    "created_at": datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                    "mtime": stat.st_mtime,
                }
            )
    items.sort(key=lambda x: x["mtime"], reverse=True)
    return items
