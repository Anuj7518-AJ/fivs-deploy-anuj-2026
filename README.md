# File Integrity Verification System (FIVS)

## 1. Project Introduction

**File Integrity Verification System (FIVS)** is a local, non-destructive cybersecurity and digital forensics application built with Python, Flask, SQLite, Bootstrap 5, and Chart.js. It verifies whether monitored files have been modified, deleted, newly added, or left intact by computing cryptographic hashes (`SHA-256` default, `SHA-512` optional) and comparing them against immutable baseline snapshots.

This project is designed for cybersecurity learning, system security auditing, digital forensics fundamentals, and authorized laboratory environments on Windows 10 and Windows 11.

---

## 2. Project Objectives

1. Calculate cryptographic hashes (`SHA-256` / `SHA-512`) of individual files, multiple files, or entire directories in memory-efficient 64 KB chunks.
2. Create and persist trusted file integrity baselines with file metadata.
3. Compare current filesystem state against stored baseline digests.
4. Detect modified, missing, newly added, and unreadable files accurately.
5. Present real-time integrity metrics and charts in a dark SOC-style dashboard.
6. Support analyst change review (`Expected Change`, `Unexpected Change`, `Pending Review`, `Reviewed`) with written explanations.
7. Maintain a filterable SQLite security audit log of all actions.
8. Generate downloadable PDF, CSV, and JSON verification reports from actual scan results.
9. Provide educational context explaining cryptographic hashing and why a mismatch does not automatically imply malware.

---

## 3. Features

- **Security Monitoring Dashboard**: Live summary cards, Chart.js integrity overview doughnut chart, system status panel, security recommendations, and recent audit activity table.
- **File Hashing Module**: Hash individual files, multiple files, or recursive directories via local filesystem browser or browser file picker; copy hashes; export metadata + digests as JSON/CSV.
- **Baseline Management**: Create immutable baselines (`SHA-256` or `SHA-512`), inspect recorded file entries, rename baselines, delete baselines with confirmation, and export/import baselines as JSON.
- **Verify File Integrity**: Run live verification scans classifying files into `UNCHANGED`, `MODIFIED`, `MISSING`, `NEW FILE`, and `ERROR` without modifying or executing monitored files.
- **File Comparison & Review**: Side-by-side comparison of baseline vs. current hash, file size, and modification timestamps with analyst review workflows.
- **Security Audit Log**: Persistent SQLite audit trail filterable by date range, event type, file path/name, and result status.
- **Report Generation**: Downloadable executive **PDF** (ReportLab), **CSV**, and **JSON** reports archived under `reports/`.

---

## 4. Technology Stack

- **Backend**: Python 3, Flask, `hashlib`, `pathlib`, `os`, `sqlite3`, `json`, ReportLab
- **Frontend**: HTML5, CSS3, JavaScript, Bootstrap 5, Chart.js
- **Database**: SQLite (`data/fivs.db`)
- **Testing**: `pytest`

---

## 5. System Requirements

- **Operating System**: Windows 10 or Windows 11 (64-bit)
- **Python**: Python 3.10 or newer (tested on Python 3.14.3)
- **Browser**: Microsoft Edge, Google Chrome, or Mozilla Firefox
- **Disk Space**: ~50 MB for virtual environment, SQLite database, and generated reports

---

## 6. Installation Instructions (Windows)

Open **Command Prompt** or **PowerShell** inside the project folder (`File Integrity System`):

```powershell
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

> **Note for PowerShell Execution Policy:** If `venv\Scripts\activate` is blocked by script execution policy, either run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` or invoke the virtual environment Python directly via `.\venv\Scripts\python.exe app.py`.

---

## 7. Project Structure

```text
File Integrity System/
├── app.py                      # Flask application factory, web pages, and REST APIs
├── config.py                   # Application paths, hashing defaults, and status constants
├── requirements.txt            # Python dependencies (Flask, reportlab, pytest)
├── README.md                   # Documentation and usage guide
├── database/
│   ├── __init__.py
│   └── database.py             # SQLite schema initialization and session management
├── modules/
│   ├── __init__.py
│   ├── audit.py                # Security audit log recording and filtering
│   ├── baseline.py             # Baseline creation, CRUD, JSON export/import
│   ├── hashing.py              # Memory-efficient chunked SHA-256/SHA-512 hashing
│   ├── reporting.py            # PDF, CSV, and JSON report generation
│   └── verification.py         # Integrity verification, change review, recommendations
├── templates/
│   ├── base.html
│   ├── dashboard.html
│   ├── hashing.html
│   ├── baselines.html
│   ├── verification.html
│   ├── comparison.html
│   ├── audit_logs.html
│   └── reports.html
├── static/
│   ├── css/style.css
│   ├── js/dashboard.js
│   ├── images/fivs-logo.svg
│   └── vendor/                 # Local Bootstrap 5 and Chart.js bundles
├── reports/                    # Generated PDF, CSV, and JSON reports
├── sample_files/               # Safe laboratory sample files for testing
│   ├── config.txt
│   ├── system_info.txt
│   └── sample_data.txt
└── tests/
    ├── __init__.py
    ├── test_hashing.py
    ├── test_baseline.py
    └── test_verification.py
```

---

## 8. How to Run the Application

1. Activate the virtual environment (if not already active):

```powershell
venv\Scripts\activate
```

2. Start the Flask server:

```powershell
python app.py
```

3. Open your web browser and navigate to:

```text
http://127.0.0.1:5000
```

4. To stop the server cleanly, press `Ctrl + C` in the terminal. All baselines, verification runs, and audit logs remain persisted in `data/fivs.db` across restarts.

---

## 9. How to Create a Baseline

1. Open **Baselines** from the left navigation sidebar.
2. Enter a descriptive **Baseline Name** (e.g., `Lab Sample Baseline`) and choose `SHA-256` (recommended) or `SHA-512`.
3. Click **Sample Lab Folder** (or **Select Folder** / **Select Specific Files** to browse your local drives).
4. Click **Generate & Save Baseline**.
5. FIVS computes cryptographic hashes in read-only 64 KB chunks and saves the immutable snapshot to SQLite.

---

## 10. How to Verify File Integrity

1. Open **Verify File Integrity** in the sidebar.
2. Select your saved baseline from the dropdown menu.
3. Click **Verify File Integrity**.
4. Review the categorized summary cards, security recommendations, and per-file comparison table.

---

## 11. How to Interpret Results

- **UNCHANGED (Green)**: Current hash matches the baseline hash; byte contents are identical.
- **MODIFIED (Yellow)**: Current hash differs from the baseline hash. *Note: This indicates file contents changed—not necessarily malware or malicious tampering.* Open **File Comparison** to inspect previous vs. current hashes, sizes, and timestamps, then mark the change as `Expected Change` or `Unexpected Change` with an explanation.
- **MISSING (Red)**: A file recorded in the baseline no longer exists at its expected path.
- **NEW FILE (Blue)**: A file exists in the monitored directory that was not part of the selected baseline.
- **ERROR (Red)**: FIVS could not read or hash the file (e.g., `PermissionError` or file lock) and recorded the error gracefully without crashing.

---

## 12. How to Generate Reports

1. Open **Reports (PDF / CSV / JSON)** in the sidebar.
2. Select a completed verification scan from the dropdown.
3. Click **Download PDF Report**, **Download CSV Report**, or **Download JSON Report**.
4. The report is saved in `reports/` and downloaded immediately by your browser.

---

## 13. Sample Testing Procedure

### Manual Laboratory Demo

1. Start the app (`python app.py`) and open `http://127.0.0.1:5000/baselines`.
2. Create a baseline named `Lab Demo` targeting `sample_files`.
3. Run **Verify File Integrity** -> all 3 files (`config.txt`, `sample_data.txt`, `system_info.txt`) appear as **UNCHANGED**.
4. Edit `sample_files\config.txt` in Notepad and save, add a new file `sample_files\extra.txt`, or temporarily move a file.
5. Re-run **Verify File Integrity** -> observe **MODIFIED**, **NEW FILE**, or **MISSING** statuses.
6. Go to **File Comparison**, click **Review** on the modified file, set status to `Expected Change`, and record an explanation.
7. Visit **Security Audit Log** to verify every event was recorded, then export a **PDF Report** from **Reports**.

### Automated Test Suite

Run all automated tests with `pytest`:

```powershell
.\venv\Scripts\python.exe -m pytest -v
```

The test suite verifies:
- `SHA-256` and `SHA-512` hashing accuracy and chunked processing
- Invalid path and unsupported algorithm rejection
- Baseline creation, renaming, deletion, JSON export/import, and immutability
- Unchanged, modified, missing, and new file detection
- Restricted-access (`PermissionError`) graceful error handling
- Real PDF, CSV, and JSON report generation
- Flask endpoints and persistence across application restarts

---

## 14. Limitations

- Designed for on-demand and scheduled local auditing rather than kernel-level real-time filesystem driver hooks.
- Intended for single-host authorized laboratory and auditing workflows without multi-user authentication.
- Monitored files locked exclusively by another Windows process or restricted by NTFS ACLs are reported as `ERROR`.

---

## 15. Future Improvements

- Windows Task Scheduler / background watchdog integration for automated periodic scans.
- Email or webhook alerting when `MODIFIED` or `MISSING` anomalies are detected.
- Optional user authentication and role-based access control for multi-analyst lab deployments.
- Cryptographic digital signing of exported JSON baselines and PDF audit reports.
