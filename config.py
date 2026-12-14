"""Configuration settings for File Integrity Verification System (FIVS)."""

from pathlib import Path
import os

BASE_DIR = Path(__file__).resolve().parent

# Storage paths
DATA_DIR = BASE_DIR / "data"
DATABASE_PATH = Path(os.environ.get("FIVS_DB_PATH", str(DATA_DIR / "fivs.db")))
REPORTS_DIR = Path(os.environ.get("FIVS_REPORTS_DIR", str(BASE_DIR / "reports")))
SAMPLE_FILES_DIR = BASE_DIR / "sample_files"

# Security & hashing settings
DEFAULT_HASH_ALGORITHM = "SHA-256"
SUPPORTED_HASH_ALGORITHMS = ("SHA-256", "SHA-512")
HASH_CHUNK_SIZE = 65536  # 64 KB chunks for memory-efficient hashing

# Flask settings
SECRET_KEY = os.environ.get("FIVS_SECRET_KEY", "fivs-local-security-audit-key-2026")
HOST = os.environ.get("FIVS_HOST", "127.0.0.1")
PORT = int(os.environ.get("FIVS_PORT", "5000"))
DEBUG = os.environ.get("FIVS_DEBUG", "false").lower() == "true"

# Valid status constants
INTEGRITY_STATUSES = (
    "UNCHANGED",
    "MODIFIED",
    "MISSING",
    "NEW FILE",
    "ERROR",
)

REVIEW_STATUSES = (
    "Pending Review",
    "Expected Change",
    "Unexpected Change",
    "Reviewed",
)
