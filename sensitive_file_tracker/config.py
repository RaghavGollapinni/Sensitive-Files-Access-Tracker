"""Configuration values for the sensitive file tracker."""

from pathlib import Path

SENSITIVE_FILES = [
    "passwords.txt",
    "credentials.json",
    "secrets.env",
    "api_keys.txt",
]

PACKAGE_ROOT = Path(__file__).resolve().parent
LOG_DIR = PACKAGE_ROOT / "logs"
REPORT_DIR = PACKAGE_ROOT / "reports"
SECURITY_LOG_FILE = LOG_DIR / "security.log"
AUDIT_REPORT_FILE = REPORT_DIR / "audit_report.csv"
BASELINE_FILE = REPORT_DIR / "baseline.json"

RISK_SCORES = {
    "MODIFIED": 3,
    "RENAMED": 7,
    "DELETED": 10,
    "CREATED": 0,
}

ALERT_LEVELS = {
    "MODIFIED": "MEDIUM",
    "RENAMED": "HIGH",
    "DELETED": "HIGH",
    "CREATED": "INFO",
    "INTEGRITY_CHANGED": "HIGH",
}

