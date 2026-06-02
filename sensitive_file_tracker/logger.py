"""Logging and audit helpers for sensitive file events."""

from __future__ import annotations

import csv
import json
from datetime import datetime
from pathlib import Path
from typing import Any

try:
    from .config import AUDIT_REPORT_FILE, BASELINE_FILE, LOG_DIR, REPORT_DIR, SECURITY_LOG_FILE
except ImportError:  # pragma: no cover - allows running as a script
    from config import AUDIT_REPORT_FILE, BASELINE_FILE, LOG_DIR, REPORT_DIR, SECURITY_LOG_FILE


def ensure_runtime_directories() -> None:
    """Create runtime output folders if they do not already exist."""

    LOG_DIR.mkdir(parents=True, exist_ok=True)
    REPORT_DIR.mkdir(parents=True, exist_ok=True)


def current_timestamp() -> str:
    """Return a human-readable timestamp string."""

    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def append_security_log(timestamp: str, event_type: str, file_name: str) -> None:
    """Append one event to the security log file."""

    ensure_runtime_directories()
    with SECURITY_LOG_FILE.open("a", encoding="utf-8") as handle:
        handle.write(f"{timestamp} | {event_type} | {file_name}\n")


def ensure_audit_report() -> None:
    """Create the CSV audit report with headers if needed."""

    ensure_runtime_directories()
    if AUDIT_REPORT_FILE.exists():
        return

    with AUDIT_REPORT_FILE.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["Timestamp", "Event Type", "File Name", "Alert Level"])


def append_audit_row(timestamp: str, event_type: str, file_name: str, alert_level: str) -> None:
    """Append one row to the CSV audit report."""

    ensure_audit_report()
    with AUDIT_REPORT_FILE.open("a", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow([timestamp, event_type, file_name, alert_level])


def load_baseline() -> dict[str, str]:
    """Load the stored integrity baseline."""

    ensure_runtime_directories()
    if not BASELINE_FILE.exists():
        return {}

    with BASELINE_FILE.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if isinstance(data, dict):
        return {str(key): str(value) for key, value in data.items()}
    return {}


def save_baseline(baseline: dict[str, str]) -> None:
    """Persist the integrity baseline to disk."""

    ensure_runtime_directories()
    with BASELINE_FILE.open("w", encoding="utf-8") as handle:
        json.dump(baseline, handle, indent=2, sort_keys=True)


def safe_relpath(path: Path, root: Path) -> str:
    """Return a friendly path relative to the monitored root when possible."""

    try:
        return str(path.relative_to(root))
    except ValueError:
        return path.name
