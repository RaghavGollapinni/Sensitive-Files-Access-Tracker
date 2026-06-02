"""Watchdog-based monitoring for sensitive files."""

from __future__ import annotations

import hashlib
import threading
import time
from collections import defaultdict
from pathlib import Path

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

try:
    from .config import ALERT_LEVELS, BASELINE_FILE, RISK_SCORES, SENSITIVE_FILES
    from .logger import (
        append_audit_row,
        append_security_log,
        current_timestamp,
        load_baseline,
        safe_relpath,
        save_baseline,
    )
except ImportError:  # pragma: no cover - allows running as a script
    from config import ALERT_LEVELS, BASELINE_FILE, RISK_SCORES, SENSITIVE_FILES
    from logger import (
        append_audit_row,
        append_security_log,
        current_timestamp,
        load_baseline,
        safe_relpath,
        save_baseline,
    )


def sha256_for_file(path: Path) -> str | None:
    """Compute a SHA-256 digest for a file if it can be read."""

    try:
        hasher = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(8192), b""):
                hasher.update(chunk)
        return hasher.hexdigest()
    except OSError:
        return None


class SensitiveFileHandler(FileSystemEventHandler):
    """Handle file system events for the configured sensitive file list."""

    def __init__(self, monitored_root: Path) -> None:
        self.monitored_root = monitored_root
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._observer: Observer | None = None
        self._baseline = self._build_initial_baseline()
        self._modified_counts: dict[str, int] = defaultdict(int)
        self._risk_score = 0
        self._activity_thread = threading.Thread(target=self._emit_top_file_loop, daemon=True)

    def start(self) -> None:
        """Start periodic analytics and persist the baseline."""

        save_baseline(self._baseline)
        self._activity_thread.start()

    def stop(self) -> None:
        """Stop background reporting."""

        self._stop_event.set()

    def set_observer(self, observer: Observer) -> None:
        """Keep a reference to the active observer for shutdown."""

        self._observer = observer

    def _build_initial_baseline(self) -> dict[str, str]:
        """Scan the monitored root and record hashes for sensitive files."""

        baseline = load_baseline()
        for path in self.monitored_root.rglob("*"):
            if path.is_file() and path.name in SENSITIVE_FILES:
                digest = sha256_for_file(path)
                if digest:
                    baseline[safe_relpath(path, self.monitored_root)] = digest
        return baseline

    def _emit_top_file_loop(self) -> None:
        """Print the most frequently modified sensitive file once per minute."""

        while not self._stop_event.wait(60):
            with self._lock:
                if not self._modified_counts:
                    continue
                file_name, count = max(self._modified_counts.items(), key=lambda item: item[1])
            print("\nMost Active Sensitive File:")
            print(file_name)
            print(f"Events: {count}")

    def _record_event(self, event_type: str, path: str, *, alert_override: str | None = None) -> None:
        """Print, log, audit, and score one sensitive file event."""

        file_path = Path(path)
        if file_path.name not in SENSITIVE_FILES:
            return

        timestamp = current_timestamp()
        display_name = file_path.name
        alert_level = alert_override or ALERT_LEVELS.get(event_type, "INFO")
        print(f"[{timestamp.split(' ')[1]}] {event_type} {display_name}")

        append_security_log(timestamp, event_type, display_name)
        append_audit_row(timestamp, event_type, display_name, alert_level)

        risk_delta = RISK_SCORES.get(event_type, 0)
        if risk_delta:
            with self._lock:
                self._risk_score += risk_delta
                if event_type == "MODIFIED":
                    self._modified_counts[display_name] += 1

            print(f"Current Risk Score: {self._risk_score}")
            if self._risk_score > 20:
                print("[CRITICAL SECURITY WARNING]")
                print("Potential unauthorized activity detected.")

        if event_type == "DELETED":
            print(f"[HIGH ALERT] {display_name} deleted")
        elif event_type == "RENAMED":
            print(f"[HIGH ALERT] {display_name} renamed")
        elif event_type == "MODIFIED":
            print(f"[MEDIUM ALERT] {display_name} modified")

    def _maybe_integrity_alert(self, file_path: Path) -> None:
        """Compare a modified file against the stored baseline."""

        if file_path.name not in SENSITIVE_FILES:
            return

        rel_path = safe_relpath(file_path, self.monitored_root)
        new_hash = sha256_for_file(file_path)
        if not new_hash:
            return

        with self._lock:
            previous_hash = self._baseline.get(rel_path)
            self._baseline[rel_path] = new_hash

        if previous_hash and previous_hash != new_hash:
            timestamp = current_timestamp()
            print(f"[INTEGRITY ALERT] {file_path.name} content changed")
            append_security_log(timestamp, "INTEGRITY_CHANGED", file_path.name)
            append_audit_row(timestamp, "INTEGRITY_CHANGED", file_path.name, ALERT_LEVELS["INTEGRITY_CHANGED"])
            save_baseline(self._baseline)

    def _store_baseline(self, file_path: Path) -> None:
        """Record or refresh the hash for one sensitive file."""

        rel_path = safe_relpath(file_path, self.monitored_root)
        digest = sha256_for_file(file_path)
        if not digest:
            return

        with self._lock:
            self._baseline[rel_path] = digest
        save_baseline(self._baseline)

    def _remove_baseline(self, file_path: Path) -> None:
        """Remove a sensitive file from the baseline if it disappeared."""

        rel_path = safe_relpath(file_path, self.monitored_root)
        with self._lock:
            self._baseline.pop(rel_path, None)
        save_baseline(self._baseline)

    def on_created(self, event: FileSystemEvent) -> None:
        """Handle file creation events."""

        if not event.is_directory:
            self._record_event("CREATED", event.src_path)
            self._store_baseline(Path(event.src_path))

    def on_modified(self, event: FileSystemEvent) -> None:
        """Handle file modification events."""

        if not event.is_directory:
            self._record_event("MODIFIED", event.src_path)
            self._maybe_integrity_alert(Path(event.src_path))

    def on_deleted(self, event: FileSystemEvent) -> None:
        """Handle file deletion events."""

        if not event.is_directory:
            self._record_event("DELETED", event.src_path)
            self._remove_baseline(Path(event.src_path))

    def on_moved(self, event: FileSystemEvent) -> None:
        """Handle rename and move events."""

        if event.is_directory:
            return

        source_path = Path(event.src_path)
        destination_path = Path(getattr(event, "dest_path", ""))
        source_name = source_path.name
        destination_name = destination_path.name

        if source_name in SENSITIVE_FILES:
            self._record_event("RENAMED", event.src_path)
            self._remove_baseline(source_path)
            if destination_name in SENSITIVE_FILES:
                self._store_baseline(destination_path)
        elif destination_name in SENSITIVE_FILES:
            self._record_event("RENAMED", getattr(event, "dest_path", event.src_path))
            self._store_baseline(destination_path)


def start_monitoring(directory: Path) -> None:
    """Start monitoring the supplied directory until interrupted."""

    handler = SensitiveFileHandler(directory)
    observer = Observer()
    handler.set_observer(observer)
    handler.start()

    observer.schedule(handler, str(directory), recursive=True)
    observer.start()

    print(f"Monitoring directory: {directory}")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping monitor...")
    finally:
        handler.stop()
        observer.stop()
        observer.join()
