"""CLI entry point for the sensitive file tracker."""

from __future__ import annotations

import argparse
from pathlib import Path

try:
    from .logger import ensure_runtime_directories
    from .monitor import start_monitoring
except ImportError:  # pragma: no cover - allows running as a script
    from logger import ensure_runtime_directories
    from monitor import start_monitoring


def resolve_directory(arg_value: str | None) -> Path:
    """Resolve the directory to monitor from the CLI or user input."""

    if arg_value:
        return Path(arg_value).expanduser().resolve()

    entered = input("Enter directory to monitor: ").strip()
    return Path(entered).expanduser().resolve()


def main() -> int:
    """Run the tracker CLI."""

    parser = argparse.ArgumentParser(description="Sensitive File Access Tracker")
    parser.add_argument("directory", nargs="?", help="Directory to monitor")
    args = parser.parse_args()

    ensure_runtime_directories()

    print("=========================")
    print("Sensitive File Tracker")
    print("=========================")
    print()

    directory = resolve_directory(args.directory)
    if not directory.exists() or not directory.is_dir():
        print(f"Directory does not exist: {directory}")
        return 1

    print("Directory:")
    print(directory)
    print()
    start_monitoring(directory)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

