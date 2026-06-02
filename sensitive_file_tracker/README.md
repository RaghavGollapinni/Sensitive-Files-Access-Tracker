# Sensitive File Tracker

Sensitive File Tracker is a lightweight Python security monitor for watching critical files such as `passwords.txt`, `credentials.json`, `secrets.env`, and `api_keys.txt`.

## Features

- Watches a chosen directory with `watchdog`
- Monitors only configured sensitive file names
- Detects create, modify, delete, and rename events
- Writes security logs to `logs/security.log`
- Appends CSV audit entries to `reports/audit_report.csv`
- Tracks a running risk score
- Shows real-time alerts
- Computes SHA-256 integrity baselines in `reports/baseline.json`
- Reports the most active sensitive file every minute

## Installation

1. Install Python 3.10 or newer.
2. Install dependencies:

```bash
pip install -r sensitive_file_tracker/requirements.txt
```

## Usage

Run the CLI from the project root:

```bash
python sensitive_file_tracker/main.py
```

Or pass the directory as an argument:

```bash
python sensitive_file_tracker/main.py "D:\\ImportantFiles"
```

## Example Output

```text
=========================
Sensitive File Tracker
=========================

Directory:
D:\ImportantFiles

[10:21:00] MODIFIED credentials.json
[MEDIUM ALERT] credentials.json modified
Current Risk Score: 3
```

