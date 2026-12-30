# Security Log Analyzer

An offline Python analyzer for normalized authentication logs, using synthetic events to practice detection engineering. It does not connect to any real system. Developed as a guided, AI-assisted portfolio project.

## Run

Python 3.12; standard library only.

    python3 log_analyzer.py sample_logs.jsonl
    python3 log_analyzer.py sample_logs.jsonl --threshold 5 --minutes 5

## Input

One JSON object per line, with a timezone-aware ISO 8601 timestamp, source IP, username, and event (`login_failed` or `login_success`).

    {"timestamp":"2026-01-01T12:00:00+00:00","source_ip":"192.0.2.10","user":"lab-user","event":"login_failed"}

The sample uses reserved documentation IP addresses and invented usernames.

## Detection logic

- Repeated failed logins: threshold failures from one IP within the sliding time window.
- Success after failures: a successful login for the same username and IP after threshold failures in that window.
- Malformed lines are skipped and reported by line number.

The included sample contains seven valid events and produces two alerts. See `sample_report.json` for the actual example run.

## Tests

    python3 -m unittest -v

7 tests passed: threshold detection, success after failures, window expiry, IP/user isolation, malformed records, sorting, and settings validation.

## Limitations

Events are loaded into memory and sorted; this is a batch analyzer, not real-time monitoring. Equal timestamps have no guaranteed real-world ordering. Thresholds can generate false positives and may miss distributed activity. Normalize real logs with an appropriate adapter and use only logs you are authorized to access; never publish private logs or real usernames.

## Skills demonstrated

Event parsing, sliding windows, alert rules, authentication monitoring, and unit testing.
