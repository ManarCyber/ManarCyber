"""Analyze normalized authentication events in local JSON Lines logs."""
import argparse
from collections import defaultdict, deque
from datetime import datetime, timedelta
import ipaddress
import json
from pathlib import Path


def parse_events(lines):
    events, errors = [], []
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
            timestamp = datetime.fromisoformat(item["timestamp"])
            if timestamp.utcoffset() is None:
                raise ValueError("Timezone required")
            source = str(ipaddress.ip_address(item["source_ip"]))
            user, event = item["user"], item["event"]
            if not isinstance(user, str) or not user or event not in ("login_failed", "login_success"):
                raise ValueError("Invalid user or event")
            events.append((timestamp, source, user, event))
        except (ValueError, TypeError, KeyError, AttributeError):
            errors.append(number)
    return sorted(events), errors


def analyze(events, threshold=5, minutes=5):
    if threshold < 2 or minutes <= 0:
        raise ValueError("Threshold must be >= 2 and window must be positive.")
    queues = defaultdict(deque)
    alerts = []
    for time, source, user, event in sorted(events):
        queue = queues[source]
        while queue and time - queue[0][0] > timedelta(minutes=minutes):
            queue.popleft()
        if event == "login_failed":
            queue.append((time, user))
            if len(queue) == threshold:
                alerts.append({"type": "repeated_failed_logins", "source_ip": source,
                               "count": len(queue), "timestamp": time.isoformat()})
        elif event == "login_success" and sum(u == user for _, u in queue) >= threshold:
            alerts.append({"type": "success_after_failures", "source_ip": source,
                           "user": user, "timestamp": time.isoformat()})
    return alerts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("--threshold", type=int, default=5)
    parser.add_argument("--minutes", type=int, default=5)
    args = parser.parse_args()
    try:
        with args.log.open(encoding="utf-8") as stream:
            events, errors = parse_events(stream)
        print(json.dumps({"events": len(events), "invalid_lines": errors,
                          "alerts": analyze(events, args.threshold, args.minutes)}, indent=2))
    except (ValueError, OSError) as exc:
        parser.exit(2, f"Error: {exc}\n")


if __name__ == "__main__":
    main()
