"""Offline SOC training lab: correlate synthetic endpoint and login alerts."""
import argparse
import json
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

KINDS = {"auth_alert", "integrity_alert", "routine"}


def load_events(lines):
    events, invalid = [], []
    for index, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
            stamp = datetime.fromisoformat(event["timestamp"])
            if stamp.utcoffset() is None:
                raise ValueError("Timezone required")
            host, kind, identifier = event["host"], event["type"], event["id"]
            if any(not isinstance(s, str) or not s for s in (host, kind, identifier)) or kind not in KINDS:
                raise ValueError("Invalid event")
            events.append((stamp, host, kind, identifier))
        except (ValueError, TypeError, KeyError, AttributeError):
            invalid.append(index)
    return sorted(events), invalid


def triage(events, window_minutes=10):
    if window_minutes <= 0:
        raise ValueError("Window must be positive.")
    by_host = defaultdict(list)
    seen_ids = set()
    for event in sorted(events):
        if event[3] not in seen_ids:
            by_host[event[1]].append(event)
            seen_ids.add(event[3])
    incidents = []
    for host, items in sorted(by_host.items()):
        pending = {}
        for timestamp, _, kind, identifier in items:
            pending = {k: (time, event_id) for k, (time, event_id) in pending.items()
                       if timestamp - time <= timedelta(minutes=window_minutes)}
            if kind == "routine":
                continue
            other = "integrity_alert" if kind == "auth_alert" else "auth_alert"
            if other in pending:
                earlier, other_id = pending[other]
                incidents.append({"host": host, "priority": "high",
                                  "first_seen": earlier.isoformat(), "last_seen": timestamp.isoformat(),
                                  "evidence_ids": [other_id, identifier],
                                  "recommendation": "Validate both alerts; collect authorized evidence and escalate for review."})
                pending.clear()
            else:
                pending[kind] = (timestamp, identifier)
    return incidents


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events", type=Path)
    args = parser.parse_args()
    with args.events.open(encoding="utf-8") as stream:
        events, invalid = load_events(stream)
    print(json.dumps({"events": len(events), "invalid_lines": invalid,
                      "incidents": triage(events)}, indent=2))


if __name__ == "__main__":
    main()
