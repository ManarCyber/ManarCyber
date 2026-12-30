import json
import unittest
from log_analyzer import parse_events, analyze


def event(minute, kind="login_failed", source="192.0.2.10", user="demo"):
    return json.dumps({"timestamp": f"2026-01-01T12:{minute:02}:00+00:00",
                       "source_ip": source, "user": user, "event": kind})


class AnalyzerTests(unittest.TestCase):
    def test_threshold(self):
        events, _ = parse_events(event(i) for i in range(5))
        self.assertEqual(analyze(events)[0]["type"], "repeated_failed_logins")

    def test_success_after_failures(self):
        events, _ = parse_events([*(event(i) for i in range(5)), event(5, "login_success")])
        self.assertEqual([a["type"] for a in analyze(events)], ["repeated_failed_logins", "success_after_failures"])

    def test_outside_window(self):
        events, _ = parse_events(event(i) for i in range(0, 30, 6))
        self.assertEqual(analyze(events), [])

    def test_separate_sources(self):
        events, _ = parse_events(event(i, source=f"192.0.2.{i+1}") for i in range(5))
        self.assertEqual(analyze(events), [])

    def test_other_user(self):
        events, _ = parse_events([*(event(i) for i in range(5)), event(5, "login_success", user="other")])
        self.assertEqual(len(analyze(events)), 1)

    def test_bad_lines(self):
        events, errors = parse_events(["bad", "{}", event(0), event(1, source="not-ip")])
        self.assertEqual(len(events), 1)
        self.assertEqual(errors, [1, 2, 4])

    def test_order_and_config(self):
        events, _ = parse_events([event(2), event(0), event(1)])
        self.assertEqual(len(analyze(events, threshold=3)), 1)
        with self.assertRaises(ValueError):
            analyze(events, threshold=1)
