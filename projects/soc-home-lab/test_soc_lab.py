import json
import unittest
from soc_lab import load_events, triage


def event(minute, kind, host="lab-vm", identifier=None):
    return json.dumps({"timestamp": f"2026-01-01T12:{minute:02}:00+00:00",
                       "host": host, "type": kind, "id": identifier or f"event-{minute}"})


class SOCTests(unittest.TestCase):
    def test_correlation(self):
        items, _ = load_events([event(0, "auth_alert"), event(5, "integrity_alert")])
        result = triage(items)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["evidence_ids"], ["event-0", "event-5"])

    def test_reverse_order(self):
        items, _ = load_events([event(5, "auth_alert"), event(0, "integrity_alert")])
        self.assertEqual(len(triage(items)), 1)

    def test_different_hosts(self):
        items, _ = load_events([event(0, "auth_alert"), event(5, "integrity_alert", "other")])
        self.assertEqual(triage(items), [])

    def test_expired(self):
        items, _ = load_events([event(0, "auth_alert"), event(11, "integrity_alert")])
        self.assertEqual(triage(items), [])

    def test_routine_only(self):
        items, _ = load_events([event(0, "routine"), event(5, "routine")])
        self.assertEqual(triage(items), [])

    def test_duplicate_id(self):
        items, _ = load_events([event(0, "auth_alert", identifier="same"), event(5, "integrity_alert", identifier="same")])
        self.assertEqual(triage(items), [])

    def test_invalid(self):
        items, errors = load_events(["oops", event(0, "unknown"), event(1, "routine")])
        self.assertEqual(errors, [1, 2])
        self.assertEqual(len(items), 1)

    def test_window_validation(self):
        with self.assertRaises(ValueError):
            triage([], 0)
