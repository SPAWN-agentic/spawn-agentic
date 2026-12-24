"""Bounded sprint telemetry pulse tests."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "tools", "sprint_pulse.py")
FUTURE = "2099-01-01T00:00:00Z"


class TestPulse(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.snap = os.path.join(self.d.name, "snap.json")
        self.prev = os.path.join(self.d.name, "prev.json")

    def tearDown(self):
        self.d.cleanup()

    def pulse(self, data, *args, expires=FUTURE):
        with open(self.snap, "w") as f:
            json.dump(data, f)
        return subprocess.run([sys.executable, TOOL, "--snapshot", self.snap, "--previous", self.prev,
                               "--expires-at", expires, *args], capture_output=True, text=True)

    def test_first_then_silent_then_delta(self):
        base = {"views": 100, "signups": 10, "errors": 0}
        self.assertIn("first snapshot", self.pulse(base).stdout)
        r = self.pulse(base)
        self.assertEqual((r.returncode, r.stdout), (0, ""))
        r = self.pulse({"views": 120, "signups": 11, "errors": 0})
        self.assertEqual(r.returncode, 0)
        self.assertIn("views 100->120 (+20)", r.stdout)

    def test_anomaly_flags_and_five_line_cap(self):
        self.pulse({"views": 100, "signups": 10, "conversions": 5, "errors": 0, "clicks": 9, "bounces": 1})
        r = self.pulse({"views": 150, "signups": 5, "conversions": 9, "errors": 2, "clicks": 12, "bounces": 3})
        self.assertEqual(r.returncode, 4)
        self.assertIn("ANOMALY: errors +2; signups -50%", r.stdout)
        self.assertLessEqual(len(r.stdout.strip().splitlines()), 5)

    def test_nested_metrics(self):
        self.pulse({"funnel": {"views": 1}})
        self.assertIn("funnel.views 1->2", self.pulse({"funnel": {"views": 2}}).stdout)

    def test_expiry_is_mandatory_utc_and_enforced(self):
        r = subprocess.run([sys.executable, TOOL, "--snapshot", self.snap, "--previous", self.prev],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertEqual(self.pulse({"views": 1}, expires="2020-01-01T00:00:00Z").returncode, 3)
        self.assertIn("EXPIRED", self.pulse({"views": 1}, expires="2020-01-01T00:00:00Z").stdout)
        self.assertEqual(self.pulse({"views": 1}, expires="2099-01-01T00:00:00+02:00").returncode, 2)
        self.assertEqual(self.pulse({"views": 1}, expires="2099-01-01T00:00:00").returncode, 2)
        r = self.pulse({"views": 1}, "--now", "2099-01-01T00:00:00Z")
        self.assertEqual(r.returncode, 3)
        self.assertFalse(os.path.exists(self.prev))

    def test_bad_snapshot(self):
        with open(self.snap, "w") as f:
            f.write("{bad")
        r = subprocess.run([sys.executable, TOOL, "--snapshot", self.snap, "--previous", self.prev,
                            "--expires-at", FUTURE], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()
