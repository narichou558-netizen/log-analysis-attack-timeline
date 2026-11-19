import sys
import unittest
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from log_analyzer import detect_threats, build_timeline

def event(minute, event_type, status, ip="192.0.2.10", bytes_out=0):
    return {
        "timestamp": f"2026-11-17 10:{minute:02d}:00",
        "parsed_time": datetime(2026, 11, 17, 10, minute),
        "source_ip": ip, "username": "testuser",
        "event_type": event_type, "status": status,
        "bytes_out": bytes_out, "hostname": "TEST-PC", "line_number": minute + 2
    }

class AnalyzerTests(unittest.TestCase):
    def test_brute_force_and_following_success(self):
        events = [event(i, "login_failed", "failed") for i in range(5)]
        events.append(event(6, "login_success", "success"))
        findings = detect_threats(events)
        rules = [f["rule"] for f in findings]
        self.assertIn("Possible brute-force activity", rules)
        self.assertIn("Successful login after repeated failures", rules)

    def test_privilege_escalation(self):
        findings = detect_threats([event(1, "privilege_escalation", "success")])
        self.assertTrue(any(f["rule"] == "Privilege escalation" for f in findings))

    def test_large_outbound_transfer(self):
        findings = detect_threats([event(1, "network_transfer", "success", bytes_out=1500000)])
        self.assertTrue(any(f["rule"] == "Large outbound transfer" for f in findings))

    def test_timeline_is_sorted(self):
        events = [event(2, "file_access", "success"), event(1, "login_success", "success")]
        timeline = build_timeline(sorted(events, key=lambda x: x["parsed_time"]), [])
        self.assertEqual(timeline[0]["timestamp"], "2026-11-17 10:01:00")

if __name__ == "__main__":
    unittest.main()
