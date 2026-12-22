"""Run from the repository root: python3 -m unittest discover -s tests"""

import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import alert_monitor


class CheckAbuseIPDB(unittest.TestCase):
    def check(self, ip):
        """Return (status, address sent to AbuseIPDB or None)."""
        with mock.patch.object(alert_monitor.requests, "get") as get:
            get.return_value.json.return_value = {"data": {"abuseConfidenceScore": 42}}
            status = alert_monitor.check_abuseipdb(ip, "key")
        return status, get.call_args.kwargs["params"]["ipAddress"] if get.called else None

    def test_public_addresses_are_checked(self):
        # 172.2x and 172.3x outside 172.16.0.0/12 used to be taken for private
        for ip in ("8.8.8.8", "172.15.0.1", "172.32.0.1", "172.33.0.1", "172.2.3.4",
                   "172.200.1.1", "172.255.0.1", "2606:4700:4700::1111"):
            with self.subTest(ip=ip):
                self.assertEqual(self.check(ip), ("abuse score: 42%", ip))

    def test_non_public_addresses_are_skipped(self):
        for ip in ("10.0.0.1", "172.16.0.1", "172.20.0.1", "172.31.255.254", "192.168.1.1",
                   "127.0.0.1", "169.254.1.1", "100.64.0.1", "::1", "fe80::1", "fd00::1",
                   "::ffff:10.0.0.1"):
            with self.subTest(ip=ip):
                status, sent = self.check(ip)
                self.assertIn("internal/private IP", status)
                self.assertIsNone(sent)

    def test_mapped_ipv4_is_sent_as_ipv4(self):
        self.assertEqual(self.check("::ffff:8.8.8.8"), ("abuse score: 42%", "8.8.8.8"))

    def test_missing_or_invalid(self):
        self.assertEqual(self.check(None), ("no IP", None))
        self.assertEqual(self.check("LOCAL"), ("not an IP address — skip", None))


if __name__ == "__main__":
    unittest.main()
