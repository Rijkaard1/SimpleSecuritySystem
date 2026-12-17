import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import main
from modules import connections, ip_watch
from modules.checks import CheckError


def connection(program="demo.exe", port="443", ip="192.0.2.1"):
    return {"Type": "internet", "Remote IP": ip, "Port": port, "Process": program}


class HistoryTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.history = Path(folder.name) / "known_ips.json"
        self.backup = self.history.with_suffix(".json.bak")
        self.enterContext(patch.object(ip_watch, "DATA", str(self.history)))
        self.enterContext(patch.object(ip_watch, "COMMON_PORTS", {"80", "443"}))
        self.owner = self.enterContext(patch.object(ip_watch, "_owner", return_value="demo"))
        self.current = self.enterContext(patch.object(connections, "get_connections", return_value=[connection()]))

    def test_corrupt_or_wrong_shape_never_becomes_baseline(self):
        for raw in ("{broken", "[]", "null", '{"192.0.2.1":{"status":"flagged"}}'):
            with self.subTest(raw=raw):
                self.history.write_text(raw)
                with self.assertRaises(CheckError):
                    ip_watch.scan()
                self.assertEqual(self.history.read_text(), raw)
                self.assertFalse(self.backup.exists())

    def test_valid_backup_preserves_flags_after_corruption_or_deletion(self):
        self.assertEqual(ip_watch.scan(), ([], True, 1))
        self.current.return_value = [connection(port="8080")]
        ip_watch.scan()
        self.history.write_text("{broken")
        with self.assertWarns(UserWarning):
            alerts, baseline, _ = ip_watch.scan()
        self.assertFalse(baseline)
        self.assertEqual(alerts[0]["Level"], "HIGH")
        self.assertEqual(self.history.read_bytes(), self.backup.read_bytes())
        self.history.unlink()
        with self.assertWarns(UserWarning):
            self.assertEqual(ip_watch.flagged_ips(), ["192.0.2.1"])

    def test_two_damaged_files_are_preserved(self):
        self.history.write_text("{")
        self.backup.write_text("[]")
        with self.assertRaises(CheckError):
            ip_watch.scan()
        self.assertEqual(self.history.read_text(), "{")
        self.assertEqual(self.backup.read_text(), "[]")

    def test_interrupted_save_leaves_no_partial_files(self):
        ip_watch.scan()
        before = self.history.read_bytes()
        self.current.return_value = [connection("other.exe")]
        for operation in ("fsync", "replace"):
            with patch.object(ip_watch.os, operation, side_effect=OSError):
                with self.assertRaises(OSError):
                    ip_watch.scan()
            self.assertEqual(self.history.read_bytes(), before)
            self.assertEqual(self.backup.read_bytes(), before)
            self.assertFalse(list(self.history.parent.glob("*.tmp")))

    def test_trust_is_limited_to_observed_programs_and_ports(self):
        ip_watch.scan()
        self.assertEqual(ip_watch.scan()[0], [])
        for row in (connection("another.exe"), connection("another.exe", "8888")):
            self.current.return_value = [row]
            alerts = ip_watch.scan()[0]
            self.assertEqual(alerts[0]["Level"], "HIGH")
            self.assertEqual(ip_watch.flagged_ips(), ["192.0.2.1"])
            self.assertTrue(ip_watch.trust("192.0.2.1"))
            self.assertEqual(ip_watch.scan()[0], [])
        entry = json.loads(self.history.read_text())["192.0.2.1"]
        self.assertEqual(entry["ports"], ["443", "8888"])
        self.owner.assert_not_called()

    def test_new_common_port_alerts_once_without_high(self):
        ip_watch.scan()
        self.current.return_value = [connection(port="80")]
        self.assertEqual(ip_watch.scan()[0][0]["Level"], "NEW")
        self.assertEqual(ip_watch.scan()[0], [])

    def test_read_only_score_observes_changes_without_lookups(self):
        ip_watch.scan()
        before = self.history.read_bytes()
        found = ip_watch.assess([connection("new.exe"), connection(port="8000", ip="192.0.2.2")])
        self.assertEqual(set(found), {"192.0.2.1", "192.0.2.2"})
        self.assertEqual(before, self.history.read_bytes())
        self.assertEqual(ip_watch.flagged_ips(), [])
        self.owner.assert_not_called()

    def test_live_mode_reports_changes_to_already_shown_ip(self):
        ip_watch.scan()
        self.current.side_effect = [[connection("two.exe")], [connection("two.exe")], [connection("three.exe")]]
        with patch("time.sleep", side_effect=[None, None, KeyboardInterrupt]), patch.object(main, "save_result") as save:
            with redirect_stdout(io.StringIO()):
                main.ip_watch_live()
        self.assertEqual(save.call_count, 2)
        self.assertIn("three.exe", save.call_args.args[1][0]["Programs"])
