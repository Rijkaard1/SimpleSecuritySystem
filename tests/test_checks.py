import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from modules import checks, connections, file_monitor, log_viewer, logger, open_ports, settings, startup_check, wifi_safety


class SettingsTests(unittest.TestCase):
    def test_valid_partial_and_invalid_configuration(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            defaults = settings.load(path)
            path.write_text('{"download_days": 7, "common_ports": [443, 8443]}')
            configured = settings.load(path)
            self.assertEqual(configured["download_days"], 7)
            self.assertEqual(configured["common_ports"], [443, 8443])
            self.assertEqual(configured["scan_interval_seconds"], 30)
            for invalid in ("{", "[]", '{"common_ports":[0]}', '{"scan_interval_seconds":false}', '{"download_days":-1}'):
                path.write_text(invalid)
                with self.assertWarns(UserWarning):
                    self.assertEqual(settings.load(path), defaults)


class FileTests(unittest.TestCase):
    def test_unfinished_files_are_pending_and_not_hashed(self):
        with tempfile.TemporaryDirectory() as folder:
            for ext in file_monitor.IN_PROGRESS:
                (Path(folder) / ("example.exe" + ext.upper())).touch()
            with patch.object(file_monitor, "downloads_folder", return_value=folder), patch.object(file_monitor, "sha256") as hash_file:
                summary, rows = file_monitor.report()
        self.assertEqual(summary["PENDING"], len(file_monitor.IN_PROGRESS))
        self.assertEqual(summary["SAFE"], 0)
        self.assertTrue(all(row["Rating"] == "PENDING" for row in rows))
        hash_file.assert_not_called()

    def test_missing_downloads_is_not_an_empty_scan(self):
        with patch.object(file_monitor, "downloads_folder", return_value=""):
            with self.assertRaises(checks.CheckError):
                file_monitor.report()

    def test_missing_signature_result_is_incomplete(self):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "example.exe").touch()
            with patch.object(file_monitor, "downloads_folder", return_value=folder), patch.object(file_monitor, "check_signatures", return_value={}):
                summary, _ = file_monitor.report()
        self.assertIn("Incomplete", summary)
        self.assertEqual(summary["SAFE"], 0)

    def test_malformed_source_does_not_interrupt_file_checks(self):
        self.assertEqual(logger.source_origin("https://[invalid"), "unknown")
        result, _ = file_monitor.rate("app.exe", ".exe", {"Status": "NotSigned"}, "3", "https://[invalid")
        self.assertEqual(result, "WARNING")

    def test_shortcuts_unresolved_empty_and_resolved(self):
        link = r"C:\Apps\Example.lnk"
        other = r"C:\Apps\Other.lnk"
        good = r"C:\Apps\Good.lnk"
        target = r"C:\Apps\Good.exe"
        entries = [{"Name": name, "Source": "test", "Command": f'"{name}"'} for name in (link, other, good)]
        resolved = [{"Path": other, "Target": "", "Args": ""}, {"Path": good, "Target": target, "Args": ""}]
        with (
            patch.object(startup_check, "registry_entries", return_value=entries),
            patch.object(startup_check, "folder_entries", return_value=[]),
            patch.object(startup_check, "task_entries", return_value=[]),
            patch.object(startup_check, "_ps_list", return_value=resolved),
            patch.object(startup_check.os.path, "exists", return_value=True),
            patch.object(file_monitor, "check_signatures", return_value={target: {"Status": "Valid"}}),
        ):
            summary, rows = startup_check.report()
        self.assertEqual(summary["UNKNOWN"], 2)
        self.assertEqual(summary["SAFE"], 1)
        self.assertEqual(rows[-1]["Target"], target)

    def test_unresolved_double_extension_and_missing_shortcut_targets(self):
        path = r"C:\Apps\App.exe.lnk"
        self.assertEqual(startup_check.split_command(path), (path, ""))
        entry = {"Name": "Demo", "Source": "Startup folder", "Command": path}
        with (
            patch.object(startup_check, "registry_entries", return_value=[]),
            patch.object(startup_check, "folder_entries", return_value=[entry]),
            patch.object(startup_check, "task_entries", return_value=[]),
            patch.object(startup_check.os.path, "exists", return_value=False),
            patch.object(startup_check, "_ps_list", side_effect=[OSError(), [{"Path": path, "Target": r"C:\Apps\Missing.exe"}]]),
        ):
            for _ in range(2):
                self.assertEqual(startup_check.report()[1][0]["Rating"], "UNKNOWN")

    def test_startup_partial_failure_keeps_other_findings(self):
        entry = {"Name": "Demo", "Source": "test", "Command": r"C:\Temp\App.exe"}
        with (
            patch.object(startup_check, "registry_entries", return_value=[entry]),
            patch.object(startup_check, "folder_entries", return_value=[]),
            patch.object(startup_check, "task_entries", side_effect=PermissionError),
            patch.object(startup_check.os.path, "exists", return_value=False),
        ):
            summary, rows = startup_check.report()
        self.assertIn("Logon tasks", summary["Incomplete"])
        self.assertEqual(rows[0]["Rating"], "WARNING")

    def test_sensitive_sources_and_commands_never_reach_the_log(self):
        url = "https://USER:PASS@example.org/private-name?token=TOKEN#FRAGMENT"
        files = {"files": [{"Source": url}, {"Source": "file:///private-name"}]}
        entries = {"entries": [{"Name": "Demo", "Command": "app --password PASS", "Args": "TOKEN", "Rating": "WARNING"}]}
        with tempfile.TemporaryDirectory() as folder, patch.object(logger, "LOG_DIR", folder):
            first = logger.save("file_monitor", files)
            second = logger.save("startup_check", entries)
            raw = Path(first).read_text() + Path(second).read_text()
        for sensitive in ("USER", "PASS", "private-name", "TOKEN", "FRAGMENT", "--password"):
            self.assertNotIn(sensitive, raw)
        self.assertIn("https://example.org", raw)
        self.assertIn("WARNING", raw)
        self.assertEqual(files["files"][0]["Source"], url)
        self.assertIn("Command", entries["entries"][0])

    def test_old_and_new_log_summaries(self):
        old = {"Files in last 30 days": 1, "WARNING": 0, "SAFE": 1, "CAUTION": 0}
        entry = {"feature": "file_monitor", "data": {"summary": old}}
        self.assertIn("1 safe", log_viewer.summarize(entry))
        old["PENDING"] = 2
        self.assertIn("2 pending", log_viewer.summarize(entry))
        self.assertIn("INCOMPLETE", log_viewer.summarize({"feature": "startup_check", "data": {"Error": "Denied"}}))


class NetworkTests(unittest.TestCase):
    def test_unrecognized_output_cannot_be_mistaken_for_no_connections(self):
        for invalid in ("Access denied", "TCP 0.0.0.0:42 0.0.0.0:0 UNKNOWN 20"):
            with patch.object(connections, "_run", return_value=invalid), self.assertRaises(checks.CheckError):
                connections.tcp_rows("ESTABLISHED")

    def test_ipv6_connections_and_listeners_are_parsed_separately(self):
        output = ("TCP [::]:8000 [::]:0 LISTENING 123\n"
                  "TCP [::1]:53123 [2606:4700:4700::1111]:443 ESTABLISHED 123\n")
        with patch.object(connections, "_run", return_value=output), patch.object(connections, "_process_names", return_value={"123": "Example"}):
            self.assertEqual(open_ports.listeners()[0]["Addrs"], {"[::]"})
            self.assertEqual(connections.report()[1], [
                {"Remote IP": "2606:4700:4700::1111", "Type": "internet", "Port": "443", "Process": "Example"}
            ])

    def test_loopback_and_non_loopback_are_separate_from_firewall_access(self):
        addrs = [{"127.0.0.2"}, {"[::1]"}, {"[::ffff:127.0.0.3]"}, {"[::]", "127.0.0.1"}, {"0.0.0.0"}]
        items = [
            {"Port": 8000 + i, "PID": str(i), "Process": f"app{i}.exe", "Addrs": values}
            for i, values in enumerate(addrs)
        ]
        for state in ("ON", "OFF", "UNKNOWN"):
            with (
                patch.object(open_ports, "listeners", return_value=items),
                patch.object(open_ports, "_process_paths", return_value={}),
                patch.object(open_ports, "firewall_status", return_value={"Public": state}),
            ):
                summary, rows = open_ports.report()
            by_port = {row["Ports"][0]: row for row in rows}
            self.assertEqual(summary["Non-loopback listeners"], 2)
            for port in (8000, 8001, 8002):
                self.assertEqual(by_port[port]["Binding"], "loopback only")
            for port in (8003, 8004):
                self.assertEqual(by_port[port]["Remote access"], "unverified")
            self.assertNotIn("reachable", json.dumps([summary, rows]).lower())

    def test_firewall_off_on_secondary_profile(self):
        profiles = [{"Name": "Private", "Enabled": "True"}, {"Name": "Public", "Enabled": "False"}]
        with (
            patch.object(open_ports, "listeners", return_value=[]),
            patch.object(open_ports, "_process_paths", return_value={}),
            patch.object(open_ports, "powershell_json", return_value=profiles),
        ):
            self.assertEqual(open_ports.report()[0]["Firewall"], "OFF")

    def test_local_addresses_are_excluded_from_ip_lookups(self):
        for addr in ("127.0.0.2", "[fe80::1%5]", "[fd00::1]", "[::ffff:192.168.1.1]"):
            self.assertTrue(connections._is_private(addr))
        self.assertFalse(connections._is_private("[2606:4700:4700::1111]"))

    def test_failed_command_is_distinct_from_wifi_disconnected(self):
        result = subprocess.CompletedProcess([], 1, "", "denied")
        with patch("subprocess.run", return_value=result):
            with self.assertRaises(subprocess.CalledProcessError):
                wifi_safety.report()
        with patch.object(wifi_safety, "run", return_value="Status unavailable"):
            with self.assertRaises(checks.CheckError):
                wifi_safety.report()
        with patch.object(wifi_safety, "run", return_value="State : disconnected"):
            self.assertEqual(wifi_safety.report(), {"Status": "Not connected to Wi-Fi"})
