"""Exercise the menu, collectors, scoring, local logs and log viewer together."""
import io
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import main
from modules import file_monitor, ip_details, ip_watch, log_viewer, logger, network_info, recent_apps, startup_check


def windows_response(cmd, **kwargs):
    if cmd[0] == "netsh":
        output = "SSID : Test\nAuthentication : WPA3-Personal\nCipher : CCMP\nSignal : 80%"
    elif cmd[0] == "tasklist":
        output = '"Example.exe","333","Console","1","20,000 K"'
    elif cmd[0] == "netstat":
        output = ("TCP 127.0.0.2:1234 0.0.0.0:0 LISTENING 333\n"
                  "TCP 192.168.0.20:50000 1.1.1.1:443 ESTABLISHED 333\n")
    elif cmd[0] == "powershell" and "Get-NetFirewallProfile" in cmd[-1]:
        output = '[{"Name":"Private","Enabled":"True"}]'
    elif cmd[0] == "powershell" and ("Get-Process" in cmd[-1] or "Get-ScheduledTask" in cmd[-1]):
        output = "[]"
    else:
        raise AssertionError("Unexpected Windows command")
    return subprocess.CompletedProcess(cmd, 0, output, "")


class MenuTests(unittest.TestCase):
    def test_baseline_full_scan_and_log_viewer(self):
        with tempfile.TemporaryDirectory() as root:
            folder = Path(root)
            downloads = folder / "Downloads"
            downloads.mkdir()
            (downloads / "example.txt").write_text("demo")
            logs = folder / "logs"
            with (
                patch.object(logger, "LOG_DIR", str(logs)),
                patch.object(log_viewer, "LOG_DIR", str(logs)),
                patch.object(ip_watch, "DATA", str(folder / "known_ips.json")),
                patch.object(file_monitor, "downloads_folder", return_value=str(downloads)),
                patch.object(network_info, "report", return_value={"Hostname": "demo"}),
                patch.object(ip_details, "report", return_value={"Public IP": "192.0.2.1"}),
                patch.object(recent_apps, "get_recent", return_value=[]),
                patch.object(startup_check, "registry_entries", return_value=[]),
                patch.object(startup_check, "folder_entries", return_value=[]),
                patch("subprocess.run", side_effect=windows_response),
                patch("urllib.request.urlopen") as network,
                patch("builtins.input", side_effect=["8", "1", "0", "13", "12", "", "0", "0"]),
                redirect_stdout(io.StringIO()) as console,
            ):
                main.main()
                entries = log_viewer.load(log_viewer.list_logs()[0][1])
            network.assert_not_called()
            self.assertEqual(len(entries), 9)
            self.assertEqual(entries[-1]["data"]["score"], 0)
            self.assertIn("loopback only", console.getvalue())
            self.assertIn("Saved 9/9", console.getvalue())
            self.assertIn("0 / 100 [LOW]", console.getvalue())
            self.assertNotIn("Could not display", console.getvalue())
            self.assertFalse(any("Error" in e["data"] for e in entries))
