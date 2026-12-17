import io
import subprocess
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import main
from modules import ip_watch, log_viewer, reports, risk_score


class AssessmentTests(unittest.TestCase):
    def setUp(self):
        responses = {
            "network": {"Hostname": "demo"},
            "ip_details": {"Public IP": "192.0.2.1"},
            "wifi_safety": {"Safety rating": "SAFE"},
            "file_monitor": ({}, []),
            "startup_check": ({}, []),
            "open_ports": ({"Firewall": "ON"}, []),
            "connections": ({}, []),
            "recent_apps": ({}, []),
        }
        self.collectors = {}
        for feature, (module, _) in reports.REPORTS.items():
            mock = patch.object(module, "report", return_value=responses[feature])
            self.collectors[feature] = self.enterContext(mock)
        self.history = self.enterContext(patch.object(ip_watch, "_load", return_value={}))
        self.save = self.enterContext(patch.object(main.logger, "save", return_value="test.log"))
        self.output = self.enterContext(redirect_stdout(io.StringIO()))

    def test_complete_results_still_have_a_score(self):
        self.assertEqual(risk_score.run()["score"], 0)
        self.collectors["open_ports"].return_value = ({"Firewall": "OFF"}, [])
        self.collectors["wifi_safety"].return_value = {"Safety rating": "UNSAFE"}
        self.collectors["file_monitor"].return_value = ({}, [{"Rating": "WARNING"}])
        result = risk_score.run()
        self.assertEqual((result["score"], result["band"]), (55, "HIGH"))
        self.assertIn("55 / 100", log_viewer.summarize({"feature": "risk_score", "data": result}))

    def test_failure_preserves_findings_without_reassurance(self):
        self.collectors["file_monitor"].side_effect = PermissionError
        self.collectors["wifi_safety"].side_effect = subprocess.TimeoutExpired("private-command", 30)
        self.collectors["startup_check"].return_value = ({"Incomplete": "Tasks unavailable"}, [{"Rating": "WARNING"}])
        self.collectors["open_ports"].return_value = ({"Firewall": "UNKNOWN"}, [])
        self.history.return_value = None
        _, result = main.do_risk()
        self.assertIsNone(result["score"])
        self.assertEqual(result["band"], "INCOMPLETE")
        self.assertEqual(set(result["issues"]), {"Wi-Fi", "Firewall", "Downloads", "Startup", "IP alerts"})
        self.assertIn("startup program", self.output.getvalue())
        self.assertNotIn("No risks", self.output.getvalue())
        self.assertNotIn("private-command", self.output.getvalue())
        self.assertNotIn("[LOW]", self.output.getvalue())
        self.assertIn("INCOMPLETE", log_viewer.summarize({"feature": "risk_score", "data": result}))

    def test_pending_and_unknown_items_prevent_clean_verdict(self):
        self.collectors["file_monitor"].return_value = ({}, [{"Rating": "PENDING"}])
        self.collectors["startup_check"].return_value = ({}, [{"Rating": "UNKNOWN"}])
        self.assertEqual(set(risk_score.run()["issues"]), {"Downloads", "Startup"})

    def test_run_all_continues_after_check_and_log_failure(self):
        self.collectors["file_monitor"].side_effect = RuntimeError("private argument")
        self.save.side_effect = [OSError()] + ["test.log"] * 8
        with patch("builtins.input", side_effect=["13", "0"]):
            main.main()
        for collector in self.collectors.values():
            collector.assert_called_once()
        saved = {call.args[0]: call.args[1] for call in self.save.call_args_list}
        self.assertEqual(saved["risk_score"]["band"], "INCOMPLETE")
        self.assertIn("Error", saved["file_monitor"])
        self.assertIn("Saved 8/9", self.output.getvalue())
        self.assertNotIn("private argument", str(saved))
        self.assertNotIn("private argument", self.output.getvalue())

    def test_options_11_and_13_share_current_ip_assessment(self):
        self.collectors["connections"].return_value = ({}, [
            {"Remote IP": "192.0.2.1", "Port": "8080", "Process": "demo.exe", "Type": "internet"}
        ])
        with patch.object(ip_watch, "_save") as write, patch.object(ip_watch, "_owner") as lookup:
            score = risk_score.run()
            self.history.return_value = {}
            main.run_all()
        self.assertEqual(score["score"], 5)
        self.assertEqual(self.save.call_args.args, ("risk_score", score))
        write.assert_not_called()
        lookup.assert_not_called()
