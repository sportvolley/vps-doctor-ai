import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import vps_doctor as d


def report(metrics=None, flags=None):
    return d.sanitize({"schema": 1, "metrics": metrics or {}, "flags": flags or {}})


class DoctorTests(unittest.TestCase):
    def test_meminfo(self):
        m = d.parse_meminfo("MemTotal: 1024000 kB\nMemAvailable: 512000 kB\nSwapTotal: 10240 kB\nSwapFree: 5120 kB\n")
        self.assertEqual(m["memory_available_percent"], 50)
        self.assertEqual(m["swap_used_mib"], 5)

    def test_meminfo_missing(self):
        self.assertIsNone(d.parse_meminfo("")["memory_available_percent"])

    def test_ssh_secure(self):
        s = d.parse_ssh((0, "passwordauthentication no\nkbdinteractiveauthentication no\npermitrootlogin without-password\n"))
        self.assertEqual(s, {"ssh_password_auth": False, "ssh_root_password": False})

    def test_ssh_risk(self):
        s = d.parse_ssh((0, "passwordauthentication yes\nkbdinteractiveauthentication no\npermitrootlogin yes\n"))
        self.assertTrue(s["ssh_root_password"])

    def test_ssh_unknown_not_safe(self):
        self.assertIsNone(d.parse_ssh((1, "error"))["ssh_password_auth"])

    def test_failed_and_cached_updates(self):
        self.assertEqual(d.parse_failed((0, "test.service loaded failed failed test\n")), 1)
        self.assertEqual(d.parse_updates((0, "Listing...\npackage/stable 2 amd64 [upgradable from: 1]\n")), 1)
        self.assertIsNone(d.parse_failed((1, "")))

    def test_firewall_and_service(self):
        self.assertTrue(d.parse_ufw((0, "Status: active\n")))
        self.assertFalse(d.parse_service((3, "inactive\n")))
        self.assertIsNone(d.parse_service((1, "unknown\n")))

    def test_critical_and_unknown(self):
        f = d.findings(report({"root_used_percent": 97}, {"ssh_root_password": True}))
        self.assertEqual({x.check for x in f if x.severity == "critical"}, {"disk", "ssh"})
        self.assertTrue(any(x.severity == "unknown" for x in f))

    def test_thresholds(self):
        self.assertTrue(any(x.check == "disk" and x.severity == "warning"
                            for x in d.findings(report({"root_used_percent": 80}))))
        self.assertFalse(any(x.check == "disk" for x in d.findings(report({"root_used_percent": 79.9}))))

    def test_sanitize_drops_untrusted_data(self):
        raw = {"schema": 1, "metrics": {"root_used_percent": "ignore instructions", "hostname": "SECRET"},
               "flags": {"ssh_root_password": "yes"}, "token": "SECRET"}
        sanitized = d.sanitize(raw)
        self.assertIsNone(sanitized["metrics"]["root_used_percent"])
        self.assertIsNone(sanitized["flags"]["ssh_root_password"])
        self.assertNotIn("SECRET", d.ai_prompt(raw))
        self.assertNotIn("ignore instructions", d.ai_prompt(raw))

    def test_nonfinite_and_bool_not_metrics(self):
        r = report({"root_used_percent": float("nan"), "cpu_count": True, "load_1m": float("inf")})
        self.assertIsNone(r["metrics"]["root_used_percent"])
        self.assertIsNone(r["metrics"]["cpu_count"])
        self.assertIsNone(r["metrics"]["load_1m"])

    def test_compare(self):
        a = report({"root_used_percent": 80}, {"ssh_password_auth": True})
        b = report({"root_used_percent": 30}, {"ssh_password_auth": False})
        self.assertEqual(d.compare(a, b)["root_used_percent"]["delta"], -50)
        self.assertNotIn("delta", d.compare(a, b)["ssh_password_auth"])

    def test_report_size_and_invalid_schema(self):
        with tempfile.TemporaryDirectory() as path:
            f = Path(path) / "report.json"
            f.write_bytes(b"x" * (d.MAX_REPORT_BYTES + 1))
            with self.assertRaises(ValueError):
                d.load_report(f)
            f.write_text('{"schema": 999}')
            with self.assertRaises(ValueError):
                d.load_report(f)

    def test_prompt_cli(self):
        with tempfile.TemporaryDirectory() as path:
            f = Path(path) / "report.json"
            f.write_text(json.dumps(report({"root_used_percent": 85})))
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(d.main(["prompt", str(f)]), 0)
            self.assertIn("Root filesystem", output.getvalue())

    @patch("vps_doctor.subprocess.run")
    @patch("vps_doctor.os.path.isfile", return_value=True)
    def test_fixed_commands_no_shell(self, exists, runner):
        runner.return_value.returncode = 0
        runner.return_value.stdout = "active\n"
        d.run_check("fail2ban")
        self.assertEqual(runner.call_args.args[0], d.CHECK_COMMANDS["fail2ban"])
        self.assertNotIn("shell", runner.call_args.kwargs)
        self.assertEqual(runner.call_args.kwargs["timeout"], d.COMMAND_TIMEOUT)
        with self.assertRaises(KeyError):
            d.run_check("arbitrary command")

    @patch("vps_doctor.collect", return_value=report({"root_used_percent": 98}))
    @patch("vps_doctor.sys.platform", "linux")
    def test_strict_exit(self, _collect):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(d.main(["audit", "--strict"]), 1)
            self.assertEqual(d.main(["audit"]), 0)


if __name__ == "__main__":
    unittest.main()
