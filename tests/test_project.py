import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import main  # noqa: E402
from analyzer import analyze_logs, extract_ips, read_log_lines  # noqa: E402
from detector import detect_suspicious_ips  # noqa: E402


def run_quietly(args):
    output = io.StringIO()
    with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
        code = main.main(args)
    return code, output.getvalue()


class AnalyzerTests(unittest.TestCase):
    def test_normal_file(self):
        results = analyze_logs(read_log_lines(ROOT / "sample_logs.txt"))
        self.assertEqual(results["total_entries"], 15)
        self.assertEqual(results["levels"],
                         {"INFO": 4, "WARNING": 9, "ERROR": 2})
        self.assertEqual(results["failed_logins"], 9)

    def test_empty_file(self):
        with tempfile.TemporaryDirectory() as folder:
            empty = Path(folder) / "empty.txt"
            empty.touch()
            code, output = run_quietly([str(empty), "-o", folder])
        self.assertEqual(code, 0)
        self.assertIn("no entries", output)

    def test_missing_file(self):
        code, output = run_quietly(["does_not_exist.log"])
        self.assertEqual(code, 1)
        self.assertIn("file not found", output)

    def test_permission_denied(self):
        with mock.patch("builtins.open", side_effect=PermissionError):
            code, output = run_quietly(["secret.log"])
        self.assertEqual(code, 1)
        self.assertIn("permission denied", output)

    def test_threshold_boundary(self):
        counts = {"192.0.2.1": 3, "192.0.2.2": 2}
        self.assertEqual(detect_suspicious_ips(counts, 3), [("192.0.2.1", 3)])

    def test_invalid_ip_ignored(self):
        self.assertEqual(extract_ips("bad 999.1.1.1 good 192.0.2.5."),
                         ["192.0.2.5"])

    def test_spoofed_username(self):
        line = ("2026-12-29 09:00:00 WARNING sshd: Failed password for invalid "
                "user x from 10.0.0.1 port 22 from 203.0.113.9 port 4000 ssh2")
        self.assertEqual(analyze_logs([line])["failed_by_ip"],
                         {"203.0.113.9": 1})


if __name__ == "__main__":
    unittest.main()
