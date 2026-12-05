from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import json
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import scanner


RESULT = {
    "url": "https://example.test/", "final_url": "https://example.test/", "status": 200,
    "findings": [{"severity": "medium", "title": "Example finding", "details": "Review this.",
                  "recommendation": "Apply a suitable configuration."}],
}


class CommandLineTests(unittest.TestCase):
    @patch.object(scanner, "scan_url", return_value=RESULT)
    def test_writes_html_and_prints_json(self, scan):
        with TemporaryDirectory() as directory, redirect_stdout(StringIO()) as output:
            report = Path(directory) / "report.html"
            code = scanner.main(["https://example.test/", "--json", "--html", str(report)])
            parsed = json.loads(output.getvalue())
            self.assertEqual(parsed["findings"][0]["title"], "Example finding")
            self.assertIn("Example finding", report.read_text(encoding="utf-8"))
            self.assertEqual(code, 0)

    @patch.object(scanner, "scan_url", return_value=RESULT)
    def test_fail_on_threshold(self, scan):
        with redirect_stdout(StringIO()):
            self.assertEqual(scanner.main(["https://example.test/", "--fail-on", "medium"]), 1)
            self.assertEqual(scanner.main(["https://example.test/", "--fail-on", "high"]), 0)

    @patch.object(scanner, "check_tls")
    @patch.object(scanner, "scan_url")
    def test_incomplete_tls_is_reported_and_returns_error(self, scan, tls):
        scan.return_value = deepcopy(RESULT)
        tls.return_value = {"status": "error", "reason": "connection failed", "findings": []}
        with TemporaryDirectory() as directory, redirect_stdout(StringIO()) as output:
            report = Path(directory) / "report.html"
            code = scanner.main(["https://example.test/", "--tls", "--json", "--html", str(report)])
            self.assertEqual(code, 2)
            self.assertEqual(json.loads(output.getvalue())["tls"]["status"], "error")
            self.assertIn("connection failed", report.read_text(encoding="utf-8"))

    @patch.object(scanner, "check_tls")
    @patch.object(scanner, "scan_url")
    def test_tls_findings_affect_threshold(self, scan, tls):
        scan.return_value = deepcopy(RESULT)
        tls.return_value = {"status": "ok", "findings": [{"severity": "high", "title": "Certificate",
                           "details": "Expires soon", "recommendation": "Renew"}]}
        with redirect_stdout(StringIO()):
            self.assertEqual(scanner.main(["https://example.test/", "--tls", "--fail-on", "high"]), 1)


if __name__ == "__main__":
    unittest.main()
