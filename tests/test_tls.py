from pathlib import Path
import ssl
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import audit_checks


class TLSChecksTests(unittest.TestCase):
    def test_http_is_explicitly_skipped_without_connecting(self):
        with patch.object(audit_checks.socket, "create_connection") as connect:
            result = audit_checks.check_tls("http://example.test/path?secret=123")
        self.assertEqual(result["status"], "skipped")
        self.assertNotIn("secret", str(result))
        connect.assert_not_called()

    def test_https_connection_is_verified_and_certificate_expiry_is_reported(self):
        connection = MagicMock()
        connection.__enter__.return_value = connection
        connection.getpeercert.return_value = {"notAfter": "Jan 20 00:00:00 2030 GMT"}
        connection.version.return_value = "TLSv1.3"
        connection.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
        raw = MagicMock()
        raw.__enter__.return_value = raw
        context = MagicMock()
        context.wrap_socket.return_value = connection
        with patch.object(audit_checks.ssl, "create_default_context", return_value=context), \
             patch.object(audit_checks.socket, "create_connection", return_value=raw) as connect, \
             patch.object(audit_checks.ssl, "cert_time_to_seconds", return_value=10000000), \
             patch.object(audit_checks.time, "time", return_value=10000000 - 5 * 86400):
            result = audit_checks.check_tls("https://example.test:8443/path?secret=123", 3)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["days_remaining"], 5)
        self.assertEqual(result["findings"][0]["severity"], "high")
        self.assertNotIn("secret", str(result))
        connect.assert_called_once_with(("example.test", 8443), timeout=3)
        context.wrap_socket.assert_called_once_with(raw, server_hostname="example.test")

    def test_certificate_validation_failure_is_incomplete_not_finding(self):
        with patch.object(audit_checks.socket, "create_connection", side_effect=ssl.SSLCertVerificationError("validation failed")):
            result = audit_checks.check_tls("https://example.test/")
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["findings"], [])

    def test_invalid_url_and_timeout_raise(self):
        for url in ("example.test", "file:///local", "https://a:b@example.test"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                audit_checks.check_tls(url)
        with self.assertRaises(ValueError):
            audit_checks.check_tls("https://example.test", 0)


if __name__ == "__main__":
    unittest.main()
