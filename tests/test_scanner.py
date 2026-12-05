from email.message import Message
from pathlib import Path
import sys
from unittest.mock import MagicMock, patch
from urllib.error import URLError
from urllib.request import Request
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import scanner


def headers_with_good_security():
    headers = Message()
    headers['Content-Security-Policy'] = "default-src 'self'; frame-ancestors 'none'"
    headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    headers['X-Content-Type-Options'] = 'nosniff'
    headers['X-Frame-Options'] = 'DENY'
    headers['Referrer-Policy'] = 'no-referrer'
    headers['Permissions-Policy'] = 'geolocation=()'
    return headers


def titles(result):
    return {finding['title'] for finding in result['findings']}


class HeaderAnalysisTests(unittest.TestCase):
    def test_missing_headers_are_reported(self):
        result = scanner.analyze_response('https://example.test/', 200, Message())
        self.assertTrue({
            'Missing Content-Security-Policy',
            'Missing Strict-Transport-Security',
            'Missing X-Content-Type-Options',
            'Missing X-Frame-Options',
            'Missing Referrer-Policy',
            'Missing Permissions-Policy',
        }.issubset(titles(result)))
        self.assertEqual(result['status'], 200)

    def test_present_headers_do_not_produce_missing_header_findings(self):
        result = scanner.analyze_response('https://example.test/', 200, headers_with_good_security())
        self.assertFalse(any(title.startswith('Missing ') for title in titles(result)))

    def test_each_set_cookie_is_checked_and_values_are_not_exposed(self):
        headers = headers_with_good_security()
        headers['Set-Cookie'] = 'safe=topsecret; Secure; HttpOnly; SameSite=Strict'
        headers['Set-Cookie'] = 'session=anothersecret; Path=/'
        result = scanner.analyze_response('https://example.test/', 200, headers)
        self.assertTrue({
            'Cookie missing Secure',
            'Cookie missing HttpOnly',
            'Cookie missing SameSite',
        }.issubset(titles(result)))
        self.assertNotIn('topsecret', str(result))
        self.assertNotIn('anothersecret', str(result))

    def test_secure_cookie_has_no_missing_attribute_findings(self):
        headers = headers_with_good_security()
        headers['Set-Cookie'] = 'session=secret; Secure; HttpOnly; SameSite=Lax'
        result = scanner.analyze_response('https://example.test/', 200, headers)
        self.assertFalse(any(title.startswith('Cookie missing ') for title in titles(result)))


class RequestTests(unittest.TestCase):
    def test_scan_analyzes_response_and_hides_query_in_report(self):
        headers = Message()
        headers['Content-Security-Policy'] = "default-src 'self'"
        headers['Set-Cookie'] = 'session=test; HttpOnly'
        response = MagicMock()
        response.__enter__.return_value = response
        response.status = 200
        response.headers = headers
        response.geturl.return_value = 'https://example.test/path?secret=123'
        opener = MagicMock()
        opener.open.return_value = response
        with patch.object(scanner.urllib.request, 'build_opener', return_value=opener):
            result = scanner.scan_url('https://example.test/path?secret=123', timeout=2)
        self.assertEqual(result['status'], 200)
        self.assertEqual(result['url'], 'https://example.test/path')
        self.assertEqual(result['final_url'], 'https://example.test/path')
        self.assertNotIn('secret=123', str(result))
        self.assertIn('Missing X-Content-Type-Options', titles(result))
        self.assertIn('Cookie missing SameSite', titles(result))
        self.assertNotIn('Cookie missing HttpOnly', titles(result))
        request = opener.open.call_args.args[0]
        self.assertEqual(request.get_method(), 'GET')
        self.assertEqual(opener.open.call_args.kwargs['timeout'], 2)

    def test_rejects_invalid_urls_and_timeout(self):
        for url in ('example.test', 'file:///etc/passwd', 'https://user:secret@example.test/'):
            with self.subTest(url=url), self.assertRaises(ValueError):
                scanner.scan_url(url)
        with self.assertRaises(ValueError):
            scanner.scan_url('https://example.test/', timeout=0)

    def test_redirect_to_another_host_is_rejected(self):
        redirect = scanner._SameHostRedirect('example.test')
        request = Request('https://example.test/')
        with self.assertRaises(URLError):
            redirect.redirect_request(request, None, 302, 'Found', {}, 'https://other.test/')


if __name__ == '__main__':
    unittest.main()
