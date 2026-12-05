from email.message import Message
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import scanner


def titles(headers):
    return {item['title'] for item in scanner.analyze_response('https://example.test', 200, headers)['findings']}


class AdvancedHeaderChecks(unittest.TestCase):
    def test_csp_warnings_apply_to_script_policy_not_style_policy(self):
        headers = Message()
        headers['Content-Security-Policy'] = "default-src 'self'; script-src * 'unsafe-inline' 'unsafe-eval'; style-src 'unsafe-inline'"
        self.assertTrue({'CSP permits inline scripts', 'CSP permits unsafe evaluation',
                         'CSP permits scripts from broad sources'} <= titles(headers))
        headers.replace_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'unsafe-inline'")
        self.assertFalse({'CSP permits inline scripts', 'CSP permits unsafe evaluation',
                          'CSP permits scripts from broad sources'} & titles(headers))

    def test_frame_ancestors_avoids_missing_legacy_header(self):
        headers = Message()
        headers['Content-Security-Policy'] = "default-src 'self'; frame-ancestors 'none'"
        self.assertNotIn('Missing X-Frame-Options', titles(headers))
        headers.replace_header('Content-Security-Policy', "default-src 'self'; frame-ancestors")
        self.assertIn('Missing X-Frame-Options', titles(headers))

    def test_cookie_prefixes_and_secret_redaction(self):
        headers = Message()
        headers.add_header('Set-Cookie', '__Host-session=hidden1; Secure; Path=/; Domain=example.test; SameSite=Lax; HttpOnly')
        headers.add_header('Set-Cookie', '__Secure-other=hidden2; SameSite=Lax; HttpOnly')
        result = scanner.analyze_response('https://example.test', 200, headers)
        found = {item['title'] for item in result['findings']}
        self.assertIn('Invalid __Host- cookie prefix', found)
        self.assertIn('Invalid __Secure- cookie prefix', found)
        self.assertNotIn('hidden1', str(result))
        self.assertNotIn('hidden2', str(result))
        valid = Message()
        valid.add_header('Set-Cookie', '__Host-session=hidden3; Secure; Path=/; SameSite=Lax; HttpOnly')
        self.assertNotIn('Invalid __Host- cookie prefix', titles(valid))

    def test_disclosure_cors_and_referrer(self):
        headers = Message()
        headers['Server'] = 'ExampleServer/1.2'
        headers['Referrer-Policy'] = 'unsafe-url'
        headers['Access-Control-Allow-Origin'] = '*'
        headers['Access-Control-Allow-Credentials'] = 'true'
        self.assertTrue({'Server version disclosed', 'Permissive Referrer-Policy',
                         'Incompatible CORS credentials configuration'} <= titles(headers))
        headers.replace_header('Server', 'ExampleServer')
        headers.replace_header('Referrer-Policy', 'strict-origin-when-cross-origin')
        headers.replace_header('Access-Control-Allow-Origin', 'https://example.test')
        self.assertFalse({'Server version disclosed', 'Permissive Referrer-Policy',
                          'Incompatible CORS credentials configuration'} & titles(headers))


if __name__ == '__main__':
    unittest.main()
