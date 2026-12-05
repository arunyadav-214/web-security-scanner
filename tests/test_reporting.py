from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import reporting


class ReportingTests(unittest.TestCase):
    def test_summary_counts_severities_and_unknown_levels(self):
        result = {"findings": [{"severity": "HIGH"}, {"severity": "medium"},
                               {"severity": "medium"}, {"severity": "other-value"}]}
        self.assertEqual(reporting.severity_summary(result), {
            "high": 1, "medium": 2, "low": 0, "info": 0, "other": 1,
        })

    def test_dynamic_content_is_html_escaped(self):
        payload = '<script>alert("x")</script>'
        result = {
            "url": payload, "final_url": payload, "status": payload,
            "findings": [{"severity": payload, "title": payload,
                          "details": payload, "recommendation": payload}],
        }
        html = reporting.render_html(result)
        self.assertNotIn(payload, html)
        self.assertNotIn('<script>', html)
        self.assertIn('&lt;script&gt;', html)
        self.assertIn('class="tag other"', html)

    def test_empty_report_is_honest_and_self_contained(self):
        html = reporting.render_html({"url": "https://example.test", "status": 200, "findings": []})
        self.assertIn('No findings were reported', html)
        self.assertIn('does not establish that the site is secure', html)
        self.assertNotIn('<script', html)
        self.assertNotIn('<link', html)
        self.assertIn('https://example.test', html)


if __name__ == '__main__':
    unittest.main()
