import unittest

from phishguard.analyzer import analyze


class AnalyzerTests(unittest.TestCase):
    def test_clean_url_is_low_risk(self):
        r = analyze("https://www.google.com/search?q=cats")
        self.assertEqual(r.verdict, "Low risk")
        self.assertEqual(r.findings, [])

    def test_lookalike_login_page_is_high_risk(self):
        r = analyze("http://paypal-secure-login.xyz/verify/account?update=1")
        self.assertEqual(r.verdict, "High risk")
        self.assertGreaterEqual(r.score, 60)

    def test_ip_address_host_is_flagged(self):
        r = analyze("http://192.168.1.10/login")
        self.assertTrue(any("IP address" in f.reason for f in r.findings))

    def test_at_sign_trick_is_not_low_risk(self):
        r = analyze("https://google.com@evil.example.com/login")
        self.assertNotEqual(r.verdict, "Low risk")

    def test_shortener_is_flagged(self):
        r = analyze("https://bit.ly/abc123")
        self.assertTrue(any("shortener" in f.reason.lower() for f in r.findings))

    def test_missing_scheme_is_not_penalized(self):
        r = analyze("example.com/page")
        self.assertFalse(any("HTTP instead" in f.reason for f in r.findings))

    def test_empty_url_raises(self):
        with self.assertRaises(ValueError):
            analyze("   ")


if __name__ == "__main__":
    unittest.main()
