import unittest
from url_detector import analyze_url


class DetectorTests(unittest.TestCase):
    def test_normal(self):
        self.assertEqual(analyze_url("https://example.com")["score"], 0)

    def test_http(self):
        self.assertIn("Unencrypted HTTP scheme", analyze_url("http://example.com")["indicators"])

    def test_userinfo(self):
        result = analyze_url("https://example.com@127.0.0.1/verify")
        self.assertEqual(result["rating"], "High indicators")
        self.assertEqual(result["hostname"], "127.0.0.1")

    def test_ip(self):
        self.assertIn("IP address instead of hostname", analyze_url("https://[::1]/")["indicators"])

    def test_idn(self):
        self.assertIn("Internationalized hostname; review spelling", analyze_url("https://bücher.example/")["indicators"])

    def test_encoded_path(self):
        self.assertIn("Encoded characters in path", analyze_url("https://example.com/%61")["indicators"])

    def test_many_labels(self):
        self.assertIn("Many hostname labels", analyze_url("https://a.b.c.d.example/")["indicators"])

    def test_invalid(self):
        for url in ("", "file:///tmp/test", "https://", "https://example.com:abc", "https://bad host", "https://bad_host", "https://example.com\\x"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                analyze_url(url)

    def test_query_not_returned(self):
        self.assertNotIn("private-token", str(analyze_url("https://example.com/?token=private-token")))
