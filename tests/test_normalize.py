import unittest

from tech_scan.normalize import expand_targets
from tech_scan.url_policy import redirect_target, same_hostname, same_site


class NormalizeTests(unittest.TestCase):
    def test_expand_bare_domain_to_http_and_https(self):
        self.assertEqual(
            [candidate.url for candidate in expand_targets("example.com")],
            ["http://example.com", "https://example.com"],
        )

    def test_expand_explicit_scheme_to_single_target(self):
        self.assertEqual(
            [candidate.url for candidate in expand_targets("http://example.com")],
            ["http://example.com"],
        )
        self.assertEqual(
            [candidate.url for candidate in expand_targets("https://example.com")],
            ["https://example.com"],
        )

    def test_expand_preserves_explicit_port_and_path(self):
        self.assertEqual(
            [
                candidate.url
                for candidate in expand_targets("https://example.com:8443/a/")
            ],
            ["https://example.com:8443/a"],
        )

    def test_expand_accepts_ipv6_idn_and_query_colon(self):
        self.assertEqual(
            [candidate.url for candidate in expand_targets("https://[::1]:8443/a/")],
            ["https://[::1]:8443/a"],
        )
        self.assertEqual(
            [candidate.url for candidate in expand_targets("https://münchen.de/")],
            ["https://münchen.de"],
        )
        self.assertEqual(
            [candidate.url for candidate in expand_targets("example.com/path?a=1:2")],
            ["http://example.com/path?a=1:2", "https://example.com/path?a=1:2"],
        )

    def test_normalize_rejects_unsupported_scheme(self):
        with self.assertRaises(ValueError):
            expand_targets("ftp://example.com")

    def test_bare_port_requires_scheme(self):
        with self.assertRaisesRegex(ValueError, "scheme is required"):
            expand_targets("example.com:8080")

    def test_normalize_rejects_malformed_urls_and_hosts(self):
        invalid_targets = [
            "",
            "   ",
            "https://a[",
            "a[",
            "https://[invalid]",
            "http://:80",
            "http://user@",
            "http://example.com:0",
            "http://example.com:99999",
            "http://..",
            "http://.example.com",
            "http://example..com",
            "http://" + "a" * 64 + ".com",
            "http://a b",
            "http://a\x00b",
            "://example.com",
        ]
        for raw in invalid_targets:
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    expand_targets(raw)

    def test_same_site_handles_subdomains_public_suffixes_and_ips(self):
        self.assertTrue(
            same_site("https://app.example.com/", "https://cdn.example.com/a.js")
        )
        self.assertTrue(
            same_site("https://www.example.co.uk/", "https://static.example.co.uk/a.js")
        )
        self.assertFalse(
            same_site("https://example.co.uk/", "https://other.co.uk/a.js")
        )
        self.assertFalse(
            same_site("https://app.example.com/", "https://widget.intercom.io/w.js")
        )
        self.assertTrue(
            same_site("http://127.0.0.1:8000/", "http://127.0.0.1:8080/a.js")
        )
        self.assertFalse(same_site("http://127.0.0.1/", "http://127.0.0.2/a.js"))

    def test_url_policy_handles_malformed_urls_without_throwing(self):
        self.assertFalse(same_hostname("https://example.com", "https://a["))
        self.assertFalse(same_hostname("https://a[", "https://example.com"))
        self.assertFalse(same_site("https://example.com", "https://a["))
        self.assertIsNone(redirect_target("https://example.com", "https://a["))


if __name__ == "__main__":
    unittest.main()
