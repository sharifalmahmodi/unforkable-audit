import tempfile
import unittest

from _helpers import fake_client
from unforkable_audit.http_client import (FetchError, HttpClient, SSRFError,
                                          validate_public_hostname, validate_url)


class TestSSRF(unittest.TestCase):
    def test_localhost(self): self.assertRaises(SSRFError, validate_public_hostname, "localhost")
    def test_loopback(self): self.assertRaises(SSRFError, validate_public_hostname, "127.0.0.1")
    def test_private(self): self.assertRaises(SSRFError, validate_public_hostname, "10.0.0.5")
    def test_link_local_metadata(self): self.assertRaises(SSRFError, validate_public_hostname, "169.254.169.254")
    def test_ipv6_loopback(self): self.assertRaises(SSRFError, validate_public_hostname, "::1")
    def test_dot_local(self): self.assertRaises(SSRFError, validate_public_hostname, "db.local")
    def test_single_label(self): self.assertRaises(SSRFError, validate_public_hostname, "intranet")
    def test_public_ok(self): self.assertEqual(validate_public_hostname("pypi.org"), "pypi.org")
    def test_resolves_private_rejected(self):
        with self.assertRaises(SSRFError):
            validate_public_hostname("sneaky.example.com", resolve=True, resolver=lambda h: ["192.168.1.1"])
    def test_resolves_public_ok(self):
        self.assertEqual(validate_public_hostname("x.example.com", resolve=True,
                                                  resolver=lambda h: ["93.184.216.34"]), "x.example.com")
    def test_trusted_api_host_fake_ip_dns_ok(self):
        # TLS verifies identity for fixed API hosts; fake-IP proxies map them to 198.18/15.
        self.assertTrue(validate_url("https://pypi.org/x", resolve=True,
                                     resolver=lambda h: ["198.18.0.1"]))
        with self.assertRaises(SSRFError):
            validate_url("https://user.example.com/x", resolve=True, resolver=lambda h: ["198.18.0.1"])
    def test_http_rejected(self): self.assertRaises(SSRFError, validate_url, "http://pypi.org/x")
    def test_credentials_rejected(self): self.assertRaises(SSRFError, validate_url, "https://u:p@pypi.org/x")
    def test_odd_port_rejected(self): self.assertRaises(SSRFError, validate_url, "https://pypi.org:8443/x")
    def test_file_scheme(self): self.assertRaises(SSRFError, validate_url, "file:///etc/passwd")


class TestClient(unittest.TestCase):
    def test_get_json(self):
        c = fake_client({"pypi.org": (200, {"a": 1})})
        self.assertEqual(c.get_json("https://pypi.org/x")[1], {"a": 1})
    def test_404_returned_not_raised(self):
        c = fake_client({"pypi.org": (404, {})})
        self.assertEqual(c.get("https://pypi.org/x")[0], 404)
    def test_429_rate_limited(self):
        c = fake_client({"api.github.com": (429, {})})
        with self.assertRaises(FetchError) as ctx:
            c.get("https://api.github.com/repos/a/b")
        self.assertTrue(ctx.exception.rate_limited)
    def test_403_rate_limit_header(self):
        c = fake_client({"api.github.com": (403, {}, {"X-RateLimit-Remaining": "0"})})
        with self.assertRaises(FetchError) as ctx:
            c.get("https://api.github.com/repos/a/b")
        self.assertTrue(ctx.exception.rate_limited)
    def test_plain_403_not_rate_limit(self):
        c = fake_client({"api.github.com": (403, {"message": "forbidden"})})
        self.assertEqual(c.get("https://api.github.com/x")[0], 403)
    def test_bare_403_hard_stop_when_opted_in(self):
        c = fake_client({"rdap.org": (403, {"message": "forbidden"})})
        with self.assertRaises(FetchError):
            c.get("https://rdap.org/domain/a.org", stop_host_on_403=True)
        with self.assertRaises(FetchError):
            c.get("https://rdap.org/domain/b.org", stop_host_on_403=True)
        self.assertEqual(len(c.calls), 1)  # second domain never requested
    def test_timeout_propagates(self):
        c = fake_client({"pypi.org": FetchError("timeout", timeout=True)})
        with self.assertRaises(FetchError) as ctx:
            c.get("https://pypi.org/x")
        self.assertTrue(ctx.exception.timeout)
    def test_invalid_json(self):
        c = fake_client({"pypi.org": (200, b"<html>")})
        self.assertRaises(FetchError, c.get_json, "https://pypi.org/x")
    def test_oversize_rejected(self):
        c = fake_client({"pypi.org": (200, b"x" * 50)}, max_bytes=10)
        self.assertRaises(FetchError, c.get, "https://pypi.org/x")
    def test_cache_hit_and_no_token_in_cache(self):
        with tempfile.TemporaryDirectory() as d:
            c = fake_client({"pypi.org": (200, {"a": 1})}, cache_dir=d)
            c.get_json("https://pypi.org/x", headers={"Authorization": "Bearer SECRET"})
            c.get_json("https://pypi.org/x")
            self.assertEqual((c.request_count, c.cache_hits), (1, 1))
            import pathlib
            blob = "".join(p.read_text() for p in pathlib.Path(d).iterdir())
            self.assertNotIn("SECRET", blob)
    def test_throttle_sleeps(self):
        slept, times = [], iter([0.0, 0.0, 0.1, 0.1])
        c = HttpClient(transport=lambda u, h, t: (200, {}, b"{}"), min_interval=1.0,
                       sleep=slept.append, clock=lambda: next(times))
        c.get("https://pypi.org/a"); c.get("https://pypi.org/b")
        self.assertTrue(slept and slept[0] > 0)
    def test_user_agent_identifies_tool(self):
        c = fake_client({"pypi.org": (200, {})})
        c.get("https://pypi.org/x")
        self.assertIn("unforkable-audit", c.calls[0][1]["User-Agent"])


if __name__ == "__main__":
    unittest.main()
