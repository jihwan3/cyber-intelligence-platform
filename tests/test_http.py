import socket
import unittest
import urllib.error

from cip.http import FetchError, HttpClient, UnsafeURLError, validate_url
from tests.helpers import PUBLIC, Router, client, http_error

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class ValidateUrlTests(unittest.TestCase):
    def test_rejects_plain_http(self):
        with self.assertRaises(UnsafeURLError):
            validate_url("http://services.nvd.nist.gov/x", resolver=PUBLIC)

    def test_rejects_unlisted_host(self):   # failure test 14: abnormal external URL
        with self.assertRaises(UnsafeURLError):
            validate_url("https://evil.example.com/x", resolver=PUBLIC)

    def test_rejects_private_resolution(self):   # SSRF / DNS rebinding to internal network
        for addr in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "::1", "192.168.1.1"):
            with self.assertRaises(UnsafeURLError, msg=addr):
                validate_url(NVD, resolver=lambda h, a=addr: [a])

    def test_rejects_non_global_special_ranges(self):
        # CGNAT shared space, benchmarking, documentation, IPv4-mapped loopback, IPv6 ULA
        for addr in ("100.64.0.1", "198.18.0.1", "192.0.2.10", "::ffff:127.0.0.1", "fd00::1", "fe80::1%eth0"):
            with self.assertRaises(UnsafeURLError, msg=addr):
                validate_url(NVD, resolver=lambda h, a=addr: [a])

    def test_rejects_credentials_and_ports(self):
        with self.assertRaises(UnsafeURLError):
            validate_url("https://user:pw@services.nvd.nist.gov/", resolver=PUBLIC)
        with self.assertRaises(UnsafeURLError):
            validate_url("https://services.nvd.nist.gov:8443/", resolver=PUBLIC)

    def test_accepts_allowlisted(self):
        validate_url(NVD, resolver=PUBLIC)


class RetryTests(unittest.TestCase):
    def test_rate_limit_then_success(self):   # failure test 4
        r = Router({"nvd": [http_error(429, "3"), http_error(503), b"{}"]})
        sleeps = []
        c = HttpClient(user_agent="t", opener=r, resolver=PUBLIC, sleep=sleeps.append)
        res = c.get(NVD)
        self.assertEqual(res.attempts, 3)
        self.assertEqual(len(sleeps), 2)
        self.assertGreaterEqual(sleeps[0], 3.0)        # Retry-After honoured
        self.assertGreater(sleeps[1], sleeps[0] - 3)  # exponential growth

    def test_timeout_exhausts_and_reports_real_error(self):   # failure test 5
        r = Router({"nvd": socket.timeout("timed out")})
        with self.assertRaises(FetchError) as cm:
            client(r, max_attempts=3).get(NVD)
        self.assertIsNone(cm.exception.status)          # no invented HTTP code
        self.assertIn("timed out", str(cm.exception))
        self.assertEqual(len(r.calls), 3)

    def test_non_retryable_status_fails_fast(self):
        r = Router({"nvd": http_error(404)})
        with self.assertRaises(FetchError) as cm:
            client(r).get(NVD)
        self.assertEqual(cm.exception.status, 404)
        self.assertEqual(len(r.calls), 1)

    def test_connection_refused(self):   # failure test 1: NVD unreachable
        r = Router({"nvd": urllib.error.URLError(ConnectionRefusedError("refused"))})
        with self.assertRaises(FetchError):
            client(r, max_attempts=2).get(NVD)

    def test_size_limit(self):
        r = Router({"nvd": b"x" * 2048})
        with self.assertRaises(FetchError) as cm:
            client(r).get(NVD, max_bytes=1024)
        self.assertIn("size limit", str(cm.exception))


class RedirectCredentialTests(unittest.TestCase):
    """The NVD API key must not follow a redirect to a different (even allowlisted) host."""

    def redirect(self, newurl):
        import email.message
        import urllib.request
        from cip.http import _SafeRedirect
        req = urllib.request.Request(NVD, headers={"apiKey": "secret-key", "User-Agent": "t"})
        return _SafeRedirect(frozenset({"services.nvd.nist.gov", "raw.githubusercontent.com"}), PUBLIC) \
            .redirect_request(req, None, 302, "Found", email.message.Message(), newurl)

    def test_key_dropped_on_cross_host_redirect(self):
        new = self.redirect("https://raw.githubusercontent.com/x")
        self.assertNotIn("apikey", {k.lower() for k, _ in new.header_items()})
        self.assertEqual(new.get_header("User-agent"), "t")

    def test_key_kept_on_same_host_redirect(self):
        new = self.redirect("https://services.nvd.nist.gov/rest/json/cves/2.0?page=2")
        self.assertEqual(dict(new.header_items()).get("Apikey"), "secret-key")


class PeerCheckTests(unittest.TestCase):
    """The address the socket really connected to is checked, not only the earlier DNS answer."""

    def conn_with_peer(self, addr):
        from unittest import mock
        from cip import http as h

        class FakeSock:
            closed = False
            def getpeername(self): return (addr, 443)
            def close(self): self.closed = True

        c = h._PeerCheckedHTTPSConnection("services.nvd.nist.gov")
        def fake_connect(self):
            self.sock = FakeSock()
        with mock.patch("http.client.HTTPSConnection.connect", fake_connect):
            c.connect()
        return c

    def test_internal_peer_rejected_and_closed(self):
        for addr in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "::1"):
            with self.assertRaises(UnsafeURLError):
                self.conn_with_peer(addr)

    def test_public_peer_allowed(self):
        self.assertEqual(self.conn_with_peer("93.184.216.34").sock.getpeername()[0], "93.184.216.34")


if __name__ == "__main__":
    unittest.main()
