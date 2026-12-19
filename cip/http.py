"""Hardened HTTP fetching for collectors.

Controls (see docs/security.md):
- HTTPS only, host allowlist, redirects re-validated against the allowlist.
- Resolved addresses must be public (blocks SSRF to internal networks), and the address the
  socket actually connected to is checked again (closes the DNS re-resolution gap).
- Response size cap and timeout per request.
- Limited retries with exponential backoff + jitter on 429/5xx/network errors,
  honouring Retry-After.
- Errors carry the *actual* status code / exception text; nothing is invented.
- TLS verification is never disabled.
"""
from __future__ import annotations

import http.client
import ipaddress
import random
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Callable

ALLOWED_HOSTS = frozenset({
    "services.nvd.nist.gov",
    "api.first.org",
    "epss.cyentia.com",
    "epss.empiricalsecurity.com",
    "raw.githubusercontent.com",
    "www.cisa.gov",
})

RETRYABLE_STATUS = {429, 500, 502, 503, 504}


# Query parameters that carry credentials (OpenDART puts its key in the query string).
SENSITIVE_QUERY = frozenset({"crtfc_key", "apikey", "api_key", "servicekey", "key", "token"})


def redact_url(url: str) -> str:
    """The URL with credential query values replaced, for errors, logs and the DB."""
    try:
        p = urllib.parse.urlsplit(url)
    except ValueError:
        return "<unparseable url>"
    if not p.query:
        return url
    q = [(k, "REDACTED" if k.lower() in SENSITIVE_QUERY else v)
         for k, v in urllib.parse.parse_qsl(p.query, keep_blank_values=True)]
    return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path, urllib.parse.urlencode(q), p.fragment))


class FetchError(Exception):
    """A fetch that ultimately failed. `status` is the real HTTP status or None. The stored URL
    is redacted (credential query values removed)."""

    def __init__(self, url: str, message: str, status: int | None = None, attempts: int = 0):
        url = redact_url(url)
        super().__init__(f"{message} (url={url}, status={status}, attempts={attempts})")
        self.url = url
        self.status = status
        self.attempts = attempts
        self.message = message


class UnsafeURLError(FetchError):
    pass


@dataclass
class FetchResult:
    url: str
    status: int
    body: bytes
    headers: dict[str, str]
    attempts: int
    elapsed: float = 0.0


def _is_public_ip(addr: str) -> bool:
    """True only for globally routable unicast addresses. `is_global` also rejects ranges that
    `is_private` lets through, such as shared address space 100.64.0.0/10 (CGNAT)."""
    ip = ipaddress.ip_address(addr.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


def validate_url(url: str, allowed_hosts: frozenset[str] = ALLOWED_HOSTS,
                 resolver: Callable[[str], list[str]] | None = None) -> None:
    p = urllib.parse.urlsplit(url)
    if p.scheme != "https":
        raise UnsafeURLError(url, "only https URLs are allowed")
    host = (p.hostname or "").lower()
    if not host or host not in allowed_hosts:
        raise UnsafeURLError(url, f"host not in allowlist: {host!r}")
    if p.username or p.password:
        raise UnsafeURLError(url, "credentials in URL are not allowed")
    if p.port not in (None, 443):
        raise UnsafeURLError(url, "non-standard port is not allowed")
    resolve = resolver or (lambda h: [ai[4][0] for ai in socket.getaddrinfo(h, 443, proto=socket.IPPROTO_TCP)])
    try:
        addrs = resolve(host)
    except OSError as e:
        raise FetchError(url, f"DNS resolution failed: {e}") from e
    if not addrs or not all(_is_public_ip(a) for a in addrs):
        raise UnsafeURLError(url, f"host resolves to non-public address: {addrs}")


# Request headers that carry credentials. urllib copies request headers onto a redirect, so
# these are dropped whenever a redirect leaves the original host.
SENSITIVE_HEADERS = frozenset({"apikey", "authorization", "cookie", "proxy-authorization"})


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self, allowed_hosts, resolver):
        self.allowed_hosts = allowed_hosts
        self.resolver = resolver

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_url(newurl, self.allowed_hosts, self.resolver)
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and (urllib.parse.urlsplit(newurl).hostname or "").lower() != (req.host or "").split(":")[0].lower():
            strip_sensitive_headers(new)
        return new


def strip_sensitive_headers(req: urllib.request.Request) -> None:
    for store in (req.headers, req.unredirected_hdrs):
        for k in [k for k in store if k.lower() in SENSITIVE_HEADERS]:
            del store[k]


class _PeerCheckedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection that re-checks the connected peer address after DNS resolution.
    validate_url() resolves the host first; the connection resolves again, and a DNS answer that
    changed in between could point at an internal address. Checking getpeername() closes that gap.
    TLS verification stays at the library default (verified)."""

    def connect(self):
        super().connect()
        if getattr(self, "_tunnel_host", None):
            return        # via an HTTP proxy the peer is the proxy; the proxy resolves the target
        peer = self.sock.getpeername()[0]
        if not _is_public_ip(peer):
            self.sock.close()
            raise UnsafeURLError(f"https://{self.host}", f"connected to non-public address: {peer}")


class _PeerCheckedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_PeerCheckedHTTPSConnection, req, context=self._context)


@dataclass
class HttpClient:
    user_agent: str
    timeout: float = 60.0
    max_bytes: int = 64 * 1024 * 1024
    max_attempts: int = 4
    backoff_base: float = 2.0
    backoff_cap: float = 60.0
    allowed_hosts: frozenset[str] = ALLOWED_HOSTS
    resolver: Callable[[str], list[str]] | None = None
    sleep: Callable[[float], None] = time.sleep
    # Injected for tests: (request, timeout) -> response-like object.
    opener: Callable | None = None
    extra_headers: dict[str, str] = field(default_factory=dict)

    def _open(self, req):
        if self.opener is not None:
            return self.opener(req, self.timeout)
        op = urllib.request.build_opener(_PeerCheckedHTTPSHandler(),
                                         _SafeRedirect(self.allowed_hosts, self.resolver))
        return op.open(req, timeout=self.timeout)

    def get(self, url: str, headers: dict[str, str] | None = None, max_bytes: int | None = None) -> FetchResult:
        return self._request("GET", url, None, headers, max_bytes)

    def post_json(self, url: str, payload: dict, headers: dict[str, str] | None = None,
                  max_bytes: int | None = None) -> FetchResult:
        """POST a JSON body (read-only list APIs such as a board's paging endpoint). Same URL
        validation, redirect, size and retry rules as get()."""
        import json as _json
        body = _json.dumps(payload, ensure_ascii=False).encode("utf-8")
        hdrs = {"Content-Type": "application/json; charset=UTF-8", **(headers or {})}
        return self._request("POST", url, body, hdrs, max_bytes)

    def _request(self, method: str, url: str, data: bytes | None, headers: dict[str, str] | None,
                 max_bytes: int | None) -> FetchResult:
        validate_url(url, self.allowed_hosts, self.resolver)
        limit = max_bytes or self.max_bytes
        hdrs = {"User-Agent": self.user_agent, "Accept-Encoding": "identity", **self.extra_headers, **(headers or {})}
        last_err: FetchError | None = None
        t0 = time.monotonic()
        for attempt in range(1, self.max_attempts + 1):
            req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
            retry_after = None
            try:
                with self._open(req) as resp:
                    body = resp.read(limit + 1)
                    if len(body) > limit:
                        raise FetchError(url, f"response exceeds size limit {limit} bytes", resp.status, attempt)
                    return FetchResult(url, resp.status, body, {k.lower(): v for k, v in resp.headers.items()},
                                       attempt, time.monotonic() - t0)
            except urllib.error.HTTPError as e:
                last_err = FetchError(url, f"HTTP {e.code} {e.reason}", e.code, attempt)
                if e.code not in RETRYABLE_STATUS:
                    raise last_err from None
                retry_after = e.headers.get("Retry-After") if e.headers else None
            except FetchError:
                raise
            except (urllib.error.URLError, TimeoutError, socket.timeout, ConnectionError) as e:
                reason = getattr(e, "reason", e)
                last_err = FetchError(url, f"{type(e).__name__}: {reason}", None, attempt)
            if attempt < self.max_attempts:
                delay = min(self.backoff_cap, self.backoff_base ** attempt) + random.uniform(0, 1)
                if retry_after and str(retry_after).isdigit():
                    delay = max(delay, min(float(retry_after), 300.0))
                self.sleep(delay)
        assert last_err is not None
        last_err.attempts = self.max_attempts
        raise last_err
