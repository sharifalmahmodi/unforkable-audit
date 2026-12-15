"""Small stdlib HTTP client: cache, throttle, timeouts, rate limits, SSRF guards.

Only HTTPS is fetched. Hostnames that are loopback / private / link-local /
reserved (literally, or after DNS resolution on the real transport) are
rejected before any connection. Known limit: DNS is re-resolved by urllib at
connect time, so this reduces but cannot mathematically eliminate DNS-rebinding
TOCTOU; the tool only ever fetches a short list of public registry/API hosts
plus RDAP, and never arbitrary user-supplied internal URLs.
"""
from __future__ import annotations

import gzip
import hashlib
import http.client
import io
import ipaddress
import json
import os
import re
import socket
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

USER_AGENT = "unforkable-audit/0.1.0 (+read-only continuity audit; stdlib)"
# Fixed public API hosts the tool itself chooses. For these, TLS certificate
# verification (not the resolved address) establishes identity, so the DNS
# address check is skipped: corporate resolvers and fake-IP proxies legitimately
# map them to non-global ranges (e.g. 198.18/15). User-influenced hosts
# (homepage domains, redirect targets) always get the full check.
TRUSTED_API_HOSTS = {"registry.npmjs.org", "pypi.org", "api.github.com",
                     "api.deps.dev", "rdap.org", "cloudflare-dns.com"}


class FetchError(Exception):
    def __init__(self, message, status=None, rate_limited=False, timeout=False,
                 oversize=False):
        super().__init__(message)
        self.status, self.rate_limited, self.timeout = status, rate_limited, timeout
        self.oversize = oversize


class SSRFError(FetchError):
    pass


def _ip_is_public(ip_text):
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        return None
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    # is_global, not "not is_private": shared/CGNAT space (100.64/10) is
    # neither private nor global in ipaddress, and must still be refused.
    return bool(ip.is_global)


def validate_public_hostname(hostname, resolve=False, resolver=None):
    """Raise SSRFError unless *hostname* is a plausible public hostname."""
    if not hostname or not isinstance(hostname, str):
        raise SSRFError("missing hostname")
    host = hostname.strip().rstrip(".").lower()
    if host in ("localhost",) or host.endswith((".localhost", ".local", ".internal",
                                                 ".intranet", ".home", ".corp", ".lan")):
        raise SSRFError(f"refusing non-public hostname: {host}")
    if len(host) > 253 or not re.fullmatch(
            r"[^\s_./:@\[\]#?%\\]+(\.[^\s_./:@\[\]#?%\\]+)*|\[?[0-9a-fA-F:]+\]?", host):
        raise SSRFError(f"refusing malformed hostname: {host}")
    if any(len(label) > 63 or label.startswith("-") or label.endswith("-")
           for label in host.strip("[]").split(".")):
        raise SSRFError(f"refusing malformed hostname: {host}")
    public = _ip_is_public(host.strip("[]"))
    if public is not None:
        if not public:
            raise SSRFError(f"refusing non-public IP address: {host}")
        return host
    if "." not in host:
        raise SSRFError(f"refusing single-label hostname: {host}")
    if all(re.fullmatch(r"(0[xX][0-9a-fA-F]+|\d+)", label) for label in host.split(".")):
        # Not a valid dotted quad above, but some resolvers still read
        # 0177.0.0.1 / 0x7f.0.0.1 / 2130706433-style forms as addresses.
        raise SSRFError(f"refusing numeric hostname that is not a public IP: {host}")
    if resolve:
        lookup = resolver or (lambda h: [i[4][0] for i in socket.getaddrinfo(h, 443)])
        try:
            addresses = lookup(host)
        except OSError as exc:
            raise FetchError(f"DNS resolution failed for {host}: {exc}") from exc
        if not addresses:
            raise FetchError(f"DNS resolution returned no addresses for {host}")
        for addr in addresses:
            if _ip_is_public(addr) is not True:
                raise SSRFError(f"{host} resolves to a non-public address; refusing")
    return host


def validate_url(url, resolve=False, resolver=None):
    try:
        parsed = urlparse(url)
        port = parsed.port  # raises on :abc / :99999 instead of returning
    except ValueError as exc:
        raise SSRFError(f"refusing malformed URL: {exc}") from exc
    if parsed.scheme != "https":
        raise SSRFError(f"only https URLs are fetched, got {parsed.scheme!r}")
    if parsed.username or parsed.password:
        raise SSRFError("refusing URL with embedded credentials")
    if port not in (None, 443):
        raise SSRFError("refusing non-standard port")
    trusted = (parsed.hostname or "").lower() in TRUSTED_API_HOSTS
    validate_public_hostname(parsed.hostname, resolve=resolve and not trusted,
                             resolver=resolver)
    return url


class HttpClient:
    """transport(url, headers, timeout) -> (status, headers_dict, body_bytes).

    Injecting a transport makes every collector testable offline. Tokens are
    passed in headers by callers and are never stored, logged or cached in keys.
    """

    def __init__(self, transport=None, cache_dir=None, cache_ttl=86400,
                 min_interval=0.25, timeout=15, max_bytes=64_000_000,
                 sleep=time.sleep, clock=time.monotonic):
        self.transport = transport
        self.cache_dir = Path(cache_dir) if cache_dir else None
        self.cache_ttl, self.min_interval, self.timeout = cache_ttl, min_interval, timeout
        self.max_bytes, self._sleep, self._clock = max_bytes, sleep, clock
        self._last_request_by_host = {}
        self._rate_limited_hosts = set()
        self.request_count = 0
        self.cache_hits = 0

    # -- cache (URL hash only; no headers, so no token can leak into it) ----
    def _cache_path(self, url):
        return self.cache_dir / (hashlib.sha256(url.encode()).hexdigest() + ".json")

    def _cache_get(self, url):
        if not self.cache_dir:
            return None
        try:
            data = json.loads(self._cache_path(url).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(data, dict) or data.get("url") != url:
            return None
        stored = data.get("stored_at")
        if (not isinstance(stored, (int, float)) or isinstance(stored, bool)
                or not isinstance(data.get("status"), int)
                or not isinstance(data.get("body"), str)
                or not -300 <= time.time() - stored <= self.cache_ttl):
            return None  # corrupt/foreign/future-dated entry: a miss, never a crash
        self.cache_hits += 1
        return data["status"], {}, data["body"].encode("utf-8", "surrogateescape")

    def _cache_put(self, url, status, body):
        if not self.cache_dir or status != 200:
            return
        try:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            tmp = self._cache_path(url).with_suffix(f".{os.getpid()}.tmp")
            tmp.write_text(json.dumps(
                {"url": url, "status": status, "stored_at": time.time(),
                 "body": body.decode("utf-8", "surrogateescape")}), encoding="utf-8")
            tmp.replace(self._cache_path(url))  # atomic: no torn entries
        except OSError:
            pass  # a read-only/full cache degrades to no cache, not a failed audit

    def _throttle(self, host):
        """At least min_interval seconds between requests to the same host."""
        last = self._last_request_by_host.get(host)
        if last is not None and self.min_interval > 0:
            wait = self.min_interval - (self._clock() - last)
            if wait > 0:
                self._sleep(wait)
        self._last_request_by_host[host] = self._clock()

    def _real_transport(self, url, headers, timeout):
        validate_url(url, resolve=True)
        req = urllib.request.Request(url, headers=headers, method="GET")
        opener = urllib.request.build_opener(_SafeRedirect())
        try:
            with opener.open(req, timeout=timeout) as resp:
                return resp.status, dict(resp.headers.items()), resp.read(self.max_bytes + 1)
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read(self.max_bytes + 1) or b""
            except (http.client.HTTPException, ConnectionError, OSError):
                body = b""
            return exc.code, dict(exc.headers.items()) if exc.headers else {}, body
        except (TimeoutError, socket.timeout) as exc:
            raise FetchError(f"timeout fetching {url}", timeout=True) from exc
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, (TimeoutError, socket.timeout)):
                raise FetchError(f"timeout fetching {url}", timeout=True) from exc
            raise FetchError(f"network error fetching {url}: {exc.reason}") from exc
        except (http.client.HTTPException, ConnectionError, OSError) as exc:
            # Includes RemoteDisconnected, connection resets and TLS/socket
            # failures raised outside URLError. A transport failure is
            # Unknown for the caller, never a crash and never a finding.
            raise FetchError(f"network error fetching {url}: {exc}") from exc

    def get(self, url, headers=None, use_cache=True, stop_host_on_403=False):
        """Return (status, body_bytes). Raises FetchError on transport failure,
        rate limiting (429, or 403 with rate-limit headers) and SSRF refusal.
        Other HTTP statuses (404 etc.) are returned for the caller to classify."""
        validate_url(url, resolve=False)
        host = (urlparse(url).hostname or "").lower()
        if use_cache:
            hit = self._cache_get(url)
            if hit:
                return hit[0], hit[2]
        if host in self._rate_limited_hosts:
            # Hard stop: a host that rate-limited this run is not called
            # again (cache hits above are still fine). No retry loops,
            # no token/IP rotation; the caller records Unknown.
            raise FetchError(f"rate limited by {host} earlier in this run; "
                             "not calling it again", rate_limited=True)
        self._throttle(host)
        self.request_count += 1
        hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json",
                "Accept-Encoding": "gzip"}
        hdrs.update(headers or {})
        transport = self.transport or self._real_transport
        status, resp_headers, body = transport(url, hdrs, self.timeout)
        resp_headers = {str(k).lower(): str(v) for k, v in (resp_headers or {}).items()}
        if body is None:
            body = b""
        if resp_headers.get("content-encoding", "").lower() == "gzip" and body:
            # npm full packuments are large (typescript: ~16 MB of JSON,
            # ~2 MB gzipped). Decompress with a cap, never unbounded.
            try:
                with gzip.GzipFile(fileobj=io.BytesIO(body)) as gz:
                    body = gz.read(self.max_bytes + 1)
            except (OSError, EOFError) as exc:  # corrupt or truncated stream
                raise FetchError(f"invalid gzip response from {url}: {exc}",
                                 status=status) from exc
        rate_limited = status == 429 or (
            status == 403 and (resp_headers.get("x-ratelimit-remaining") == "0"
                               or "retry-after" in resp_headers
                               or b"rate limit" in body.lower()[:500]
                               or b"rate_limit" in body.lower()[:500]))
        if rate_limited or (stop_host_on_403 and status == 403):
            # Respect the limit/refusal: hard stop for this host, checked
            # before the size cap so an oversize body cannot dodge the stop.
            # RDAP registries may return a bare 403 with no rate-limit
            # markers; callers opt in rather than keep asking that host.
            self._rate_limited_hosts.add(host)
            why = "rate limited" if rate_limited else "refused (bare 403)"
            raise FetchError(f"{why} by {host} (HTTP {status}); hard stop",
                             status=status, rate_limited=True)
        if len(body) > self.max_bytes:
            raise FetchError(f"response from {url} exceeds {self.max_bytes} bytes",
                             status=status, oversize=True)
        if use_cache:
            self._cache_put(url, status, body)
        return status, body

    def get_json(self, url, headers=None, use_cache=True, stop_host_on_403=False):
        status, body = self.get(url, headers=headers, use_cache=use_cache,
                                stop_host_on_403=stop_host_on_403)
        if status != 200:
            return status, None, body
        try:
            return status, json.loads(body.decode("utf-8-sig")), body
        except (ValueError, UnicodeDecodeError) as exc:
            raise FetchError(f"invalid JSON from {url}: {exc}", status=status) from exc


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = 5

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_url(newurl, resolve=True)  # never follow a redirect inward
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and (urlparse(newurl).hostname or "").lower() != \
                (urlparse(req.full_url).hostname or "").lower():
            # urllib copies request headers across hosts; a token sent to
            # api.github.com must never ride a redirect anywhere else.
            for key in [k for k in new.headers if k.lower() == "authorization"]:
                del new.headers[key]
        return new


def github_token_from_env(env=None):
    """Optional token. Read at call time; callers must never log/report it."""
    return (env if env is not None else os.environ).get("GITHUB_TOKEN") or None
