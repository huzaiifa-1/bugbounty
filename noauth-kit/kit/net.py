"""Every request the kit sends goes through here: scope check, rate limit, audit log."""
import http.client
import ipaddress
import json
import socket
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

from .scope import ScopeError

UA = "Mozilla/5.0 (X11; Linux x86_64) noauth-kit/1.0"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


@dataclass
class Response:
    url: str
    status: int
    headers: dict
    body: bytes

    @property
    def ctype(self):
        return self.headers.get("content-type", "").lower()

    @property
    def text(self):
        return self.body.decode("utf-8", "replace")


class Client:
    def __init__(self, scope):
        self.scope = scope
        context = ssl.create_default_context()
        if scope.proxy_ca:
            context.load_verify_locations(scope.proxy_ca)
        proxies = {"http": scope.proxy, "https": scope.proxy} if scope.proxy else {}
        self.opener = urllib.request.build_opener(
            _NoRedirect(), urllib.request.ProxyHandler(proxies),
            urllib.request.HTTPSHandler(context=context))
        self.log_path = scope.run_dir() / "requests.jsonl"
        self.next_slot = 0.0
        self.strikes = {}

    def _check_address(self, host):
        if self.scope.allow_private:
            return
        try:
            infos = socket.getaddrinfo(host, None)
        except OSError:
            return
        for info in infos:
            if not ipaddress.ip_address(info[4][0].split("%")[0]).is_global:
                raise ScopeError(f"{host} resolves to a non-public address; refusing")

    def request(self, url, method="GET", headers=None, data=None, limit=300_000):
        """Return a Response, or None on network error. Raises ScopeError if not allowed."""
        self.scope.check_url(url)
        host = urlsplit(url).hostname
        self._check_address(host)
        if self.strikes.get(host, 0) >= 5:
            return None  # the host keeps rate limiting us: stop
        time.sleep(max(0.0, self.next_slot - time.monotonic()))
        self.next_slot = time.monotonic() + 1.0 / self.scope.max_rps
        merged = {"User-Agent": UA, "Accept": "*/*", **self.scope.headers, **(headers or {})}
        request = urllib.request.Request(url, data=data, method=method, headers=merged)
        try:
            try:
                raw = self.opener.open(request, timeout=15)
            except urllib.error.HTTPError as error:
                raw = error
            body = raw.read(limit)
            response = Response(url, raw.getcode(), {k.lower(): v for k, v in raw.headers.items()}, body)
        except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as error:
            self._log(method, url, None, 0, str(error)[:200])
            return None
        self._log(method, url, response.status, len(body))
        if response.status in (429, 503):
            self.strikes[host] = self.strikes.get(host, 0) + 1
            time.sleep(5)
        return response

    def follow(self, url, hops=4):
        """GET with redirects followed only while they stay in scope."""
        for _ in range(hops):
            response = self.request(url)
            if not response or not 300 <= response.status < 400 or "location" not in response.headers:
                return response
            url = urljoin(url, response.headers["location"])
            try:
                self.scope.check_url(url)
            except ScopeError:
                return response
        return None

    def _log(self, method, url, status, size, error=""):
        with self.log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "method": method,
                                     "url": url, "status": status, "bytes": size, "error": error}) + "\n")
