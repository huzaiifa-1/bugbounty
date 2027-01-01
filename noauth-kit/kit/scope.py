"""Program scope: the single source of truth for what may be touched."""
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent


class ScopeError(Exception):
    pass


class Scope:
    def __init__(self, data):
        self.program = re.sub(r"[^A-Za-z0-9_-]+", "_", data.get("program") or "unnamed")
        self.authorized = data.get("authorized") is True
        self.in_scope = [p.lower().strip().rstrip(".") for p in data.get("in_scope", [])]
        self.out_of_scope = [p.lower().strip().rstrip(".") for p in data.get("out_of_scope", [])]
        self.excluded_paths = data.get("excluded_paths", [])
        self.max_rps = max(0.1, min(float(data.get("max_rps", 2)), 20))
        self.headers = data.get("headers", {})
        self.allow = data.get("allow", {})
        self.proxy = data.get("proxy") or ""
        self.proxy_ca = data.get("proxy_ca") or ""
        self.allow_private = data.get("allow_private") is True

    @classmethod
    def load(cls):
        path = ROOT / "scope.json"
        if not path.is_file():
            raise ScopeError("No scope.json. Copy scope.example.json to scope.json and fill it in.")
        return cls(json.loads(path.read_text(encoding="utf-8")))

    @staticmethod
    def _match(host, pattern):
        if pattern.startswith("*."):
            return host.endswith(pattern[1:])
        return host == pattern

    def host_in_scope(self, host):
        host = (host or "").lower().rstrip(".")
        if not host or any(self._match(host, p) for p in self.out_of_scope):
            return False
        return any(self._match(host, p) for p in self.in_scope)

    def roots(self):
        """Domains that passive subdomain enumeration may be run against."""
        return sorted({p[2:] if p.startswith("*.") else p for p in self.in_scope})

    def require_authorized(self):
        if not self.authorized:
            raise ScopeError("scope.json has authorized=false. Read the program policy, then set it to true yourself.")

    def check_url(self, url):
        self.require_authorized()
        if re.search(r"[\x00-\x20\\]", url):
            raise ScopeError(f"Rejected URL with spaces, control characters or backslashes: {url!r}")
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            raise ScopeError(f"Only http/https URLs are allowed: {url}")
        if "@" in parts.netloc:
            raise ScopeError("URLs containing credentials are not allowed")
        if not self.host_in_scope(parts.hostname):
            raise ScopeError(f"Out of scope: {parts.hostname}")
        if any((parts.path or "/").startswith(x) for x in self.excluded_paths):
            raise ScopeError(f"Excluded path: {parts.path}")
        return url

    def run_dir(self):
        path = ROOT / "runs" / self.program
        path.mkdir(parents=True, exist_ok=True)
        return path
