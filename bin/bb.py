"""Shared helpers: scope check, polite HTTP, findings and alerts."""
import collections, datetime, email.utils, ipaddress, json, os, pathlib, posixpath, re, shutil, ssl, subprocess, sys
import threading, time, urllib.error, urllib.request
from urllib.parse import unquote, urlsplit

RPS = float(os.environ.get("BB_RPS", "5"))  # per host; lower it if the policy says so
# BB_GROUPS: optional JSON file {host: group}. Hosts in one group (same server) then share one limit.
BLOCK = (247, 403, 406, 429, 464, 472, 473, 503)  # a made-up address answered like this tells nothing: firewall, limit or a closed site
GROUPS = json.load(open(os.environ["BB_GROUPS"])) if os.environ.get("BB_GROUPS") else {}

_L = pathlib.Path(os.environ.get("BB_LESSONS") or pathlib.Path(__file__).resolve().parent.parent / "lessons.jsonl")
LESSONS = [json.loads(l) for l in _L.read_text().splitlines() if l.strip()] if _L.exists() else []


def group(host):
    if os.environ.get("BB_TOTAL"): return "all"  # the policy counts all hosts together: one limit for everything
    return GROUPS.get(host.split(":")[0].lower(), host)


def split(s):
    u = urlsplit(s if "://" in s else "//" + s)
    if u.port is not None and not 0 < u.port < 65536:
        raise ValueError("bad port")
    host = (u.hostname or "").rstrip(".").lower()
    path = posixpath.normpath("/" + unquote(unquote(u.path)).lstrip("/"))
    return host, path


def _rule(line, deny=False):
    if deny and re.fullmatch(r"[a-z0-9*.-]+", line) and "*" in line.removeprefix("*."):
        return re.compile(r"(.*\.)?" + re.escape(line).replace(r"\*", ".*")), None, "/"  # !dev*.x.nl also covers a.dev1.x.nl
    try:
        return ipaddress.ip_network(line), None, "/"
    except ValueError:
        host, path = split(line)
        if not host or "*" in host.removeprefix("*."):
            sys.exit(f"bad scope rule: {line!r} (only a leading '*.' is supported)")
        return None, host, path


def _match(r, host, path):
    net, pat, prefix = r
    if isinstance(net, re.Pattern):
        return bool(net.fullmatch(host))
    if net is not None:
        try:
            return ipaddress.ip_address(host) in net
        except ValueError:
            return False
    ok = host.endswith(pat[1:]) if pat.startswith("*.") else host == pat
    return ok and (prefix == "/" or path == prefix or path.startswith(prefix + "/"))


class Target:
    """A target folder, found from its scope.txt."""

    def __init__(self, scope_file):
        self.dir = pathlib.Path(scope_file).resolve().parent
        self.allow, self.deny = [], []
        for line in map(str.strip, open(scope_file)):
            if line and not line.startswith("#"):
                (self.deny if line[0] == "!" else self.allow).append(_rule(line.lstrip("! ").lower() if "*" in line else line.lstrip("! "), line[0] == "!"))
        if not self.allow:
            sys.exit("scope file has no in-scope rules")
        hdr = self.dir / "headers.txt"  # headers the program requires, "Name: value" per line
        lines = hdr.read_text().splitlines() if hdr.exists() else []
        self.headers = {k.strip(): v.strip() for k, _, v in (l.partition(":") for l in lines) if v}
        self._next, self._lock = {}, threading.Lock()
        self.stat = collections.Counter()  # answers by status, "none" for no answer, "slowed" for pauses a server asked for
        self._seen = set()
        self.findings = self.dir / "findings.jsonl"
        if self.findings.exists():
            for n, l in enumerate(self.findings.read_text().splitlines(), 1):
                try:
                    f = json.loads(l); self._seen.add((f["id"], f["asset"]))
                except (ValueError, KeyError):
                    print(f"NOTE: {self.findings.name} line {n} is damaged and was ignored", file=sys.stderr) if l.strip() else None

    def ok(self, s):
        try:
            host, path = split(s)
        except ValueError:
            return False
        return bool(host) and any(_match(r, host, path) for r in self.allow) \
            and not any(_match(r, host, path) for r in self.deny)

    def get(self, url, data=None, headers=None, limit=2_000_000, method=None):
        """Return (status, headers, text), or None on a network error. Redirects are not followed.
        After a 429, or a 503 that names a waiting time, the whole server is left alone for that long (at most 60 s)."""
        if not self.ok(url):
            raise PermissionError(f"out of scope: {url}")
        host = split(url)[0]
        with self._lock:
            g = group(host)
            at = max(time.monotonic(), self._next.get(g, 0))
            self._next[g] = at + 1 / RPS
        time.sleep(max(0, at - time.monotonic()))
        h = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64)", **self.headers, **(headers or {})}
        req = urllib.request.Request(url, data=data, headers=h, method=method)
        try:
            r = _opener.open(req, timeout=12)
        except urllib.error.HTTPError as e:
            r = e
        except Exception:
            self.stat["none"] += 1
            return None
        self.stat[r.status] += 1
        wait = r.headers.get("Retry-After") or ""
        if r.status == 429 or (r.status == 503 and wait):
            try: s = float(wait)
            except ValueError:
                try: s = email.utils.parsedate_to_datetime(wait).timestamp() - time.time()
                except (ValueError, TypeError): s = 10
            with self._lock:
                self._next[g] = max(self._next[g], time.monotonic() + min(max(s, 1), float(os.environ.get("BB_WAIT", "60")))); self.stat["slowed"] += 1
        try:
            return r.status, r.headers, r.read(limit).decode("utf-8", "replace")
        except Exception:
            self.stat["none"] += 1
            return None

    def ran(self, ids, note, ok=True):
        """Record which checks a tool really ran (runs.jsonl). plan.py shows them as "~": run by a tool, not yet judged by hand."""
        with open(self.dir / "runs.jsonl", "a") as f:
            f.write(json.dumps({"time": datetime.datetime.now().isoformat(timespec="seconds"), "tool": pathlib.Path(sys.argv[0]).name, "ids": ids.split(), "ok": bool(ok), "note": note}) + "\n")

    def finding(self, vid, sev, asset, evidence, todo, url=None):
        """Record once. P1-P3 also raise a desktop alert. Everything starts as a candidate. url: the full address, so that confirm.py can ask again."""
        with self._lock:
            if (vid, asset) in self._seen:
                return
            self._seen.add((vid, asset))
            noise = next((l["why"] for l in LESSONS if l["id"] == vid and re.search(l["rx"], asset)), None)  # bin/verdict.py lesson
            row = {"time": datetime.datetime.now().isoformat(timespec="seconds"), "id": vid, "sev": sev,
                   "asset": asset, "evidence": evidence, "todo": todo, "status": "candidate", "tool": pathlib.Path(sys.argv[0]).name, **({"url": url} if url else {})}
            if noise:
                row["status"], row["todo"] = "known noise", noise
            with open(self.findings, "a") as f:
                f.write(json.dumps(row) + "\n")
        if noise:
            return print(f"[noise] {vid} {asset}: {noise}", flush=True)
        loud = sev in ("P1", "P2", "P3")
        print(f"{'[ALERT]' if loud else '[note] '} {sev} {vid} {asset}\n         {evidence}\n         next: {todo}", flush=True)
        if loud and not os.environ.get("BB_QUIET") and shutil.which("notify-send"):
            subprocess.run(["notify-send", "-u", "critical", f"{sev} {vid}", f"{asset}\n{evidence}"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, check=False)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None


_ctx = ssl.create_default_context()
_ctx.check_hostname, _ctx.verify_mode = False, ssl.CERT_NONE  # test hosts often have bad certificates
_opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=_ctx))


def lines():
    return list(dict.fromkeys(l.strip() for l in sys.stdin if l.strip()))
