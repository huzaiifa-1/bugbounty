#!/usr/bin/env python3
"""Third-party script check. Usage: cat urls.txt | sri.py targets/x/scope.txt

Missing integrity= alone is P5 and gets rejected, so it is only noted once per site.
What pays is a script host an attacker could take over, or a CDN package nobody owns: that is an alert.
Out-of-scope script hosts get DNS lookups only, never HTTP requests.
"""
import re, sys, urllib.error, urllib.request
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit
import bb, takeover


class Tags(HTMLParser):
    def __init__(self):
        super().__init__()
        self.found, self.base = [], None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "base" and a.get("href"):
            self.base = a["href"]
        if tag == "script" and a.get("src"):
            self.found.append((a["src"], bool(a.get("integrity"))))
        if tag == "link" and a.get("href") and "stylesheet" in (a.get("rel") or "").lower():
            self.found.append((a["href"], bool(a.get("integrity"))))


def npm_name(url):
    u = urlsplit(url)
    m = {"unpkg.com": r"^/(@[^/]+/[^/@]+|[^/@]+)", "cdn.jsdelivr.net": r"^/npm/(@[^/]+/[^/@]+|[^/@]+)"}.get(u.hostname)
    m = m and re.match(m, u.path)
    return m[1] if m else None


def npm_missing(pkg):
    try:
        urllib.request.urlopen("https://registry.npmjs.org/" + pkg.replace("/", "%2f"), timeout=15).close()
    except urllib.error.HTTPError as e:
        return e.code == 404
    except Exception:
        pass
    return False


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    t = bb.Target(sys.argv[1])
    urls = [u if "://" in u else "https://" + u for u in bb.lines() if t.ok(u)]
    hosts, pkgs, bare, lost = {}, {}, {}, []

    def page(u):
        r = t.get(u)
        if not r or r[0] in bb.BLOCK:
            lost.append(u); return
        p = Tags()
        p.feed(r[2])
        for src, has in p.found:
            full = urljoin(urljoin(u, p.base or ""), src.strip())
            h = urlsplit(full).hostname
            if not h or h == urlsplit(u).hostname:
                continue
            hosts.setdefault(h, (u, full))
            if n := npm_name(full):
                pkgs.setdefault(n, (u, full))
            if not has and not t.ok(full):
                bare.setdefault(urlsplit(u).hostname, set()).add(h)

    with ThreadPoolExecutor(10) as ex:
        list(ex.map(page, urls))
        for h, r in zip(hosts, ex.map(dead, hosts)):
            if r:
                u, full = hosts[h]
                t.finding("SRI-DEADHOST", "P2", u, f"loads {full}; {r[1]}", r[2] + "; impact is script execution on this page")
        for n, gone in zip(pkgs, ex.map(npm_missing, pkgs)):
            if gone:
                u, full = pkgs[n]
                t.finding("SRI-DEADPKG", "P2", u, f"loads {full}; npm package {n} does not exist", "check npm does not block the name; do not publish it without the program's OK")
    for site, hs in bare.items():
        t.finding("SRI-MISSING", "P5", site, f"no integrity= on scripts/styles from: {', '.join(sorted(hs))[:300]}", "do not report alone")
    msg = f"{len(urls)} pages, {len(lost)} blocked or without an answer (NOT clean), {len(hosts)} outside hosts checked"
    print("sri:", msg); t.ran("SRI-DEADHOST SRI-DEADPKG", msg, len(urls) > len(lost))


def dead(host):
    r = takeover.assess(host)
    if r and r[0] == "P3":
        return r
    if r is None and takeover.query(host, "A") == "NX" and (reg := takeover.unregistered(host)):
        return "P3", f"domain {reg} does not exist", f"check at a registrar that {reg} is for sale; do not buy it without the program's OK"
    return None


if __name__ == "__main__":
    main()
