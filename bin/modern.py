#!/usr/bin/env python3
"""Newer mistakes (2025-2026 research) that scanners miss. Signed out, GET only, unique markers and cache busters, about 12 requests per site.
Usage: base URLs on stdin | modern.py targets/x/scope.txt     RESUME_FILE=path keeps progress. Clues for plan.py go to recon/signals.auto.txt.
Tests: storage reply override (UP-CTYPE), Nginx folder slip (FW-NGINX), SvelteKit path parameter (CACHE-VERCEL), open OAuth client registration (OAUTH-DCR), MCP servers, framework data routes."""
import collections, concurrent.futures as cf, json, os, random, re, sys
from urllib.parse import urljoin, urlsplit
import bb

ASSET = re.compile(r"""(?:src|href)=["']([^"'?#\s]+\.(?:js|css|png|jpe?g|svg|webp|pdf|ico))(?:\?[^"']*)?["']""", re.I)
CLUE = {"nextjs": r"/_next/static|__NEXT_DATA__", "nuxt": r"/_nuxt/|__NUXT__", "sveltekit": r"/_app/immutable/", "astro": r"/_astro/|<astro-island", "reactrouter": r"__remixContext|__reactRouterContext", "django": r"csrfmiddlewaretoken", "rails": r'name="csrf-param" content="authenticity_token"', "aspnet": r"__VIEWSTATE", "angular": r"ng-version=", "salesforce": r"/s/sfsites/", "drupal": r"/sites/default/files|drupal-settings-json", "aem": r"/etc\.clientlibs/", "magento": r"/static/version\d+/", "shopify": r"cdn\.shopify\.com", "login": r'type=["\']password', "upload": r'type=["\']file', "sso": r"response_type=(code|token)"}
COOKIE = {"laravel": "laravel_session", "java": "JSESSIONID", "php": "PHPSESSID", "aspnet": "ASP.NET_SessionId", "node": "connect.sid", "django": "csrftoken"}


def js(r):
    try:
        d = json.loads(r[2]) if r and r[0] == 200 else None
        return d if isinstance(d, dict) else {}
    except ValueError:
        return {}


def main():
    t = bb.Target(sys.argv[1]); rf = os.environ.get("RESUME_FILE"); old = set(open(rf).read().split()) if rf and os.path.exists(rf) else set()
    urls = [u.rstrip("/") for u in bb.lines() if t.ok(u) and u.rstrip("/") not in old]; n = collections.Counter(); g = collections.defaultdict(list)
    (t.dir / "recon").mkdir(exist_ok=True); sig = open(t.dir / "recon/signals.auto.txt", "a", buffering=1)
    for u in urls: g[bb.group(urlsplit(u).hostname)].append(u)

    def one(u):
        m = "zq" + "".join(random.choices("abcdefgh", k=8)); lost = 0; shut = False; home = t.get(u + "/", limit=400_000)
        if not home: return "no answer"
        for _ in range(2):  # follow at most two in-scope redirects
            to = home[1].get("Location") if home[0] in (301, 302, 303, 307, 308) else None
            if to and t.ok(to := urljoin(u + "/", to)): home = t.get(to, limit=400_000) or home
        if home[0] in bb.BLOCK: shut = True
        body, ck = home[2], " ".join(home[1].get_all("Set-Cookie") or [])
        seen = {k for k, rx in CLUE.items() if re.search(rx, body)} | {k for k, c in COOKIE.items() if c in ck}
        # 1 storage: does the address let us choose the content type?
        assets = [a for a in dict.fromkeys(urljoin(u + "/", x) for x in ASSET.findall(body)) if t.ok(a)][:40]; dirs = {}
        for a in assets: dirs.setdefault(urlsplit(a).netloc + "/" + urlsplit(a).path.split("/")[1], a)
        for a in list(dirs.values())[:3]:
            r = t.get(f"{a}?response-content-type=text/x-{m}", limit=600); lost += r is None
            if r and r[0] == 200 and m in (r[1].get("Content-Type") or ""):
                t.finding("UP-CTYPE", "P3", a, "the address decides the content type (response-content-type works)", "valid only if we can place a file there or a script-like file exists, on an origin with logins; also test CACHE-S3PARAM with an own cache buster")
            elif r and r[0] == 400 and "InvalidRequest" in r[2]: seen.add("s3")
            # 2 Nginx: /static../ leaves the folder
            s = urlsplit(a); first = s.path.split("/")[1]
            if first and s.path.count("/") > 1:
                base = t.get(a, limit=3000); slip = t.get(f"{s.scheme}://{s.netloc}/{first}..{s.path}", limit=3000); ctl = t.get(f"{s.scheme}://{s.netloc}/{first}{m}..{s.path}", limit=3000)
                if base and slip and base[0] == slip[0] == 200 and len(base[2]) > 40 and base[2] == slip[2] and not (ctl and ctl[2] == slip[2]):
                    t.finding("FW-NGINX", "P2", f"{s.scheme}://{s.netloc}/{first}../", "folder slip: a file is reachable through the parent folder", "prove with one harmless file of the site itself; do not read configuration or secrets")
        # 3 SvelteKit path parameter
        if "sveltekit" in seen:
            r = t.get(f"{u}/?__pathname=/{m}&cb={m}", limit=3000); c = t.get(f"{u}/?cb={m}", limit=3000)
            if r and c and c[0] == 200 and r[0] == 404: t.finding("CACHE-VERCEL", "P3", u, "__pathname changes the page", "needs a signed-in own page stored under /_app/immutable/ and read signed out")
        # 4 login server and MCP
        for p in ("oauth-authorization-server", "openid-configuration"):
            d = js(t.get(f"{u}/.well-known/{p}", limit=60000))
            if d.get("issuer"):
                seen.add("sso")
                if d.get("registration_endpoint"): t.finding("OAUTH-DCR", "P5", u, "login server lists an open client registration address", "a lead only: check redirect rules and consent with own accounts, ask before registering a client")
                break
        if js(t.get(f"{u}/.well-known/oauth-protected-resource", limit=20000)).get("resource"): seen.add("mcp")
        r = t.get(f"{u}/mcp", headers={"Accept": "text/event-stream"}, limit=600)
        if r and re.search(r"jsonrpc|Mcp-Session-Id|text/event-stream", r[2] + str(r[1]), re.I) and r[0] in (200, 400, 401, 405, 406): seen.add("mcp")
        for k in sorted(seen): sig.write(f"{k}\t{u}\n")
        if lost > 1: return "cut off"
        if rf: open(rf, "a").write(u + "\n")
        return "blocked, NOT clean" if shut else "ok"

    def server(us):
        for u in us: n[one(u)] += 1
    with cf.ThreadPoolExecutor(30) as ex:
        for j in [ex.submit(server, us) for us in g.values()]: j.result()
    print("total:", len(urls), "sites", dict(n)); t.ran("UP-CTYPE FW-NGINX CACHE-VERCEL OAUTH-DCR", f"{len(urls)} sites {dict(n)}", n["ok"])


if __name__ == "__main__":
    main()
