#!/usr/bin/env python3
"""High-impact mistakes that expo.py, inject.py and nuclei miss. Harmless: GET only, markers instead of attacks, no values stored.
CORS with cookies, unkeyed forwarded-host, open bucket listing, GraphQL, management pages, and the same files below each application path.
Usage: base URLs on stdin | sweep.py targets/x/scope.txt CTX.json    CTX.json = {host: [first path parts]}. RESUME_FILE=path keeps progress."""
import collections, concurrent.futures as cf, json, os, random, re, sys
from urllib.parse import urlsplit
import bb

HTML = re.compile(r"<html|<!doctype", re.I)
ROOT = {  # path: (looks like the real thing, may be HTML, severity)
    "graphql?query=%7B__typename%7D": (r'"data"\s*:\s*\{\s*"__typename"', 0, "P4"), "api/graphql?query=%7B__typename%7D": (r'"data"\s*:\s*\{\s*"__typename"', 0, "P4"),
    "v1/graphql?query=%7B__typename%7D": (r'"data"\s*:\s*\{\s*"__typename"', 0, "P4"), "?list-type=2&max-keys=1": (r"<ListBucketResult", 0, "P3"),
    "jmx-console/": (r"JMX Agent View|JBoss JMX", 1, "P1"), "invoker/JMXInvokerServlet": (r"^\xac|org\.jboss\.invocation", 0, "P1"), "manager/html": (r"Tomcat Web Application Manager", 1, "P1"),
    "h2-console/": (r"H2 Console", 1, "P2"), "jenkins/script": (r"Script Console", 1, "P1"), "grafana/api/health": (r'"database"\s*:\s*"ok"', 0, "P5"), "kibana/api/status": (r'"overall"', 0, "P3"),
    "api/v1/status/config": (r'"yaml"\s*:', 0, "P2"), "prometheus/api/v1/status/config": (r'"yaml"\s*:', 0, "P2"), "druid/index.html": (r"Druid Stat Index", 1, "P2"), "nacos/v1/console/namespaces": (r'"namespaceShowName"', 0, "P1"),
    "api/tags": (r'"models"\s*:\s*\[\s*\{', 0, "P3"), "v1/models": (r'"object"\s*:\s*"list"', 0, "P3"), "wp-json/wp/v2/users?per_page=1": (r'^\[\{"id"', 0, "P5"),
}
BELOW = {
    "/actuator": (r'"_links"', 0, "P4"), "/actuator/env": (r"propertySources", 0, "P2"), "/..;/actuator/env": (r"propertySources", 0, "P1"), "/..;/manager/html": (r"Tomcat Web Application Manager", 1, "P1"),
    "/.env": (r"(?m)^[A-Z][A-Z0-9_]{2,}\s*=", 0, "P1"), "/.git/HEAD": (r"^ref: refs/", 0, "P1"), "../.git/HEAD": (r"^ref: refs/", 0, "P1"), "/v3/api-docs": (r'"openapi"', 0, "P5"), "/swagger/v1/swagger.json": (r'"openapi"|"swagger"', 0, "P5"),
}


def main():
    t = bb.Target(sys.argv[1]); ctx = json.load(open(sys.argv[2])); rf = os.environ.get("RESUME_FILE")
    old = set(open(rf).read().split()) if rf and os.path.exists(rf) else set()
    urls = [u.rstrip("/") for u in bb.lines() if t.ok(u) and u.rstrip("/") not in old]
    n = collections.Counter(); g = collections.defaultdict(list)
    for u in urls:
        g[bb.group(urlsplit(u).hostname)].append(u)

    def one(u):
        h = urlsplit(u).hostname; lost = 0; m = "zq" + "".join(random.choices("abcdefgh", k=8))
        ctl = [t.get(f"{u}/{m}", limit=20000), t.get(f"{u}/{m}/{m}.json", limit=20000)]
        if not any(ctl):
            return "no answer"
        evil = f"https://{m}.example"
        for o, why in ((evil, "any site"), (f"https://{h}.{m}.example", "a look-alike name"), ("null", "the null origin")):
            r = t.get(u + "/", headers={"Origin": o}, limit=2000)
            if r and r[1].get("Access-Control-Allow-Origin") == o and (r[1].get("Access-Control-Allow-Credentials") or "").lower() == "true":
                t.finding("CLI-CORS", "P3", u, f"allows {why} to read answers with cookies", "needs a signed-in address with private data behind the same rule"); break
        r = t.get(f"{u}/?cb={m}", headers={"X-Forwarded-Host": f"{m}.example"}, limit=300_000)
        if r and (f"{m}.example" in r[2] or f"{m}.example" in (r[1].get("Location") or "")):
            c = " ".join(f"{k}={r[1].get(k)}" for k in ("Cache-Control", "X-Cache", "CF-Cache-Status", "Age", "Via") if r[1].get(k))[:160]
            t.finding("INJ-HOST", "P4", u, f"X-Forwarded-Host comes back in the {'redirect' if f'{m}.example' in (r[1].get('Location') or '') else 'page'}; {c}", "only matters if a cache stores it (test with an own cb value) or reset mails use it")
        tests = [(p, "/" + p, x) for p, x in ROOT.items()] + [(s + p, "/" + s + p, x) for s in ctx.get(h, [])[:6] for p, x in BELOW.items()]
        for name, p, (rx, html, sev) in tests:
            r = t.get(u + p, limit=20000); lost += r is None
            if r and r[0] == 200 and re.search(rx, r[2]) and not any(c and re.search(rx, c[2]) for c in ctl) and (html or not HTML.search(r[2][:300])):
                t.finding("EXPOSED-FILE", sev, u + p.split("?")[0], f"status 200, looks like the real thing ({name.split('?')[0]})", "open once by hand; do not use any value"); n["hits"] += 1
        if lost > 4:
            return "cut off"
        if rf:
            open(rf, "a").write(u + "\n")
        return "blocked, NOT clean" if all(c is None or c[0] in bb.BLOCK for c in ctl) else "ok"

    def server(us):
        for u in us:
            n[one(u)] += 1
    with cf.ThreadPoolExecutor(40) as ex:
        for j in [ex.submit(server, us) for us in g.values()]:
            j.result()
    print("total:", len(urls), "hosts", dict(n)); t.ran("CLI-CORS INJ-HOST EXPOSED-GIT", f"{len(urls)} hosts {dict(n)}", n["ok"])


if __name__ == "__main__":
    main()
