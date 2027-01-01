#!/usr/bin/env python3
"""Where does a page repeat what the visitor sends, and is it escaped? GET only, plain markers, no script is ever sent.
Usage: page URLs on stdin | echoes.py targets/x/scope.txt   -> RAW lines are script-injection leads (CLI-XSS), to be proven by hand."""
import collections, concurrent.futures as cf, re, sys
from urllib.parse import urlsplit, quote
import bb
P = """q s search query keyword term text name title message msg error err errorMessage error_description status info id ref referer source src url uri u r
redirect redirect_uri redirectUrl return returnUrl return_to next target goto continue dest destination callback jsonp cb lang language locale lng country
view page tab type category theme action mode user username email code token state path file template subject body desc content value data param""".split()
t = bb.Target(sys.argv[1]); g = collections.defaultdict(list); n = collections.Counter(); seen = set()
for u in bb.lines():
    u = u.split("#")[0].split("?")[0]
    if t.ok(u) and u not in seen and not re.search(r"\.(js|css|png|jpe?g|svg|gif|woff2?|ico|pdf|zip|json|xml|txt|map)$", u, re.I): seen.add(u); g[bb.group(urlsplit(u).hostname)].append(u)
def ctx(b, i): return re.sub(r"\s+", " ", b[max(0, i - 60):i + 45])
def html(r): return bool(r) and "html" in (r[1].get("Content-Type") or "text/html").lower()
def one(u):
    halves = [P[i::3] for i in range(3)]; hit = []
    for h in halves:
        r = t.get(u + "?" + "&".join(f"{p}=zqm{i:02}k" for i, p in enumerate(h)), limit=900_000)
        if not r: n["no answer"] += 1; return
        loc = r[1].get("Location") or ""
        for i, p in enumerate(h):
            m = f"zqm{i:02}k"
            if html(r) and m in re.sub(r'(?:href|action|content|src|value)="[^"]*\?[^"]*q=zqm[^"]*"', "", r[2]): hit.append(p)
            if re.match(rf"(https?:)?/*{m}", loc): print("REDIRECT", u, p, loc[:80], flush=True)
    b = u.rstrip("/").rsplit("/", 1)[0] if urlsplit(u).path.strip("/") else u.rstrip("/")
    for p in hit[:12]:
        r = t.get(f"{u}?{p}=" + quote("zqv'\"<k9>"), limit=900_000)
        if not r: n["test got no answer"] += 1; continue
        i = r[2].find("zqv'\"<k9>"); a = re.search(r"zqv(?:'|&#0?39;|&#x27;|\\')?\"", r[2]); n["echo"] += 1
        if html(r) and i >= 0: print("RAW", r[0], u, p, "|", ctx(r[2], i), flush=True); n["raw"] += 1
        elif html(r) and a: print("QUOTE", r[0], u, p, "|", ctx(r[2], a.start()), flush=True)
        elif "zqv" in r[2]: n["escaped"] += 1
        elif r[0] in (400, 403, 406, 429, 501, 503): n["blocked"] += 1; print("BLOCKED", r[0], u, p, flush=True)
        else: n["marker gone"] += 1; print("GONE", r[0], u, p, flush=True)
    n["pages"] += 1
def site(us):
    hosts = set()
    for u in us:
        h = urlsplit(u).hostname
        try:
            if h not in hosts:
                hosts.add(h); s = "{0.scheme}://{0.netloc}".format(urlsplit(u))
                r = t.get(s + "/" + quote("zqv'\"<k9>"), limit=300_000)
                if html(r) and "zqv'\"<k9>" in r[2]: print("RAW-PATH", r[0], s, "|", ctx(r[2], r[2].find("zqv'\"<k9>")), flush=True)
            one(u)
        except Exception as e: n[type(e).__name__] += 1
with cf.ThreadPoolExecutor(60) as ex: [j.result() for j in [ex.submit(site, v) for v in g.values()]]
print("total:", len(seen), dict(n))
