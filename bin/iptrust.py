#!/usr/bin/env python3
"""Does a blocked page (401/403) open when headers claim an internal address or another path? GET only, 5 requests per site.
Usage: blocked URLs on stdin | iptrust.py targets/x/scope.txt"""
import collections, concurrent.futures as cf, sys
from urllib.parse import urlsplit
import bb
IPS = ("X-Forwarded-For", "X-Real-IP", "X-Client-IP", "True-Client-IP", "X-Originating-IP", "Client-IP", "X-Remote-IP", "X-Cluster-Client-IP", "CF-Connecting-IP")
SETS = {"127.0.0.1": {k: "127.0.0.1" for k in IPS}, "10.0.0.1": {k: "10.0.0.1" for k in IPS}, "other path": {"X-Original-URL": "/", "X-Rewrite-URL": "/"}}
t = bb.Target(sys.argv[1]); g = collections.defaultdict(list); n = collections.Counter()
for u in bb.lines():
    if t.ok(u): g[bb.group(urlsplit(u).hostname)].append(u)
def one(u):
    a = t.get(u, limit=5000)
    if not a: return "no answer"
    if a[0] not in (401, 403): return "open or moved now"
    for k, h in SETS.items():
        r = t.get(u if k != "other path" else u.rstrip("/") + "/zz9q-none", headers=h, limit=5000)
        if r and r[0] not in (400, 401, 403, 404, 421, 429, 431) and r[0] < 500:
            b = t.get(u if k != "other path" else u.rstrip("/") + "/zz9q-none", limit=5000)  # control again, without the headers
            if b and b[0] != r[0]:
                t.finding("AC-403", "P2", u, f"{b[0]} becomes {r[0]} with '{k}' headers, {len(r[2])} bytes, to {(r[1].get('Location') or '-')[:80]}", "check by hand that protected content is really there"); return "changed"
    return "still blocked"
def run(us):
    for u in us: n[one(u)] += 1
with cf.ThreadPoolExecutor(30) as ex: [j.result() for j in [ex.submit(run, us) for us in g.values()]]
print("total:", dict(n))
