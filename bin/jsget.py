#!/usr/bin/env python3
"""Save scripts for offline review. URLs on stdin | jsget.py scope.txt OUTDIR. GET only, BB_RPS per server, resumes from OUTDIR/index.tsv."""
import collections, concurrent.futures as cf, hashlib, os, sys
from urllib.parse import urlsplit
import bb
t = bb.Target(sys.argv[1]); O = sys.argv[2]; os.makedirs(O, exist_ok=True); f = f"{O}/index.tsv"
old = {l.rstrip("\n").split("\t")[1] for l in open(f)} if os.path.exists(f) else set()
out = open(f, "a", buffering=1); g = collections.defaultdict(list); n = collections.Counter()
for u in bb.lines():
    if t.ok(u) and u not in old: g[bb.group(urlsplit(u).hostname)].append(u)
def run(us):
    for u in us:
        r = t.get(u, limit=8_000_000)
        if not r: n["no answer"] += 1; continue
        k = "-"
        if r[0] == 200 and "<html" not in r[2][:300].lower():
            k = hashlib.sha1(r[2].encode()).hexdigest(); p = f"{O}/{k}.js"; n["saved"] += 1
            if not os.path.exists(p): open(p, "w").write(r[2])
        else: n[f"status {r[0]}"] += 1
        out.write(f"{k}\t{u}\n")
with cf.ThreadPoolExecutor(40) as ex: [j.result() for j in [ex.submit(run, v) for v in g.values()]]
print("total:", dict(n))
