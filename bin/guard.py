#!/usr/bin/env python3
"""Watch target health. guard.py scope.txt live.jsonl base|check. 'check' exits 9 if sites that worked now fail (over 25%)."""
import sys, json, random, concurrent.futures as cf, bb
t = bb.Target(sys.argv[1]); m = sys.argv[3]
def ok(u): r = t.get(u, limit=200); return bool(r and r[0] < 500 and r[0] != 429)
def run(L):
    with cf.ThreadPoolExecutor(20) as ex: return [u for u, k in zip(L, ex.map(ok, L)) if k]
if m == 'base':
    seen, L = set(), []
    for l in open(sys.argv[2]):
        d = json.loads(l); h = bb.split(d['url'])[0]; g = bb.group(h)
        if d.get('status_code', 500) < 500 and g not in seen and t.ok(d['url']): seen.add(g); L.append(d['url'])
    random.seed(7); random.shuffle(L); good = run(L[:60]); json.dump(good, open('guard.json', 'w')); print(f'guard: watching {len(good)} servers')
else:
    L = json.load(open('guard.json')); good = run(L)
    if L and len(good) < 0.75 * len(L):
        bad = [u for u in L if u not in good]; 
        import time; time.sleep(60); good2 = run(bad)
        if len(good) + len(good2) < 0.75 * len(L): print(f'guard: only {len(good) + len(good2)} of {len(L)} still answer'); sys.exit(9)
