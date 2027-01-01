#!/usr/bin/env python3
"""Group hosts that share a server, and set third-party-hosted names aside. Usage: group.py scope.txt < dnsx.jsonl (run inside recon/)
A name written out in scope.txt (no "*") or in keep.txt is never set aside.
Writes groups.json {host: group}, active.txt, thirdparty.tsv, shards/N.txt. All hosts of one group land in one shard."""
import sys, json, re, os, collections, bb
INFRA = re.compile(r'(akamai|akadns|edgekey|edgesuite|cloudfront\.net|amazonaws\.com|awsglobalaccelerator|azure|windows\.net|trafficmanager|cloudapp|fastly|cloudflare|googlehosted|googleusercontent|run\.app|appspot|imperva|incapdns|myracloud|link11|gcdn|plusserver)')
CUST = re.compile(r'(^|[.-])(homepage\w*|webhosting|hosting|customers?|kunden?|kd|dip\d*|dyn(dns)?|reverse|static|dsl\d*)([.-]|$)')
t = bb.Target(sys.argv[1]); K = int(os.environ.get('SHARDS', '5'))
ROOTS = [r[1].removeprefix('*.') for r in t.allow if r[1]]; F = t.dir / 'own.txt'  # own.txt: one pattern for the company's own domains; otherwise the scope roots
OWN = re.compile(F.read_text().strip() if F.exists() else r'(^|\.)(' + '|'.join(map(re.escape, ROOTS)) + ')$')
K2 = t.dir / 'keep.txt'; KEEP = {r[1] for r in t.allow if r[1] and not r[1].startswith('*')} | (set(K2.read_text().split()) if K2.exists() else set())
par = {}
def find(x):
    par.setdefault(x, x)
    while par[x] != x: par[x] = par[par[x]]; x = par[x]
    return x
act, third = [], []
for l in sys.stdin:
    try: d = json.loads(l)
    except ValueError: continue
    h = d['host'].lower().rstrip('.')
    if not t.ok(h): continue
    ips, cn = d.get('a') or [], [c.lower().rstrip('.') for c in d.get('cname') or []]
    if not ips: continue
    if any(re.match(r'(10|127|0|169\.254|192\.168|172\.(1[6-9]|2\d|3[01]))\.', i) for i in ips): third.append((h, 'private address', ips[0])); continue
    if h in KEEP: pass
    elif cn and not (OWN.search(cn[-1]) or INFRA.search(cn[-1])): third.append((h, 'hosted elsewhere', cn[-1])); continue
    elif CUST.search(next((h[:-len(r) - 1] for r in ROOTS if h.endswith('.' + r)), h)): third.append((h, 'may be a customer system', (cn or ips)[-1])); continue
    act.append(h)
    for i in ips: par[find('ip:' + i)] = find('h:' + h)
g = {h: find('h:' + h) for h in act}; n = {r: f'g{i}' for i, r in enumerate(dict.fromkeys(g.values()))}
g = {h: n[r] for h, r in g.items()}; json.dump(g, open('groups.json', 'w'))
open('active.txt', 'w').write('\n'.join(sorted(act)) + '\n'); open('thirdparty.tsv', 'w').write(''.join('\t'.join(x) + '\n' for x in sorted(third)))
by = collections.defaultdict(list); [by[v].append(h) for h, v in g.items()]
sh = [[] for _ in range(K)]
for hs in sorted(by.values(), key=len, reverse=True): min(sh, key=len).extend(hs)
os.makedirs('shards', exist_ok=True)
for i, s in enumerate(sh): open(f'shards/{i}.txt', 'w').write(''.join(h + '\n' for h in s))
print(f'{len(act)} active hosts on {len(by)} servers, largest {max(map(len, by.values()), default=0)}; {len(third)} set aside; shards {[len(s) for s in sh]}')
