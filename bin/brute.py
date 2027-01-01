#!/usr/bin/env python3
"""Guess subdomains by DNS only. Usage: brute.py SCOPE [--known subs.txt] [--words 20000] [--rate 100] < domains
Words: local/wordlists/dns-own.txt (made from your older data), else the SecLists list; plus variations of known names (api -> api-dev, api2).
A domain that answers every name is found first, and answers that look the same are dropped. New names go to the screen, the count to stderr."""
import argparse, collections, json, pathlib, random, re, string, subprocess, sys, bb
R = pathlib.Path(__file__).resolve().parent.parent
a = argparse.ArgumentParser(); a.add_argument('scope'); a.add_argument('--known'); a.add_argument('--words', type=int, default=20000); a.add_argument('--rate', type=int, default=100); a.add_argument('--list'); a.add_argument('--resolver', help='only for the practice lab')
a = a.parse_args(); t = bb.Target(a.scope); roots = [r.strip().lstrip('*.') for r in sys.stdin if r.strip()]
src = next((p for p in ([pathlib.Path(a.list)] if a.list else [R / 'local/wordlists/dns-own.txt', pathlib.Path('/usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt')]) if p.exists()), None)
if not src: sys.exit('no word list found: run bin/collect-local.sh or install seclists')
words = [w.strip() for w in open(src)][:a.words]; known = set(open(a.known).read().split()) if a.known else set()
SUF = ['dev', 'test', 'stage', 'staging', 'qa', 'uat', 'prod', 'api', 'admin', 'internal', 'int', 'old', 'new', 'beta', 'demo', '1', '2', 'v2']
def rnd(): return ''.join(random.choices(string.ascii_lowercase, k=14))
def look(names):
    """name -> set of answers; dnsx does the asking at a fixed speed"""
    cmd = ['dnsx', '-silent', '-duc', '-json', '-a', '-cname', '-resp', '-rl', str(a.rate), '-t', str(min(50, a.rate)), '-retry', '2'] + (['-r', a.resolver] if a.resolver else [])
    out = {}
    for l in subprocess.run(cmd, input='\n'.join(names), text=True, capture_output=True).stdout.splitlines():
        try: d = json.loads(l)
        except ValueError: continue
        v = set(d.get('cname') or []) or set(d.get('a') or [])
        if v: out[d['host'].lower()] = v
    return out
cand = {f'{w}.{r}' for r in roots for w in words}
for k in known:
    r = next((r for r in roots if k.endswith('.' + r)), None); first, _, rest = k.partition('.')
    if r and rest and not re.search(r'\d{4}|[0-9a-f]{10}', first): cand |= {f'{first}{j}{s}.{rest}' for s in SUF for j in ('-', '')} | {f'{s}-{first}.{rest}' for s in SUF}
cand = [c for c in cand if c not in known and t.ok(c)]
parents = {c.split('.', 1)[1] for c in cand}; wild = collections.defaultdict(set)
for n, v in look([f'{rnd()}.{p}' for p in parents for _ in range(4)]).items(): wild[n.split('.', 1)[1]] |= v
new = [n for n, v in look(cand).items() if not v & wild.get(n.split('.', 1)[1], set())]; lost = ''
if wild:  # a name server with changing addresses can slip through: ask such names' neighbours again
    again = look([f'{rnd()}.{p}' for p in {n.split('.', 1)[1] for n in new} & set(wild) for _ in range(8)]); bad = {n.split('.', 1)[1]: v for n, v in again.items()}
    drop = [n for n in new if (p := n.split('.', 1)[1]) in wild and len(bad.get(p, set()) | wild[p]) > 8]; new = [n for n in new if n not in drop]; lost = f', {len(drop)} unclear under names that answer everything (not listed)' if drop else ''
print('\n'.join(sorted(new)) + ('\n' if new else ''), end='')
print(f'brute: {len(cand)} guesses for {len(roots)} domains, {len(new)} new names, {len(wild)} parents answer everything{lost}; words from {src.name}', file=sys.stderr)
