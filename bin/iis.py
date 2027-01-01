#!/usr/bin/env python3
"""Does an IIS server leak short file names (WEB~1.CON)? Usage: iis.py SCOPE < urls
Asks for a pattern that must match any short name and one that can match none, three times each. It lists no names: that is a job for shortscan -c 1."""
import sys, random, string, concurrent.futures as cf, bb
t = bb.Target(sys.argv[1]); L = [u.rstrip('/') if '://' in u else 'https://' + u for u in bb.lines() if t.ok(u)]; c = {'leak': 0, 'no': 0, 'unclear': 0}
def sig(r): return None if r is None else (r[0], len(r[2]) // 40)
def one(u):
    seen = wall = False
    for m in ('GET', 'OPTIONS'):
        for end in ('/a.aspx', '/.rem'):
            yes = []; no = []
            for _ in range(3):
                z = ''.join(random.choices(string.ascii_lowercase, k=6))
                yes.append(sig(t.get(f'{u}/*~1*{end}', method=m))); no.append(sig(t.get(f'{u}/{z}*~1*{end}', method=m)))
            if None in yes + no or yes[0][0] in (247, 403, 406, 429, 464, 472, 473, 503) and no[0][0] == yes[0][0]: wall = True; continue
            seen = True
            if len(set(yes)) == 1 and len({s[0] for s in no}) == 1 and yes[0][0] != no[0][0]: return u, 'leak', f'{m} /*~1*{end}: {yes[0][0]}, impossible name: {no[0][0]}, 3 of 3'
    return u, 'no' if seen and not wall else 'unclear', ''
with cf.ThreadPoolExecutor(20) as ex:
    for u, s, why in ex.map(one, L):
        c[s] += 1
        if s == 'leak': t.finding('FW-IIS', 'P4', u, why, 'list the names with: shortscan -c 1 ' + u + '/ and look for backups and source files; the leak alone is rarely paid')
msg = f'{len(L)} IIS sites: {c["leak"]} leak short names, {c["no"]} do not, {c["unclear"]} blocked or silent (NOT clean)'; print('iis:', msg)
if L: t.ran('FW-IIS', msg, c['leak'] + c['no'])
