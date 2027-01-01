#!/usr/bin/env python3
"""Collect JavaScript from every live in-scope host. Usage: jsgrab.py targets/NAME live.txt [seed-js-urls.txt] -> recon/jsall/
Follows page scripts, chunk names inside scripts and bundler chunk maps. Saves each unique body once.
index.tsv: sha1, kind, url. Obeys BB_RPS (default 5 requests/second per host). Out-of-scope URLs and redirects are never requested."""
import asyncio, aiohttp, sys, re, os, hashlib, time
from urllib.parse import urljoin, urlsplit
import bb
T = sys.argv[1]; scope = bb.Target(os.path.join(T, 'scope.txt')); O = os.path.join(T, 'recon/jsall'); os.makedirs(O, exist_ok=True)
live = [l.strip() for l in open(sys.argv[2]) if l.strip()]
seeds = [l.strip() for l in open(sys.argv[3]) if l.strip()] if len(sys.argv) > 3 else []
idx = open(O + '/index.tsv', 'a', buffering=1); ext = open(O + '/outside.txt', 'a', buffering=1)
MAXB, PERHOST = 8_000_000, 250
seen, bodies, cnt, last, locks, okc = set(), set(), {}, {}, {}, {}
errs = {}
stat = dict(req=0, err=0, js=0, uniq=0, hosts=0, capped=0)
def ok(u):
    h = urlsplit(u).netloc
    if h not in okc: okc[h] = bool(scope.ok(u))
    return okc[h] and scope.ok(u)
async def get(s, u, hops=4):
    for _ in range(hops):
        if not ok(u): ext.write(u[:300] + '\n'); return None, u, ''
        h = bb.group(urlsplit(u).netloc)
        async with locks.setdefault(h, asyncio.Lock()):
            w = last.get(h, 0) + 1 / bb.RPS - time.monotonic()
            if w > 0: await asyncio.sleep(w)
            last[h] = time.monotonic()
        stat['req'] += 1
        try:
            async with s.get(u, allow_redirects=False, ssl=False) as r:
                if r.status in (301, 302, 303, 307, 308) and r.headers.get('Location'):
                    u = urljoin(u, r.headers['Location']); continue
                b = bytearray()
                async for c in r.content.iter_chunked(65536):
                    b += c
                    if len(b) > MAXB: break
                return (bytes(b) if r.status == 200 else None), u, r.headers.get('Content-Type', '')
        except Exception as e: stat['err'] += 1; n = type(e).__name__; errs[n] = errs.get(n, 0) + 1; return None, u, ''
    return None, u, ''
def save(b, kind, u):
    k = hashlib.sha1(b).hexdigest(); idx.write(f'{k}\t{kind}\t{u}\n')
    if k in bodies: return False
    bodies.add(k); stat['uniq'] += 1
    with open(f'{O}/{k}.{"html" if kind == "page" else "js"}', 'wb') as f: f.write(b)
    return True
SRC = re.compile(r'''(?:src|href)\s*=\s*["']?([^"'\s>]+\.m?js(?:\?[^"'\s>]*)?)''', re.I)
REF = re.compile(r'''["'`]((?:https?:)?[\w\-./@~]*[\w\-@~]\.m?js)["'`]''')
MAP = re.compile(r'''\{((?:"?[\w\-~]+"?:"[\w\-.~]+",?){2,})\}\[\w+\]\s*(?:\|\|\w+\))?\s*\+\s*"([\w\-.]*\.js)"''')
PRE = re.compile(r'''"((?:static/js|js|assets|chunks|dist|scripts)?/?[\w\-/]*/?)"\s*\+\s*\(?\(?\{?''')
def refs(t, u, base):
    out = set()
    for m in REF.findall(t):
        if m.startswith('./') or m.startswith('../') or m.startswith('http') or m.startswith('/'): out.add(urljoin(u, m))
        elif '/' in m: out.add(urljoin(base, m)); out.add(urljoin(u, m.rsplit('/', 1)[-1])) if m.count('/') <= 2 else None
    for m in MAP.finditer(t):
        for k, v in re.findall(r'"?([\w\-~]+)"?:"([\w\-.~]+)"', m.group(1))[:200]:
            out.add(urljoin(u, f'{k}.{v}{m.group(2)}')); out.add(urljoin(u, f'{v}{m.group(2)}'))
    return out
async def script(s, u, base, owner, depth, q):
    u = u.split('#')[0]
    if u in seen: return
    if cnt.get(owner, 0) >= PERHOST: stat['capped'] += 1; return
    seen.add(u); cnt[owner] = cnt.get(owner, 0) + 1
    b, fu, ct = await get(s, u)
    if not b or b.lstrip()[:1] == b'<': return
    stat['js'] += 1
    if save(b, 'js', fu) and depth < 4:
        for r in await asyncio.to_thread(refs, b.decode('utf-8', 'replace'), fu, base): q.append((r, depth + 1))
async def host(s, u, sem):
    async with sem:
        try:
            b, fu, ct = await get(s, u)
            if b:
                save(b, 'page', fu); t = b.decode('utf-8', 'replace'); m = re.search(r'<base[^>]+href=["\']([^"\']+)', t, re.I); base = urljoin(fu, m.group(1)) if m else fu
                q = [(urljoin(base, x.replace('&amp;', '&')), 1) for x in SRC.findall(t)] + [(r, 1) for r in refs(t, base, base)]
                while q: r, d = q.pop(0); await script(s, r, base, u, d, q)
        except Exception as e: stat['err'] += 1
        stat['hosts'] += 1
        if stat['hosts'] % 250 == 0: print(time.strftime('%T'), len(live), stat, errs, flush=True)
async def main():
    sem = asyncio.Semaphore(40)
    async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(limit=60, ttl_dns_cache=600), timeout=aiohttp.ClientTimeout(total=35, connect=8), headers={'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/142.0 Safari/537.36', 'Accept-Encoding': 'gzip, deflate'}, cookie_jar=aiohttp.DummyCookieJar()) as s:
        await asyncio.gather(*(host(s, u, sem) for u in live)); print('pages done', stat, errs, flush=True)
        async def seed(u):
            async with sem:
                q = []; await script(s, u, u, 'seed:' + urlsplit(u).netloc, 2, q)
                while q: r, d = q.pop(0); await script(s, r, u, 'seed:' + urlsplit(u).netloc, d, q)
        await asyncio.gather(*(seed(u) for u in seeds))
    print('finished', stat, errs, flush=True)
asyncio.run(main())
