#!/usr/bin/env python3
"""Links, frames and forms that point to something nobody owns any more. Usage: deadlinks.py SCOPE < live-urls
One GET per page of the target. Outside domains get DNS lookups only; GitHub and S3 get one plain GET per name. Nothing is claimed."""
import re, sys, time, urllib.error, urllib.request, concurrent.futures as cf
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit
import bb, takeover
WHERE = {'a': 'link', 'iframe': 'FRAME', 'form': 'FORM', 'object': 'FRAME', 'embed': 'FRAME', 'img': 'image', 'source': 'media', 'video': 'media'}
class P(HTMLParser):
    def __init__(s): super().__init__(); s.f = []
    def handle_starttag(s, tag, at):
        if tag in WHERE: s.f += [(WHERE[tag], v) for k, v in at if k in ('href', 'src', 'action', 'data') and v]
def outside(url):
    """Status and start of the page, or None. Only used for GitHub and S3."""
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'}), timeout=15) as r: return r.status, r.read(3000).decode('utf-8', 'replace')
    except urllib.error.HTTPError as e: return e.code, e.read(3000).decode('utf-8', 'replace')
    except Exception: return None
def s3(h, path):
    m = re.fullmatch(r'(.+?)\.s3[.-](?:[a-z0-9-]+\.)*amazonaws\.com', h)
    return m[1] if m else path.strip('/').split('/')[0] if re.fullmatch(r's3[.-](?:[a-z0-9-]+\.)*amazonaws\.com|s3\.amazonaws\.com', h) else None
def main():
    t = bb.Target(sys.argv[1]); pages = [u if '://' in u else 'https://' + u for u in bb.lines() if t.ok(u)]; hosts, gh, bk, lost = {}, {}, {}, []
    def page(u):
        r = t.get(u)
        if not r or r[0] in bb.BLOCK: lost.append(u); return
        p = P(); p.feed(r[2])
        for kind, v in p.f:
            try: x = urlsplit(urljoin(u, v.strip())); h = (x.hostname or '').lower()
            except ValueError: continue
            if x.scheme not in ('http', 'https') or '.' not in h or t.ok(h): continue
            if h == 'github.com' and (m := re.match(r'/([A-Za-z0-9-]+)(?:/|$)', x.path)): gh.setdefault(m[1], (kind, u))
            elif b := s3(h, x.path): bk.setdefault((b, h), (kind, u))
            elif kind != 'link' or h not in hosts: hosts[h] = (kind, u)
    takeover.registrable('example.com')
    with cf.ThreadPoolExecutor(25) as ex:
        list(ex.map(page, pages)); dead = [(h, r) for h, r in zip(hosts, ex.map(takeover.unregistered, hosts)) if r]
    n = 0
    def hit(what, kind, u, todo):
        nonlocal n; n += 1; t.finding('CLI-DEADLINK', 'P4' if kind in ('link', 'image', 'media') else 'P3', f'{u} -> {what.split(":")[0].split(",")[0]}', f'{kind} to {what}', todo + '; do not take it without the program\'s OK')
    for h, reg in dead: hit(f'{h}: domain {reg} does not exist', *hosts[h], f'check at a registrar that {reg} is for sale')
    skip = {'features', 'topics', 'about', 'login', 'orgs', 'sponsors', 'marketplace', 'apps', 'settings', 'search', 'readme', 'security', 'pricing', 'enterprise', 'contact', 'site', 'join', 'signup', 'explore', 'collections', 'customer-stories'}
    un = 0
    for name in [g for g in gh if g.lower() not in skip][:150]:
        r = outside(f'https://github.com/{name}'); un += r is None or r[0] not in (200, 404); time.sleep(.7)
        if r and r[0] == 404: hit(f'GitHub account {name}, which does not exist', *gh[name], 'check that the name can be registered')
    for (b, h) in list(bk)[:150]:
        r = outside(f'https://{h}/' if h.startswith(b + '.') else f'https://{h}/{b}'); un += r is None; time.sleep(.3)
        if r and r[0] == 404 and 'NoSuchBucket' in r[1]: hit(f'S3 bucket {b}, which does not exist', *bk[b, h], 'check the bucket name')
    msg = f'{len(pages)} pages ({len(lost)} blocked or silent, NOT clean), {len(hosts)} outside hosts, {len(gh)} GitHub names, {len(bk)} buckets ({un} unclear), {n} dead'
    t.ran('CLI-DEADLINK', msg, len(pages) > len(lost)); print('deadlinks:', msg)
if __name__ == '__main__': main()
