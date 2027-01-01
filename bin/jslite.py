#!/usr/bin/env python3
"""Small JavaScript collection with a hard request cap. jslite.py scope.txt picked-js.txt sites.txt CAP -> jsall/
Fetches the picked files, then for each site its home page and up to 2 main scripts. 1 request/second per server (BB_RPS). Run inside recon/."""
import sys,re,os,time,hashlib,threading,concurrent.futures as cf,urllib.request,urllib.error
from urllib.parse import urljoin,urlsplit
import bb
t=bb.Target(sys.argv[1]); CAP=int(sys.argv[4]); RPS=float(os.environ.get('BB_RPS','1')); os.makedirs('jsall',exist_ok=True)
idx=open('jsall/index.tsv','a',buffering=1); L=threading.Lock(); n=0; nxt={}; seen=set(); st={}
class NR(urllib.request.HTTPRedirectHandler):
    def redirect_request(s,*a): return None
op=urllib.request.build_opener(NR)
def get(u):
    global n
    if not t.ok(u): return None
    g=bb.group(urlsplit(u).hostname)
    with L:
        if n>=CAP or u in seen: return None
        n+=1; seen.add(u); now=time.time(); w=max(now,nxt.get(g,0)); nxt[g]=w+1/RPS
    time.sleep(max(0,w-time.time()))
    try:
        r=op.open(urllib.request.Request(u,headers={'User-Agent':'Mozilla/5.0 (X11; Linux x86_64) Chrome/142.0'}),timeout=20); b=r.read(8_000_000); c=r.status
    except urllib.error.HTTPError as e: b=None; c=e.code
    except Exception as e: b=None; c=type(e).__name__
    with L: st[c]=st.get(c,0)+1
    return b
def save(b,kind,u):
    k=hashlib.sha1(b).hexdigest(); idx.write(f'{k}\t{kind}\t{u}\n'); open(f'jsall/{k}.{"html" if kind=="page" else "js"}','wb').write(b)
def js(u):
    b=get(u)
    if b and b.lstrip()[:1]!=b'<': save(b,'js',u); return 1
    return 0
SRC=re.compile(r'''(?:src|href)\s*=\s*["']?([^"'\s>]+\.m?js(?:\?[^"'\s>]*)?)''',re.I)
GOOD=re.compile(r'(main|app|index|config|env|settings|bundle|client|api)[^/]*\.m?js',re.I); LIB=re.compile(r'jquery|bootstrap|polyfill|vendor|modernizr|consent|utag|analytics|recaptcha|runtime',re.I)
def site(u):
    b=get(u)
    if not b: return 0
    save(b,'page',u); s=b.decode('utf8','replace'); m=re.search(r'<base[^>]+href=["\']([^"\']+)',s,re.I); base=urljoin(u,m[1]) if m else u
    c=[x for x in dict.fromkeys(urljoin(base,x.replace('&amp;','&')).split('#')[0] for x in SRC.findall(s)) if not LIB.search(x)]
    return sum(js(x) for x in sorted(c,key=lambda x:not GOOD.search(x))[:2])
rd=lambda f:[l.strip() for l in open(f) if l.strip()]
with cf.ThreadPoolExecutor(12) as ex: a=sum(ex.map(js,rd(sys.argv[2])))
with cf.ThreadPoolExecutor(12) as ex: b=sum(ex.map(site,rd(sys.argv[3])))
print(f'{n} requests, {a} picked scripts and {b} from home pages saved; answers {st}')
