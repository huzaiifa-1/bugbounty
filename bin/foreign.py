#!/usr/bin/env python3
"""Find names whose server belongs to someone else (dangling A record, or a system that must not be scanned). Run BEFORE any scan.
One TLS handshake per name, no HTTP request. Usage: foreign.py targets/NAME/recon ROOT.DOMAIN 'own-words-regex' [NAMES.jsonl]   (default dang/a.jsonl from dnsall.py; dnsx -json output also works)
Writes the names to foreign.tsv. Certificates of large hosting providers say nothing about the owner and are left out."""
import json,ssl,socket,sys,concurrent.futures as cf,subprocess,collections,time,threading
import os,re
os.chdir(sys.argv[1]);ROOT='.'+sys.argv[2];OWN=re.compile(sys.argv[3],re.I)
N=[]
for l in open(sys.argv[4] if len(sys.argv)>4 else 'dang/a.jsonl'):
    d=json.loads(l);d['n']=d.get('n') or d['host'].lower()
    if d.get('a') and d['n'].endswith(ROOT):N.append((d['n'].lstrip('*.'),d['a'][0]))
N=sorted(set(N));done=set()
try:done={json.loads(l)['n'] for l in open('certs.jsonl')}
except FileNotFoundError:pass
out=open('certs.jsonl','a',buffering=1);nxt={};L=threading.Lock()
from cryptography import x509
def names(der):
    c=x509.load_der_x509_certificate(der)
    try:s=c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except Exception:s=[]
    cn=[a.value for a in c.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)]
    return s or cn,[a.value for a in c.issuer.get_attributes_for_oid(x509.NameOID.ORGANIZATION_NAME)]
def go(x):
    n,ip=x
    with L:
        w=max(nxt.get(ip,0),time.time());nxt[ip]=w+0.25
    time.sleep(max(0,w-time.time()));r={'n':n,'ip':ip}
    try:
        c=ssl.create_default_context();c.check_hostname=False;c.verify_mode=ssl.CERT_NONE
        with socket.create_connection((ip,443),6) as s, c.wrap_socket(s,server_hostname=n) as t:r['names'],r['iss']=names(t.getpeercert(True));r['names']=r['names'][:12]
    except Exception as e:r['err']=type(e).__name__
    out.write(json.dumps(r)+'\n')
J=[x for x in N if x[0] not in done];print(len(N),'names with an address,',len(J),'to check')
with cf.ThreadPoolExecutor(150) as ex:list(ex.map(go,J))
def cov(n,L):return any(x.lower()==n or (x.startswith('*.') and n.split('.',1)[1]==x[2:].lower()) for x in L)
SHARED=re.compile(r'(cloudfront|amazonaws|azure\w*|windows|akamai\w*|cloudflare\w*|fastly|google\w*|herokuapp|netlify|vercel|github|zendesk|salesforce|force|hubspot|edgekey|trafficmanager|cloudapp|myshopify|kubernetes|ingress|localhost|localdomain)(\.|$)|^[^.]*$|^[\d.]+$|\.(local|internal|lan)$',re.I)
bad=open('foreign.tsv','w');mine=set(n for n,_ in N)
for l in open('certs.jsonl'):
    r=json.loads(l);S=r.get('names')
    if r['n'] in mine and S and not cov(r['n'],S) and not any(OWN.search(x) for x in S) and not all(SHARED.search(x) for x in S):print('FOREIGN',r['n'],r['ip'],S[:3]);bad.write(f"{r['n']}\t{r['ip']}\t{' '.join(S[:3])}\n")
