#!/usr/bin/env bash
# Offline secret scan of collected files. Usage: jssecrets.sh targets/NAME/recon/jsall. Nothing is verified against any service.
# Results hold values, so they stay local (chmod 600); summary.tsv is masked.
set -uo pipefail
D=$(realpath "$1"); R=$D/../jsscan; mkdir -p "$R"; chmod 700 "$R"; R=$(realpath "$R")
trufflehog filesystem "$D" --no-update --no-verification --json 2>/dev/null | jq -c '{t:("th:"+.DetectorName),v:.Raw,f:.SourceMetadata.Data.Filesystem.file}' > "$R/th.jsonl" &
gitleaks dir "$D" --no-banner --max-target-megabytes 30 -f json -r "$R/gl.json" > /dev/null 2>&1; [ -s "$R/gl.json" ] && jq -c '.[]|{t:("gl:"+.RuleID),v:.Secret,f:.File}' "$R/gl.json" > "$R/gl.jsonl" &
{ timeout ${NU_SECS:-3600} nuclei -file -t file/keys -target "$D" -silent -nc -duc -ni -jsonl < /dev/null 2>/dev/null | jq -c '. as $r|(."extracted-results"//[""])[]|{t:("nu:"+$r."template-id"),v:.,f:($r."matched-at"//$r.host)}' > "$R/nu.jsonl"; [ ${PIPESTATUS[0]} = 124 ] && echo "NOTE: nuclei file scan was cut off, incomplete"; } &
find "$D" -name '*.js' -size -12M -print0 | xargs -0 -P 2 -n 40 timeout 60 jsluice secrets 2>/dev/null | jq -c '{t:("jl:"+.kind),v:(.data|tostring),f:.filename}' > "$R/jl.jsonl" &
python3 -I - "$D" > "$R/kw.jsonl" <<'P' &
import sys,re,json,glob
W=re.compile(r'secret|password|passwd|pwd|api_?key|seq_?key|subscription-?key|access_?key|account_?key|private_?key|connection_?string|auth_?token|bearer|credential',re.I)
L=re.compile(r"""([\w.\-]{0,40})$"""); V=re.compile(r"""([\w.\-]{0,20})["'`]?\s*[:=]\s*["'`]([^"'`\s]{8,400})["'`]""")
S=re.compile(r'AccountKey=[\w+/=]{20,}|SharedAccessKey=[\w+/=]{20,}|[?&]sig=[\w%+/=]{20,}|(?:Password|Pwd)=[^;"\'\s]{4,}|-----BEGIN [A-Z ]*PRIVATE KEY|(?:https?|amqps?|mongodb(?:\+srv)?|redis|postgres(?:ql)?|mysql|ftp|sftp)://[^/\s"\'`:@]{2,40}:[^/\s"\'`@${}]{3,60}@[\w.-]+',re.I)
for f in glob.glob(sys.argv[1]+'/*.*'):
    if f.endswith('.tsv') or f.endswith('.txt'): continue
    t=open(f,errors='replace').read()
    for m in W.finditer(t):
        x=V.match(t,m.end())
        if not x: continue
        k=L.search(t[max(0,m.start()-40):m.start()]).group(1)+m.group(0)+x.group(1); v=x.group(2)
        if re.search(r'\d',v) and not re.search(r'[{}()<>]|https?:',v): print(json.dumps({'t':'kw:'+k,'v':v,'f':f}))
    for v in S.findall(t): print(json.dumps({'t':'strong','v':v,'f':f}))
P
wait
python3 -I - "$D" "$R" <<'P'
import sys,json,os,collections
D,R=sys.argv[1:]; url=collections.defaultdict(set)
for l in open(D+'/index.tsv'):
    k,_,u=l.rstrip('\n').split('\t',2); url[k].add(u)
g=collections.defaultdict(lambda:[set(),set()])
for n in ('th','gl','nu','jl','kw'):
    try: L=open(f'{R}/{n}.jsonl')
    except OSError: continue
    for l in L:
        d=json.loads(l); v=(d['v'] or '')[:600]; g[v][0].add(d['t']); g[v][1].add(os.path.basename(d['f'] or '').split('.')[0])
o=open(R+'/summary.tsv','w')
for v,(t,f) in sorted(g.items(),key=lambda x:sorted(x[1][0])):
    us=sorted(u for k in f for u in url.get(k,[])); hs=sorted({u.split('/')[2] for u in us})
    o.write('\t'.join([','.join(sorted(t))[:120],v[:4].replace('\n',' ').replace('\t',' ')+'..'+str(len(v)),str(len(hs)),(us or ['?'])[0][:140]])+'\n')
print(len(g),'distinct values, see',R+'/summary.tsv')
P
chmod 600 "$R"/*
