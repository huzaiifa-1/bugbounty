#!/usr/bin/env bash
# Everything that is left, many servers at once. Usage: setsid -w bin/final.sh targets/NAME
# The rates of the tools that run together add up to at most 5 per server. Every tool keeps its progress, so a pause costs little.
set -uo pipefail
T=$(realpath "${1:?}"); BIN=$(dirname "$(realpath "$0")"); S=$T/scope.txt; O=$T/recon; export BB_GROUPS=$O/groups.json BB_RPS=1
SID=$(ps -o sid= $$ | tr -d ' '); [ "$SID" = $$ ] || { echo "start with setsid -w"; exit 1; }
cd "$O"; rm -f STOP; say() { echo "== $(date '+%d %b %T') $*"; }; halt() { [ -f STOP ] && { say "STOPPED: $(cat STOP)"; exit 9; }; return 0; }
. "$BIN/safe.sh"
export SINCE; SINCE=$(cat since 2>/dev/null || date '+%F %T' | tee since); mkdir -p nuc
python3 -I - <<'P'
# round N holds the Nth application of every server, so one round never doubles up on a server. Pure redirects and error pages are left out.
import json,collections,glob,os,sys
if os.path.exists("nuc/done"): sys.exit()
from urllib.parse import urlsplit,urljoin
g=json.load(open('groups.json')); uq={l.strip() for l in open('uniq.txt')}; G=collections.defaultdict(list); n=0
for l in open('live.jsonl'):
    d=json.loads(l); u=d['url']; h=urlsplit(u).hostname; c=d['status_code']; ws=d.get('webserver') or ''
    if u not in uq: continue
    if c>=421 or (c in(403,404) and ws.startswith('awselb')) or 'could not be satisf' in (d.get('title') or ''): n+=1; continue
    if 300<=c<400 and urlsplit(urljoin(u,d.get('location') or '')).hostname!=h: n+=1; continue
    G[g.get(h,h)].append(u)
[os.remove(f) for f in glob.glob('nuc/round.*')]
for i in range(max(map(len,G.values()))):
    L=[v[i] for v in G.values() if len(v)>i]; open(f'nuc/round.{i:02}','w').write('\n'.join(L)+'\n')
print(sum(map(len,G.values())),'applications on',len(G),'servers for the known-flaw checks;',n,'redirects and error pages left out')
P
split -n l/12 -d nuc.templates nuc/tp.
# every check goes round all servers in turn: total rate = number of sites, so about 1 per second each
nuc() { local r t k m; for r in nuc/round.??; do m=$(wc -l < $r); for t in nuc/tp.??; do grep -qx "$r $t" nuc/done 2>/dev/null && continue; [ -f STOP ] && return; k=$(mktemp nuc/t.XXXX)
  timeout 3000 nuclei -dr -l $r -t $t -ss template-spray -bs $m -c 8 -rl $(( m > 90 ? 90 : m )) -timeout 8 -retries 0 -mhe 60 -silent -nc -duc -jsonl < /dev/null 2>nuc/err | jq -c '{s:.info.severity,id:."template-id",u:."matched-at"}' >> nuc/hits.jsonl; m2=${PIPESTATUS[0]}; sleep 21
  [ OUTAGE -nt "$k" ] || { echo "$r $t" >> nuc/done; [ "$m2" = 0 ] || echo "$r $t exit $m2" >> nuc/problems; }; rm -f "$k"; done; done
  echo "known flaws: $(wc -l < nuc/done) parts done, $(sort -u nuc/hits.jsonl | wc -l) hits, $(cat nuc/problems 2>/dev/null | wc -l) cut short"; }
files() { echo "exposed files: finished separately, 0 hits (files.log)"; }
sweep() { RESUME_FILE=sweep.done "$BIN/sweep.py" "$S" ctx.json < uniq.txt >> sweep.log; tail -1 sweep.log; }
split() { python3 -I - "$1" "$2" <<'P'
import json,sys,zlib
from urllib.parse import urlsplit
g=json.load(open('groups.json')); L=open(sys.argv[1]).readlines(); F=[open(f'{sys.argv[2]}.{i}.tsv','w') for i in range(10)]
[f.write(L[0]) for f in F]
for l in L[1:]:
    h=urlsplit(l.rstrip('\n').split('\t')[6]).hostname; F[zlib.crc32(str(g.get(h,h)).encode())%10].write(l)
P
}
inj() { local i p=(); for i in 0 1 2 3 4 5 6 7 8 9; do BB_RPS=$3 "$BIN/inject.py" "$S" --tsv "$1.$i.tsv" --max-rank "$2" --limit 500 --resume "$SINCE" > "$1.$i.log" 2>&1 & p+=($!); done; wait "${p[@]}"; tail -qn1 "$1".?.log | sort | uniq -c; }
one() { files & local a=$!; sweep & local b=$!; nuc & wait $a $b $!; }
two() { grep -vE '/restart|/start|switchUser' params.tsv > params.safe.tsv; split params.safe.tsv injA; "$BIN/pick.py" "$S"; inj injA 2 1.5 & local a=$!; RESUME_FILE=maps.done "$BIN/maps.py" "$S" < d2.js.txt >> maps.log 2>&1 & wait $a $!; tail -1 maps.log; }
hid() { BB_RPS=4 RESUME_FILE=hidden.done "$BIN/hidden.py" "$S" hidden.tsv d2.names.txt < d2.pages.txt >> hidden.log 2>&1; tail -1 hidden.log; }
last() { "$BIN/pick.py" "$S" shards; cat d2.inj.?.tsv | awk 'NR==1||!/^rank\t/' > d2.all.tsv; split d2.all.tsv injB; inj injB 4 4; }
stage "part 1 of 4: exposed files, high-impact sweep, known flaws" one
stage "part 2 of 4: injection, source maps" two
stage "part 3 of 4: hidden parameters" hid
stage "part 4 of 4: injection on everything found since" last
say done
