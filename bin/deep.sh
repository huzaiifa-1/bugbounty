#!/usr/bin/env bash
# Second pass after night.sh: crawl what was missed, probe inputs, check known flaws. Usage: setsid -w bin/deep.sh targets/NAME
# Same rules as night.sh: limits per server, one stage at a time, no password guessing, uploads, port scans, dos/fuzz/intrusive templates.
set -uo pipefail
T=$(realpath "${1:?}"); BIN=$(dirname "$(realpath "$0")"); S=$T/scope.txt; O=$T/recon; export BB_RPS=${BB_RPS:-3} BB_GROUPS=$O/groups.json; RL=${BB_RPS%.*}; N=5
SID=$(ps -o sid= $$ | tr -d ' '); [ "$SID" = $$ ] || { echo "start with setsid -w"; exit 1; }
cd "$O"; rm -f STOP; say() { echo "== $(date '+%d %b %T') $*"; }; halt() { [ -f STOP ] && { say "STOPPED: $(cat STOP)"; exit 9; }; return 0; }
each() { local p=(); for i in $(seq 0 $((N-1))); do "$@" "$i" & p+=($!); done; wait "${p[@]}"; halt; }
. "$BIN/safe.sh"
todo() { python3 -I - <<'P'
import json
from urllib.parse import urlsplit
ok=set(map(str.strip,open('uniq.txt'))); done=set(); bad=set()
for l in open('katana.jsonl'):
    try: d=json.loads(l)
    except ValueError: continue
    h=(urlsplit((d.get('request')or{}).get('endpoint')or'').hostname or '').lower()
    (done if (d.get('response')or{}).get('status_code') else bad).add(h)
done-=bad  # some pages failed: crawl that site again
sh={h.strip():i for i in range(5) for h in open(f'shards/{i}.txt')}; f=[open(f'todo.{i}.txt','w') for i in range(5)]; n=0
for l in open('live.jsonl'):
    d=json.loads(l); u=d['url']; h=urlsplit(u).hostname
    if u in ok and d['status_code']<400 and h.lower() not in done and h in sh: f[sh[h]].write(u+'\n'); n+=1
print(n,'sites left to crawl')
P
}
k() { timeout 4000 katana -list todo.$1.txt -fs fqdn -d 3 -jc -ct 60s -jsonl -or -ob -silent -duc -rl $RL -c 3 -p 1 -cos 'log-?out|sign-?out|abmeld|delete|loesch|remove|unsubscribe|cancel|kuendig|restart|/start|switchUser' < /dev/null > katana2.$1.jsonl 2>/dev/null; }
crawl() { todo; each k; jq -c 'select(.response.status_code!=null)' katana2.?.jsonl >> katana.jsonl 2>/dev/null; "$BIN/params.py" "$S" -o params.tsv < katana.jsonl; }
files() { comm -23 <(sort -u live.txt) <(sort -u uniq.txt) | grep '^https' > rest.txt; RESUME_FILE=expo.done timeout 9000 "$BIN/expo.py" "$S" < rest.txt; }
inj() { grep -vE '/restart|/start|switchUser' params.tsv > params.safe.tsv; timeout 9000 "$BIN/inject.py" "$S" --tsv params.safe.tsv --max-rank 2 --limit 500 --resume "$SINCE" > inject.log 2>&1; tail -1 inject.log; }
n2() { timeout 14400 nuclei -dr -as -l uniq.$1.txt -etags dos,fuzz,intrusive,brute-force,default-login -s high,critical -rl $RL -c 5 -bs 25 -timeout 8 -retries 0 -silent -nc -duc -jsonl < /dev/null 2>/dev/null | jq -c '{s:.info.severity,id:."template-id",u:."matched-at"}' >> nu2.$1.jsonl; }
# nuclei in small lists: a list is only ticked off if our line held while it ran
nc() { local f; split -l 15 -d uniq.$1.txt nq.$1.; for f in nq.$1.??; do grep -qx "$f" nu2.done 2>/dev/null && continue; [ -f STOP ] && return; touch $f.t; cp $f uniq.x$1.txt; n2 x$1; sleep 22; [ OUTAGE -nt $f.t ] || echo $f >> nu2.done; rm -f $f.t; done; }
SINCE=$(cat since 2>/dev/null || date '+%F %T' | tee since)
[ -n "${SKIP_CRAWL:-}" ] || stage crawl crawl; stage "exposed files on hosts skipped earlier as repeats" files; stage "injection probes" inj; stage "known flaws for detected technology" each nc
say "$(cat nu2.*.jsonl | sort -u | wc -l) hits"; say done
