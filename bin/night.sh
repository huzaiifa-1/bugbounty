#!/usr/bin/env bash
# Long unattended scan for a very large wildcard scope. Usage: night.sh targets/NAME
# One stage at a time, limits are per SERVER (hosts sharing an address share one limit). Never: password guessing, uploads, port scans, dos/fuzz/intrusive templates.
# Archived URLs are only mined for names and .js files, never opened, because they can hold other people's links.
set -uo pipefail
T=$(realpath "${1:?}"); BIN=$(dirname "$(realpath "$0")"); S=$T/scope.txt; O=$T/recon; export SHARDS=${SHARDS:-5} BB_RPS=${BB_RPS:-4}; RL=${BB_RPS%.*}
grep -qi '^- Automation allowed (yes/no): *yes' "$T/TARGET.md" || { echo "automation not allowed"; exit 1; }
SID=$(ps -o sid= $$ | tr -d " "); [ "$SID" = $$ ] || { echo "start it with: setsid -w $0 $*"; exit 1; }  # so an emergency stop only hits this job
cd "$O"; rm -f STOP; say() { echo "== $(date '+%d %b %T') $*"; }
scope() { "$BIN/in-scope.py" "$S" 2>>dropped.txt | sort -u; }
halt() { [ -f STOP ] && { say "STOPPED: $(cat STOP)"; exit 9; }; return 0; }
each() { local p=(); for i in $(seq 0 $((SHARDS-1))); do "$@" "$i" & p+=($!); done; wait "${p[@]}"; halt; }

export BB_GROUPS=$O/groups.json
if [ -z "${RESUME:-}" ]; then  # RESUME=1 skips to the WordPress stage, using the lists from the earlier run
say "waiting for passive sources"
for _ in $(seq 90); do pgrep -x 'subfinder|waybackurls|gau' > /dev/null || break; sleep 30; done
{ cat passive/subfinder.txt passive/crt.txt; cat passive/wayback.txt passive/gau.txt | unfurl -u domains; } 2>/dev/null | tr 'A-Z' 'a-z' | sed 's/^\*\.//; s/:.*//' | grep -E '^[a-z0-9._-]+$' | scope > subs.txt
say "$(wc -l < subs.txt) names"
dnsx -l subs.txt -a -cname -resp -json -silent -duc -t 50 -rl 150 < /dev/null > dns.jsonl 2>/dev/null
say "$(wc -l < dns.jsonl) resolve"; "$BIN/group.py" "$S" < dns.jsonl; 

say "takeover check"; timeout 3600 "$BIN/takeover.py" "$S" < subs.txt
say "live hosts"
p() { httpx -l shards/$1.txt -silent -rl $RL -t 10 -timeout 10 -retries 0 -sc -title -td -cl -hash md5 -json -duc < /dev/null > live.$1.jsonl 2>/dev/null; }; each p
cat live.?.jsonl > live.jsonl; jq -r .url live.jsonl | scope > live.txt; say "$(wc -l < live.txt) live"; [ -s live.txt ] || { say "nothing live: NOT a clean result"; exit 1; }
# the same page on the same server is scanned at most twice
python3 -I - <<'P'
import json,collections
g=json.load(open('groups.json')); n=collections.Counter(); ok=set(map(str.strip,open('live.txt'))); sh={}
for i in range(99):
    try: sh.update({h.strip():i for h in open(f'shards/{i}.txt')})
    except OSError: break
f=[open(f'uniq.{i}.txt','w') for i in range(i)]; a=open('uniq.txt','w')
for l in open('live.jsonl'):
    d=json.loads(l); u=d['url']; h=u.split('/')[2].split(':')[0]; k=(g.get(h),d.get('status_code'),(d.get('hash') or {}).get('body_md5'),d.get('title')); n[k]+=1
    if u in ok and h in sh and n[k]<=2: a.write(u+'\n'); f[sh[h]].write(u+'\n')
P
say "$(wc -l < uniq.txt) after removing repeats"; "$BIN/guard.py" "$S" live.jsonl base
fi
( while sleep 600; do "$BIN/guard.py" "$S" live.jsonl check > guard.out 2>&1; [ $? = 9 ] && { cat guard.out > STOP; }; [ "$(df --output=avail -BG . | tail -1 | tr -dc 0-9)" -lt 6 ] && echo "disk nearly full" > STOP
  [ -f STOP ] && { pkill -s "$SID" 'nuclei|katana|httpx|python3|timeout'; exit; }; done ) & W=$!; trap 'kill $W 2>/dev/null' EXIT
if [ -z "${RESUME:-}" ]; then

say "exposed files"; timeout 7200 "$BIN/expo.py" "$S" < uniq.txt; halt
say "known takeovers and exposures"
n1() { timeout 9000 nuclei -dr -l uniq.$1.txt -t http/takeovers -t http/exposures -etags dos,fuzz,intrusive,brute-force -s medium,high,critical -rl $RL -c 5 -bs 25 -timeout 8 -retries 0 -silent -nc -duc -jsonl < /dev/null 2>/dev/null | jq -c '{s:.info.severity,id:."template-id",u:."matched-at"}' > nu1.$1.jsonl; }; each n1
say "$(cat nu1.?.jsonl | wc -l) hits"
fi
say "WordPress"; timeout 2400 "$BIN/wp.py" "$S" < uniq.txt; halt
say "outside scripts"; timeout 2400 "$BIN/sri.py" "$S" < uniq.txt; halt
say "crawl"
k() { timeout 5400 katana -list uniq.$1.txt -fs fqdn -d 3 -jc -ct 90s -jsonl -or -ob -silent -duc -rl $RL -c 4 -p 1 -cos 'log-?out|sign-?out|abmeld|delete|loesch|remove|unsubscribe|cancel|kuendig' < /dev/null > katana.$1.jsonl 2>/dev/null; }; each k
cat katana.?.jsonl > katana.jsonl; "$BIN/params.py" "$S" -o params.tsv < katana.jsonl
say "JavaScript"
{ jq -r '.request.endpoint // empty' katana.jsonl; cat passive/wayback.txt passive/gau.txt; } | grep -Ei '\.m?js([?#]|$)' | sed 's/[?#].*//' | scope | python3 -I -c "
import sys,json
a=set(map(str.strip,open('active.txt')))
[print(u) for u in map(str.strip,sys.stdin) if u.split('/')[2].split(':')[0] in a]" | head -6000 > js.txt
timeout 7200 "$BIN/jsgrab.py" "$T" live.txt js.txt > jsgrab.log 2>&1; tail -1 jsgrab.log; halt
[ -s jsall/index.tsv ] && { NU_SECS=1800 "$BIN/jssecrets.sh" jsall > jssecrets.log 2>&1; tail -3 jssecrets.log; timeout 3600 "$BIN/authroutes.py" "$S" jsall --limit 1500; }; halt
say "injection probes on crawled parameters (harmless pairs)"; timeout 7200 "$BIN/inject.py" "$S" --tsv params.tsv --max-rank 2 --limit 200 > inject.log 2>&1; tail -5 inject.log; halt
say "known flaws for the technology each host runs"
n2() { timeout 14400 nuclei -dr -as -l uniq.$1.txt -etags dos,fuzz,intrusive,brute-force,default-login -s high,critical -rl $RL -c 5 -bs 25 -timeout 8 -retries 0 -silent -nc -duc -jsonl < /dev/null 2>/dev/null | jq -c '{s:.info.severity,id:."template-id",u:."matched-at"}' > nu2.$1.jsonl; }; each n2
say "$(cat nu2.?.jsonl | wc -l) hits"; say "done"
