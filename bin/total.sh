#!/usr/bin/env bash
# Unattended scan for a program whose rate limit is a TOTAL for all hosts. One tool at a time, all hosts share one limit.
# Usage: setsid -w bin/total.sh targets/NAME     Env: BB_RPS total per second (default 4), UNTIL=HH:MM no new part starts after this (default 09:30)
# Needs recon/passive/*. GET crawling and harmless pairs only. Never: forms, passwords, default logins, uploads, port scans, dos/fuzz/intrusive templates.
# Restart safe: finished stages are in recon/stages.done. STOP in recon/ ends it. Result: recon/morning.txt
set -uo pipefail
T=$(realpath "${1:?}"); BIN=$(dirname "$(realpath "$0")"); S=$T/scope.txt; O=$T/recon
export BB_RPS=${BB_RPS:-4}; RL=${BB_RPS%.*}; UNTIL=$(date -d "${UNTIL:-09:30}" +%s); [ "$UNTIL" -le "$(date +%s)" ] && UNTIL=$((UNTIL+86400))
grep -qi '^- Automation allowed (yes/no): *yes' "$T/TARGET.md" || { echo "automation not allowed"; exit 1; }
SID=$(ps -o sid= $$ | tr -d ' '); [ "$SID" = $$ ] || { echo "start with setsid -w"; exit 1; }
cd "$O"; rm -f STOP; touch stages.done live.jsonl; say() { echo "== $(date '+%d %b %T') $*"; }; halt() { [ -f STOP ] && { say "STOPPED: $(cat STOP)"; morning; exit 9; }; return 0; }
scope() { "$BIN/in-scope.py" "$S" 2>>dropped.txt | sort -u; }
RISK='log-?(in|out|off)|sign-?(in|out|up|off)|logga|delete|remove|unsubscribe|cancel|avsluta|radera|deposit|withdraw|insattning|uttag|payment|betal|purchase|checkout|/restart|switchUser'
NOT=dos,fuzz,intrusive,brute-force,default-login,token-spray,credential-stuffing
morning() { { echo "written $(date '+%d %b %T')"; [ -f STOP ] && echo "STOPPED EARLY: $(cat STOP)"; echo "-- finished"; cat stages.done; echo "-- cut short or not run"; cat stages.bad 2>/dev/null
  echo "-- live: $(wc -l < live.txt 2>/dev/null) sites, $(wc -l < params.tsv 2>/dev/null) parameter lines"; echo "-- candidates (nothing here is proven)"; jq -r '[.sev,.id,.asset,.evidence]|@tsv' ../findings.jsonl 2>/dev/null | sort -u | cut -c1-260
  echo "-- known-flaw hits"; sort -u nuc/hits.jsonl 2>/dev/null; echo "-- echoes"; cat echoes.log 2>/dev/null | tail -40; echo "-- injection"; tail -n 25 inject.log 2>/dev/null; } > morning.txt; }
names() { [ -s words.dns ] && dnsx -l words.dns -silent -a -resp -json -rl 10 -t 10 -duc -r 1.1.1.1,8.8.8.8 < /dev/null 2>/dev/null | jq -r .host | sort -u > passive/guess.txt
  { cat passive/{subfinder,crt,cs,guess}.txt; cat passive/{wayback,gau,cdx}.txt | unfurl -u domains; } 2>/dev/null | tr A-Z a-z | sed 's/^\*\.//; s/:.*//' | grep -E '^[a-z0-9._-]+$' | scope > subs.txt; say "$(wc -l < subs.txt) names"
  dnsx -l subs.txt -a -cname -resp -json -silent -duc -t 20 -rl 60 -r 1.1.1.1,8.8.8.8 < /dev/null > dns.jsonl 2>/dev/null
  python3 -I - "$BIN" <<'P'
import json,re,sys
INF=re.compile(r'(akamai|akadns|edgekey|edgesuite|cloudfront\.net|amazonaws\.com|awsglobalaccelerator|azure|windows\.net|trafficmanager|cloudapp|fastly|cloudflare|googlehosted|run\.app|imperva|incapdns)')
root=sorted({l.strip()[2:] for l in open('../scope.txt') if l.startswith('*.')}); act=[];third=[]
import os; keep=set(open('../keep.txt').read().split()) if os.path.exists('../keep.txt') else set()  # the policy covers these although they sit behind another company
for l in open('dns.jsonl'):
    d=json.loads(l); h=d['host'].lower(); a=d.get('a') or []; c=[x.lower().rstrip('.') for x in d.get('cname') or []]
    if not a: continue
    if any(re.match(r'(10|127|0|169\.254|192\.168|172\.(1[6-9]|2\d|3[01]))\.',i) for i in a): third.append((h,'private address',a[0])); continue
    if h not in keep and c and not any(c[-1]==r or c[-1].endswith('.'+r) for r in root) and not INF.search(c[-1]): third.append((h,'hosted elsewhere',c[-1])); continue
    act.append(h)
open('active.txt','w').write(''.join(h+'\n' for h in sorted(set(act)))); open('thirdparty.tsv','w').write(''.join('\t'.join(x)+'\n' for x in sorted(third)))
json.dump({h:'all' for h in act},open('groups.json','w')); print(len(act),'hosts to test,',len(third),'set aside')
P
}
# all hosts share one group, so guard.py alone would watch a single site: pick up to 12
watch() { python3 -I -c 'import json,random
L=[d["url"] for d in map(json.loads,open("live.jsonl")) if d.get("status_code",500)<500]; random.seed(7); random.shuffle(L); json.dump(L[:12],open("guard.json","w"))'; }
live() { httpx -l active.txt -silent -rl $RL -t 4 -timeout 12 -retries 1 -sc -title -td -cl -server -hash md5 -json -duc < /dev/null > live.jsonl 2>/dev/null; jq -r .url live.jsonl | scope > live.txt; say "$(wc -l < live.txt) live"; [ -s live.txt ] || { echo "no live host" > STOP; return 1; }; "$BIN/guard.py" "$S" live.jsonl base; watch; }
crawl() { timeout 5400 katana -list live.txt -fs fqdn -d 4 -jc -fx -kf all -ct 300s -jsonl -or -ob -silent -duc -rl $RL -c 3 -p 1 -cos "$RISK" < /dev/null > katana.jsonl 2>/dev/null; local r=$?; "$BIN/params.py" "$S" -o params.tsv < katana.jsonl; say "$(wc -l < katana.jsonl) pages, $(wc -l < params.tsv) parameter lines"; [ $r = 124 ] && say "crawl reached its time limit"; return 0; }
scripts() { { jq -r '.request.endpoint // empty' katana.jsonl; cat passive/{wayback,gau,cdx}.txt; } 2>/dev/null | grep -Ei '\.m?js([?#]|$)' | sed 's/[?#].*//' | scope | grep -Ff <(sed 's#.*#//&/#' active.txt) | head -1500 > js.txt
  timeout 4500 "$BIN/jsgrab.py" "$T" live.txt js.txt > jsgrab.log 2>&1; tail -1 jsgrab.log; NU_SECS=900 "$BIN/jssecrets.sh" jsall > jssecrets.log 2>&1; tail -3 jssecrets.log; }
apis() { timeout 2400 "$BIN/authroutes.py" "$S" jsall --limit 500; timeout 3600 "$BIN/apiopen.py" "$S" jsall apiopen.jsonl > apiopen.log 2>&1; tail -1 apiopen.log; cut -f3 jsall/index.tsv | grep -E '\.m?js' | sort -u | timeout 2400 env RESUME_FILE=maps.done "$BIN/maps.py" "$S" > maps.log 2>&1; tail -1 maps.log; "$BIN/routes.py" "$T" > routes.log; return 0; }
pages() { jq -r 'select((.response.status_code//0)==200 and ((.response.headers.content_type//.response.headers["Content-Type"]//"html")|test("html"))) | .request.endpoint' katana.jsonl | sed 's/[?#].*//' | grep -vEi "$RISK|\.(js|css|png|jpe?g|svg|gif|woff2?|ico|pdf|xml|txt|map|json)$" | scope | awk -F/ '{k=$3"/"$4; if(n[k]++<4) print}' | head -400 > pages.txt; cat live.txt pages.txt | sort -u | sponge_ pages.txt; say "$(wc -l < pages.txt) pages chosen"; }
sponge_() { local x; x=$(cat); printf '%s\n' "$x" > "$1"; }
echoes() { timeout 5400 "$BIN/echoes.py" "$S" < pages.txt > echoes.log 2>&1; tail -1 echoes.log; }
inj() { awk -F'\t' -v r="$RISK" 'NR==1||tolower($0)!~r' params.tsv > params.safe.tsv; timeout 7200 "$BIN/inject.py" "$S" --tsv params.safe.tsv --max-rank 3 --limit 300 --resume "$SINCE" > inject.log 2>&1; tail -1 inject.log; }
hid() { timeout 5400 env RESUME_FILE=hidden.done "$BIN/hidden.py" "$S" hidden.tsv < <(head -120 pages.txt) > hidden.log 2>&1; tail -1 hidden.log; [ -s hidden.tsv ] && timeout 2400 "$BIN/inject.py" "$S" --tsv hidden.tsv --max-rank 4 --limit 80 > inject.hidden.log 2>&1; return 0; }
# known flaws: small groups of checks, so a stop or pause costs little
nuc() { local n=$1 r; shift; mkdir -p nuc; "$BIN/gentle.py" ~/nuclei-templates nuc/skip.ids || return 1; timeout 7200 nuclei -dr -ni -l live.txt "$@" -etags $NOT -eid nuc/skip.ids -rl $RL -c 4 -bs 10 -timeout 10 -retries 0 -mhe 40 -silent -nc -duc -jsonl < /dev/null 2>nuc/err.$n | jq -c '{s:.info.severity,id:."template-id",u:."matched-at"}' >> nuc/hits.jsonl; r=${PIPESTATUS[0]}; say "$(sort -u nuc/hits.jsonl | wc -l) hits so far"; [ "$r" = 0 ] || { echo "known flaws $n: ended with code $r" >> stages.bad; }; return 0; }
do_() { local n="$1"; shift; grep -qxF "$n" stages.done && return; if [ "$(date +%s)" -gt "$UNTIL" ]; then grep -qxF "NOT RUN (time): $n" stages.bad 2>/dev/null || echo "NOT RUN (time): $n" >> stages.bad; return; fi; stage "$n" "$@"; echo "$n" >> stages.done; morning; }
export SINCE; SINCE=$(cat since 2>/dev/null || date '+%F %T' | tee since)
. "$BIN/safe.sh"
do_ "names and addresses" names; export BB_GROUPS=$O/groups.json
do_ "takeover check" eval 'timeout 1200 "$BIN/takeover.py" "$S" < subs.txt'
do_ "live sites" live; halt
do_ "exposed files" eval 'RESUME_FILE=expo.done timeout 5400 "$BIN/expo.py" "$S" < live.txt'
do_ "high-impact mistakes" eval 'jq -Rn "[inputs|select(length>0)|{(.):[]}]|add" active.txt > ctx.json; RESUME_FILE=sweep.done timeout 3600 "$BIN/sweep.py" "$S" ctx.json < live.txt'
do_ "newer mistakes" eval 'RESUME_FILE=modern.done timeout 3600 "$BIN/modern.py" "$S" < live.txt'
do_ "WordPress" eval 'timeout 1200 "$BIN/wp.py" "$S" < live.txt'
do_ "crawl" crawl
do_ "scripts and secrets" scripts
do_ "API addresses without login" apis
do_ "outside scripts" eval 'timeout 1200 "$BIN/sri.py" "$S" < live.txt'
do_ "choose pages" pages
do_ "echoes" echoes
do_ "injection pairs" inj
do_ "known flaws: takeovers and exposures" nuc 1 -t http/takeovers -t http/exposures -s medium,high,critical
do_ "hidden parameters" hid
do_ "known flaws: by detected technology" nuc 2 -as -s medium,high,critical
do_ "known flaws: misconfiguration" nuc 3 -t http/misconfiguration -s medium,high,critical
do_ "known flaws: general" nuc 4 -t http/vulnerabilities -s high,critical
do_ "test plan" eval '"$BIN/plan.py" "$T" --accounts 0 > plan.log 2>&1; tail -20 plan.log'
morning; say done
