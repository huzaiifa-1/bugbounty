#!/usr/bin/env bash
# Slow unattended run for sensitive sites, at most 2 requests/second per site. Usage: setsid -w bin/slow.sh targets/NAME     (the normal overnight scan is bin/overnight.sh)
# Needs recon/scan.txt (base URLs), recon/down.txt (hosts that were down), recon/words.dns (names to look up). GET only. No password, load or write tests.
# STOP in recon/ (or a site that starts failing twice in a row) ends everything; what was not finished is listed in morning.txt.
set -uo pipefail
B=$(dirname "$(realpath "$0")"); T=$(realpath "${1:?}"); S=$T/scope.txt; cd "$T/recon"; mkdir -p ff; rm -f STOP; export BB_RPS=1.5
SID=$(ps -o sid= $$ | tr -d ' '); [ "$SID" = $$ ] || { echo "start with setsid -w"; exit 1; }
say() { echo "== $(date '+%d %b %T') $*"; }; code() { curl -sk -m 15 -o /dev/null -w '%{http_code}' "$1"; }
net() { [ "$(curl -s -m 10 -o /dev/null -w '%{http_code}' https://www.gstatic.com/generate_204)" = 204 ]; }
finish() { { echo "written $(date '+%d %b %T')"; [ -f STOP ] && echo "STOPPED EARLY: $(cat STOP)"; cat stages 2>/dev/null; echo "-- new hosts"; cat new.live 2>/dev/null; echo "-- flaw hits"; cat calm*/hits.jsonl 2>/dev/null | sort -u
  echo "-- paths found"; for f in ff/*.json; do [ -s "$f" ] && jq -r '.results[]|[.status,.length,.url,.redirectlocation]|@tsv' "$f"; done 2>/dev/null | head -300; echo "-- echoes and injection"; cat night.echo night.inj 2>/dev/null | grep -E '^(RAW|QUOTE|REDIRECT|CANDIDATE|total)'; echo "-- hosts that were down"; cat back.log 2>/dev/null | tail -20; } > morning.txt; }
bye() { trap - EXIT; finish; pkill -TERM -s "$SID" 2>/dev/null; }; trap bye EXIT
: > stages; while read -r u; do echo "$u $(code "$u")"; sleep 1; done < scan.txt > night.base
( bad=0; while sleep "${GUARD:-150}"; do net || { bad=0; continue; }; x=$(while read -r u c; do n=$(code "$u"); case $n in 429|5??|000) [ "$n" = "$c" ] || echo "$u was $c now $n";; 403) [ "$c" = 403 ] || echo "$u was $c now 403";; esac; sleep .5; done < night.base)
  if [ -n "$x" ]; then bad=$((bad+1)); [ $bad -ge 2 ] && { echo "$(date +%T) $x" > STOP; pkill -TERM -s "$SID" -f 'nuclei|ffuf|bin/[a-z]*\.py|calm\.sh|katana'; exit; }; else bad=0; fi; done ) &
( while sleep 600; do while read -r h; do c=$(code "https://$h/"); echo "$(date +%T) $h $c"; if [ "$c" != 503 ] && [ "$c" != 000 ] && ! grep -qx "$h" back.done 2>/dev/null; then echo "$h" >> back.done; u="https://$h"; echo "$u" | "$B/expo.py" "$S"; echo "{\"$h\":[]}" > back.json; echo "$u" | "$B/sweep.py" "$S" back.json
    timeout 1800 katana -u "$u" -fs fqdn -d 3 -jc -jsonl -or -ob -silent -duc -rl 1 -c 1 -p 1 < /dev/null > "back.$h.jsonl" 2>/dev/null; "$B/params.py" "$S" -o "back.$h.tsv" < "back.$h.jsonl"; "$B/inject.py" "$S" --tsv "back.$h.tsv" --max-rank 3 --limit 60; echo "$u" | CALM_DIR="calm-$h" "$B/calm.sh" "$T"; fi; done < down.txt; done > back.log 2>&1 ) &
stage() { local n=$1; shift; [ -f STOP ] && { echo "NOT RUN: $n" >> stages; return; }; say "$n"; "$@"; local r=$?; if [ -f STOP ] || [ $r != 0 ]; then echo "INCOMPLETE (code $r): $n" >> stages; else echo "done: $n" >> stages; fi; }
names() { dnsx -l words.dns -silent -a -resp-only -json -r 1.1.1.1,8.8.8.8,9.9.9.9 -rl 40 -retry 2 < /dev/null 2>/dev/null | jq -r .host | sort -u | "$B/in-scope.py" "$S" 2>/dev/null | grep -vxFf subs.txt > new.txt; say "$(wc -l < new.txt) new names"
  [ -s new.txt ] || return 0; httpx -l new.txt -silent -rl 5 -sc -title -td -server -json -duc < /dev/null 2>/dev/null > new.jsonl; jq -r '[.url,.status_code,.title]|@tsv' new.jsonl > new.live; jq -r .url new.jsonl > new.urls
  python3 -I -c "import json;from urllib.parse import urlsplit as u;json.dump({u(l.strip()).hostname:[] for l in open('new.urls')},open('new.json','w'))"; "$B/sweep.py" "$S" new.json < new.urls; "$B/expo.py" "$S" < new.urls; [ -s new.urls ] || return 0; CALM_DIR=calm-new "$B/calm.sh" "$T" < new.urls; }
low() { CALM_ALL=1 CALM_DIR=calm2 "$B/calm.sh" "$T" < calm.txt; }
paths() { local u h w p=(); while read -r u; do h=${u#*//}; h=${h%%/*}; w=words.web; case $u in *pki*) w=words.key;; esac
  timeout 20000 ffuf -u "${u%/}/FUZZ" -w "$w" -t 1 -p 0.55 -ac -mc 200-299,301,302,307,401,405,500 -timeout 12 -se -s -o "ff/$h.json" -of json < /dev/null > "ff/$h.log" 2>&1 & p+=($!); done < ff.txt; local x r=0; for x in "${p[@]}"; do wait "$x" || r=$?; done; return $r; }
found() { jq -r '.results[]|select(.status==200)|.url' ff/*.json 2>/dev/null | "$B/in-scope.py" "$S" 2>/dev/null | sort -u | head -150 > found.txt; [ -s found.txt ] || return 0; "$B/echoes.py" "$S" < found.txt > night.echo 2>&1
  "$B/hidden.py" "$S" night.tsv < found.txt > night.hidden 2>&1; [ -s night.tsv ] && "$B/inject.py" "$S" --tsv night.tsv --max-rank 4 --limit 80 > night.inj 2>&1; return 0; }
while [ -n "${WAIT_FOR:-}" ] && systemctl --user is-active -q "$WAIT_FOR"; do sleep 15; done
stage "new names under the wildcard" names
stage "low-severity and technology checks" low
stage "file and folder names" paths
stage "echo, hidden-parameter and injection checks on what was found" found
say finished
