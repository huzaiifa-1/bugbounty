#!/usr/bin/env bash
# Finish known-flaw parts that total.sh cut short, in small resumable pieces. Usage: setsid -w bin/rest.sh targets/NAME   Env: BB_RPS total per second (default 4)
# Needs recon/rest/tp.* (lists of template files), recon/live.txt, groups.json, guard.json. Finished pieces: recon/rest/done. STOP in recon/ ends it.
set -uo pipefail
T=$(realpath "${1:?}"); BIN=$(dirname "$(realpath "$0")"); S=$T/scope.txt; export BB_RPS=${BB_RPS:-4}; RL=${BB_RPS%.*}
grep -qi '^- Automation allowed (yes/no): *yes' "$T/TARGET.md" || { echo "automation not allowed"; exit 1; }
SID=$(ps -o sid= $$ | tr -d ' '); [ "$SID" = $$ ] || { echo "start with setsid -w"; exit 1; }
cd "$T/recon"; rm -f STOP; touch rest/done rest/hits.jsonl; export BB_GROUPS=$PWD/groups.json
say() { echo "== $(date '+%d %b %T') $*"; }; halt() { [ -f STOP ] && { say "STOPPED: $(cat STOP)"; exit 9; }; return 0; }
"$BIN/in-scope.py" "$S" < live.txt > rest/live.txt 2>/dev/null; [ -s rest/live.txt ] || { say "no live sites"; exit 1; }
piece() { local r; timeout 5400 nuclei -dr -ni -l rest/live.txt -t "$1" -etags dos,fuzz,intrusive,brute-force,default-login,token-spray,credential-stuffing -rl $RL -c 4 -bs 10 -timeout 10 -retries 0 -mhe 40 -silent -nc -duc -jsonl < /dev/null 2>"$1.err" | jq -c '{s:.info.severity,id:."template-id",u:."matched-at"}' >> rest/hits.jsonl
  r=${PIPESTATUS[0]}; [ "$r" = 0 ] && [ ! -f OUTAGE ] && [ ! -f STOP ] && echo "$1" >> rest/done; [ "$r" = 0 ] || echo "$1 code $r" >> rest/problems; return 0; }
. "$BIN/safe.sh"
for p in rest/tp.???; do grep -qxF "$p" rest/done && continue; stage "$p" piece "$p"; done
# one large template, site by site (rest/big.txt)
big() { local u; while read -r u; do grep -qxF "$u" rest/done.big 2>/dev/null && continue; [ -f STOP ] && return; timeout 1800 nuclei -dr -ni -u "$u" -t rest/big.txt -rl $RL -c 4 -timeout 10 -retries 0 -mhe 40 -silent -nc -duc -jsonl < /dev/null 2>/dev/null | jq -c '{s:.info.severity,id:."template-id",u:."matched-at"}' >> rest/hits.jsonl; [ "${PIPESTATUS[0]}" = 0 ] && [ ! -f OUTAGE ] && echo "$u" >> rest/done.big; done < rest/live.txt; return 0; }
[ -s rest/big.txt ] && stage "large file-name check, site by site" big
say "finished: $(wc -l < rest/done) of $(ls rest/tp.??? | wc -l) pieces, $(sort -u rest/hits.jsonl | wc -l) hits"
