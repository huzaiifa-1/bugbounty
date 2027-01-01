#!/usr/bin/env bash
# Injection and source maps on servers the file check does not use. Rates with the flaw scan: 1.5 + 1 + about 1 = under 5 per server.
set -uo pipefail
T=$(realpath "$1"); BIN=$(dirname "$(realpath "$0")"); S=$T/scope.txt; cd "$T/recon"; export BB_GROUPS=$PWD/groups.json SINCE; SINCE=$(cat since)
rm -f injC.log.*; p=()
for i in 0 1 2 3 4 5 6 7 8 9; do BB_RPS=1.5 "$BIN/inject.py" "$S" --tsv injC.$i.tsv --max-rank 4 --limit 500 --resume "$SINCE" > injC.log.$i 2>&1 & p+=($!); done
"$BIN/pick.py" "$S" > pick.log 2>&1
BB_RPS=1 RESUME_FILE=maps.done "$BIN/maps.py" "$S" < d2.js.txt >> maps.log 2>&1 & p+=($!)
wait "${p[@]}"; echo "early done"; tail -qn1 injC.log.? maps.log
