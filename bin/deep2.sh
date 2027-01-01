#!/usr/bin/env bash
# Third pass after deep.sh: source maps, hidden parameters, every remaining GET parameter. Usage: setsid -w bin/deep2.sh targets/NAME
# GET only, limits per server, same guard and STOP file as deep.sh.
set -uo pipefail
T=$(realpath "${1:?}"); BIN=$(dirname "$(realpath "$0")"); S=$T/scope.txt; O=$T/recon; export BB_RPS=${BB_RPS:-3} BB_GROUPS=$O/groups.json; N=5
SID=$(ps -o sid= $$ | tr -d ' '); [ "$SID" = $$ ] || { echo "start with setsid -w"; exit 1; }
cd "$O"; say() { echo "== $(date '+%d %b %T') $*"; }; halt() { [ -f STOP ] && { say "STOPPED: $(cat STOP)"; exit 9; }; return 0; }
each() { local p=(); for i in $(seq 0 $((N-1))); do "$@" "$i" & p+=($!); done; wait "${p[@]}"; }
halt
. "$BIN/safe.sh"
maps() { "$BIN/pick.py" "$S"; RESUME_FILE=maps.done timeout 5400 "$BIN/maps.py" "$S" < d2.js.txt >> maps.log 2>&1; tail -1 maps.log; }
hid() { RESUME_FILE=hidden.done timeout 14400 "$BIN/hidden.py" "$S" hidden.tsv d2.names.txt < d2.pages.txt >> hidden.log 2>&1; tail -1 hidden.log; }
one() { timeout 14400 "$BIN/inject.py" "$S" --tsv d2.inj.$1.tsv --max-rank 4 --limit 400 --resume "$(cat since)" > inject2.$1.log 2>&1; }
inj() { "$BIN/pick.py" "$S" shards; each one; tail -qn1 inject2.?.log; }
stage "source maps" maps; stage "hidden parameters" hid; stage "injection probes on the remaining parameters" inj; say done
