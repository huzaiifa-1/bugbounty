# Shared by deep.sh and deep2.sh (sourced inside recon/): waits out our own outages, stops for faults at the target.
net() { curl -s -m 8 -o /dev/null https://example.com || curl -s -m 8 -o /dev/null https://www.wikipedia.org; }
online() { net && return; say "our own connection is down, waiting"; until net; do sleep 15; done; say "connection is back"; }
# Pauses of this computer and our own outages are noted in OUTAGE, so the running stage is repeated. Only a real fault at the target writes STOP.
( last=$(date +%s); n=0; while sleep 20; do now=$(date +%s); { [ $((now-last)) -gt 90 ] || ! net; } && date > OUTAGE; last=$(date +%s); n=$((n+1)); [ $((n%30)) = 0 ] || continue
  net && { "$BIN/guard.py" "$S" live.jsonl check > guard.out 2>&1; g=$?; [ $g = 9 ] && net && [ -z "$(find OUTAGE -mmin -5 2>/dev/null)" ] && cat guard.out > STOP; last=$(date +%s); }
  [ "$(df --output=avail -BG . | tail -1 | tr -dc 0-9)" -lt 6 ] && echo "disk nearly full" > STOP
  [ -f STOP ] && { pkill -s "$SID" 'nuclei|katana|python3|timeout'; exit; }; done ) & W=$!; trap 'kill $W 2>/dev/null' EXIT
stage() { local t="$1" i; shift; for i in $(seq 15); do halt; online; rm -f OUTAGE; say "$t (try $i)"; "$@"; halt; [ -f OUTAGE ] || return 0; say "interrupted by our own connection: $t"; done; say "INCOMPLETE after 15 tries: $t"; }
