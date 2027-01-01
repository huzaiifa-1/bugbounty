#!/usr/bin/env bash
# The overnight scan: everything that needs no login and no human, alone, without a single question. Tasks for the user are kept in LATER.md.
#   bin/overnight.sh NAME [NAME ...]          up to 8 hours      bin/overnight.sh 5 NAME   up to 5 hours      bin/overnight.sh 07:30 NAME   until then
#   bin/overnight.sh                          the target worked on last
#   bin/overnight.sh show NAME                what would run, sends nothing
#   bin/overnight.sh status | stop            what is it doing | end everything now (finished steps are kept)
# Long steps: DNS guessing, port scan, word lists, nuclei, injection pairs, browser tests; then Claude judges the results and works the open checks.
# The program's rules decide: no clear permission = nothing is sent. Never: login, forms, uploads, passwords, mails, payments, load, reports.
set -u; cd "$(dirname "$(realpath "$0")")/.." || exit 1; export PATH="$PATH:$HOME/.local/bin"
S=${BB_NIGHT_DIR:-targets/.overnight}; mkdir -p "$S"; ID=$(cat "$S/id" 2>/dev/null); PID=$(cat "$S/pid" 2>/dev/null)
running() { [ -n "$PID" ] && [ -n "$ID" ] && grep -qz "^BB_NIGHT_ID=$ID\$" "/proc/$PID/environ" 2>/dev/null; }
case "${1:-}" in
  stop) if running; then kill -TERM "$PID"; sleep 4; python3 bin/night.py kill "$ID"; echo "Stopped. Finished steps are kept; the next start within 20 hours goes on."; else echo "Nothing is running."; fi; rm -f "$S/pid"; exit 0;;
  status) running && echo "Running." || echo "Not running."; tail -n "${2:-15}" "$S/log" 2>/dev/null; while read -r n; do d=targets/$n; [ -d "$n" ] && d=$n; [ -f "$d/MORNING.md" ] && echo "Report: $d/MORNING.md   For you: $d/LATER.md"; done < <(cat "$S/names" 2>/dev/null); exit 0;;
  show) shift; [ $# -gt 0 ] || { echo "show NAME"; exit 1; }; python3 bin/night.py show "$@"; exit;;
  -*|help) sed -n 2,9p "$0"; exit 1;;
esac
running && { echo "Already running: bin/overnight.sh status"; exit 1; }
U=$(($(date +%s) + 8 * 3600))
if [[ ${1:-} =~ ^[0-9]{1,2}(\.[0-9]+)?$ ]]; then U=$(awk -v n="$(date +%s)" -v h="$1" 'BEGIN{printf "%d", n + h * 3600}'); shift
elif [[ ${1:-} =~ ^[0-2]?[0-9]:[0-5][0-9]$ ]]; then U=$(date -d "$1" +%s) || exit 1; [ "$U" -gt "$(date +%s)" ] || U=$(date -d "tomorrow $1" +%s); shift; fi
[ $# -gt 0 ] || { l=$(ls -t targets/*/hunt.json 2>/dev/null | head -1; [ -e "$(ls targets/*/hunt.json 2>/dev/null | head -1)" ] || ls -t targets/*/findings.jsonl targets/*/TARGET.md 2>/dev/null | head -1); [ -n "$l" ] || { echo "Which target? bin/overnight.sh NAME. Known:"; ls targets; exit 1; }; set -- "$(basename "$(dirname "$l")")"; echo "No name given: the last one, $1"; }
for t in subfinder waybackurls gau unfurl dnsx httpx katana nuclei trufflehog jq ffuf naabu curl; do command -v $t > /dev/null || { echo "MISSING program: $t (setup/install.sh). Not started: an empty result would look clean"; exit 1; }; done
echo "Plan until $(date -d "@$U" '+%d %b %H:%M'):"; python3 bin/night.py show "$@" || { echo "Not started."; exit 1; }
[ "$(df --output=avail -BG . | tail -1 | tr -dc 0-9)" -ge 8 ] || { echo "Less than 8 GB free on the disk. Not started."; exit 1; }
if [ -z "${NIGHT_CLAUDE:-}" ]; then env $(env | grep -oE '^CLAUDE[A-Z_]*' | sed 's/^/-u /') timeout 90 claude -p "Reply with the single word READY" --strict-mcp-config < /dev/null 2>&1 | grep -q READY && echo "  OK     Claude answers without you" || echo "  NOTE   Claude does not answer alone (sign in with: claude). The scans run, the review will be missing"; fi
[ -n "${NIGHT_CLAUDE:-}" ] || timeout 100 bin/cvematch.py update > "$S/refresh.log" 2>&1 || echo "  NOTE   the list of exploited flaws could not be refreshed, the saved one is used"
ID=$(date +%s)-$$; echo "$ID" > "$S/id"; printf '%s\n' "$@" > "$S/names"; [ -f "$S/log" ] && mv "$S/log" "$S/log.old"
K=(); systemd-inhibit --what=sleep:idle true > /dev/null 2>&1 && K=(systemd-inhibit --what=sleep:idle --why="overnight scan")
BB_NIGHT_ID=$ID setsid nohup "${K[@]}" python3 bin/night.py work "$U" "$ID" "$@" > "$S/log" 2>&1 < /dev/null & 
sleep 2; PID=$(pgrep -f "bin/night.py work $U $ID" | tail -1); echo "$PID" > "$S/pid"
if running; then echo "Started. You can close this window, but leave the computer on. In the morning: bin/overnight.sh status"; else echo "Did not start:"; cat "$S/log"; exit 1; fi
