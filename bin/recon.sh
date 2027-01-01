#!/usr/bin/env bash
# Full recon for one target. Usage: recon.sh targets/NAME
# Runs only if TARGET.md says "Automation allowed (yes/no): yes". Alerts go to findings.jsonl and the desktop.
set -uo pipefail
T=$(realpath "${1:?usage: recon.sh targets/NAME}"); BIN=$(dirname "$(realpath "$0")"); S=$T/scope.txt; O=$T/recon
grep -qi '^- Automation allowed (yes/no): *yes' "$T/TARGET.md" || { echo "TARGET.md does not say automation is allowed; stopping"; exit 1; }
[ -s "$S" ] || { echo "no scope.txt"; exit 1; }
mkdir -p "$O/js"; cd "$O"; export BB_RPS=${BB_RPS:-5}
H=(); [ -f "$T/headers.txt" ] && while IFS= read -r l; do [ -n "$l" ] && H+=(-H "$l"); done < "$T/headers.txt"
scope() { "$BIN/in-scope.py" "$S" 2>>dropped.txt | sort -u; }
step() { echo "== $(date +%T) $*"; }

grep -v '^[#!]' "$S" | sed -n 's/^\*\.//p' > roots.txt
grep -v '^[#!]' "$S" | grep -v '^\*' | sed 's#/.*##' | grep -E '[a-z]' > fixed.txt
cat roots.txt fixed.txt | sort -u > names.txt
# Paths excluded in scope.txt: the crawler must skip them, and nuclei skips those hosts entirely.
NO=(); while IFS= read -r l; do NO+=(-cos "$(printf '%s' "$l" | sed 's/[.[\*^$+?(){}|]/\\&/g')"); done < <(grep '^!' "$S" | tr -d '! ' | grep -E '^[^/]*[a-z][^/]*/')
grep '^!' "$S" | tr -d '! ' | grep -E '^[^/]*[a-z][^/]*/' | sed 's#/.*##' > pathdeny.txt
grep -v '^[#!]' "$S" | grep -E '[a-z][^/]*/|^[0-9./]+$' > byhand.txt
[ -s byhand.txt ] && { echo "NOTE: these scope lines (paths or IPs) are not covered by recon.sh, do them by hand:"; cat byhand.txt; }

step "subdomains and archived URLs (passive)"
: > subs.raw
if [ -s roots.txt ]; then
  timeout 600 subfinder -dL roots.txt -all -silent < /dev/null > subs.raw 2> subfinder.err
fi
timeout 900 waybackurls < names.txt > wayback.txt 2>/dev/null &
timeout 900 gau --threads 3 --blacklist png,jpg,gif,svg,css,woff,woff2 < names.txt > gau.txt 2>/dev/null &
wait
cat wayback.txt gau.txt | unfurl -u domains >> subs.raw
cat subs.raw fixed.txt | scope > subs.txt
step "$(wc -l < subs.txt) subdomains, $(cat wayback.txt gau.txt | wc -l) archived URLs"

step "takeover check"; "$BIN/takeover.py" "$S" < subs.txt
step "live hosts"
probe() { httpx -l subs.txt -silent -rl 50 -sc -title -td -json -duc "${H[@]}" < /dev/null > live.jsonl 2>/dev/null; }
probe; [ -s subs.txt ] && [ ! -s live.jsonl ] && { sleep 10; probe; }
[ -s subs.txt ] && [ ! -s live.jsonl ] && echo "WARNING: no live host found, twice. The steps below have nothing to test: this is NOT a clean result"
jq -r .url live.jsonl | scope > live.txt; step "$(wc -l < live.txt) live"
step "versions against exploited flaws"; "$BIN/cvematch.py" "$T" | head -60
step "WordPress"; "$BIN/wp.py" "$S" < live.txt
step "outside scripts"; "$BIN/sri.py" "$S" < live.txt
step "crawl"
[ -s live.txt ] && timeout 3600 katana -list live.txt -fs fqdn "${NO[@]}" -d 3 -jc -fx -jsonl -or -ob -silent -duc -rl "$BB_RPS" -c 5 -p 2 "${H[@]}" < /dev/null > katana.jsonl 2>/dev/null
touch katana.jsonl
cat wayback.txt gau.txt katana.jsonl | "$BIN/params.py" "$S" -o params.tsv
step "JavaScript secrets (not verified against any service)"
{ jq -r '.request.endpoint // empty' katana.jsonl; cat wayback.txt gau.txt; } | grep -Ei '\.js([?#]|$)' | scope | head -500 > js.txt
[ -s js.txt ] && httpx -l js.txt -silent -mc 200 -sr -srd js -rl "$BB_RPS" -duc "${H[@]}" < /dev/null > /dev/null 2>&1
trufflehog filesystem js --no-update --no-verification --json 2>/dev/null | jq -c '{detector:.DetectorName,file:.SourceMetadata.Data.Filesystem.file,line:.SourceMetadata.Data.Filesystem.line}' | sort -u > secrets.jsonl
step "$(wc -l < secrets.jsonl) possible secrets, see VULNDB SEC-KEYS for the public-by-design ones"
step "all JavaScript, secrets in it, and token routes that need no login"
"$BIN/jsgrab.py" "$T" live.txt js.txt > jsgrab.log 2>&1; tail -1 jsgrab.log
[ -s jsall/index.tsv ] && { NU_SECS=${NU_SECS:-900} "$BIN/jssecrets.sh" jsall > jssecrets.log 2>&1; tail -3 jssecrets.log; "$BIN/authroutes.py" "$S" jsall --limit 500; }
step "newer mistakes that scanners miss"; "$BIN/modern.py" "$S" < live.txt
step "known takeovers and exposures (nuclei)"
grep -vFf <(sed 's#.*#//&#' pathdeny.txt) live.txt > nuclei-in.txt
[ -s nuclei-in.txt ] && nuclei -dr -l nuclei-in.txt -t http/takeovers -t http/exposures/configs -t http/exposures/backups -etags dos,fuzz,intrusive -s medium,high,critical -rl "$BB_RPS" -silent -nc -duc "${H[@]}" < /dev/null > nuclei.txt 2>/dev/null
[ -s nuclei.txt ] && { cat nuclei.txt; notify-send -u critical "nuclei: $(wc -l < nuclei.txt) hits" "$(head -3 nuclei.txt)" 2>/dev/null; }
step "addresses in scripts"; "$BIN/routes.py" "$T" | tee routes.log | head -1
step "test plan"; "$BIN/plan.py" "$T" next 0
step "done. Start with: findings.jsonl, then PLAN.md, then params.tsv from the top"
