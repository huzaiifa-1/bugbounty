#!/usr/bin/env bash
# Recon for one target, in steps. Usage: recon.sh targets/NAME [step ...]     no step = all of them, in order. bin/hunt.py runs them one by one.
# Steps: names archive | owners live versions crawl scripts exposed special known inputs browser | confirm plan
# Only by name, never in "all": ports (open ports of our own sites), paths (word list for files and folders). bin/overnight.sh runs them where the policy allows it.
# names, archive, versions and plan send nothing to the target. All others need "Automation allowed (yes/no): yes" in TARGET.md. Alerts: findings.jsonl and the desktop.
set -uo pipefail
T=$(realpath "${1:?usage: recon.sh targets/NAME [step ...]}"); BIN=$(dirname "$(realpath "$0")"); S=$T/scope.txt; O=$T/recon; shift
ALL="names archive owners live versions crawl scripts exposed special known inputs browser confirm plan"; QUIET=" names archive versions plan "; EXTRA=" ports paths "
RUN=${*:-$ALL}; for s in $RUN; do [[ " $ALL$EXTRA" == *" $s "* ]] || { echo "unknown step: $s. Steps: $ALL"; exit 2; }; done
[ -s "$S" ] || { echo "no scope.txt"; exit 1; }
for s in $RUN; do [[ $QUIET == *" $s "* ]] && continue
  grep -qi '^- Automation allowed (yes/no): *yes' "$T/TARGET.md" || { echo "TARGET.md does not say automation is allowed; step '$s' not started"; exit 3; }
  "$BIN/status.py" gate "$T" || exit 1; break; done
mkdir -p "$O/js"; cd "$O"; export BB_RPS=${BB_RPS:-5}; RL=${BB_RPS%.*}; [ "${RL:-0}" -ge 1 ] || RL=1; LONG=${LONG:-1}; [ -s groups.json ] && export BB_GROUPS=$O/groups.json
H=(); [ -f "$T/headers.txt" ] && while IFS= read -r l; do [ -n "$l" ] && H+=(-H "$l"); done < "$T/headers.txt"
scope() { "$BIN/in-scope.py" "$S" 2>>dropped.txt | sort -u; }
step() { echo "== $(date +%T) $*"; }
need() { [ -s "$1" ] || { echo "WARNING: $1 is missing or empty: this step has nothing to test. NOT a clean result"; return 1; }; }
cut_off() { [ "$1" = 124 ] && echo "WARNING: $2 ran out of time and was cut off: the rest is NOT tested"; return 0; }

grep -v '^[#!]' "$S" | sed -n 's/^\*\.//p' > roots.txt
grep -v '^[#!]' "$S" | grep -v '^\*' | sed 's#/.*##' | grep -E '[a-z]' > fixed.txt
cat roots.txt fixed.txt | sort -u > names.txt
# Paths excluded in scope.txt: the crawler must skip them, and nuclei skips those hosts entirely.
NO=(); while IFS= read -r l; do NO+=(-cos "$(printf '%s' "$l" | sed 's/[.[\*^$+?(){}|]/\\&/g')"); done < <(grep '^!' "$S" | tr -d '! ' | grep -E '^[^/]*[a-z][^/]*/')
NO+=(-cos 'log-?out|sign-?out|unsubscribe|delete|remove|cancel|restart|switchUser')
grep '^!' "$S" | tr -d '! ' | grep -E '^[^/]*[a-z][^/]*/' | sed 's#/.*##' > pathdeny.txt
grep -v '^[#!]' "$S" | grep -E '[a-z][^/]*/|^[0-9./]+$' > byhand.txt

s_names() { # other companies' databases only
  [ -s byhand.txt ] && { echo "NOTE: these scope lines (paths or IPs) are not covered by recon.sh, do them by hand:"; cat byhand.txt; }
  : > subs.raw; : > wayback.txt; : > gau.txt
  [ -s roots.txt ] && { timeout 600 subfinder -dL roots.txt -all -silent < /dev/null > subs.raw 2> subfinder.err & }
  timeout $((900 * LONG)) waybackurls < names.txt > wayback.txt 2>/dev/null &
  timeout $((900 * LONG)) gau --threads 3 --blacklist png,jpg,gif,svg,css,woff,woff2 < names.txt > gau.txt 2>/dev/null &
  wait
  [ -s roots.txt ] && [ ! -s subs.raw ] && echo "WARNING: subfinder returned nothing (see recon/subfinder.err): names are incomplete"
  cat wayback.txt gau.txt | unfurl -u domains >> subs.raw
  [ -f "$BIN/../local/seeds/names.zst" ] && [ -s roots.txt ] && zstd -dqc "$BIN/../local/seeds/names.zst" | LC_ALL=C grep -E "(^|[.])($(sed 's/[.]/\\./g' roots.txt | paste -sd'|'))\$" > seeds.txt && { echo "$(wc -l < seeds.txt) names known from older data"; cat seeds.txt >> subs.raw; }
  cat subs.raw fixed.txt | scope > subs.txt
  step "$(wc -l < subs.txt) subdomains, $(cat wayback.txt gau.txt | wc -l) archived addresses"
}
s_archive() { # offline: what do old addresses already tell?
  cat wayback.txt gau.txt 2>/dev/null | scope > archive.txt; need archive.txt || return 0
  "$BIN/params.py" "$S" -o params.tsv < archive.txt
  grep -Ei '\.(json|xml|ya?ml|conf|ini|env|sql|bak|old|zip|tar|gz|7z|log|csv|xlsx?|docx?|pdf|txt|config|swp)([?#]|$)' archive.txt > archive.files.txt
  grep -Ei '(openapi|swagger|api-docs)[^?#]*|graphi?ql|\?wsdl|/actuator|\.well-known/' archive.txt > archive.api.txt
  # addresses that may hold somebody's login or personal link: never opened, values never shown
  grep -Ei '[?&#](token|code|key|sig|signature|session|auth|password|reset|jwt|access_token|email)=' archive.txt | sed -E 's/=[^&]*/=.../g' | sort -u > archive.private.txt
  step "$(wc -l < archive.txt) in scope: $(wc -l < archive.files.txt) files, $(wc -l < archive.api.txt) API or debug pages, $(wc -l < archive.private.txt) kinds of address that carried a secret (values removed, do not open the originals)"
}
s_owners() { # first contact: DNS and certificates only
  need subs.txt || return 0
  [ -n "${BRUTE:-}" ] && [ -s roots.txt ] && { step "guessing names by DNS, $BRUTE words (BRUTE)"; "$BIN/brute.py" "$S" --known subs.txt --words "$BRUTE" < roots.txt > brute.txt && cat brute.txt subs.txt | scope > s.tmp && mv s.tmp subs.txt; }
  step "takeover check"; "$BIN/takeover.py" "$S" < subs.txt
  step "who runs each server (names and certificates, no web request yet)"
  dnsx -l subs.txt -a -cname -resp -json -silent -duc -t 30 -rl 100 < /dev/null > dns.jsonl 2>/dev/null
  if [ -s dns.jsonl ]; then
    "$BIN/group.py" "$S" < dns.jsonl; export BB_GROUPS=$O/groups.json; : > foreign.all
    OWN=$(cat "$T/own.txt" 2>/dev/null || cat roots.txt fixed.txt | sed 's/[.]/\\./g' | paste -sd'|')
    while read -r r; do timeout $((900 * LONG)) "$BIN/foreign.py" "$O" "$r" "$OWN" dns.jsonl > foreign.log 2>&1 || echo "WARNING: ownership check failed for $r, see recon/foreign.log"; cat foreign.tsv >> foreign.all 2>/dev/null; done < roots.txt
    cut -f1 foreign.all | grep -vxFf <(cat fixed.txt "$T/keep.txt" 2>/dev/null) > foreign.txt
    grep -vxFf foreign.txt active.txt > scan.txt
    step "$(wc -l < scan.txt) names to scan. SET ASIDE, NOT tested: $(wc -l < thirdparty.tsv) hosted elsewhere (thirdparty.tsv), $(wc -l < foreign.txt) on a stranger's server (foreign.all: possible dangling address). Put a name in keep.txt if the policy covers it"
  else cp subs.txt scan.txt; echo "WARNING: no name could be resolved here; ownership is NOT checked"; fi
}
probe() { httpx -l scan.txt -silent -rl $([ -n "${BB_TOTAL:-}" ] && echo "$RL" || echo $((RL < 50 ? RL * 10 : 50))) -sc -title -td -json -duc "${H[@]}" < /dev/null > live.jsonl 2>/dev/null; }
s_live() { # one request per name
  need scan.txt || return 0; probe; [ -s live.jsonl ] || { sleep 10; probe; }
  [ -s live.jsonl ] || echo "WARNING: no live host found, twice. The steps below have nothing to test: this is NOT a clean result"
  jq -r .url live.jsonl | scope > live.txt; step "$(wc -l < live.txt) live"
  jq -r 'select((.cdn_name//.waf_name//"")!="")|[.url,(.cdn_name//.waf_name)]|@tsv' live.jsonl | sort -u > waf.tsv; [ -s waf.tsv ] && echo "NOTE: $(wc -l < waf.tsv) sites stand behind a CDN or firewall (waf.tsv): a 403 there says nothing about the application"
  return 0
}
s_versions() { # public flaw databases: they see product and version, never the target
  need live.jsonl || return 0
  step "flaws that are exploited right now"; "$BIN/cvematch.py" "$T" | head -60
  step "every known flaw of the versions seen, and versions without support"; "$BIN/oldver.py" "$T"
}
s_crawl() {
  need live.txt || return 0
  timeout $((3600 * LONG)) katana -list live.txt -fs fqdn "${NO[@]}" -d 3 -jc -fx -jsonl -or -ob -silent -duc -rl "$RL" -c 5 -p 2 "${H[@]}" < /dev/null > katana.jsonl 2>/dev/null; cut_off $? "the crawl"
  [ -s katana.jsonl ] || echo "WARNING: the crawler brought nothing: pages are NOT mapped"
  cat archive.txt katana.jsonl 2>/dev/null | "$BIN/params.py" "$S" -o params.tsv
}
s_scripts() {
  need live.txt || return 0
  { jq -r '.request.endpoint // empty' katana.jsonl 2>/dev/null; cat archive.txt 2>/dev/null; } | grep -Ei '\.js([?#]|$)' | scope | head -500 > js.txt
  "$BIN/jsgrab.py" "$T" live.txt js.txt > jsgrab.log 2>&1; tail -1 jsgrab.log
  [ -s jsall/index.tsv ] || { echo "WARNING: no script was saved: addresses and secrets in scripts are NOT tested"; return 0; }
  step "secrets in scripts (not verified against any service)"; trufflehog filesystem jsall --no-update --no-verification --json 2>/dev/null | jq -c '{detector:.DetectorName,file:.SourceMetadata.Data.Filesystem.file,line:.SourceMetadata.Data.Filesystem.line}' | sort -u > secrets.jsonl
  NU_SECS=${NU_SECS:-900} "$BIN/jssecrets.sh" jsall > jssecrets.log 2>&1; tail -3 jssecrets.log
  step "$(wc -l < secrets.jsonl) possible secrets, see VULNDB SEC-KEYS for the public-by-design ones"
  step "published source maps"; cut -f3 jsall/index.tsv | grep -E '^https?://' | sort -u | head -300 | "$BIN/maps.py" "$S"
  step "token routes that need no login"; "$BIN/authroutes.py" "$S" jsall --limit 500
  step "API addresses in scripts that answer without a login"; "$BIN/apiopen.py" "$S" jsall apiopen.jsonl | tail -25
  step "versions of script libraries"; "$BIN/oldver.py" "$T" --scripts
  step "addresses in scripts"; "$BIN/routes.py" "$T" | tee routes.log | head -1
}
s_exposed() {
  need live.txt || return 0
  step "exposed files and debug pages"; "$BIN/expo.py" "$S" < live.txt
  python3 - > ctx.json <<'P'
import collections, json, re
from urllib.parse import urlsplit
c = collections.defaultdict(collections.Counter)
for f in ("archive.txt", "params.tsv"):
    try: t = open(f, errors="replace").read(40_000_000)
    except OSError: continue
    for u in re.findall(r"https?://[^\s\"<>]+", t):
        try: s = urlsplit(u); p = s.path.split("/")
        except ValueError: continue
        if len(p) > 2 and re.fullmatch(r"[\w.-]{1,30}", p[1]): c[s.hostname or ""][p[1]] += 1
print(json.dumps({h: [k for k, _ in v.most_common(6)] for h, v in c.items()}))
P
  step "the same below application folders, CORS, host headers"; "$BIN/sweep.py" "$S" ctx.json < live.txt
  step "newer mistakes that scanners miss"; "$BIN/modern.py" "$S" < live.txt
  grep -P '^mcp\t' signals.auto.txt 2>/dev/null | cut -f2 | sort -u | "$BIN/mcp.py" "$S"
}
s_special() { # only where the fingerprint fits
  need live.txt || return 0
  step "WordPress"; "$BIN/wp.py" "$S" < live.txt
  jq -r 'select((.tech//[])|tostring|test("WordPress"))|.url' live.jsonl | timeout $((1200 * LONG)) "$BIN/wprest.py" "$S"
  jq -r 'select(((.tech//[])|tostring|test("IIS|ASP.NET")) or ((.webserver//"")|test("IIS")))|.url' live.jsonl | "$BIN/iis.py" "$S"
  step "outside scripts"; "$BIN/sri.py" "$S" < live.txt
  step "links to dead places"; "$BIN/deadlinks.py" "$S" < live.txt
  jq -r 'select(.status_code==401 or .status_code==403)|.url' live.jsonl | scope > shut.txt; [ -s shut.txt ] && { step "$(wc -l < shut.txt) closed sites: do they trust headers?"; "$BIN/iptrust.py" "$S" < shut.txt; }
  return 0
}
s_ports() { # plain connections to the usual 1,000 ports of sites that are ours; sites behind a CDN are left out
  need scan.txt || return 0; sed 's/:.*//' scan.txt | sort -u > ports.in
  timeout $((7200 * LONG)) naabu -list ports.in -top-ports 1000 -s c -rate "${PORT_RATE:-25}" -c 10 -retries 1 -exclude-cdn -json -silent -duc < /dev/null > ports.jsonl 2> ports.err; cut_off $? "the port scan"
  jq -r 'select(.port!=null)|"\(.host // .ip):\(.port)"' ports.jsonl | sort -u > ports.txt; [ -s ports.txt ] || { echo "WARNING: no open port seen at all: the port scan is NOT reliable here"; return 0; }
  grep -vE ':(80|443)$' ports.txt | scope > ports.more; step "$(wc -l < ports.txt) open ports, $(wc -l < ports.more) besides 80 and 443"
  [ -s ports.more ] || return 0
  httpx -l ports.more -silent -rl "$RL" -sc -title -td -json -duc "${H[@]}" < /dev/null > ports.live.jsonl 2>/dev/null; jq -r .url ports.live.jsonl | scope | grep -vxFf live.txt > ports.new
  [ -s ports.new ] && { step "$(wc -l < ports.new) more web sites on other ports, added to the list"; cat ports.live.jsonl >> live.jsonl; cat ports.new >> live.txt; }
  grep -vxFf <(jq -r '.input // empty' ports.live.jsonl) ports.more > ports.other; [ -s ports.other ] && { echo "NOTE: $(wc -l < ports.other) open ports that are not web sites (ports.other), look by hand:"; head -20 ports.other; }
  return 0
}
s_paths() { # names of files and folders, GET only, one site after the other; a site that answers everything is calibrated away by ffuf
  need live.txt || return 0; local W=/usr/share/seclists/Discovery/Web-Content u h n=0 left; [ -d "$W" ] || { echo "WARNING: word lists are missing (sudo apt install seclists): files and folders are NOT tested"; return 0; }
  cat "$W/quickhits.txt" "$W/common.txt" "$W/raft-small-words.txt" | sed 's#^/*##' | grep -vE '^#|^$' | grep -viE 'log-?out|sign-?out|delete|remove|destroy|drop|reset|restart|shutdown|reboot|unsubscribe|install|upgrade|purge|flush' | awk '!s[$0]++' | head -"${WORDS:-8000}" > paths.words
  mkdir -p ff; touch paths.done; grep -vFf <(sed 's#.*#//&#' pathdeny.txt) live.txt | grep -vxFf paths.done > paths.todo
  while read -r u; do h=$(tr -c 'a-zA-Z0-9.\n' '_' <<< "$u"); timeout $((5400 * LONG)) ffuf -u "${u%/}/FUZZ" -w paths.words -t 2 -rate "$RL" -ac -mc 200-299,301,302,307,401,405,500 -timeout 12 -sf -se -s -noninteractive "${H[@]}" -o "ff/$h.json" -of json < /dev/null > "ff/$h.log" 2>&1
    r=$?; cut_off $r "the word list on $u"; [ $r = 0 ] && [ -s "ff/$h.json" ] && { echo "$u" >> paths.done; n=$((n + 1)); } || echo "WARNING: $u: word list not finished, NOT tested to the end"; done < paths.todo
  jq -r '.results[]?|[.status,.length,.url,.redirectlocation]|@tsv' ff/*.json 2>/dev/null | sort -u > paths.tsv; awk -F'\t' '$1==200{print $3}' paths.tsv | scope > paths.urls
  step "$n sites finished with $(wc -l < paths.words) names each, $(wc -l < paths.tsv) addresses found (paths.tsv)"; [ -s paths.urls ] || return 0
  cat archive.txt katana.jsonl paths.urls 2>/dev/null | "$BIN/params.py" "$S" -o params.tsv
  head -"$((${HIDDEN:-30} * 2))" paths.urls | "$BIN/echoes.py" "$S" | grep -E '^(RAW|total)'
  head -"${HIDDEN:-30}" paths.urls | timeout $((3600 * LONG)) "$BIN/hidden.py" "$S" paths.hidden.tsv | tail -1; [ -s paths.hidden.tsv ] && "$BIN/inject.py" "$S" --tsv paths.hidden.tsv --max-rank 4 --limit 80 2>&1 | grep -E '^(CANDIDATE|total)'
  return 0
}
NU=(-dr -silent -nc -duc -jsonl -rl "$RL" -c 5 -bs 25 -timeout 10 -retries 1)
s_known() { # nuclei, chosen by fingerprint and only templates that look and do not touch
  need live.txt || return 0
  ND=$(for d in ~/nuclei-templates ~/.local/nuclei-templates; do [ -d "$d/http" ] && { echo "$d"; break; }; done); [ -n "$ND" ] || { echo "WARNING: nuclei templates are missing: known flaws are NOT tested"; return 0; }
  "$BIN/gentle.py" "$ND" skip.ids; grep -vFf <(sed 's#.*#//&#' pathdeny.txt) live.txt > nuclei-in.txt; need nuclei-in.txt || return 0; : > nuclei.jsonl
  step "takeovers and exposed configuration"; timeout $((3600 * LONG)) nuclei -l nuclei-in.txt -t http/takeovers -t http/exposures -etags dos,fuzz,intrusive -eid skip.ids -s medium,high,critical "${NU[@]}" "${H[@]}" < /dev/null >> nuclei.jsonl 2> nuclei.err; cut_off $? "nuclei (exposures)"
  if [ -s known.tsv ]; then step "flaws that fit the version seen: $(cut -f2 known.tsv | sort -u | wc -l) templates, each only on its own site"
    cut -f1 known.tsv | sort -u | while read -r u; do grep -qxF "$u" nuclei-in.txt || continue; awk -F'\t' -v u="$u" '$1==u{print $2}' known.tsv > known.t; timeout $((900 * LONG)) nuclei -u "$u" -t known.t "${NU[@]}" "${H[@]}" < /dev/null >> nuclei.jsonl 2>> nuclei.err; cut_off $? "nuclei on $u"; done; fi
  if [ "$(wc -l < nuclei-in.txt)" -le "${AS_MAX:-40}" ]; then step "other known flaws of the technology seen"; timeout $((7200 * LONG)) nuclei -as -l nuclei-in.txt -etags dos,fuzz,intrusive,brute-force,default-login -eid skip.ids -s high,critical "${NU[@]}" "${H[@]}" < /dev/null >> nuclei.jsonl 2>> nuclei.err; cut_off $? "nuclei (technology)"
  else echo "WARNING: over ${AS_MAX:-40} sites: the technology scan is NOT run here; start bin/deep.sh for it"; fi
  grep -iE 'could not (run|load)|no templates' nuclei.err | head -3 | sed 's/^/WARNING: /'
  "$BIN/confirm.py" "$T" import nuclei.jsonl
}
s_inputs() { # harmless true/false pairs, signed out
  need params.tsv || return 0
  step "injection pairs on the ranked parameters"; timeout $((7200 * LONG)) "$BIN/inject.py" "$S" --tsv params.tsv --max-rank 3 --limit "${INJECT:-150}" > inject.log 2>&1; cut_off $? "inject.py"; awk -F'\t' -v m="${INJECT:-150}" 'NR>1 && $3=="GET"{if($1>3)o++; else k++} END{if(k>m) print "WARNING: "k-m" ranked parameters over the limit are NOT tested (INJECT=number)"; if(o) print "NOTE: "o" parameters of rank 4 were left out: look through params.tsv"}' params.tsv; grep -E '^(CANDIDATE|total)' inject.log; echo "blocked, unstable or error, NOT clean: $(grep -cE '^(blocked|unstable|error)' inject.log)"
  step "text that comes back unescaped"; awk -F'\t' 'NR>1 && $3=="GET" && $1<=3{print $7}' params.tsv | head -200 | "$BIN/echoes.py" "$S" > echoes.log; grep -E '^(RAW|total)' echoes.log | head -40
  step "parameters that are not advertised"; cut -f5 params.tsv | tail -n +2 | grep -v '{id}' | sort -u | head -"${HIDDEN:-30}" | timeout $((3600 * LONG)) "$BIN/hidden.py" "$S" hidden.tsv > hidden.log; cut_off $? "hidden.py"; tail -1 hidden.log
  [ -s hidden.tsv ] && timeout $((3600 * LONG)) "$BIN/inject.py" "$S" --tsv hidden.tsv --max-rank 4 --limit 60 > inject.hidden.log 2>&1; grep -hE '^(CANDIDATE|total)' inject.hidden.log 2>/dev/null
  return 0
}
s_browser() { # a real browser for what only shows when scripts run; API descriptions against reality
  need live.txt || return 0
  { cat live.txt; awk -F'\t' 'NR>1 && $3=="GET" && $1<=3{print $7}' params.tsv 2>/dev/null; } | awk '!s[$0]++' > browser.txt; timeout $((3600 * LONG)) "$BIN/dom.py" "$S" --max "${PAGES:-40}" < browser.txt; cut_off $? "the browser test"
  { jq -r .u expo.jsonl 2>/dev/null; cat archive.api.txt 2>/dev/null; jq -r '.request.endpoint // empty' katana.jsonl 2>/dev/null; } | grep -Ei '(openapi|swagger|api-docs)[^?#]*(\.json|\.ya?ml|api-docs)([?#]|$)' | scope | head -10 > specs.txt
  while read -r u; do step "API description $u"; "$BIN/spec.py" "$S" "$u" < /dev/null; done < specs.txt; [ -s specs.txt ] || echo "no API description seen"
  return 0
}
s_confirm() { "$BIN/confirm.py" "$T"; }
s_plan() { "$BIN/plan.py" "$T" next 0; "$BIN/feature.py" "$T"; }

for s in $RUN; do step "STEP $s"; "s_$s"; done
[ "$RUN" = "$ALL" ] && step "done. Start with bin/verdict.py, then PLAN.md, then TECH.md, then params.tsv from the top"; exit 0
