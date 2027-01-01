#!/usr/bin/env bash
# Checks our tools against the practice app. v/ pages must be found with exactly the right class, s/ pages must not.
cd "$(dirname "$0")"; W=$(mktemp -d); python3 app.py >/dev/null 2>&1 & P=$!; trap 'kill $P; rm -rf "$W"' EXIT; sleep 1.5
export BB_RPS=400; mkdir -p "$W/js"; echo 127.0.0.1 > "$W/scope.txt"
t() { r=$(PYTHONHASHSEED=$5 ../bin/inject.py "$W/scope.txt" -u "http://127.0.0.1:5099/$1" $4 2>&1 | grep ' requests ' | head -1); s=${r%% *}; c=$(sed 's/.*requests *//' <<< "$r" | tr ' ' +)
  if [ "$s" = "$2" ] && { [ "$2" != CANDIDATE ] || [ "$c" = "$3" ]; }; then echo "ok $1"; else echo "WRONG $1: wanted $2 $3, got $r"; fi; }
for seed in 1 2 3; do
  while read -r u s c o; do t "$u" "$s" "$c" "${o:-}" $seed >> "$W/out.$BASHPID" & done <<'L'
v/sqlnum?x=2 CANDIDATE sql
v/sqlstr?x=apple CANDIDATE sql
v/sqllike?x=apple CANDIDATE sql
v/sqlorder?x=name CANDIDATE sql
v/sqlerr?x=pear CANDIDATE sql
v/pdo?x=name CANDIDATE sql
v/ssti?x=bob CANDIDATE ssti+reflect
v/sstiblind?x=bob CANDIDATE ssti
v/lfi?x=help.txt CANDIDATE lfi
v/nosql?x=apple CANDIDATE nosql
v/orm?name=grape CANDIDATE orm
v/crlf?x=a CANDIDATE crlf
v/reflect?x=bob CANDIDATE reflect
s/sql?x=apple clean -
s/int?x=2 clean -
s/loose?x=2 clean -
s/reflect?x=bob clean -
s/quote500?x=bob clean -
s/search?x=bob clean -
s/slow?x=bob clean - --time
s/waf?x=bob blocked -
L
  wait $(jobs -p | grep -v "^$P$")
done
for u in s/random s/flaky; do for i in $(seq 12); do { ../bin/inject.py "$W/scope.txt" -u "http://127.0.0.1:5099/$u?x=bob" | grep -q '^CANDIDATE' && echo "WRONG $u: false alarm" || echo "ok $u"; } > "$W/out.r$i${u#s/}" & done; done
printf 'a\tjs\thttp://127.0.0.1:5099/app.js\n' > "$W/js/index.tsv"; echo 'f("/api/usertoken");f("/api/session");f("/api/token/csrf");f("/api/token/logout");f("https://evil.example/api/token")' > "$W/js/a.js"
r=$(../bin/authroutes.py "$W/scope.txt" "$W/js"); [ "$(grep -c ALERT <<< "$r")" = 1 ] && grep -q 'ALERT.*usertoken' <<< "$r" && grep -q '^3 token' <<< "$r" && ! grep -q 'eyJ' <<< "$r" && echo "ok authroutes" >> "$W/out.r" || { echo "WRONG authroutes: $r" >> "$W/out.r"; }
H=http://127.0.0.1:5099; printf "$H/%s\n" h/reflect h/change h/none h/echo h/waf s/flaky s/random | ../bin/hidden.py "$W/scope.txt" "$W/h.tsv" > "$W/h.log"
want() { if grep -qE "$1" "$2"; then echo "ok $3"; else echo "WRONG $3: $(cat "$2" | tr '\n' '|')"; fi >> "$W/out.r"; }
want '^ok +.*h/reflect theme$' "$W/h.log" hidden-reflect; want '^ok +.*h/change verbose$' "$W/h.log" hidden-change; want '^ok +.*h/none $' "$W/h.log" hidden-none; want '^ok +.*h/echo $' "$W/h.log" hidden-echo; want '^blocked +.*h/waf' "$W/h.log" hidden-blocked
[ "$(grep -c GET "$W/h.tsv")" = 2 ] && echo "ok hidden-only-two" >> "$W/out.r" || echo "WRONG hidden list: $(cat "$W/h.tsv")" >> "$W/out.r"
printf "$H/%s\n" m/a.js m/b.js | ../bin/maps.py "$W/scope.txt" > "$W/m.log"; want "MAP .*m/a.js.map.*secret in code" "$W/m.log" maps-found; want "'maps': 1" "$W/m.log" maps-only-one; grep -q Zk39 "$W/m.log" "$W/findings.jsonl" && echo "WRONG maps saved the secret" >> "$W/out.r"
mkdir "$W/sw"; cp "$W/scope.txt" "$W/sw/"; echo '{"127.0.0.1":["app"]}' > "$W/sw/c.json"; echo $H | ../bin/sweep.py "$W/sw/scope.txt" "$W/sw/c.json" > "$W/sw.log"
want 'CLI-CORS' "$W/sw.log" sweep-cors; want 'INJ-HOST' "$W/sw.log" sweep-host; want 'EXPOSED-FILE .*/app/.env' "$W/sw.log" sweep-below; [ "$(grep -c EXPOSED "$W/sw.log")" = 1 ] && echo "ok sweep-only-one" >> "$W/out.r" || echo "WRONG sweep: $(cat "$W/sw.log")" >> "$W/out.r"
mkdir -p "$W/ro/private"; cp "$W/scope.txt" "$W/ro/"; echo 'Cookie: sid=a' > "$W/ro/a.txt"; echo 'Cookie: sid=b' > "$W/ro/b.txt"
python3 -c 'import json,sys; print(json.dumps({"log":{"entries":[{"request":{"method":m,"url":"http://127.0.0.1:5099/"+u,"headers":[{"name":"Cookie","value":"sid=a"}]}} for m,u in [("GET","rv/doc"),("GET","rs/doc"),("GET","rs/me"),("GET","rs/pub"),("GET","rv/open"),("GET","rs/logout"),("POST","rv/doc")]]}}))' > "$W/ro/a.har"
../bin/roles.py "$W/ro/scope.txt" "$W/ro/a.har" --owner "$W/ro/a.txt" --as "$W/ro/b.txt" --marker zqmark-a > "$W/ro.log"
want 'CANDIDATE marker for b.*rv/doc' "$W/ro.log" roles-idor; want 'PUBLIC-MARKER.*rv/open' "$W/ro.log" roles-open; [ "$(grep -cE '^(CAND|PUBLIC)' "$W/ro.log")" = 2 ] && echo "ok roles-only-two" >> "$W/out.r" || echo "WRONG roles: $(cat "$W/ro.log")" >> "$W/out.r"
want "risky name, not sent': 1" "$W/ro.log" roles-no-logout; want 'POST .*rv/doc' "$W/ro/writes.txt" roles-writes; grep -rq zqmark "$W/ro/roles.tsv" "$W/ro/findings.jsonl" && echo "WRONG roles stored data" >> "$W/out.r"
../bin/roles.py "$W/ro/scope.txt" "$W/ro/a.har" --owner "$W/ro/a.txt" --as "$W/ro/b.txt" > "$W/ro2.log"; want 'CANDIDATE same answer for b.*rv/doc' "$W/ro2.log" roles-nomarker; grep -q 'CANDIDATE.*rs/' "$W/ro2.log" && echo "WRONG roles-nomarker false alarm: $(tr '\n' '|' < "$W/ro2.log")" >> "$W/out.r" || echo "ok roles-own-page" >> "$W/out.r"
for k in mv ms; do mkdir "$W/$k"; cp "$W/scope.txt" "$W/$k/"; echo "$H/$k" | ../bin/modern.py "$W/$k/scope.txt" > "$W/$k.log"; touch "$W/$k/findings.jsonl"; done
for i in UP-CTYPE FW-NGINX CACHE-VERCEL OAUTH-DCR; do want "$i" "$W/mv/findings.jsonl" "modern-$i"; done; [ -s "$W/ms/findings.jsonl" ] && echo "WRONG modern false alarm: $(cat "$W/ms/findings.jsonl")" >> "$W/out.r" || echo "ok modern-safe" >> "$W/out.r"
want '^mcp' "$W/mv/recon/signals.auto.txt" modern-mcp
mkdir -p "$W/pl/recon/jsall"; cp "$W/scope.txt" "$W/pl/"; echo '{"url":"http://127.0.0.1:5099/","tech":["Nginx","Django"]}' > "$W/pl/recon/live.jsonl"; echo 'x="https://abcd.supabase.co"; // Kubernetes Jenkins mentioned; f("/api/v2/admin/users")' > "$W/pl/recon/jsall/a.js"
../bin/plan.py "$W/pl" --accounts 0 > "$W/pl.log"; want '^seen: django nginx supabase$' "$W/pl.log" plan-signals; ../bin/plan.py "$W/pl" mark FW-NGINX x "tested, 404" > /dev/null; want '\[x\] \*\*FW-NGINX' "$W/pl/PLAN.md" plan-mark; ../bin/plan.py "$W/pl" mark FW-NGINX x "" > /dev/null 2>&1 && echo "WRONG plan accepts a mark without a note" >> "$W/out.r"
../bin/routes.py "$W/pl" > "$W/rt.log"; want '/api/v2/admin/users' "$W/rt.log" routes-first; echo 'f("/api/v2/refund/new")' >> "$W/pl/recon/jsall/a.js"; ../bin/routes.py "$W/pl" > "$W/rt.log"; want '1 new since' "$W/rt.log" routes-new
mkdir "$W/js2"; printf 'a\tjs\thttp://127.0.0.1:5099/app.js\n' > "$W/js2/index.tsv"; echo 'f("/api/stats");f("/api/hidden");f("/api/deleteAll");f("/api/people");f("https://evil.example/api/x")' > "$W/js2/a.js"
../bin/apiopen.py "$W/scope.txt" "$W/js2" "$W/ao.jsonl" > "$W/ao.log"; want 'PERSONAL-LIKE .*/api/people.*email' "$W/ao.log" apiopen-personal; want '^3 addresses' "$W/ao.log" apiopen-skips; grep -q 'Zed@' "$W/ao.log" "$W/ao.jsonl" && echo "WRONG apiopen stored a value" >> "$W/out.r"
wait $(jobs -p | grep -v "^$P$")
mkdir -p "$W/ma/private"; cp "$W/scope.txt" "$W/ma/"; cp match.har "$W/ma/private/a.har"; echo "AUTH-CHANGEEMAIL # test" > "$W/ma/exclude.txt"; ../bin/match.py "$W/ma" > "$W/ma.log" 2>&1; M="$W/ma/MATCH.md"
blk() { awk -v k="$1" '/^## /{p=index($0,k)>0} p' "$M" | grep -q "\*\*$2\*\*"; }; mok() { blk "$1" "$2" && echo "ok match-$2" || echo "WRONG match: $1 should get $2"; }; mno() { blk "$1" "$2" && echo "WRONG match: $1 must not get $2" || echo "ok match-not-$2"; }
{ mok 'GET 127.0.0.1:5099/api/v1/orgs/{id}/invoices/{id}' AC-IDOR; mok 'GET 127.0.0.1:5099/api/v1/orgs/{id}/invoices/{id}' API-EXCESS; mok 'GET 127.0.0.1:5099/api/v1/orgs' AC-TENANT; mok 'GET 127.0.0.1:5099/api/v1/orgs' AUTH-JWT; mno 'GET 127.0.0.1:5099/api/v1/orgs' CLI-CSRF
mok 'GET 127.0.0.1:5099/api/v1/orgs/{id}/invoices/{id}' AC-SIBLING; mno '/plain' AC-SIBLING; mok 'PATCH 127.0.0.1:5099/api/v1/orgs' AC-MASS; mok 'PATCH 127.0.0.1:5099/api/v1/orgs' LOGIC-PRICE; mok 'PATCH 127.0.0.1:5099/api/v1/orgs' BL-NEGATIVE; mok 'PATCH 127.0.0.1:5099/api/v1/orgs' CLI-XSS-STORED; mok 'PATCH 127.0.0.1:5099/api/v1/orgs' CLI-CSRF
mok '/api/me' AUTH-EMAILDOMAIN; mno '/api/me' AUTH-CHANGEEMAIL; mno '/api/me' CLI-CSRF; mok '/api/coupon/apply' LOGIC-COUPON; mok 'GetOrder' API-GQL-AUTH; mok 'GetOrder' AC-IDOR; mno 'GetOrder' CLI-CSRF; mno 'GetOrder' API-MASSFIELDS; mok 'SetName' CLI-XSS-STORED
mok '/files' UP-TYPE; mok '/cors' CLI-CORS; mno '/plain' AC-IDOR; grep -q '^## .*/plain$' "$M" && echo "ok match-lists-all" || echo "WRONG match: plain page missing"; grep -q 'evil\|app\.js' "$M" && echo "WRONG match: out of scope kept" || echo "ok match-scope"
grep -rq SEKRET "$M" "$W/ma.log" && echo "WRONG match stored a value: $(grep -rho '.\{30\}SEKRET[0-9]*' "$M" "$W/ma.log" | head -3)" || echo "ok match-no-values"; grep -q '^12 \|^11 requests' "$W/ma.log" && echo "ok match-count" || echo "WRONG match: $(head -3 "$W/ma.log")"; } >> "$W/out.r"
mkdir -p "$W/cv/recon" "$W/vd"; printf '%s\n' '{"input":"a","webserver":"Apache/2.4.49 (Unix)","tech":["Next.js:14.2.24"]}' '{"input":"b","webserver":"Apache/2.4.49 (Ubuntu)","tech":["Next.js:14.2.25"]}' '{"input":"c","webserver":"Apache/2.4","tech":["Apache Tomcat","PHP:5"]}' > "$W/cv/recon/live.jsonl"; ../bin/cvematch.py "$W/cv" > "$W/cv.log"
want '^IN-RANGE.a.Next.js.14.2.24.CVE-2025-29927' "$W/cv/recon/cve.tsv" cve-hit; want '^IN-RANGE.a.Apache.2.4.49.CVE-2021-41773' "$W/cv/recon/cve.tsv" cve-banner; want '^LIKELY-PATCHED-BY-DISTRO.b.Apache.*41773' "$W/cv/recon/cve.tsv" cve-distro; want '^VERSION-TOO-SHORT.c.Apache.*41773' "$W/cv/recon/cve.tsv" cve-short; want 'note: tomcat on 1 host.*version hidden' "$W/cv.log" cve-hidden
grep -qE '.b.Next.js' "$W/cv/recon/cve.tsv" && echo "WRONG cve: fixed Next.js flagged" >> "$W/out.r" || echo "ok cve-fixed" >> "$W/out.r"
V="../bin/verdict.py $W/vd"; no() { if "$@" > /dev/null 2>&1; then echo "WRONG verdict allowed: ${*:3}"; else echo "ok verdict-refuses-$4"; fi >> "$W/out.r"; }
$V add INJ-SQL P1 http://x/a "error with one quote" > /dev/null; no $V sent 1 x; no $V proven 1 --times 1 --control "two quotes give no error" --impact "reads the whole database"; no $V proven 1 --times 2 --control short --impact short; no $V false 1 ""
$V proven 1 --times 2 --control "two quotes give no error" --impact "reads the whole database" > /dev/null; $V sent 1 "mailed" > "$W/vd.log"; want '#1 -> sent' "$W/vd.log" verdict-flow
echo '{"id":"EXPOSED-FILE","rx":"app/\\.env$","why":"lab noise"}' > "$W/les"; mkdir "$W/le"; cp "$W/scope.txt" "$W/le/"; (cd "$W/le" && echo "$H/app" | BB_LESSONS="$W/les" "$OLDPWD/../bin/expo.py" scope.txt) > "$W/le.log"; want 'known noise' "$W/le/findings.jsonl" lesson-kept; grep -q ALERT "$W/le.log" && echo "WRONG lesson still alarms" >> "$W/out.r" || echo "ok lesson-quiet" >> "$W/out.r"
mkdir "$W/ex"; cp "$W/scope.txt" "$W/ex/"; (cd "$W/ex" && echo "$H/ex" | "$OLDPWD/../bin/expo.py" scope.txt) > "$W/ex.log"; for i in backup.zip backup.tar.gz dump.sql .svn/wc.db _ignition/health-check rails/info/routes; do want "ex/$i\"" "$W/ex/findings.jsonl" "expo-$i"; done; grep -q 'ex/backup.sql' "$W/ex/findings.jsonl" && echo "WRONG expo false alarm" >> "$W/out.r" || echo "ok expo-decoy" >> "$W/out.r"
../bin/inject.py "$W/scope.txt" -u "$H/v/wafreflect?x=bob" > "$W/wf.log"; want '^CANDIDATE, then blocked.* sql.*reflect$' "$W/wf.log" inject-goes-on-after-block
../bin/inject.py "$W/scope.txt" -u "$H/s/broken?x=bob" > "$W/wf.log"; want '^error .*answers 500: NOT clean' "$W/wf.log" inject-error-page
../bin/inject.py "$W/scope.txt" -u "$H/s/wafscript?x=bob" > "$W/wf.log"; want '^blocked .*reflect.*clean: .*orm' "$W/wf.log" inject-sees-blocked-script
# names guessed by DNS, dead links, IIS short names, older names
python3 dnslab.py & DP=$!; sleep .7; mkdir "$W/br"; printf '*.lab.test\n*.wild.test\n!vpn.lab.test\n' > "$W/br/scope.txt"; echo api.lab.test > "$W/br/known"; printf 'www\napi\nvpn\nnothere\n' > "$W/br/words"
printf 'lab.test\nwild.test\n' | ../bin/brute.py "$W/br/scope.txt" --known "$W/br/known" --list "$W/br/words" --resolver 127.0.0.1:5053 > "$W/br/out" 2> "$W/br.log"; kill $DP
[ "$(tr '\n' ' ' < "$W/br/out")" = "api-dev.lab.test vpn.wild.test www.lab.test " ] && echo "ok brute-names" >> "$W/out.r" || echo "WRONG brute: $(tr '\n' ' ' < "$W/br/out") $(cat "$W/br.log")" >> "$W/out.r"; want '3 new names, 1 parents answer everything' "$W/br.log" brute-trap
mkdir "$W/dl"; cp "$W/scope.txt" "$W/dl/"; printf '%s\n' "$H/links/" "$H/bl/" | python3 -c 'import sys; sys.path.insert(0, "../bin"); import deadlinks as d, takeover as k
k.registrable = lambda h: h; k.unregistered = lambda h: h if h.startswith("gone") else None
d.outside = lambda u: (404, "NoSuchBucket") if "s3" in u else (404, "") if "zq-none" in u else (200, "")
d.main()' "$W/dl/scope.txt" > "$W/dl.log"; want '2 pages .1 blocked.*3 outside hosts, 3 GitHub names, 1 buckets .0 unclear., 4 dead' "$W/dl.log" deadlinks; want '"P3".*FRAME to gone-frame' "$W/dl/findings.jsonl" deadlinks-frame
mkdir "$W/ii"; cp "$W/scope.txt" "$W/ii/"; printf '%s\n' "$H/iisv" "$H/iiss" "$H/bl" | ../bin/iis.py "$W/ii/scope.txt" > "$W/ii.log"; want '3 IIS sites: 1 leak short names, 1 do not, 1 blocked' "$W/ii.log" iis-short
mkdir -p "$W/cl/bin"; cp ../bin/collect-local.sh "$W/cl/bin/"; printf 'https://dev.one.example/a?b=c\nDEV.two.example.\ndev.three.example:443\n*.x.one.example\nmain.js\nnot a host\n1.2.3.4\nrare.one.example\n' > "$W/cl/in.txt"; "$W/cl/bin/collect-local.sh" "$W/cl/in.txt" > "$W/cl.log"; want '^5 host names kept, 1 words' "$W/cl.log" collect-local; [ "$(cat "$W/cl/local/wordlists/dns-own.txt")" = dev ] && echo "ok collect-words" >> "$W/out.r" || echo "WRONG collect-words" >> "$W/out.r"
# blocked is not clean, waiting when asked, runs in the plan, MCP, WordPress rights, ownership, gate
mkdir "$W/au"; cp "$W/scope.txt" "$W/au/"; (cd "$W/au"; export EXPO_ONLY='.env backup.zip'; printf '%s\n' "$H/bl" "$H/ex" | "$OLDPWD/../bin/expo.py" scope.txt) > "$W/au.log"; want '1 checked, 1 BLOCKED' "$W/au.log" expo-blocked; want '/bl$' "$W/au/expo.blocked.txt" expo-blocked-list
echo "$H/bl" | ../bin/modern.py "$W/au/scope.txt" > "$W/au.log"; want 'blocked, NOT clean' "$W/au.log" modern-blocked; echo "$H/bl/" | ../bin/sri.py "$W/au/scope.txt" > "$W/au.log"; want '1 blocked' "$W/au.log" sri-blocked
python3 - "$W/au/scope.txt" > "$W/au.log" <<'P'
import sys, time; sys.path.insert(0, "../bin"); import bb
t = bb.Target(sys.argv[1]); a = t.get("http://127.0.0.1:5099/slow429"); s = time.time(); b = t.get("http://127.0.0.1:5099/slow429"); print(a[0], b[0], "waited" if 1.5 < time.time() - s < 4 else "did not wait", t.stat["slowed"])
P
want '^429 200 waited 1$' "$W/au.log" backoff
../bin/plan.py "$W/au" --accounts 0 > "$W/au.log"; want '\[~\] \*\*EXPOSED-GIT.*1 BLOCKED' "$W/au/PLAN.md" plan-auto; ../bin/plan.py "$W/au" mark EXPOSED-GIT x "read by hand" > /dev/null; want '\[x\] \*\*EXPOSED-GIT' "$W/au/PLAN.md" plan-auto-judged
mkdir "$W/mc"; cp "$W/scope.txt" "$W/mc/"; printf '%s\n' "$H/mcpv" "$H/mcps" | ../bin/mcp.py "$W/mc/scope.txt" > "$W/mc.log"; want 'mcpv: OPEN: 1 entries; PASSES ON' "$W/mc.log" mcp-open; want 'mcps: login needed .401.; callback list is fixed' "$W/mc.log" mcp-closed; [ "$(grep -c . "$W/mc/findings.jsonl")" = 2 ] && echo "ok mcp-only-two" >> "$W/out.r" || echo "WRONG mcp: $(cat "$W/mc/findings.jsonl")" >> "$W/out.r"
echo "$H/wpv" | ../bin/wprest.py "$W/mc/scope.txt" > "$W/wp.log"; want 'OPEN-WRITE GET,POST .*/shop/v1/open' "$W/wp.log" wprest-open; want '2 from plugins, 2 asked, 1 open for writing, 0 without' "$W/wp.log" wprest-count
mkdir -p "$W/gr/recon"; printf '%s\n' '*.corp.example' 'named.corp.example' > "$W/gr/scope.txt"; cat > "$W/gr/recon/dns.jsonl" <<'P'
{"host":"a.corp.example","a":["203.0.113.1"]}
{"host":"b.corp.example","a":["203.0.113.1"]}
{"host":"saas.corp.example","a":["203.0.113.2"],"cname":["x.vendor.example"]}
{"host":"named.corp.example","a":["203.0.113.3"],"cname":["x.vendor.example"]}
{"host":"lost.corp.example","a":["203.0.113.4"]}
P
(cd "$W/gr/recon"; "$OLDPWD/../bin/group.py" ../scope.txt < dns.jsonl) > "$W/gr.log"; want '^saas' "$W/gr/recon/thirdparty.tsv" group-aside; want '^named' "$W/gr/recon/active.txt" group-named-kept; python3 -c 'import json,sys; g=json.load(open(sys.argv[1])); print("same" if g["a.corp.example"]==g["b.corp.example"]!=g["lost.corp.example"] else "no")' "$W/gr/recon/groups.json" > "$W/gr.log"; want '^same$' "$W/gr.log" group-server
printf '%s\n' '{"n":"a.corp.example","ip":"203.0.113.1","names":["*.corp.example"]}' '{"n":"b.corp.example","ip":"203.0.113.1","names":["x.cloudfront.net"]}' '{"n":"lost.corp.example","ip":"203.0.113.4","names":["shop.stranger.example"]}' '{"n":"saas.corp.example","ip":"1","err":"x"}' '{"n":"named.corp.example","ip":"1","err":"x"}' > "$W/gr/recon/certs.jsonl"
../bin/foreign.py "$W/gr/recon" corp.example 'corp\.example' dns.jsonl > "$W/gr.log"; want '^FOREIGN lost' "$W/gr.log" foreign-found; [ "$(cut -f1 "$W/gr/recon/foreign.tsv")" = lost.corp.example ] && echo "ok foreign-only-one" >> "$W/out.r" || echo "WRONG foreign: $(cat "$W/gr/recon/foreign.tsv")" >> "$W/out.r"
../bin/status.py gate "$W/gr" > "$W/gr.log" && echo "WRONG gate let an empty target pass" >> "$W/out.r" || echo "ok gate-stops" >> "$W/out.r"
{ sed 's/^- Automation allowed (yes\/no):.*/- Automation allowed (yes\/no): yes/; s/^- Rate limit:.*/- Rate limit: 5/; s/^- Excluded bug classes:.*/- Excluded bug classes: none/' ../TARGET_TEMPLATE.md; } > "$W/gr/TARGET.md"; head -c 900 ../README.md > "$W/gr/policy.txt"; echo '# nothing excluded' > "$W/gr/exclude.txt"; ../bin/status.py gate "$W/gr" > "$W/gr.log"; want '^ready' "$W/gr.log" gate-ready
if apk/test.py > "$W/apk.log"; then echo "ok apk-patterns" >> "$W/out.apk"; else echo "WRONG $(tr '\n' '|' < "$W/apk.log")" >> "$W/out.apk"; fi
# browser flaws, races, API descriptions, ended access, refusals that carry data, and older tools that had no test
only() { [ "$1" = "$2" ] && echo "ok $3" >> "$W/out.r" || echo "WRONG $3: wanted $1, got $2" >> "$W/out.r"; }
for d in dm rc sp af ic; do mkdir -p "$W/$d/private"; cp "$W/scope.txt" "$W/$d/"; done
{ for k in "dv?q=a&next=/&token=b" "ds?q=a&next=/&token=b"; do { mkdir -p "$W/dm${k%%\?*}"; cp "$W/scope.txt" "$W/dm${k%%\?*}/"; printf '%s\n' "$H/$k" "$H/bl/" | timeout 110 ../bin/dom.py "$W/dm${k%%\?*}/scope.txt" > "$W/${k%%\?*}.log" 2>&1; } & done; wait $(jobs -p | grep -v "^$P$"); }
for x in 'CANDIDATE .*/dv q: our script' 'CANDIDATE .*/dv #: our script' 'REDIRECT .*/dv next' 'CANDIDATE .*/dv next: a javascript' 'POLLUTION .*/dv query' 'MESSAGE .*/dv' 'LEAK .*/dv token: .*stats-zq' 'BLOCKED .*/bl/' 'writes stopped in the browser: [1-9]'; do want "$x" "$W/dv.log" "dom-$(tr -cd 'a-zA-Z#' <<< "${x:0:26}")"; done
only 0 "$(grep -cE '^(CAND|SINK|REDI|POLL|MESS|LEAK|Trace)' "$W/ds.log")" dom-safe-page-quiet; want 'reached the page escaped' "$W/ds.log" dom-safe-was-tested
for k in v s; do printf 'POST %s/race/%s\nX-A: 1\n\nx=1\n' "$H" $k > "$W/rc/$k.txt"; ../bin/race.py "$W/rc/scope.txt" "$W/rc/$k.txt" --own > "$W/rc$k.log" 2>&1; done
[ "$(curl -s "$H/race/v")" -gt 1 ] && echo "ok race-counts-twice" >> "$W/out.r" || echo "WRONG race: $(cat "$W/rcv.log")" >> "$W/out.r"; only 1 "$(curl -s "$H/race/s")" race-safe-counts-once; want '9 x status 409' "$W/rcs.log" race-safe-answers
../bin/race.py "$W/rc/scope.txt" "$W/rc/v.txt" > /dev/null 2>&1 && echo "WRONG race ran without --own" >> "$W/out.r" || echo "ok race-needs-own" >> "$W/out.r"; ../bin/race.py "$W/rc/scope.txt" "$W/rc/v.txt" --own -n 50 > /dev/null 2>&1 && echo "WRONG race ran 50" >> "$W/out.r" || echo "ok race-limit" >> "$W/out.r"
python3 h2lab.py "$W/rc" > "$W/h2.log" 2>&1 & HP=$!; sleep 1.2; printf 'POST https://127.0.0.1:5443/x\n\nx=1\n' > "$W/rc/h2.txt"; ../bin/race.py "$W/rc/scope.txt" "$W/rc/h2.txt" --own > "$W/rch.log" 2>&1; kill $HP; want '10 x status 200.*together 10' "$W/rch.log" race-http2-one-packet
../bin/spec.py "$W/sp/scope.txt" "$H/sp/openapi.json" > "$W/sp.log" 2>&1; want '^OPEN .*/sp/people PERSONAL' "$W/sp.log" spec-open; want '^LOOKUP .*/sp/item/2147483646' "$W/sp.log" spec-lookup; only 1 "$(grep -c '^OPEN' "$W/sp.log")" spec-only-one; want 'POST .*/signup .*NO login' "$W/sp/writes-spec.txt" spec-writes; want '1 reads with an action-like' "$W/sp.log" spec-no-action
grep -rq 'Zed@' "$W/sp" "$W/sp.log" && echo "WRONG spec stored a value" >> "$W/out.r" || echo "ok spec-no-values" >> "$W/out.r"
python3 -c 'import json; print(json.dumps({"log":{"entries":[{"request":{"method":"GET","url":"http://127.0.0.1:5099/af/"+u,"headers":[]}} for u in ("open","shut","back")]}}))' > "$W/af/b.har"; echo 'Cookie: sid=b' > "$W/af/private/b.txt"; AF="../bin/after.py $W/af/scope.txt"
$AF save "$W/af/b.har" --as "$W/af/private/b.txt" > "$W/af.log" 2>&1; want "'saved': 3" "$W/af.log" after-save; curl -s "$H/af/end" > /dev/null; $AF check "$W/af/b.har" --as "$W/af/private/b.txt" > "$W/af.log" 2>&1; want '^STILL OPEN .*/af/open' "$W/af.log" after-open; only 1 "$(grep -c '^STILL' "$W/af.log")" after-only-one
curl -s "$H/af/end" > /dev/null; $AF check "$W/af/b.har" --as "$W/af/private/b.txt" > "$W/af.log" 2>&1; want '^BACK .*/af/back' "$W/af.log" after-came-back; grep -q zqmark "$W/af/private/after.json" && echo "WRONG after stored data" >> "$W/out.r" || echo "ok after-no-data" >> "$W/out.r"
python3 -c 'import json; print(json.dumps({"log":{"entries":[{"request":{"method":"GET","url":"http://127.0.0.1:5099/rv/err","headers":[]}}]}}))' > "$W/ro/e.har"; ../bin/roles.py "$W/ro/scope.txt" "$W/ro/e.har" --owner "$W/ro/a.txt" --as "$W/ro/b.txt" --marker zqmark-a > "$W/ro3.log"; want 'CANDIDATE marker for b.*422.*rv/err' "$W/ro3.log" roles-data-in-refusal
../bin/addr.py 127.0.0.1 | python3 -c 'import ipaddress as I, sys, re
ok = 0
for l in sys.stdin:
    if (m := re.search(r"\[([0-9a-f:.]+)\]", l)) and "loopback" not in l and "any" not in l:
        b = I.IPv6Address(m[1]).packed; assert b"\x7f\0\0\1" in b, l; ok += 1
print("ipv6 forms", ok)' > "$W/ad.log" 2>&1; want 'ipv6 forms 7' "$W/ad.log" addr-forms
printf '%s\n' '*.corp.example' 'solo.example' 'solo2.example/app' '203.0.113.0/24' '!blog.corp.example' '!dev*.corp.example' > "$W/ic/scope.txt"
printf '%s\n' a.corp.example corp.example blog.corp.example dev1.corp.example x.dev2.corp.example solo.example www.solo.example evilsolo.example solo.example.evil.example https://solo2.example/app/x https://solo2.example/app/../admin https://solo2.example/app/%2e%2e/admin https://solo2.example/application 203.0.113.9 203.0.114.9 https://a.corp.example@evil.example/ 'https://evil.example/?a.corp.example' https://A.CORP.example:8443/x 'https://evil.example#.corp.example' | ../bin/in-scope.py "$W/ic/scope.txt" 2> /dev/null > "$W/ic.out"
only "a.corp.example solo.example https://solo2.example/app/x 203.0.113.9 https://A.CORP.example:8443/x " "$(tr '\n' ' ' < "$W/ic.out")" scope-check
printf '%s\n' "$H/ip/v" "$H/ip/s" | ../bin/iptrust.py "$W/ic/../ro/scope.txt" > "$W/ip.log"; want '/ip/v' "$W/ip.log" iptrust-found; want "'changed': 1, 'still blocked': 1|'still blocked': 1, 'changed': 1" "$W/ip.log" iptrust-only-one
printf '%s\n' "$H/echo/v" "$H/echo/s" | ../bin/echoes.py "$W/scope.txt" > "$W/ec.log"; want '^RAW 200 .*/echo/v q' "$W/ec.log" echoes-raw; only 1 "$(grep -c '^RAW ' "$W/ec.log")" echoes-only-one
echo "$H/wpv" | ../bin/wp.py "$W/mc/scope.txt" > "$W/wq.log"; want '1 sites, 1 run WordPress' "$W/wq.log" wp-seen; want 'WP-DEBUGLOG' "$W/wq.log" wp-log
printf '%s\n' "$H/x?next=/a&id=12&utm_source=z" "$H/x?next=/b&id=13" "$H/i.png?id=1" "https://evil.example/?url=http://x" | ../bin/params.py "$W/scope.txt" -o "$W/pa.tsv" > "$W/pa.log"; want 'redirect' "$W/pa.tsv" params-redirect; want 'object-id' "$W/pa.tsv" params-id; cut -f4,5 "$W/pa.tsv" | grep -qE 'utm_|evil|png'  && echo "WRONG params kept noise: $(cat "$W/pa.tsv")" >> "$W/out.r" || echo "ok params-noise" >> "$W/out.r"
grep -h WRONG "$W"/out.*; echo "$(cat "$W"/out.* | grep -c '^ok') ok, $(cat "$W"/out.* | grep -c WRONG) wrong"; ! grep -q WRONG "$W"/out.*
