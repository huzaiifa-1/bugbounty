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
only() { [ "$1" = "$2" ] && echo "ok $3" >> "$W/out.r" || echo "WRONG $3: wanted $1, got $2" >> "$W/out.r"; }
workflow() {
mkdir -p "$W/wg"; { sed 's/^- Automation allowed (yes\/no):.*/- Automation allowed (yes\/no): yes/; s/^- Rate limit:.*/- Rate limit: 5/; s/^- Excluded bug classes:.*/- Excluded bug classes: none/' ../TARGET_TEMPLATE.md; } > "$W/wg/TARGET.md"; head -c 900 ../README.md > "$W/wg/policy.txt"; echo '# nothing excluded' > "$W/wg/exclude.txt"
# the workflow: outdated versions, second look, feature scripts, the runner
mkdir -p "$W/nvd" "$W/ov/recon/jsall"; cp "$W/scope.txt" "$W/ov/"; python3 - "$W/nvd" <<'P'
import json, sys
def c(i, m, vec="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", op=None, kev=""):
    n = [{"operator": "OR", "negate": False, "cpeMatch": [{"vulnerable": True, "criteria": f"cpe:2.3:a:f5:nginx:{m.pop('v', '*')}:{m.pop('u', '*')}:*:*:*:*:*:*", **m}]}]
    if op: n.append({"operator": "OR", "negate": False, "cpeMatch": [{"vulnerable": False, "criteria": "cpe:2.3:o:x:y:-:*:*:*:*:*:*:*"}]})
    return {"cve": {"id": i, "vulnStatus": "Analyzed", "configurations": [{"nodes": n, **({"operator": op} if op else {})}], "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 9.1, "vectorString": vec}}]}, "cisaExploitAdd": kev, "descriptions": [{"lang": "en", "value": "text " + i}]}}
R = lambda a, b: {"versionStartIncluding": a, "versionEndExcluding": b}
json.dump({"vulnerabilities": [c("CVE-1-1", R("1.0", "1.20.1"), kev="2026-01-01"), c("CVE-1-2", R("1.0", "1.18.0")), c("CVE-1-3", {}), c("CVE-1-4", R("1.0", "1.20"), "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), c("CVE-1-5", R("1.0", "1.20"), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"),
    c("CVE-1-6", R("1.0", "1.20"), op="AND"), c("CVE-1-7", {"v": "1.18.0", "u": "rc1"}), c("CVE-1-8", {"v": "1.18.0"}), c("CVE-1-9", R("1.18.5", "1.20"))]}, open(sys.argv[1] + "/f5_nginx.json", "w")); json.dump({"vulnerabilities": []}, open(sys.argv[1] + "/nginx_nginx.json", "w"))
json.dump([{"cycle": "1.18", "eol": "2021-04-20", "latest": "1.18.0"}, {"cycle": "1.31", "eol": False, "latest": "1.31.11"}], open(sys.argv[1] + "/eol-nginx.json", "w"))
json.dump({"jquery": {"vulnerabilities": [{"below": "3.5.0", "severity": "medium", "identifiers": {"CVE": ["CVE-2-1"], "summary": "x"}}], "extractors": {"filecontent": ["/\\*!? jQuery v(§§version§§)"]}}}, open(sys.argv[1] + "/retire.json", "w"))
P
printf '%s\n' '{"url":"http://127.0.0.1:5099/","webserver":"nginx/1.18.0","tech":["Nginx:1.18.0","PHP","Microsoft ASP.NET:4.0.30319"]}' '{"url":"http://127.0.0.1:5099/b","webserver":"nginx/1.18.0 (Ubuntu)"}' '{"url":"http://127.0.0.1:5099/c","webserver":"nginx/1.31.11"}' > "$W/ov/recon/live.jsonl"
echo '/*! jQuery v3.4.1 | (c)' > "$W/ov/recon/jsall/a.js"; echo '/*! jQuery v3.7.1 | (c)' > "$W/ov/recon/jsall/b.js"; printf 'a\tjs\thttp://127.0.0.1:5099/a.js\nb\tjs\thttp://127.0.0.1:5099/b.js\n' > "$W/ov/recon/jsall/index.tsv"
BB_NVD="$W/nvd" ../bin/oldver.py "$W/ov" > "$W/ov.log" 2>&1; BB_NVD="$W/nvd" ../bin/oldver.py "$W/ov" --scripts > "$W/ol.log" 2>&1; VT="$W/ov/recon/oldver.tsv"
only "CVE-1-1 CVE-1-6 CVE-1-8" "$(grep -v DISTRO "$VT" | grep -o 'CVE-1-.' | sort -u | tr '\n' ' ' | sed 's/ $//')" oldver-only-what-fits; want '^EXPLOITED.*nginx.1.18.0.CVE-1-1' "$VT" oldver-exploited-first; want 'SPECIAL-SETUP.*CVE-1-6' "$VT" oldver-setup; want 'MAYBE-FIXED-BY-DISTRO.*CVE-1-1' "$VT" oldver-distro
only 0 "$(grep -c '1\.31\.11' "$VT")" oldver-new-version-quiet; want 'no support since 2021' "$W/ov.log" oldver-support; want 'version hidden, NOT checked: PHP' "$W/ov.log" oldver-hidden; grep -q 'Traceback\|4\.0\.30319' "$W/ov.log" && echo "WRONG oldver: $(tail -3 "$W/ov.log")" >> "$W/out.r" || echo "ok oldver-dotnet-number" >> "$W/out.r"
only 1 "$(grep -c '^LIBRARY.*jquery.3.4.1.CVE-2-1' "$W/ov/recon/oldlib.tsv")" oldlib-old; only 0 "$(grep -c '3\.7\.1' "$W/ov/recon/oldlib.tsv")" oldlib-new-quiet
mkdir -p "$W/cf/recon"; cp "$W/scope.txt" "$W/cf/"; python3 - "$H" > "$W/cf/findings.jsonl" <<'P'
import json, sys; H = sys.argv[1]
for i, a, tool, url in (("EXPOSED-FILE", "/ex/dump.sql", "expo.py", 0), ("EXPOSED-FILE", "/ca/dump.sql", "expo.py", 0), ("EXPOSED-FILE", "/nothing.sql", "expo.py", 0), ("EXPOSED-FILE", "/bl/a.sql", "expo.py", 0), ("CLI-XSS", "/v/reflect", "inject.py", "?x=bob"), ("CLI-XSS", "/s/reflect", "inject.py", "?x=bob"), ("CLI-CORS", "/cors", "sweep.py", 0)):
    print(json.dumps({"id": i, "sev": "P3", "asset": f"{H[7:]}{a} [x]" if url else H + a, "evidence": "e", "todo": "t", "status": "candidate", "tool": tool, **({"url": H + a + url} if url else {})}))
P
BB_QUIET=1 ../bin/confirm.py "$W/cf" > "$W/cf.log" 2>&1; for x in 'HOLDS .*/ex/dump' 'SAME-AS-MADE-UP .*/ca/' 'GONE .*/nothing' 'BLOCKED .*/bl/' 'AGAIN .*/v/reflect' 'NOT-AGAIN .*/s/reflect' 'BY-HAND .*CORS'; do want "^$x" "$W/cf.log" "confirm-${x%% *}"; done; ../bin/verdict.py "$W/cf" > "$W/cf2.log"; want 'SAME-AS-MADE-UP EXPOSED-FILE' "$W/cf2.log" verdict-shows-second-look
printf 'id: a\nhttp:\n  - method: GET\n    x: "compare_versions(version)"\n' > "$W/ver.yaml"; printf '%s\n' '{"template-id":"CVE-2026-1","template-path":"'"$W"'/ver.yaml","info":{"severity":"critical","name":"n"},"matched-at":"'"$H"'/"}' '{"template-id":"x-panel","info":{"severity":"high","name":"n"},"matched-at":"'"$H"'/p"}' '{"template-id":"y","info":{"severity":"high"},"matched-at":"https://evil.example/"}' > "$W/nu.jsonl"
mkdir "$W/nu"; cp "$W/scope.txt" "$W/nu/"; BB_QUIET=1 ../bin/confirm.py "$W/nu" import "$W/nu.jsonl" > "$W/nu.log"; only 1 "$(grep -c . "$W/nu/findings.jsonl")" import-one-real-candidate; want "version only, no finding': 1" "$W/nu.log" import-version-only; want "out of scope, dropped': 1" "$W/nu.log" import-scope
mkdir -p "$W/fe/private/roles"; cp "$W/scope.txt" "$W/fe/"; echo 'Cookie: sid=a' > "$W/fe/private/roles/a.txt"; echo 'Cookie: sid=b' > "$W/fe/private/roles/b.txt"
python3 - "$H" > "$W/fe/private/a.har" <<'P'
import json, sys; H = sys.argv[1]; E = []
def r(m, u, body=None, t="application/json"): E.append({"request": {"method": m, "url": H + u, "headers": [{"name": "Cookie", "value": "sid=a"}], **({"postData": {"mimeType": t, "text": body}} if body else {})}})
for k in ("fv", "fs"):
    for x in ("doc/1001", "bill/1001", "list/1001", "me/1"): r("GET", f"/{k}/{x}?token=SEKRET")
    r("GET", f"/{k}/name"); r("PATCH", f"/{k}/name", '{"name": "second", "etag": "right", "note": "\\": true"}')
r("POST", "/fv/graphql", '{"operationName":"DeleteTeam","query":"mutation DeleteTeam{x}","variables":{}}'); r("POST", "/fv/upload", "--x\r\nfilename=", "multipart/form-data; boundary=x"); r("DELETE", "/fv/doc/1001"); print(json.dumps({"log": {"entries": E}}))
P
../bin/feature.py "$W/fe" > "$W/fe.log" 2>&1; for d in "$W/fe/private/features"/*/; do python3 "$d/test.py"; python3 "$d/test.py" --run; done > "$W/fe2.log" 2>&1
want '^CANDIDATE .*/fv/bill/1001: account b' "$W/fe2.log" ftest-other-account; want '^CANDIDATE .*/fv/doc/1001/comments: open for b' "$W/fe2.log" ftest-neighbour; only 0 "$(grep -c '^CANDIDATE.*/fs/' "$W/fe2.log")" ftest-safe-quiet; want '^same for all .*/fv/list' "$W/fe2.log" ftest-same-for-all; only 2 "$(grep -c '^CANDIDATE' "$W/fe2.log")" ftest-only-two
only 3 "$(grep -c 'cases: by hand' "$W/fe2.log")" ftest-by-hand; grep -q 'SEKRET\|Traceback\|WARNING' "$W/fe2.log" && echo "WRONG ftest: $(grep -m2 'SEKRET\|Traceback\|WARNING' "$W/fe2.log")" >> "$W/out.r" || echo "ok ftest-no-values" >> "$W/out.r"
for k in fv fs; do S=$(grep -l "/$k/name" "$W/fe/private/features"/*/test.py | head -1); N=$(python3 "$S" | sed -n "s/^  write \([0-9]*\): PATCH .*\/$k\/name.*/\1/p"); python3 "$S" --write "$N" wrong-etag > "$W/w1$k.log" 2>&1; python3 "$S" --write "$N" without-etag > "$W/w2$k.log" 2>&1; done
want '409' "$W/w1fv.log" ftest-wrong-refused; want 'CHANGED' "$W/w2fv.log" ftest-left-out-accepted; want '409' "$W/w2fs.log" ftest-left-out-refused; want 'did not change' "$W/w2fs.log" ftest-no-effect-said
echo 'Cookie: sid=old' > "$W/fe/private/roles/b.txt"; python3 "$(grep -l /fv/bill "$W/fe/private/features"/*/test.py | head -1)" --run > "$W/fe3.log" 2>&1; want 'WARNING: account b was not seen signed in' "$W/fe3.log" ftest-expired-login
echo '# mine' >> "$S"; ../bin/feature.py "$W/fe" > "$W/fe.log" 2>&1; want 'test.py was edited' "$W/fe.log" feature-keeps-edits; grep -q '^# mine' "$S" && echo "ok feature-kept" >> "$W/out.r" || echo "WRONG feature overwrote a script" >> "$W/out.r"
# the runner itself, with stand-ins for the outside programs
mkdir -p "$W/stub"; for x in subfinder gau dnsx trufflehog; do printf '#!/bin/sh\nexit 0\n' > "$W/stub/$x"; done; printf '#!/bin/sh\necho %s/v/orm?name=grape\necho %s/ex/dump.sql\necho "%s/x?token=SEKRET"\n' "$H" "$H" "$H" > "$W/stub/waybackurls"
printf '#!/bin/sh\necho "{\\"url\\":\\"%s/\\",\\"status_code\\":200,\\"tech\\":[\\"Nginx:1.18.0\\"]}"\n' "$H" > "$W/stub/httpx"; printf '#!/bin/sh\necho "{\\"request\\":{\\"method\\":\\"GET\\",\\"endpoint\\":\\"%s/v/reflect?name=bob\\"}}"\n' "$H" > "$W/stub/katana"
printf '#!/bin/sh\ncase "$*" in *exposures*) echo "{\\"template-id\\":\\"lab-sql\\",\\"info\\":{\\"severity\\":\\"high\\",\\"name\\":\\"n\\"},\\"matched-at\\":\\"%s/ca/dump.sql\\"}";; esac\n' "$H" > "$W/stub/nuclei"; chmod +x "$W/stub"/*
HU="../bin/hunt.py $W/hu/"; export BB_NVD="$W/nvd" BB_QUIET=1 NU_SECS=5 HIDDEN=2 PAGES=2
PATH="$W/stub:$PATH" $HU new > "$W/hu.log" 2>&1; want '^made ' "$W/hu.log" hunt-new; PATH="$W/stub:$PATH" $HU go > "$W/hu.log" 2>&1; want 'scope.txt has no rule' "$W/hu.log" hunt-needs-scope; cp "$W/scope.txt" "$W/hu/"
PATH="$W/stub:$PATH" $HU go names > "$W/hu.log" 2>&1; PATH="$W/stub:$PATH" $HU step live > "$W/hu1.log" 2>&1; want 'not allowed by the policy' "$W/hu1.log" hunt-no-permission-no-contact; [ -e "$W/hu/recon/live.jsonl" ] && echo "WRONG hunt touched the target" >> "$W/out.r" || echo "ok hunt-nothing-sent" >> "$W/out.r"
sed 's/^- Automation allowed (yes\/no):.*/- Automation allowed (yes\/no): yes/' ../TARGET_TEMPLATE.md > "$W/hu/TARGET.md"; PATH="$W/stub:$PATH" $HU step live > "$W/hu1.log" 2>&1; want 'NOT ready' "$W/hu1.log" hunt-gate
cp "$W/wg/TARGET.md" "$W/wg/policy.txt" "$W/wg/exclude.txt" "$W/hu/"; echo "$H" > "$W/hu/recon/subs.txt"; printf '%s\n' "$H/v/orm?name=grape" "$H/ex/dump.sql" "$H/x?token=SEKRET" > "$W/hu/recon/wayback.txt"; echo 127.0.0.1:5099 > "$W/hu/recon/scan.txt"
python3 - "$W/hu/hunt.json" <<'P'
import json, sys; json.dump({k: {"state": "done"} for k in ("names", "owners")}, open(sys.argv[1], "w"))
P
PATH="$W/stub:$PATH" timeout 200 $HU go > "$W/hu.log" 2>&1; want 'x. 15 plan' "$W/hu.log" hunt-runs-to-the-plan; want '^SAME-AS-MADE-UP.*ca/dump' "$W/hu/recon/confirm.tsv" hunt-false-hit-seen; want 'HOLDS.*ex/dump.sql|AGAIN.*(orm|reflect)' "$W/hu/recon/confirm.tsv" hunt-real-hit-kept; want 'candidates wait' "$W/hu.log" hunt-waits-for-judgement
grep -rq SEKRET "$W/hu/recon/archive.private.txt" "$W/hu.log" && echo "WRONG hunt shows an archived token" >> "$W/out.r" || echo "ok hunt-hides-tokens" >> "$W/out.r"; want 'EXPLOITED.*Nginx' "$W/hu/TECH.md" hunt-tech-page; echo x > "$W/hu/recon/STOP"; PATH="$W/stub:$PATH" $HU step crawl > "$W/hu1.log" 2>&1; want 'STOP is set' "$W/hu1.log" hunt-stop
$HU done judge "I looked at everything" > "$W/hu1.log" 2>&1; want 'ticked off by its files' "$W/hu1.log" hunt-no-false-tick; unset BB_NVD BB_QUIET
python3 - > "$W/odd.log" 2>&1 <<'P'
import sys; sys.path.insert(0, "../bin"); import hunt
good = ["iis: 0 IIS sites: 0 leak short names, 0 do not, 0 blocked or silent (NOT clean)", "deadlinks: 1 pages (0 blocked or silent, NOT clean), 0 outside hosts", "1 checked, 0 BLOCKED and 0 without an answer (both NOT clean), 0 hits", "total: {} | over the limit, NOT tested: 0", "blocked, unstable or error, NOT clean: 0", "ok      exclude.txt lists"]
bad = ["deadlinks: 9 pages (2 blocked or silent, NOT clean)", "1 checked, 2 BLOCKED and 0 without an answer (both NOT clean)", "1 checked, 0 BLOCKED and 2 without an answer (both NOT clean)", "over the limit, NOT tested: 10", "blocked, unstable or error, NOT clean: 2", "WARNING: x", "version hidden, NOT checked: PHP (3)", "total: {'blocked, NOT clean': 2}", "BLOCKED   http://x"]
print("misjudged:", [l for l in good if hunt.is_odd(l)] + [l for l in bad if not hunt.is_odd(l)])
P
want '^misjudged: \[\]$' "$W/odd.log" hunt-warnings
python3 -c 'import sys; sys.path.insert(0, "../bin"); from ftest import made_up as m; b = "2147483646"
print(m("http://127.0.0.1:5099/a/name") is None and m("https://12.x.example/a") is None and m("https://12.x.example/o/7/i/88?page=1") == f"https://12.x.example/o/7/i/{b}?page=1" and m("https://x.example/i?id=5&page=2") == f"https://x.example/i?id={b}&page=2" and m("https://x.example/i/3f2b8c1e-1111-4a2b-8c3d-0123456789ab/pdf").endswith("/ffffffff-ffff-ffff-ffff-ffffffffffff/pdf"))' > "$W/mu.log" 2>&1; want '^True$' "$W/mu.log" ftest-made-up-id
mkdir -p "$W/hk/recon"; echo old > "$W/hk/recon/live.txt"; cp "$W/hu/scope.txt" "$W/hk/"; PATH="$W/stub:$PATH" ../bin/hunt.py "$W/hk/" step names > /dev/null 2>&1; want '^old$' "$W/hk/recon/before-hunt/live.txt" hunt-keeps-older-results
}
overnight() { # the unattended run: rules read carefully, no question, nothing sent without permission, tasks kept for the user
local N="$W/nn" P="$W/nstub" X; mkdir -p "$P"; while [ ! -e "$W/nvd/retire.json" ]; do sleep .2; done
for x in subfinder gau dnsx trufflehog; do printf '#!/bin/sh\nexit 0\n' > "$P/$x"; done
printf '#!/bin/sh\necho %s/v/orm?name=grape\necho %s/ex/dump.sql\n' "$H" "$H" > "$P/waybackurls"; printf '#!/bin/sh\necho "{\\"url\\":\\"%s/\\",\\"status_code\\":200,\\"tech\\":[\\"Nginx:1.18.0\\"]}"\n' "$H" > "$P/httpx"
printf '#!/bin/sh\necho "{\\"request\\":{\\"method\\":\\"GET\\",\\"endpoint\\":\\"%s/v/reflect?name=bob\\"}}"\n' "$H" > "$P/katana"; printf '#!/bin/sh\n[ -z "$SLOW" ] || sleep 90\n' > "$P/nuclei"
printf '#!/bin/sh\necho ran >> "%s/naabu.ran"; echo "{\\"host\\":\\"127.0.0.1\\",\\"port\\":80}"\n' "$W" > "$P/naabu"
printf '#!/bin/sh\necho "$*" >> "%s/ffuf.ran"\nwhile [ $# -gt 0 ]; do [ "$1" = -o ] && o=$2; shift; done\necho "{\\"results\\":[{\\"status\\":200,\\"length\\":5,\\"url\\":\\"%s/ex/dump.sql\\",\\"redirectlocation\\":\\"\\"}]}" > "$o"\n' "$W" "$H" > "$P/ffuf"
cat > "$P/claude-night" <<P
#!/bin/sh
printf '%s\n' "\$@" > "$W/night.args"; env | grep -c ^CLAUDE > "$W/night.env"; find . -type f > "$W/night.desk"
{ for u in "$H/ex/dump.sql" https://evil.example/ "$H/user/delete?id=1" "$H/a?action=delete" "$H/a?token=abc"; do echo "## \$u"; bin/alone.py get "\$u"; done; bin/alone.py later "make two accounts" "a phone number is needed"; bin/alone.py later "make two accounts" "a phone number is needed"; bin/alone.py origin "$H/cors" evil.example; bin/alone.py forwarded "$H/echo/s"; bin/alone.py mark X y z; bin/alone.py plan 2; } > "$W/night.nt" 2>&1
echo "## Report of the night: one lead looked at, the rest is noted for the morning."
P
chmod +x "$P"/*; night_target() { mkdir -p "$1/recon" "$1/private"; cp "$W/wg/policy.txt" "$W/wg/exclude.txt" "$W/scope.txt" "$1/"; echo SEKRET > "$1/private/a.har"; sed "s#^- Rate limit:.*#- Rate limit: 10 requests/second per host#; $2" "$W/wg/TARGET.md" > "$1/TARGET.md"; echo "$H" > "$1/recon/subs.txt"; echo 127.0.0.1:5099 > "$1/recon/scan.txt"; }
while [ ! -s "$W/wg/exclude.txt" ]; do sleep .2; done; night_target "$N" 's/^| Scanners and name guessing.*/| Scanners and name guessing (nuclei, ffuf, ports) | yes | policy 3 |/'; night_target "$W/nq" 's/^- Automation allowed.*/- Automation allowed (yes\/no): not stated/'; night_target "$W/ns" 's/^x$//'
# the step "owners" needs real DNS, so a finished night is set up as resumed after it
echo "{\"start\": $(date +%s), \"done\": [\"names\", \"owners\"], \"finished\": false}" > "$W/st.json"; for d in "$N" "$W/ns"; do mkdir -p "$d/night"; cp "$W/st.json" "$d/night/state.json"; done
run() { local i=$1; shift; PATH="$P:$PATH" BB_NVD="$W/nvd" BB_NET="$H/" NIGHT_CLAUDE="$P/claude-night" NIGHT_ROUNDS=1 WORDS=50 CLAUDE_X=1 BB_NIGHT_ID=$i "$@"; }
run lab-q$$ timeout 100 ../bin/night.py work $(($(date +%s) + 2000)) lab-q$$ "$W/nq/" > "$W/nq.log" 2>&1 & 
run lab-n$$ timeout 200 ../bin/night.py work $(($(date +%s) + 2000)) lab-n$$ "$N/" > "$W/nn.log" 2>&1; wait $!
want 'finished\.' "$W/nn.log" night-ends; want 'Report of the night' "$N/MORNING.md" night-claude-report; want '^- paths: done' "$N/MORNING.md" night-word-list; want '^- ports: (done|partly)' "$N/MORNING.md" night-ports; want 'EXPOSED-FILE|SQLI|INJ' "$N/MORNING.md" night-candidates
want 'make two accounts' "$N/LATER.md" night-task-kept; only 1 "$(grep -c 'make two accounts' "$N/LATER.md")" night-task-once; want '^dontAsk$' "$W/night.args" night-no-questions; grep -qi 'dangerously\|bypass' "$W/night.args" && echo "WRONG night switches the checks off" >> "$W/out.r" || echo "ok night-checks-on" >> "$W/out.r"
only 0 "$(grep -c 'private\|\.har' "$W/night.desk")" night-private-out-of-reach; only 0 "$(cat "$W/night.env")" night-clean-environment
want '^status 200' "$W/night.nt" nt-get; want 'out of scope' "$W/night.nt" nt-scope; only 3 "$(grep -c 'may change something' "$W/night.nt")" nt-no-changes; want 'not understood or not allowed' "$W/night.nt" nt-only-known; only 3 "$(grep -c '^status ' "$W/night.nt")" nt-headers; grep -q 'Traceback' "$W/night.nt" && echo "WRONG nt broke: $(grep -A9 Traceback "$W/night.nt" | tail -3)" >> "$W/out.r" || echo "ok nt-whole" >> "$W/out.r"; want 'checks need no account' "$W/night.nt" nt-plan
want '^- plan: done' "$N/MORNING.md" night-damaged-recording; want 'not a complete recording' "$N/recon/steps/plan.log" night-damaged-recording-said; want 'not run: TARGET.md does not say' "$W/nq/MORNING.md" night-no-permission-said; [ -e "$W/nq/recon/live.jsonl" ] && echo "WRONG night touched a target without permission" >> "$W/out.r" || echo "ok night-nothing-sent" >> "$W/out.r"; want 'Nothing was sent to this target' "$W/nq/LATER.md" night-permission-on-list
# started in the background, stopped, continued; a step over its time is cut and named
rm -f "$W/ffuf.ran" "$W/naabu.ran"; run x env BB_NIGHT_DIR="$W/nd" SLOW=1 ../bin/overnight.sh 1 "$W/ns/" > "$W/ns.log" 2>&1; want '^Started' "$W/ns.log" overnight-starts; want 'word lists and DNS guessing no' "$W/ns.log" overnight-empty-box-is-no
run x env BB_NIGHT_DIR="$W/nd" ../bin/overnight.sh "$W/ns/" > "$W/ns1.log" 2>&1; want 'Already running' "$W/ns1.log" overnight-only-once; for i in $(seq 90); do grep -q '== known' "$W/nd/log" && break; sleep 1; done
X=$(cat "$W/nd/id"); BB_NIGHT_DIR="$W/nd" ../bin/overnight.sh stop > "$W/ns1.log" 2>&1; want '^Stopped' "$W/ns1.log" overnight-stops; only 0 "$(grep -lzs "^BB_NIGHT_ID=$X\$" /proc/[0-9]*/environ 2>/dev/null | wc -l)" overnight-nothing-left
want 'Ended before its time' "$W/ns/MORNING.md" overnight-report-after-stop; want '"finished": false' "$W/ns/night/state.json" overnight-can-go-on; [ -e "$W/ffuf.ran" ] || [ -e "$W/naabu.ran" ] && echo "WRONG word list or ports without a yes" >> "$W/out.r" || echo "ok overnight-no-scan-without-yes" >> "$W/out.r"
PATH="$P:$PATH" SLOW=1 timeout 60 python3 - "$W/ns" > "$W/nt.log" 2>&1 <<'P'
import sys, pathlib; sys.path.insert(0, "../bin"); import hunt; H = hunt.Hunt(pathlib.Path(sys.argv[1])); print(H.run("known", limit=4), H.d["known"])
P
want "True .*partly.*time limit" "$W/nt.log" night-time-limit; only 0 "$(pgrep -fc "$P/nuclei")" night-time-limit-ends-scanner
python3 - > "$W/nr.log" 2>&1 <<'P'
import sys, pathlib, tempfile; sys.path.insert(0, "../bin"); import night
def r(auto, rate, box="", extra=""):
    d = pathlib.Path(tempfile.mkdtemp()); (d / "TARGET.md").write_text(f"- Automation allowed (yes/no): {auto}\n- Rate limit: {rate}\n{extra}\n| Scanners and name guessing (nuclei, ffuf, ports) | {box} | x |\n"); x = night.rules(d); return x["rps"], x["total"], x["touch"], x["heavy"], x["ports"]
for got, wish in ((r("yes", "none given", "yes"), (5, False, True, True, True)), (r("yes", "30 requests per minute", "yes"), (.5, False, False, False, False)), (r("yes", "120 requests per minute in total", "yes"), (2, True, True, True, True)), (r("yes", "5 requests per second; runs at 2 (BB_RPS=2)"), (2, False, True, False, False)), (r("yes, slowly", "none", "yes"), (2, False, True, False, False)),
    (r("not stated", "5 requests/s", "yes"), (5, False, False, False, False)), (r("", ""), (5, False, False, False, False)), (r("yes", "5/s", "no"), (5, False, False, False, False)), (r("yes", "5/s", "yes", "- Traffic: T1 by hand"), (5, False, False, False, False)), (r("yes", "50 requests/second", "yes", "- Required header: X-Bug: me"), (10, False, False, False, False)), (r("yes", "5/s", "yes", "- Required header or User-Agent (also put it in `headers.txt`, one `Name: value` per line): | none given"), (5, False, True, True, True)), (r("yes", "5/s, no port scans", "yes"), (5, False, True, True, False))):
    print("same" if got == wish else f"DIFFERENT {got} {wish}")
P
only 12 "$(grep -c '^same$' "$W/nr.log")" night-reads-the-rules; }
workflow & WF=$!  # side by side with the rest
overnight & ON=$!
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
for d in dm rc sp af ic; do mkdir -p "$W/$d/private"; cp "$W/scope.txt" "$W/$d/"; done
{ for k in "dv?q=a&next=/&token=b" "ds?q=a&next=/&token=b"; do { mkdir -p "$W/dm${k%%\?*}"; cp "$W/scope.txt" "$W/dm${k%%\?*}/"; printf '%s\n' "$H/$k" "$H/bl/" | timeout 110 ../bin/dom.py "$W/dm${k%%\?*}/scope.txt" > "$W/${k%%\?*}.log" 2>&1; } & done; wait $(jobs -p | grep -vx "$P\|$WF"); }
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
wait $WF $ON
grep -h WRONG "$W"/out.*; echo "$(cat "$W"/out.* | grep -c '^ok') ok, $(cat "$W"/out.* | grep -c WRONG) wrong"; ! grep -q WRONG "$W"/out.*
