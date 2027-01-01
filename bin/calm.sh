#!/usr/bin/env bash
# Slow known-flaw scan for a few sensitive sites. Usage: BB_RPS=1.5 calm.sh targets/NAME < base-urls
# GET/HEAD templates only, no dos/fuzz/intrusive/brute/default-login, no callback server. After every part each site is compared with its
# state at the start: a new 403/429/5xx or silence stops the whole scan (STOPPED in the log = NOT a clean result).
set -uo pipefail
B=$(dirname "$(realpath "$0")"); T=$(realpath "${1:?usage: calm.sh targets/NAME < urls}"); C=${CALM_DIR:-calm}; mkdir -p "$T/recon/$C"; cd "$T/recon/$C"
"$B/in-scope.py" ../../scope.txt 2>/dev/null | sort -u > sites; N=$(wc -l < sites); [ "$N" -gt 0 ] || { echo "no site in scope"; exit 1; }
R=$(python3 -c "import os;print(max(1,int(float(os.environ.get('BB_RPS','1.5'))*$N)))")
[ -s tpl ] || python3 -I - > tpl <<'P'
import glob,os,re
R=os.path.expanduser('~/nuclei-templates/http/')
ALL=os.environ.get('CALM_ALL')  # second pass: what the first pass left out because of its low severity
for d in('cves','cnvd','vulnerabilities','exposures','misconfiguration','exposed-panels','technologies','miscellaneous') if ALL else ('cves','cnvd','vulnerabilities','exposures','misconfiguration','takeovers'):
    for f in glob.glob(R+d+'/**/*.yaml',recursive=True):
        s=open(f,errors='replace').read(); sev=(re.search(r'severity:\s*(\w+)',s) or [0,''])[1]; tags=(re.search(r'\n\s*tags:\s*(.*)',s) or [0,''])[1]
        first=not(sev not in('medium','high','critical') and d!='exposures' or sev=='info') and d not in('exposed-panels','technologies','miscellaneous')
        if first==bool(ALL): continue
        if re.search(r'\b(dos|fuzz|intrusive|brute-force|bruteforce|default-login|wp-plugin|wp-theme|wpscan|osint|file-upload)\b',tags): continue
        if re.search(r'(?im)^\s*-?\s*"?(POST|PUT|DELETE|PATCH|MKCOL|MOVE|COPY|PROPFIND|TRACE|OPTIONS|CONNECT) /|method:\s*(?!GET|HEAD)[A-Z]|^(code|javascript|headless|flow|network|tcp):|payloads:|interactsh|race:|threads:',s): continue
        if re.search(r'\b(POST|PUT|DELETE|PATCH)\b|(?m)^\s*body:'.replace('(?m)',''),s,re.M): continue
        if any(m not in('GET','HEAD') for m in re.findall(r'^\s*(?:- )?method:\s*["\']?(\w+)',s,re.M)+re.findall(r'^\s*(?:- \|?\s*)?([A-Z]{3,10}) \S+.*HTTP/\d',s,re.M)): continue
        print(f)
P
echo "$(wc -l < tpl) templates, $N sites, $R requests/second in total"; split -n l/16 -d tpl part.
state() { while read -r u; do echo "$u $(curl -sk -m 15 -o /dev/null -w '%{http_code}' "$u")"; sleep 1; done < sites; }
[ -s base ] || state > base; cat base
for p in part.??; do grep -qx "$p" done 2>/dev/null && continue
  timeout 3000 nuclei -dr -l sites -t "$p" -ss template-spray -c 4 -bs "$N" -rl "$R" -timeout 10 -retries 0 -nmhe -ni -silent -nc -duc -jsonl < /dev/null 2>>err | jq -c '{s:.info.severity,id:."template-id",u:."matched-at"}' >> hits.jsonl
  x=${PIPESTATUS[0]}; state > now
  if ! diff -q base now > /dev/null; then sleep 60; state > now; fi
  if ! diff base now > changed; then echo "$(date +%T) STOPPED after $p, a site answers differently:"; cat changed; exit 9; fi
  [ "$x" = 0 ] && echo "$p" >> done || echo "$(date +%T) $p ended with code $x: not complete"
  echo "$(date +%T) $p, hits so far: $(sort -u hits.jsonl | wc -l)"; done
echo "finished $(wc -l < done) of $(ls part.?? | wc -l) parts, $(sort -u hits.jsonl | wc -l) hits"
