#!/usr/bin/env bash
# Keep the knowledge fresh (about a minute). Downloads public reading material only; runs none of it. Usage: bin/refresh.sh
cd "$(dirname "$(realpath "$0")")/.." || exit 1
old=$(git -C kb/src/webhacklist rev-parse HEAD 2>/dev/null)
for d in kb/src/*/; do ( timeout 90 git -C "$d" -c core.symlinks=false fetch -q --depth 1 origin HEAD 2>/dev/null && git -C "$d" -c core.symlinks=false reset -q --hard FETCH_HEAD || echo "NOT refreshed: $d" ) & done; wait
echo "== new programs and scope"; bin/newscope.py
echo "== exploited flaws and disclosed reports since last run"; bin/intel.py | cut -c1-240 | head -60
echo "== exploited flaws with version ranges"; bin/cvematch.py update | cut -c1-200 | head -40
echo "== topics without a check"; bin/coverage.py
new=$(git -C kb/src/webhacklist rev-parse HEAD 2>/dev/null)
[ "$old" = "$new" ] && echo "== web hacking list: no change" || echo "== web hacking list changed: read the newest section of kb/src/webhacklist/2026-ai.md (and later years), check the original article, then add entries to vulndb.jsonl"
