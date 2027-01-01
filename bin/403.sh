#!/usr/bin/env bash
# Try harmless 401/403 bypasses on one in-scope URL. Usage: 403.sh targets/NAME URL
# GET only, one request at a time, no smuggling and no other verbs (nomore403's defaults include both).
set -uo pipefail
B=$(dirname "$(realpath "$0")"); T=$(realpath "${1:?usage: 403.sh targets/NAME URL}"); U=${2:?URL}
[ "$("$B/in-scope.py" "$T/scope.txt" <<< "$U" 2>/dev/null)" = "$U" ] || { echo "out of scope: $U"; exit 1; }
H=(); [ -f "$T/headers.txt" ] && while IFS= read -r l; do [ -n "$l" ] && H+=(-H "$l"); done < "$T/headers.txt"
D=$(python3 -c "import math,os;print(math.ceil(1000/float(os.environ.get('BB_RPS','5'))))")
echo "A changed status is a lead: open it and check that the protected content is really there (AC-403)."
exec nomore403 -u "$U" -f "$HOME/.local/share/bugbounty-tools/nomore403/payloads" -m 1 -d "$D" -l --retry-count 0 --no-banner "${H[@]}" \
  -k headers,endpaths,midpaths,double-encoding,unicode,path-case,path-normalization,suffix-tricks,forwarded-trust < /dev/null
