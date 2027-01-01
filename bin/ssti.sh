#!/usr/bin/env bash
# Name the template engine behind an INJ-SSTI candidate. Usage: ssti.sh targets/NAME 'URL?p=*' --echo-ok   (* marks the spot)
# On a hit SSTImap itself runs one small code test and one 'echo' command on the server, so it needs --echo-ok:
# use that only if the policy allows command execution proof and the user said yes. All other options are refused.
set -uo pipefail
B=$(dirname "$(realpath "$0")"); T=$(realpath "${1:?usage: ssti.sh targets/NAME URL}"); U=${2:?URL}
[ $# -eq 3 ] && [ "$3" = --echo-ok ] || { echo "refused: on a hit this runs an echo command on the server. Ask the user, then add --echo-ok (the only option allowed)"; exit 1; }
[ "$("$B/in-scope.py" "$T/scope.txt" <<< "$U" 2>/dev/null)" = "$U" ] || { echo "out of scope: $U"; exit 1; }
H=(); [ -f "$T/headers.txt" ] && while IFS= read -r l; do [ -n "$l" ] && H+=(-H "$l"); done < "$T/headers.txt"
exec sstimap --no-color --delay "$(python3 -c "import os;print(1/float(os.environ.get('BB_RPS','5')))")" -r REB "${H[@]}" -u "$U" < /dev/null
