#!/usr/bin/env bash
# Build local/ (never on GitHub) from older data on this computer: every known host name, and a word list made from them.
# Usage: collect-local.sh SUBS-FILE-OR-FOLDER...   Safe to run again: new names are added, none are lost. Sends nothing.
set -euo pipefail; A=(); for p in "$@"; do A+=("$(realpath "$p")"); done; set -- "${A[@]}"; cd "$(dirname "$(realpath "$0")")/.."; umask 077; mkdir -p local/seeds local/wordlists; W=$(mktemp -d -p local); trap 'rm -rf "$W"' EXIT; export LC_ALL=C
{ [ -f local/seeds/names.zst ] && zstd -dqc local/seeds/names.zst; for p in "$@"; do if [ -d "$p" ]; then find "$p" -maxdepth 4 -type f -name '*.txt' -size -400M -not -path '*/.*' -exec cat {} + 2>/dev/null || true; else cat -- "$p" || echo "NOT READ: $p" >&2; fi; done; } |
  tr 'A-Z' 'a-z' | sed -nE 's#^[[:space:]]*(https?://)?(\*\.)?([a-z0-9_]([a-z0-9_-]*[a-z0-9])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9])?)*\.[a-z][a-z0-9-]*[a-z])\.?([:/?#[:space:]].*)?$#\3#p' |
  grep -vE '\.(js|css|png|jpe?g|gif|svg|html?|php|aspx?|jsp|json|xml|txt|pdf|zip|map|woff2?|ico|webp|py|sh|md|ya?ml|mp4|local|internal|lan)$' | sort -u -S 2G -T "$W" > "$W/n"
zstd -q -T0 -10 "$W/n" -o "$W/n.zst"; mv "$W/n.zst" local/seeds/names.zst
# a label is worth trying when many different companies use it
awk -F. 'NF>2 && length($1)<=30 {print $1 "\t" $(NF-1) "." $NF}' "$W/n" | grep -vE '^[^\t]*([0-9a-f]{12}|[0-9]{5}|--)|^[0-9_-]+\t' | sort -u -S 2G -T "$W" | cut -f1 | uniq -c | awk '$1>=3' | sort -k1,1nr -k2 | awk '{print $2}' > local/wordlists/dns-own.txt
echo "$(wc -l < "$W/n") host names kept, $(wc -l < local/wordlists/dns-own.txt) words used by 3 or more companies"
