#!/usr/bin/env bash
# Trace a broken delegation: who it points to, what each server says, are the servers' domains alive, was the name ever live. Usage: deleg.sh NAME PARENT_NAMESERVER
n=$1; p=$2; echo "== $n (asked at $p)"
for s in $(dig +norec +noall +authority +answer "$n" NS @"$p" | awk -v n="$n." 'tolower($1)==n && $4=="NS"{print $5}'); do
  ip=$(dig +short +time=3 +tries=2 @1.1.1.1 "$s" A | tail -1); r="no address"; [ -n "$ip" ] && r=$(dig +norec +time=4 +tries=2 @"$ip" "$n" SOA 2>&1 | grep -oE 'status: [A-Z]*|timed out|refused' | head -1)
  echo "  $s ${ip:--} $r"; done
curl -s -m 40 "https://crt.sh/?q=$n&output=json" | jq -r '.[]|[.not_before[0:10],.not_after[0:10],(.name_value|gsub("\n";","))]|@tsv' 2>/dev/null | sort -u | tail -5 | sed 's/^/  cert /'
