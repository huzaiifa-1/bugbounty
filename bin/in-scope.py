#!/usr/bin/env python3
"""Keep only in-scope hosts/URLs. Usage: cat hosts.txt | in-scope.py targets/x/scope.txt

scope.txt, one rule per line, '#' starts a comment line, '!' excludes (always wins):
  example.com          that host only
  *.example.com        subdomains only, not example.com itself
  example.com/app      that path and below (URLs only)
  203.0.113.0/24       IP range
  !blog.example.com    excluded
  !dev*.example.com    excluded by pattern: every name with a part starting with dev (only allowed with "!")
Anything not matched is dropped; dropped lines go to stderr.
"""
import sys
import bb

if len(sys.argv) != 2:
    sys.exit(__doc__)
t = bb.Target(sys.argv[1])
for line in map(str.strip, sys.stdin):
    if line:
        print(line) if t.ok(line) else print("DROPPED", line, file=sys.stderr)
