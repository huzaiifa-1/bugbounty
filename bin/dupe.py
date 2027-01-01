#!/usr/bin/env python3
"""Duplicate risk before writing a report. Usage: dupe.py PROGRAM word [word ...]     e.g. dupe.py gitlab webhook ssrf
Looks in publicly disclosed HackerOne reports and in our HISTORY.md. Silence is not proof: most reports are never disclosed."""
import csv, pathlib, re, sys

R = pathlib.Path(__file__).resolve().parent.parent; F = R / "kb/src/hackerone-reports/data.csv"
if len(sys.argv) < 3: sys.exit(__doc__)
prog, words = sys.argv[1].lower(), [w.lower() for w in sys.argv[2:]]
rows = [r for r in csv.DictReader(open(F, newline=""))]; text = lambda r: (r["title"] + " " + r["vuln_type"]).lower()
mine = [r for r in rows if prog in r["program"].lower()]; hit = [r for r in mine if any(w in text(r) for w in words)]; hit.sort(key=lambda r: -sum(w in text(r) for w in words))
print(f"{len(mine)} disclosed reports for '{prog}', {len(hit)} match a word")
for r in hit[:15]: print(f"  [{sum(w in text(r) for w in words)}/{len(words)}] {r['title'][:110]} | {r['vuln_type']} | ${r['bounty']} | https://{r['link'].removeprefix('https://')}")
same = [r for r in rows if r not in hit and all(w in text(r) for w in words)]; paid = [float(r["bounty"] or 0) for r in same if float(r["bounty"] or 0) > 0]
print(f"other programs: {len(same)} with all words, {len(paid)} paid" + (f", middle ${sorted(paid)[len(paid) // 2]:.0f}" if paid else ""))
for r in sorted(same, key=lambda r: -float(r["bounty"] or 0))[:5]: print(f"  {r['program']}: {r['title'][:100]} ${r['bounty']}")
for l in (R / "HISTORY.md").read_text().splitlines():
    if prog in l.lower() and any(w in l.lower() for w in words): print("  OUR HISTORY:", re.sub(r"\s+", " ", l)[:220])
