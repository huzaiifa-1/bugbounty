#!/usr/bin/env python3
"""Does every topic of the public test guides have a check in our database? Reads kb/src and kb/coverage.txt (topic pattern => check IDs, or 'out: reason').
Prints gaps, checks that name an unknown ID, and rules that match nothing. Run after refreshing kb/src (bin/refresh.sh)."""
import json, pathlib, re, sys
import plan

R = pathlib.Path(__file__).resolve().parent.parent; K = R / "kb/src"; DB = {json.loads(l)["id"]: json.loads(l) for l in (R / "vulndb.jsonl").read_text().splitlines() if l.strip()}
ITEMS = [("WSTG", f"{f.parent.name[3:]}/{f.stem}") for f in (K / "wstg/document").glob("*/*.md") if re.match(r"0[5-9]|1[0-7]", f.parent.name) and f.stem[0].isdigit() and not f.stem.startswith("00-")]
ITEMS += [("API", f.stem) for f in (K / "API-Security/editions/2023/en").glob("0xa[1-9a]-*.md")] + [("LLM", f.stem) for f in (K / "GenAI-LLM-Top10/2026/final").glob("LLM[01]*.md")]
ITEMS += [("PAT", d.name) for d in (K / "PayloadsAllTheThings").iterdir() if d.is_dir() and d.name[0] not in "._"]
H = K / "hacktricks/src"; ITEMS += [("HT", f.stem) for p in ("pentesting-web", "network-services-pentesting/pentesting-web") for f in (H / p).iterdir() if f.stem != "README"]
MG = K / "mastg/tests-beta/android"; ITEMS += [("MASTG", "mobile test " + m[1].strip().strip('"')) for f in MG.glob("*/*.md") if (m := re.search(r"^title:\s*(.+)$", f.read_text(errors="replace"), re.M))]
ITEMS += [("HTM", "mobile " + f.stem) for f in (H / "mobile-pentesting/android-app-pentesting").rglob("*.md") if f.stem not in ("README", "SUMMARY")]
ITEMS += [("M10", "mobile10 " + n) for n in "M1 credential usage;M2 supply chain;M3 authentication and authorization;M4 input output validation;M5 insecure communication;M6 privacy controls;M7 binary protections;M8 misconfiguration;M9 data storage;M10 cryptography".split(";")]  # OWASP Mobile Top 10 2024
rules = [(re.compile(a.strip(), re.I), b.strip()) for a, _, b in (l.partition("=>") for l in (R / "kb/coverage.txt").read_text().splitlines()) if b]
gaps, used, out, bad = [], set(), 0, set()
for src, name in sorted(ITEMS):
    m = next(((i, b) for i, (a, b) in enumerate(rules) if a.search(name)), None)
    if not m: gaps.append(f"{src}: {name}"); continue
    used.add(m[0]); out += m[1].startswith("out:"); bad |= set() if m[1].startswith("out:") else {x for x in m[1].split() if x not in DB}
dead = sorted({s for d in DB.values() for s in d["on"].split(",") if s != "any" and s not in plan.RX})
print(f"{len(ITEMS)} topics: {len(ITEMS) - len(gaps) - out} covered, {out} left out with a reason, {len(gaps)} gaps | {len(DB)} checks")
for t, L in (("GAPS", gaps), ("UNKNOWN IDS", sorted(bad)), ("CLUES plan.py cannot detect", dead), ("RULES THAT MATCH NOTHING", [rules[i][0].pattern for i in range(len(rules)) if i not in used])):
    if L: print(f"{t}: " + "; ".join(L))
sys.exit(bool(gaps or bad or dead))
