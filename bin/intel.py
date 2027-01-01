#!/usr/bin/env python3
"""Refresh vulnerability intel. Downloads public feeds only; sends no target data.

  intel.py                  what is new since the last run (first run: last 30 days)
  intel.py drupal tomcat    every exploited CVE and recent disclosed report matching a word
"""
import csv, datetime, io, json, pathlib, sys, urllib.request

DIR = pathlib.Path(__file__).resolve().parent.parent / "intel"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
H1 = "https://raw.githubusercontent.com/reddelexc/hackerone-reports/master/data.csv"


def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=90) as r:
        return r.read().decode("utf-8", "replace")


def rid(r):
    tail = r["link"].rstrip("/").rsplit("/", 1)[-1]
    return int(tail) if tail.isdigit() else 0


def main():
    words = [w.lower() for w in sys.argv[1:]]
    kev = json.loads(get(KEV))
    vulns = sorted(kev["vulnerabilities"], key=lambda v: v["dateAdded"], reverse=True)
    reports = sorted(csv.DictReader(io.StringIO(get(H1))), key=rid, reverse=True)
    DIR.mkdir(exist_ok=True)
    state_file = DIR / "state.json"
    if words:
        def hit(*fields):
            text = " ".join(fields).lower()
            return any(w in text for w in words)
        vulns = [v for v in vulns if hit(v["vendorProject"], v["product"], v["vulnerabilityName"])]
        reports = [r for r in reports if hit(r["program"], r["title"])][:40]
    else:
        month_ago = str(datetime.date.today() - datetime.timedelta(days=30))
        state = json.loads(state_file.read_text()) if state_file.exists() else {}
        seen = set(state.get("cves", []))
        if seen:
            vulns = [v for v in vulns if v["cveID"] not in seen]
        else:
            vulns = [v for v in vulns if v["dateAdded"] >= month_ago]
        last = state.get("report", 0)
        fresh = [r for r in reports if rid(r) > last]
        reports = fresh if last else fresh[:40]
    print(f"# CISA KEV {kev['catalogVersion']}: {len(vulns)} entries\n")
    for v in vulns:
        print(f"- {v['dateAdded']} {v['cveID']} {v['vendorProject']} {v['product']}: {v['shortDescription'][:260]}")
    print(f"\n# Disclosed HackerOne reports: {len(reports)}\n")
    for r in reports:
        print(f"- {r['program']}: {r['title']} [{r['vuln_type'] or 'untyped'}] ${r['bounty']} https://{r['link']}")
    if not words:
        all_reports = [rid(r) for r in reports]
        state_file.write_text(json.dumps({
            "cves": [v["cveID"] for v in kev["vulnerabilities"]],
            "report": max(all_reports + [last]),
        }))


main()
