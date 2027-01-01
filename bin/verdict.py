#!/usr/bin/env python3
"""The gate between a candidate and a report. Candidates come from findings.jsonl; decisions go to verdicts.jsonl (only ever added to).
  verdict.py targets/NAME                                   open candidates, loudest first
  verdict.py targets/NAME add ID SEV ASSET "evidence"       record one found by hand
  verdict.py targets/NAME proven N --times 2 --control "what did NOT trigger it" --impact "what an attacker gains"
  verdict.py targets/NAME false N "why"                     disproved
  verdict.py targets/NAME sent|accepted|duplicate|informative|na N "note"     only after proven
  verdict.py lesson ID 'address pattern' "why this is noise"     later hits are kept in the file but raise no alarm
  verdict.py lessons
Before 'proven', work through FALSE-POSITIVES.md and try to disprove it."""
import argparse, datetime, json, pathlib, re, sys

R = pathlib.Path(__file__).resolve().parent.parent; LES = R / "lessons.jsonl"; AFTER = ("sent", "accepted", "duplicate", "informative", "na")
rows = lambda f: [json.loads(l) for l in f.read_text().splitlines() if l.strip()] if f.exists() else []
now = lambda: datetime.datetime.now().isoformat(timespec="seconds")
say = lambda f, d: open(f, "a").write(json.dumps(d) + "\n")


def main():
    a = sys.argv[1:]
    if not a or a[0] in ("-h", "--help"): sys.exit(__doc__)
    if a[0] == "lessons": return [print(f"{l['id']} /{l['rx']}/ {l['why']}") for l in rows(LES)]
    if a[0] == "lesson":
        if len(a) != 4: sys.exit(__doc__)
        if len(re.sub(r"[.*^$\\+?]", "", a[2])) < 5 or a[1] == "*": sys.exit("refused: the pattern is too wide, it would hide real findings")
        re.compile(a[2]); say(LES, {"time": now(), "id": a[1], "rx": a[2], "why": a[3]}); return print("lesson saved")
    T = pathlib.Path(a[0])
    if not T.is_dir(): sys.exit(f"no folder {T}")
    F = rows(T / "findings.jsonl"); V = {}
    for v in rows(T / "verdicts.jsonl"): V.setdefault((v["id"], v["asset"]), []).append(v)
    C = {(x[2], x[3]): x[0] for x in (l.split("\t") for l in (T / "recon/confirm.tsv").read_text().splitlines()) if len(x) > 3} if (T / "recon/confirm.tsv").exists() else {}  # second look by confirm.py
    last = lambda f: V.get((f["id"], f["asset"]), [{"state": f.get("status", "candidate")}])[-1]["state"]
    if len(a) == 1:
        for n, f in sorted(enumerate(F, 1), key=lambda x: x[1]["sev"]):
            if last(f) in ("candidate", "proven"): print(f"#{n} {f['sev']} {last(f):9} {C.get((f['id'], f['asset']), '-'):15} {f['id']} {f['asset'][:110]} | {f['evidence'][:110]}")
        import collections; return print(dict(collections.Counter(map(last, F))) or "no findings recorded")
    if a[1] == "add":
        if len(a) != 6 or not re.fullmatch(r"P[1-5]", a[3]): sys.exit(__doc__)
        if any((f["id"], f["asset"]) == (a[2], a[4]) for f in F): sys.exit("already recorded")
        say(T / "findings.jsonl", {"time": now(), "id": a[2], "sev": a[3], "asset": a[4], "evidence": a[5], "todo": "prove or disprove", "status": "candidate"}); return print(f"#{len(F) + 1} recorded")
    p = argparse.ArgumentParser(); p.add_argument("state", choices=("proven", "false") + AFTER); p.add_argument("n", type=int); p.add_argument("note", nargs="?", default=""); p.add_argument("--times", type=int, default=0); p.add_argument("--control", default=""); p.add_argument("--impact", default=""); o = p.parse_args(a[1:])
    if not 0 < o.n <= len(F): sys.exit(f"no finding #{o.n}")
    f = F[o.n - 1]; d = {"time": now(), "id": f["id"], "asset": f["asset"], "state": o.state, "note": o.note}
    if o.state == "proven":
        if o.times < 2: sys.exit("refused: reproduce it at least twice (--times 2)")
        if min(len(o.control.strip()), len(o.impact.strip())) < 15: sys.exit("refused: describe the control that did not trigger it and the real harm, a sentence each")
        d |= {"times": o.times, "control": o.control, "impact": o.impact}
    elif o.state in AFTER and not any(v["state"] == "proven" for v in V.get((f["id"], f["asset"]), [])): sys.exit("refused: not proven yet")
    elif o.state == "false" and len(o.note) < 8: sys.exit("refused: say why")
    say(T / "verdicts.jsonl", d); print(f"#{o.n} -> {o.state}")


if __name__ == "__main__": main()
