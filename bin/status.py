#!/usr/bin/env python3
"""Where do we stand? Reads our own files only, sends nothing.
  status.py                 all targets: plan progress, open candidates, reports and how long they wait
  status.py gate NAME       is everything in place before the first request? Exit code 1 if not"""
import collections, datetime, json, pathlib, re, sys

R = pathlib.Path(__file__).resolve().parent.parent
RED, END = ("\033[31m", "\033[0m") if sys.stdout.isatty() else ("", "")


def rows(f):
    out = []
    for l in f.read_text(errors="replace").splitlines() if f.exists() else []:
        try: out.append(json.loads(l))
        except ValueError: pass
    return out


def filled(text, label):
    m = re.search(rf"^- {label}[^:\n]*:[ \t]*(.*)$", text, re.M | re.I); return bool(m and m[1].strip())


def gate(T):
    md = (T / "TARGET.md").read_text() if (T / "TARGET.md").exists() else ""; sc = (T / "scope.txt").read_text() if (T / "scope.txt").exists() else ""
    pol = list(T.glob("policy*")); acc = len(re.findall(r"^\| *[AB]\d? *\|[^|\n]*\w", md, re.M)); plan = json.loads((T / "plan.json").read_text()) if (T / "plan.json").exists() else {}
    must = [("TARGET.md exists", md), ("full policy text saved as policy*.txt or .md", pol and any(p.stat().st_size > 400 for p in pol)), ("scope.txt has a rule", re.search(r"^[^#!\s]", sc, re.M)),
            ("automation rule answered yes or no", re.search(r"^- Automation allowed \(yes/no\): *(yes|no)", md, re.M | re.I)), ("rate limit written down", filled(md, "Rate limit")), ("excluded bug classes written down", filled(md, "Excluded")),
            ("exclude.txt lists what the policy does not pay (may say '# nothing excluded')", (T / "exclude.txt").exists() and (T / "exclude.txt").read_text().strip())]
    want = [("headers.txt, if the policy asks for a header", (T / "headers.txt").exists() or not re.search(r"^- Required header.*:[ \t]+(?!none|no\b|-|value`)\S[^:\n]*$", md, re.M | re.I)), ("plan.py knows our accounts", not acc or plan.get("accounts", 0) >= min(acc, 2)),
            ("pre-approved section present", "## Pre-approved" in md), ("attack mode set (traffic T1-T3, depth D1-D3)", re.search(r"^- Traffic[^:\n]*:[ \t]*T[1-3]", md, re.M) and re.search(r"^- Depth[^:\n]*:[ \t]*D[1-3]", md, re.M)), ("name is in private-words.txt", T.name in (R / "private-words.txt").read_text().lower() if (R / "private-words.txt").exists() else False)]
    bad = 0
    for k, v in must: bad += not v; print(("ok      " if v else RED + "MISSING " + END) + k)
    for k, v in want: print(("ok      " if v else "check   ") + k)
    print("ready" if not bad else f"NOT ready: {bad} missing. Send nothing yet"); return bad


def main():
    a = sys.argv[1:]
    if a[:1] == ["gate"] and len(a) == 2 and (T := pathlib.Path(a[1]) if "/" in a[1] else R / "targets" / a[1]).is_dir(): sys.exit(bool(gate(T)))
    if a: sys.exit(__doc__)
    today = datetime.date.today(); print(f"{'target':14} {'plan: judged/tool/open':24} {'candidates P1-P3':17} reports")
    for T in sorted(p for p in (R / "targets").iterdir() if p.is_dir()):
        box = collections.Counter(re.findall(r"^- \[(.)\]", (T / "PLAN.md").read_text(), re.M)) if (T / "PLAN.md").exists() else {}
        last = {(v["id"], v["asset"]): v["state"] for v in rows(T / "verdicts.jsonl")}
        cand = sum(f["sev"] in ("P1", "P2", "P3") and last.get((f["id"], f["asset"]), f.get("status")) in ("candidate", "proven") for f in rows(T / "findings.jsonl"))
        rep = []
        for r in rows(T / "reports.jsonl"):
            d = (today - datetime.date.fromisoformat(r["sent"])).days if r.get("sent") else None
            rep.append(f"{r['file']}: " + (r["state"] if r["state"] not in ("sent", "draft") else "DRAFT, not sent" if r["state"] == "draft" else f"waiting {d} days{' - time to ask' if d >= 14 else ''}"))
        known = " ".join(x["file"] for x in rows(T / "reports.jsonl")); rep += [f"{p.name}: NOT TRACKED" for p in (T / "reports").glob("*.md") if p.stem not in known] if (T / "reports").is_dir() else []
        plan = f"{sum(v for k, v in box.items() if k in 'x!-B')}/{box.get('~', 0)}/{box.get(' ', 0)}" if box else "NO PLAN"
        print(f"{T.name:14} {plan:24} {cand:<17} {rep[0] if rep else '-'}"); [print(" " * 58 + x) for x in rep[1:]]


if __name__ == "__main__": main()
