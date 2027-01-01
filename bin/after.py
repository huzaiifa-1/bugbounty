#!/usr/bin/env python3
"""Does access really end? Compares what an account could read before and after it was removed, lowered, signed out or switched off.
  after.py targets/x/scope.txt save  b.har --as private/roles/b.txt     while B still has access
  (now the owner removes B, lowers the role, deletes the key, signs out everywhere ...; write down the time)
  after.py targets/x/scope.txt check b.har --as private/roles/b.txt     after 5 minutes, and AGAIN after the owner has used the object once more
STILL OPEN = B gets the same answer as before and a visitor without login does not. BACK = it was refused in an earlier check and works again.
GET only, addresses that look like an action are left out. Only fingerprints are stored (private/after.json), never answers."""
import argparse, collections, hashlib, json, re, sys, time
from urllib.parse import urlsplit
import bb
from roles import AUTH, KEEP, NOISE, RISKY, STATIC, headers, leaves


def prints(s):
    try: x = [repr(v) for v in leaves(json.loads(s))]
    except ValueError: x = re.findall(r"[^<>\s]{3,}", NOISE.sub("", s))
    return sorted({hashlib.sha1(v.encode()).hexdigest()[:10] for v in x})[:3000]


def like(a, b): return len(set(a) & set(b)) / max(len(set(a) | set(b)), 1)


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("scope"); a.add_argument("do", choices=["save", "check"]); a.add_argument("har"); a.add_argument("--as", dest="who", required=True); a = a.parse_args()
    t = bb.Target(a.scope); me = headers(a.who) or sys.exit("the role file is empty"); f = t.dir / "private/after.json"; f.parent.mkdir(exist_ok=True); n = collections.Counter(); Q = {}
    for e in json.load(open(a.har))["log"]["entries"]:
        q = e["request"]; u = q["url"].split("#")[0]
        if q["method"] == "GET" and t.ok(u) and not STATIC.search(urlsplit(u).path) and not RISKY.search(u): Q[u] = {h["name"]: h["value"] for h in q["headers"] if h["name"].lower() in KEEP and h["name"].lower() not in AUTH}
    if a.do == "save":
        S = {}
        for u, h in Q.items():
            r = t.get(u, headers={**h, **me}, limit=400_000); o = t.get(u, headers=h, limit=400_000)
            if not r or not o or r[0] in bb.BLOCK and r[0] != 403: n["no answer"] += 1; continue
            p = prints(r[2])
            if r[0] != 200 or len(p) < 2: n["not readable before"] += 1
            elif o[0] == 200 and like(p, prints(o[2])) > .9: n["public"] += 1
            else: S[u] = {"p": p, "shut": 0}; n["saved"] += 1
        f.write_text(json.dumps({"time": time.time(), "pages": S})); f.chmod(0o600); return print("total:", dict(n), "-> now end B's access, wait 5 minutes, then run 'check'")
    if not f.exists(): sys.exit("run 'save' first, while the access still exists")
    D = json.loads(f.read_text())
    for u, s in D["pages"].items():
        r = t.get(u, headers={**Q.get(u, {}), **me}, limit=400_000)
        if not r or r[0] in (429, 503): n["no answer, NOT tested"] += 1; continue
        if r[0] == 200 and like(s["p"], prints(r[2])) > .6:
            k = "BACK" if s["shut"] else "STILL OPEN"; n[k] += 1; print(k, u[:200]); t.finding("AC-STALE", "P3", u.split("?")[0] + (" (came back)" if s["shut"] else ""), f"{k.lower()} {int((time.time() - D['time']) / 60)} minutes after 'save'", "new data too, or only an old copy? change the object as the owner and read again; repeat with a fresh pair")
        elif r[0] == 200: n["200 but different: look by hand"] += 1; print("DIFFERENT", u[:200])
        else: s["shut"] = 1; n["refused"] += 1
    f.write_text(json.dumps(D)); t.ran("AC-STALE", f"{dict(n)}", D["pages"]); print("total:", dict(n))


if __name__ == "__main__":
    main()
