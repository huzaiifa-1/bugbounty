#!/usr/bin/env python3
"""Access-control matrix. Replays the GET requests of one account (HAR file from the browser) as other accounts and signed out.
Usage: roles.py targets/x/scope.txt a.har --owner private/roles/a.txt --as private/roles/b.txt [--as ...] [--marker TEXT ...] [--limit 300]
Role file: headers, one 'Name: value' per line (Cookie, Authorization). Keep them in private/. --marker: unique text that only the owner's private data holds.
Only GET, never an address that looks like logout or delete; writes are listed in writes.txt for hand tests. No answers are stored.
CANDIDATE = another account gets the owner's answer although signed-out visitors do not. Prove by hand: our own second account, twice."""
import argparse, collections, concurrent.futures as cf, difflib, json, pathlib, re, sys
from urllib.parse import urlsplit
import bb

RISKY = re.compile(r"log-?out|sign-?out|delete|remove|revoke|cancel|unsubscribe|destroy|disable|deactivat|reset|purge|approve|accept|confirm|send", re.I)
STATIC = re.compile(r"\.(m?js|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map|mp4|webp)$", re.I)
AUTH = {"cookie", "authorization", "x-csrf-token", "x-xsrf-token", "x-csrftoken", "x-api-key"}
KEEP = {"accept", "x-requested-with", "x-org-id", "x-tenant-id", "x-workspace-id", "content-type"}
NOISE = re.compile(r'"?[\w-]*(csrf|nonce|token|timestamp|time|date|request_?id|trace)[\w-]*"?\s*[:=]\s*"?[^",<>\s]+|\b\d{10,13}\b', re.I)


def leaves(x, k=""):
    if isinstance(x, dict): return [y for q, v in x.items() for y in leaves(v, k + "." + q)]
    if isinstance(x, list): return [y for i, v in enumerate(x) for y in leaves(v, f"{k}[{i}]")]
    return [] if re.search(r"csrf|nonce|token|time|date|request_?id|trace", k, re.I) else [(k, x)]


def same(a, b):
    """Likeness 0-1. JSON is compared value by value, so two users' own profile pages do not look the same."""
    try:
        x, y = leaves(json.loads(a)), leaves(json.loads(b))
        return len(set(map(repr, x)) & set(map(repr, y))) / max(len(set(map(repr, x)) | set(map(repr, y))), 1)
    except ValueError:
        pass
    a, b = NOISE.sub("", a)[:20000], NOISE.sub("", b)[:20000]
    return 1.0 if a == b else difflib.SequenceMatcher(None, a[:6000], b[:6000], autojunk=False).quick_ratio() if abs(len(a) - len(b)) < .2 * max(len(a), len(b), 1) else 0.0


def headers(f):
    return {k.strip(): v.strip() for k, _, v in (l.partition(":") for l in pathlib.Path(f).read_text().splitlines()) if v}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("scope"); p.add_argument("har"); p.add_argument("--owner", required=True); p.add_argument("--as", dest="others", action="append", required=True)
    p.add_argument("--marker", action="append", default=[]); p.add_argument("--limit", type=int, default=300); a = p.parse_args()
    t = bb.Target(a.scope); roles = {"owner": headers(a.owner), **{pathlib.Path(f).stem: headers(f) for f in a.others}, "signed-out": {}}
    if any(roles[r] == roles["owner"] for r in roles if r != "owner"):
        sys.exit("two role files are the same or empty")
    reqs, writes, out = {}, set(), collections.Counter()
    for e in json.load(open(a.har))["log"]["entries"]:
        q = e["request"]; u = q["url"].split("#")[0]
        if not t.ok(u): out["out of scope"] += 1
        elif q["method"] != "GET": writes.add(f"{q['method']} {u.split('?')[0]}")
        elif STATIC.search(urlsplit(u).path): out["static"] += 1
        elif RISKY.search(u): out["risky name, not sent"] += 1
        else: reqs[u] = {h["name"]: h["value"] for h in q["headers"] if h["name"].lower() in KEEP and h["name"].lower() not in AUTH}
    (t.dir / "writes.txt").write_text("\n".join(sorted(writes)) + "\n"); left = max(0, len(reqs) - a.limit)

    def one(kv):
        u, base = kv; r = {n: t.get(u, headers={**base, **h}, limit=400_000) for n, h in roles.items()}; o = r["owner"]
        if not o or o[0] != 200 or len(o[2]) < 20: return u, "owner no longer sees it", {}
        st = {n: x[0] if x else 0 for n, x in r.items()}
        if any(x is None or x[0] in (429, 503) for x in r.values()): return u, "unstable", st
        mk = [m for m in a.marker if m in o[2]]; pub = r["signed-out"]
        # the owner's text counts in ANY answer: refusals (403, 404, 422) sometimes carry the data they refuse
        got = lambda x: any(m in x[2] and m not in u for m in mk) if mk else x[0] == 200 and same(o[2], x[2]) > .95
        if got(pub): return u, "PUBLIC-MARKER" if mk else "public", st
        hit = [n for n in r if n not in ("owner", "signed-out") and got(r[n])]
        return u, f"CANDIDATE {'marker' if mk else 'same answer'} for {'+'.join(hit)}" if hit else "refused or different", st
    with cf.ThreadPoolExecutor(6) as ex:
        res = list(ex.map(one, list(reqs.items())[:a.limit]))
    with open(t.dir / "roles.tsv", "w") as f:
        f.writelines(f"{v}\t{json.dumps(s)}\t{u}\n" for u, v, s in sorted(res, key=lambda x: (not x[1].startswith(("CAND", "PUBLIC-M")), x[1])))
    for u, v, s in res:
        if v.startswith(("CANDIDATE", "PUBLIC-MARKER")):
            print(v, s, u[:200])
            if v[0] == "P" or "marker" in v: t.finding("AC-IDOR", "P2", u.split("?")[0], v, "repeat by hand twice with our own second account; is the data private?")
    n = collections.Counter(v.split(" for ")[0] for _, v, _ in res); t.ran("AC-IDOR", f"{len(res)} GET requests as {len(roles) - 1} other roles: {dict(n)}; {len(writes)} writes by hand, {left} over the limit", res)
    print("total:", dict(n), "| not sent:", dict(out), "| writes to test by hand:", len(writes), "| over the limit, NOT tested:", left)


if __name__ == "__main__":
    main()
