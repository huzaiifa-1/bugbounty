#!/usr/bin/env python3
"""Check whether scripts publish their source maps (original code). One small read each; keeps the names and masked secret types only.
Usage: script URLs on stdin | maps.py targets/x/scope.txt"""
import collections, concurrent.futures as cf, json, os, re, sys
from urllib.parse import urlsplit
import bb

SECRET = {"AWS key": r"\bAKIA[0-9A-Z]{16}\b", "private key": r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----\s*[A-Za-z0-9+/]{40}", "GitLab token": r"\bglpat-[\w-]{20}", "GitHub token": r"\bgh[pousr]_\w{36}", "Slack": r"\bxox[abprs]-[\w-]{20,}",
          "secret in code": r"(?i)(?:client_?secret|password|passwd|api_?secret|private_?token)[\"']?\s*[:=]\s*[\"'`](?!.*(?:password|passwor[dt]|example|change|\$\{|\{\{))[\w!@#%^&*+/=.-]{10,}[\"'`]"}


def main():
    t = bb.Target(sys.argv[1]); by = collections.defaultdict(list)
    done_f = os.environ.get("RESUME_FILE"); old = set(open(done_f).read().split()) if done_f and os.path.exists(done_f) else set()
    for u in bb.lines():
        u = u.split("?")[0].split("#")[0]
        if u.endswith(".js") and t.ok(u) and u not in old:
            by[bb.group(urlsplit(u).hostname)].append(u)
    n = collections.Counter()
    def go(us):
        for u in dict.fromkeys(us):
            r = t.get(u + ".map", limit=12_000_000)
            n["asked" if r else "no answer"] += 1
            if r and done_f:
                open(done_f, "a").write(u + "\n")
            if not r or r[0] != 200 or '"mappings"' not in r[2] and '"sources"' not in r[2][:3000]:
                continue
            n["maps"] += 1
            try:
                d = json.loads(r[2].lstrip(")]}'\n")); src = d.get("sources") or []; code = "\n".join(c or "" for s, c in zip(src, d.get("sourcesContent") or []) if "node_modules" not in s)
            except (ValueError, AttributeError):
                src, code = [], r[2]
            own = [s for s in src if "node_modules" not in s and "webpack/" not in s]
            hits = {k: len(set(re.findall(p, code))) for k, p in SECRET.items() if re.search(p, code)}
            print(f"MAP {u}.map own files {len(own)} code {len(code)//1000}k {hits or ''}", flush=True)
            if hits:
                t.finding("SEC-KEYS", "P2", u + ".map", f"public source map holds {hits} (values not saved)", "check by hand what it is; never use it")
    with cf.ThreadPoolExecutor(10) as ex:
        for j in [ex.submit(go, us) for us in by.values()]:
            j.result()
    print("total:", dict(n))


if __name__ == "__main__":
    main()
