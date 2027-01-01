#!/usr/bin/env python3
"""Do API addresses found in saved JavaScript answer without a login? One GET each. Prints and stores field names only, never values.
Usage: apiopen.py targets/x/scope.txt recon/jsall [OUT.jsonl] [--list]     --list sends nothing"""
import collections, concurrent.futures as cf, json, os, re, sys
from urllib.parse import urljoin, urlsplit
import bb
from inject import RISKY

ROUTE = re.compile(r"""["'`]((?:https?://[\w.-]+(?::\d+)?)?/?(?:[\w.-]+/){0,4}(?:api|rest|bff|backend|graphql|service|services|v\d|odata|internal|admin)(?:/[\w.-]+){1,6}/?)(?:\?[^"'`]{0,200})?["'`]""")
ACT = re.compile(r"create|add|new|update|save|store|edit|set|start|stop|run|trigger|exec|restart|import|upload|export|download|generate|sync|refresh|lock|close|archive|accept|reject|register|activate|verify|validate|submit|process|clear|purge|mail|sms|notify|callback|clone|copy|move|assign|order|book|vote|switch", re.I)
SKIP = re.compile(r"\.(js|css|png|svg|jpe?g|gif|woff2?|map|html?|md|ts)$|node_modules|/v\d+\.\d+|w3\.org", re.I)
PRIVATE = re.compile(r"e-?mail|first_?name|last_?name|sur_?name|phone|msisdn|birth|address|iban|street|customer|employee|user_?name", re.I)
SECRET = re.compile(r"password|passwd|secret|private_?key|access_?token|api_?key|credential", re.I)


def fields(o, p="", out=None, d=0):
    out = {} if out is None else out
    if isinstance(o, dict):
        for k, v in list(o.items())[:60]:
            fields(v, f"{p}.{k}", out, d + 1) if d < 5 else None
    elif isinstance(o, list):
        out[p + "[]"] = f"{len(o)} items"
        [fields(v, p + "[]", out, d + 1) for v in o[:2] if d < 5]
    else:
        out[p] = type(o).__name__ + (f"{len(o)}" if isinstance(o, str) else "")
    return out


def routes(t, d):
    by = collections.defaultdict(dict)
    for l in open(f"{d}/index.tsv"):
        k, kind, src = l.rstrip("\n").split("\t")
        try:
            s = open(f"{d}/{k}.{'html' if kind == 'page' else 'js'}", errors="replace").read()
        except OSError:
            continue
        for r in set(ROUTE.findall(s)):
            if SKIP.search(r) or not r.startswith(("/", "http")):
                r = "/" + r if re.match(r"(api|rest|bff|backend)/", r) and not SKIP.search(r) else None
            if not r:
                continue
            u = urljoin(src, r); p = urlsplit(u).path
            if t.ok(u) and not RISKY.search(p) and not ACT.search(p):
                by[urlsplit(u).hostname][u] = src
    return by


def main():
    a = [x for x in sys.argv[1:] if x != "--list"]
    t = bb.Target(a[0]); by = routes(t, a[1]); out = a[2] if len(a) > 2 else "apiopen.jsonl"
    done = {json.loads(l)["u"] for l in open(out)} if os.path.exists(out) else set()
    print(sum(map(len, by.values())), "addresses on", len(by), "hosts", f"({len(done)} done earlier)")
    if "--list" in sys.argv:
        [print(f"{len(v):4} {h} {' '.join(urlsplit(u).path for u in list(v)[:4])}"[:200]) for h, v in sorted(by.items(), key=lambda x: -len(x[1]))]
        return
    n = collections.Counter()
    def host(us):
        base = {}
        for u in [x for x in us if x not in done][:80]:
            if u in done:
                continue
            p = urlsplit(u); pre = p.path.rsplit("/", 1)[0]
            if pre not in base:  # what a made-up neighbour answers: some servers answer everything
                r = t.get(f"{p.scheme}://{p.netloc}{pre}/zz9q-none", limit=100_000); base[pre] = (r[0], r[2]) if r else None
            r = t.get(u, limit=400_000)
            if r is None:
                n["no answer"] += 1
                continue
            f = {}
            if r[0] == 200 and (not base[pre] or r[2] != base[pre][1]):
                try:
                    o = json.loads(r[2]); f = fields(o) if isinstance(o, (dict, list)) and o else {}
                except ValueError:
                    pass
            names = " ".join(f); tag = "SECRET-LIKE" if SECRET.search(names) else "PERSONAL-LIKE" if PRIVATE.search(names) else "data" if f else ""
            n[tag or str(r[0])] += 1
            if tag:
                print(f"{tag:13} {u} {len(r[2])}B {' '.join(f'{k}:{v}' for k, v in list(f.items())[:14])}"[:420], flush=True)
            with open(out, "a") as w:
                w.write(json.dumps({"u": u, "s": r[0], "tag": tag, "b": len(r[2]), "f": list(f)[:60]}) + "\n")
            if tag == "PERSONAL-LIKE":
                print(f"              stopped on {p.netloc}: look at the field names by hand first", flush=True)
                return
    g = collections.defaultdict(list)
    for h, v in by.items():
        g[bb.group(h)].append(v)
    with cf.ThreadPoolExecutor(12) as ex:
        for j in [ex.submit(lambda vs: [host(v) for v in vs], vs) for vs in g.values()]:
            j.result()
    print("total:", dict(n))


if __name__ == "__main__":
    main()
