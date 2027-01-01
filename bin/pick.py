#!/usr/bin/env python3
"""Choose pages, scripts and parameters for deep2.sh from saved recon files. Sends nothing.
Usage (inside recon/): pick.py scope.txt [shards]"""
import collections, json, os, re, sys, zlib
from urllib.parse import parse_qsl, urlsplit
import bb, params
from inject import RISKY

t = bb.Target(sys.argv[1])
third = {w for l in open("thirdparty.tsv") for w in re.findall(r"[\w.-]+\.\w+", l.split("\t")[0].lower())} if os.path.exists("thirdparty.tsv") else set()
PRIVATE = re.compile(r"/a/|[\w-]{24,}|%40|@|/(trck|click|t|u)/", re.I)  # personal or one-time links are never opened


def ok(u):
    try:
        p = urlsplit(u)
        return u.startswith("http") and t.ok(u) and p.hostname.lower() not in third and not RISKY.search(p.path) and not re.search(r"restart|/start|switchUser", u)
    except ValueError:
        return False


def urls():
    for l in open("katana.jsonl"):
        try:
            d = json.loads(l)
        except ValueError:
            continue
        r = d.get("response") or {}
        yield d["request"]["endpoint"], str(r.get("status_code")), str((r.get("headers") or {}).get("Content-Type") or (r.get("headers") or {}).get("content_type") or "")
    for f in ("passive/cc.jsonl",):
        for l in open(f) if os.path.exists(f) else []:
            try:
                d = json.loads(l)
            except ValueError:
                continue
            yield d.get("url", ""), str(d.get("status")), str(d.get("mime"))


if len(sys.argv) < 3:
    pages, js, names, seen = collections.defaultdict(list), collections.defaultdict(list), collections.Counter(), set()
    for u in map(str.strip, open("uniq.txt")):
        if ok(u):
            pages[urlsplit(u).hostname].append(u)
    for u, st, ct in urls():
        if not ok(u):
            continue
        p = urlsplit(u)
        for k, _ in parse_qsl(p.query, keep_blank_values=True):
            names[k] += 1
        b = u.split("?")[0].split("#")[0]
        if p.path.endswith(".js"):
            if b not in js[p.hostname] and len(js[p.hostname]) < 25:
                js[p.hostname].append(b)
        elif st == "200" and not params.STATIC.search(p.path) and not re.search(r"\.(txt|pdf|xml|crl|ics|json|zip)$", p.path) and not PRIVATE.search(p.path):
            k = (p.hostname, params.shape(p.path))
            if k not in seen and len(pages[p.hostname]) < 6:
                seen.add(k); pages[p.hostname].append(b)
    open("d2.pages.txt", "w").write("".join(u + "\n" for v in pages.values() for u in v))
    open("d2.js.txt", "w").write("".join(u + "\n" for v in js.values() for u in v))
    open("d2.names.txt", "w").write("".join(k + "\n" for k, _ in names.most_common(120)))
    print(sum(map(len, pages.values())), "pages on", len(pages), "hosts,", sum(map(len, js.values())), "scripts")
else:
    done, rows = set(), []
    if os.path.exists("../inject.jsonl"):
        for l in open("../inject.jsonl"):
            d = json.loads(l)
            if d["state"].startswith(("clean", "CANDIDATE")):
                done.add(d["where"])
    seen, per = set(), collections.Counter()
    def add(rank, cls, name, ep, u):
        p = urlsplit(u); w = f"{p.netloc}{params.shape(p.path)} [{name}]"
        if not ok(u) or w in seen or f"{p.netloc}{p.path} [{name}]" in done or per[p.hostname] >= 25 or PRIVATE.search(p.path):
            return
        if any(len(v) > 40 or "@" in v for _, v in parse_qsl(p.query)):  # may be someone's session or address
            return
        seen.add(w); per[p.hostname] += 1; rows.append((bb.group(p.hostname), f"{rank}\t{cls}\tGET\t{name}\t{ep}\t-\t{u}\n"))
    for f in ("hidden.tsv", "params.tsv"):
        for l in list(open(f))[1:]:
            r, c, m, n, ep, _, u = l.rstrip("\n").split("\t")
            if m == "GET" and n in dict(parse_qsl(urlsplit(u).query, keep_blank_values=True)):
                add(r, c, n, ep, u)
    for u, st, ct in urls():
        for k, v in parse_qsl(urlsplit(u).query, keep_blank_values=True) if st == "200" else []:
            if not params.NOISE.search(k):
                r = params.classify(k, v); add(r[0], r[1], k, u.split("?")[0], u)
    rows.sort(key=lambda x: x[1][0])
    f = [open(f"d2.inj.{i}.tsv", "w") for i in range(5)]
    [x.write("rank\tclass\tmethod\tparam\tendpoint\ttests\texample\n") for x in f]
    for g, l in rows:
        f[zlib.crc32(str(g).encode()) % 5].write(l)
    print(len(rows), "parameters to test on", len(per), "hosts")
