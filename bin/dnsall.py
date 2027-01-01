#!/usr/bin/env python3
"""Look up every in-scope name once, slowly, and keep the full answer: aliases, addresses, failures. Skips names whose parent does not exist.
Usage: names on stdin | dnsall.py targets/x/scope.txt OUT.jsonl [lookups per second, default 20]. Can be restarted: finished names are kept.
Some servers wrongly deny a parent that has children: rerun names below such parents with NOPRUNE=1."""
import asyncio, json, os, sys, time
import dns.asyncquery, dns.flags, dns.message, dns.rcode, dns.rdatatype as T
import bb

RES = ["1.1.1.1", "8.8.8.8", "1.0.0.1", "8.8.4.4"]
t, out, rate = bb.Target(sys.argv[1]), sys.argv[2], float(sys.argv[3]) if len(sys.argv) > 3 else 20
done = {}
if os.path.exists(out):
    for l in open(out):
        d = json.loads(l); done[d["n"]] = d
nxt = 0.0


async def ask(name, typ, res):
    global nxt
    at = max(time.monotonic(), nxt); nxt = at + 1 / rate
    await asyncio.sleep(max(0, at - time.monotonic()))
    try:
        r = await dns.asyncquery.udp(dns.message.make_query(name, typ), res, timeout=5, ignore_unexpected=True, ignore_errors=True)
        if r.flags & dns.flags.TC:
            r = await dns.asyncquery.tcp(dns.message.make_query(name, typ), res, timeout=6)
        return r
    except Exception:
        return None


async def one(n, i, f):
    d = {"n": n, "rc": "TIMEOUT"}
    for k in range(3):  # a failure must repeat on other resolvers; so must "does not exist"
        r = await ask(n, "A", RES[(i + k) % 4])
        rc = dns.rcode.to_text(r.rcode()) if r else "TIMEOUT"
        if r and (rc == "NOERROR" or (rc == "NXDOMAIN" and d["rc"] == "NXDOMAIN")) or k == 2:
            d["rc"] = rc
            if r:
                d["c"] = [x.target.to_text().rstrip(".").lower() for s in r.answer if s.rdtype == T.CNAME for x in s]
                d["a"] = [x.address for s in r.answer if s.rdtype == T.A for x in s]
                d["soa"] = [s.name.to_text().rstrip(".").lower() for s in r.authority if s.rdtype == T.SOA]
                d["ede"] = [str(o)[:120] for o in r.options][:2]
            break
        d["rc"] = rc
    if d["rc"] == "TIMEOUT" and await ask("example.com", "A", "1.1.1.1") is None and await ask("example.org", "A", "8.8.8.8") is None:
        while await ask("example.com", "A", "1.1.1.1") is None:  # our own line is down: wait, then ask again
            await asyncio.sleep(10)
        return await one(n, i, f)
    done[n] = d
    f.write(json.dumps(d) + "\n"); f.flush()


async def main():
    names = {n.strip(".").lower().removeprefix("*.") for n in bb.lines()}
    base = [p for _, p, _ in t.allow if p]
    roots = {b.removeprefix("*.") for b in base}
    want = set()
    for n in names:
        q = n.split(".")
        for i in range(len(q)):  # parents too: they may hold a broken delegation nobody listed
            p = ".".join(q[i:])
            if p in roots: want.add(p); break
            if t.ok(p): want.add(p)
    skip = 0
    with open(out, "a") as f:
        for depth in sorted({n.count(".") for n in want}):
            lvl = []
            for n in sorted(x for x in want if x.count(".") == depth and x not in done):
                p = done.get(n.split(".", 1)[1])
                if not os.environ.get("NOPRUNE") and p and p["rc"] == "NXDOMAIN" and not p.get("c") or not os.environ.get("NOPRUNE") and p and p["rc"] == "PRUNED":
                    done[n] = {"n": n, "rc": "PRUNED"}; skip += 1
                else:
                    lvl.append(n)
            print(time.strftime("%T"), "depth", depth, "look up", len(lvl), "skipped so far", skip, flush=True)
            sem = asyncio.Semaphore(120)
            async def go(i, n):
                async with sem: await one(n, i, f)
            await asyncio.gather(*(go(i, n) for i, n in enumerate(lvl)))
    print("done", len(want), "names")


asyncio.run(main())
