#!/usr/bin/env python3
"""NS and MX records of every existing name (from dnsall.py output): lists where they point. Usage: nsmx.py a.jsonl OUT.jsonl [rate]"""
import asyncio, json, sys, time
import dns.asyncquery, dns.message, dns.rcode, dns.rdatatype as T
RES = ["1.1.1.1", "8.8.8.8", "1.0.0.1", "8.8.4.4"]; rate = float(sys.argv[3]) if len(sys.argv) > 3 else 20; nxt = 0
names = [d["n"] for d in map(json.loads, open(sys.argv[1])) if d["rc"] == "NOERROR" and not d.get("c")]
async def ask(n, t, r):
    global nxt
    at = max(time.monotonic(), nxt); nxt = at + 1 / rate; await asyncio.sleep(max(0, at - time.monotonic()))
    try: return await dns.asyncquery.udp(dns.message.make_query(n, t), r, timeout=5, ignore_unexpected=True, ignore_errors=True)
    except Exception: return None
async def main():
    sem = asyncio.Semaphore(100); bad = 0
    with open(sys.argv[2], "w") as f:
        async def go(i, n, t):
            nonlocal bad
            async with sem:
                for k in range(3):
                    r = await ask(n, t, RES[(i + k) % 4])
                    if r and dns.rcode.to_text(r.rcode()) == "NOERROR": break
                else: bad += 1; f.write(json.dumps({"n": n, "t": t, "v": None}) + "\n"); return
                v = [x.to_text().split()[-1].rstrip(".").lower() for s in r.answer if s.rdtype == T.from_text(t) for x in s]
                if v: f.write(json.dumps({"n": n, "t": t, "v": v}) + "\n")
        await asyncio.gather(*(go(i, n, t) for i, (n, t) in enumerate((n, t) for n in names for t in ("NS", "MX"))))
    print("done", len(names), "names,", bad, "failed lookups")
asyncio.run(main())
