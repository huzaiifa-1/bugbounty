#!/usr/bin/env python3
"""MCP servers (tools for AI assistants): does one list its tools without a login, and is its client registration guarded?
Usage: base URLs on stdin | mcp.py targets/x/scope.txt      (modern.py writes the hosts to recon/signals.auto.txt as "mcp")
Lists names only: no tool is called, no client is registered. An open list is a LEAD: some servers are public on purpose."""
import concurrent.futures as cf, collections, json, re, sys
from urllib.parse import quote, urlsplit
import bb

A = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
rpc = lambda m, i, p=None: json.dumps({"jsonrpc": "2.0", "id": i, "method": m, **({"params": p} if p else {})}).encode()
INIT = rpc("initialize", 1, {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "sectest", "version": "1"}})
OUTSIDE = "https://zq-canary.example.com/cb"


def js(r):
    for s in re.findall(r"^data: ?(.*)$", r[2], re.M) or [r[2]]:
        try: d = json.loads(s)
        except ValueError: continue
        if isinstance(d, dict) and ("result" in d or "error" in d or "issuer" in d): return d
    return {}


def one(t, u):
    u = u.rstrip("/"); state = "no MCP answer"
    for p in ("/mcp", "/", "/sse", "/api/mcp"):
        r = t.get(u + p, data=INIT, headers=A, limit=200_000)
        if not r: state = "no answer"; continue
        if r[0] in (401, 403): state = f"login needed ({r[0]})" if r[0] == 401 or "www-authenticate" in str(r[1]).lower() else "blocked, NOT clean"; break
        res = js(r).get("result") or {}
        if not res.get("protocolVersion"): continue
        h = {**A, "MCP-Protocol-Version": res["protocolVersion"]}
        if s := r[1].get("Mcp-Session-Id"): h["Mcp-Session-Id"] = s
        t.get(u + p, data=b'{"jsonrpc":"2.0","method":"notifications/initialized"}', headers=h); names = {}
        for m, k in (("tools/list", "tools"), ("resources/list", "resources"), ("prompts/list", "prompts")):
            x = t.get(u + p, data=rpc(m, 2), headers=h, limit=900_000); names[k] = [str(z.get("name")) for z in ((js(x).get("result") or {}).get(k) or [])] if x else []
        state = f"OPEN: {sum(map(len, names.values()))} entries"
        if any(names.values()): t.finding("MCP-AUTH", "P3", u + p, f"lists without a login: {json.dumps(names)[:400]}", "public on purpose? Read what the tools do; ask before calling any, even a reading one")
        break
    d = js(t.get(f"{u}/.well-known/oauth-authorization-server", limit=60_000) or (0, {}, ""))
    az = d.get("authorization_endpoint") or ""
    if d.get("registration_endpoint") and az and t.ok(az):  # a made-up client and an outside callback: which one is refused first?
        r = t.get(f"{az}?response_type=code&client_id=zq-not-registered&redirect_uri={quote(OUTSIDE, safe='')}&state=zq&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256", limit=6000)
        loc = (r and r[1].get("Location")) or ""
        if r and r[0] in (301, 302, 303, 307) and urlsplit(loc).hostname != urlsplit(az).hostname and "error=" not in loc:
            state += "; PASSES ON an unknown client with an outside callback"
            t.finding("OAUTH-DCR", "P3", az, f"made-up client and outside callback are sent on to {urlsplit(loc).hostname}", "check that the callback is really used: does the next login server keep its own fixed list? Is there a consent page?")
        else: state += "; callback list is fixed" if r and re.search(r"redirect", r[2], re.I) else "; registration open, callback rule not visible (ask before registering)"
    return state


def main():
    if len(sys.argv) != 2: sys.exit(__doc__)
    t = bb.Target(sys.argv[1]); U = [u for u in dict.fromkeys(x.rstrip("/") for x in bb.lines()) if t.ok(u)]; n = collections.Counter()
    with cf.ThreadPoolExecutor(8) as ex:
        for u, s in zip(U, ex.map(lambda u: one(t, u), U)): print(f"{u}: {s}", flush=True); n[re.split(r"[:;(]", s)[0].strip()] += 1
    print("total:", len(U), dict(n)); t.ran("MCP-AUTH OAUTH-DCR", f"{len(U)} servers {dict(n)}", U)


if __name__ == "__main__": main()
