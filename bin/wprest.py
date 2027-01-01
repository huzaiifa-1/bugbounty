#!/usr/bin/env python3
"""WordPress: which plugin API routes may a visitor use? Reads the published route lists and asks OPTIONS for each route; the Allow header names the methods this caller may use.
Nothing is created or changed: no POST, PUT or DELETE is sent, and number parts of a route become 2147483646.
Usage: base URLs on stdin | wprest.py targets/x/scope.txt [--all]     (--all also shows routes open for reading)
A writing method in Allow is a LEAD: contact forms, consent logs and carts are meant to be open. Read the plugin, then test with our own record."""
import json, re, sys, urllib.request
import bb

CORE = re.compile(r"^/(oembed|wp/v2|wp-site-health|wp-block-editor|wp-abilities|batch)")
NS = "wp/v2 gf/v2 yoast/v1 wpml/v1 wpml/tm/v1 wpml/ate/v1 acf/v3 redirection/v1 contact-form-7/v1 elementor/v1 wc/v3 wc/store/v1 jetpack/v4 wordfence/v1 wpforms/v1 mcp/v1 borlabs-cookie/v1 complianz/v1".split()


def main():
    t = bb.Target(sys.argv[1]); every = "--all" in sys.argv
    def options(u):  # same opener and limits as every other request
        import time
        g = bb.group(bb.split(u)[0])
        with t._lock: at = max(time.monotonic(), t._next.get(g, 0)); t._next[g] = at + 1 / bb.RPS
        time.sleep(max(0, at - time.monotonic()))
        try: r = bb._opener.open(urllib.request.Request(u, method="OPTIONS", headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64)", **t.headers}), timeout=12)
        except urllib.error.HTTPError as e: r = e
        except Exception: return None, ""
        return r.status, r.headers.get("Allow") or ""
    for u in bb.lines():
        u = u.rstrip("/")
        if not t.ok(u): continue
        routes, src = {}, ""
        for base in (u + "/wp-json", u + "/index.php?rest_route="):
            for ns in [""] + NS:
                if ns and src == "full list": break
                r = t.get(f"{base}/{ns}", limit=6_000_000)
                try: d = json.loads(r[2]) if r and r[0] == 200 else {}
                except ValueError: d = {}
                if isinstance(d, dict) and d.get("routes"): routes |= d["routes"]; src = src or ("single lists" if ns else "full list"); root = base
            if routes: break
        if not routes: print(f"{u}: no route list visible. NOT a clean result"); continue
        mine = {r: v for r, v in routes.items() if not CORE.search(r) and r.count("/") > 2}; lost = n = 0
        out = []
        for r in mine:
            p = r
            while (q := re.sub(r"\(\?P<\w+>(?:[^()]|\([^()]*\))*\)", "2147483646", p)) != p: p = q
            if re.search(r"[()\[\]\\*+?|]", p): lost += 1; continue
            s, a = options(root + p); n += 1; M = {m.strip() for m in a.split(",") if m.strip()}
            if s is None or s in (403, 405, 429) or s >= 500: lost += 1
            elif M & {"POST", "PUT", "PATCH", "DELETE"}: out.append(r); print(f"  OPEN-WRITE {','.join(sorted(M))} {u}{r} args {[x for e in mine[r].get('endpoints', []) for x in e.get('args', {})][:8]}")
            elif M and every: print(f"  open-read {u}{r}")
        print(f"{u}: {src}, {len(routes)} routes, {len(mine)} from plugins, {n} asked, {len(out)} open for writing, {lost} without an answer")


if __name__ == "__main__": main()
