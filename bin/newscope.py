#!/usr/bin/env python3
"""New programs and new scope on HackerOne, Bugcrowd, Intigriti and YesWeHack: being early is the best protection against duplicates.
  newscope.py              download public program lists, show what paying programs added since the last run
  newscope.py best [N]     paying programs worth a look: open, web or API scope, wildcard, newest scope first
Data: github.com/arkadiyt/bounty-targets-data (public programs only). Nothing is sent to any target. Read the live policy before testing."""
import concurrent.futures as cf, datetime, json, pathlib, re, sys, urllib.request

I = pathlib.Path(__file__).resolve().parent.parent / "intel"; S = I / "scope.json"
SRC = "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/{}_data.json"
WEB = re.compile(r"url|web|api|wildcard|domain|other", re.I)


def load(p):
    with urllib.request.urlopen(urllib.request.Request(SRC.format(p), headers={"User-Agent": "Mozilla/5.0"}), timeout=45) as r: L = json.load(r)
    out = {}
    for d in L:
        mx = d.get("max_payout") or d.get("max_bounty") or 0; mx = mx.get("value", 0) if isinstance(mx, dict) else mx; T = (d.get("targets") or {}).get("in_scope") or []
        if p == "hackerone":
            pay, opened, key = d.get("offers_bounties"), d.get("submission_state") == "open", d["handle"]; T = [x for x in T if x.get("eligible_for_bounty")]
        else: pay, opened, key = bool(mx), d.get("status", "open") == "open" and not d.get("disabled"), d.get("handle") or d.get("id") or d["url"].rstrip("/").split("/")[-1]
        A = sorted({(x.get("asset_identifier") or x.get("endpoint") or x.get("target") or "").strip()[:140] for x in T if WEB.search(x.get("asset_type") or x.get("type") or "")} - {""})
        out[f"{p}:{key}"] = {"name": d["name"].strip(), "url": d.get("url") or f"https://yeswehack.com/programs/{key}", "pay": bool(pay), "open": bool(opened), "max": mx, "assets": A}
    if len(out) < 20: raise ValueError(f"{p}: only {len(out)} programs, list looks broken")
    return out


def main():
    today = str(datetime.date.today()); old = json.loads(S.read_text()) if S.exists() else {}; now, bad = {}, []
    P = ("hackerone", "bugcrowd", "intigriti", "yeswehack")
    with cf.ThreadPoolExecutor(4) as ex:
        for p, j in {p: ex.submit(load, p) for p in P}.items():
            try: now.update(j.result())
            except Exception as e: bad.append(p); print(f"WARNING {p} not read ({e}); its old list is kept"); now.update({k: v for k, v in old.items() if k.startswith(p + ":")})
    for k, v in now.items():
        o = old.get(k); v["since"] = (o or {}).get("since", {}); v["first"] = o["first"] if o else (today if old else "baseline")
        v["since"] = {a: v["since"].get(a) or (today if old else "baseline") for a in v["assets"]}
    I.mkdir(exist_ok=True); S.write_text(json.dumps(now)); L = [(k, v) for k, v in now.items() if v["pay"] and v["open"] and v["assets"]]
    if sys.argv[1:2] == ["best"]:
        def key(kv): v = kv[1]; d = max(x for x in v["since"].values()) if any(x != "baseline" for x in v["since"].values()) else ""; return (d if d != "baseline" else "", any("*" in a for a in v["assets"]), min(len(v["assets"]), 40), v["max"] or 0)
        for k, v in sorted(L, key=key, reverse=True)[:int(sys.argv[2]) if len(sys.argv) > 2 else 25]: print(f"{k:42} max {v['max'] or '?':>7} | {len(v['assets']):3} web assets, {sum('*' in a for a in v['assets'])} wildcard | {v['url']}")
        return
    if not old: print(f"baseline saved: {len(now)} programs, {len(L)} paying and open. Changes show from the next run."); return
    n = 0
    for k, v in sorted(L, key=lambda x: -(x[1]["max"] or 0)):
        new = [a for a in v["assets"] if a not in (old.get(k) or {}).get("assets", [])]
        if new: n += 1; print(f"{'NEW PROGRAM' if k not in old else 'NEW SCOPE  '} {k} max {v['max'] or '?'} {v['url']}\n    " + ", ".join(new[:12]) + (f" and {len(new) - 12} more" if len(new) > 12 else ""))
    print(f"{n} paying programs changed since the last run" + (f"; NOT checked: {', '.join(bad)}" if bad else ""))


if __name__ == "__main__":
    main()
