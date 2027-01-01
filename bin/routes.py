#!/usr/bin/env python3
"""Addresses inside saved scripts, and which ones are new since the last run (new features have had the fewest testers).
Usage: routes.py targets/NAME [--all]     run bin/jsgrab.py again first. Sends nothing."""
import collections, datetime, json, pathlib, re, sys

HOT = [("admin or internal", r"admin|internal|staff|backoffice|impersonat|debug|sudo|superuser"), ("money", r"pay|invoice|refund|credit|coupon|checkout|billing|payout"), ("accounts and rights", r"invite|member|role|permission|sso|token|session|password|email|mfa|passkey"), ("files and fetching", r"upload|export|import|download|webhook|proxy|preview|render|pdf|fetch"), ("AI", r"\bai\b|chat|assistant|copilot|agent|prompt|mcp")]
RX = re.compile(r"""["'`]((?:https?://[\w.-]+)?/(?:[\w.~-]+|\$\{[^}]{1,40}\}|:\w+|\{\w+\})(?:/(?:[\w.~-]+|\$\{[^}]{1,40}\}|:\w+|\{\w+\}))*/?)(?:\?[^"'`]{0,80})?["'`]""")
BAD = re.compile(r"\.(m?js|css|png|jpe?g|svg|gif|woff2?|ico|map|html?|json|md|tsx?|vue)$|^/(\w{1,2}|[a-z]+/[a-z]+;.*)$|node_modules|w3\.org|^/[-.\d/]+$")
T = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else sys.exit(__doc__)); D = T / "recon/jsall"; D = D if D.is_dir() else T / "recon/js"
now = set()
for f in D.rglob("*"):
    if f.is_file() and f.suffix not in (".tsv", ".gz") and f.stat().st_size < 20_000_000:
        for r in RX.findall(f.read_text(errors="replace")):
            r = re.sub(r"\$\{[^}]*\}|:\w+(?=/|$)|\{\w+\}", "{}", r) if not r.startswith("http") else r
            if 4 < len(r) < 160 and not BAD.search(r): now.add(r)
S = T / "recon/routes.json"; old = json.loads(S.read_text()) if S.exists() else {}; today = str(datetime.date.today()); new = now - set(old)
if not now: sys.exit(f"no addresses found in {D}: run jsgrab.py first; this is not a clean result")
S.write_text(json.dumps({**old, **{r: today for r in new}})); show = now if "--all" in sys.argv or not old else new
print(f"{len(now)} addresses in scripts, {'first run' if not old else f'{len(new)} new since the last run'}")
left = set(show)
for name, rx in HOT:
    h = sorted(r for r in left if re.search(rx, r, re.I)); left -= set(h)
    if h: print(f"\n{name}: {len(h)}\n  " + "\n  ".join(h[:25]) + (f"\n  ... {len(h) - 25} more in recon/routes.json" if len(h) > 25 else ""))
print(f"\nother: {len(left)}")
