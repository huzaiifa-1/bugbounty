#!/usr/bin/env python3
"""Find addresses that hand out a token or session without login. This found our two best reports.
Usage: authroutes.py targets/x/scope.txt targets/x/recon/jsall [--limit 300] [--list]
Reads JavaScript saved by jsgrab.py, collects routes named like token, session, cookie, credential, sas,
and sends one logged-out GET to each. --list only prints them. Values are masked; nothing found is ever used.
"""
import argparse, base64, collections, concurrent.futures as cf, json, pathlib, re
from urllib.parse import urljoin, urlsplit
import bb

WORD = r"token|session|cookie|credential|\bsas|sasurl|apikey|api-key|accesskey|impersonat|delegat|guest|anonymous|bootstrap|whoami|userinfo|negotiate"
ROUTE = re.compile(r"""["'`]((?:https?://[a-z0-9.-]+)?/?[a-z0-9_./-]{2,90})["'`?]""", re.I)
SKIP = re.compile(r"logout|signout|revoke|delete|remove|refresh|invalidate|reset|\.(js|css|png|svg|json|html|map|d\.ts)$|node_modules|polic(y|ies)|legal|consent|^\.|//.*//", re.I)
JWT = re.compile(r"eyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]*")
KEYS = re.compile(r'"(access_?token|id_?token|refresh_?token|token|sessionid|session|cookie|sas\w*|password|secret|client_?secret|accountkey|connectionstring)"\s*:\s*"([^"]{16,})"', re.I)
PUBLIC = re.compile(r"xsrf|csrf|nonce|correlation|ARRAffinity|__cf|_ga|incap|visid|awsalb|ak_bmsc|bm_|locale|lang", re.I)


def look(r):
    """What the answer hands out, masked."""
    out, (st, h, b) = [], r
    for m in JWT.findall(b)[:2]:
        try:
            p = m.split(".")[1]
            c = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
            out.append(f"JWT, claims {sorted(c)[:14]}, exp {c.get('exp')}")
        except Exception:
            out.append("JWT-like text")
    out += [f"field {k} ({len(v)} characters)" for k, v in KEYS.findall(b)[:4] if not JWT.search(v)]
    if re.search(r"[?&]sig=[\w%]{20,}", b):
        out.append("signed storage link")
    weak = [c.split("=")[0] for c in h.get_all("Set-Cookie") or [] if not PUBLIC.search(c.split("=")[0]) and len(c.split(";")[0]) > 30]
    return out, weak


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("scope")
    a.add_argument("jsdir")
    a.add_argument("--limit", type=int, default=300)
    a.add_argument("--list", action="store_true")
    a = a.parse_args()
    t, d, src, urls = bb.Target(a.scope), pathlib.Path(a.jsdir), collections.defaultdict(set), collections.Counter()
    for l in open(d / "index.tsv"):
        k, _, u = l.rstrip("\n").split("\t", 2)
        src[k].add(f"{urlsplit(u).scheme}://{urlsplit(u).netloc}/")
    for f in d.iterdir():
        if f.stem in src and f.suffix != ".tsv":
            for r in set(ROUTE.findall(f.read_text(errors="replace"))):
                if "/" in r and re.search(WORD, r, re.I) and not SKIP.search(r):
                    urls.update(u for b in sorted(src[f.stem])[:3] if t.ok(u := urljoin(b, r)))
    todo = [u for u, _ in urls.most_common()]
    print(f"{len(todo)} token-like routes in scope" + (f"; {len(todo) - a.limit} over --limit are NOT checked" if len(todo) > a.limit else ""))
    if a.list:
        return print("\n".join(todo), flush=True)
    n = collections.Counter()
    with cf.ThreadPoolExecutor(20) as ex:
        for u, r in zip(todo[:a.limit], ex.map(t.get, todo[:a.limit])):
            n[r[0] if r else "no answer"] += 1
            if not r or r[0] >= 400:
                continue
            strong, weak = look(r)
            if strong:
                t.finding("AUTH-MINT", "P2", u, f"status {r[0]} without login: " + "; ".join(strong), "do not use the value; read AUTH-MINT, then ask before any validity check")
            elif weak and r[0] == 200:
                print(f"look by hand: {u} sets cookie {weak}")
    print("answers:", dict(n)); t.ran("AUTH-MINT", f"{min(len(todo), a.limit)} of {len(todo)} routes, one signed-out GET each, answers {dict(n)}", n)


if __name__ == "__main__":
    main()
