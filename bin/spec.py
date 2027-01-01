#!/usr/bin/env python3
"""API description (OpenAPI 3, Swagger 2; JSON or YAML) against reality: which reads answer without the login the description asks for?
Usage: spec.py targets/x/scope.txt SPEC_URL_OR_FILE [--base https://host/v1] [--as private/roles/b.txt ...] [--list]
GET only, one each, never an address that looks like an action. Needed ids: the example in the description is NOT used (it may be somebody's); an impossible id is sent instead.
  OPEN   data without the login that the description asks for
  LOOKUP protected, but the impossible id gets 404 where its neighbours ask for a login: the login is not checked first, try our own record
Writes are listed in writes-spec.txt for hand tests. Field names only, never values."""
import argparse, collections, json, pathlib, re, sys
from urllib.parse import quote, urlencode, urljoin, urlsplit
import bb
from apiopen import ACT, PRIVATE, SECRET, fields
from inject import RISKY
from roles import headers

FAKE = {"integer": "2147483646", "number": "2147483646", "uuid": "99999999-9999-4999-8999-999999999999", "date": "2026-01-01", "date-time": "2026-01-01T00:00:00Z", "boolean": "false"}


def read(t, src):
    if re.match(r"https?://", src):
        r = t.get(src, limit=15_000_000)
        if not r or r[0] != 200: sys.exit(f"no description there: {r[0] if r else 'no answer'}")
        text = r[2]
    else: text = pathlib.Path(src).read_text()
    try: return json.loads(text)
    except ValueError:
        import yaml
        return yaml.safe_load(text)


def deref(d, x, n=0):
    while isinstance(x, dict) and "$ref" in x and n < 9:
        y = d
        for k in str(x["$ref"]).removeprefix("#/").split("/"): y = y.get(k.replace("~1", "/").replace("~0", "~"), {}) if isinstance(y, dict) else {}
        x = y; n += 1
    return x if isinstance(x, dict) else {}


def ops(d, base):
    """(method, address, needs login, has ids, path shape)"""
    for p, item in (d.get("paths") or {}).items():
        item = deref(d, item)
        for m in ("get", "post", "put", "patch", "delete"):
            o = item.get(m)
            if not isinstance(o, dict): continue
            sec = o.get("security", d.get("security")); need = bool(sec) and {} not in sec; url, qs, ids = p, {}, "{" in p
            for a in [deref(d, a) for a in [*(item.get("parameters") or []), *(o.get("parameters") or [])]]:
                s = {**deref(d, a.get("schema") or {}), **{k: a[k] for k in ("type", "format", "enum", "default") if k in a}}; ty = s.get("type"); ty = ty[0] if isinstance(ty, list) and ty else ty
                v = str((s.get("enum") or [None])[0] or FAKE.get(s.get("format")) or FAKE.get(ty) or "zz9q-none")
                if a.get("in") == "path": url = url.replace("{%s}" % a.get("name"), quote(v, safe=""))
                elif a.get("in") == "query" and a.get("required"): qs[a["name"]] = str(s["default"]) if "default" in s else v
            yield m.upper(), base.rstrip("/") + re.sub(r"\{[^}]+\}", "zz9q-none", url) + ("?" + urlencode(qs) if qs else ""), need, ids, p


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("scope"); a.add_argument("spec"); a.add_argument("--base"); a.add_argument("--as", dest="roles", action="append", default=[]); a.add_argument("--list", action="store_true"); a.add_argument("--max", type=int, default=300); a = a.parse_args()
    t = bb.Target(a.scope); d = read(t, a.spec); web = a.spec if "://" in a.spec else ""
    if not isinstance(d, dict) or not d.get("paths"): sys.exit("this is not an OpenAPI or Swagger description")
    base = a.base or (urljoin(web, re.sub(r"\{(\w+)\}", lambda m: str(((d["servers"][0].get("variables") or {}).get(m[1]) or {}).get("default", "")), d["servers"][0].get("url", "/"))) if d.get("servers") else f"{(d.get('schemes') or ['https'])[0]}://{d['host']}{d.get('basePath', '')}" if d.get("host") else urljoin(web, d.get("basePath") or "/"))
    if not t.ok(base): sys.exit(f"the API address is out of scope or unknown: {base or '(none)'}; give --base")
    O = list(ops(d, base)); W = sorted({f"{m} {u.split('?')[0]}{'' if n else '   <- description asks for NO login'}" for m, u, n, *_ in O if m != "GET"}); (t.dir / "writes-spec.txt").write_text("\n".join(W) + "\n")
    G = [o for o in O if o[0] == "GET" and t.ok(o[1])]; act = [o for o in G if RISKY.search(o[4]) or any(ACT.fullmatch(w) for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+", re.sub(r"\{[^}]+\}", "", o[4])))]; G = [o for o in G if o not in act]; n = collections.Counter()
    print(f"{len(O)} operations at {base}: {len(G)} reads to ask, {len(act)} reads with an action-like name NOT sent, {len(W)} writes by hand, {sum('NO login' in w for w in W)} of them without login in the description")
    if a.list: [print("GET", u, "login" if nd else "open") for _, u, nd, *_ in G]; return
    who = {"signed-out": {}, **{pathlib.Path(f).stem: headers(f) for f in a.roles}}; rows = []; made = t.get(base.rstrip("/") + "/zz9q-none", limit=50_000)
    for _, u, need, ids, p in G[:a.max]:
        st = {}
        for w, h in who.items():
            r = t.get(u, headers={"Accept": "application/json", **h}, limit=400_000); st[w] = r[0] if r else 0
            if not r or r[0] in (429, 503): n["no answer or limited"] += 1; continue
            f = {}
            if r[0] == 200 and not (made and made[2] == r[2]):
                try: o = json.loads(r[2]); f = fields(o) if isinstance(o, (dict, list)) and o else {}
                except ValueError: pass
            names = " ".join(f); tag = "SECRET-LIKE" if SECRET.search(names) else "PERSONAL-LIKE" if PRIVATE.search(names) else ""
            if w != "signed-out": print(f"{w:10} {r[0]} {u} {tag} {' '.join(list(f)[:10])}"[:300]) if f and tag else None
            elif f and need: n["OPEN"] += 1; print(f"OPEN       {u} {tag} {' '.join(list(f)[:12])}"[:400]); t.finding("API-SPECGAP", "P2" if tag else "P4", u.split("?")[0], f"description asks for a login, answer 200 without one; fields: {' '.join(list(f)[:10])}", "is the data private? ask once more, then with our own record")
            elif f and tag: n["open by design"] += 1; print(f"by design  {u} {tag}: the description itself asks for no login")
        rows.append((u, need, ids, st["signed-out"]))
    shut = sum(s in (401, 403) for *_, s in rows)
    for u, need, ids, s in rows:
        if need and ids and s == 404 and shut: n["LOOKUP"] += 1; print(f"LOOKUP     {u}: 404 without a login, {shut} neighbours answer 401 or 403")
        n[f"status {s}"] += 1
    t.ran("API-SPECGAP API-SPEC", f"{len(rows)} reads from the description, {dict(n)}", rows); print("total:", dict(n), "| over the limit, NOT tested:", max(0, len(G) - a.max))


if __name__ == "__main__":
    main()
