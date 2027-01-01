"""Test kit for one feature, used by the scripts that bin/feature.py writes. Every case has its own control, so a hit means a difference, not a status code.
Reads: owner, second account, signed out, and a made-up id, each asked twice before anything is called a candidate.
Writes: one at a time, only when asked for, only with our own accounts and our own records."""
import json, pathlib, re, sys
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
import bb
from roles import RISKY, headers, same

ID = re.compile(r"(?<=[/=])(\d+|[0-9a-f]{8}-[0-9a-f-]{27}|[0-9a-f]{24})(?=[/?&.]|$)", re.I)
BESIDE = ("/comments", "/history", "/activity", "/files", "/export", "/members", "/share", "/preview")
GUARD = re.compile(r"etag|version|captcha|signature|nonce|csrf|xsrf|current_?password|old_?password|code|expires?|consent|hash|checksum", re.I)
EXTRA = {"role": "admin", "is_admin": True, "verified": True, "plan": "enterprise", "price": 0, "status": "approved"}
NEVER = re.compile(r"pay|checkout|purchase|withdraw|transfer|payout|refund|order|subscri|log-?out|sign-?out|delete|destroy|invite|send|notify|support|contact|ticket", re.I)


def by_hand(w):
    """Why a write must not be sent by a script, or an empty text. GraphQL has one address for everything: its operation counts too."""
    if w["method"] == "DELETE" or NEVER.search(urlsplit(w["url"]).path + " " + w.get("op", "")) or (w.get("op") and NEVER.search(w["body"])): return "touches money, other people or deletes"
    if w["body"] and not re.search(r"json|x-www-form-urlencoded", w["type"]): return "body is a file or another format"
    try: json.loads(w["body"]) if "json" in w["type"] and w["body"] else None
    except ValueError: return "body cannot be read"
    return ""


def made_up(u):
    """The same address with an id that cannot exist; None when it has no id"""
    at = u.index(urlsplit(u).netloc) + len(urlsplit(u).netloc); q = u.find("?", at); q = len(u) if q < 0 else q
    m = list(ID.finditer(u, at))  # never in the host name
    path = [x for x in m if x.start() < q]; named = [x for x in m if x.start() > q and re.search(r"(id|uuid|guid|no|num|number|ref)=$", u[:x.start()], re.I)]
    m = path or named or m  # page=1 is not the record: changing it would make a real flaw look like "same for all"
    if not m: return None
    m = m[-1]; v = "2147483646" if m[1].isdigit() else re.sub(r"[0-9a-f]", "f", m[1].lower()); return u[:m.start()] + v + u[m.end():]


class Feature:
    def __init__(self, target, name, reads, writes, check=()):
        self.T = pathlib.Path(target); self.t = bb.Target(self.T / "scope.txt"); self.name, self.reads, self.writes, self.check = name, reads, writes, check
        self.who = {n: headers(f) for n in ("a", "b") if (f := self.T / f"private/roles/{n}.txt").exists()}
        if self.who.get("a") and self.who.get("a") == self.who.get("b"): sys.exit("a.txt and b.txt are the same login")

    def ask(self, who, u, method="GET", body=None, kind="application/json", base=None):
        h = {**(base or {}), **(self.who.get(who) or {})}
        if body is not None: h["Content-Type"] = kind
        return self.t.get(u, data=body, headers=h, method=method, limit=400_000)

    def signed_in(self, res):
        """Is each login still valid? Without this an expired cookie makes everything look well protected."""
        ok = {"a": False, "b": False}
        for r in res.values():
            o = r.get("out")
            for w in ok:
                x = r.get(w)
                if x and x[0] == 200 and (not o or o[0] != 200 or same(x[2], o[2]) < .9): ok[w] = True
        return ok

    def run(self):
        if "a" not in self.who: sys.exit(f"save the owner's login first: {self.T}/private/roles/a.txt (lines 'Cookie: ...' or 'Authorization: ...')")
        res, skip = {}, [u for u in self.reads if RISKY.search(urlsplit(u["url"]).path)]
        for q in self.reads:
            if q in skip: continue
            u = q["url"]; res[u] = {w: self.ask(w, u, base=q["headers"]) for w in ("a", "b", "out") if w == "out" or w in self.who}
        own = {q["url"]: {w: self.ask(w, q["url"], base=q["headers"]) for w in (*self.who, "out")} for q in self.check if q["url"] not in res}  # pages that show who is signed in
        ok = self.signed_in({**own, **res}); hits = 0
        for w in self.who:
            if not ok[w]: print(f"WARNING: account {w} was not seen signed in on any page. Renew private/roles/{w}.txt: results about {w} are NOT clean")
        for q in self.reads:
            u = q["url"]
            if u not in res: continue
            r, hd = res[u], q["headers"]; a = r["a"]
            if not a or a[0] != 200: print(f"NOT TESTED  {u.split("?")[0][:150]}: the owner gets {a[0] if a else 'no answer'}"); continue
            fake = made_up(u); f = self.ask("b" if "b" in self.who else "a", fake, base=hd) if fake else None
            like = lambda x: bool(x) and x[0] == 200 and len(a[2]) > 20 and same(a[2], x[2]) > .95
            if like(f): print(f"same for all {u.split("?")[0][:150]}: a made-up id gets this answer too"); continue
            for w in ("out", "b"):
                x = r.get(w)
                if like(x):
                    if w == "b" and like(r["out"]): continue
                    if not like(self.ask(w, u, base=hd)): print(f"CHANGES     {u.split("?")[0][:150]}: {w} got it once, not twice"); continue
                    if w == "out" and not fake: print(f"open        {u.split("?")[0][:150]}: everybody may read it; private?"); continue
                    hits += 1; print(f"CANDIDATE   {u.split("?")[0][:150]}: {'signed-out visitor' if w == 'out' else 'account b'} gets the owner's answer, twice; made-up id: {f[0] if f else 'no id in address'}")
                    self.t.finding("AC-IDOR", "P2", u.split("?")[0], f"feature {self.name}: {w} reads the owner's record twice, a made-up id answers {f[0] if f else '-'}", "is the data private? prove with a fresh record that only account a knows", u)
                elif w == "b" and x and x[0] >= 400 and a[0] == 200:
                    print(f"refused     {u.split("?")[0][:150]}: {x[0]}"); hits += self.beside(u, fake, hd) if fake else 0
        self.t.ran("AC-IDOR AC-SIBLING" if "b" in self.who else "AC-IDOR", f"feature {self.name}: {len(res)} reads, {hits} candidates, logins valid {ok}", ok["a"] and ok["b"])
        print(f"total: {len(res)} reads, {hits} candidates, {len(skip)} with a risky name left for the hand, {len(self.writes)} writes: see --list")

    def beside(self, u, fake, hd):
        """The main route refuses b: do the routes next to it refuse too?"""
        n, p = 0, lambda x, s: urlunsplit(urlsplit(x)._replace(path=urlsplit(x).path.rstrip("/") + s, query=""))
        if not ID.search(urlsplit(u).path) or not re.search(r"(\d+|[0-9a-f-]{24,36})/?$", urlsplit(u).path, re.I): return 0
        for s in BESIDE:
            x = self.ask("b", p(u, s), base=hd)
            if not x or x[0] != 200 or len(x[2]) < 3: continue
            c, a = self.ask("b", p(fake, s), base=hd), self.ask("a", p(u, s), base=hd)
            if c and c[0] == 200 and same(c[2], x[2]) > .95 or not a or same(a[2], x[2]) < .95: continue
            n += 1; print(f"CANDIDATE   {p(u, s)[:150]}: open for b although {urlsplit(u).path} refuses"); self.t.finding("AC-SIBLING", "P2", p(u, s), f"feature {self.name}: main route refuses b, this one answers", "put private text of account a there, read it as b, twice", p(u, s))
        return n

    def cases(self, w):
        """{name: (who, body, type)} for one recorded write; 'same' is the control"""
        js = "json" in w["type"]; d = json.loads(w["body"]) if js and w["body"] else dict(parse_qsl(w["body"] or "", keep_blank_values=True)); C = {}
        pack = lambda x: (json.dumps(x) if js else urlencode(x)).encode(); kind = "application/json" if js else "application/x-www-form-urlencoded"
        C["same"] = ("a", pack(d), kind); C["as-b"] = ("b", pack(d), kind); C["signed-out"] = ("out", pack(d), kind)
        inner = d.get("variables") if w.get("op") and isinstance(d, dict) and isinstance(d.get("variables"), dict) else None  # GraphQL: the fields are one level down
        if inner is not None: full = d; d = inner; pack_ = pack; pack = lambda x: pack_({**full, "variables": x})
        elif w.get("op"): return C
        if isinstance(d, dict):
            for k in [k for k in d if GUARD.search(k)][:6]: C["without-" + k] = ("a", pack({q: v for q, v in d.items() if q != k}), kind); C["wrong-" + k] = ("a", pack({**d, k: "zq-wrong"}), kind)
            for k, v in EXTRA.items():
                if k not in d: C["extra-" + k] = ("a", pack({**d, k: v}), kind)
        return C

    def write(self, i, case, look):
        w = self.writes[i]; u = w["url"]
        if y := by_hand(w): sys.exit(f"{y}: do it by hand in the browser")
        C = self.cases(w)
        if case not in C: sys.exit("cases: " + " ".join(C))
        if "a" not in self.who or case == "as-b" and "b" not in self.who: sys.exit("login file is missing in private/roles/")
        who, body, kind = C[case]; look = look or next((q["url"] for q in self.reads if q["url"].split("?")[0] == u.split("?")[0]), None)
        if look and not self.t.ok(look): sys.exit("--look is out of scope")
        see = lambda: self.ask("a", look, base=w["headers"]) if look else None
        b = see(); hd = w["headers"] if case == "same" or not case.startswith("signed") else {}; r = self.ask(who, u, w["method"], body, kind, hd); n = see()
        print(f"{case}: {w['method']} {u.split('?')[0]} as {who} -> {r[0] if r else 'no answer'}" + (f", {len(r[2])} characters" if r else ""))
        if not look: print("no page to compare: give --look URL (a page where the owner sees this record)")
        elif not b or not n or b[0] != 200: print(f"the owner cannot read {look}: effect unknown")
        else: print("the owner's page CHANGED" if same(b[2], n[2]) < 1 else "the owner's page did not change: a 200 alone means nothing")
        print("Judge it against the case 'same' (must work) and put the record back.")

    def main(self):
        a = sys.argv[1:]
        if a[:1] == ["--run"]: return self.run()
        if a[:1] == ["--write"] and len(a) >= 3 and a[1].isdigit() and int(a[1]) < len(self.writes): return self.write(int(a[1]), a[2], a[a.index("--look") + 1] if "--look" in a else None)
        print(f"feature {self.name}. Nothing was sent.\n  --run                    the reads below, as a, b, signed out and with a made-up id\n  --write N CASE [--look URL]   one write, one case, on our own record")
        for q in self.reads: print("  GET", q["url"].split("?")[0][:170])
        for i, w in enumerate(self.writes):
            c = f"by hand ({y})" if (y := by_hand(w)) else " ".join(self.cases(w))
            print(f"  write {i}: {w['method']} {w['url'].split('?')[0][:140]} {w.get('op', '')}\n      cases: {c}")
