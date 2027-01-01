#!/usr/bin/env python3
"""From browser recordings to one card and one ready test script per feature; from fingerprints to a page per technology. Sends nothing.
Usage: feature.py targets/NAME       reads private/*.har, recon/*, writes
  TECH.md                            every technology seen: version, support, known flaws, and the checks made for it
  RECORD.md                          features seen from outside that nobody has clicked through yet
  private/features/NAME/CARD.md      the requests of a feature and its checks, best first, with steps and false alarms
  private/features/NAME/test.py      the same requests as a script (bin/ftest.py): own accounts, controls, writes only one by one
A script that was edited by hand is kept; the new one is then written beside it as test.new.py."""
import collections, hashlib, json, pathlib, pprint, re, subprocess, sys
from urllib.parse import urlsplit
import bb, match, params, plan
from roles import AUTH, KEEP

R = pathlib.Path(__file__).resolve().parent.parent; BIN = R / "bin"
F = [(n, re.compile(p, re.I)) for n, p in [
    ("password-reset", r"(forgot|reset)|password[-_/]?(change|update)|change[-_]?password"), ("two-factor", r"2fa|mfa|otp|totp|two-?factor|passkey|webauthn"), ("sign-up", r"sign-?up|register|registration|verify-?email"), ("login", r"log-?in|sign-?in|log-?out|sign-?out|/session|/auth(/|$)|/token(/|$)"), ("sso", r"oauth|/sso|saml|openid|/authorize"),
    ("api-keys", r"api[-_]?keys?|access[-_]?tokens?|credentials"), ("webhooks", r"webhook|integration|connector|callback"), ("team", r"invit|member|team|role|permission|seat"), ("coupons", r"coupon|promo|voucher|gift|referral|redeem"), ("payment", r"pay|checkout|cart|billing|subscription|refund|plan(s)?(/|$)|order"),
    ("files", r"upload|attachment|file|avatar|media|image|document"), ("export", r"export|report|download|pdf|csv|invoice|receipt"), ("import", r"import|restore|migrat"), ("share", r"share|public[-_]?link"), ("search", r"search|autocomplete|suggest|lookup"), ("messages", r"message|comment|chat|note|ticket|notif|push|device"), ("ai", r"/ai(/|$)|assistant|completion|prompt|copilot"), ("admin", r"admin|internal|staff|backoffice|manage"), ("profile", r"/me(/|$)|profile|account|settings|user|email|preference")]]
CLICK = {"login": "sign in, sign out, sign in again", "sign-up": "make a second account (the user does this)", "password-reset": "ask for a reset, open the mail, set a new password", "two-factor": "switch it on, sign in with it, switch it off", "sso": "sign in with an outside account, link and unlink it", "api-keys": "make a key, use it once, delete it", "webhooks": "add one to our own listener, edit, test, delete", "team": "invite account b, change the role, remove b", "coupons": "enter a wrong and a valid code", "payment": "go to the last step with a test card, or stop before paying", "files": "upload a picture and a PDF, rename, download, delete", "export": "download every kind of report", "import": "export a project of ours and import it again", "share": "make a link, open it signed out, take it back", "search": "search, filter, sort, next page", "messages": "write, edit and delete a comment on our own record", "ai": "ask one harmless question, attach a file", "admin": "open every settings page of our own team", "profile": "change name, picture, e-mail"}
SIGF = {"login": "login", "signup": "sign-up", "reset": "password-reset", "2fa": "two-factor", "passkey": "two-factor", "sso": "sso", "saml": "sso", "apikey": "api-keys", "webhook": "webhooks", "tenant": "team", "pay": "payment", "upload": "files", "export": "export", "share": "share", "search": "search", "chat": "messages", "ai": "ai"}


def feature(p):
    for n, rx in F:
        if rx.search(p): return n
    s = [x for x in p.split("/") if x and not re.fullmatch(r"api|rest|v\d+|\{id\}|[a-z]{2}(-[a-z]{2})?|index\.\w+|graphql", x, re.I)]; return re.sub(r"[^a-z0-9]+", "-", s[0].lower()).strip("-")[:30] or "pages" if s else "pages"


def short(d, why=""):
    return f"- [ ] **{d['id']}** {d['sev']} {d['name']}{' · ' + why if why else ''}\n  - do: {d['steps']}\n  - real only if: {d['valid_if']}\n  - false alarm: {d['false_if']}"


def tech(T, db, sig, ex):
    groups = collections.defaultdict(list); head = lambda f: [l.split("\t") for l in (T / "recon" / f).read_text().splitlines()[1:]] if (T / "recon" / f).exists() else None
    for d in db:
        if d["verdict"] == "SKIP" or {d["id"], "cat:" + d["cat"], d["sev"]} & ex: continue
        for s in d["on"].split(","):
            if s in sig and s in plan.NAME | {"cognito", "firebase", "supabase", "auth0", "graphql", "grpc", "ws", "jwt", "mcp", "azure", "cloudfn"}: groups[s].append(d)
    ver, lib = head("oldver.tsv"), head("oldlib.tsv"); out = [f"# Technology: {T.name}", "", "Made by `bin/feature.py`. A version is a clue: prove behaviour, never report a number. Marks belong in PLAN.md (`bin/plan.py ... mark`).", "", "## Outdated versions"]
    if ver is None: out.append("Not looked up yet: `bin/hunt.py NAME step versions`. This is NOT a clean result.")
    elif not ver: out.append("No known flaw fits the versions that were visible. Hidden versions were not checked (see recon/steps/versions.log).")
    for r in (ver or [])[:60]: out.append(f"- **{r[0]}** {r[2]} {r[3]} · {r[4]} · score {r[5]}, chance of use {float(r[6]):.0%} · {r[7]} · {r[1].split(',')[0]}\n  - {r[8]}")
    if ver and len(ver) > 60: out.append(f"- ... {len(ver) - 60} more in recon/oldver.tsv")
    out += ["", "## Script libraries (only real if our text reaches the weak function)"] + ([f"- {r[2]} {r[3]} · {r[4]} {r[5]} · {r[8][:140]}" for r in (lib or [])[:30]] or ["Nothing found." if lib is not None else "Not read yet: step 'scripts'."])
    for s, L in sorted(groups.items(), key=lambda x: (x[0] not in plan.NAME, x[0])): out += ["", f"## {s} ({sig[s]})"] + [short(d) for d in sorted(L, key=lambda d: d["sev"])]
    (T / "TECH.md").write_text("\n".join(out) + "\n"); return len(groups)


def main():
    if len(sys.argv) != 2 or not (T := pathlib.Path(sys.argv[1]).resolve()).is_dir(): sys.exit(__doc__)
    L = [json.loads(l) for l in (R / "vulndb.jsonl").read_text().splitlines() if l.strip()]; db = {d["id"]: d for d in L}; t = bb.Target(T / "scope.txt"); sig = plan.signals(T)
    ex = T / "exclude.txt"; ex = {l.split("#")[0].strip() for l in ex.read_text().splitlines()} - {""} if ex.exists() else set()
    print(f"TECH.md: {tech(T, L, sig, ex)} technologies with their own checks"); hars = sorted(T.glob("private/*.har")); G = {}
    if hars:
        r = subprocess.run([sys.executable, str(BIN / "match.py"), str(T)], capture_output=True, text=True)
        if r.returncode: sys.exit("match.py failed: " + (r.stderr or r.stdout)[-300:])
        why = {}; key = None  # {request: [(check, reason)]}, from MATCH.md
        for l in (T / "MATCH.md").read_text().splitlines():
            if l.startswith("## "): key = re.sub(r"( · (WRITE|MONEY))+$", "", l[3:]); why[key] = []
            elif key and (m := re.match(r"- \[ \] \*\*([\w-]+)\*\* .*? · ([^·]*)", l)): why[key].append((m[1], m[2].strip()))
        for h in hars:
            for e in json.load(open(h, encoding="utf-8-sig", errors="replace"))["log"]["entries"]:
                q = e["request"]; u = q["url"].split("#")[0]; s = urlsplit(u); m = q["method"].upper()
                if not t.ok(u) or params.STATIC.search(s.path) or m == "OPTIONS": continue
                p = match.path(s.path); ops = match.body(q)[2]; f = feature(p + ("/" + ops[0][0] if ops else "")); g = G.setdefault(f, {"reads": {}, "writes": {}, "why": collections.defaultdict(set), "req": set()})
                hd = {x["name"]: x["value"] for x in q.get("headers") or [] if x["name"].lower() in KEEP - {"content-type"} and x["name"].lower() not in AUTH}
                for op in [o[0] for o in ops] or [""]:
                    k = f"{m} {s.netloc}{p}" + (f" · {op}" if op else ""); g["req"].add(k)
                    for i, w in why.get(k, []): g["why"][i].add(w)
                d = q.get("postData") or {}
                if m == "GET" and not ops: g["reads"].setdefault((s.netloc, p), {"url": u, "headers": hd})
                elif m != "GET": g["writes"].setdefault((m, s.netloc, p, str(ops)), {"method": m, "url": u, "op": " ".join(o[0] for o in ops), "type": (d.get("mimeType") or "").lower(), "body": d.get("text") or "", "headers": hd})
    check = [r for g in G.values() for (_, p), r in g["reads"].items() if re.search(r"/(me|profile|account|whoami|current[-_]?user|session|user)(/|$)", p, re.I)][:3]
    base = T / "private/features"; order = lambda g: sum(6 - int(re.search(r"\d", db[i]["sev"])[0]) for i in g["why"] if i in db)
    for f, g in sorted(G.items(), key=lambda x: -order(x[1])):
        D = base / f; D.mkdir(parents=True, exist_ok=True); D.chmod(0o700); ids = sorted((i for i in g["why"] if i in db), key=lambda i: (db[i]["sev"], i))
        rel = [s for s in sig if s in plan.NAME]; (D / "CARD.md").write_text("\n".join([f"# {f}", "", f"Technology seen on this target: {', '.join(sorted(rel)) or 'none yet'} (see TECH.md).", "", "Write the worst thing that could go wrong here first, then look for the way to it:", "", "- ", "", "## Requests"] + [f"- {k}" for k in sorted(g["req"])] + ["", "## Order", "1. `test.py --run` (reads: owner, b, signed out, made-up id)", "2. `test.py` lists the writes: first case `same` (must work), then `as-b`, `signed-out`, `without-...`, `wrong-...`, `extra-...`, one at a time, look at the owner's page after each", "3. the checks below by hand, then `bin/plan.py targets/NAME mark ID x \"what was sent, what came back\"`", "", "## Checks"] + [short(db[i], ", ".join(sorted(g["why"][i])[:3])) for i in ids]) + "\n")
        code = f'''#!/usr/bin/env python3
"""Feature "{f}" of {T.name}. Without an option it only lists. Holds addresses and bodies of our own account: stays in private/."""
import sys; sys.path.insert(0, {str(BIN)!r})
from ftest import Feature

READS = {pprint.pformat(list(g["reads"].values()), width=200, sort_dicts=False)}
WRITES = {pprint.pformat(list(g["writes"].values()), width=200, sort_dicts=False)}
CHECK = {pprint.pformat(check, width=200, sort_dicts=False)}  # pages that show whether a login is still valid
# own steps for this feature go below; f.ask("a" | "b" | "out", url, method, body) keeps scope and speed
f = Feature({str(T)!r}, {f!r}, READS, WRITES, CHECK)

if __name__ == "__main__": f.main()
'''
        s = D / "test.py"; old = D / ".made"; mine = lambda x: hashlib.sha1(x.encode()).hexdigest(); edited = s.exists() and (not old.exists() or mine(s.read_text()) != old.read_text())
        o = D / "test.new.py" if edited else s; o.write_text(code); o.chmod(0o700); edited or old.write_text(mine(code)); (D / "CARD.md").chmod(0o600)
        print(f"  {f:16} {len(g['reads'])} reads, {len(g['writes'])} writes, {len(ids)} checks" + (" (test.py was edited: new one is test.new.py)" if edited else ""))
    want = sorted({SIGF[s] for s in sig if s in SIGF} - set(G)); rest = [n for n in CLICK if n not in G and n not in want]
    (T / "RECORD.md").write_text("\n".join([f"# What to click through: {T.name}", "", "Browser tools, tab Network, 'Preserve log' on, click, then 'Save all as HAR with content' into `private/` (it holds the login: never share it). Once as account a, where possible the same as account b.", "", "## Seen from outside, not recorded yet"] + ([f"- [ ] {n}: {CLICK[n]}" for n in want] or ["- nothing"]) + ["", "## Look whether the site has it"] + [f"- [ ] {n}: {CLICK[n]}" for n in rest]) + "\n")
    print(f"{len(G)} features recorded, {len(want)} seen but not recorded: {' '.join(want) or '-'} (RECORD.md)")


if __name__ == "__main__": main()
