#!/usr/bin/env python3
"""Which checks fit which recorded request? Reads browser recordings (HAR), sends nothing, stores names only, never values.
Usage: match.py targets/NAME [file.har ...]     default: targets/NAME/private/*.har
Writes targets/NAME/MATCH.md: every in-scope request with the checks that fit it, best first, then the request checks nothing was recorded for.
'Not recorded' is not 'not applicable': click through that feature, record again, then decide. WRITE and MONEY: our own records only, test payments only."""
import base64, collections, json, pathlib, re, sys
from urllib.parse import parse_qsl, unquote, urlsplit
import bb, params

R = pathlib.Path(__file__).resolve().parent.parent
W = "POST PUT PATCH DELETE"
# (methods or '', path pattern, field-name pattern, checks). A rule fits when every pattern that is given matches; field patterns see one whole name at a time.
RULES = [(m.split(), re.compile(p, re.I) if p else None, re.compile(f, re.I) if f else None, ids.split()) for m, p, f, ids in [
    ("", r"\{id\}", "", "AC-IDOR AC-SIBLING AC-ERRDATA"), ("", r"\{id\}/[^/]+/\{id\}", "", "AC-NESTED"),
    ("", "", r"(^|[_.-])(org(ani[sz]ation)?|tenant|workspace|company|team|account|customer|store|project)s?([_-]?(id|slug|key|uuid))?$", "AC-TENANT AC-ORGSWITCH"),
    ("", r"/(org(ani[sz]ation)?s?|tenants?|workspaces?|compan(y|ies)|teams?)/\{id\}", "", "AC-TENANT"),
    ("", "", r"(ids|_list)(\[\])?$", "AC-BATCH"), ("", r"/v\d+/|/(beta|legacy|mobile|internal)/", "", "AC-VERSION"),
    ("", r"/(admin|internal|staff|backoffice|manage)(/|$)", "", "AC-FUNC AC-INTERNALUI"), ("", r"impersonat|/support/|debug", "", "AC-SUPPORT"),
    ("", r"/(export|download|report|invoice|receipt|attachment|document|file)s?(/|$|\.)|\.(pdf|csv|xlsx|zip)$", "", "AC-EXPORT AC-GUESSID"),
    ("", r"/(search|autocomplete|suggest|lookup|mention)", "", "AC-SEARCH"), ("", "", r"^(q|search|query|keyword|term)$", "AC-SEARCH CLI-XSS"),
    ("", "", r"^(sort|order|order_?by|filter|where|fields|include|expand)(\W.*)?$", "AC-SORT INJ-SQL INJ-SEARCHDSL"), ("", r"/share", "", "AC-SHARELINK"),
    (W, "", r"(^|[_.-])(role|roles|is_?admin|permissions?|verified|is_?verified|plan|owner_?id|org_?id|status)$", "AC-MASS"), ("POST PUT PATCH", "", "", "API-MASSFIELDS AC-READONLY"),
    (W, r"/(members?|users?|roles?|permissions?|seats?)(/|$)", "", "AC-FUNC AC-SELFROLE AC-STALE AC-REGAIN AC-ORPHAN"),
    ("PUT PATCH DELETE", "", "", "AC-METHOD"), (W, r"/(archive|trash|restore)", "", "AC-SOFTDELETE"),
    (W, r"invit", "", "LOGIC-INVITE AUTH-STATE-TOKEN"), (W, r"/(api[-_]?keys?|access[-_]?tokens?|credentials)(/|$)", "", "API-KEYSCOPE AC-STALE AC-ORPHAN"),
    (W, r"domain", "", "AUTH-SCIM AUTH-DOMAINJOIN"), (W, r"(password|passwd)[-_/]?(reset|forgot)|(reset|forgot)[-_/]?(password|passwd)?(/|$)", "", "AUTH-RESET-HOST AUTH-RESET-REUSE AUTH-RESET-OLD AUTH-RESET-BIND AUTH-RESET-LEAK"),
    (W, r"/(users?|me|profile|account|settings|email)(/|$)", r"(^|\.)(new_?)?e?mail(_?address)?$", "AUTH-CHANGEEMAIL AUTH-EMAILDOMAIN AUTH-VERIFY"),
    (W, r"(sign-?up|register|registration)", "", "AUTH-DUP AUTH-DOMAINJOIN AUTH-VERIFY"), (W, r"(log-?in|sign-?in|session|authenticate)(/|$)", "", "AUTH-JSONLOGIN AUTH-2FA-SKIP SESS-FIXATION"),
    (W, r"(2fa|mfa|otp|totp|two-?factor)", "", "AUTH-OTP AUTH-2FA-SKIP AUTH-2FA-DISABLE AUTH-OTPBIND"), ("", "", r"^(otp|totp|mfa_?code)$", "AUTH-OTP AUTH-OTPBIND"),
    (W, r"(log-?out|sign-?out)", "", "SESS-LOGOUT"), (W, r"password", r"(new_?|current_?|old_?)password", "SESS-PWCHANGE AUTH-CONFIRM"),
    ("", "", r"^redirect_uri$", "OAUTH-REDIRECT OAUTH-STATE OAUTH-CODE"), ("", r"saml|/acs(/|$)", "", "AUTH-SAML"),
    ("POST PUT PATCH", "", r"(^|[_.-])(price|amount|total|subtotal|cost|discount|fee)(_?cents)?$", "LOGIC-PRICE"), ("POST PUT PATCH", "", r"(^|[_.-])(quantity|qty|count|amount|seats|units)$", "BL-NEGATIVE"),
    ("POST PUT PATCH", "", r"(^|[_.-])(currency|country|tax|vat)(_?code)?$", "BL-CURRENCY"), (W, r"coupon|promo|voucher|redeem|referral|gift", "", "LOGIC-COUPON LOGIC-RACE"),
    ("POST PUT PATCH", "", r"(coupon|promo|voucher|referral|gift)", "LOGIC-COUPON LOGIC-RACE"), (W, r"refund|cancel|downgrade|chargeback", "", "BL-REFUND BL-REPLAY"),
    (W, r"(checkout|order|payment|subscription|billing|purchase)", "", "LOGIC-PRICE LOGIC-STEP BL-REPLAY BL-CURRENCY"), (W, r"withdraw|transfer|payout|vote|claim|accept", "", "LOGIC-RACE"),
    (W, r"/(approve|approval|submit|publish|confirm|finali[sz]e|complete|sign)(/|$)", "", "LOGIC-STEP BL-STATE"), ("", r"trial|/plans?(/|$)|upgrade|feature", "", "LOGIC-PLAN BL-TRIAL"),
    ("", "", r"^(limit|per_?page|page_?size|first|take)$", "BL-LIMITS API-PAGELEAK"), ("", "", r"(feature|flag|is_?premium|is_?paid|tier)", "LOGIC-FLAG"),
    ("POST PUT PATCH", "", r"(^|[_.-])(name|title|description|comment|note|notes|message|bio|body|content|text|subject|label|address|memo)$", "CLI-XSS-STORED"),
    (W, r"/(send|email|notify|share)(/|$)", "", "BL-EMAILABUSE BL-SENDAS"), (W, r"/(import|restore|migrat\w*)(/|$)", "", "AC-IMPORT"), (W, r"push|register_?device|/devices?(/|$)|subscriptions?/web", "", "AC-PUSHTOKEN SSRF-PUSH"),
    (W, "", r"(^|[_.-])(etag|version|captcha\w*|signature|nonce|current_?password|code|expires?\w*)$", "LOGIC-OMIT"), (W, r"/(workflows?|automations?|schedules?|rules)(/|$)", "", "AC-AUTOMATION"),
    ("", r"(login_option|web_?session|hand-?off|login_?token|magic)", "", "OAUTH-BRIDGE"), ("", "", r"^redirect_uri$", "OAUTH-SCHEME")]]
SECRET = re.compile(r"(^|[_.-])(password(_?hash)?|passwd|hash|salt|secret|client_?secret|api_?key|private_?key|refresh_?token|reset_?token|otp|ssn|iban|card_?number|internal_?\w+|is_?admin)$", re.I)
CSRF = re.compile(r"csrf|xsrf|authenticity|requestverification", re.I)
MONEY = {"LOGIC-PRICE", "BL-NEGATIVE", "BL-CURRENCY", "LOGIC-COUPON", "BL-REFUND", "LOGIC-RACE"}
OTHER = {"API-GQL-AUTH", "API-GQL-ALIAS", "CLI-CSRF", "CLI-CORS", "API-EXCESS", "AUTH-JWT", "UP-TYPE", "UP-NAME", "UP-SVG", "UP-ID", "API-CSRFTOKENAPI"}
SAFE = re.compile(r"[^\w.\-\[\]{}$:/ ]")


def names(x, k="", deep=0):
    if deep > 8: return
    if isinstance(x, dict):
        for q, v in x.items():
            q = "{id}" if re.fullmatch(r"\d+|[0-9a-fA-F-]{16,}|\S*@\S*", str(q)) or len(str(q)) > 60 else str(q)
            yield (f"{k}.{q}" if k else q), v; yield from names(v, f"{k}.{q}" if k else q, deep + 1)
    elif isinstance(x, list):
        for v in x[:20]: yield from names(v, k + "[]", deep + 1)


def path(p):
    """One address per endpoint; ids, mail addresses and anything that could be a key become {id}."""
    f = lambda s: "{id}" if re.fullmatch(r"\d+|[0-9a-f-]{16,}", s, re.I) or "@" in s or len(s) > 60 or (len(s) >= 16 and re.search(r"\d", s) and re.search(r"[a-z]", s, re.I) and "." not in s and s.count("-") < 3) or re.match(r"eyJ", s) else s
    return "/".join(f(unquote(s)) for s in params.shape(p).split("/"))


def body(q):
    """(field names, is an upload, GraphQL operations)"""
    d = q.get("postData") or {}; t, mime = d.get("text") or "", (d.get("mimeType") or "").lower(); up = "multipart" in mime and ("filename=" in t or any(p.get("fileName") for p in d.get("params") or []))
    if "json" in mime or t[:1] in "{[" and t:
        try: j = json.loads(t)
        except ValueError: return [], up, []
        ops = [o for o in (j if isinstance(j, list) else [j]) if isinstance(o, dict) and (isinstance(o.get("query"), str) or "operationName" in o and "variables" in o)]
        if ops:
            return [n for o in ops for n, _ in names(o.get("variables") or {})], up, [(o.get("operationName") or (re.search(r"\b(?:query|mutation|subscription)\s+(\w+)", o.get("query") or "") or [0, "unnamed"])[1], bool(re.match(r"\s*mutation\b", o.get("query") or ""))) for o in ops]
        return [n for n, _ in names(j)], up, []
    f = [p["name"] for p in d.get("params") or [] if p.get("name")] or (re.findall(r'(?<!file)name="([^"]{1,60})"', t) if "multipart" in mime else [n for n, _ in parse_qsl(t, keep_blank_values=True)] if "urlencoded" in mime else [])
    return f, up, []


def answer(c):
    try:
        t = c.get("text") or ""; t = base64.b64decode(t).decode("utf-8", "replace") if c.get("encoding") == "base64" else t
        return json.loads(t) if t.lstrip()[:1] in ("{", "[") else None
    except ValueError: return None


def main():
    if len(sys.argv) < 2 or not (T := pathlib.Path(sys.argv[1]).resolve()).is_dir(): sys.exit(__doc__)
    db = {d["id"]: d for d in map(json.loads, filter(str.strip, (R / "vulndb.jsonl").read_text().splitlines()))}
    known = {i for r in RULES for i in r[3]} | OTHER
    if bad := known - db.keys(): sys.exit(f"rules name unknown checks: {' '.join(sorted(bad))}")
    ex = T / "exclude.txt"; ex = {l.split("#")[0].strip() for l in ex.read_text().splitlines()} - {""} if ex.exists() else set()
    paid = lambda i: db[i]["verdict"] != "SKIP" and not ({i, "cat:" + db[i]["cat"], db[i]["sev"]} & ex)
    files = [pathlib.Path(f) for f in sys.argv[2:]] or sorted(T.glob("private/*.har"))
    if not files: sys.exit(f"no recording found: save a HAR file in {T}/private/ (browser tools, Network, export HAR with content)")
    t = bb.Target(T / "scope.txt"); E = {}; drop = collections.Counter()
    for f in files:
        for e in json.load(open(f, encoding="utf-8-sig", errors="replace"))["log"]["entries"]:
            q, a = e["request"], e.get("response") or {}; url = q["url"].split("#")[0]; u = urlsplit(url); m = q["method"].upper()
            if not t.ok(url): drop["out of scope"] += 1; continue
            if params.STATIC.search(u.path) or m == "OPTIONS": drop["static or preflight"] += 1; continue
            fl, up, ops = body(q); fl = [n for n, _ in parse_qsl(u.query, keep_blank_values=True) if not params.NOISE.match(n)] + fl
            H = {h["name"].lower(): h["value"] for h in q.get("headers") or []}; A = {h["name"].lower(): h["value"] for h in a.get("headers") or []}
            org = [h for h in H if re.search(r"(org|tenant|workspace|account|company)[_-]?(id|slug)?$", h)]; p = path(u.path)
            for op, mut in ops or [("", False)]:
                r = E.setdefault((m, u.netloc, p, op), {"f": set(), "why": collections.defaultdict(set), "n": 0, "write": False}); r["n"] += 1; why = r["why"]
                r["write"] |= mut if op else m in W.split(); r["f"] |= {SAFE.sub("", n)[:60] for n in fl} | {"header " + h for h in org}
                for ms, pr, fr, ids in RULES:
                    if (ms and m not in ms) or (op and not fr): continue  # one GraphQL address serves everything: only its fields say something
                    if ms and op and not mut: continue
                    if pr and not pr.search(p): continue
                    hit = [n for n in fl if fr.search(re.sub(r"\[\]$", "", n)) or fr.search(n)] if fr else [""]
                    for i in ids if hit else []: why[i].add(SAFE.sub("", hit[0])[:40] if hit[0] else "address" if pr else "method")
                for h in org: why["AC-TENANT"].add("header " + h); why["AC-ORGSWITCH"].add("header " + h)
                for n in fl:
                    if params.classify(n.split(".")[-1], "")[1] == "object-id": why["AC-IDOR"].add(SAFE.sub("", n)[:40])
                    c = params.classify(n.split(".")[-1], ""); [why[i].add(SAFE.sub("", n)[:40]) for i in c[4].split() if i in db and c[1] in ("ssrf", "file", "command", "xml", "redirect", "template")]
                if op: why["API-GQL-AUTH"].add("GraphQL"); why["API-GQL-ALIAS"].add("GraphQL")
                if up: [why[i].add("file") for i in ("UP-TYPE", "UP-NAME", "UP-SVG", "UP-ID")]
                ck, au = "cookie" in H or bool(q.get("cookies")), H.get("authorization", "")
                if (mut if op else m in W.split()) and ck and not au and not any(CSRF.search(x) for x in [*H, *fl]): why["CLI-CSRF"].add("cookie only, no token seen")
                if A.get("access-control-allow-credentials", "").lower() == "true": why["CLI-CORS"].add("answer allows cookies")
                if re.match(r"bearer\s+eyJ", au, re.I): why["AUTH-JWT"].add("signed key in header")
                if ck and au: why["API-CSRFTOKENAPI"].add("cookie and key both sent")
                s = {SAFE.sub("", n)[:40] for n, v in names(answer(a.get("content") or {})) if SECRET.search(n) and v not in (None, "", [], {})}
                if s: why["API-EXCESS"] |= {"answer has " + n for n in sorted(s)[:4]}
    top = lambda i: min(map(int, re.findall(r"P(\d)", db[i]["sev"])))
    gen = {"API-MASSFIELDS", "AC-READONLY", "AC-METHOD", "AC-VERSION", "AUTH-JWT", "API-CSRFTOKENAPI"}  # fit almost every request: listed last, do not raise the rank
    def val(r): L = [i for i in r["why"] if paid(i) and i not in gen]; return sum(6 - top(i) for i in L) + (3 if r["write"] else 0) + (3 if "AC-IDOR" in L or "AC-TENANT" in L else 0)
    rows = sorted(E.items(), key=lambda kv: (-val(kv[1]), kv[0])); seen = {i for _, r in rows for i in r["why"]}
    left = [i for i in sorted(known - seen) if paid(i)]; out = [f"# Checks per recorded request: {T.name}", "", "Made by `bin/match.py` from " + ", ".join(f.name for f in files) + ". Names only, no values. Nothing was sent.", "A match is a place to test, not a finding. Steps: `bin/db.py show ID`. Mark results with `bin/plan.py`.",
        "WRITE: only on our own records. MONEY: only test payments on our own account; if there is no test mode, leave it.", "", f"**{len(rows)} requests** in scope; left out: " + (", ".join(f"{v} {k}" for k, v in drop.items()) or "nothing"), ""]
    for (m, h, p, op), r in rows:
        ids = sorted((i for i in r["why"] if paid(i)), key=lambda i: (i in gen, top(i), i)); tag = (" · WRITE" if r["write"] else "") + (" · MONEY" if MONEY & set(ids) and r["write"] else "")
        out += [f"## {m} {h}{p}{' · ' + op if op else ''}{tag}", "Fields: " + (", ".join(sorted(r["f"])[:30]) or "none")] + [f"- [ ] **{i}** {db[i]['sev']} {db[i]['name']} · {', '.join(sorted(r['why'][i])[:4])}" + (" · needs account B" if db[i]["acc"] > 1 else "") for i in ids] + [""]
    out += ["## Request checks with nothing recorded", "Not the same as not applicable: use the feature, record again, then decide.", ""] + [f"- {i} {db[i]['name']}" for i in left]
    (T / "MATCH.md").write_text("\n".join(out) + "\n")
    print(f"{len(rows)} requests, {sum(r['write'] for _, r in rows)} of them writes; {len(seen)} checks fit, {len(left)} have no recorded request; left out: {dict(drop)}")
    for (m, h, p, op), r in rows[:12]: print(f"  {val(r):3} {m} {h}{p} {op} -> " + " ".join(sorted((i for i in r["why"] if paid(i) and i not in gen), key=lambda i: (top(i), i))[:7]))
    print(f"full list: {T}/MATCH.md")


if __name__ == "__main__":
    main()
