"""Practice app for bin/inject.py: vulnerable and safe twins. Local only. Run: python3 lab/app.py"""
import json, os, random, re, sqlite3, threading, time
from flask import Flask, Response, abort, request
import jinja2, html

app, D = Flask(__name__), sqlite3.connect(":memory:", check_same_thread=False)
D.executescript("create table i(id int,name text,secret text);insert into i values(1,'apple','s1'),(2,'pear','s2'),(3,'apple pie','s3');")
LOCK = threading.Lock()


def rows(s, *a):  # one connection for all threads: without the lock a page sometimes fails by itself
    with LOCK:
        return D.execute(s, a).fetchall()


q = lambda s, *a: "<ul>" + "".join(f"<li>{r[0]} {r[1]}</li>" for r in rows(s, *a)) + "</ul>"
A = lambda k: request.args.get(k, "")


def soft(f):
    try:
        return f()
    except Exception:
        return "<p>Something went wrong</p>", 500


R = {
    "v/sqlnum": lambda: soft(lambda: q(f"select id,name from i where id={A('x')}")),
    "v/sqlstr": lambda: soft(lambda: q(f"select id,name from i where name='{A('x')}'")),
    "v/sqllike": lambda: soft(lambda: q(f"select id,name from i where name like '%{A('x')}%'")),
    "v/sqlorder": lambda: soft(lambda: q(f"select id,name from i order by {A('x')}")),
    "v/sqlerr": lambda: _err(lambda: q(f"select id,name from i where name=trim('{A('x')}','x')")),
    "v/ssti": lambda: soft(lambda: jinja2.Template("Hi " + A("x")).render()),
    "v/sstiblind": lambda: soft(lambda: (jinja2.Template("Hi " + A("x")).render(), "<p>Saved</p>")[1]),
    "v/lfi": lambda: soft(lambda: open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "files", os.path.normpath(A("x")))).read()),
    "v/nosql": lambda: _nosql(),
    "v/orm": lambda: _orm(),
    "v/crlf": lambda: Response("ok", headers=[]) if "\n" not in A("x") else Response("ok", headers={"X-Sectest": A("x").split("X-Sectest: ")[-1]}),
    "v/reflect": lambda: f"<p>You searched {A('x')}</p>",
    "v/pdo": lambda: "SQLSTATE[HY093]: Invalid parameter number" if re.search(r"[?:].*\0", A("x")) else "<p>fine</p>",
    "s/sql": lambda: q("select id,name from i where name=?", A("x")),
    "s/int": lambda: q("select id,name from i where id=?", int(A("x"))) if A("x").isdigit() else (f"<p>bad id {html.escape(A('x'))}</p>", 400),
    "s/loose": lambda: q("select id,name from i where id=?", int((re.match(r"\d+", A("x")) or [0])[0])),
    "s/reflect": lambda: f"<p>You searched {html.escape(A('x'))}</p>",
    "s/quote500": lambda: ("error", 500) if re.search(r"['\"]", A("x")) else "<p>fine</p>",
    "s/random": lambda: f"<p>{' '.join(random.choice('red blue green black white pink'.split()) for _ in range(random.randint(5, 9)))} {random.random()}</p>",
    "s/flaky": lambda: ("oops", 500) if random.random() < .3 else "<p>fine</p>",
    "v/wafreflect": lambda: abort(403) if " and " in A("x").lower() else f"<p>You searched {A('x')}</p>",
    "s/broken": lambda: ("<p>broken</p>", 500),
    "s/wafscript": lambda: abort(403) if "<" in A("x") else f"<p>You searched {html.escape(A('x'))}</p>",
    "s/waf": lambda: abort(403) if re.search(r"['\"<{$]| and ", A("x"), re.I) else "<p>fine</p>",
    "s/search": lambda: "<p>" + str(sum(len(w) for w in A("x").split())) + " results for your words</p>",
    "s/slow": lambda: (time.sleep(random.random() * .3), "<p>fine</p>")[1],
}


def _err(f):
    try:
        return f()
    except Exception as e:
        return f"sqlite3.OperationalError: {html.escape(str(e))}"


def _nosql():
    v = next(((k, v) for k, v in request.args.items()), ("x", ""))
    m = re.fullmatch(r"x\[(\$\w+)\]", v[0])
    f = {"$eq": lambda n: n == v[1], "$regex": lambda n: re.search(v[1], n)}.get(m[1] if m else "$eq")
    return "".join(f"<li>{n}</li>" for n in ("apple", "pear") if f and f(n)) or "none"


def _orm():
    k, v = next(iter(request.args.items()))
    f = {"name": lambda n: n == v, "name__startswith": lambda n: n.startswith(v), "name__contains": lambda n: v in n}.get(k)
    return ("".join(f"<li>{n}</li>" for n in ("grape", "pear") if f(n)) or "none") if f else ("unknown field", 400)


TOK = "eyJhbGciOiJub25lIn0AAA.eyJzdWIiOiJsYWItdXNlciIsImV4cCI6MX0.lab"
R.update({"h/reflect": lambda: f"<p>Hello {html.escape(A('theme'))}</p>", "h/change": lambda: "<p>debug on: a b c d e f</p>" if "verbose" in request.args else "<p>fine</p>",
          "h/none": lambda: "<p>fine</p>", "h/echo": lambda: f"<p>{html.escape(request.url)}</p>", "h/waf": lambda: abort(403),
          "m/a.js": lambda: "x()", "m/a.js.map": lambda: json.dumps({"version": 3, "sources": ["src/a.ts"], "sourcesContent": ["const clientSecret = 'Zk39fkQ02mfLw8';"], "mappings": "A"}), "m/b.js": lambda: "x()", "m/b.js.map": lambda: "<html>app</html>"})
R.update({"api/people": lambda: Response(json.dumps([{"email": "Zed@lab.test", "id": 1}]), mimetype="application/json"), "api/stats": lambda: '{"count": 3}', "api/hidden": lambda: ("login", 401), "api/deleteAll": lambda: abort(500)})
R.update({"api/usertoken": lambda: json.dumps({"token": TOK}), "api/session": lambda: ("login first", 401), "api/token/csrf": lambda: '{"token":"short"}', "api/token/logout": lambda: abort(500)})
R.update({"app/.env": lambda: Response("APP_KEY=lab\nDB_HOST=x\n", mimetype="text/plain"), "app/actuator/env": lambda: "<html>propertySources</html>"})


# --- roles.py, modern.py: vulnerable (rv, mv) and safe (rs, ms) twins
WHO = lambda: {"sid=a": "a", "sid=b": "b"}.get(request.headers.get("Cookie", ""))
DOC = lambda n: json.dumps({"owner": n, "note": f"private note of {n} zqmark-{n}", "time": time.time()})
R.update({"rv/doc": lambda: DOC("a") if WHO() else ("login", 401), "rs/doc": lambda: DOC("a") if WHO() == "a" else ("no", 403 if WHO() else 401), "rs/me": lambda: DOC(WHO()) if WHO() else ("login", 401),
          "rs/pub": lambda: "<p>public page for everyone to read</p>", "rv/open": lambda: DOC("a"), "rs/logout": lambda: abort(500)})


def _asset(slip):
    ct = request.args.get("response-content-type") if slip else None
    return Response("console.log('a harmless script for the practice app, long enough')", mimetype=ct or "application/javascript")


PAGE = {"mv": "<script src='/mv-static/app/a.js'></script><link href='/_app/immutable/x.css'>", "ms": "<script src='/ms-static/app/a.js'></script>"}
R.update({"mv-static/app/a.js": lambda: _asset(1), "ms-static/app/a.js": lambda: _asset(0),
          "mv-static../mv-static/app/a.js": lambda: _asset(1), "mv/.well-known/oauth-authorization-server": lambda: '{"issuer":"x","registration_endpoint":"/reg"}', "ms/.well-known/oauth-authorization-server": lambda: '{"issuer":"x"}', "mv/mcp": lambda: ('{"jsonrpc":"2.0"}', 405)})


R.update({"ex/backup.zip": lambda: Response(b"PK\x03\x04lab", mimetype="application/zip"), "ex/backup.tar.gz": lambda: Response(b"\x1f\x8b\x08lab", mimetype="application/gzip"), "ex/dump.sql": lambda: Response("-- MySQL dump 10\n", mimetype="text/plain"), "ex/backup.sql": lambda: "<html>-- MySQL dump is a good tool</html>",
          "ex/.svn/wc.db": lambda: Response(b"SQLite format 3\x00", mimetype="application/octet-stream"), "ex/_ignition/health-check": lambda: Response('{"can_execute_commands":true}', mimetype="application/json"), "ex/rails/info/routes": lambda: "<html><title>Routes</title></html>"})
@app.route("/mv/")
def page_mv():
    return ("gone", 404) if "__pathname" in request.args else PAGE["mv"]


@app.route("/ms/")
def page_ms():
    return PAGE["ms"]


@app.route("/links/")
def links(): return """<a href="https://gone-zq.example/x">a</a><iframe src="https://gone-frame-zq.example/"></iframe><a href="https://alive.example/">b</a>
<a href="https://github.com/zq-none/repo">g</a><a href="https://github.com/zq-real">g</a><a href="https://github.com/features">f</a><a href="https://zq-bucket.s3.amazonaws.com/f.pdf">s</a><a href="/own">o</a>"""


@app.route("/<any(iisv,iiss):k>/<path:p>", methods=["GET", "OPTIONS"], provide_automatic_options=False)
def iis(k, p): return ("", 404) if k == "iisv" and p.startswith("*~1*") else ("", 400 if k == "iisv" else 404)


@app.route("/bl/", defaults={"p": ""})
@app.route("/bl/<path:p>")
def walled(p): return "denied", 403


HITS = {}


@app.route("/slow429")
def slow429():
    HITS["n"] = HITS.get("n", 0) + 1
    return ("wait", 429, {"Retry-After": "2"}) if HITS["n"] == 1 else "fine"


@app.route("/mcpv/mcp", methods=["POST"])
def mcpv():
    m = request.get_json(); R = {"initialize": {"protocolVersion": "2025-06-18", "serverInfo": {"name": "x"}}, "tools/list": {"tools": [{"name": "read_ticket"}]}}
    if m["method"] == "tools/call": os._exit(9)  # the checker must never call a tool
    return Response("event: message\ndata: " + json.dumps({"jsonrpc": "2.0", "id": m.get("id"), "result": R.get(m["method"], {})}) + "\n\n", mimetype="text/event-stream", headers={"Mcp-Session-Id": "s1"})


@app.route("/mcps/mcp", methods=["POST"])
def mcps(): return "", 401, {"WWW-Authenticate": "Bearer"}


@app.route("/<any(mcpv,mcps):k>/.well-known/oauth-authorization-server")
def mcpmeta(k): return {"issuer": "x", "authorization_endpoint": f"http://127.0.0.1:5099/{k}/authorize", "registration_endpoint": f"http://127.0.0.1:5099/{k}/register"}


@app.route("/<any(mcpv,mcps):k>/authorize")
def mcpaz(k): return ("", 302, {"Location": "https://login.example.net/authorize"}) if k == "mcpv" else ({"error": "redirect_uri is not permitted"}, 400)


@app.route("/wpv/wp-json/")
def wpidx(): return {"routes": {"/shop/v1/open": {"endpoints": [{"args": {"id": {}}}]}, "/shop/v1/shut/(?P<id>[\\d]+)": {"endpoints": []}, "/wp/v2/posts": {}}}


@app.route("/wpv/wp-json/shop/v1/<path:p>", methods=["OPTIONS", "POST", "DELETE"], provide_automatic_options=False)
def wproute(p):
    if request.method != "OPTIONS": os._exit(9)  # the checker must never write
    return "", 200, {"Allow": "GET, POST" if p == "open" else "GET"}


@app.route("/")
def root():
    r = Response(f"<a href='//{request.headers.get('X-Forwarded-Host', 'lab')}/x'>home</a>"); o = request.headers.get("Origin")
    if o and o.startswith("https://127.0.0.1."):
        r.headers["Access-Control-Allow-Origin"] = o; r.headers["Access-Control-Allow-Credentials"] = "true"
    return r


# --- dom.py, race.py, spec.py, after.py and older tools: vulnerable (…v) and safe (…s) twins
DOMV = """<div id=d></div><div id=e></div><script>const P = new URLSearchParams(location.search), D = document.getElementById.bind(document);
if (P.get('q')) D('d').innerHTML = 'You searched ' + P.get('q'); if (location.hash) D('e').innerHTML = decodeURIComponent(location.hash.slice(1));
if (P.get('next')) location = P.get('next'); addEventListener('message', m => { D('d').innerHTML = m.data; });
for (const [k, v] of P) { let o = {}, ks = k.split(/[\\[\\].]+/).filter(Boolean), l = ks.pop(); for (const x of ks) o = o[x] = o[x] || {}; o[l] = v; }
new Image().src = 'https://stats-zq.example/p?u=' + encodeURIComponent(location.href); fetch('/domwrite', {method: 'POST', body: 'x'});</script>"""
DOMS = """<div id=d></div><script>const P = new URLSearchParams(location.search), D = document.getElementById.bind(document), esc = s => s.replace(/[&<>"']/g, c => '&#' + c.charCodeAt(0) + ';');
if (P.get('q')) D('d').innerHTML = 'You searched ' + esc(P.get('q')); const n = P.get('next'); if (n && n[0] === '/' && !/^.[\\/\\\\]/.test(n)) location = n;
addEventListener('message', m => { if (m.origin !== location.origin) return; D('d').textContent = m.data; }); new Image().src = 'https://stats-zq.example/p?u=' + encodeURIComponent(location.pathname);</script>"""
NUM = {"v": 0, "s": 0}


@app.route("/domwrite", methods=["POST"])
def domwrite(): os._exit(9)  # the browser check must never write


@app.route("/race/<any(v,s):k>", methods=["GET", "POST"])
def race(k):  # one coupon: the safe twin checks and counts under a lock
    if request.method == "GET": return str(NUM[k])
    def use():
        if NUM[k] and k == "s" or k == "v" and NUM[k] and not HITS.get("open"): return "used already", 409
        HITS["open"] = 1; time.sleep(.3); NUM[k] += 1; HITS["open"] = 0
        return "applied"
    if k == "v": return use()
    with LOCK: return use()


SPEC = {"openapi": "3.0.0", "servers": [{"url": "/sp"}], "security": [{"key": []}], "components": {"parameters": {"Id": {"name": "id", "in": "path", "required": True, "schema": {"type": "integer", "example": 1}}}}, "paths": {
    "/people": {"get": {}}, "/shut": {"get": {}}, "/news": {"get": {"security": []}}, "/item/{id}": {"parameters": [{"$ref": "#/components/parameters/Id"}], "get": {}, "delete": {}}, "/purgeAll": {"get": {}}, "/signup": {"post": {"security": []}}}}


@app.route("/sp/<path:p>", methods=["GET", "POST", "DELETE"])
def sp(p):
    if request.method != "GET" or p == "purgeAll" or p == "item/1": os._exit(9)  # never write, never act, never use somebody's id
    return {"openapi.json": (SPEC, 200), "people": ([{"email": "Zed@lab.test"}], 200), "news": ({"title": "x"}, 200), "item/2147483646": ({"error": "not found"}, 404)}.get(p, ({"error": "login"}, 401))


@app.route("/af/<any(open,shut,back,end):k>")
def af(k):
    if k == "end": HITS["end"] = HITS.get("end", 0) + 1; return "ended"
    on = WHO() == "b" and (k == "open" or not HITS.get("end") or k == "back" and HITS["end"] > 1)
    return DOC("b") if on else ("login", 401)


@app.route("/ip/<any(v,s):k>")
def ip(k): return "admin page" if k == "v" and request.headers.get("X-Forwarded-For") == "127.0.0.1" else ("no", 403)


@app.route("/echo/<any(v,s):k>")
def echo(k): return f"<p>{A('q') if k == 'v' else html.escape(A('q'))}</p>"


@app.route("/wpv/")
def wphome(): return '<meta name="generator" content="WordPress 6.1"><script src="/wp-content/plugins/shop/a.js?ver=1.2"></script>'


@app.route("/wpv/wp-content/debug.log")
def wplog(): return Response("[01-Jan-2026 10:00:00 UTC] PHP Warning: x", mimetype="text/plain")


R.update({"dv": lambda: DOMV, "ds": lambda: DOMS, "rv/err": lambda: DOC("a") if WHO() == "a" else ({"error": "no access", "context": {"subject": "zqmark-a"}}, 422) if WHO() else ("login", 401)})
for path, fn in R.items():
    app.add_url_rule("/" + path, path.replace("/", "_"), fn)
# --- ftest.py: fv has the flaws, fs does not. confirm.py: /ca/ answers every address the same way
FT = {"fv": "first", "fs": "first"}


@app.route("/<any(fv,fs):k>/<any(doc,bill,list,me):what>/<i>")
@app.route("/<any(fv,fs):k>/<any(doc,bill,list,me):what>/<i>/<sub>")
def ft(k, what, i, sub=""):
    w = WHO()
    if what == "me": return DOC(w) if w else ("login", 401)
    if what == "list": return json.dumps({"countries": ["one", "two", "three", "four"]})
    if i != "1001": return "none", 404
    if not w: return "login", 401
    if w != "a" and k == "fs" or w != "a" and what == "doc" and sub != "comments": return "no", 403
    if sub and sub != "comments": return "none", 404
    return json.dumps({"id": 1001, "kind": what + sub, "text": "private words of the owner zqmark-a"})


@app.route("/<any(fv,fs):k>/name", methods=["GET", "PATCH"])
def ftname(k):
    if WHO() != "a": return "no", 403
    if request.method == "PATCH":
        d = request.get_json()
        if "etag" in d and d["etag"] != "right" or k == "fs" and "etag" not in d: return "changed by somebody else", 409
        FT[k] = d["name"]
    return json.dumps({"name": FT[k], "about": "a page that only the owner can read"})


@app.route("/ca/<path:p>")
def catchall(p): return "<html><body>Welcome to our shop, please choose a product</body></html>"


if __name__ == "__main__":
    app.run("127.0.0.1", 5099, threaded=True)
