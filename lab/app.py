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


for path, fn in R.items():
    app.add_url_rule("/" + path, path.replace("/", "_"), fn)
if __name__ == "__main__":
    app.run("127.0.0.1", 5099, threaded=True)
