"""A local practice target: real flaws next to look-alike decoys. Listens on 127.0.0.1 only."""
import html
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

HOME = """<html><head><meta charset=utf-8></head><body>
<a href="/search?q=a">s</a><a href="/safe-search?q=a">ss</a><a href="/go?next=/home">g</a>
<a href="/safe-go?next=/home">sg</a><a href="/tpl?name=bob">t</a><a href="/safe-tpl?name=bob">st</a>
<a href="/item?id=1">i</a><a href="/view?file=a.txt">v</a><a href="/careers">Careers</a>
<a href="https://out-of-scope.invalid/x">partner</a>
<script src="/static/app.js"></script><script src="//code.tidio.co/abc.js"></script></body></html>"""
CAREERS = """<html><body><form method=post action=/apply enctype=multipart/form-data>
<input name=email type=email><input name=cv type=file accept=.pdf></form></body></html>"""
JS = 'fetch("/api/me");const k="AKIAABCDEFGHIJKLMNOP";\n//# sourceMappingURL=app.js.map\n'


class Lab(BaseHTTPRequestHandler):
    server_version, sys_version = "Apache/2.4.49", ""

    def version_string(self):
        return "Apache/2.4.49 (Unix)"

    def log_message(self, *args):
        pass

    def reply(self, body, ctype="text/html", status=200, extra=()):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for key, value in extra:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.reply("<html>Welcome</html>")

    def do_GET(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        path = url.path
        if path == "/":
            self.reply(HOME)
        elif path == "/careers":
            self.reply(CAREERS)
        elif path == "/static/app.js":
            self.reply(JS, "application/javascript")
        elif path == "/static/app.js.map":
            self.reply('{"version":3,"sources":["a.js"]}', "application/json")
        elif path == "/api/me":
            cors = [("Access-Control-Allow-Origin", self.headers.get("Origin", "")),
                    ("Access-Control-Allow-Credentials", "true")]
            self.reply('{"user":null}', "application/json", extra=cors)
        elif path == "/.git/HEAD":
            self.reply("ref: refs/heads/main\n", "text/plain")
        elif path == "/.env":
            self.reply("DB_HOST=db\nDB_PASSWORD=supersecret\n", "text/plain")
        elif path == "/actuator/env":
            self.reply('{"propertySources":[]}', "application/json")
        elif path == "/search":
            self.reply(f"<html>Results for {q.get('q', '')}</html>")
        elif path == "/safe-search":
            self.reply(f"<html>Results for {html.escape(q.get('q', ''))}</html>")
        elif path == "/go":
            self.reply("", status=302, extra=[("Location", q.get("next", "/"))])
        elif path == "/safe-go":
            self.reply("", status=302, extra=[("Location", "/home")])
        elif path == "/tpl":
            name = re.sub(r"\{\{(\d+)\*(\d+)\}\}", lambda m: str(int(m[1]) * int(m[2])), q.get("name", ""))
            self.reply(f"<html>Hi {html.escape(name)}</html>")
        elif path == "/safe-tpl":
            self.reply(f"<html>Hi {html.escape(q.get('name', ''))}</html>")
        elif path == "/item":
            broken = q.get("id", "").count("'") % 2
            self.reply("<html>You have an error in your SQL syntax</html>" if broken else "<html>item</html>")
        elif path == "/view":
            leak = "etc/passwd" in q.get("file", "")
            self.reply("root:x:0:0:root:/root:/bin/bash\n" if leak else "file", "text/plain")
        else:
            self.reply("<html><title>Welcome</title>Nothing here, but status 200</html>")  # catch-all decoy


def serve():
    return ThreadingHTTPServer(("127.0.0.1", 0), Lab)
