#!/usr/bin/env python3
"""Browser-side flaws, tested in a real browser: script injection in the page's own code, open redirects by script, prototype pollution,
message listeners without an origin check, and secrets in the address that reach other companies. Harmless: a marker calls our own function.
Usage: page URLs on stdin | dom.py targets/x/scope.txt [--cookie private/a.txt] [--params q,next,...] [--max 40]
Our requests to in-scope hosts keep BB_RPS per server. Everything except GET is stopped in the browser, so pages cannot write.
CANDIDATE = our function really ran. SINK = the value reached a dangerous place but did not run: look by hand.
--cookie: file with one 'Cookie: a=b; c=d' line, sent to the page's own host only."""
import argparse, collections, os, pathlib, re, shutil, sys, time
from urllib.parse import parse_qsl, quote, urlencode, urlsplit
import bb

EVIL = "zq-other-site.example"
COMMON = "q search query next url redirect return returnUrl callback name message error lang tab id".split()
URLISH = re.compile(r"url|uri|next|redirect|return|goto|dest|target|continue|callback|link|back|^to$|^r$", re.I)
SECRET = re.compile(r"token|code|reset|otp|key|secret|session|invite|e-?mail|sig", re.I)
HOOK = """(() => { if (window.__zq) return; window.__zq = 1; let N = 0; const tell = window.zqtell, hot = v => typeof v === 'string' && v.includes('zqd9');
const log = (k, v) => { if (hot(v) && N++ < 200) tell('sinks', k + ': ' + v.slice(Math.max(0, v.indexOf('zqd9') - 30), v.indexOf('zqd9') + 60)); };
for (const [o, p] of [[Element.prototype, 'innerHTML'], [Element.prototype, 'outerHTML'], [HTMLIFrameElement.prototype, 'srcdoc'], [HTMLScriptElement.prototype, 'src']]) {
  const d = Object.getOwnPropertyDescriptor(o, p); if (d && d.set) Object.defineProperty(o, p, {...d, set(v) { log(p, String(v)); return d.set.call(this, v); }}); }
for (const [o, p, i] of [[Element.prototype, 'insertAdjacentHTML', 1], [Document.prototype, 'write', 0], [Document.prototype, 'writeln', 0], [Range.prototype, 'createContextualFragment', 0], [window, 'eval', 0], [window, 'setTimeout', 0], [window, 'setInterval', 0]]) {
  const f = o[p]; o[p] = function (...a) { log(p, typeof a[i] === 'string' ? a[i] : ''); return f.apply(p === 'eval' ? window : this, a); }; }
const A = EventTarget.prototype.addEventListener; EventTarget.prototype.addEventListener = function (t, h, ...r) {
  if (t === 'message' && this === window && h) { const s = String(h.handleEvent || h); tell('msg', {checked: /origin|\\.source\\b/.test(s), native: /\\[native code\\]/.test(s), code: s.slice(0, 160)}); } return A.call(this, t, h, ...r); }; })();"""


class Browser:
    def __init__(self, t, pw, cookie):
        self.t, self.next, self.cache = t, {}, {}
        self.b = pw.chromium.launch(executable_path=shutil.which("chromium") or shutil.which("google-chrome"), args=["--no-sandbox"])
        self.cookie, self.seen = cookie, []
        self.stopped = 0

    def wait(self, url):
        g = bb.group(urlsplit(url).hostname or ""); at = max(time.monotonic(), self.next.get(g, 0)); self.next[g] = at + 1 / bb.RPS
        time.sleep(max(0, at - time.monotonic()))

    def route(self, r):
        q = r.request; u = q.url
        try:
            if not u.startswith("http"): return r.continue_()
            top = q.is_navigation_request() and q.frame.parent_frame is None
            self.seen.append((u, top, (q.post_data or "")[:20000] if q.method != "GET" else "", q.headers.get("referer", "")))
            if q.method not in ("GET", "HEAD", "OPTIONS"): self.stopped += 1; return r.abort()
            if top and not self.t.ok(u): return r.abort()
            if q.resource_type in ("image", "media", "font"): return r.abort()
            if q.resource_type in ("script", "stylesheet"):
                if u not in self.cache:
                    self.wait(u); a = r.fetch(timeout=12000); self.cache[u] = (a.status, {k: v for k, v in a.headers.items() if k not in ("content-encoding", "content-length", "transfer-encoding")}, a.body())
                s, h, b = self.cache[u]; return r.fulfill(status=s, headers=h, body=b)
            self.wait(u); r.continue_(headers={**q.headers, **self.t.headers} if self.t.ok(u) else None)
        except Exception:
            try: r.abort()
            except Exception: pass

    def open(self, url, ask="null"):
        """Load one address in a fresh profile. Returns what the page did with our marker."""
        self.seen = []; hit = []; c = self.b.new_context(ignore_https_errors=True, service_workers="block"); o = urlsplit(url)
        if self.cookie: c.add_cookies([{"name": k, "value": v, "url": f"{o.scheme}://{o.netloc}/"} for k, _, v in (x.strip().partition("=") for x in self.cookie.split(";")) if k])
        c.expose_binding("zqrun", lambda src, n=0: hit.append(str(n))); out = {"status": 0, "hit": hit, "sinks": [], "msg": [], "ask": None}
        c.expose_binding("zqtell", lambda src, k, v: out[k].append(v) if self.t.ok(src["frame"].url) else None)  # told at once: the page may leave a moment later
        c.add_init_script(HOOK); c.route("**/*", self.route); p = c.new_page()
        p.on("dialog", lambda d: d.dismiss())
        try:
            r = p.goto(url, wait_until="load", timeout=20000); out["status"] = r.status if r else 0
        except Exception as e:
            out["error"] = str(e).split("\n")[0][:90]
        try:
            p.wait_for_timeout(700)
            if self.t.ok(p.url): out["ask"] = p.evaluate(ask)
        except Exception: pass
        out["seen"] = self.seen; c.close(); return out


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("scope"); a.add_argument("--cookie"); a.add_argument("--params", default=""); a.add_argument("--max", type=int, default=40); a = a.parse_args()
    V = pathlib.Path.home() / ".local/share/bugbounty-tools/browser-venv"  # own copy: the one from Kali's packages does not start
    if (V / "bin/python").exists() and not os.environ.get("ZQ_BROWSER"): os.environ["ZQ_BROWSER"] = "1"; os.execv(V / "bin/python", [str(V / "bin/python"), *sys.argv])
    try: from playwright.sync_api import sync_playwright
    except ImportError: sys.exit("browser part is missing: run setup/install.sh")
    t = bb.Target(a.scope); n = collections.Counter(); ck = ""
    if a.cookie: ck = next((l.split(":", 1)[1].strip() for l in pathlib.Path(a.cookie).read_text().splitlines() if l.lower().startswith("cookie:")), "") or sys.exit("no 'Cookie:' line in that file")
    pages = {}
    for u in bb.lines():
        if t.ok(u) and re.match(r"https?://", u): s = urlsplit(u); pages.setdefault((s.netloc, s.path, tuple(sorted(k for k, _ in parse_qsl(s.query, keep_blank_values=True)))), u)
    todo = list(pages.values())[:a.max]; left = len(pages) - len(todo)
    say = lambda kind, u, p, what: (n.update([kind]), print(f"{kind:9} {u.split('?')[0]} {p}: {what}"[:400], flush=True))
    with sync_playwright() as pw:
        B = Browser(t, pw, ck)
        for u in todo:
            s = urlsplit(u); base = f"{s.scheme}://{s.netloc}{s.path}"; have = dict(parse_qsl(s.query, keep_blank_values=True))
            r = B.open(u); first = r["status"]
            if r.get("error") or first in bb.BLOCK or first == 0: n["blocked or broken, NOT tested"] += 1; print("BLOCKED  ", base, first, r.get("error", "")); continue
            n["pages"] += 1; names = list(dict.fromkeys([*have, *filter(None, a.params.split(",")), *COMMON]))
            for m in r["msg"]:
                if not m["checked"] and not m["native"]: say("MESSAGE", u, "listener", "no origin check seen in: " + re.sub(r"\s+", " ", m["code"]))
            mk = lambda i: f"zqd9{i:02}"; X = lambda i: f"{mk(i)}'\"><img src=zq onerror=zqrun({i})><i>"
            stay = {k: v for k, v in have.items() if not URLISH.search(k)}  # other redirect values would take the page away before the test
            full = lambda f, h="": base + "?" + urlencode({**stay, **f}) + h
            # 1 all names at once with a harmless word: who is used by the page's scripts, and who leaves for another company?
            r = B.open(full({p: mk(i) for i, p in enumerate(names)}, "#" + mk(99))); used = {i for i in [*range(len(names)), 99] if any(mk(i) in x for x in r["sinks"])}
            for v, top, body, ref in r["seen"]:
                h = urlsplit(v).hostname or ""
                if top or t.ok(v): continue
                for i, p in enumerate(names):
                    if SECRET.search(p) and p in have and (mk(i) in v or mk(i) in body or mk(i) in ref):
                        say("LEAK", u, p, f"the value goes to {h}"); t.finding("SEC-FEEDBACKTOOLS", "P4", f"{base} {p}", f"value of '{p}' is sent to {h}", "real only if the value is still usable (reset link, login code) when it is sent: test with our own account")
            # 2 script injection: one request per name that the page's code touches, plus the names it already had
            for i in [i for i in range(len(names)) if i in used or names[i] in have] + [99]:
                v = B.open(full({names[i]: X(i)}) if i != 99 else full({}, "#" + X(99)) if stay else base + "#" + X(99)); where = names[i] if i != 99 else "#"
                if str(i) in v["hit"]: say("CANDIDATE", u, where, "our script ran"); t.finding("CLI-XSS-DOM" if v["sinks"] else "CLI-XSS", "P3", f"{base} {where}", "our harmless function ran in the page", "repeat by hand in a normal browser; read the CSP; show harm on our own account", full({}) if not any(SECRET.search(k) for k in have) else base)
                elif raw := [x for x in v["sinks"] if "<img" in x or x.startswith(("eval", "setT", "setI", "src"))]: say("SINK", u, where, raw[0])
                elif v["sinks"]: n["reached the page escaped"] += 1
                elif v["status"] in bb.BLOCK and v["status"] != first: n["blocked value"] += 1; print("BLOCKED  ", base, where, v["status"])
            # 3 redirects by script or server
            for i, p in enumerate(names):
                if not URLISH.search(p) or not (p in have or i in used or p in a.params.split(",")): continue
                if any(top and urlsplit(x).hostname == EVIL for x, top, *_ in B.open(full({p: f"https://{EVIL}/"}))["seen"]): say("REDIRECT", u, p, "the browser left for our address"); t.finding("CLI-REDIRECT", "P5", f"{base} {p}", "page sends the visitor to any address", "low alone: use it in a login or token flow")
                if "77" in B.open(full({p: "javascript:zqrun(77)//zqd9"}))["hit"]: say("CANDIDATE", u, p, "a javascript: address ran"); t.finding("CLI-XSS-DOM", "P3", f"{base} {p}", "javascript: address ran in the page", "repeat by hand; does it need a click?", full({}) if not any(SECRET.search(k) for k in have) else base)
            # 4 prototype pollution
            for k, q in (("query", "?__proto__[zqp]=zq1&__proto__.zqp=zq1&constructor[prototype][zqp]=zq1"), ("#", "#__proto__[zqp]=zq1&constructor[prototype][zqp]=zq1")):
                if B.open(base + q, "({}).zqp")["ask"] == "zq1": say("POLLUTION", u, k, "Object.prototype was changed"); t.finding("CLI-PROTO", "P4", f"{base} {k}", "address changes Object.prototype", "find a gadget: without one this is not a report", full({}) if not any(SECRET.search(k) for k in have) else base)
        stopped = B.stopped; B.b.close()
    t.ran("CLI-XSS-DOM CLI-PROTO CLI-POSTMSG CLI-REDIRECT SEC-FEEDBACKTOOLS", f"{n['pages']} pages in a browser, {dict(n)}", n["pages"])
    print("total:", dict(n), "| writes stopped in the browser:", stopped, "| over the limit, NOT tested:", left)


if __name__ == "__main__":
    main()
