"""Map the no-login surface: pages, parameters, forms, uploads, JavaScript, chat widgets. Never submits anything."""
import json
import re
from html.parser import HTMLParser
from urllib.parse import urldefrag, urljoin, urlsplit

from . import db
from .scope import ScopeError

CHAT = {
    "Intercom": r"widget\.intercom\.io|intercomSettings", "Drift": r"js\.driftt\.com",
    "Zendesk": r"static\.zdassets\.com|zEmbed", "Tidio": r"code\.tidio\.co", "Crisp": r"client\.crisp\.chat",
    "Freshchat": r"wchat\.freshchat\.com", "Tawk": r"embed\.tawk\.to", "Botpress": r"cdn\.botpress\.cloud",
    "Voiceflow": r"cdn\.voiceflow\.com", "Dialogflow": r"dialogflow|df-messenger",
    "Salesforce": r"embeddedservice_bootstrap|embeddedMessaging", "HubSpot": r"js\.usemessages\.com",
    "custom": r"chat[-_]?bot|ai[-_]?assistant|/api/chat\b",
}
# high-precision patterns only; Google API keys are often public by design
SECRETS = {
    "aws-access-key": r"\bAKIA[0-9A-Z]{16}\b", "github-token": r"\bgh[pousr]_[A-Za-z0-9]{36}\b",
    "stripe-live-secret": r"\bsk_live_[A-Za-z0-9]{24,}\b", "slack-token": r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b",
    "private-key": r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
}
API_PATH = re.compile(r"""["'`](/(?:api|rest|graphql|v[1-9])(?:/[A-Za-z0-9_\-./]*)?(?:\?[A-Za-z0-9_\-=&%]*)?)["'`]""")
CAREER = re.compile(r"career|/jobs?\b|apply|resume|vacanc|recruit", re.I)
STATIC = re.compile(r"\.(png|jpe?g|gif|svg|ico|css|woff2?|ttf|mp4|webm|pdf|zip)$", re.I)


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.scripts, self.forms, self.generator = [], [], [], ""

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        if tag in ("a", "iframe"):
            self.links.append(a.get("href") or a.get("src") or "")
        elif tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        elif tag == "meta" and a.get("name", "").lower() == "generator":
            self.generator = a.get("content", "")
        elif tag == "form":
            self.forms.append({"action": a.get("action", ""), "method": a.get("method", "get").lower(),
                               "enctype": a.get("enctype", ""), "inputs": []})
        elif tag in ("input", "textarea", "select") and self.forms:
            self.forms[-1]["inputs"].append({"name": a.get("name", ""), "type": a.get("type", tag),
                                             "accept": a.get("accept", "")})


def tech_from(headers, generator, body, host):
    found = []
    for source in ("server", "x-powered-by"):
        value = headers.get(source, "")
        distro = bool(re.search(r"ubuntu|debian|centos|red hat|\.el\d", value, re.I))
        for token in re.split(r"[\s,]+", re.sub(r"\([^)]*\)", " ", value)):
            name, _, version = token.partition("/")
            if name[:1].isalpha():
                found.append((name, version, distro, source))
    if headers.get("x-jenkins"):
        found.append(("Jenkins", headers["x-jenkins"], False, "x-jenkins"))
    if headers.get("x-aspnet-version"):
        found.append(("ASP.NET", "", False, "x-aspnet-version"))
    for value, source in ((headers.get("x-generator", ""), "x-generator"), (generator, "meta generator")):
        m = re.match(r"([A-Za-z][A-Za-z .]*?)\s*(\d[\d.]*)?(?:\s|$|\()", value)
        if m:
            found.append((m.group(1).strip(), m.group(2) or "", False, source))
    if "/_next/static/" in body:
        found.append(("Next.js", "", False, "html"))
    if "/wp-content/" in body:
        found.append(("WordPress", "", False, "html"))
    return [{"host": host, "product": p, "version": v, "distro": d, "source": s} for p, v, d, s in found]


def run(client, starts, max_pages=150):
    program = client.scope.program
    queue, seen = list(starts), set()
    inv = {"pages": [], "param_urls": [], "forms": [], "uploads": [], "scripts": [], "api_paths": [],
           "chat": [], "career": [], "tech": []}
    scripts = set()

    def push(base, link, into):
        url = urldefrag(urljoin(base, link.strip()))[0]
        try:
            client.scope.check_url(url)
        except (ScopeError, ValueError):
            return
        into(url)

    def enqueue(url):
        if urlsplit(url).query:
            inv["param_urls"].append(url)
        if not STATIC.search(urlsplit(url).path):
            queue.append(url)

    while queue and len(seen) < max_pages:
        url = queue.pop(0)
        if url in seen:
            continue
        seen.add(url)
        try:
            response = client.request(url)
        except ScopeError as error:
            print(f"  skipped: {error}")
            continue
        if not response:
            continue
        if 300 <= response.status < 400:
            push(url, response.headers.get("location", ""), enqueue)
            continue
        if "text/html" not in response.ctype:
            continue
        body = response.text
        page = Page()
        page.feed(body)
        inv["pages"].append(url)
        inv["tech"] += tech_from(response.headers, page.generator, body, urlsplit(url).netloc)
        if CAREER.search(urlsplit(url).path):
            inv["career"].append(url)
        for vendor, pattern in CHAT.items():
            if re.search(pattern, body, re.I):
                inv["chat"].append({"page": url, "vendor": vendor})
        for link in page.links:
            push(url, link, enqueue)
        for src in page.scripts:
            push(url, src, scripts.add)
        for form in page.forms:
            form["page"], form["action"] = url, urljoin(url, form["action"] or url)
            inv["forms"].append(form)
            if any(i["type"].lower() == "file" for i in form["inputs"]):
                inv["uploads"].append(form)

    for url in sorted(scripts):
        response = client.request(url, limit=3_000_000)
        if not response or response.status != 200:
            continue
        inv["scripts"].append(url)
        body = response.text
        for path in sorted(set(API_PATH.findall(body))):
            push(url, path, lambda u: (inv["api_paths"].append(u), urlsplit(u).query and inv["param_urls"].append(u)))
        for kind, pattern in SECRETS.items():
            match = re.search(pattern, body)
            if match:
                value = match.group(0)
                db.add(program, "JS-SECRET", url, f"Possible {kind} in JavaScript", "high",
                       param=kind, evidence=f"{value[:6]}...redacted ({len(value)} chars)",
                       notes="Report only if live and it grants real access. Do not use it beyond what policy allows.")
        mapping = re.search(r"//# sourceMappingURL=(?!data:)(\S+)\s*$", body)
        if mapping:
            map_url = urljoin(url, mapping.group(1))
            try:
                mapped = client.request(map_url, limit=2000)
            except ScopeError:
                continue
            if mapped and mapped.status == 200 and '"sources"' in mapped.text:
                db.add(program, "EXP-SRCMAP", map_url, "JavaScript source map is public", "info",
                       notes="Usually informative unless it reveals secrets or hidden endpoints.")

    for key, value in inv.items():
        inv[key] = list({json.dumps(v, sort_keys=True): v for v in value}.values())
    out = client.scope.run_dir() / "inventory.json"
    out.write_text(json.dumps(inv, indent=2), encoding="utf-8")
    print("  " + ", ".join(f"{k}={len(v)}" for k, v in inv.items()))
    print(f"  inventory: {out}")
    return inv
