#!/usr/bin/env python3
"""Builds a ranked test plan for one target from what recon found, and keeps score of what was really run.
  plan.py targets/NAME [--accounts 0|1|2]      detect technology and features, write PLAN.md, show the next 15
  plan.py targets/NAME mark ID x "note"        x clean, ! finding, - not applicable, B blocked (note required)
  plan.py targets/NAME next [N]                next N open checks
Optional files in the target folder: signals.txt (one word per line, -word removes a wrong guess), exclude.txt (check ID, 'cat:Name' or 'P5': not paid by the policy)."""
import collections, json, pathlib, re, sys
import bb

R = pathlib.Path(__file__).resolve().parent.parent
SIG = {  # signal: what gives it away in addresses, headers, technology names or scripts
    "nextjs": r"/_next/static|__NEXT_DATA__|\bNext\.js", "react": r"\bReact\b|react-dom", "nuxt": r"/_nuxt/|__NUXT__|\bNuxt", "sveltekit": r"/_app/immutable/|\bSvelteKit", "astro": r"/_astro/|astro-island|\bAstro\b",
    "reactrouter": r"__remixContext|__reactRouterContext|/__manifest\?", "angular": r"ng-version|\bAngular(JS)?\b", "vue": r"data-v-app|\bVue\.js|createApp\(", "node": r"\bExpress\b|\bNode\.js|connect\.sid", "spring": r"\bSpring\b|Whitelabel Error|/actuator\b", "java": r"JSESSIONID|\bJava\b|\.(jsp|do|action)([?;]|$)", "tomcat": r"Tomcat",
    "laravel": r"laravel_session|\bLaravel|/livewire/", "symfony": r"\bSymfony|/_profiler|sf_redirect", "django": r"csrfmiddlewaretoken|\bDjango", "rails": r"\bRuby on Rails|/rails/active_storage|authenticity_token", "fastapi": r"\bFastAPI", "flask": r"\bFlask\b|Werkzeug", "aspnet": r"\bASP\.NET|__VIEWSTATE|\.(aspx|ashx|asmx|axd)\b", "telerik": r"Telerik\.Web", "php": r"PHPSESSID|\bPHP\b|\.php\b",
    "nginx": r"\bNginx\b", "apache": r"Apache( HTTP Server|/2)", "iis": r"\bIIS\b", "wasm": r"\.wasm\b", "wordpress": r"/wp-(content|includes|json)|\bWordPress", "drupal": r"\bDrupal|/sites/default/files", "magento": r"\bMagento|/static/version\d", "shopify": r"cdn\.shopify|\bShopify", "headlesscms": r"ctfassets\.net|cdn\.sanity\.io|\bStrapi|directus|storyblok|prismic\.io", "aem": r"/etc\.clientlibs/|/content/dam/|Adobe Experience Manager",
    "salesforce": r"/s/sfsites/|force\.com|my\.site\.com", "sharepoint": r"/_layouts/|SharePoint", "powerpages": r"powerappsportals|/_portal/", "sap": r"/sap/(bc|public)|/irj/", "zendesk": r"zdassets|zendesk\.com", "freshdesk": r"freshdesk|freshchat", "intercom": r"intercom(cdn|\.io|Settings)", "chat": r"livechat|tawk\.to|drift\.com|crisp\.chat|zopim|tidio\.co|botpress|voiceflow|df-messenger|usemessages\.com|embeddedservice_bootstrap|landbot|chatbase", "keycloak": r"/realms/[\w-]+/|\bKeycloak", "auth0": r"\.auth0\.com|auth0-spa", "okta": r"okta(cdn)?\.com|okta-signin", "cognito": r"cognito-(idp|identity)|amazoncognito\.com", "firebase": r"firebase(io|app|config)|firestore\.googleapis", "supabase": r"supabase\.co|supabase-js",
    "s3": r"s3[.-][\w.-]*amazonaws|x-amz-|storage\.googleapis|r2\.cloudflarestorage|AmazonS3|MinIO", "azure": r"blob\.core\.windows\.net|azurewebsites", "cloudfn": r"lambda-url\.|\.run\.app|cloudfunctions\.net|execute-api\.|workers\.dev|azurewebsites", "registry": r"/v2/_catalog|Artifactory|Nexus Repository|\bHarbor\b", "k8s": r"\bKubernetes|Argo CD|\bRancher", "ci": r"\bJenkins|TeamCity|\bGitLab|\bGitea|SonarQube", "github": r"github\.com/[\w-]+/[\w.-]+", "dash": r"\bGrafana|\bKibana|\bPrometheus\b|Airflow|Metabase|Superset", "notebook": r"Jupyter|Streamlit|Gradio|MLflow", "lowcode": r"\bn8n\b|Flowise|Langflow|Retool|Appsmith|LiteLLM", "appliance": r"FortiGate|FortiWeb|NetScaler|GlobalProtect|Pulse Secure|Ivanti|SonicWall|\bBIG-IP", "servicenow": r"service-?now", "atlassian": r"atlassian|\bJira\b|\bConfluence\b", "apim": r"azure-api\.net|\bApigee|\bKong\b|WSO2",
    "graphql": r"/graphql\b|__typename|apollo", "grpc": r"grpc-web|application/grpc", "ws": r"wss?://|socket\.io|signalr", "sse": r"EventSource\(|text/event-stream", "soap": r"\?wsdl\b|SOAPAction|\.asmx\b", "jsonrpc": r"\"?jsonrpc\"?\s*[:=]", "api": r"/api/|/v[1-9]/|/rest/|openapi|swagger", "apikey": r"api[-_]?keys?/|developer/keys|personal[-_]access[-_]token", "jwt": r"\beyJ[\w-]{10,}\.eyJ|jwt", "mcp": r"/mcp\b|model-?context-?protocol|oauth-protected-resource",
    "login": r"/(log-?in|sign-?in|auth)\b", "signup": r"/(sign-?up|register|registration|join)\b", "reset": r"(forgot|reset)[-_]?password|password[-/_]?reset", "2fa": r"\b(2fa|mfa|totp|two-?factor|otp)\b", "passkey": r"navigator\.credentials|webauthn|passkey", "qr": r"qr[-_]?(code)?[-_]?login|device_code|/device\b", "sso": r"/oauth2?/|/authorize\b|openid|/sso\b|response_type=", "saml": r"\bsaml", "scim": r"/scim/", "tenant": r"/(orgs?|organi[sz]ations?|workspaces?|teams?|tenants?|members|invit\w+)\b", "share": r"/(share|shared|public[-_]link)\b", "pay": r"/(checkout|cart|basket|payments?|billing|orders?|subscriptions?|coupons?|refunds?)\b|stripe|adyen|braintree|paypal", "upload": r"/(uploads?|attachments?|files?|avatars?|media)\b|multipart/form-data|type=.?file", "export": r"/(exports?|reports?|pdf|invoices?|print|download)\b", "search": r"/(search|autocomplete|suggest)\b|[?&](q|query|search|sort|filter)=", "urlfetch": r"[?&](url|uri|link|src|feed|image_?url|webhook|callback)=|/(proxy|fetch|preview|unfurl|import)\b", "webhook": r"webhooks?", "connector": r"/(integrations?|connectors?|connections)\b", "email": r"/(newsletter|contact|invite|send-?mail)\b", "sms": r"/(sms|phone|verify-phone)\b", "richtext": r"tinymce|ckeditor|quill|prosemirror|tiptap|markdown|dompurify", "xml": r"text/xml|application/xml|\.xml\b|DOMParser", "workflow": r"/(workflows?|automations?|formulas?)\b", "ai": r"openai|anthropic|copilot|/(chat|completions|assistant|ai)\b|chatbot", "gkey": r"AIza[\w-]{35}", "cache": r"cf-cache-status|x-cache\b|x-varnish|x-vercel-cache|\bVarnish|\bCloudFront|\bAkamai|\bFastly|\bCloudflare", "cdnimg": r"/cdn-cgi/image/|/_next/image|/_vercel/image|imgix|cloudinary", "mobile": r"apple-app-site-association|assetlinks\.json|play\.google\.com/store/apps|apps\.apple\.com", "extension": r"chromewebstore|chrome\.google\.com/webstore|externally_connectable", "desktop": r"electron|/downloads?/.*\.(exe|dmg|msi|appimage)", "js": r"\.m?js\b", "webdav": r"WebDAV|MS-Author-Via", "coldfusion": r"ColdFusion|\.cf[mc]\b|/CFIDE/", "proxydash": r"Traefik|HAProxy|\bEnvoy", "joomla": r"\bJoomla|/components/com_", "typo3": r"\bTYPO3|/typo3(conf|temp)/", "sitecore": r"Sitecore|/sitecore/|/-/media/", "dnn": r"DotNetNuke|/DesktopModules/", "prestashop": r"PrestaShop|OpenCart|WooCommerce", "moodle": r"\bMoodle|/pluginfile\.php", "forum": r"Discourse|Flarum|phpBB|vBulletin", "webmail": r"Zimbra|Roundcube|Rocket\.Chat|Outlook Web", "liferay": r"Liferay|/o/headless-|/web/guest", "geo": r"GeoServer|/geoserver/", "monitor": r"PaperCut|Zabbix|Nagios|Proxmox|vCenter|vSphere"}
RX = {k: re.compile(v, 0 if k in ("gkey", "jwt") else re.I) for k, v in SIG.items()}
BOOST = {"Access control": 4, "SSO and OAuth": 3, "Business logic": 3, "API": 3, "Cloud": 3, "Login and reset": 2, "AI features": 2, "Injection": 2, "Platforms": 2, "File upload": 2, "Session": 1, "Secrets": 2, "Client side": 1, "Third-party tech": 2}
ORDER = [("A", "Fast and signed out", 0), ("B", "One account", 1), ("C", "Two accounts", 2)]
MARK = {"x": "clean", "!": "finding", "-": "not applicable", "B": "blocked"}


# where a clue counts: product names only in server fingerprints, features only in in-scope addresses, scripts only for signatures that cannot be a passing mention
SCRIPT = set("cognito firebase supabase gkey auth0 okta intercom headlesscms cloudfn azure s3 passkey grpc ws sse graphql mcp richtext".split())
NAME = set("angular vue react node spring java tomcat laravel symfony django rails fastapi flask aspnet telerik php nginx apache iis wordpress drupal magento shopify aem salesforce sharepoint sap zendesk freshdesk intercom keycloak okta registry k8s ci dash notebook lowcode appliance servicenow atlassian apim cache webdav coldfusion proxydash joomla typo3 sitecore dnn prestashop moodle forum webmail monitor nextjs nuxt sveltekit astro headlesscms s3 cdnimg".split())
NOURL = set("k8s ci dash notebook lowcode appliance react vue angular nginx apache iis node github desktop atlassian zendesk servicenow apim cognito firebase supabase auth0 okta azure cloudfn headlesscms jwt gkey registry webdav proxydash forum webmail monitor".split())
STRICT = {"grpc": r"grpcweb|grpc-web-text|application/grpc-web", "ws": r"new WebSocket\(", "sse": r"new EventSource\(", "graphql": r"[\"'`/]graphql[\"'`?]", "mcp": r"[\"'`/]mcp[\"'`/?]", "s3": r"\.s3[.-][\w.-]{0,40}amazonaws\.com|storage\.googleapis\.com/[\w-]+|r2\.cloudflarestorage", "richtext": r"DOMPurify|ProseMirror|ql-editor|CKEDITOR", "intercom": r"intercomSettings|widget\.intercom\.io", "azure": r"[\w-]\.blob\.core\.windows\.net", "headlesscms": r"ctfassets\.net|cdn\.sanity\.io|a\.storyblok\.com|\.prismic\.io"}
SRX = {k: re.compile(STRICT[k]) if k in STRICT else RX[k] for k in SCRIPT}


def entries(f):
    """Requests in a browser recording. A damaged file is named and left out, it must not stop the rest."""
    try: return json.loads(pathlib.Path(f).read_text(encoding="utf-8-sig", errors="replace"))["log"]["entries"]
    except (ValueError, KeyError, TypeError): print(f"WARNING: {pathlib.Path(f).name} is not a complete recording (HAR): NOT tested, save it again"); return []


def signals(T):
    """{signal: (times seen, example)} from recon output, browser HAR files and saved scripts (at most 80 MB)."""
    t = bb.Target(T / "scope.txt"); n = collections.Counter(); ex = {}

    def hit(k, where):
        n[k] += 1; ex.setdefault(k, where[:70])
    urls = set()
    for f in T.glob("recon/live.jsonl"):
        for l in open(f, errors="replace"):
            try: d = json.loads(l)
            except ValueError: continue
            u = d.get("url", ""); urls.add(u)
            if not t.ok(u): continue
            text = " | ".join([*(d.get("tech") or []), d.get("webserver") or "", d.get("title") or "", str(d.get("cdn_name") or "")])
            for k in NAME:
                if RX[k].search(text): hit(k, u)
    for f in [*T.glob("recon/params.tsv"), *T.glob("recon/katana.jsonl"), *T.glob("recon/js.txt"), *T.glob("recon/signals.auto.txt")]:
        if f.name == "signals.auto.txt":
            for l in f.read_text().splitlines():
                k, _, w = l.partition("\t"); hit(k, w) if k in RX else None
            continue
        with open(f, errors="replace") as fh: urls |= set(re.findall(r"https?://[^\s\"\\<>]{4,300}", fh.read(60_000_000)))
    for f in T.glob("private/*.har"):
        for e in entries(f):
            urls.add(e["request"]["url"])
    shapes = {}  # one address per host and path shape is enough
    for u in urls:
        shapes.setdefault(re.sub(r"\d+|[0-9a-fA-F-]{16,}|=[^&]*", "0", u)[:120], u)
    any_rx = re.compile("|".join(f"(?:{v})" for k, v in SIG.items() if k not in NOURL), re.I)
    for u in shapes.values():
        p = re.sub(r"^https?://[^/]+", "", u)
        if any_rx.search(p) and t.ok(u):
            for k, rx in RX.items():
                if k not in NOURL and n[k] < 200 and rx.search(p): hit(k, u)
    left = 80_000_000
    for f in sorted([*T.glob("recon/jsall/*.js"), *T.glob("recon/js/**/*.js*"), *T.glob("recon/js/**/*.txt")]):
        if not f.is_file() or left <= 0: continue
        text = open(f, errors="replace").read(min(left, 8_000_000)); left -= len(text)
        for k, rx in SRX.items():
            if rx.search(text): hit(k, "script " + f.name)
    if left <= 0: print("NOTE: scripts over 80 MB were not read; add missing words to signals.txt")
    own = T / "signals.txt"
    for w in own.read_text().split() if own.exists() else []:
        if w[0] == "-": n.pop(w[1:], None)
        elif w not in RX: sys.exit(f"signals.txt: unknown word {w}; known: {' '.join(sorted(RX))}")
        else: hit(w, "added by hand")
    return {k: f"{n[k]}x, {ex[k]}" for k in n if n[k]}


def rank(d, on):
    p = [int(x) for x in re.findall(r"P(\d)", d["sev"])]
    return (5 - min(p)) * 2 + (5 - max(p)) + BOOST.get(d["cat"], 0) + (3 if on != ["any"] else 0) - (4 if d["verdict"] == "CHAIN" else 0) - (2 if "⚠️" in d["steps"] else 0)


def build(T, acc):
    db = [json.loads(l) for l in (R / "vulndb.jsonl").read_text().splitlines() if l.strip()]
    sig = signals(T); ex = T / "exclude.txt"; ex = {l.split("#")[0].strip() for l in ex.read_text().splitlines()} - {""} if ex.exists() else set()
    rows = []; skip = collections.Counter()
    for d in db:
        on = [s for s in d["on"].split(",") if s in sig or s == "any"]
        if d["verdict"] == "SKIP": skip["low value, log only"] += 1
        elif d["id"] in ex or "cat:" + d["cat"] in ex or d["sev"] in ex: skip["excluded by the policy"] += 1
        elif not on: skip["technology or feature not seen"] += 1
        else: rows.append({**{k: d[k] for k in ("id", "cat", "name", "sev", "acc", "steps", "valid_if", "false_if")}, "why": ",".join(on), "score": rank(d, on), "wait": d["acc"] > acc})
    rows.sort(key=lambda r: (-r["score"], r["id"]))
    return sig, rows, skip


def auto(T):
    """{check: last tool run} from runs.jsonl, written by our tools themselves."""
    f = T / "runs.jsonl"; out = {}
    for l in f.read_text().splitlines() if f.exists() else []:
        try: d = json.loads(l)
        except ValueError: continue
        for i in d["ids"] if d.get("ok") else []: out[i] = f"{d['tool']} {d['time'][:10]}: {d['note'][:160]}"
    return out


def main():
    if len(sys.argv) < 2 or not (T := pathlib.Path(sys.argv[1]).resolve()).is_dir():
        sys.exit(__doc__)
    a = sys.argv[2:]; sf = T / "plan.json"; st = json.loads(sf.read_text()) if sf.exists() else {"accounts": 0, "marks": {}}
    if a[:1] == ["mark"]:
        ids = {json.loads(l)["id"] for l in (R / "vulndb.jsonl").read_text().splitlines() if l.strip()}
        if len(a) < 4 or a[1] not in ids or a[2] not in MARK or not a[3].strip():
            sys.exit("usage: mark ID x|!|-|B \"what was sent and what came back\"")
        st["marks"][a[1]] = [a[2], a[3]]
    if "--accounts" in a:
        st["accounts"] = int(a[a.index("--accounts") + 1])
    sf.write_text(json.dumps(st, indent=1))
    sig, rows, skip = build(T, st["accounts"]); M = st["marks"]; G = auto(T)
    n = int(a[1]) if a[:1] == ["next"] and len(a) > 1 else 15
    todo = sorted((r for r in rows if r["id"] not in M and not r["wait"]), key=lambda r: r["id"] in G); wait = [r for r in rows if r["id"] not in M and r["wait"]]
    out = [f"# Test plan for {T.name}", "", "Made by `bin/plan.py`; change marks with `plan.py ... mark`, not by hand. Order = possible reward, how specific the clue is, and our own results.", "",
           f"**{len(rows)} checks fit this target** · {sum(r['id'] in M for r in rows)} done · {len(todo)} open now, {sum(r['id'] in G for r in todo)} of them already run by a tool and waiting for a judgement (~) · {len(wait)} waiting for another account · left out: " + ", ".join(f"{v} {k}" for k, v in skip.items()), "",
           "**Seen:** " + (", ".join(f"{k} ({v})" for k, v in sorted(sig.items())) or "nothing yet: run recon, or add words to signals.txt")]
    for code, title, need in ORDER:
        for lab, deep in (("likely high or critical", 1), ("likely low or medium", 0)):
            part = [r for r in rows if r["acc"] == need and (min(map(int, re.findall(r"P(\d)", r["sev"]))) <= 2) == bool(deep)]
            if part:
                out += ["", f"## {code}{'1' if deep else '2'} {title}, {lab}"] + [f"- [{M[r['id']][0] if r['id'] in M else '~' if r['id'] in G else ' '}] **{r['id']}** {r['sev']} {r['name']} · {r['why']}" + (f" · {M[r['id']][1]}" if r["id"] in M else f" · {G[r['id']]}" if r["id"] in G else "") for r in part]
    (T / "PLAN.md").write_text("\n".join(out) + "\n")
    print(out[4].replace("*", "")); print("seen:", " ".join(sorted(sig)))
    for r in todo[:n]:
        print(f"\n{r['id']} [{r['sev']}] {r['name']}  (because: {r['why']})\n  do:    {r['steps']}\n  valid: {r['valid_if']}\n  not:   {r['false_if']}" + (f"\n  tool:  {G[r['id']]}" if r["id"] in G else ""))


if __name__ == "__main__":
    main()
