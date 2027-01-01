#!/usr/bin/env python3
"""Turn thousands of URLs into a short, ranked list of parameters worth testing.
Usage: cat waybackurls.txt gau.txt katana.jsonl | params.py targets/x/scope.txt [-o out.tsv]

Reads plain URLs and katana -jsonl output (with -fx it also reads forms, including file uploads).
Same endpoint + same parameters is listed once. Sends nothing.
"""
import argparse, json, re, sys
from urllib.parse import parse_qsl, unquote, urljoin, urlsplit
import bb

STATIC = re.compile(r"\.(png|jpe?g|gif|svg|ico|webp|css|woff2?|ttf|eot|mp4|mp3|webm|avif|js|map)$", re.I)
NOISE = re.compile(r"^(utm_\w+|gclid|fbclid|msclkid|_ga|_gl|mc_[ce]id|ver|v|cb|_|t|ts|timestamp)$", re.I)
# (rank, class, name pattern, value pattern, database IDs). A value match is stronger than a name match.
RULES = [
    (1, "ssrf", r"(url|uri|link|webhook|callback_?url|feed|proxy|fetch|import|endpoint|host|domain|site|image_?url|avatar_?url|pdf)$", r"^(https?:)?//", "INJ-SSRF OAUTH-REDIRECT CLI-REDIRECT"),
    (1, "file", r"^(file|filename|filepath|path|dir|folder|template|tpl|include|page|doc|document|download|attachment|lang|theme|view|layout)$", r"(\.\./|^/[a-z]+/|\.(php|html?|pdf|txt|xml|jsp|csv|log)$)", "INJ-LFI"),
    (1, "command", r"^(cmd|exec|command|run|ping|shell|process|daemon|cli)$", r"$^", "INJ-CMD"),
    (1, "xml", r"^(xml|soap|wsdl|saml\w*|samlresponse|samlrequest)$", r"^\s*(<\?xml|<\w+[ >])", "INJ-XXE AUTH-SAML"),
    (1, "object-id", r"(^id$|_id$|Id$|uuid|guid|^(user|account|order|invoice|org|tenant|customer|project|doc|file)(_?(id|no|num|number))$)", r"^(\d{2,}|[0-9a-f]{8}-[0-9a-f-]{27}|[0-9a-f]{24})$", "AC-IDOR AC-TENANT"),
    (1, "mass-assign", r"^(role|is_?admin|admin|privilege|permission|plan|price|amount|total|discount|credit|verified|status)$", r"$^", "AC-MASS LOGIC-PRICE"),
    (2, "redirect", r"^(redirect\w*|return\w*|next|continue|goto|dest\w*|target|rurl|back|forward|to|out)$", r"$^", "CLI-REDIRECT OAUTH-REDIRECT"),
    (2, "auth-token", r"^(token|code|state|reset\w*|otp|jwt|access_token|id_token|session\w*|sid|api_?key|key|secret)$", r"^eyJ[\w-]+\.", "AUTH-RESET-LEAK AUTH-JWT SEC-KEYS"),
    (2, "query-lang", r"^(filter\w*|where|sort\w*|order\w*|query|fields|include|expand|select|group\w*|aggregate|criteria)$", r"^[\[{]", "INJ-SQL INJ-NOSQL INJ-ORM"),
    (2, "template", r"^(message|subject|body|content|template_\w+|preview|format|expression|formula)$", r"(\{\{|\$\{|<%)", "INJ-SSTI CLI-XSS-STORED"),
    (3, "reflected", r"^(q|s|search|keyword\w*|term|name|title|error\w*|msg|comment|callback|jsonp|text|email)$", r"$^", "CLI-XSS CLI-XSS-DOM INJ-SQL"),
    (4, "other", r"", r"$^", "review by hand only if the endpoint matters"),
]


def classify(name, value):
    name = name.split("[")[0]  # filter[name] is a filter
    for r in RULES[:-1]:
        if value and re.search(r[3], value, re.I):
            return r
    for r in RULES:
        if re.search(r[2], name, 0 if r[1] == "object-id" else re.I):
            return r


def shape(path):
    """/user/123/x and /user/456/x are one endpoint."""
    return re.sub(r"/(\d+|[0-9a-f]{8}-[0-9a-f-]{27}|[0-9a-f]{16,})(?=/|$)", "/{id}", path, flags=re.I)


def records(line):
    """Yield (method, url, [(param, value)], is_upload_form)."""
    if not line.startswith("{"):
        yield "GET", line, parse_qsl(urlsplit(line).query, keep_blank_values=True), False
        return
    d = json.loads(line)
    req, res = d.get("request") or {}, d.get("response") or {}
    url = req.get("endpoint") or d.get("url") or ""
    yield req.get("method", "GET"), url, parse_qsl(urlsplit(url).query, keep_blank_values=True) + parse_qsl(req.get("body") or ""), False
    for f in res.get("forms") or []:
        yield (f.get("method") or "GET").upper(), urljoin(url, f.get("action") or ""), [(p, "") for p in f.get("parameters") or []], "multipart" in (f.get("enctype") or "")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("scope")
    ap.add_argument("-o", "--out")
    a = ap.parse_args()
    t, seen, rows, total = bb.Target(a.scope), set(), [], 0
    for line in map(str.strip, sys.stdin):
        total += 1
        try:
            recs = list(records(line)) if line else []
        except ValueError:
            continue
        for method, url, ps, upload in recs:
            u = urlsplit(url)
            if not t.ok(url) or STATIC.search(u.path):
                continue
            ep = f"{u.scheme}://{u.netloc}{shape(u.path)}"
            if upload and (k := (method, ep, "UPLOAD")) not in seen:
                seen.add(k)
                rows.append((1, "upload", method, "(file field)", ep, "UP-TYPE UP-NAME UP-SVG UP-ID", url))
            if "{id}" in ep and (k := (method, ep, "PATHID")) not in seen:
                seen.add(k)
                rows.append((1, "object-id", method, "(id in path)", ep, "AC-IDOR AC-TENANT", url))
            for n, v in ps:
                if NOISE.match(n) or (method, ep, n) in seen:
                    continue
                seen.add((method, ep, n))
                rank, cls, _, _, ids = classify(n, unquote(v))
                rows.append((rank, cls, method, n, ep, ids, url))
    rows.sort(key=lambda r: (r[0], r[1], r[4]))
    text = "rank\tclass\tmethod\tparam\tendpoint\ttests\texample\n" + "".join("\t".join(map(str, r)) + "\n" for r in rows)
    if a.out:
        open(a.out, "w").write(text)
    else:
        print(text, end="")
    print(f"params: {total} lines in, {len(rows)} unique parameters out, {sum(r[0] == 1 for r in rows)} high priority", file=sys.stderr)


if __name__ == "__main__":
    main()
