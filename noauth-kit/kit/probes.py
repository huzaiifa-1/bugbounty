"""Low-impact GET parameter probes. Each uses random canaries and a baseline."""
import random
import re
import secrets
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from . import db

REDIRECT_NAMES = re.compile(r"url|next|redirect|return|dest|goto|continue|target|forward|rurl|callback", re.I)
FILE_NAMES = re.compile(r"file|path|page|template|doc|download|include|view|folder", re.I)
SQL_ERRORS = re.compile(
    r"you have an error in your sql syntax|unclosed quotation mark|pg_query\(\)|syntax error at or near|"
    r"sqlite3?\.OperationalError|ORA-0\d{4}|SQLSTATE\[\w+\]|quoted string not properly terminated", re.I)


def with_param(url, name, value):
    parts = urlsplit(url)
    query = [(k, value if k == name else v) for k, v in parse_qsl(parts.query, keep_blank_values=True)]
    if name not in [k for k, _ in query]:
        query.append((name, value))
    return urlunsplit(parts._replace(query=urlencode(query), fragment=""))


def reflection(client, url, name, original, baseline):
    hits = []
    for _ in range(2):  # two different canaries must both come back unencoded
        marker = f"nk{secrets.token_hex(3)}<i a=\"'>"
        response = client.request(with_param(url, name, marker))
        hits.append(bool(response and "text/html" in response.ctype and marker in response.text))
    if all(hits):
        return ("INJ-HTML", "medium", "Unencoded reflection (possible XSS)",
                "Two canaries reflected raw in HTML. NOT yet XSS: prove script execution in a browser.")


def redirect(client, url, name, original, baseline):
    if not (REDIRECT_NAMES.search(name) or original.startswith(("http", "/"))):
        return
    for value in ("https://nk-redirect.invalid/x", "//nk-redirect.invalid/x"):
        response = client.request(with_param(url, name, value))
        if response and 300 <= response.status < 400:
            location = response.headers.get("location", "")
            if urlsplit(location).hostname == "nk-redirect.invalid":
                return ("INJ-REDIRECT", "low", "Open redirect",
                        f"Location: {location}. Low alone: look for a token or OAuth chain.")


def template(client, url, name, original, baseline):
    for shape in ("{{%s}}", "${%s}", "<%%= %s %%>", "#{%s}"):
        results = []
        for _ in range(2):
            a, b = random.randint(1000, 9999), random.randint(1000, 9999)
            expected = f"nk{a * b}nk"
            response = client.request(with_param(url, name, "nk" + shape % f"{a}*{b}" + "nk"))
            results.append(bool(response and expected in response.text and expected not in baseline.text))
            if not results[-1]:
                break
        if results == [True, True]:
            return ("INJ-SSTI", "critical", "Server-side template evaluation",
                    f"Arithmetic in {shape % 'a*b'} was evaluated twice with random numbers. Stop here and report.")


def sql_error(client, url, name, original, baseline):
    if SQL_ERRORS.search(baseline.text):
        return
    broken = client.request(with_param(url, name, original + "'"))
    found = broken and SQL_ERRORS.search(broken.text)
    if not found:
        return
    balanced = client.request(with_param(url, name, original + "''"))
    if balanced and not SQL_ERRORS.search(balanced.text):
        return ("INJ-SQLERR", "high", "SQL error on unbalanced quote",
                f"'{found.group(0)}' with one quote, gone with two. Confirm manually; do not dump data.")


def traversal(client, url, name, original, baseline):
    if not FILE_NAMES.search(name):
        return
    proof = re.compile(r"root:[x*]?:0:0:")
    response = client.request(with_param(url, name, "../../../../../../../../etc/passwd"))
    if response and proof.search(response.text) and not proof.search(baseline.text):
        return ("INJ-LFI", "high", "Path traversal reads local files",
                "passwd signature returned. Do not read further files.")


def crlf(client, url, name, original, baseline):
    response = client.request(with_param(url, name, "nk\r\nX-Nk-Probe: 1"))
    if response and response.headers.get("x-nk-probe") == "1":
        return ("INJ-CRLF", "medium", "CRLF / response header injection", "Injected header came back.")


PARAM_PROBES = (reflection, redirect, template, sql_error, traversal, crlf)


def url_probes(client, url):
    program = client.scope.program
    origin = "https://nk-origin.invalid"
    response = client.request(url, headers={"Origin": origin})
    if (response and response.headers.get("access-control-allow-origin") == origin
            and response.headers.get("access-control-allow-credentials", "").lower() == "true"):
        db.add(program, "CFG-CORS", url, "CORS reflects any origin with credentials", "low",
               notes="Only matters if this returns private data to a cookie-authenticated user.")
    host = "nk-host.invalid"
    busted = with_param(url, "nkcb", secrets.token_hex(4))  # cache buster: never poison real users
    response = client.request(busted, headers={"X-Forwarded-Host": host})
    if response and (host in response.headers.get("location", "") or f"//{host}" in response.text):
        db.add(program, "CFG-XFH", url, "X-Forwarded-Host is used to build links", "low",
               notes="Check whether it is cached or used in emails. Keep a cache buster on every test.")


def run(client, urls):
    if not client.scope.allow.get("active_probes"):
        raise SystemExit("allow.active_probes is false in scope.json")
    seen = set()
    for url in urls:
        parts = urlsplit(url)
        params = parse_qsl(parts.query, keep_blank_values=True)
        shape = (parts.netloc, parts.path, tuple(sorted(k for k, _ in params)))
        if shape in seen:
            continue
        seen.add(shape)
        try:
            url_probes(client, url)
            baseline = client.request(url) if params else None
            if not baseline:
                continue
            for name, original in params:
                for probe in PARAM_PROBES:
                    result = probe(client, url, name, original, baseline)
                    if result:
                        check_id, severity, title, evidence = result
                        db.add(client.scope.program, check_id, url, title, severity, name, evidence)
        except Exception as error:
            print(f"  skipped {url}: {error}")
