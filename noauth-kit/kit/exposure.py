"""Exposed files and endpoints. A status code is never enough: the content must match."""
import json
import re
import secrets
from urllib.parse import urljoin

from . import db


def rx(pattern, html_ok=False):
    compiled = re.compile(pattern, re.S | re.M)

    def match(response):
        if response.status != 200 or (not html_ok and "text/html" in response.ctype):
            return None
        found = compiled.search(response.body)
        return found.group(0)[:80].decode("utf-8", "replace") if found else None
    return match


def env_file(response):
    body = response.body
    if response.status != 200 or "text/html" in response.ctype or b"<html" in body[:500].lower():
        return None
    keys = re.findall(rb"^([A-Z][A-Z0-9_]{2,})=", body, re.M)
    # only key names are stored, never values
    return "keys: " + b", ".join(keys[:8]).decode() if len(keys) >= 2 else None


def json_with(*wanted):
    def match(response):
        if response.status != 200:
            return None
        try:
            data = json.loads(response.body)
        except ValueError:
            return None
        hit = [k for k in wanted if isinstance(data, dict) and k in data]
        return f"JSON keys: {hit}" if hit else None
    return match


INTROSPECTION = json.dumps({"query": "{__schema{queryType{name}}}"}).encode()

# id, path, severity, matcher, POST body
CHECKS = [
    ("EXP-GIT", ".git/HEAD", "high", rx(rb"\A(ref: refs/\S+|[0-9a-f]{40})\s*\Z"), None),
    ("EXP-GITCFG", ".git/config", "high", rx(rb"^\[core\]"), None),
    ("EXP-ENV", ".env", "high", env_file, None),
    ("EXP-SVN", ".svn/wc.db", "high", rx(rb"\ASQLite format 3"), None),
    ("EXP-DSSTORE", ".DS_Store", "low", rx(rb"\A\x00\x00\x00\x01Bud1"), None),
    ("EXP-AWS", ".aws/credentials", "critical", rx(rb"aws_access_key_id\s*="), None),
    ("EXP-NPMRC", ".npmrc", "high", rx(rb"_authToken="), None),
    ("EXP-SQL", "backup.sql", "critical", rx(rb"\A(-- (MySQL|MariaDB) dump|-- PostgreSQL database dump)"), None),
    ("EXP-SQL2", "dump.sql", "critical", rx(rb"\A(-- (MySQL|MariaDB) dump|-- PostgreSQL database dump)"), None),
    ("EXP-ZIP", "backup.zip", "high", rx(rb"\APK\x03\x04"), None),
    ("EXP-TGZ", "backup.tar.gz", "high", rx(rb"\A\x1f\x8b\x08"), None),
    ("EXP-PHPINFO", "phpinfo.php", "low", rx(rb"<title>phpinfo\(\)</title>|PHP Version \d", True), None),
    ("EXP-SSTATUS", "server-status", "medium", rx(rb"Apache Server Status for", True), None),
    ("EXP-ACT", "actuator", "low", json_with("_links"), None),
    ("EXP-ACTENV", "actuator/env", "high", json_with("propertySources"), None),
    ("EXP-HEAP", "actuator/heapdump", "critical", rx(rb"\A(JAVA PROFILE|\x1f\x8b\x08)"), None),
    ("EXP-PPROF", "debug/pprof/", "medium", rx(rb"Types of profiles available", True), None),
    ("EXP-SWAGGER", "swagger.json", "info", json_with("swagger", "openapi"), None),
    ("EXP-OPENAPI", "openapi.json", "info", json_with("swagger", "openapi"), None),
    ("EXP-APIDOCS", "v3/api-docs", "info", json_with("swagger", "openapi"), None),
    ("EXP-GQL", "graphql", "low", rx(rb'"__schema"\s*:\s*\{'), INTROSPECTION),
    ("EXP-TRACE", "trace.axd", "medium", rx(rb"Application Trace", True), None),
    ("EXP-ELMAH", "elmah.axd", "medium", rx(rb"Error Log for", True), None),
    ("EXP-IGNITION", "_ignition/health-check", "medium", json_with("can_execute_commands"), None),
    ("EXP-PROM", "metrics", "low", rx(rb"^# HELP \w+ "), None),
    ("EXP-WPUSERS", "wp-json/wp/v2/users", "info", rx(rb'\A\[\{"id":\d+,.*"slug":"'), None),
    ("EXP-RAILS", "rails/info/routes", "medium", rx(rb"<title>Routes</title>", True), None),
    ("EXP-SECTXT", ".well-known/security.txt", "info", rx(rb"^Contact:"), None),
]


def run(client, bases):
    for base in bases:
        base = base.rstrip("/") + "/"
        # negative control: a path that cannot exist, to catch catch-all pages
        control = client.request(urljoin(base, "nk-" + secrets.token_hex(8)))
        if control is None:
            print(f"  unreachable: {base}")
            continue
        for check_id, path, severity, matcher, body in CHECKS:
            url = urljoin(base, path)
            kwargs = {"method": "POST", "data": body, "headers": {"Content-Type": "application/json"}} if body else {}
            try:
                first = client.request(url, **kwargs)
                proof = first and matcher(first)
                if not proof or matcher(control):
                    continue
                second = client.request(url, **kwargs)
                if not (second and matcher(second)):
                    continue
            except Exception as error:
                print(f"  skipped {url}: {error}")
                continue
            db.add(client.scope.program, check_id, url, f"Exposed {path}", severity,
                   evidence=f"{proof} | matched twice, absent on random-path control")
