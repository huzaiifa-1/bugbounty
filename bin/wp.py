#!/usr/bin/env python3
"""WordPress checks, run only where WordPress is detected.
Usage: cat live-urls.txt | wp.py targets/x/scope.txt

Read-only: no logins, no brute force, no wp-cron or pingback triggering.
"""
import json, re, sys
from concurrent.futures import ThreadPoolExecutor
import bb


def check(t, base):
    base = base.rstrip("/")
    home = t.get(base + "/")
    if not home or not (re.search(r"/wp-(content|includes)/", home[2]) or "/wp-json/" in (home[1].get("Link") or "")):
        return False
    get = lambda p, **k: t.get(base + p, **k) or (0, {}, "")
    ver = re.search(r'name="generator" content="WordPress ([\d.]+)', home[2])
    plugins = sorted(set(re.findall(r"/wp-content/plugins/([a-z0-9_-]+)/[^\"' ]*?(?:\?ver=([\w.]+))?[\"' ]", home[2])))
    t.finding("WP-DETECTED", "P5", base, f"WordPress {ver[1] if ver else '(version hidden)'}; plugins: {', '.join(' '.join(p).strip() for p in plugins)[:300] or 'none seen'}",
              "run intel.py wordpress and wpscan; compare plugin versions with known CVEs")

    for p in ("/wp-json/wp/v2/users", "/?rest_route=/wp/v2/users"):
        s, _, b = get(p)
        try:
            users = json.loads(b) if s == 200 else None
        except ValueError:
            users = None
        if isinstance(users, list) and users and "slug" in users[0]:
            mail = [u for u in users if u.get("email") or re.search(r"@|-(com|net|org)$", str(u.get("slug", "")) + str(u.get("name", "")))]
            if mail:
                t.finding("WP-USERS-EMAIL", "P4", base + p, f"{len(mail)} of {len(users)} listed users appear to expose an email address", "confirm by hand; report only if the policy accepts it")
            else:
                t.finding("WP-USERS", "P5", base + p, f"{len(users)} public author names", "WordPress design; do not report alone")
            break

    if "XML-RPC server accepts POST requests only" in get("/xmlrpc.php")[2]:
        q = b"<?xml version='1.0'?><methodCall><methodName>system.listMethods</methodName><params/></methodCall>"
        b = get("/xmlrpc.php", data=q, headers={"Content-Type": "text/xml"})[2]
        if "pingback.ping" in b:
            t.finding("WP-XMLRPC-PINGBACK", "P4", base + "/xmlrpc.php", "pingback.ping is enabled", "test with a callback host; report only if an HTTP request (not just DNS) arrives and has impact")
        else:
            t.finding("WP-XMLRPC", "P5", base + "/xmlrpc.php", "enabled, no pingback", "do not report alone")

    if get("/wp-cron.php")[0] == 200:
        t.finding("WP-CRON", "P5", base + "/wp-cron.php", "reachable (WordPress default)", "do not report: DoS claim, usually excluded")

    b = get("/wp-content/debug.log", headers={"Range": "bytes=0-20000"}, limit=20000)[2]
    if re.search(r"^\[\d\d-\w{3}-\d{4} .*PHP ", b, re.M):
        t.finding("WP-DEBUGLOG", "P3", base + "/wp-content/debug.log", "PHP debug log is public", "look for secrets, tokens or personal data; with paths only it is P5")

    for p in ("/wp-config.php.bak", "/wp-config.php~", "/wp-config.php.save", "/wp-config.php.old", "/wp-config.php.txt", "/wp-config.bak", "/.wp-config.php.swp"):
        if "DB_PASSWORD" in get(p)[2]:
            t.finding("WP-CONFIG", "P1", base + p, "config backup with database credentials (value not saved)", "do not use the credentials; report at once")
    if re.match(r"ref: refs/|[0-9a-f]{40}\s*$", get("/.git/HEAD")[2]):
        t.finding("EXPOSED-GIT", "P3", base + "/.git/HEAD", "git folder is public", "confirm source is readable with /.git/config and one object; do not dump it all")
    if re.search(r'name="weblog_title"|id="language-chooser"|step=1"', get("/wp-admin/install.php")[2]):
        t.finding("WP-INSTALL", "P1", base + "/wp-admin/install.php", "installer appears to be open", "do not submit it; screenshot and report")
    if "<title>Index of" in get("/wp-content/uploads/")[2]:
        t.finding("WP-LISTING", "P5", base + "/wp-content/uploads/", "directory listing", "only matters if private files are listed")
    return True


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    t = bb.Target(sys.argv[1])
    urls = [u if "://" in u else "https://" + u for u in bb.lines() if t.ok(u)]
    with ThreadPoolExecutor(10) as ex:
        n = sum(ex.map(lambda u: check(t, u), urls))
    print(f"wp: {len(urls)} sites, {n} run WordPress")


if __name__ == "__main__":
    main()
