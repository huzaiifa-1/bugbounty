#!/usr/bin/env python3
"""Exposed files and debug pages, GET only, first 3,000 bytes. Usage: expo.py scope.txt < live-urls. Writes expo.jsonl; strong hits become findings.
Every host is first asked for made-up paths, so a site that answers everything is not reported. Secret values are not stored."""
import os, sys, json, re, hashlib, concurrent.futures as cf, bb
S = {  # path: what the real thing looks like, severity
 '.git/HEAD': (r'^ref: refs/|^[0-9a-f]{40}\s*$', 'P2'), '.git/config': (r'\[core\]', 'P2'), '.svn/entries': (r'^\d+\s', 'P3'), '.hg/requires': (r'revlogv1', 'P3'),
 '.svn/wc.db': (r'^SQLite format 3', 'P2'), 'backup.sql': (r'^-- (MySQL|MariaDB|PostgreSQL database) dump', 'P1'), 'dump.sql': (r'^-- (MySQL|MariaDB|PostgreSQL database) dump', 'P1'), 'backup.zip': (r'^PK\x03\x04', 'P2'), 'backup.tar.gz': (r'^\x1f\ufffd\x08', 'P2'),
 '.git/logs/HEAD': (r'^[0-9a-f]{40} [0-9a-f]{40} ', 'P2'), 'adminer.php': (r'<title>Login - Adminer|adminer\.org', 'P3'), 'phpmyadmin/setup/index.php': (r'phpMyAdmin setup', 'P3'), 'letter_opener/': (r'(?i)<title>letter.?opener', 'P2'), 'backend_dev.php/': (r'sfWebDebug', 'P3'), '.vscode/sftp.json': (r'"(host|remotePath)"\s*:', 'P2'), 'sftp-config.json': (r'"(host|remote_path)"\s*:', 'P2'), 'WEB-INF/web.xml': (r'<web-app', 'P3'), 'storage/logs/laravel.log': (r'^\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\] \w+\.[A-Z]+:', 'P3'), 'siteminderagent/forms/login.fcc': (r'(?i)@smretries|@username=', 'P5'),
 '_ignition/health-check': (r'can_execute_commands', 'P3'), 'rails/info/routes': (r'<title>Routes</title>', 'P3'),  # no actuator/heapdump: asking for it makes the server write a full dump
 '.env': (r'(?m)^[A-Z][A-Z0-9_]{2,}\s*=', 'P2'), '.env.production': (r'(?m)^[A-Z][A-Z0-9_]{2,}\s*=', 'P2'), '.env.local': (r'(?m)^[A-Z][A-Z0-9_]{2,}\s*=', 'P2'),
 '.aws/credentials': (r'aws_access_key_id', 'P1'), '.npmrc': (r'_authToken|registry=', 'P3'), '.docker/config.json': (r'"auths"', 'P2'), '.htpasswd': (r'^[^:\s]+:\$', 'P2'),
 'wp-config.php.bak': (r'DB_PASSWORD', 'P1'), 'web.config': (r'<configuration', 'P4'), 'docker-compose.yml': (r'(?m)^services:', 'P3'), 'appsettings.json': (r'ConnectionStrings|Logging', 'P3'),
 'actuator': (r'"_links"', 'P4'), 'actuator/env': (r'propertySources', 'P2'), 'actuator/mappings': (r'dispatcherServlet', 'P3'), 'actuator/configprops': (r'"contexts"', 'P3'), 'env': (r'propertySources', 'P2'), 'management/env': (r'propertySources', 'P2'),
 'metrics': (r'# HELP', 'P4'), 'actuator/prometheus': (r'# HELP', 'P4'), 'debug/pprof/': (r'Types of profiles', 'P3'), 'debug/vars': (r'"memstats"', 'P3'), 'server-status': (r'Apache Server Status', 'P3'), 'server-info': (r'Apache Server Information', 'P4'),
 'phpinfo.php': (r'PHP Version', 'P4'), 'info.php': (r'PHP Version', 'P4'), '_profiler/phpinfo': (r'PHP Version', 'P3'), 'telescope/requests': (r'Telescope', 'P3'), 'elmah.axd': (r'Error Log for', 'P3'), 'trace.axd': (r'Application Trace', 'P3'),
 'jolokia/version': (r'"agent"', 'P3'), 'jolokia/list': (r'"java\.lang"', 'P2'), 'console/login/LoginForm.jsp': (r'WebLogic', 'P5'), '_cat/indices': (r'(?m)^(green|yellow|red)\s', 'P2'), '_cluster/health': (r'"cluster_name"', 'P3'),
 'v2/_catalog': (r'"repositories"', 'P2'), 'api/v1/namespaces': (r'"NamespaceList"', 'P1'), 'solr/admin/info/system': (r'"solr_home"', 'P2'), 'script': (r'Script Console', 'P1'), 'nifi-api/flow/about': (r'"title"', 'P3'),
 'swagger.json': (r'"swagger"|"openapi"', 'P5'), 'swagger-ui.html': (r'[Ss]wagger UI', 'P5'), 'swagger-ui/index.html': (r'[Ss]wagger UI', 'P5'), 'swagger/v1/swagger.json': (r'"openapi"|"swagger"', 'P5'), 'openapi.json': (r'"openapi"', 'P5'), 'v2/api-docs': (r'"swagger"', 'P5'), 'v3/api-docs': (r'"openapi"', 'P5'), 'api-docs': (r'"swagger"|"openapi"', 'P5'),
 'graphiql': (r'GraphiQL', 'P5'), 'config.json': (r'(?i)"[^"]*(secret|password|api_?key|token)[^"]*"\s*:\s*"[^"]{6,}', 'P3'), 'env.js': (r'(?i)(secret|password|api_?key)', 'P4'), '.well-known/openid-configuration': (r'"issuer"', 'P5'), '.DS_Store': (r'Bud1', 'P5'),
}
if os.environ.get('EXPO_ONLY'): S = {p: S[p] for p in os.environ['EXPO_ONLY'].split()}  # only these paths
done_f = os.environ.get('RESUME_FILE'); done = set(open(done_f).read().split()) if done_f and os.path.exists(done_f) else set()
t = bb.Target(sys.argv[1]); out = open('expo.jsonl', 'a', buffering=1)
def host(u):
    u = u.rstrip('/'); hits = []; lost = wall = 0; ctl = [t.get(f'{u}/{p}', limit=3000) for p in ('zz-none-7391', 'zz/none-7391.json')]
    if not any(ctl): return u, 'no answer', hits
    for p, (rx, sev) in S.items():
        r = t.get(f'{u}/{p}', limit=3000)
        lost += r is None or r[0] == 429; wall += bool(r) and r[0] in bb.BLOCK
        if not r or r[0] != 200 or not re.search(rx, r[2]) or any(c and re.search(rx, c[2]) for c in ctl): continue
        if p not in ('env.js', 'swagger-ui.html', 'swagger-ui/index.html', 'console/login/LoginForm.jsp', 'phpinfo.php', 'info.php', '_profiler/phpinfo', 'server-status', 'server-info', 'graphiql', 'debug/pprof/', 'script', 'telescope/requests', 'elmah.axd', 'trace.axd', 'rails/info/routes') and re.search(r'(?i)<html|<!doctype', r[2][:300]): continue
        hits.append(p); keys = re.findall(r'(?m)^([A-Z][A-Z0-9_]{2,})\s*=', r[2])[:12]
        out.write(json.dumps({'u': f'{u}/{p}', 'sev': sev, 'type': r[1].get('Content-Type', ''), 'names_only': keys, 'sha1': hashlib.sha1(r[2].encode()).hexdigest()}) + '\n')
        if sev != 'P5': t.finding('EXPOSED-FILE', sev, f'{u}/{p}', f'status 200, matches the real format' + (f', names {keys}' if keys else ''), 'open once by hand; do not use any value')
    if lost > max(1, len(S) // 10): return u, 'cut off', hits  # our line or the site dropped out: not finished
    if done_f: open(done_f, 'a').write(u + '\n')
    return u, 'blocked' if all(c is None or c[0] in bb.BLOCK for c in ctl) or wall > len(S) // 2 else 'ok', hits
L = [u if '://' in u else 'https://' + u for u in bb.lines() if t.ok(u)]
if done: print(len(done), 'hosts were finished earlier'); L = [u for u in L if u.rstrip('/') not in done]
with cf.ThreadPoolExecutor(60) as ex: R = list(ex.map(host, L))
import collections
c = collections.Counter(r[1] for r in R); hits = sum(len(r[2]) for r in R)
msg = f'{len(L)} hosts, {len(S)} paths each: {c["ok"]} checked, {c["blocked"]} BLOCKED and {c["cut off"] + c["no answer"]} without an answer (both NOT clean), {hits} hits'
print('exposed files:', msg)
if c['blocked']: open('expo.blocked.txt', 'w').write('\n'.join(r[0] for r in R if r[1] == 'blocked') + '\n')
t.ran('EXPOSED-GIT', msg, c['ok'])
