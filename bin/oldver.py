#!/usr/bin/env python3
"""Outdated versions: which known flaws fit, which fit for certain, and is there a harmless way to check?
  oldver.py targets/NAME                    servers and products in recon/live*.jsonl -> recon/oldver.tsv, recon/known.tsv (site, harmless template)
  oldver.py targets/NAME --scripts          script libraries in recon/jsall -> recon/oldlib.tsv
  oldver.py --by-hand 'nginx 1.18.0' ...    versions read by hand, only printed
Sends nothing to the target. The US flaw database (NVD), endoflife.date and first.org see the name of a product, never a host.
Against false alarms: version ranges are compared here (the database also returns flaws that do not fit); flaws that need local access, only crash the
service or need a special setup are counted apart; flaws the database has not analysed yet are missing here (cvematch.py and nuclei may know them); distributions that fix flaws without a new number are marked. Every line is a LEAD, never a finding."""
import collections, concurrent.futures as cf, hashlib, json, os, pathlib, re, signal, sys, time, urllib.error, urllib.parse, urllib.request
import bb, cvematch as C, gentle

R = pathlib.Path(__file__).resolve().parent.parent; CACHE = pathlib.Path(os.environ.get("BB_NVD") or R / "intel/nvd"); LIB = (CACHE if os.environ.get("BB_NVD") else R / "intel") / "retire.json"
LIBSRC = "https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v4.json"
TPL = next((p for p in (pathlib.Path.home() / "nuclei-templates", pathlib.Path.home() / ".local/nuclei-templates") if p.is_dir()), None)
# detected name: (vendor:product in the flaw database, page on endoflife.date)
P = [(re.compile(f"^({a})$", re.I), b.split(), c) for a, b, c in [
    (r"nginx", "f5:nginx nginx:nginx", "nginx"), (r"apache( http server| httpd)?", "apache:http_server", "apache-http-server"), (r"php", "php:php", "php"), (r"openssl", "openssl:openssl", "openssl"),
    (r"(apache )?tomcat", "apache:tomcat", "tomcat"), (r"wordpress", "wordpress:wordpress", "wordpress"), (r"drupal", "drupal:drupal", "drupal"), (r"joomla!?", "joomla:joomla\\!", "joomla"), (r"typo3( cms)?", "typo3:typo3", "typo3"),
    (r"next\.?js", "vercel:next.js", "nextjs"), (r"nuxt(\.?js)?", "nuxt:nuxt", "nuxt"), (r"node\.?js", "nodejs:node.js", "nodejs"), (r"django", "djangoproject:django", "django"), (r"laravel", "laravel:laravel laravel:framework", "laravel"), (r"ruby on rails|rails", "rubyonrails:rails", "rails"),
    (r"jenkins", "jenkins:jenkins", "jenkins"), (r"gitlab", "gitlab:gitlab", "gitlab"), (r"gitea", "gitea:gitea", "gitea"), (r"grafana", "grafana:grafana", "grafana"), (r"kibana", "elastic:kibana", "kibana"), (r"elasticsearch", "elastic:elasticsearch", "elasticsearch"),
    (r"jetty", "eclipse:jetty", "eclipse-jetty"), (r"lighttpd", "lighttpd:lighttpd", ""), (r"haproxy", "haproxy:haproxy", "haproxy"), (r"varnish", "varnish-software:varnish_cache varnish_cache_project:varnish_cache", "varnish"), (r"envoy", "envoyproxy:envoy", "envoy"), (r"traefik", "traefik:traefik", "traefik"), (r"caddy", "caddyserver:caddy", ""),
    (r"kong( gateway)?", "konghq:kong_gateway", "kong-gateway"), (r"keycloak", "redhat:keycloak keycloak:keycloak", "keycloak"), (r"confluence|atlassian confluence", "atlassian:confluence_data_center atlassian:confluence_server", "confluence"), (r"jira|atlassian jira", "atlassian:jira_data_center atlassian:jira_server", "jira-software"),
    (r"sonarqube", "sonarsource:sonarqube", "sonarqube-server"), (r"phpmyadmin", "phpmyadmin:phpmyadmin", "phpmyadmin"), (r"roundcube( webmail)?", "roundcube:webmail", "roundcube"), (r"moodle", "moodle:moodle", "moodle"), (r"prestashop", "prestashop:prestashop", "prestashop"), (r"magento", "adobe:commerce magento:magento", "magento"),
    (r"craft cms", "craftcms:craft_cms", "craft-cms"), (r"strapi", "strapi:strapi", "strapi"), (r"ghost", "ghost:ghost", "ghost"), (r"discourse", "discourse:discourse", "discourse"), (r"mattermost", "mattermost:mattermost_server", "mattermost"), (r"nextcloud", "nextcloud:nextcloud_server", "nextcloud"), (r"liferay( portal)?", "liferay:liferay_portal liferay:digital_experience_platform", "liferay"),
    (r"umbraco", "umbraco:umbraco_cms", "umbraco"), (r"adobe coldfusion|coldfusion", "adobe:coldfusion", "coldfusion"), (r"minio", "minio:minio", ""), (r"apache airflow|airflow", "apache:airflow", "apache-airflow"), (r"apache superset|superset", "apache:superset", ""), (r"metabase", "metabase:metabase", ""), (r"nexus repository|sonatype nexus", "sonatype:nexus_repository_manager", "nexus-repository")]]
LIBS = re.compile(r"^(jquery.*|bootstrap|c3\.js|d3|react|vue\.?js|angular(js)?|lodash|moment\.js|underscore\.js|axios|dompurify|select2|handlebars|swiper|core-js|highcharts|backbone\.js|modernizr|gsap|three\.js)$", re.I)
NEVER = {"4.0.30319", "2.0.50727"}  # .NET prints these for every patch level
DISTRO = re.compile(r"ubuntu|debian|centos|red hat|oracle linux|amazon linux|almalinux|rocky|\.el\d|\+deb|Apache/2\.4\.(6|37)\b", re.I)


def fetch(url, tries=4):
    if os.environ.get("BB_NVD"): raise OSError("offline")
    for i in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"}), timeout=60) as r: return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code == 404: return None
            if i == tries - 1: raise
        except Exception:
            if i == tries - 1: raise
        time.sleep(7 * (i + 1))


def cached(name, url, days):
    f = CACHE / (re.sub(r"[^\w.-]", "_", name) + ".json"); CACHE.mkdir(parents=True, exist_ok=True)
    if f.exists() and time.time() - f.stat().st_mtime < days * 86400: return json.loads(f.read_text())
    d = fetch(url); t = f.with_suffix(".new"); t.write_text(json.dumps(d)); os.replace(t, f); return d


def fits(cve, names, v):
    """'yes', 'setup' (fits, but only together with something else), 'short' (version too short to tell) or None"""
    best = None; order = {None: 0, "short": 1, "setup": 2, "yes": 3}
    for c in cve.get("configurations") or []:
        both = c.get("operator") == "AND" and len(c.get("nodes", [])) > 1
        for n in c.get("nodes", []):
            if n.get("negate"): continue
            for m in n.get("cpeMatch", []):
                q = re.split(r"(?<!\\):", m["criteria"])
                if not m.get("vulnerable") or ":".join(q[3:5]) not in names: continue
                lim = {k: m[j] for k, j in (("ge", "versionStartIncluding"), ("gt", "versionStartExcluding"), ("le", "versionEndIncluding"), ("lt", "versionEndExcluding")) if m.get(j)}
                if q[5] not in "*-":
                    if q[6] not in "*-": continue  # a beta or release candidate, not the release
                    lim = {"eq": q[5]}
                if not {"lt", "le", "eq"} & set(lim): continue  # no upper end: would match every version, also the fixed ones
                s = C.within(v, lim); s = None if s == "no" else "short" if s == "short" else "setup" if both else "yes"
                if order[s] > order[best]: best = s
    return best


def score(cve):
    M = cve.get("metrics") or {}
    for k in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        for m in sorted(M.get(k, []), key=lambda m: m.get("type") != "Primary"): return m["cvssData"]["baseScore"], m["cvssData"].get("vectorString", "")
    return 0.0, ""


def kind(vec):
    g = dict(x.split(":", 1) for x in vec.split("/") if ":" in x and not x.startswith("CVSS"))
    if g.get("AV", "N") != "N": return "needs local access"
    if all(g.get(k, "N") in ("N", "NONE") for k in (("VC", "VI") if "VC" in g else ("C", "I"))) and (g.get("A") or g.get("VA") or "N") != "N": return "only stops the service"
    return ""


def product(n):
    f = CACHE / (re.sub(r"[^\w.-]", "_", n) + ".json"); CACHE.mkdir(parents=True, exist_ok=True)
    if f.exists() and time.time() - f.stat().st_mtime < 7 * 86400: return json.loads(f.read_text())
    V, at = [], 0
    while True:
        d = fetch(f"https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=2000&startIndex={at}&virtualMatchString=" + urllib.parse.quote(f"cpe:2.3:a:{n}", safe=":")); time.sleep(6)  # without a key: 5 questions in 30 seconds
        if d is None: break
        V += [{"cve": {k: v["cve"].get(k) for k in ("id", "vulnStatus", "configurations", "metrics", "cisaExploitAdd", "descriptions")}} for v in d["vulnerabilities"]]; at += d["resultsPerPage"]
        if at >= d["totalResults"] or not d["resultsPerPage"]: break
    t = f.with_suffix(".new"); t.write_text(json.dumps({"vulnerabilities": V})); os.replace(t, f); return {"vulnerabilities": V}


def epss(ids):
    out = {}
    if os.environ.get("BB_NVD"): return out  # practice lab: no outside questions
    for i in range(0, len(ids), 80):
        d = fetch("https://api.first.org/data/v1/epss?limit=100&cve=" + ",".join(ids[i:i + 80]), 2) or {}
        out |= {x["cve"]: float(x["epss"]) for x in d.get("data", [])}
    return out


def templates():
    return {p.stem.upper(): p for p in TPL.glob("http/cves/**/CVE-*.yaml")} if TPL else {}


def life(slug, v):
    if not slug: return ""
    try: L = cached("eol-" + slug, f"https://endoflife.date/api/{slug}.json", 7)
    except Exception: return ""
    best = max((c for c in L or [] if v == str(c["cycle"]) or v.startswith(str(c["cycle"]) + ".")), key=lambda c: len(str(c["cycle"])), default=None)
    if not best: return ""
    e = best.get("eol"); old = e is True or isinstance(e, str) and e < time.strftime("%Y-%m-%d"); new = best.get("latest") or ""
    late = bool(new) and C.cmp(v, new) == -1
    return (f"no support since {e}" if old and e is not True else "no support any more" if old else "supported") + (f", newest of this line is {new}" if late else "")


def lookup(v, names, distro):
    """All fitting flaws of one version, and what was left out"""
    out, left, bad = {}, collections.Counter(), False
    for n in names:  # the whole product: the database's own version filter leaves out flaws that do fit
        try: d = product(n)
        except Exception as e: print(f"  WARNING: no answer for {n} ({e}): NOT checked"); bad = True; continue
        for x in (d or {}).get("vulnerabilities", []):
            c = x["cve"]; f = fits(c, set(names), v)
            if c.get("vulnStatus") == "Rejected" or not f: left["does not fit the version"] += 1; continue
            s, vec = score(c); k = kind(vec)
            if k: left[k] += 1; continue
            out[c["id"]] = {"cve": c["id"], "fit": f, "cvss": s, "vec": vec, "kev": c.get("cisaExploitAdd", ""), "text": next((t["value"] for t in c["descriptions"] or [] if t["lang"] == "en"), "").replace("\n", " ").replace("\t", " ")}
    return list(out.values()), left, bad


def level(x, distro):
    l = "EXPLOITED" if x["kev"] else "LIKELY" if x["epss"] >= .1 else "POSSIBLE"
    return l + ("/VERSION-TOO-SHORT" if x["fit"] == "short" else "/SPECIAL-SETUP" if x["fit"] == "setup" else "") + ("/MAYBE-FIXED-BY-DISTRO" if distro else "")


def seen(T):
    """{(name, version, distro): {sites}} and names without a version"""
    S, bare = collections.defaultdict(set), collections.defaultdict(set)
    for f in sorted((T / "recon").glob("live*.jsonl")):
        for l in open(f, errors="replace"):
            try: d = json.loads(l)
            except ValueError: continue
            w = d.get("webserver") or ""; u = d.get("url") or d.get("input") or ""
            N = [n.partition(":")[::2] for n in d.get("tech") or []] + [m.groups() for m in re.finditer(r"([A-Za-z][\w.-]*)/(\d[\w.-]*)", w)]
            for n, v in N:
                n, v = n.strip(), re.match(r"v?(\d+(?:\.\d+)+)?", v.strip())[1] or ""
                if v in NEVER: v = ""
                if v: S[n, v, bool(DISTRO.search(w))].add(u)
                else: bare[n].add(u)
    return S, bare


def servers(T, S, bare):
    rows, known, EP, tp = [], set(), [], templates(); miss = collections.defaultdict(set); done = {}
    for (n, v, distro), sites in S.items():
        hit = next(((c, e) for rx, c, e in P if rx.match(n)), None)
        if not hit: LIBS.match(n) or miss[n + " " + v].update(sites); continue
        k = done.setdefault((hit[0][0], v, distro), {"n": n, "v": v, "d": distro, "sites": set(), "cpe": hit[0], "eol": hit[1]}); k["sites"] |= sites
    for g in done.values(): g["cves"], g["left"], g["bad"] = lookup(g["v"], g["cpe"], g["d"]); EP += [x["cve"] for x in g["cves"]]
    try: E = epss(sorted(set(EP)))
    except Exception: E = {}; EP and print("  WARNING: no probabilities (first.org did not answer)")
    for g in sorted(done.values(), key=lambda g: g["n"]):
        for x in g["cves"]: x["epss"] = E.get(x["cve"], 0.0)
        L = sorted(g["cves"], key=lambda x: (not x["kev"], -x["epss"], -x["cvss"])); q = life(g["eol"], g["v"])
        print(f"{g['n']} {g['v']} on {len(g['sites'])} site(s): {q or 'support date unknown'}; {len(L)} flaws fit" + (", INCOMPLETE" if g["bad"] else "") + (f"; left out: {', '.join(f'{b} {a}' for a, b in g['left'].items())}" if g["left"] else "") + ("; the distribution may have fixed them without a new number" if g["d"] else ""))
        for i, x in enumerate(L):
            p = tp.get(x["cve"]); why = gentle.why(p)[1] if p else ""; how = "by hand: template only reads the version" if p and gentle.version_only(p) else "harmless template" if p and not why else f"by hand: template {why}" if p else "by hand: read the advisory"
            if p and not why and x["fit"] != "setup" and not gentle.version_only(p): known |= {(s, str(p)) for s in g["sites"]}
            rows.append([level(x, g["d"]), ",".join(sorted(g["sites"])[:5]), g["n"], g["v"], x["cve"], f"{x['cvss']}", f"{x['epss']:.3f}", how, x["text"][:220]])
            if i < 5: print(f"   {level(x, g['d']):10} {x['cve']} score {x['cvss']}, chance of use {x['epss']:.0%} · {how} · {x['text'][:110]}")
        if len(L) > 5: print(f"   ... {len(L) - 5} more in recon/oldver.tsv")
    for n, s in sorted(miss.items()): print(f"no database name for '{n}' ({len(s)} site(s)): look it up by hand")
    hid = sorted(n for n in bare if any(rx.match(n) for rx, *_ in P) and not any(k[0].lower() == n.lower() for k in S))
    if hid: print("version hidden, NOT checked: " + ", ".join(f"{n} ({len(bare[n])})" for n in hid))
    return rows, known, done


def _alarm(*a): raise TimeoutError


def scan(args):
    f, rules = args; out, slow = set(), []; signal.signal(signal.SIGALRM, _alarm)
    try: text = open(f, errors="replace").read(4_000_000)
    except OSError: return f, out, slow
    for lib, rx in rules:
        signal.alarm(4)
        try: out |= {(lib, m.strip("-_.")) for m in {m["v"] for m, _ in zip(rx.finditer(text), range(3))}}
        except TimeoutError: slow.append(lib)
        finally: signal.alarm(0)
    return f, out, slow


def scripts(T):
    if not LIB.exists() or time.time() - LIB.stat().st_mtime > 7 * 86400:
        try: d = fetch(LIBSRC); assert len(d) > 30; LIB.write_text(json.dumps(d))
        except Exception as e:
            if not LIB.exists(): print(f"WARNING: library list not available ({e}): script libraries are NOT checked"); return []
    D = {k: v for k, v in json.loads(LIB.read_text()).items() if k != "retire-example"}; con, adr, unread = [], [], []
    for lib, d in D.items():
        for kind_, into in (("filecontent", con), ("uri", adr), ("filename", adr)):
            for r in (d.get("extractors") or {}).get(kind_) or []:
                V = r"[0-9][0-9.a-z_\-]+"
                try: into.append((lib, re.compile(r.replace("(§§version§§)", f"(?P<v>{V})", 1).replace("§§version§§", V))))
                except re.error: unread.append(lib)
    J = T / "recon/jsall"; url = {}; S = collections.defaultdict(set)
    for l in (J / "index.tsv").read_text(errors="replace").splitlines() if (J / "index.tsv").exists() else []:
        x = l.split("\t"); url.setdefault(x[0], x[-1])
    for u in url.values():
        for lib, rx in adr:
            if m := rx.search(u): S[lib, m["v"]].add(u)
    with cf.ProcessPoolExecutor(min(6, os.cpu_count() or 2)) as ex: res = list(ex.map(scan, [(str(f), con) for f in sorted(J.glob("*.js"))], chunksize=4))
    slow = collections.Counter(s for *_, L in res for s in L)
    for f, out, _ in res:
        for k in out: S[k].add(url.get(pathlib.Path(f).stem, pathlib.Path(f).name))
    for (n, v, _), sites in seen(T)[0].items():
        lib = next((k for k in D if k.lower().replace(".", "") in (n.lower().replace(".", ""), n.lower().replace(" ", "-"))), None)
        if lib: S[lib, v] |= sites
    rows, ok = [], 0
    if unread: print(f"NOTE: {len(unread)} search patterns could not be used: {' '.join(sorted(set(unread)))[:200]}")
    for (lib, v), us in sorted(S.items()):
        if not re.match(r"\d+\.\d+", v): continue
        V = [x for x in D[lib].get("vulnerabilities", []) if v not in (x.get("excludes") or []) and C.within(v, {k: x[j] for k, j in (("ge", "atOrAbove"), ("lt", "below")) if x.get(j)}) == "yes" and x.get("below")]
        if not V: ok += 1; continue
        for x in V: i = x.get("identifiers", {}); rows.append(["LIBRARY", ",".join(sorted(us)[:3]), lib, v, (i.get("CVE") or [i.get("githubID") or "-"])[0], x.get("severity", ""), "", "only real if our text reaches the weak function (CVE-JSLIB)", (i.get("summary") or "").replace("\n", " ").replace("\t", " ")[:220]])
        print(f"{lib} {v} in {len(us)} file(s): {len(V)} flaws, e.g. {rows[-1][4]} {rows[-1][8][:90]}")
    print(f"script libraries: {len(S)} versions seen in {len(res)} files, {ok} without a known flaw" + (f"; too slow to read, NOT checked: {dict(slow)}" if slow else ""))
    return rows


def main():
    a = sys.argv[1:]
    if not a: sys.exit(__doc__)
    if a[0] == "--by-hand":
        S = {}
        for s in a[1:]: n, _, v = s.rpartition(" "); S[n, v, False] = {"by hand"}
        servers(None, S, {}); return
    T = pathlib.Path(a[0]).resolve(); head = "level\tsites\tproduct\tversion\tflaw\tscore\tchance\thow to check\tsummary\n"; tsv = lambda L: head + "".join("\t".join(r) + "\n" for r in L)
    t = bb.Target(T / "scope.txt")
    if "--scripts" in a[1:]:
        L = scripts(T); (T / "recon/oldlib.tsv").write_text(tsv(L)); t.ran("CVE-JSLIB", f"{len(L)} library flaws fit, see recon/oldlib.tsv"); return
    S, bare = seen(T)
    if not S and not bare: sys.exit("no technology seen: run the step 'live' first. This is NOT a clean result")
    L, K, done = servers(T, S, bare); rank = {"EXPLOITED": 0, "LIKELY": 1, "POSSIBLE": 2}; L.sort(key=lambda r: (rank[r[0].split("/")[0]], -float(r[6]), -float(r[5])))
    (T / "recon/oldver.tsv").write_text(tsv(L)); (T / "recon/known.tsv").write_text("".join(f"{u}\t{p}\n" for u, p in sorted(K) if t.ok(u)))
    c = collections.Counter(r[0].split("/")[0] for r in L); t.ran("INJ-RCE-CVE", f"{len(done)} versions compared, {len(L)} flaws fit {dict(c)}, see recon/oldver.tsv", bool(done) and not any(g["bad"] for g in done.values()))
    print(f"{len(done)} versions, {len(L)} flaws fit {dict(c)}; {len(K)} harmless checks prepared for the step 'known'")


if __name__ == "__main__": main()
