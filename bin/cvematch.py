#!/usr/bin/env python3
"""Compares the versions recon saw with the version ranges of flaws that are exploited right now (CISA list + CVE records).
  cvematch.py update               refresh intel/kev_web.json (public downloads only; bin/refresh.sh does this)
  cvematch.py targets/NAME         read recon/live*.jsonl, write recon/cve.tsv. Sends nothing to the target
  cvematch.py targets/NAME 'Next.js 14.2.10' 'GitLab 18.1'     versions you read by hand
A match is a LEAD, never a finding: banners lie and Linux distributions fix flaws without changing the number. Adapted from noauth-kit."""
import collections, concurrent.futures as cf, json, pathlib, re, sys, urllib.request

R = pathlib.Path(__file__).resolve().parent.parent; F = R / "intel/kev_web.json"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV2 = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
CVE = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{}/{}xxx/{}.json"
# key: (pattern on "vendor|product" in the CISA list, pattern on the detected name, word the CVE record's product must contain)
P = {
    "nextjs": (r"\|next\.js", r"^next\.?js$", "next"), "wordpress": (r"^wordpress\|", r"^wordpress$", "wordpress"), "drupal": (r"^drupal\|(core|drupal)", r"^drupal$", "drupal"),
    "apache-httpd": (r"^apache\|http server", r"^apache( http server| httpd)?$", "http server"), "tomcat": (r"^apache\|tomcat", r"tomcat|coyote", "tomcat"), "struts": (r"^apache\|struts", r"struts", "struts"),
    "nginx": (r"\|nginx", r"^nginx$", "nginx"), "iis": (r"internet information services|\|iis", r"^(microsoft-)?iis$", "iis"), "aspnet": (r"^microsoft\|(asp\.net|\.net framework)", r"asp\.net", ".net"),
    "php": (r"^php( group)?\|", r"^php$", "php"), "liferay": (r"^liferay\|", r"liferay", "liferay"), "grafana": (r"^grafana", r"grafana", "grafana"), "gitlab": (r"^gitlab\|", r"gitlab", "gitlab"),
    "jenkins": (r"^jenkins\|", r"jenkins", "jenkins"), "teamcity": (r"\|teamcity", r"teamcity", "teamcity"), "confluence": (r"\|confluence", r"confluence", "confluence"), "geoserver": (r"\|geoserver", r"geoserver", "geoserver"),
    "typo3": (r"^typo3\|", r"typo3", "typo3"), "craftcms": (r"^craft cms\|", r"craft ?cms", "cms"), "magento": (r"magento", r"magento|adobe commerce", "magento"), "coldfusion": (r"\|coldfusion", r"coldfusion", "coldfusion"),
    "sharepoint": (r"\|sharepoint", r"sharepoint", "sharepoint"), "exchange": (r"\|exchange server", r"outlook web|exchange", "exchange"), "sap-netweaver": (r"^sap\|netweaver", r"\bsap\b", "netweaver"), "vite": (r"^vite\|", r"^vite", "vite"),
    "n8n": (r"^n8n\|", r"^n8n$", "n8n"), "langflow": (r"^langflow\|", r"langflow", "langflow"), "litellm": (r"\|litellm", r"litellm", "litellm"), "gitea": (r"^gitea\|", r"gitea", "gitea"), "roundcube": (r"^roundcube\|", r"roundcube", "roundcube"),
    "zimbra": (r"\|zimbra", r"zimbra", "zimbra"), "papercut": (r"^papercut\|", r"papercut", "papercut"), "metabase": (r"^metabase\|", r"metabase", "metabase"), "strapi": (r"^strapi\|", r"strapi", "strapi"), "jira": (r"\|jira", r"\bjira\b", "jira"),
    "argocd": (r"argo ?cd", r"argo ?cd", "argo"), "joomla": (r"^joomla\!?\|", r"joomla", "joomla"), "aem": (r"experience manager", r"experience manager", "experience manager")}
NOPATCH = {"aspnet", "iis"}  # the banner shows a major version only, so comparing would mislead


def get(u):
    with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "Mozilla/5.0"}), timeout=30) as r: return json.load(r)


def to_range(i):
    v = str(i.get("version", "")).strip(); below, upto = i.get("lessThan"), i.get("lessThanOrEqual"); num = lambda x: x and re.match(r"v?\d", str(x))
    if "+security" in v: return None  # vendor writes these inconsistently: do not guess
    if re.search(r"[<>=]", v): return {{">=": "ge", ">": "gt", "<": "lt", "<=": "le", "=": "eq"}[o]: n for o, n in re.findall(r"(>=|<=|<|>|=)\s*v?(\d[\w.\-]*)", v)} or None
    if below or upto:
        r = {"ge": v} if num(v) and v != "0" else {}
        if below == "*": below = next((c["at"] for c in i.get("changes", []) if c.get("status") == "unaffected"), None)
        if num(below): r["lt"] = str(below)
        if num(upto): r["le"] = str(upto)
        return r if "lt" in r or "le" in r else None  # a start without an end would match every newer version
    if re.fullmatch(r"v?\d+(\.\d+)+", v): return {"eq": v}
    n = re.findall(r"\d+\.\d+\.\d+", v)
    return {"eq": n[0]} if len(n) == 1 and not re.search(r"before|prior|through", v, re.I) else None


def ranges(rec, key):
    if key in NOPATCH: return []
    c = rec.get("containers", {}); blocks = list(c.get("cna", {}).get("affected", [])) + [b for a in c.get("adp", []) for b in a.get("affected", [])]; out = []
    for b in blocks:
        if P[key][2] in f"{b.get('vendor', '')} {b.get('product', '')} {b.get('packageName', '')}".lower():
            for i in b.get("versions", []):
                if i.get("status") == "affected" and (r := to_range(i)) and r not in out: out.append(r)
    return out


def update():
    try: feed = get(KEV)
    except Exception: feed = get(KEV2)
    old = {e["cve"]: e for e in json.loads(F.read_text())["entries"]} if F.exists() else {}
    want = [(v, k) for v in feed["vulnerabilities"] if (k := next((k for k, p in P.items() if re.search(p[0], f"{v['vendorProject']}|{v['product']}".lower())), None))]

    def one(vk):
        v, k = vk; c = v["cveID"]; _, y, n = c.split("-")
        if old.get(c, {}).get("ok"): return old[c]
        try: rg, ok = ranges(get(CVE.format(y, n[:-3], c)), k), True
        except Exception: rg, ok = [], False
        return {"cve": c, "key": k, "name": v["vulnerabilityName"], "added": v["dateAdded"], "ransom": v.get("knownRansomwareCampaignUse") == "Known", "ranges": rg, "ok": ok}
    with cf.ThreadPoolExecutor(16) as ex: E = sorted(ex.map(one, want), key=lambda e: (e["added"], e["cve"]), reverse=True)
    F.write_text(json.dumps({"catalog": feed["catalogVersion"], "entries": E}, indent=1)); bad = sum(not e["ok"] for e in E)
    print(f"exploited web flaws: {len(E)}, {sum(bool(e['ranges']) for e in E)} with version ranges" + (f", {bad} records NOT fetched, run again" if bad else ""))
    for e in E:
        if old and e["cve"] not in old: print(f"  NEW {e['added']} {e['cve']} {e['name']}")


def cmp(v, b):
    """-1, 0, 1, or None when the seen version is too short to tell (6.4 against 6.4.3)"""
    k = lambda t: [int(x) for x in re.findall(r"\d+", str(t).lstrip("v").split("-")[0])][:5]; a, b = k(v), k(b)
    if len(a) < len(b) and a == b[:len(a)] and any(b[len(a):]): return None
    n = max(len(a), len(b)); a += [0] * (n - len(a)); b += [0] * (n - len(b)); return (a > b) - (a < b)


def within(v, lim):
    T = {"ge": lambda c: c >= 0, "gt": lambda c: c > 0, "lt": lambda c: c < 0, "le": lambda c: c <= 0, "eq": lambda c: c == 0}; short = False
    for n, b in lim.items():
        c = cmp(v, b)
        if c is None: short = True
        elif not T[n](c): return "no"
    return "short" if short else "yes"


def match(tech, E):
    """tech: (host, product, version, distro). Returns (leads, notes)"""
    leads, hidden = {}, collections.defaultdict(set)
    known = {(h, k) for h, p, v, _ in tech if v for k in P if re.search(P[k][1], p, re.I)}
    for h, p, v, distro in tech:
        for k in (k for k in P if re.search(P[k][1], p.strip(), re.I)):
            if "coyote" in p.lower(): v = ""  # connector version, not Tomcat's
            if not v and (h, k) in known and "coyote" not in p.lower(): continue
            for e in (e for e in E if e["key"] == k):
                if not v or not e["ranges"]: hidden[h, k, bool(v)].add((e["added"], e["cve"])); continue
                s = {within(v, r) for r in e["ranges"]}
                lvl = ("LIKELY-PATCHED-BY-DISTRO" if distro else "IN-RANGE") if "yes" in s else "VERSION-TOO-SHORT" if "short" in s else None
                if lvl: leads[h, e["cve"]] = (lvl, h, p, v, e["cve"], e["added"], "ransomware" if e["ransom"] else "", e["name"])
    return sorted(leads.values(), key=lambda a: (("IN-RANGE", "LIKELY-PATCHED-BY-DISTRO", "VERSION-TOO-SHORT").index(a[0]), -int(a[5].replace("-", "")))), hidden


def main():
    a = sys.argv[1:]
    if not a: sys.exit(__doc__)
    if a[0] == "update": return update()
    if not F.exists(): sys.exit("no list yet: run cvematch.py update")
    T = pathlib.Path(a[0]); tech = []
    for s in a[1:]: p, _, v = s.rpartition(" "); tech.append(("by hand", p or v, v if p else "", False))
    for f in [] if a[1:] else sorted((T / "recon").glob("live*.jsonl")):
        for l in open(f, errors="replace"):
            try: d = json.loads(l)
            except ValueError: continue
            w = d.get("webserver", ""); N = list(d.get("tech") or []) + re.findall(r"[A-Za-z][\w.-]*/\d[\w.]*", w); ds = bool(re.search(r"ubuntu|debian|centos|red hat|\.el\d|\+deb|Apache/2\.4\.(6|37)\b", w, re.I))  # 2.4.6 and 2.4.37 are the stock Red Hat 7 and 8 versions
            tech += [(d.get("input") or d.get("url", ""), *re.match(r"([^:/]*)[:/]?(.*)", n).groups(), ds) for n in N]
    if not tech: sys.exit("no technology seen: run recon first or give versions by hand. This is NOT a clean result")
    D = json.loads(F.read_text()); L, H = match(tech, D["entries"])
    if not a[1:]: (T / "recon/cve.tsv").write_text("".join("\t".join(x) + "\n" for x in L))
    print(f"exploited-flaw list {D['catalog']}: {len({t[0] for t in tech})} hosts, {len(L)} leads")
    for lvl, n in collections.Counter(x[0] for x in L).items(): print(f"  {lvl}: {n}")
    for x in L[:40]: print("  LEAD " + " | ".join(y for y in x if y))
    G = collections.defaultdict(list)
    for (h, k, v), c in H.items(): G[k, v].append((h, c))
    for (k, v), hs in G.items(): print(f"  note: {k} on {len(hs)} host(s), " + ("version hidden" if not v else "some flaws have no usable range") + f": {len(hs[0][1])} exploited flaws cannot be compared, newest {', '.join(c for _, c in sorted(hs[0][1], reverse=True)[:4])}. Not reportable by itself")


if __name__ == "__main__": main()
