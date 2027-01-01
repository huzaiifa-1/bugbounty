"""Refresh threat intel: CISA KEV, affected version ranges from CVE records, takeover fingerprints."""
import json
import re
import shutil
import subprocess
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from .scope import ROOT

DATA = ROOT / "data"
KEV_URLS = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
)
CVE_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}xxx/{cve}.json"
TAKEOVER_URL = "https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/fingerprints.json"

# key: (regex on KEV "vendor|product", regex on detected technology name)
PRODUCTS = {
    "nextjs": (r"\|next\.js", r"^next\.?js$"),
    "wordpress": (r"^wordpress\|", r"^wordpress$"),
    "drupal": (r"^drupal\|(core|drupal)", r"^drupal$"),
    "apache-httpd": (r"^apache\|http server", r"^apache( http server| httpd)?$"),
    "tomcat": (r"^apache\|tomcat", r"tomcat|coyote"),
    "struts": (r"^apache\|struts", r"struts"),
    "nginx": (r"\|nginx", r"^nginx$"),
    "iis": (r"internet information services|\|iis", r"^(microsoft-)?iis$"),
    "aspnet": (r"^microsoft\|(asp\.net|\.net framework)", r"asp\.net"),
    "php": (r"^php( group)?\|", r"^php$"),
    "liferay": (r"^liferay\|", r"liferay"),
    "grafana": (r"^grafana", r"grafana"),
    "gitlab": (r"^gitlab\|", r"gitlab"),
    "jenkins": (r"^jenkins\|", r"jenkins"),
    "teamcity": (r"\|teamcity", r"teamcity"),
    "confluence": (r"\|confluence", r"confluence"),
    "geoserver": (r"\|geoserver", r"geoserver"),
    "typo3": (r"^typo3\|", r"typo3"),
    "craftcms": (r"^craft cms\|", r"craft ?cms"),
    "magento": (r"magento", r"magento|adobe commerce"),
    "coldfusion": (r"\|coldfusion", r"coldfusion"),
    "sharepoint": (r"\|sharepoint", r"sharepoint"),
    "exchange": (r"\|exchange server", r"outlook web|exchange"),
    "sap-netweaver": (r"^sap\|netweaver", r"sap"),
    "vite": (r"^vite\|", r"^vite"),
    "n8n": (r"^n8n\|", r"^n8n$"),
    "langflow": (r"^langflow\|", r"langflow"),
    "litellm": (r"\|litellm", r"litellm"),
    "gitea": (r"^gitea\|", r"gitea"),
    "roundcube": (r"^roundcube\|", r"roundcube"),
    "zimbra": (r"\|zimbra", r"zimbra"),
    "papercut": (r"^papercut\|", r"papercut"),
}
# words a CVE record's affected block must contain, so other products in the same record are ignored
BLOCK_WORDS = {"apache-httpd": "http server", "nextjs": "next", "aspnet": ".net", "sap-netweaver": "netweaver",
               "craftcms": "cms", "sharepoint": "sharepoint", "exchange": "exchange"}


# remote banners for these show a major version only, so comparing versions would mislead
HIDDEN_PATCH_LEVEL = {"aspnet", "iis"}


def get(url):
    request = urllib.request.Request(url, headers={"User-Agent": "noauth-kit-intel/1.0"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def product_of(entry):
    label = f"{entry['vendorProject']}|{entry['product']}".lower()
    for key, (kev_rx, _) in PRODUCTS.items():
        if re.search(kev_rx, label):
            return key


def to_range(item):
    version = str(item.get("version", "")).strip()
    if "+security" in version:  # vendor encodes these inconsistently: do not guess
        return None
    below, upto = item.get("lessThan"), item.get("lessThanOrEqual")
    if re.search(r"[<>=]", version):  # "">= 13.0.0, < 13.5.9" style
        names = {">=": "ge", ">": "gt", "<": "lt", "<=": "le", "=": "eq"}
        return {names[op]: num for op, num in re.findall(r"(>=|<=|<|>|=)\s*v?(\d[\w.\-]*)", version)} or None
    result = {}
    if below or upto:
        if re.match(r"v?\d", version) and version != "0":
            result["ge"] = version
        if below == "*":
            fixed = [c["at"] for c in item.get("changes", []) if c.get("status") == "unaffected"]
            below = fixed[0] if fixed else None
        if below and re.match(r"v?\d", str(below)):
            result["lt"] = str(below)
        if upto and re.match(r"v?\d", str(upto)):
            result["le"] = str(upto)
        return result or None
    if re.fullmatch(r"v?\d+(\.\d+)+", version):
        return {"eq": version}
    named = re.findall(r"\d+\.\d+\.\d+", version)  # e.g. "Apache HTTP Server 2.4 2.4.49"
    return {"eq": named[0]} if len(named) == 1 and not re.search(r"before|prior|through", version, re.I) else None


def ranges_from(record, key):
    containers = record.get("containers", {})
    blocks = list(containers.get("cna", {}).get("affected", []))
    for extra in containers.get("adp", []):
        blocks += extra.get("affected", [])
    if key in HIDDEN_PATCH_LEVEL:
        return []
    word = BLOCK_WORDS.get(key, key)
    found = []
    for block in blocks:
        label = f"{block.get('vendor', '')} {block.get('product', '')} {block.get('packageName', '')}".lower()
        if word not in label:
            continue
        for item in block.get("versions", []):
            if item.get("status") == "affected":
                parsed = to_range(item)
                if parsed and parsed not in found:
                    found.append(parsed)
    return found


def build_entry(pair):
    entry, key = pair
    cve = entry["cveID"]
    _, year, number = cve.split("-")
    try:
        ranges = ranges_from(get(CVE_URL.format(year=year, bucket=number[:-3], cve=cve)), key)
        fetched = True
    except Exception:
        ranges, fetched = [], False
    return {"cve": cve, "key": key, "name": entry["vulnerabilityName"], "added": entry["dateAdded"],
            "ransomware": entry.get("knownRansomwareCampaignUse", ""), "ranges": ranges, "record_fetched": fetched}


def update():
    DATA.mkdir(exist_ok=True)
    feed = None
    for url in KEV_URLS:
        try:
            feed = get(url)
            print(f"  KEV {feed['catalogVersion']}: {feed['count']} entries from {url.split('/')[2]}")
            break
        except Exception as error:
            print(f"  could not fetch from {url.split('/')[2]}: {error}")
    if feed:
        target = DATA / "kev_web.json"
        old = {e["cve"]: e for e in json.loads(target.read_text())["entries"]} if target.is_file() else {}
        wanted = [(e, product_of(e)) for e in feed["vulnerabilities"] if product_of(e)]
        cached = [old[e["cveID"]] for e, _ in wanted if old.get(e["cveID"], {}).get("record_fetched")]
        have = {e["cve"] for e in cached}
        with ThreadPoolExecutor(8) as pool:
            fresh = list(pool.map(build_entry, [p for p in wanted if p[0]["cveID"] not in have]))
        entries = sorted(cached + fresh, key=lambda e: (e["added"], e["cve"]), reverse=True)
        target.write_text(json.dumps({"catalog": feed["catalogVersion"], "entries": entries}, indent=1))
        print(f"  web-relevant: {len(entries)}, with version ranges: {sum(bool(e['ranges']) for e in entries)}")
        if old:
            for e in entries:
                if e["cve"] not in old:
                    print(f"  NEW since last update: {e['added']} {e['cve']} {e['name']}")
    try:
        prints = get(TAKEOVER_URL)
        (DATA / "takeover_fingerprints.json").write_text(json.dumps(prints, indent=1))
        print(f"  takeover fingerprints: {len(prints)}")
    except Exception as error:
        print(f"  takeover fingerprints not updated: {error}")
    if shutil.which("nuclei"):
        subprocess.run(["nuclei", "-update-templates", "-silent"], check=False)
        print("  nuclei templates updated")
