"""Match detected technology against actively exploited CVEs. A match is a lead, never a finding."""
import json
import re

from .intel import DATA, PRODUCTS


def vkey(text):
    return [int(x) for x in re.findall(r"\d+", str(text).lstrip("v").split("-")[0])][:5]


def compare(version, bound):
    """-1, 0, 1, or None when the detected version is too coarse to tell (6.4 against 6.4.3)."""
    a, b = vkey(version), vkey(bound)
    if len(a) < len(b) and a == b[:len(a)] and any(b[len(a):]):
        return None
    size = max(len(a), len(b))
    a, b = a + [0] * (size - len(a)), b + [0] * (size - len(b))
    return (a > b) - (a < b)


def in_range(version, limits):
    tests = {"ge": lambda c: c >= 0, "gt": lambda c: c > 0, "lt": lambda c: c < 0,
             "le": lambda c: c <= 0, "eq": lambda c: c == 0}
    coarse = False
    for name, bound in limits.items():
        result = compare(version, bound)
        if result is None:
            coarse = True
        elif not tests[name](result):
            return "no"
    return "coarse" if coarse else "yes"


def keys_for(product):
    return [k for k, (_, tech_rx) in PRODUCTS.items() if re.search(tech_rx, product.strip(), re.I)]


def match(tech, entries):
    alerts, hidden, unranged = [], {}, {}
    seen = set()
    for item in tech:
        for key in keys_for(item["product"]):
            # "Apache-Coyote/1.1" is a connector version, not the Tomcat version
            version = "" if "coyote" in item["product"].lower() else item.get("version", "")
            for entry in (e for e in entries if e["key"] == key):
                ident = (item["host"], entry["cve"])
                if ident in seen:
                    continue
                if not version:
                    hidden.setdefault((item["host"], item["product"]), set()).add(entry["cve"])
                    continue
                if entry["ranges"]:
                    states = {in_range(version, r) for r in entry["ranges"]}
                    if "yes" in states:
                        level = "IN-RANGE"
                    elif "coarse" in states:
                        level = "VERSION-TOO-COARSE"
                    else:
                        continue
                else:
                    unranged.setdefault((item["host"], item["product"]), {})[entry["cve"]] = entry["added"]
                    continue
                if item.get("distro") and level == "IN-RANGE":
                    level = "IN-RANGE-BUT-DISTRO-BACKPORT-LIKELY"
                seen.add(ident)
                alerts.append({"host": item["host"], "product": item["product"], "version": version,
                               "cve": entry["cve"], "level": level, "added": entry["added"],
                               "ransomware": entry["ransomware"], "name": entry["name"]})
    order = {"IN-RANGE": 0, "IN-RANGE-BUT-DISTRO-BACKPORT-LIKELY": 1, "VERSION-TOO-COARSE": 2}
    alerts.sort(key=lambda a: a["added"], reverse=True)
    alerts.sort(key=lambda a: order[a["level"]])
    return alerts, hidden, unranged


def from_httpx(path):
    """Technology list from ProjectDiscovery httpx JSONL output."""
    tech = []
    for line in open(path, encoding="utf-8", errors="replace"):
        try:
            record = json.loads(line)
        except ValueError:
            continue
        host = record.get("input") or record.get("url", "")
        server = record.get("webserver", "")
        distro = bool(re.search(r"ubuntu|debian|centos|red hat", server, re.I))
        names = list(record.get("tech") or [])
        if "/" in server:
            names.append(server.split()[0].replace("/", ":", 1))
        for name in names:
            product, _, version = name.partition(":")
            tech.append({"host": host, "product": product, "version": version,
                         "distro": distro and product.lower() in server.lower(), "source": "httpx"})
    return tech


def run(tech, run_dir):
    source = DATA / "kev_web.json"
    if not source.is_file():
        raise SystemExit("No intel yet: run python3 noauth.py intel")
    data = json.loads(source.read_text())
    # versioned detections win over unversioned ones for the same host and product
    versioned = {(t["host"], t["product"].lower()) for t in tech if t.get("version")}
    tech = [t for t in tech if t.get("version") or (t["host"], t["product"].lower()) not in versioned]
    alerts, hidden, unranged = match(tech, data["entries"])
    (run_dir / "cve_alerts.json").write_text(json.dumps(alerts, indent=2))
    print(f"  intel: KEV {data['catalog']} | technology records: {len(tech)} | alerts: {len(alerts)}")
    for a in alerts:
        flag = " [ransomware]" if a["ransomware"] == "Known" else ""
        print(f"  ALERT {a['level']:<36} {a['host']} {a['product']} {a['version']} -> {a['cve']} "
              f"(KEV {a['added']}){flag}")
    # "Apache" and "Apache HTTP Server" are one product seen two ways: say it once
    hidden = {(h, frozenset(c)): (h, p, c) for (h, p), c in hidden.items()}
    hidden = {(h, p): c for h, p, c in hidden.values()}
    unranged = {(h, frozenset(c)): (h, p, c) for (h, p), c in unranged.items()}
    unranged = {(h, p): c for h, p, c in unranged.values()}
    for (host, product), cves in hidden.items():
        print(f"  note: {host} runs {product}, version hidden; {len(cves)} exploited CVEs exist for it. Not reportable.")
    for (host, product), cves in unranged.items():
        newest = ", ".join(sorted(cves, key=cves.get, reverse=True)[:5])
        print(f"  note: {host} {product}: {len(cves)} exploited CVEs cannot be matched by version; "
              f"read the advisories for the newest: {newest}")
    if alerts:
        print("  Alerts are leads. Read the advisory and confirm safely before reporting.")
    return alerts
