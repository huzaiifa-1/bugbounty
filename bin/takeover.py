#!/usr/bin/env python3
"""Dangling CNAME/NS/MX check that asks "can anyone actually claim this?"
Usage: cat subs.txt | takeover.py targets/x/scope.txt

Grew out of ~/chaos/dangling.py. It never claims anything.
  P3  strong candidate: the name looks claimable, confirm by hand
  P5  dangling but not claimable, or unknown provider: logged, not reportable alone
"""
import json, pathlib, re, sys, time, urllib.request
from concurrent.futures import ThreadPoolExecutor
import dns.exception, dns.resolver
import bb

INTEL = pathlib.Path(__file__).resolve().parent.parent / "intel"
PSL = "https://publicsuffix.org/list/public_suffix_list.dat"
FPS = "https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/fingerprints.json"

# Dangling here is not a takeover: names are random, reserved or need proof of domain ownership.
NOT_CLAIMABLE = [
    (r"\.elb\.amazonaws\.com$|\.elb\.[a-z0-9-]+\.amazonaws\.com$", "AWS adds a random ID to load balancer names"),
    (r"\.cloudfront\.net$", "CloudFront names are random"),
    (r"\.awsglobalaccelerator\.com$|\.execute-api\.|\.rds\.amazonaws\.com$", "AWS-generated name"),
    (r"\.(edgekey|edgesuite|akamai|akamaized|akamaiedge)\.net$", "Akamai property names need a contract and validation"),
    (r"\.cdn\.cloudflare\.net$", "Cloudflare checks zone ownership"),
    (r"\.fastly\.net$|\.fastlylb\.net$", "listed as not vulnerable"),
    (r"\.sendgrid\.net$", "tied to a numbered SendGrid account"),
    (r"\.(zendesk|freshdesk|statuspage|wpengine|kinsta|squarespace|unbounce|uservoice)\.(com|io|cloud)$", "listed as not vulnerable"),
    (r"\.hubspot\.(com|net)$|\.hs-sites[a-z0-9-]*\.com$", "listed as not vulnerable"),
    (r"\.eba-[a-z0-9]+\.[a-z0-9-]+\.elasticbeanstalk\.com$", "Beanstalk name contains a random part"),
    (r"-[a-z0-9]{16}\.[a-z0-9]+-\d\d\.azurewebsites\.net$", "Azure unique default hostname"),
]
CLAIMABLE = [
    (r"\.azurewebsites\.net$", "Azure App Service"),
    (r"\.cloudapp\.azure\.com$", "Azure public IP / VM name"),
    (r"\.trafficmanager\.net$", "Azure Traffic Manager"),
    (r"\.blob\.core\.windows\.net$", "Azure Blob Storage"),
    (r"\.azurecontainer\.io$", "Azure Container Instances"),
    (r"\.azure-api\.net$", "Azure API Management"),
    (r"\.(azureedge|azurefd|cloudapp)\.net$", "Azure CDN / Front Door / classic cloud service (check for name reservation)"),
    (r"^[a-z0-9-]+\.[a-z]{2}-[a-z]+-\d\.elasticbeanstalk\.com$", "AWS Elastic Beanstalk"),
    (r"\.(azurecr\.io|(database|search|servicebus|redis\.cache)\.windows\.net|azurehdinsight\.net|azuredatalakestore\.net)$", "Azure data service (one name space for everyone)"),
    (r"\.trydiscourse\.com$", "Discourse"),
]


def cached(name, url, days=7):
    p = INTEL / name
    if not p.exists() or time.time() - p.stat().st_mtime > days * 86400:
        try:
            with urllib.request.urlopen(url, timeout=30) as r:
                body = r.read()
            INTEL.mkdir(exist_ok=True)
            p.write_bytes(body)
        except Exception:
            if not p.exists():
                raise
    return p.read_text()


_rules = None


def registrable(name):
    """The part someone would have to buy, or None. Uses only the registry half of the list."""
    global _rules
    if _rules is None:
        text = cached("psl.txt", PSL, 30).split("===BEGIN PRIVATE DOMAINS===")[0]
        _rules = {l.strip() for l in text.splitlines() if l.strip() and not l.startswith("//")}
    p = name.split(".")
    for i in range(len(p)):
        s = ".".join(p[i:])
        if "!" + s in _rules:
            return s
        if s in _rules or "*." + ".".join(p[i + 1:]) in _rules:
            return ".".join(p[i - 1:]) if i else None
    return None


def _resolver(servers=None):
    r = dns.resolver.Resolver(configure=not servers)
    if servers:
        r.nameservers = servers
    r.timeout, r.lifetime = 3, 7
    return r


SYSTEM, PUBLIC = _resolver(), [_resolver(["1.1.1.1"]), _resolver(["8.8.8.8"])]


def query(name, rtype, res=SYSTEM):
    """List of values, [] for no such record, 'NX' for no such name, None if the lookup failed."""
    try:
        a = res.resolve(name, rtype, raise_on_no_answer=False)
        return [r.to_text() for r in a.rrset] if a.rrset else []
    except dns.resolver.NXDOMAIN:
        return "NX"
    except (dns.exception.DNSException, OSError):
        return None


def really_nx(name):
    """Two public resolvers must agree, so timeouts and local DNS faults never become findings."""
    return all(query(name, "A", r) == "NX" for r in PUBLIC)


def chain(host):
    names = [host]
    while len(names) < 12:
        c = query(names[-1], "CNAME")
        if not isinstance(c, list) or not c:
            break
        nxt = c[0].rstrip(".").lower()
        if nxt in names:
            break
        names.append(nxt)
    return names


def unregistered(name):
    reg = registrable(name)
    return reg if reg and really_nx(reg) else None


def assess(host):
    """(sev, evidence, next step) or None. DNS only."""
    names = chain(host)
    for rtype in ("NS", "MX"):
        vals = query(host, rtype)
        for v in vals if isinstance(vals, list) else []:
            t = v.split()[-1].rstrip(".").lower()
            if "." in t and (reg := unregistered(t)):
                return "P3", f"{rtype} record points to {t}; domain {reg} does not exist", f"check at a registrar that {reg} is for sale; do not buy it without the program's OK"
    if len(names) == 1:
        return None
    end = names[-1]
    if query(end, "A") != "NX" or not really_nx(end):
        return None
    path = " -> ".join(names)
    if reg := unregistered(end):
        return "P3", f"{path}; domain {reg} does not exist", f"check at a registrar that {reg} is for sale; do not buy it without the program's OK"
    for pat, why in NOT_CLAIMABLE:
        if re.search(pat, end):
            return "P5", f"{path} is dead, but not claimable: {why}", "do not report as a takeover"
    for pat, svc in CLAIMABLE:
        if re.search(pat, end):
            if end.endswith(".azurewebsites.net"):
                txt = query("asuid." + host, "TXT")
                if isinstance(txt, list) and txt:
                    return "P5", f"{path} is dead, but asuid.{host} TXT blocks a takeover", "do not report as a takeover"
                if txt is None:
                    svc += " (asuid TXT lookup failed, check it by hand)"
            return "P3", f"{path} is dead; {svc} name may be free", "check the name is available in the provider's create form; claim only if the policy allows it"
    return "P5", f"{path} is dead; provider unknown", "find out who runs the target and whether names can be claimed"


def body_check(t, host, names, fps):
    """Providers whose names always resolve: read the error page on the in-scope host."""
    ends = names[1:]
    s3 = any(re.search(r"(^|\.)s3[.-]([a-z0-9.-]+\.)?amazonaws\.com$", n) for n in ends)
    recs = [f for f in fps if f["status"] == "Vulnerable" and len(str(f["fingerprint"])) > 15 and f["fingerprint"] != "NXDOMAIN"
            and any(n == c or n.endswith("." + c) for n in ends for c in f["cname"])]
    if not s3 and not recs:
        return None
    for scheme in ("https", "http"):
        r = t.get(f"{scheme}://{host}/")
        if not r:
            continue
        if s3 and "NoSuchBucket" in r[2]:
            m = re.search(r"BucketName(?:>|:\s*)([^<\s]+)", r[2])
            return "P3", f"{' -> '.join(names)}: S3 says bucket {m[1] if m else '?'} does not exist", "check the bucket name is free; claim only if the policy allows it"
        for f in recs:
            if not s3 and str(f["fingerprint"]).lower() in r[2].lower():
                return "P3", f"{' -> '.join(names)}: {f['service']} error page \"{f['fingerprint'][:60]}\"", "check the name can be claimed at the provider; claim only if the policy allows it"
    return None


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    t = bb.Target(sys.argv[1])
    fps = json.loads(cached("fingerprints.json", FPS))
    hosts = sorted({bb.split(l)[0] for l in bb.lines() if t.ok(l)})

    def one(h):
        r = assess(h)
        if r is None and len(names := chain(h)) > 1:
            r = body_check(t, h, names, fps)
        if r:
            t.finding("DNS-TAKEOVER" if r[0] == "P3" else "DNS-DANGLING", r[0], h, r[1], r[2])
        return r

    registrable("example.com")  # load the list once, before the threads start
    with ThreadPoolExecutor(25) as ex:
        res = [r for r in ex.map(one, hosts) if r]
    t.ran("DNS-TAKEOVER DNS-DANGLING", f"{len(hosts)} names", hosts)
    print(f"takeover: {len(hosts)} in-scope hosts, {sum(r[0] == 'P3' for r in res)} candidates, {sum(r[0] == 'P5' for r in res)} dead but not claimable/unknown")


if __name__ == "__main__":
    main()
