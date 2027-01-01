"""Subdomain takeover candidates: CNAME target plus provider fingerprint."""
import json
import re
import shutil
import socket
import subprocess

from . import db
from .intel import DATA
from .scope import ScopeError


def cname_of(host):
    out = subprocess.run(["dig", "+short", "CNAME", host], capture_output=True, text=True, timeout=20)
    return out.stdout.strip().rstrip(".").lower()


def resolves(name):
    try:
        socket.getaddrinfo(name, None)
        return True
    except socket.gaierror as error:
        return error.errno != socket.EAI_NONAME  # temporary DNS errors are not "dangling"


def evaluate(cname, target_resolves, body, fingerprints):
    """Return the service name when this looks claimable, else None."""
    for item in fingerprints:
        if not item.get("vulnerable"):
            continue
        if not any(cname == c or cname.endswith("." + c.lstrip(".")) for c in item.get("cname", [])):
            continue
        if item.get("nxdomain"):
            if not target_resolves:
                return item["service"]
        elif item.get("fingerprint"):
            try:
                found = re.search(item["fingerprint"], body)
            except re.error:
                found = item["fingerprint"] in body
            if found:
                return item["service"]
    return None


def run(client, hosts):
    if not shutil.which("dig"):
        raise SystemExit("dig is required (apt install dnsutils)")
    source = DATA / "takeover_fingerprints.json"
    if not source.is_file():
        raise SystemExit("No fingerprints yet: run python3 noauth.py intel")
    fingerprints = json.loads(source.read_text())
    checked = with_cname = candidates = 0
    for host in hosts:
        if not client.scope.host_in_scope(host):
            continue
        checked += 1
        cname = cname_of(host)
        if not cname or not re.fullmatch(r"[a-z0-9_.-]+", cname):
            continue
        with_cname += 1
        alive = resolves(cname)
        body = ""
        if alive:
            for scheme in ("https", "http"):
                try:
                    response = client.request(f"{scheme}://{host}/")
                except ScopeError:
                    break
                if response:
                    body = response.text
                    break
        service = evaluate(cname, alive, body, fingerprints)
        if service:
            candidates += 1
            db.add(client.scope.program, "DNS-TAKEOVER", f"https://{host}/", f"Possible takeover via {service}", "high",
                   evidence=f"CNAME {cname}; target resolves: {alive}",
                   notes="Candidate only. Do NOT claim the resource unless the program policy allows it.")
        elif not alive:
            print(f"  dangling but no claimable fingerprint (do not report as takeover): {host} -> {cname}")
    print(f"  takeover: {checked} hosts checked, {with_cname} with a CNAME, {candidates} candidates")
