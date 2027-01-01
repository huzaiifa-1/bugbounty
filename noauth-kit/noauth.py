#!/usr/bin/env python3
"""noauth-kit: tests for everything reachable without a login. Authorised programs only."""
import argparse
import json
import os
import sys
from pathlib import Path

from kit import cve, db, exposure, intel, net, probes, recon, surface, takeover
from kit.scope import Scope, ScopeError


def lines(path):
    return [x.strip() for x in path.read_text().splitlines() if x.strip()] if path.is_file() else []


def bases(scope, given):
    return given or lines(scope.run_dir() / "live_urls.txt") or [f"https://{h}/" for h in scope.roots()
                                                                  if scope.host_in_scope(h)]


def inventory(scope):
    path = scope.run_dir() / "inventory.json"
    return json.loads(path.read_text()) if path.is_file() else {}


def database(args):
    if args.action == "list":
        query, values = "SELECT id,severity,status,check_id,program,url,param FROM findings", ()
        if args.status:
            query, values = query + " WHERE status=?", (args.status,)
        for r in db.rows(query + " ORDER BY id", values):
            print(f"#{r['id']:<4} {r['severity']:<8} {r['status']:<14} {r['check_id']:<12} {r['url']} {r['param']}")
    elif args.action == "show":
        print(json.dumps(db.rows("SELECT * FROM findings WHERE id=?", (args.id,)), indent=2))
    elif args.action == "add":
        scope = Scope.load()
        scope.check_url(args.url)
        db.add(scope.program, args.check, args.url, args.title, args.severity, evidence=args.evidence or "")
    elif args.action == "verify":
        db.verify(args.id, args.reproduced, args.control, args.impact)
        print(f"#{args.id} verified")
    elif args.action == "status":
        db.set_status(args.id, args.status, args.note or "")
        print(f"#{args.id} -> {args.status}")
    elif args.action == "lesson":
        db.add_lesson(args.check, args.regex, args.reason)
        print("lesson saved")
    elif args.action == "lessons":
        for r in db.rows("SELECT * FROM lessons"):
            print(f"#{r['id']} {r['check_id']} /{r['url_regex']}/ {r['reason']}")
    elif args.action == "stats":
        for r in db.rows("SELECT check_id,status,COUNT(*) n FROM findings GROUP BY check_id,status ORDER BY check_id"):
            print(f"{r['check_id']:<14} {r['status']:<14} {r['n']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name, text in (("recon", "enumerate and probe in-scope hosts"), ("surface", "map pages, forms, JS, chat"),
                       ("exposure", "exposed files and endpoints"), ("probe", "parameter, CORS and header probes"),
                       ("takeover", "subdomain takeover candidates"), ("cve", "match technology to exploited CVEs"),
                       ("scan", "nuclei, if the program allows it"), ("intel", "update vulnerability intel")):
        p = sub.add_parser(name, help=text)
        if name in ("surface", "exposure", "probe"):
            p.add_argument("--url", action="append", help="limit to this URL (repeatable)")
        if name == "cve":
            p.add_argument("--httpx", help="extra httpx JSONL file")
        if name == "takeover":
            p.add_argument("--hosts", help="file with one hostname per line")
    d = sub.add_parser("db", help="findings and lessons")
    actions = d.add_subparsers(dest="action", required=True)
    actions.add_parser("list").add_argument("--status")
    actions.add_parser("show").add_argument("id", type=int)
    a = actions.add_parser("add")
    for flag in ("--check", "--url", "--title"):
        a.add_argument(flag, required=True)
    a.add_argument("--severity", default="medium")
    a.add_argument("--evidence")
    v = actions.add_parser("verify")
    v.add_argument("id", type=int)
    v.add_argument("--reproduced", type=int, required=True)
    v.add_argument("--control", required=True, help="what you tried that did NOT trigger it")
    v.add_argument("--impact", required=True)
    s = actions.add_parser("status")
    s.add_argument("id", type=int)
    s.add_argument("status")
    s.add_argument("--note")
    les = actions.add_parser("lesson")
    les.add_argument("--check", required=True)
    les.add_argument("--regex", required=True)
    les.add_argument("--reason", required=True)
    actions.add_parser("lessons")
    actions.add_parser("stats")
    args = parser.parse_args()

    if args.command == "intel":
        return intel.update()
    if args.command == "db":
        return database(args)
    scope = Scope.load()
    scope.require_authorized()
    if args.command == "recon":
        return recon.run(scope)
    if args.command == "scan":
        return recon.scan(scope)
    if args.command == "cve":
        tech = inventory(scope).get("tech", [])
        for path in (scope.run_dir() / "httpx.jsonl", args.httpx):
            if path and os.path.isfile(path):
                tech += cve.from_httpx(path)
        return cve.run(tech, scope.run_dir())
    client = net.Client(scope)
    if args.command == "surface":
        surface.run(client, bases(scope, args.url))
    elif args.command == "exposure":
        exposure.run(client, bases(scope, args.url))
    elif args.command == "probe":
        inv = inventory(scope)
        probes.run(client, args.url or (inv.get("param_urls", []) + inv.get("api_paths", [])))
    elif args.command == "takeover":
        takeover.run(client, lines(Path(args.hosts) if args.hosts else scope.run_dir() / "hosts.txt"))


if __name__ == "__main__":
    try:
        main()
    except (ScopeError, ValueError) as error:
        sys.exit(f"BLOCKED: {error}")
