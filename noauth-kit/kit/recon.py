"""Orchestrate ProjectDiscovery tools, filtering by scope BEFORE anything is probed."""
import json
import shutil
import subprocess

from . import db


def pd_httpx():
    """Kali ships ProjectDiscovery httpx as httpx-toolkit; plain 'httpx' may be a different program."""
    for name in ("httpx-toolkit", "httpx"):
        path = shutil.which(name)
        if path:
            out = subprocess.run([path, "-h"], capture_output=True, text=True)
            if "-tech-detect" in out.stdout + out.stderr:
                return path


def headers(scope):
    return [part for k, v in scope.headers.items() for part in ("-H", f"{k}: {v}")]


def run(scope):
    scope.require_authorized()
    out = scope.run_dir()
    hosts = {r for r in scope.roots() if scope.host_in_scope(r)}
    wildcards = [p[2:] for p in scope.in_scope if p.startswith("*.")]
    if shutil.which("subfinder"):
        for root in wildcards:
            result = subprocess.run(["subfinder", "-silent", "-d", root], capture_output=True, text=True, timeout=1800)
            hosts |= {h.strip().lower() for h in result.stdout.splitlines() if scope.host_in_scope(h.strip())}
    else:
        print("  subfinder not installed: skipping enumeration")
    (out / "hosts.txt").write_text("".join(h + "\n" for h in sorted(hosts)))
    print(f"  in-scope hosts: {len(hosts)}")
    httpx = pd_httpx()
    if not httpx or not hosts:
        print("  ProjectDiscovery httpx not found: using listed hosts as live URLs")
        (out / "live_urls.txt").write_text("".join(f"https://{h}/\n" for h in sorted(hosts)))
        return
    target = out / "httpx.jsonl"
    command = [httpx, "-l", str(out / "hosts.txt"), "-silent", "-json", "-tech-detect", "-title", "-status-code",
               "-web-server", "-duc", "-rl", str(max(1, int(scope.max_rps))), "-o", str(target)] + headers(scope)
    if scope.proxy:
        command += ["-http-proxy", scope.proxy]
    done = subprocess.run(command, capture_output=True, text=True, timeout=7200)
    if done.returncode:
        print(f"  httpx failed (exit {done.returncode}): {done.stderr.strip()[-400:]}")
    live = []
    if target.is_file():
        for line in target.read_text().splitlines():
            url = json.loads(line).get("url", "")
            if url:
                live.append(url)
    (out / "live_urls.txt").write_text("".join(u + "\n" for u in live))
    print(f"  live URLs: {len(live)}")


def scan(scope):
    """Nuclei, only when the program allows automated scanners. Results enter the database as candidates."""
    scope.require_authorized()
    if not scope.allow.get("automated_scanners"):
        raise SystemExit("allow.automated_scanners is false in scope.json")
    if not shutil.which("nuclei"):
        raise SystemExit("nuclei is not installed")
    out = scope.run_dir()
    targets = [u for u in (out / "live_urls.txt").read_text().splitlines() if u]
    for url in targets:
        scope.check_url(url)
    result_file = out / "nuclei.jsonl"
    command = ["nuclei", "-l", str(out / "live_urls.txt"), "-silent", "-jsonl", "-o", str(result_file),
               "-rl", str(max(1, int(scope.max_rps))), "-etags", "dos,intrusive,fuzz,bruteforce",
               "-dr", "-duc"] + headers(scope)
    if not scope.allow.get("out_of_band"):
        command.append("-ni")
    if scope.proxy:
        command += ["-proxy", scope.proxy]
    result_file.unlink(missing_ok=True)
    done = subprocess.run(command, capture_output=True, text=True, timeout=14400)
    if done.returncode:
        print(f"  nuclei failed (exit {done.returncode}): {done.stderr.strip()[-400:]}")
    if not result_file.is_file():
        print("  nuclei reported no matches")
        return
    for line in result_file.read_text().splitlines():
        hit = json.loads(line)
        info = hit.get("info", {})
        url = hit.get("matched-at") or hit.get("url") or ""
        if "://" not in url:
            url = "https://" + url
        db.add(scope.program, "NUCLEI", url, info.get("name", hit.get("template-id", "")),
               info.get("severity", "info"), param=hit.get("template-id", ""),
               evidence=f"template {hit.get('template-id')}", notes="Scanner output: verify by hand.")
