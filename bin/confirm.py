#!/usr/bin/env python3
"""Second look at what the tools found, before anybody believes it. GET only; the original tool or a control decides, not the first hit.
  confirm.py targets/NAME                      every open machine finding -> recon/confirm.tsv, shown by verdict.py
  confirm.py targets/NAME import FILE.jsonl    nuclei results become candidates like all others
HOLDS          twice the same, and a made-up neighbour address answers differently
SAME-AS-MADE-UP a made-up address gets the same answer: almost surely false
AGAIN / NOT-AGAIN   the same tool, started fresh, finds it again or not
GONE, CHANGES, BLOCKED, NO-ANSWER, BY-HAND   says what it says: none of them means clean or proven
This closes nothing: read FALSE-POSITIVES.md, then decide with bin/verdict.py."""
import collections, concurrent.futures as cf, hashlib, json, os, pathlib, re, subprocess, sys, tempfile
from urllib.parse import urlsplit
import bb, gentle
from roles import same

BIN = pathlib.Path(__file__).resolve().parent
SEV = {"critical": "P1", "high": "P2", "medium": "P3", "low": "P4"}
PAGE = {"expo.py", "sweep.py", "wp.py", "maps.py", "authroutes.py", "confirm.py", "spec.py"}  # found by asking for one address; confirm.py brings in nuclei
PAGEID = re.compile(r"^(EXPOSED|WP-(DEBUGLOG|CONFIG|INSTALL|LISTING|USERS)|SEC-KEYS|AUTH-MINT|API-SPECGAP)")


def load(t):
    """nuclei -jsonl lines -> candidates"""
    n = collections.Counter()
    for l in open(sys.argv[3], errors="replace"):
        try: d = json.loads(l)
        except ValueError: continue
        i = d.get("info", {}); s = i.get("severity", ""); tid = d.get("template-id", "?"); at = d.get("matched-at") or d.get("url") or d.get("host") or ""
        if s not in SEV: n["low value"] += 1; continue
        if not t.ok(at): n["out of scope, dropped"] += 1; continue
        f = d.get("template-path") or d.get("template") or ""
        if f and pathlib.Path(f).is_file() and gentle.version_only(pathlib.Path(f)): n["version only, no finding"] += 1; print(f"  version only: {tid} {at[:100]} (see oldver.tsv)"); continue
        tags = str(i.get("tags", "")); vid = "INJ-RCE-CVE" if re.search(r"cve-?\d", tid, re.I) else "DNS-TAKEOVER" if "takeover" in tags else "EXPOSED-FILE"
        t.finding(vid, SEV[s], at, f"nuclei {tid}: {i.get('name', '')}"[:200], "a template matched, nothing more: read the template, repeat its request by hand with a control", at); n["candidates"] += 1
    t.ran("INJ-RCE-CVE DNS-TAKEOVER", f"nuclei, harmless templates chosen by fingerprint: {dict(n) or 'no hit'}")
    print("nuclei:", dict(n) or "no hit")


def neighbour(u):
    """Same folder and ending, a name that cannot exist (made from the address, so it is always the same one)"""
    s = urlsplit(u); d, _, f = s.path.rstrip("/").rpartition("/"); z = "zq" + hashlib.sha1(u.encode()).hexdigest()[:9]
    dot = re.match(r"(\.?)[^.]*((?:\.[\w]+)*)$", f); return f"{s.scheme}://{s.netloc}{d}/{dot[1] if dot else ''}{z}{dot[2] if dot else ''}"


def page(t, u):
    a, b, c = t.get(u, limit=200_000), t.get(u, limit=200_000), t.get(neighbour(u), limit=200_000)
    if not a or not b or not c: return "NO-ANSWER", "no answer to one of three requests"
    st = f"{a[0]} {b[0]}, made-up address {c[0]}"
    if a[0] in bb.BLOCK or b[0] in bb.BLOCK: return "BLOCKED", st
    if a[0] != b[0]: return "CHANGES", st
    if a[0] >= 400: return "GONE", st
    name = lambda r, x: (r[1].get("Location") or "").replace(urlsplit(x).path.rpartition("/")[2] or "\0", "*")
    if a[0] == c[0] and (a[0] >= 300 and name(a, u) == name(c, neighbour(u)) or a[0] < 300 and same(a[2], c[2]) > .9): return "SAME-AS-MADE-UP", st
    return ("HOLDS", st + f", {len(a[2])} characters") if a[0] < 300 else ("CHANGES", st + ": only a redirect")


def again(t, f):
    """Start the original tool in an empty folder and look whether it reports the same thing"""
    tool, asset = f.get("tool"), f["asset"]; x = asset.split(" ")[0]
    if tool == "inject.py": m = re.search(r"\[(.+)\]$", asset); cmd, inp = (["-u", f["url"], "-p", m[1]], None) if m and f.get("url") else (None, None)
    elif tool == "takeover.py": cmd, inp = [], x
    elif tool == "dom.py": cmd, inp = [], f.get("url") or x
    elif tool == "modern.py" and f["id"] == "FW-NGINX": cmd, inp = [], re.sub(r"(https?://[^/]+).*", r"\1", x)
    elif tool == "iptrust.py": cmd, inp = [], x
    else: return "BY-HAND", f.get("todo", "")[:160]
    if cmd is None: return "BY-HAND", "address of the finding cannot be replayed"
    with tempfile.TemporaryDirectory() as d:
        for n in ("scope.txt", "headers.txt"):
            if (t.dir / n).exists(): (pathlib.Path(d) / n).write_text((t.dir / n).read_text())
        (pathlib.Path(d) / "recon").mkdir()
        try: r = subprocess.run([str(BIN / tool), d + "/scope.txt", *cmd], input=(inp or "") + "\n", capture_output=True, text=True, timeout=240, cwd=d, env={**os.environ, "BB_QUIET": "1"})
        except subprocess.TimeoutExpired: return "NO-ANSWER", f"{tool} did not finish in 4 minutes"
        F = pathlib.Path(d) / "findings.jsonl"; got = [json.loads(l) for l in F.read_text().splitlines()] if F.exists() else []
    if any(g["id"] == f["id"] and g["asset"] == asset for g in got): return "AGAIN", f"{tool} found it a second time"
    if re.search(r"^(blocked|unstable|error)|BLOCKED|NO ANSWER", r.stdout, re.M): return "BLOCKED", f"{tool} could not test this time"
    return ("NOT-AGAIN", f"{tool} did not find it a second time") if r.returncode == 0 else ("NO-ANSWER", f"{tool} failed: {(r.stderr or r.stdout).strip()[-120:]}")


def main():
    if len(sys.argv) < 2 or not (T := pathlib.Path(sys.argv[1]).resolve()).is_dir(): sys.exit(__doc__)
    t = bb.Target(T / "scope.txt")
    if sys.argv[2:3] == ["import"] and len(sys.argv) == 4: return load(t)
    if len(sys.argv) > 2: sys.exit(__doc__)
    rows = lambda f: [json.loads(l) for l in (T / f).read_text().splitlines() if l.strip()] if (T / f).exists() else []
    last = {(v["id"], v["asset"]): v["state"] for v in rows("verdicts.jsonl")}
    F = [(n, f) for n, f in enumerate(rows("findings.jsonl"), 1) if f["sev"] != "P5" and f.get("status") == "candidate" and (f["id"], f["asset"]) not in last]

    def one(nf):
        n, f = nf; a = f["asset"]
        if re.match(r"https?://\S+$", a) and (f.get("tool") in PAGE or "tool" not in f) and PAGEID.match(f["id"]): r = page(t, a) if t.ok(a) else ("BY-HAND", "not in scope any more")
        else: r = again(t, f)
        return n, f, *r
    with cf.ThreadPoolExecutor(4) as ex: res = list(ex.map(one, F))
    order = ["HOLDS", "AGAIN", "BY-HAND", "CHANGES", "BLOCKED", "NO-ANSWER", "NOT-AGAIN", "GONE", "SAME-AS-MADE-UP"]; res.sort(key=lambda r: (order.index(r[2]), r[1]["sev"]))
    (T / "recon").mkdir(exist_ok=True); (T / "recon/confirm.tsv").write_text("".join("\t".join((k, f["sev"], f["id"], f["asset"], w)).replace("\n", " ") + "\n" for _, f, k, w in res))
    for n, f, k, w in res: print(f"{k:16} #{n} {f['sev']} {f['id']} {f['asset'][:110]} | {w}"[:330])
    print("total:", dict(collections.Counter(r[2] for r in res)) or "no open machine finding")


if __name__ == "__main__": main()
