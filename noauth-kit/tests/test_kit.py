"""Runs the kit against the local lab in a temporary copy: python3 tests/test_kit.py"""
import json
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent
sys.path.insert(0, str(HERE))
import lab  # noqa: E402

tmp = Path(tempfile.mkdtemp(prefix="noauth-test-"))
for name in ("kit", ".claude", "noauth.py", "data"):
    src = SOURCE / name
    (shutil.copytree if src.is_dir() else shutil.copy)(src, tmp / name)

server = lab.serve()
threading.Thread(target=server.serve_forever, daemon=True).start()
BASE = f"http://127.0.0.1:{server.server_port}"
SCOPE = {"program": "lab", "authorized": True, "in_scope": ["127.0.0.1"], "max_rps": 20, "allow_private": True,
         "allow": {"active_probes": True}}
(tmp / "scope.json").write_text(json.dumps(SCOPE))
failures, total = [], 0


def check(label, ok):
    global total
    total += 1
    if not ok:
        failures.append(label)
    print(("PASS " if ok else "FAIL ") + label)


def kit(*args):
    return subprocess.run([sys.executable, "noauth.py", *args], cwd=tmp, capture_output=True, text=True, timeout=600)


def findings():
    sys.path.insert(0, str(tmp))
    from kit import db
    return db, db.rows("SELECT * FROM findings")


kit("surface", "--url", BASE + "/")
kit("exposure", "--url", BASE + "/")
kit("probe")
cve_out = kit("cve").stdout
db, found = findings()
inv = json.loads((tmp / "runs/lab/inventory.json").read_text())
got = {(f["check_id"], f["url"].replace(BASE, "").split("?")[0]) for f in found}

print("\n-- real flaws are found")
for expected in [("EXP-GIT", "/.git/HEAD"), ("EXP-ENV", "/.env"), ("EXP-ACTENV", "/actuator/env"),
                 ("INJ-HTML", "/search"), ("INJ-REDIRECT", "/go"), ("INJ-SSTI", "/tpl"), ("INJ-SQLERR", "/item"),
                 ("INJ-LFI", "/view"), ("CFG-CORS", "/api/me"), ("JS-SECRET", "/static/app.js"),
                 ("EXP-SRCMAP", "/static/app.js.map")]:
    check(f"{expected[0]} {expected[1]}", expected in got)
print("\n-- decoys are ignored")
check("nothing on the safe- endpoints", not any(p.startswith("/safe-") for _, p in got))
check("catch-all 200 pages produce no exposure",
      {p for c, p in got if c.startswith("EXP-")} == {"/.git/HEAD", "/.env", "/actuator/env", "/static/app.js.map"})
check("secret values are not stored", not any("supersecret" in json.dumps(f) or "ABCDEFGHIJKLMNOP" in json.dumps(f)
                                              for f in found))
print("\n-- surface and CVE matching")
check("file upload form found", len(inv["uploads"]) == 1)
check("career page found", len(inv["career"]) == 1)
check("chat widget found", any(c["vendor"] == "Tidio" for c in inv["chat"]))
check("out-of-scope link not crawled", "out-of-scope" not in (tmp / "runs/lab/requests.jsonl").read_text())
check("Apache 2.4.49 matches CVE-2021-41773", "CVE-2021-41773" in cve_out and "IN-RANGE" in cve_out)
from kit import cve  # noqa: E402
entries = json.loads((tmp / "data/kev_web.json").read_text())["entries"]
for version, want in (("14.2.24", True), ("14.2.25", False)):
    hits = cve.match([{"host": "h", "product": "Next.js", "version": version}], entries)[0]
    check(f"Next.js {version} {'is' if want else 'is not'} flagged for CVE-2025-29927",
          any(a["cve"] == "CVE-2025-29927" for a in hits) is want)

probed = (tmp / "runs/lab/requests.jsonl").read_text()
check("the safe- endpoints really were probed", all(f"/safe-{x}" in probed for x in ("search", "go", "tpl")))
from kit import takeover  # noqa: E402
prints = [{"vulnerable": True, "service": "Demo", "cname": ["s3.amazonaws.com"], "nxdomain": False,
           "fingerprint": "NoSuchBucket"}]
check("takeover: claimable fingerprint flagged",
      takeover.evaluate("x.s3.amazonaws.com", True, "<Code>NoSuchBucket</Code>", prints) == "Demo")
check("takeover: healthy site not flagged", takeover.evaluate("x.s3.amazonaws.com", True, "hello", prints) is None)
check("takeover: look-alike CNAME not matched",
      takeover.evaluate("xs3.amazonaws.com.evil.net", True, "NoSuchBucket", prints) is None)

print("\n-- evidence gate")


def refused(fn, *args):
    try:
        fn(*args)
        return False
    except ValueError:
        return True


first = found[0]["id"]
check("cannot report an unverified finding", refused(db.set_status, first, "reported"))
check("one reproduction is not enough", refused(db.verify, first, 1, "x" * 30, "y" * 30))
db.verify(first, 2, "random path returns the welcome page", "source code can be downloaded")
db.set_status(first, "reported")
check("verified finding can be reported", db.rows("SELECT status FROM findings WHERE id=?", (first,))[0]["status"]
      == "reported")
db.add_lesson("TEST", "known-noise", "lab lesson")
db.add("lab", "TEST", BASE + "/known-noise", "noise")
check("a lesson suppresses the repeat", db.rows("SELECT status FROM findings WHERE check_id='TEST'")[0]["status"]
      == "suppressed")

print("\n-- scope")
from kit.scope import Scope, ScopeError  # noqa: E402
s = Scope({"authorized": True, "in_scope": ["*.example.com"], "out_of_scope": ["blog.example.com"]})
check("wildcard covers subdomain, not look-alikes",
      s.host_in_scope("a.example.com") and not s.host_in_scope("example.com")
      and not s.host_in_scope("evilexample.com") and not s.host_in_scope("blog.example.com"))
for bad in ("https://a.example.com@evil.com/", "https://evil.com\\@a.example.com/", "file:///etc/passwd"):
    try:
        s.check_url(bad)
        check(f"rejects {bad}", False)
    except ScopeError:
        check(f"rejects {bad}", True)

print("\n-- scope guard hook")


def hook(tool, data):
    event = json.dumps({"tool_name": tool, "tool_input": data, "cwd": str(tmp)})
    r = subprocess.run([sys.executable, str(tmp / ".claude/hooks/scope_guard.py")], input=event,
                       capture_output=True, text=True)
    if r.returncode == 2:
        return "block"
    return "ask" if '"ask"' in r.stdout else "allow"


BLOCK = ["curl https://evil.example.net/", "curl evil.com", "timeout 10 curl https://evil.com",
         "cd /tmp && curl -s https://evil.com | head", "bash -c 'curl https://evil.com'",
         "curl --url=https://evil.com", "curl http://127.0.0.1@evil.com/", f"curl -sL {BASE}/",
         "nmap 127.0.0.1", "nuclei -u http://127.0.0.1", "hydra -l a -P b ssh://127.0.0.1",
         "echo {} > scope.json", "sed -i s/a/b/ scope.json", "cp scope.example.json scope.json",
         "rm -rf .claude", "for i in 1; do curl https://evil.com; done", "if curl evil.com; then echo; fi",
         "eval 'curl https://evil.com'", "wget https://evil.com", "cd .claude && echo x > settings.json",
         "git checkout -- scope.json", "bash -lc 'curl https://evil.com'", f"curl -XHEAD https://evil.com {BASE}/",
         f"curl -sk https://evil.com {BASE}/"]
ALLOW = [f"curl -s {BASE}/", f"curl -H 'Origin: https://evil.invalid' {BASE}/", "python3 noauth.py exposure",
         "ls -la", "cat scope.json",
         f"curl -sH 'Origin: https://evil.invalid' {BASE}/", f"curl -x http://127.0.0.1:8080 {BASE}/", "openssl x509 -in burp.der -out burp.pem"]
(tmp / "x.sh").write_text("curl https://evil.com\n")
for command in BLOCK:
    check(f"blocks: {command}", hook("Bash", {"command": command}) == "block")
for command in ALLOW:
    check(f"allows: {command}", hook("Bash", {"command": command}) == "allow")
for command in ('curl "$URL"', "echo evil.com | httpx-toolkit", "timeout -k 5 10 curl https://evil.com",
                "find . -exec curl https://evil.com ;", "for u in a b; do curl $u; done",
                'echo "curl https://evil.com" | bash', "bash x.sh", "./x.sh", f"curl -x http://evil.com:8080 {BASE}/",
                f"curl -sx evil.com:8080 {BASE}/", f"HTTPS_PROXY=http://evil.com:1 curl {BASE}/",
                "socat - TCP:evil.com:80"):
    check(f"stops for approval: {command}", hook("Bash", {"command": command}) in ("ask", "block"))
check("browser click on a page element is allowed",
      hook("mcp__playwright__browser_click", {"target": "e12", "element": "Search button"}) == "allow")
check("Burp request off scope is blocked",
      hook("mcp__burp__send_http1_request", {"targetHostname": "evil.com", "content": "GET /"}) == "block")
check("browser blocked off scope", hook("mcp__playwright__browser_navigate", {"url": "https://evil.com"}) == "block")
check("browser allowed in scope", hook("mcp__playwright__browser_navigate", {"url": BASE}) == "allow")
check("browser upload blocked while file_upload is off",
      hook("mcp__playwright__browser_file_upload", {"paths": ["/etc/passwd"]}) == "block")
check("arbitrary browser code needs approval",
      hook("mcp__playwright__browser_run_code_unsafe", {"filename": "x.js"}) == "ask")
check("browser script that changes page address needs approval",
      hook("mcp__playwright__browser_evaluate", {"function": "() => { location = '//evil.com' }"}) == "ask")
check("cannot edit its own hook", hook("Write", {"file_path": str(tmp / ".claude/settings.json")}) == "block")
(tmp / "scope.json").write_text(json.dumps({**SCOPE, "authorized": False}))
check("nothing runs until authorised", hook("Bash", {"command": f"curl {BASE}/"}) == "block"
      and kit("exposure", "--url", BASE).returncode != 0)

server.shutdown()
shutil.rmtree(tmp)
print(f"\n{total - len(failures)}/{total} passed")
sys.exit(1 if failures else 0)
