#!/usr/bin/env python3
"""The whole way from a name to a proven finding, one step after the other. Remembers what is done, so it can be stopped and started at any time.
  hunt.py NAME new             make the target folder
  hunt.py NAME                 where are we, what comes next
  hunt.py NAME go [STEP]       run the automatic steps in order (up to STEP) until one needs the user, fails, or the site gets worse
  hunt.py NAME step STEP       run one step again
  hunt.py NAME done STEP "note"      tick off a step that is done by hand
Long runs: setsid -w bin/hunt.py NAME go > targets/NAME/hunt.log 2>&1 &      Stop: touch targets/NAME/recon/STOP
The full description is in WORKFLOW.md."""
import collections, datetime, json, os, pathlib, re, shutil, signal, subprocess, sys, time


R = pathlib.Path(__file__).resolve().parent.parent; BIN = R / "bin"
# step, who does it (quiet = nothing reaches the target, touch = requests to the target, you = by hand), what it is
STEPS = [("policy", "you", "read the policy, fill TARGET.md, scope.txt, exclude.txt and policy.txt"),
         ("names", "quiet", "subdomains and archived addresses from public collections"), ("archive", "quiet", "sort the archive: parameters, files, API pages"),
         ("owners", "touch", "DNS, dangling names, who runs each server (strangers are set aside)"), ("live", "touch", "which sites answer, technology, firewall"), ("versions", "quiet", "outdated versions and the flaws that really fit them"),
         ("crawl", "touch", "pages, forms, parameters"), ("scripts", "touch", "JavaScript: addresses, secrets, source maps, token routes, library versions"), ("exposed", "touch", "open files, debug pages, CORS, newer mistakes"), ("special", "touch", "WordPress, IIS, outside scripts, dead links, closed pages"),
         ("known", "touch", "known flaws, chosen by fingerprint, harmless templates only"), ("inputs", "touch", "true/false pairs on the ranked parameters, hidden parameters"), ("browser", "touch", "script injection in a real browser, API description against reality"),
         ("confirm", "touch", "second look at every hit with a control"), ("plan", "quiet", "test plan, technology page, feature cards"),
         ("judge", "you", "every candidate proven or disproved (bin/verdict.py, FALSE-POSITIVES.md)"), ("record", "you", "click through every feature with the browser recording on (RECORD.md)"),
         ("roles", "you", "the access matrix with two accounts (bin/roles.py --marker)"), ("features", "you", "feature by feature: CARD.md and test.py in private/features/"), ("finish", "you", "no open check in PLAN.md, chains tried, reports written")]
EXTRA = [("ports", "touch", "open ports of our own sites (overnight, where the policy allows it)"), ("paths", "touch", "files and folders by word list (overnight, where the policy allows it)")]
WHO = {s: w for s, w, _ in STEPS + EXTRA}; TOOLS = "subfinder waybackurls gau unfurl dnsx httpx katana nuclei trufflehog jq".split()
RED, BOLD, END = ("\033[31m", "\033[1m", "\033[0m") if sys.stdout.isatty() else ("", "", "")
ODD = re.compile(r"WARNING|NOT (a )?clean|NOT tested|NOT checked|INCOMPLETE|(?<![\w.])[1-9]\d* blocked|^BLOCKED {2,}|'blocked[^']*': [1-9]|^Traceback|command not found|No such file", re.I)
ZERO = re.compile(r"\b0 (?:blocked|unstable|without|have no|pages|hosts|sites)[^:(\d]*?(?:\([^)]*\)|, NOT clean|(?=[,)]|$| and \d))|NOT \w+: 0\b", re.I)  # "0 blocked (NOT clean)" is good news


def is_odd(l):
    return not re.match(r"(ok|check) {2,}", l) and bool(ODD.search(ZERO.sub("", l)))


now = lambda: datetime.datetime.now().isoformat(timespec="seconds")
rows = lambda f: [json.loads(l) for l in f.read_text(errors="replace").splitlines() if l.strip()] if f.exists() else []


def mine(nid, key="BB_NIGHT_ID"):
    """Processes that carry our mark, whatever session they are in"""
    for p in pathlib.Path("/proc").glob("[0-9]*"):
        try:
            if int(p.name) not in (os.getpid(), os.getppid()) and f"{key}={nid}".encode() in (p / "environ").read_bytes().split(b"\0"): yield int(p.name)
        except OSError: pass


def kill(nid, key="BB_NIGHT_ID"):
    for sig in (signal.SIGTERM, signal.SIGKILL):
        L = list(mine(nid, key))
        for p in L:
            try: os.kill(p, sig)
            except OSError: pass
        if L and sig == signal.SIGTERM: time.sleep(3)


class Hunt:
    def __init__(self, T):
        self.T, self.f = T, T / "hunt.json"; self.d = json.loads(self.f.read_text()) if self.f.exists() else {}
        md = (T / "TARGET.md").read_text() if (T / "TARGET.md").exists() else ""; self.auto = bool(re.search(r"^- Automation allowed \(yes/no\): *yes", md, re.M | re.I))

    def save(self, s, **k):
        self.d[s] = {"time": now(), **k}; self.f.write_text(json.dumps(self.d, indent=1))

    def gate(self, show=False):
        r = subprocess.run([sys.executable, str(BIN / "status.py"), "gate", self.T.name if (R / "targets" / self.T.name) == self.T else str(self.T)], capture_output=True, text=True)
        if show: print(r.stdout.strip())
        return r.returncode == 0

    def open_candidates(self):
        last = {(v["id"], v["asset"]): v["state"] for v in rows(self.T / "verdicts.jsonl")}
        return [f for f in rows(self.T / "findings.jsonl") if last.get((f["id"], f["asset"]), f.get("status")) == "candidate" and f["sev"] != "P5"]

    def open_checks(self):
        p = self.T / "PLAN.md"; return len(re.findall(r"^- \[[ ~]\]", p.read_text(), re.M)) if p.exists() else None

    def state(self, s):
        """done, open, not allowed - and why. Steps by hand are checked against the files, not believed."""
        d = self.d.get(s, {})
        if s == "policy": return ("done", "") if self.gate() else ("open", "see: bin/status.py gate")
        if WHO[s] == "touch" and not self.auto: return "not allowed", "the policy does not allow automation (TARGET.md): do this by hand where it matters"
        if s == "judge":
            n = len(self.open_candidates()); ran = self.d.get("plan", {}).get("state") == "done"; return ("open", f"{n} candidates wait for a judgement") if n else ("done", "") if ran else ("open", "after the automatic steps")
        if s == "record": n = len(list(self.T.glob("private/*.har"))); return ("done", f"{n} recordings") if n else ("open", "no recording in private/ yet")
        if s == "roles" and d.get("state") != "done": return ("done", "") if (self.T / "roles.tsv").exists() else ("open", "needs private/roles/a.txt and b.txt")
        if s == "features" and d.get("state") != "done": n = len(list(self.T.glob("private/features/*/CARD.md"))); return "open", f"{n} feature cards" if n else "cards come from the recording: run step 'plan' again after it"
        if s == "finish": n = self.open_checks(); return ("done", "") if n == 0 else ("open", "no plan yet" if n is None else f"{n} checks open in PLAN.md")
        return d.get("state", "open"), d.get("note", "")

    def overview(self):
        print(f"{BOLD}{self.T.name}{END}   automation {'allowed' if self.auto else 'NOT allowed or not answered'}"); nxt = None
        for i, (s, w, what) in enumerate(STEPS, 1):
            st, note = self.state(s); odd = self.d.get(s, {}).get("odd", 0)
            if nxt is None and st not in ("done", "not allowed"): nxt = s
            box = {"done": "x", "not allowed": "-", "failed": "!", "stopped": "!", "partly": "~"}.get(st, ">" if s == nxt else " ")
            print(f" [{box}] {i:2} {s:9} {w:6} {what}" + (f"\n{'':23}{note}" if note else "") + (f"\n{'':23}{RED}{odd} lines say not tested, blocked or incomplete: recon/steps/{s}.log{END}" if odd else ""))
        c = collections.Counter(f["sev"] for f in self.open_candidates()); n = self.open_checks()
        print(f"\nopen candidates: {dict(sorted(c.items())) or 'none'} · open checks: {'no plan yet' if n is None else n}")
        if not nxt: return print("everything is done")
        t = f"targets/{self.T.name}"; how = {"policy": f"bin/status.py gate {self.T.name}", "judge": f"bin/verdict.py {t}", "record": f"read {t}/RECORD.md, save the HAR in {t}/private/, then: bin/hunt.py {self.T.name} step plan",
             "roles": f"bin/roles.py {t}/scope.txt {t}/private/a.har --owner {t}/private/roles/a.txt --as {t}/private/roles/b.txt --marker TEXT", "features": f"{t}/private/features/NAME/CARD.md, then test.py --run", "finish": f"bin/plan.py {t} next"}
        print(f"next: {how.get(nxt, f'bin/hunt.py {self.T.name} go')}")

    def guard(self, what):
        """Does the site still answer as before? 9 = worse."""
        O = self.T / "recon"
        if what == "check" and not (O / "guard.json").exists(): return 0
        env = {**os.environ, **({"BB_GROUPS": str(O / "groups.json")} if (O / "groups.json").exists() else {})}
        return subprocess.run([sys.executable, str(BIN / "guard.py"), str(self.T / "scope.txt"), "live.jsonl", what], cwd=O, env=env).returncode

    def online(self):
        return any(subprocess.run(["curl", "-s", "-m", "8", "-o", "/dev/null", u]).returncode == 0 for u in os.environ.get("BB_NET", "https://example.com https://www.wikipedia.org").split())

    def work(self, s, log, limit, env, watch):
        """Run one step. Gives the exit code, or 'time' (limit reached), 'worse' (the sites suffer) or 'line' (our own connection was down)."""
        with open(log, "w") as f: p = subprocess.Popen([str(BIN / "recon.sh"), str(self.T), s], stdout=f, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env={**os.environ, **(env or {}), "BB_STEP": (mark := f"{os.getpid()}-{s}-{time.time():.0f}")}, process_group=0)
        def end(): kill(mark, "BB_STEP"); p.wait()  # by mark: "timeout" starts its own process group, so a signal to ours would miss the scanner
        t0 = last = time.time(); down = False; stop = self.T / "recon/STOP"
        try:
            while p.poll() is None:
                time.sleep(1)
                if limit and time.time() - t0 > limit: end(); return "time"
                if stop.exists(): end(); return "worse"
                if watch and time.time() - last > watch:
                    if not self.online(): down = True
                    elif WHO[s] == "touch" and s not in ("owners", "live") and self.guard("check") == 9 and self.online():
                        stop.write_text(f"sites stopped answering during step {s}, {now()}\n"); end(); return "worse"
                    last = time.time()
        except BaseException: end(); raise
        return "line" if down else p.returncode

    def run(self, s, limit=None, env=None, watch=0):
        """One automatic step. True when the next one may start."""
        if WHO[s] == "you": print(f"'{s}' is done by hand"); self.overview(); return False
        if WHO[s] == "touch" and not self.auto: print(f"{s}: not allowed by the policy, left out"); return True
        if WHO[s] == "touch" and not self.gate(): self.gate(True); return False
        sc = self.T / "scope.txt"
        if not sc.exists() or not re.search(r"^[^#!\s]", sc.read_text(), re.M): print("scope.txt has no rule yet: nothing can start"); return False
        O = self.T / "recon"
        if not self.d and O.is_dir() and not (O / "before-hunt").exists():  # results from before this program existed: the steps would write over them
            old = [f for f in O.iterdir() if f.is_file() and f.stat().st_size < 200_000_000]; (O / "before-hunt").mkdir()
            for f in old: shutil.copy2(f, O / "before-hunt" / f.name)
            print(f"{len(old)} older result files copied to recon/before-hunt/")
        (O / "steps").mkdir(parents=True, exist_ok=True); stop = O / "STOP"
        if stop.exists(): print(f"STOP is set ({stop.read_text().strip() or 'by hand'}). Look at the site first, then delete {stop}"); return False
        before = {(f["id"], f["asset"]) for f in rows(self.T / "findings.jsonl")}; t0 = time.time(); log = O / f"steps/{s}.log"; self.save(s, state="running")
        what = next(x[2] for x in STEPS + EXTRA if x[0] == s); print(f"\n{BOLD}== {s}: {what}{END}", flush=True)
        rc = self.work(s, log, limit, env, watch)
        if rc == "line": print("   our own connection was down during this step: once more"); rc = self.work(s, log, limit and max(5, limit - (time.time() - t0)), env, watch)
        text = log.read_text(errors="replace").splitlines(); odd = [l for l in text if is_odd(l)]; new = [f for f in rows(self.T / "findings.jsonl") if (f["id"], f["asset"]) not in before]
        keep = [l for l in text if re.match(r"== |total|NOTE|params:|nuclei:", l)][-14:]; print("\n".join("   " + l[:220] for l in keep)); mins = f"{(time.time() - t0) / 60:.0f} min"
        for l in odd[:6]: print(f"   {RED}{l.strip()[:220]}{END}")
        for f in sorted(new, key=lambda f: f["sev"])[:12]:
            if f["sev"] != "P5": print(f"   candidate {f['sev']} {f['id']} {f['asset'][:120]}")
        if rc == "time": self.save(s, state="partly", note=f"time limit after {mins}: the rest is NOT tested", odd=len(odd) + 1); print(f"   {RED}time limit: the rest of {s} is NOT tested{END}"); return True
        if rc == "worse": self.save(s, state="stopped", note="the sites got worse during this step", odd=len(odd)); print(f"{RED}stopped: {stop.read_text().strip()}{END}"); return False
        if rc == "line": self.save(s, state="partly", note="our own connection was down twice: NOT clean", odd=len(odd) + 1); return True
        if rc: self.save(s, state="failed", note=f"ended with code {rc}", odd=len(odd)); print(f"{RED}{s} failed (code {rc}): {log}{END}"); return False
        if any(l.startswith("Traceback") for l in text): self.save(s, state="failed", note="a tool broke", odd=len(odd)); print(f"{RED}a tool broke in this step: {log}{END}"); return False
        self.save(s, state="done", note=f"{mins}, {len(new)} new entries", odd=len(odd))
        if s == "live": self.guard("base")
        elif WHO[s] == "touch" and s != "owners" and self.guard("check") == 9:
            stop.write_text(f"sites stopped answering after step {s}, {now()}\n"); self.save(s, state="stopped", note="the sites got worse during this step", odd=len(odd)); print(f"{RED}the sites answer worse than before. Stopped. Results of this step are NOT clean{END}"); return False
        return True

    def go(self, last=None):
        miss = [x for x in TOOLS if not shutil.which(x)]
        if miss: sys.exit(f"missing programs: {' '.join(miss)}. Run setup/install.sh; without them an empty result would look clean")
        for s, w, _ in STEPS:
            if w == "you":
                if s != "policy": break
                if not self.gate(): print("The gate is not ready: only the steps that send nothing to the target run now.")
                continue
            if s != "confirm" and self.d.get(s, {}).get("state") == "done" and not (s == "plan"): continue
            if w == "touch" and self.auto and not self.gate(): print("\nNext would be the first contact with the target. Still missing:"); self.gate(True); return
            if not self.run(s): return
            if s == last: break
        print(); self.overview()


def new(T):
    if T.exists(): sys.exit(f"{T} exists already")
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{1,40}", T.name): sys.exit("name: small letters, digits, - and _ only")
    (T / "private/roles").mkdir(parents=True); (T / "private").chmod(0o700); (T / "TARGET.md").write_text((R / "TARGET_TEMPLATE.md").read_text().replace("# Target: <name>", f"# Target: {T.name}", 1)); shutil.copy(R / "CHECKLIST.md", T / "CHECKLIST.md")
    (T / "scope.txt").write_text("# one rule per line, see bin/in-scope.py. '!' excludes and always wins\n"); w = R / "private-words.txt"
    if T.parent == R / "targets" and T.name not in (w.read_text().lower().split() if w.exists() else []): open(w, "a").write(T.name + "\n")
    print(f"made {T}\nNow: 1 policy.txt (full text)  2 scope.txt  3 TARGET.md (automation, rate limit, excluded classes, traffic and depth, permission table)  4 exclude.txt  5 headers.txt if asked for\nThen: bin/hunt.py {T.name} go")


def main():
    a = sys.argv[1:]
    if not a or a[0].startswith("-"): sys.exit(__doc__)
    T = pathlib.Path(a[0]).resolve() if "/" in a[0] else R / "targets" / a[0]
    if a[1:] == ["new"]: return new(T)
    if not T.is_dir(): sys.exit(f"no target '{T.name}' yet. Make it with: bin/hunt.py {T.name} new")
    H = Hunt(T)
    if len(a) == 1: return H.overview()
    if a[1] == "go" and len(a) <= 3 and (len(a) == 2 or a[2] in WHO): return H.go(a[2] if len(a) > 2 else None)
    if a[1] == "step" and len(a) == 3 and a[2] in WHO and a[2] not in dict((x[0], 1) for x in EXTRA): sys.exit(0 if H.run(a[2]) else 1)
    if a[1] == "done" and len(a) == 4 and WHO.get(a[2]) == "you" and len(a[3].strip()) > 9:
        if a[2] in ("policy", "judge", "record", "finish"): sys.exit(f"'{a[2]}' is ticked off by its files, not by hand: {H.state(a[2])[1]}")
        H.save(a[2], state="done", note=a[3]); return H.overview()
    sys.exit(__doc__)


if __name__ == "__main__": main()
