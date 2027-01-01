#!/usr/bin/env bash
# Save tools, database and checklists to the public GitHub repository. Usage: bin/publish.sh "what changed"   |   bin/publish.sh --check
# Refuses when a target name, an email address or a secret would go along.
set -u; cd "$(dirname "$(realpath "$0")")/.." || exit 1; M=${1:?usage: publish.sh "what changed"}
[ -d .git ] || { echo "not a git folder"; exit 1; }
bin/db.py render > /dev/null && bin/coverage.py | head -1 || { echo "STOP: database is not in order"; exit 1; }
git add -A
python3 - <<'P' || { git reset -q 2> /dev/null; echo "STOP: nothing was saved"; exit 1; }
import pathlib, re, subprocess, sys
R = pathlib.Path("."); names = set()
COMMON = re.compile(r"(^|\.)(amazonaws|azurewebsites|cloudfront|github|google|googleapis|android|example|cloudflare|windows|herokuapp|microsoft)\.\w+$")
for f in R.glob("targets/*/scope*.txt"):  # addresses of every program we worked on
    for l in f.read_text(errors="replace").splitlines():
        h = re.sub(r"^(\w+://)", "", l.strip().lstrip("! ").lower()).split("/")[0].split(":")[0].lstrip("*.")
        if re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", h) and re.search(r"[a-z]", h.rsplit(".", 1)[1]) and not COMMON.search(h): names.add(h)
W = R / "private-words.txt"; words = [w.strip().lower() for w in W.read_text().splitlines() if w.strip() and w[0] != "#"] if W.exists() else []
if R.joinpath("targets").is_dir() and any(R.glob("targets/*/scope.txt")) and not words: sys.exit("private-words.txt is missing: it lists program names that must never be shared")
pat = [(w, re.compile(r"(?<![a-z0-9])" + re.escape(w) + r"(?![a-z0-9])", re.I)) for w in sorted(names | set(words))]; pat.append(("an email address", re.compile(r"[\w.+-]+@(gmail|yeswehack|proton|outlook|hotmail|wearehackerone|bugcrowdninja)\.\w+", re.I)))
bad = 0; files = subprocess.run(["git", "ls-files", "-z"], capture_output=True, text=True).stdout.split("\0")[:-1]
for f in files:
    p = R / f
    if f.split("/")[0] in ("targets", "intel") or f in ("HISTORY.md", "lessons.jsonl", "private-words.txt"): print("must stay here:", f); bad += 1; continue
    if p.is_symlink() or not p.exists(): continue
    if p.stat().st_size > 5_000_000: print("too large:", f); bad += 1; continue
    t = p.read_text(errors="replace")
    for w, rx in pat:
        if (m := rx.search(t)) or rx.search(f): print(f"{f}:{t[:m.start()].count(chr(10)) + 1 if m else 0} contains {w}"); bad += 1
print(f"{len(files)} files checked for {len(pat)} private names: {bad} problems"); sys.exit(bool(bad))
P
command -v gitleaks > /dev/null || { echo "STOP: gitleaks is missing, run setup/install.sh"; git reset -q 2> /dev/null; exit 1; }
gitleaks git --staged --no-banner --redact -l error . > /tmp/gl.$$ 2>&1 || { cat /tmp/gl.$$; rm -f /tmp/gl.$$; git reset -q 2> /dev/null; echo "STOP: possible secret, nothing was saved"; exit 1; }; rm -f /tmp/gl.$$; echo "no secrets found"
[ "$M" = --check ] && { git diff --cached --stat | tail -1; exit 0; }
git diff --cached --quiet && echo "nothing new to save" || git commit -q -m "$M" -m "Co-Authored-By: Claude Opus 5.6 <noreply@anthropic.com>" || exit 1
git remote get-url origin > /dev/null 2>&1 || { echo "saved on this computer only: GitHub is not connected yet"; exit 0; }
export PATH="$HOME/.local/bin:$PATH"  # the GitHub sign-in of the gh program is used; no password is stored here
for i in 1 2 3; do timeout 60 git -c credential.helper= -c credential.helper='!gh auth git-credential' push -q -u origin HEAD && { echo "sent to GitHub: $(git rev-parse --short HEAD)"; exit 0; }; sleep 5; done
echo "NOT sent: saved on this computer, run this again when GitHub can be reached"; exit 1
