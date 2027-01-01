#!/usr/bin/env bash
# Prepare a fresh Kali (virtual machine or WSL) for this workspace. Safe to run again. Usage: bash setup/install.sh [--android] [--no-apt]
# Release files are checked against GitHub's published sha256. Nothing is sent to any target.
set -u; cd "$(dirname "$(realpath "$0")")/.." || exit 1
R=$PWD; B=$HOME/.local/bin; D=$HOME/.local/share/bugbounty-tools; mkdir -p "$B" "$D" bin/ext intel targets; export PATH="$B:$PATH"; BAD=0
say() { printf '\n== %s\n' "$*"; }
case "$(uname -m)" in x86_64) A=amd64; X='x86_64|x64|amd64';; aarch64) A=arm64; X='aarch64|arm64';; *) echo "unknown processor"; exit 1;; esac
if [[ " $* " != *" --no-apt "* ]]; then say "system packages (asks for your password)"
  sudo apt-get update -q && sudo apt-get install -yq git curl jq unzip zstd python3 python3-venv python3-dnspython python3-flask python3-jinja2 python3-cryptography python3-requests python3-h2 python3-yaml pipx bind9-dnsutils whois libnotify-bin libimage-exiftool-perl default-jre-headless nodejs npm adb gnupg chromium ffuf wpscan sqlmap golang-go || BAD=1; fi
rel() { # repo, file pattern, program name inside, installed name, optional folder
  python3 -I - "$1" "$2" "$3" "${5:-$B}/$4" <<'P' || BAD=1
import hashlib, io, json, os, re, sys, tarfile, urllib.request, zipfile
repo, rx, inside, out = sys.argv[1:]; rq = lambda u: urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "curl"}), timeout=120).read()
try:
    j = json.loads(rq(f"https://api.github.com/repos/{repo}/releases/latest")); a = next((a for a in j["assets"] if re.fullmatch(rx, a["name"], re.I)), None)
    if not a: sys.exit(f"MISSING {repo}: no file like {rx}")
    want = (a.get("digest") or "").removeprefix("sha256:")
    if not want: sys.exit(f"NO CHECKSUM {a['name']}: not installed")
    d = rq(a["browser_download_url"])
    if hashlib.sha256(d).hexdigest() != want: sys.exit(f"BAD CHECKSUM {a['name']}: not installed")
    if a["name"].endswith(".zip"): z = zipfile.ZipFile(io.BytesIO(d)); d = z.read(next(n for n in z.namelist() if n.split("/")[-1] == inside))
    elif a["name"].endswith((".tar.gz", ".tgz")): t = tarfile.open(fileobj=io.BytesIO(d)); d = t.extractfile(next(m for m in t if m.isfile() and m.name.split("/")[-1] == inside)).read()
    tmp = out + ".new"; open(tmp, "wb").write(d); os.chmod(tmp, 0o755); os.replace(tmp, out); print("ok", os.path.basename(out), j["tag_name"])
except Exception as e: sys.exit(f"FAILED {repo}: {e}")
P
}
say "testing tools"; P=projectdiscovery
for t in httpx subfinder nuclei katana dnsx; do rel $P/$t "${t}_[\d.]+_linux_$A\.zip" $t $t & done
rel $P/interactsh "interactsh-client_[\d.]+_linux_$A\.zip" interactsh-client interactsh-client "$R/bin/ext" &
rel trufflesecurity/trufflehog "trufflehog_[\d.]+_linux_$A\.tar\.gz" trufflehog trufflehog &
rel gitleaks/gitleaks "gitleaks_[\d.]+_linux_($X)\.tar\.gz" gitleaks gitleaks & rel cli/cli "gh_[\d.]+_linux_$A\.tar\.gz" gh gh &
wait
say "tools from source folders"
src() { [ -d "$D/$2/.git" ] && git -C "$D/$2" pull -q --ff-only || git clone -q --depth 1 "https://github.com/$1" "$D/$2" || { echo "FAILED $2"; return 1; }; echo "ok $2"; }
src vladko312/SSTImap SSTImap & src dolevf/graphw00f graphw00f & src ticarpi/jwt_tool jwt_tool & src testssl/testssl.sh testssl.sh & wait
N=40e7b6c; [ -d "$D/nomore403/.git" ] || git clone -q https://github.com/devploit/nomore403 "$D/nomore403"; git -C "$D/nomore403" checkout -q $N || BAD=1  # fixed version: bin/403.sh was checked against it, newer ones have other defaults
ven() { [ -x "$D/$1/bin/python" ] || python3 -m venv "$D/$1"; "$D/$1/bin/pip" install -q -r "$2" && echo "ok python parts for $1"; }
[ -x "$D/browser-venv/bin/python" ] || python3 -m venv "$D/browser-venv"; "$D/browser-venv/bin/pip" install -q playwright && echo "ok browser parts for bin/dom.py" || BAD=1
ven SSTImap-venv "$D/SSTImap/requirements.txt" & ven venv "$D/jwt_tool/requirements.txt" & wait
"$D/venv/bin/pip" install -q -r "$D/graphw00f/requirements.txt" 2>/dev/null || "$D/venv/bin/pip" install -q requests
run() { printf '#!/bin/sh\nexec %s "$@"\n' "$2" > "$B/$1"; chmod +x "$B/$1"; }
run sstimap "$D/SSTImap-venv/bin/python $D/SSTImap/sstimap.py"; run graphw00f "$D/venv/bin/python $D/graphw00f/main.py"; run jwt_tool "$D/venv/bin/python $D/jwt_tool/jwt_tool.py"; ln -sf "$D/testssl.sh/testssl.sh" "$B/testssl.sh"
for m in tomnomnom/waybackurls@latest tomnomnom/unfurl@latest lc/gau/v2/cmd/gau@latest devploit/nomore403@$N; do GOBIN=$B GOFLAGS=-modcacherw go install "github.com/$m" 2> /tmp/go.$$ && echo "ok $m" || { echo "FAILED $m: $(tail -1 /tmp/go.$$) (needs go: sudo apt install golang-go)"; BAD=1; }; done; rm -f /tmp/go.$$
for p in arjun clairvoyance; do pipx install "$p" > /dev/null 2>&1 && echo "ok $p" || echo "FAILED $p (optional)"; done
say "scan templates and exploited-flaw list"; timeout 600 nuclei -update-templates -silent > /dev/null 2>&1 & bin/cvematch.py update | head -2 || BAD=1
say "knowledge (about 1 GB of public test guides)"; mkdir -p kb/src; rm -f kb/failed
kb() { d=kb/src/${1#*/}; [ -d "$d/.git" ] && { echo "ok (already) $d"; return; }; for i in 1 2 3; do rm -rf "$d"; timeout 400 git -c core.symlinks=false -c http.lowSpeedLimit=1000 -c http.lowSpeedTime=20 clone -q --depth 1 "https://github.com/$1" "$d" && { echo "ok $d"; return; }; done; echo "FAILED $1"; echo x >> kb/failed; }
while read -r r; do kb "$r" & while [ "$(jobs -rp | wc -l)" -ge 6 ]; do sleep .3; done; done < setup/knowledge.txt; wait; [ -f kb/failed ] && { rm -f kb/failed; BAD=1; }
if [[ " $* " == *" --android "* ]]; then say "Android tools"; bash setup/android.sh || BAD=1; fi
say "Claude's memory notes"
for s in "$HOME" "$R"; do m="$HOME/.claude/projects/$(tr '/.' '--' <<< "$s")/memory"; mkdir -p "$m"; cp -n setup/claude-memory/*.md "$m/"; done; echo "ok"
grep -qs 'local/bin' ~/.zshrc ~/.bashrc || echo 'export PATH="$HOME/.local/bin:$PATH"' | tee -a ~/.bashrc >> ~/.zshrc
say "check"; for t in httpx subfinder nuclei katana dnsx gau waybackurls unfurl trufflehog gitleaks nomore403 sstimap jq dig gh bin/ext/interactsh-client; do command -v "$t" > /dev/null || { echo "MISSING $t"; BAD=1; }; done
command -v claude > /dev/null || echo "Claude Code is not installed yet: see README.md"
[ $BAD = 0 ] && echo "All tools ready. Now run lab/test.sh" || { echo "Not complete: see FAILED or MISSING above, then run this again"; exit 1; }
