#!/usr/bin/env bash
# Android app tools for bin/apk.py. Called by setup/install.sh --android.
set -u; D=$HOME/.local/share/bugbounty-tools; B=$HOME/.local/bin; mkdir -p "$D/android" "$B"; BAD=0
python3 -I - "$D" <<'P' || BAD=1
import hashlib, io, json, pathlib, re, shutil, sys, urllib.request, zipfile
D = pathlib.Path(sys.argv[1]); rq = lambda u: urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "curl"}), timeout=180).read()
for repo, rx in (("skylot/jadx", r"jadx-[\d.]+\.zip"), ("iBotPeaches/Apktool", r"apktool_[\d.]+\.jar")):
    a = next(a for a in json.loads(rq(f"https://api.github.com/repos/{repo}/releases/latest"))["assets"] if re.fullmatch(rx, a["name"])); d = rq(a["browser_download_url"])
    if "sha256:" + hashlib.sha256(d).hexdigest() != a.get("digest"): sys.exit("BAD CHECKSUM " + a["name"])
    if a["name"].endswith(".jar"): (D / "apktool.jar").write_bytes(d)
    else:
        shutil.rmtree(D / "jadx", ignore_errors=True); zipfile.ZipFile(io.BytesIO(d)).extractall(D / "jadx"); [f.chmod(0o755) for f in (D / "jadx/bin").iterdir()]
    print("ok", a["name"])
P
printf '#!/bin/sh\nexec java -jar %s/apktool.jar "$@"\n' "$D" > "$B/apktool"; chmod +x "$B/apktool"; ln -sf "$D/jadx/bin/jadx" "$B/jadx"
for p in androguard apkid apkleaks drozer frida-tools hermes-dec objection reflutter; do pipx install "$p" > /dev/null 2>&1 && echo "ok $p" || echo "FAILED $p (optional)"; done
npm install --silent --prefix "$D/android/npm" apk-mitm > /dev/null 2>&1 && ln -sf "$D/android/npm/node_modules/.bin/apk-mitm" "$B/apk-mitm"
"$(dirname "$(realpath "$0")")/../bin/android-setup.sh" || BAD=1; exit $BAD
