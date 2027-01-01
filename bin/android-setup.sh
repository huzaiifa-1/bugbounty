#!/usr/bin/env bash
# Install or update the Android testing tools in the home folder, no root. Every GitHub file is checked against its published sha256. Usage: bin/android-setup.sh
set -u
D=~/.local/share/bugbounty-tools/android; B=~/.local/bin; mkdir -p "$D"/{jars,frida,deb,dl} "$B"
get(){ # repo tag asset-regex outfile
  python3 -I - "$@" <<'P'
import sys,re,json,hashlib,urllib.request,pathlib
repo,tag,rx,out=sys.argv[1:5]; o=pathlib.Path(out)
rq=lambda u:urllib.request.urlopen(urllib.request.Request(u,headers={"User-Agent":"curl"}),timeout=90).read()
j=json.loads(rq(f"https://api.github.com/repos/{repo}/releases/"+("latest" if tag=="latest" else f"tags/{tag}")))
a=next((a for a in j["assets"] if re.fullmatch(rx,a["name"])),None)
if not a: sys.exit(f"MISSING {repo} {rx}")
want=(a.get("digest") or "").removeprefix("sha256:")
if not want: sys.exit(f"NO CHECKSUM {a['name']}: not installed")
if o.exists() and hashlib.sha256(o.read_bytes()).hexdigest()==want: print("ok (already)",a["name"]); sys.exit()
d=rq(a["browser_download_url"])
if hashlib.sha256(d).hexdigest()!=want: sys.exit(f"BAD CHECKSUM {a['name']}: not installed")
o.write_bytes(d); print("ok",a["name"],j["tag_name"])
P
}
FV=$(frida --version)
get REAndroid/APKEditor latest 'APKEditor-[\d.]+\.jar' $D/jars/APKEditor.jar &
get google/bundletool latest 'bundletool-all-.*\.jar' $D/jars/bundletool.jar &
get baksmali/smali latest 'baksmali-[\d.]+-fat\.jar' $D/jars/baksmali.jar &
get baksmali/smali latest 'smali-[\d.]+-fat\.jar' $D/jars/smali.jar &
get Genymobile/scrcpy latest 'scrcpy-linux-x86_64-.*\.tar\.gz' $D/dl/scrcpy.tgz &
wait
for a in arm64 arm x86_64; do get frida/frida "$FV" "frida-server-$FV-android-$a\.xz" $D/frida/server-$a.xz & done
get frida/frida "$FV" "frida-gadget-$FV-android-arm64\.so\.xz" $D/frida/gadget-arm64.so.xz & wait
for f in $D/frida/*.xz; do xz -dkf "$f"; done
rm -rf $D/scrcpy; mkdir -p $D/scrcpy && tar xzf $D/dl/scrcpy.tgz -C $D/scrcpy --strip-components=1
( cd $D/deb && apt-get download -qq apksigner libapksig-java zipalign aapt dex2jar fastboot android-libandroidfw android-libaapt android-libbase android-liblog android-libutils android-libcutils android-libziparchive libzopfli1 android-libnativehelper android-libbacktrace android-libsparse 2>&1 | grep -v '^W:' ; for f in *.deb; do dpkg-deb -x "$f" ../root; done )
for j in APKEditor bundletool baksmali smali; do printf '#!/bin/sh\nexec java -Xmx2g -jar %s/jars/%s.jar "$@"\n' "$D" $j > $B/$(echo $j | tr A-Z a-z); chmod +x $B/$(echo $j | tr A-Z a-z); done
printf '#!/bin/sh\nexport SCRCPY_SERVER_PATH=%s/scrcpy/scrcpy-server\nexec %s/scrcpy/scrcpy "$@"\n' $D $D > $B/scrcpy; chmod +x $B/scrcpy
printf '#!/bin/sh\nexec java -jar %s "$@"\n' "$(find $D/root -name 'apksigner*.jar' -type f | head -1)" > $B/apksigner; chmod +x $B/apksigner
L=$D/root/usr/lib/x86_64-linux-gnu/android:$D/root/usr/lib/x86_64-linux-gnu:$D/root/usr/lib
for t in zipalign aapt aapt2 fastboot; do x=$(find $D/root/usr/lib/android-sdk $D/root/usr/bin -name $t -type f 2>/dev/null | head -1); [ -n "$x" ] && { printf '#!/bin/sh\nexport LD_LIBRARY_PATH=%s\nexec %s "$@"\n' "$L" "$x" > $B/$t; chmod +x $B/$t; } || echo "not found: $t"; done
printf '#!/bin/sh\nexec java -cp "%s/root/usr/share/dex2jar/lib/*" com.googlecode.dex2jar.tools.Dex2jarCmd "$@"\n' $D > $B/dex2jar; chmod +x $B/dex2jar
echo "installed in $D"
