#!/usr/bin/env python3
"""Static first look at an Android app. Offline: nothing is sent to anyone.
  apk.py APP.apk|.xapk|.apks|.apkm OUTDIR [--scope scope.txt]
Writes OUTDIR/APK.md (leads by check ID), hosts.txt, adb.txt (commands for your own phone), java/ (jadx source), res/ (apktool).
Every line is a LEAD, not a finding: read the code, then prove it on your own phone and account."""
import collections, json, os, pathlib, re, shutil, subprocess, sys, zipfile
import xml.etree.ElementTree as ET

A = "{http://schemas.android.com/apk/res/android}"
SDK = re.compile(r"/(androidx|android/support|kotlin|kotlinx|com/google/(android|firebase|common|gson|protobuf|crypto)|com/facebook|okhttp3|okio|retrofit2|io/reactivex|org/(apache|bouncycastle|json|slf4j|jetbrains|intellij)|com/bumptech|com/squareup|com/airbnb|dagger|javax|butterknife|io/flutter)/")
# check id, what it means, regex on one Java file
CODE = [
    ("MOB-REDIRECT", "takes an Intent from outside", r"get(?:Parcelable|Serializable)(?:Extra)?\([^;]{0,80}(?:Intent)\b|\(Intent\)\s*[\w.()]*getParcelable\w*\(|Intent\.parseUri\("),
    ("MOB-REDIRECT", "switches off Android 16 launch protection", r"removeLaunchSecurityProtection\("),
    ("MOB-WEBVIEW", "JavaScript bridge", r"addJavascriptInterface\(|addWebMessageListener\("),
    ("MOB-WEBFILE", "web view may read files", r"setAllow(?:UniversalAccessFromFileURLs|FileAccessFromFileURLs|FileAccess)\((?:true|z|1)\)"),
    ("MOB-WEBVIEW", "web view address comes from outside", r"loadUrl\([^;]{0,60}(?:getIntent\(\)|getStringExtra|getQueryParameter|getData\(\)|getDataString)"),
    ("MOB-HOSTCHECK", "weak host check", r"(?:getHost\(\)|[hH]ost\w*|[uU]rl\w*|toString\(\))\)?\.(?:endsWith|contains|startsWith|indexOf)\(\"[^\"]*(?:\.\w{2,}|https?:)[^\"]*\""),
    ("MOB-TLS", "accepts any certificate or host name", r"void checkServerTrusted\([^)]*\)[^{]{0,60}\{\s*\}|onReceivedSslError\([^)]*\)\s*\{(?:(?!\n\s*(?:public|private) ).){0,1500}?\.proceed\(\)|ALLOW_ALL_HOSTNAME_VERIFIER|boolean verify\(String[^)]*SSLSession[^)]*\)\s*\{\s*return true"),
    ("MOB-TLS", "raw TLS socket: is the host name checked?", r"\(SSLSocket\)|SSLSocketFactory[^;]*\.createSocket\("),
    ("MOB-PENDING", "changeable PendingIntent (needs an empty or implicit base intent)", r"PendingIntent\.get(?:Activity|Service|Broadcast)\([^;]{0,200}(?:33554432|167772160|FLAG_MUTABLE)"),
    ("MOB-PROVIDER", "raw SQL built from text", r"(?:rawQuery|execSQL)\(\s*(?:\"[^\"]*\"\s*\+|[^\"\n;]{0,60}\+\s*\")|\.appendWhere\((?!\"[^\"]*\"\))"),
    ("MOB-DESER", "rebuilds an object from bytes", r"\.readObject\(\)"),
    ("MOB-FILEWRITE", "file name comes from another app", r"_display_name|OpenableColumns\.DISPLAY_NAME"),
    ("MOB-FILEWRITE", "unzips files", r"new ZipInputStream\(|\.getNextEntry\("),
    ("MOB-DYNCODE", "loads code at run time", r"new (?:Dex|Path|InMemoryDex)ClassLoader\(|System\.load\((?!Library)|createPackageContext\([^;]{0,60},\s*(?:3|1|Context\.CONTEXT_INCLUDE_CODE)"),
    ("MOB-HARDCODE", "fixed encryption key", r"new SecretKeySpec\(\s*(?:\"[^\"]+\"|[A-Z][A-Z0-9_]*\b)|byte\[\] \w+ = \{-?\d+(?:, -?\d+){15,31}\};(?=.*new SecretKeySpec)"),
    ("MOB-RANDOM", "weak random near a secret", r"new Random\(\)"),
    ("MOB-BIOMETRIC", "biometric prompt with no key bound to it", r"BiometricPrompt|FingerprintManager"),
    ("MOB-STORAGE", "shared storage or log", r"getExternalStorage(?:Directory|PublicDirectory)\(|Log\.[dvi]\([^;]{0,120}(?:token|passw|secret|cookie|auth)"),
    ("MOB-RECEIVER", "receiver registered in code", r"\.registerReceiver\("),
    ("MOB-IMPLICIT", "sends private-looking data to any app that listens", r"putExtra\([^;]*;.{0,900}(?:sendBroadcast|sendOrderedBroadcast)\(|\.setAction\((?!\"android\.).{0,300}putExtra\(\"[^\"]*(?i:token|session|passw|secret|auth|user|mail|phone).{0,600}start(?:Activity|Service)\w*\("),
    ("MOB-RESULT", "answers whoever called it", r"setResult\([^;]{0,40},\s*\w+\)"),
]
CODE = [(i, w, re.compile(r, re.S)) for i, w, r in CODE]
SECRET = [("Google key (public by design; test Gemini and billing APIs only)", r"AIza[0-9A-Za-z_\-]{35}"), ("AWS access key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), ("private key", r"-----BEGIN (?:RSA |EC )?PRIVATE KEY"), ("Stripe secret", r"\b[sr]k_live_\w{20,}"),
          ("Slack token", r"\bxox[bpars]-[\w-]{20,}"), ("GitHub token", r"\bgh[pousr]_\w{30,}"), ("Firebase database", r"https://[\w-]+(?:\.firebaseio\.com|\.[\w-]+\.firebasedatabase\.app)"), ("S3 bucket", r"[\w.-]+\.s3[.\w-]*\.amazonaws\.com"),
          ("JWT", r"\beyJ[\w-]{15,}\.eyJ[\w-]{15,}\.[\w-]{10,}"), ("named secret", r"(?i)(?:api_?secret|client_?secret|secret_?key|private_?token|passw(?:or)?d)\w*(?:\\?[\"']?\s*[:=,]\s*\\?[\"'][\w\-/+.!@#$%]{8,}\\?[\"']|[\"']>[\w\-/+.!@#$%]{12,}<|=[\w\-/+]{12,}\s*\n)"),
          ("password in request text", r"(?i)<(?:\w+:)?passw(?:or)?d\w*\b[^>]*>[^<\s]{4,}</"), ("token in code", r"(?i)\"(?:auth_?token|access_?token|api_?key|x-api-key|authorization)\",\s*\"[\w\-/+=. ]{12,}\""), ("Firebase storage", r"\b[\w-]+\.(?:appspot\.com|firebasestorage\.app)")]
SECRET = [(n, re.compile(r)) for n, r in SECRET]
SINK = {"opens a web page": r"loadUrl\(", "starts another component": r"startActivity\w*\(|startService\(|sendBroadcast\(", "returns data": r"setResult\(", "network request": r"\.newCall\(|openConnection\(", "files": r"FileOutputStream\(|openFileOutput\(|openInputStream\(", "recording": r"MediaRecorder|AudioRecord", "database": r"rawQuery|execSQL|getWritableDatabase", "settings": r"\.edit\(\)", "JavaScript bridge": r"addJavascriptInterface"}
HOST = re.compile(r"(?:https?|wss?)://([a-zA-Z0-9][\w.-]*\.[a-zA-Z]{2,})")
FRAME = {"Flutter (use reflutter/blutter, proxy needs a patch)": r"lib/[^/]+/libflutter\.so", "React Native (read assets/index.android.bundle; hbc-decompiler if Hermes)": r"assets/index\.android\.bundle", "Unity": r"libunity\.so", "Cordova/Capacitor (read assets/www or assets/public)": r"assets/(www|public)/", "Xamarin/.NET": r"libmonodroid|assemblies\.blob"}


def noise(i, w, t):
    """True when the same file shows the safe form."""
    if i == "MOB-BIOMETRIC": return "CryptoObject" in t
    if i == "MOB-RANDOM": return not re.search(r"(?i)verifier|nonce|token|otp|\bstate\b|password|salt|session", t)
    if i == "MOB-IMPLICIT": return bool(re.search(r"LocalBroadcastManager|\.setPackage\(|new Intent\([^,)]+,\s*\w+\.class|\.setClass\w*\(", t))
    if i == "MOB-FILEWRITE": return "getCanonicalPath" in t
    if w.startswith("raw TLS"): return bool(re.search(r"HostnameVerifier\(\)|HostnameVerifier\.verify|setEndpointIdentificationAlgorithm", t))
    return False


def run(cmd, log, t=900):
    with open(log, "ab") as f:
        try: return subprocess.run(cmd, stdout=f, stderr=f, stdin=subprocess.DEVNULL, timeout=t).returncode
        except subprocess.TimeoutExpired: return -1


def base_apk(src, out):
    if src.suffix.lower() == ".apk": return src
    with zipfile.ZipFile(src) as z:  # split bundle: the base apk holds the manifest and code
        names = [i for i in z.infolist() if i.filename.endswith(".apk")]
        if not names: sys.exit("no .apk inside " + src.name)
        pick = next((i for i in names if pathlib.PurePath(i.filename).name in ("base.apk", "base-master.apk")), None) or max((i for i in names if "config." not in i.filename), key=lambda i: i.file_size, default=names[0])
        with z.open(pick) as a, open(out / "base.apk", "wb") as b: shutil.copyfileobj(a, b)
    return out / "base.apk"


def manifest(root, res, lead, adb):
    pkg = root.get("package"); app = root.find("application")
    if app is None: sys.exit("no <application> in the manifest")
    y = {}
    try: y = dict(re.findall(r"(minSdkVersion|targetSdkVersion|versionName|versionCode):\s*'?([\w.\-]+)", (res / "apktool.yml").read_text()))
    except OSError: pass
    tgt = int(y.get("targetSdkVersion", 0) or 0) if y.get("targetSdkVersion", "0").isdigit() else 0
    custom = {p.get(A + "name"): p.get(A + "protectionLevel", "normal") for p in root.findall("permission")}
    if app.get(A + "debuggable") == "true": lead("MOB-DEBUG", "manifest", "debuggable build: ask whether this is the store build")
    if app.get(A + "allowBackup", "true") == "true": lead("MOB-P5", "manifest", "backup allowed (low value alone)")
    if app.get(A + "usesCleartextTraffic") == "true": lead("MOB-TLS", "manifest", "clear text traffic allowed: find a real http:// request that carries private data")
    full = lambda n: pkg + n if n.startswith(".") else (n if "." in n else f"{pkg}.{n}")
    for kind in ("activity", "activity-alias", "service", "receiver", "provider"):
        for c in app.findall(kind):
            name = full(c.get(A + "name", "")); fl = c.findall("intent-filter"); e = c.get(A + "exported")
            out = e == "true" or (e is None and (bool(fl) or (kind == "provider" and tgt and tgt < 17)))
            perm = c.get(A + "permission"); weak = perm and custom.get(perm, "").split("|")[0] in ("normal", "0x0", "dangerous", "0x1")
            tag = f"{kind} {name}"
            if kind == "provider":
                auth = c.get(A + "authorities", "?")
                if out and not (perm or c.get(A + "readPermission")) :
                    lead("MOB-PROVIDER", tag, f"open provider content://{auth}/"); adb.append(f"adb shell content query --uri 'content://{auth.split(';')[0]}/'")
                if c.get(A + "grantUriPermissions") == "true":
                    for m in c.findall("meta-data"):
                        r = m.get(A + "resource", "")
                        if r.startswith("@xml/"):
                            try: paths = [(p.tag, p.get("path", "")) for p in ET.parse(res / f"res/xml/{r[5:]}.xml").getroot()]
                            except (OSError, ET.ParseError): continue
                            wide = [f"{t}={p!r}" for t, p in paths if t == "root-path" or p in ("", ".", "/", "./")]
                            if wide: lead("MOB-FILEPROVIDER", tag, "shares whole folders: " + ", ".join(wide))
                continue
            main = any(a.get(A + "name") == "android.intent.action.MAIN" for f in fl for a in f.findall("action"))
            if out and (not perm or weak) and not main:
                lead("MOB-EXPORTED", tag, "other apps can call it" + (f"; its permission {perm} is weak ({custom[perm]})" if weak else ""))
                q = {"service": "start-service", "receiver": "broadcast"}.get(kind, "start"); adb.append(f"adb shell am {q} -n '{pkg}/{name}'")
            for f in fl:
                cats = {x.get(A + "name") for x in f.findall("category")}
                if "android.intent.category.BROWSABLE" not in cats: continue
                D = f.findall("data"); S = {d.get(A + "scheme") for d in D} - {None}; H = {d.get(A + "host") for d in D} - {None}
                P = {d.get(A + k) for d in D for k in ("path", "pathPrefix", "pathPattern", "pathSuffix", "pathAdvancedPattern")} - {None}
                web = S & {"http", "https"}; own = S - web
                for s in sorted(own): lead("MOB-DEEPLINK", tag, f"link {s}://{','.join(sorted(H)) or '*'} {' '.join(sorted(P))[:120]}"); adb.append(f"adb shell am start -a android.intent.action.VIEW -c android.intent.category.BROWSABLE -d '{s}://{sorted(H)[0] if H else 'test'}{sorted(P)[0] if P else ''}'")
                if web:
                    lead("MOB-DEEPLINK", tag, f"web link {','.join(sorted(H)) or 'ANY HOST'} {' '.join(sorted(P))[:120]}")
                    if f.get(A + "autoVerify") != "true": lead("MOB-APPLINK", tag, "web link without autoVerify: matters only if a login code or token travels in it")
    return pkg, y, tgt


def main():
    a = sys.argv[1:]; scope = None
    if "--scope" in a: i = a.index("--scope"); scope = a[i + 1]; del a[i:i + 2]
    if len(a) != 2: sys.exit(__doc__)
    src, out = pathlib.Path(a[0]).resolve(), pathlib.Path(a[1]).resolve(); out.mkdir(parents=True, exist_ok=True)
    if not zipfile.is_zipfile(src): sys.exit(f"{src.name} is not an app file")
    apk = base_apk(src, out); log = out / "tools.log"; res, java = out / "res", out / "java"
    env = os.environ; env.setdefault("JAVA_OPTS", "-Xmx3g")
    leads = collections.defaultdict(list); adb = []; seen = set()
    def lead(i, where, what):
        if (i, where, what) not in seen: seen.add((i, where, what)); leads[i].append((where, what))
    # one heavy Java tool at a time: two together exhaust this VM
    if not (res / "AndroidManifest.xml").exists():
        shutil.rmtree(res, ignore_errors=True); run(["apktool", "d", "-q", "-s", "-f", "-o", str(res), str(apk)], log)
    if not (res / "AndroidManifest.xml").exists(): sys.exit(f"apktool could not read the app, see {log}")
    if not (out / "java.done").exists():
        shutil.rmtree(java, ignore_errors=True); rc = run(["jadx", "-q", "-j", "2", "--no-res", "-d", str(java), str(apk)], log, 1800)
        if rc != -1 and java.exists(): (out / "java.done").write_text(str(rc))
    pkg, y, tgt = manifest(ET.parse(res / "AndroidManifest.xml").getroot(), res, lead, adb)
    cfg = res / "res/xml/network_security_config.xml"
    if cfg.exists():
        t = cfg.read_text(errors="replace")
        for m in re.finditer(r'<(base-config|domain-config)[^>]*cleartextTrafficPermitted="true"[^>]*>(.*?)</\1>', t, re.S): lead("MOB-TLS", "network_security_config", "clear text allowed for " + (", ".join(re.findall(r"<domain[^>]*>([^<]+)", m[2])) or "all hosts"))
        rel = re.sub(r"<debug-overrides>.*?</debug-overrides>", "", t, flags=re.S)
        if 'src="user"' in rel: lead("MOB-P5", "network_security_config", "trusts user certificates: makes your proxy work, not a bug alone")
    hosts = collections.Counter(); files = 0
    def scan_text(t, rel):
        for h in HOST.findall(t): hosts[h.lower().rstrip(".")] += 1
        for n, rx in SECRET:
            for m in {m[0]: m for m in rx.finditer(t)}.values(): lead("MOB-HARDCODE", rel, f"{n}: {m[0][:14]}... at character {m.start()}")
    for f in java.rglob("*.java"):
        try: t = f.read_text(errors="replace")
        except OSError: continue
        files += 1; rel = str(f.relative_to(java)); lib = SDK.search("/" + rel.removeprefix("sources/"))
        if lib: continue
        scan_text(t, rel)
        for i, w, rx in CODE:
            m = rx.search(t)
            if not m or noise(i, w, t): continue
            lead(i, f"{rel}:{t.count(chr(10), 0, m.start()) + 1}", w)
    for i, tag in [("MOB-EXPORTED", w) for w, _ in leads.get("MOB-EXPORTED", [])]:  # what each reachable component reads and does
        f = java / "sources" / (tag.split()[1].split("$")[0].replace(".", "/") + ".java")
        if not f.exists(): continue
        t = f.read_text(errors="replace"); keys = sorted(set(re.findall(r"get\w*Extra\(\"([^\"]+)\"|(?:extras|bundle)\.get\w*\(\"([^\"]+)\"", t)), key=str); keys = [a or b for a, b in keys]
        does = [w for w, r in SINK.items() if re.search(r, t)]
        if keys or does: lead(i, tag, "reads " + (", ".join(keys)[:200] or "no named extra") + "; does: " + (", ".join(does) or "nothing obvious in this file"))
    with zipfile.ZipFile(apk) as z:
        names = z.namelist(); fr = [k for k, r in FRAME.items() if any(re.search(r, n) for n in names)]
        for i in z.infolist():
            if i.filename.startswith(("assets/", "res/raw/")) and i.file_size < 40_000_000 and re.search(r"\.(js|json|bundle|html|xml|txt|properties|env|cfg|yaml|yml|pem|key)$", i.filename): scan_text(z.read(i).decode("utf-8", "replace"), i.filename)
    st = res / "res/values/strings.xml"
    if st.exists(): scan_text(st.read_text(errors="replace"), "res/values/strings.xml")
    H = sorted(hosts); (out / "hosts.txt").write_text("".join(h + "\n" for h in H)); inside = None
    if scope:
        r = subprocess.run([str(pathlib.Path(__file__).parent / "in-scope.py"), scope], input="".join(h + "\n" for h in H), capture_output=True, text=True); inside = r.stdout.split()
        (out / "hosts-in-scope.txt").write_text(r.stdout)
        if r.returncode: print("scope check failed: " + r.stderr[-300:])
    (out / "adb.txt").write_text("# your own phone and account only; read the code first, some of these change things\n" + "\n".join(dict.fromkeys(adb)) + "\n")
    db = {(d := json.loads(l))["id"]: d for l in (pathlib.Path(__file__).resolve().parent.parent / "vulndb.jsonl").read_text().splitlines() if l.strip()}
    pr = lambda i: (db.get(i, {}).get("verdict") in (None, "SKIP"), db.get(i, {}).get("sev", "P9"), i)
    md = [f"# {pkg} {y.get('versionName', '')}", "", f"Target SDK {tgt or 'unknown'}, minimum {y.get('minSdkVersion', '?')} · framework: {', '.join(fr) or 'native Java/Kotlin'} · {files} Java files · {len(H)} hosts" + (f", {len(inside)} in scope" if inside is not None else ""), "", "Leads only. Known library folders are skipped, so check library components from the manifest by hand."]
    if fr and not fr[0].startswith("Unity"): md.append("Most logic is NOT in the Java code for this framework: an empty list below proves nothing.")
    if not files: md.append("**No Java source was produced: code checks did not run. See tools.log.**")
    for i in sorted(leads, key=pr):
        md += ["", f"## {i}: {db.get(i, {}).get('name', '')} ({db.get(i, {}).get('sev', '?')})"] + ([f"Valid only if: {db[i]['valid_if']}"] if i in db else []) + [f"- {w} · {x}" for w, x in leads[i][:40]] + ([f"- and {len(leads[i]) - 40} more"] if len(leads[i]) > 40 else [])
    (out / "APK.md").write_text("\n".join(md) + "\n")
    print(md[0][2:]); print(md[2]); [print(f"{len(leads[i]):4} {i}  {db.get(i, {}).get('name', '')}") for i in sorted(leads, key=pr)]; print(f"read {out / 'APK.md'}")


if __name__ == "__main__": main()
