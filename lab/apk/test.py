#!/usr/bin/env python3
"""Checks bin/apk.py patterns: small safe and unsafe samples, OWASP demo code (decompiled), and with --full the practice app (about 1 minute)."""
import pathlib, re, subprocess, sys, tempfile
R = pathlib.Path(__file__).resolve().parents[2]; sys.path.insert(0, str(R / "bin"))
import apk
def ids(t): return {i for i, w, rx in apk.CODE if rx.search(t) and not apk.noise(i, w, t)}
ok = bad = 0
def want(name, cond):
    global ok, bad
    ok += bool(cond); bad += not cond
    if not cond: print("WRONG apk", name)
S = [  # id, unsafe, safe
    ("MOB-REDIRECT", 'startActivity((Intent) getIntent().getParcelableExtra("next"));', 'String s = getIntent().getStringExtra("next");'),
    ("MOB-HOSTCHECK", 'if (uri.getHost().endsWith("bank.com")) {', 'if (uri.getHost().equals("bank.com")) {'),
    ("MOB-HOSTCHECK", 'if (url.startsWith("https://bank.com")) {', 'if (name.endsWith(".png")) {'),
    ("MOB-WEBFILE", 's.setAllowFileAccess(true);', 's.setAllowFileAccess(false);'),
    ("MOB-WEBVIEW", 'web.loadUrl(getIntent().getStringExtra("url"));', 'web.loadUrl("https://bank.com/help");'),
    ("MOB-TLS", 'public void checkServerTrusted(X509Certificate[] c, String a) {\n }', 'public void checkServerTrusted(X509Certificate[] c, String a) {\n tm.checkServerTrusted(c, a); }'),
    ("MOB-TLS", 'public void onReceivedSslError(WebView v, SslErrorHandler h, SslError e) {\n log(e);\n h.proceed(); }', 'public void onReceivedSslError(WebView v, SslErrorHandler h, SslError e) {\n h.cancel(); }'),
    ("MOB-PENDING", 'PendingIntent.getActivity(this, 0, new Intent(), 167772160);', 'PendingIntent.getActivity(this, 0, i, 201326592);'),
    ("MOB-PROVIDER", 'db.rawQuery("SELECT * FROM n WHERE id=" + id, null);', 'db.rawQuery("SELECT * FROM n WHERE id=?", a);'),
    ("MOB-RANDOM", 'String verifier = f(new Random());', 'String verifier = f(new SecureRandom());'),
    ("MOB-IMPLICIT", 'i.setAction("a.b"); i.putExtra("t", x); sendBroadcast(i);', 'i.setAction("a.b"); i.setPackage(p); i.putExtra("t", x); sendBroadcast(i);'),
    ("MOB-HARDCODE", 'new SecretKeySpec("0123456789abcdef".getBytes(), "AES")', 'new SecretKeySpec(derived, "AES")'),
    ("MOB-FILEWRITE", 'c.getColumnIndex("_display_name")', 'f.getCanonicalPath(); c.getColumnIndex("_display_name")'),
]
for i, u, s in S: want(f"{i} missed: {u[:50]}", i in ids(u)); want(f"{i} false alarm: {s[:50]}", i not in ids(s))
sec = lambda t: [n for n, rx in apk.SECRET if rx.search(t)]
want("secret missed", sec('String client_secret = "a8f5f167f44f4964";')); want("secret false alarm", not sec("SecretKey secretKey = generateSecret; password = findViewById(R.id.password);"))
want("xml password", sec('<PasswordText xmlns=\\"x\\">supersecure</PasswordText>'))
D = R / "kb/src/mastg/demos/android"
for n, i in {"0007": "RANDOM", "0017": "HARDCODE", "0029": "WEBFILE", "0032": "WEBFILE", "0048": "TLS", "0054": "TLS", "0055": "TLS", "0056": "TLS", "0089": "BIOMETRIC", "0097": "WEBVIEW", "0100": "DESER", "0102": "PROVIDER", "0136": "IMPLICIT", "0147": "PENDING"}.items():
    f = next(D.glob(f"*/MASTG-DEMO-{n}/*_reversed.java"), None)
    if f: want(f"OWASP demo {n} {i}", "MOB-" + i in ids(f.read_text(errors="replace")))
for n in ("0061", "0064", "0103", "0159"):  # demos about other topics: no serious lead expected
    for f in D.glob(f"*/MASTG-DEMO-{n}/*_reversed.java"): x = ids(f.read_text(errors="replace")) - {"MOB-STORAGE"}; want(f"OWASP demo {n} false alarm {x}", not x)
if "--full" in sys.argv:
    with tempfile.TemporaryDirectory() as W:
        subprocess.run([R / "bin/apk.py", R / "lab/apk/allsafe.apk", W], check=True, stdout=subprocess.DEVNULL); t = open(W + "/APK.md").read()
        for x in ("## MOB-REDIRECT", "## MOB-PROVIDER", "allsafe://infosecadventures", "reads note, notification_message, server", "password in request text", "createPackage" if 0 else "## MOB-DYNCODE", "## MOB-IMPLICIT", "files-path='.'", "fixed encryption key"): want("practice app " + x, x in t)
print(f"apk: {ok} ok, {bad} wrong"); sys.exit(bool(bad))
