#!/usr/bin/env python3
"""Other spellings of one address, to test a server's filter for forbidden addresses. Offline: prints only.
Usage: addr.py 127.0.0.1 [--host allowed.example] [--path /x]     or with the address of our OWN listener first, to see which spellings the server accepts at all.
An internal address only where the permission table says yes, one harmless page. Different answer for two spellings = the filter and the fetcher read addresses differently."""
import ipaddress, sys

a = sys.argv[1:]; opt = lambda k: a[a.index(k) + 1] if k in a else ""
if not a or a[0].startswith("-"): sys.exit(__doc__)
ip = ipaddress.IPv4Address(a[0]); n = int(ip); b = ip.packed; path = opt("--path") or "/"; x = f"{b[0]:02x}{b[1]:02x}:{b[2]:02x}{b[3]:02x}"
L = [("plain", str(ip)), ("decimal", str(n)), ("hex", hex(n)), ("octal", "0" + oct(n)[2:]), ("octal parts", ".".join("0" + oct(i)[2:] for i in b)), ("hex parts", ".".join(hex(i) for i in b)), ("leading zeros", ".".join(f"{i:03}" for i in b)),
     ("three parts", f"{b[0]}.{b[1]}.{b[2] * 256 + b[3]}"), ("two parts", f"{b[0]}.{n & 0xffffff}"), ("trailing dot", f"{ip}."), ("wide digits", str(ip).translate({48 + i: 0xFF10 + i for i in range(10)})), ("wide dots", str(ip).replace(".", "\u3002")),
     ("IPv6 mapped", f"[::ffff:{ip}]"), ("IPv6 mapped hex", f"[::ffff:{x}]"), ("IPv6 compatible (old, often forgotten)", f"[::{ip}]"), ("IPv6 full", f"[0000:0000:0000:0000:0000:ffff:{x}]"),
     ("NAT64", f"[64:ff9b::{x}]"), ("NAT64 local use (often forgotten)", f"[64:ff9b:1::{x}]"), ("6to4", f"[2002:{x}::]"), ("IPv6 with zone", f"[::ffff:{ip}%25lo]")]
if b[0] == 127: L += [("short", "127.1"), ("other loopback", "127.127.127.127"), ("any address", "0.0.0.0"), ("zero", "0"), ("IPv6 loopback", "[::1]"), ("IPv6 any", "[::]"), ("name", "localhost")]
for k, h in L: print(f"{k:40} http://{h}{path}")
if h := opt("--host"):
    for k, u in (("user part", f"http://{h}@{ip}{path}"), ("user part, encoded #", f"http://{h}%23@{ip}{path}"), ("backslash", f"http://{ip}\\@{h}{path}"), ("fragment", f"http://{ip}#@{h}{path}"), ("two @", f"http://x@{ip}@{h}{path}"), ("name ends the same", f"http://{ip}?.{h}{path}")): print(f"{k:40} {u}")
print("\nAlso by hand: a redirect from our own host, a name that resolves to the address, and a name whose answer changes between check and fetch.", file=sys.stderr)
