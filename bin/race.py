#!/usr/bin/env python3
"""Race test: the same request N times at the same moment. Own account only, and only where the permission table says yes to race tests.
Usage: race.py targets/x/scope.txt request.txt --own [-n 10] [--second other.txt]
request.txt: first line 'POST https://host/path', then headers, an empty line, the body (save it in private/). --second: a different request mixed in, half and half.
HTTP/2: all last frames leave in one packet. HTTP/1.1: every connection waits with its last byte. At most 20 requests, once.
The tool shows the answers only. A race is proven by the RESULT: read the balance, list or coupon afterwards. A normal single use is the control."""
import argparse, collections, hashlib, json, pathlib, re, socket, ssl, sys, time
from urllib.parse import urlsplit
import bb


def load(f, t):
    head, _, body = pathlib.Path(f).read_text().replace("\r\n", "\n").partition("\n\n"); l = head.splitlines(); m, u = l[0].split()[:2]
    if not t.ok(u): sys.exit(f"out of scope: {u}")
    h = {k.strip().lower(): v.strip() for k, _, v in (x.partition(":") for x in l[1:]) if v}; h = {**{k.lower(): v for k, v in t.headers.items()}, **h}
    for k in ("host", "content-length", "connection", "transfer-encoding"): h.pop(k, None)
    return m.upper(), urlsplit(u), h, body.rstrip("\n").encode()


def connect(u, h2):
    s = socket.create_connection((u.hostname, u.port or (443 if u.scheme == "https" else 80)), 10); s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    if u.scheme != "https": return s, "http/1.1"
    c = ssl.create_default_context(); c.check_hostname, c.verify_mode = False, ssl.CERT_NONE; c.set_alpn_protocols(["h2", "http/1.1"] if h2 else ["http/1.1"]); s = c.wrap_socket(s, server_hostname=u.hostname)
    return s, s.selected_alpn_protocol() or "http/1.1"


def path(u): return (u.path or "/") + ("?" + u.query if u.query else "")


def http2(s, reqs):
    import h2.config, h2.connection, h2.events
    c = h2.connection.H2Connection(h2.config.H2Configuration(header_encoding="utf-8")); c.initiate_connection(); s.sendall(c.data_to_send()); s.settimeout(1); warm = time.time()
    while time.time() - warm < 1:  # settings first
        try: d = s.recv(65535)
        except (TimeoutError, ssl.SSLError): break
        if any(isinstance(e, h2.events.RemoteSettingsChanged) for e in c.receive_data(d)): break
    s.sendall(c.data_to_send()); ids = []
    for m, u, h, b in reqs:
        i = c.get_next_available_stream_id(); c.send_headers(i, [(":method", m), (":authority", u.netloc), (":scheme", u.scheme), (":path", path(u)), *([("content-length", str(len(b)))] if b else []), *h.items()])
        if len(b) > 1: c.send_data(i, b[:-1])
        ids.append(i)
    s.sendall(c.data_to_send()); time.sleep(.15); c.ping(b"zqzqzqzq"); s.sendall(c.data_to_send())
    for i, (_, _, _, b) in zip(ids, reqs): c.send_data(i, b[-1:], end_stream=True)
    s.sendall(c.data_to_send()); t0 = time.time(); R = {i: [0, b"", 0] for i in ids}; open_ = set(ids); s.settimeout(15)
    while open_:
        try: d = s.recv(65535)
        except (TimeoutError, ssl.SSLError, OSError): break
        if not d: break
        for e in c.receive_data(d):
            i = getattr(e, "stream_id", None)
            if isinstance(e, h2.events.ResponseReceived): R[i][0] = int(dict(e.headers)[":status"])
            elif isinstance(e, h2.events.DataReceived): R[i][1] += e.data; c.acknowledge_received_data(e.flow_controlled_length, i)
            elif isinstance(e, (h2.events.StreamEnded, h2.events.StreamReset)) and i in open_: R[i][2] = time.time() - t0; open_.discard(i)
        s.sendall(c.data_to_send())
    return [R[i] for i in ids]


def http1(reqs, socks):
    import http.client
    for s, (m, u, h, b) in zip(socks, reqs):
        raw = f"{m} {path(u)} HTTP/1.1\r\nHost: {u.netloc}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items()) + (f"Content-Length: {len(b)}\r\n" if b or m != "GET" else "") + "Connection: close\r\n\r\n"; raw = raw.encode() + b
        s.sendall(raw[:-1]); LAST[id(s)] = raw[-1:]
    time.sleep(.3); t0 = time.time()
    for s in socks: s.sendall(LAST[id(s)])
    out = []
    for s in socks:
        s.settimeout(15)
        try: r = http.client.HTTPResponse(s); r.begin(); out.append([r.status, r.read(), time.time() - t0])
        except Exception: out.append([0, b"", 0])
    return out


LAST = {}


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("scope"); a.add_argument("request"); a.add_argument("--second"); a.add_argument("-n", type=int, default=10); a.add_argument("--own", action="store_true"); a.add_argument("--http1", action="store_true"); a = a.parse_args()
    if not a.own: sys.exit("Say --own: the account and the object in this request are ours, and the permission table allows race tests.")
    if not 2 <= a.n <= 20: sys.exit("-n must be 2 to 20: this is a race test, not a load test")
    t = bb.Target(a.scope); one = load(a.request, t); two = load(a.second, t) if a.second else one; reqs = [one if i % 2 == 0 else two for i in range(a.n)]
    if two[1].netloc != one[1].netloc: sys.exit("both requests must go to the same host")
    s, proto = connect(one[1], not a.http1)
    if proto == "h2": res = http2(s, reqs)
    else: s.close(); res = http1(reqs, [connect(one[1], False)[0] for _ in reqs])
    g = collections.Counter((r[0], len(r[1]), hashlib.sha1(r[1]).hexdigest()[:6]) for r in res); done = [r[2] for r in res if r[0]]
    for (st, ln, h), n in g.most_common(): print(f"{n:3} x status {st or 'no answer'}, {ln} bytes, body {h}: " + re.sub(r"\s+", " ", next(r[1] for r in res if (r[0], len(r[1]), hashlib.sha1(r[1]).hexdigest()[:6]) == (st, ln, h)).decode("utf-8", "replace"))[:110])
    bad = sum(r[0] in bb.BLOCK or not r[0] for r in res); note = f"{a.n} requests over {proto}, answers {dict(collections.Counter(r[0] for r in res))}"
    if bad: print(f"{bad} of {a.n} were blocked or got no answer: NOT a clean result")
    t.ran("LOGIC-RACE", note, not bad); print(f"total: {note}, spread {1000 * (max(done) - min(done)) if done else 0:.0f} ms. Now read the real state: how often did it count?")


if __name__ == "__main__":
    main()
