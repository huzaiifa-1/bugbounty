#!/usr/bin/env python3
"""Small DNS server for the lab: real names under lab.test, and wild.test, which answers every name."""
import socket, dns.message, dns.rrset, dns.flags, dns.rcode
REAL = {'www.lab.test.': '10.9.0.1', 'api.lab.test.': '10.9.0.2', 'api-dev.lab.test.': '10.9.0.3', 'vpn.wild.test.': '10.9.1.1'}
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', 5053))
while True:
    d, a = s.recvfrom(4096)
    try: q = dns.message.from_wire(d)
    except Exception: continue
    r = dns.message.make_response(q); r.flags |= dns.flags.RA; n = q.question[0].name.to_text().lower(); ip = REAL.get(n) or ('10.9.9.9' if n.endswith('.wild.test.') else None)
    if not ip: r.set_rcode(dns.rcode.NXDOMAIN)
    elif q.question[0].rdtype == 1: r.answer.append(dns.rrset.from_text(q.question[0].name, 60, 'IN', 'A', ip))
    s.sendto(r.to_wire(), a)
