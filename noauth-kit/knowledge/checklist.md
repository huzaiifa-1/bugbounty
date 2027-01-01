# No-login coverage checklist
Auto = the kit does a first pass. Manual = Claude Code or you, with browser and Burp.

| ID | Area | Check | How |
|----|------|-------|-----|
| R1 | Recon | Subdomains, live hosts, technologies | Auto: recon |
| R2 | Recon | Archived URLs and forgotten parameters (gau, waybackurls) | Manual |
| R3 | Recon | Virtual hosts, non-standard ports (only if port_scan) | Manual |
| D1 | DNS | Subdomain takeover (CNAME) | Auto: takeover |
| D2 | DNS | Dangling NS, MX, A records to released cloud IPs | Manual |
| I1 | Disclosure | .git, .env, backups, dumps, debug endpoints, actuator, status pages | Auto: exposure |
| I2 | Disclosure | Secrets and hidden endpoints in JavaScript; source maps | Auto: surface, then read the JS |
| I3 | Disclosure | Verbose errors, stack traces, debug mode | Manual |
| I4 | Disclosure | Public documents and their metadata | Manual |
| I5 | Disclosure | Third-party: public buckets, repos, Postman collections (only if in scope) | Manual |
| A1 | API | Swagger/OpenAPI, GraphQL introspection | Auto: exposure |
| A2 | API | Endpoints from docs and JS that answer without a token | Manual |
| A3 | API | Object IDs readable without login (use only your own test objects) | Manual |
| A4 | API | GraphQL: sensitive queries and mutations open without login, field suggestions | Manual |
| A5 | API | Old versions (/v1), mobile endpoints, method override | Manual |
| C1 | Access | Forced browsing to admin pages; 401/403 bypass by path or method variants | Manual |
| C2 | Access | Framework middleware bypass (see tech playbooks) | Manual |
| J1 | Injection | Reflected HTML/XSS | Auto: probe, then prove in browser |
| J2 | Injection | DOM XSS, postMessage, prototype pollution | Manual (browser) |
| J3 | Injection | SQL and NoSQL injection | Auto: error-based only; rest manual |
| J4 | Injection | Server-side template injection, including error-based | Auto: arithmetic; rest manual |
| J5 | Injection | Path traversal, CRLF, open redirect | Auto: probe |
| J6 | Injection | SSRF in URL-fetching features (out-of-band only if allowed) | Manual |
| J7 | Injection | XXE in XML, SOAP, SVG, DOCX handlers | Manual |
| J8 | Injection | OS command injection in converters and diagnostic tools | Manual, harmless proof only |
| J9 | Injection | Parameter pollution, Unicode normalisation, parser differences | Manual |
| J10 | Injection | ORM leaks through search, filter and sort parameters | Manual |
| H1 | HTTP | CORS, X-Forwarded-Host | Auto: probe |
| H2 | HTTP | Web cache poisoning and cache deception (always a cache buster; own URLs only) | Manual |
| H3 | HTTP | Request smuggling (only if policy allows; can hit other users) | Manual: Burp |
| H4 | HTTP | WebSockets: origin check, messages accepted without login | Manual |
| F1 | Forms | Contact, search, newsletter, quote: validation, stored output, email header injection | Manual, needs form_submit |
| F2 | Forms | Password reset and signup pages: host header, token in Referer, user enumeration | Manual, own addresses only |
| F3 | Careers | Application forms: are uploaded CVs public or guessable? Test ONLY with your own upload | Manual, needs form_submit |
| U1 | Upload | Type and content validation (harmless files), stored XSS via SVG/HTML, served from main domain | Manual, needs file_upload |
| U2 | Upload | Filename traversal, EXIF retention, access control on the file URL | Manual, needs file_upload |
| P1 | Payments | Guest checkout price and quantity tampering (test mode; never pay or cheat a real order) | Manual |
| P2 | Logic | Coupon, invite, referral and OTP flows available to guests | Manual |
| V1 | CVE | Exploited CVEs matching detected versions | Auto: cve |
| V2 | CVE | Vendor advisories for products without machine-readable versions | Manual |
| L1 | Chatbot | Prompt injection and related | Manual: /chatbot |
