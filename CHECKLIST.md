# Black-box bug bounty checklist

Built 2026-12-29, updated 2027-01-01 (all checks are in VULNDB.md, chosen per target by `bin/plan.py`). Refresh the CVE section with `bin/intel.py` before each target.

**Marks:** `[ ]` not run · `[x]` run, clean · `[!]` finding · `[-]` not applicable (say why) · `[B]` blocked (say what is missing)
**Tags:** 🔑 needs 2+ accounts · 📡 needs an OOB callback host · ⚠️ needs the policy to allow it, or your OK first

Codes such as `AUTH-PRE` or `SEC-KEYS` point to `VULNDB.md`: steps, severity, what makes it valid, and the usual false positives. Open the entry before testing.

**Do not spend time on `SKIP` entries.** Tools log them; they are reported only if the policy asks for them.

Order: phases 0-2 always, then phase 3 (highest value), then the rest as the tech and features found in phase 2 call for them.

---
## Attack loop (every feature, every target)
How far each step may go: the two dials and the permission table in TARGET.md. An entry that says "ask first" is settled by a "yes" there.
1. **Predict.** What does this feature trust, and what would hurt most if that is wrong? Write the worst result first, then look for the way to it.
2. **Probe.** One harmless pair that must differ (true and false, A and B, real and made-up). No difference: change format, method, API version or route before giving up.
3. **Prove.** Full effect on our own second account or our own data, twice, with a control.
4. **Push.** Do not file it yet: try the next step in the table below. Highest honest impact goes in the report.
5. **Return.** Every refused or odd answer (403, 500, slow, different length) goes on a list. Go through it again signed in, as the other role, and after each new finding.

| We have | Push towards |
|---|---|
| Open redirect, or a passed filter | OAuth code or token sent to us; server request filter passed |
| XSS, also self-XSS | Change of email or password, token read, staff page; self-XSS plus login CSRF or cache |
| Object id of another account readable | Same id in write, delete, export, share, invite; then the whole tenant |
| Server opens our address | Redirect to inside, answer visible, other scheme, metadata path |
| File upload | Opens on the main site as a page, converter, overwrite, archive path |
| Path traversal in the page's own call | State change, or upload that answers as JSON |
| SQL, NoSQL or template injection | Version or computed value; then which rights it has, no data of others |
| Token or key found | What it may do: fewest read-only calls, if the table allows use |
| Race works once | Real value that stays: money, seats, second use of a code |
| Low findings on the same flow | Put them in one chain before calling them low |

**Plan the session in waves:** 1 wide and signed out; 2 the same signed in, two accounts; 3 everything that answered oddly; 4 chains. Stop a wave when nothing answers differently any more, not at the first finding.

---
## Phase 0: Gate (nothing is sent to the target until all are ticked)
- [ ] G1 Program URL and full policy text saved in the target's `TARGET.md`, with the date read
- [ ] G2 `scope.txt` filled in, exclusions included; out-of-scope beats in-scope
- [ ] G3 Automation / AI-agent rules read; rate limit and required header or User-Agent noted
- [ ] G4 Excluded bug classes noted, so no time is spent on them
- [ ] G5 Third-party-hosted assets identified (SaaS, CDN, helpdesk): out unless the policy names them
- [ ] G6 Test accounts made the way the policy says; two per role, two tenants where the app has tenants
- [ ] G7 `bin/refresh.sh` run today
- [ ] G10 Attack mode set in TARGET.md: traffic, depth and permission table, each with the policy sentence; empty boxes asked once, together
- [ ] G9 `exclude.txt` filled from the policy, accounts the user pre-approved written in TARGET.md, then `bin/status.py gate NAME` says ready
- [ ] G8 Program changelog, scope updates and disclosed reports read

## Phase 1: Recon (passive first; pipe every list through `bin/in-scope.py`)
- [ ] R16 `bin/plan.py targets/NAME --accounts N` after recon: writes PLAN.md, the list of checks that fit this target
- [ ] R17 `bin/routes.py targets/NAME`: hot addresses in scripts first; run again on later days to see new features
- [ ] R18 Export a browser HAR of a full click-through as account A into `private/` (it holds the login: never share it); plan.py and roles.py read it
- [ ] R0 Run `bin/hunt.py NAME go` (WORKFLOW.md). It covers R1-R3, R5-R7, R8 (JS only) and HT6, and raises alerts. Do the rest by hand
- [ ] R0a Read `recon/thirdparty.tsv` and `recon/foreign.all`: outside companies and strangers are not scanned; a stranger's server behind our target's name is a dangling-address lead (DNS-DANGLING)
- [ ] R1 Subdomains: subfinder, amass passive, crt.sh, chaos; older names from `local/` (recon.sh adds them itself). Wildcard scope and the policy allows automation: `BRUTE=20000 bin/recon.sh targets/NAME`, or `bin/brute.py` alone, guesses names by DNS with variations of known names ⚠️ not where the policy forbids brute force of any kind
- [ ] R2 Resolve with dnsx; filter wildcard DNS; record CNAMEs
- [ ] R3 Live hosts with httpx: status, title, tech, favicon hash, TLS names, redirect target
- [ ] R4 Ports with naabu, then nmap -sV on the open ones ⚠️
- [ ] R5 Archived URLs: gau, waybackurls; look for old API versions, tokens, export files, forgotten params
- [ ] R6 Crawl with katana (headless for SPAs), logged out and logged in
- [ ] R7 JavaScript: endpoints, source maps, feature flags, hidden roles, GraphQL operations, cloud config
- [ ] R8 Secrets in JS and public repos: trufflehog, gitleaks, GitHub search. Validate with one harmless identity call only, if the policy allows
- [ ] R15 Token and session routes that answer without login: `bin/authroutes.py` (AUTH-MINT). Do this straight after R7: it is where our best findings were
- [ ] R9 Content discovery with ffuf, wordlist picked from the detected tech ⚠️ rate limit
- [ ] R10 Parameter discovery on interesting endpoints (arjun, Param Miner)
- [ ] R11 API docs: /swagger, /openapi.json, /v3/api-docs, /graphql, /.well-known/*, WSDL, gRPC reflection
- [ ] R12 Cloud: buckets, blobs, Firebase, exposed registries that clearly belong to the target
- [ ] R13 Mobile apps, desktop apps and browser extensions if in scope: pull hosts and keys from them
- [ ] R14 Rank assets: new scope, acquisitions, odd tech, login-gated apps and admin panels first

## Phase 2: Map the application (this decides what gets tested)
- [ ] M1 List every feature, role, object type and ID format
- [ ] M2 Draw the auth flows: signup, login, reset, MFA, SSO, invite, email change, delete account
- [ ] M3 Build a role x endpoint matrix 🔑
- [ ] M3a Record every feature in the browser, save the HAR in `private/`, run `bin/match.py targets/NAME`: MATCH.md lists which checks fit each request, and which checks have no recorded request yet
- [ ] M4 Mark all sinks: URL fetchers, uploads, exports/PDF, templates, webhooks, search/filter/sort, imports, AI features
- [ ] M5 Fingerprint stack, WAF, CDN, cache and proxy layers, with versions
- [ ] M6 Match versions to phase 9: TECH.md and `recon/oldver.tsv` (`bin/oldver.py`)
- [ ] M7 Work `recon/params.tsv` from rank 1 down; each row names the tests that fit that parameter. Skip rank 4 unless the endpoint matters
- [ ] M8 WordPress found? `bin/wprest.py` for open plugin routes, then the `WP-*` entries. Not found? Mark them all `[-]`
- [ ] M9 Match widgets and services in the JS to the `TECH-*` entries: Intercom and other chat, Cognito, Firebase, Supabase, S3, GraphQL, ServiceNow, Atlassian

---
## Phase 3: Access control and business logic (first priority)
OWASP A01, A06; API1, API3, API5, API6
- [ ] AC0 `bin/roles.py` with the HAR of A, replayed as B, as a low role and signed out; then every line of writes.txt by hand 🔑
- [ ] AC0a Read the body of every refusal (AC-ERRDATA); ask the neighbour routes of everything that was refused (AC-SIBLING) 🔑
- [ ] AC0b `bin/after.py` save, remove B, check, let the owner use the object, check again; then old keys and sessions on every API family (AC-STALE, AC-REGAIN, AC-ORPHAN) 🔑
- [ ] AC0c API description found: `bin/spec.py` (API-SPECGAP), then writes-spec.txt by hand
- [ ] AC1 IDOR on read, write and delete for every object ID, account A against B 🔑
- [ ] AC2 IDOR in less obvious places: exports, `.json` variants, attachments, notifications, search, websockets, batch and GraphQL node IDs 🔑
- [ ] AC3 Cross-tenant access: swap org/workspace/project IDs, including deleted or archived ones 🔑
- [ ] AC4 Function-level: low role calls admin endpoints directly; try other verbs, old API versions, mobile hosts 🔑
- [ ] AC5 Mass assignment: add `role`, `is_admin`, `org_id`, `verified`, `price`, `owner_id` to writes
- [ ] AC6 Excessive data in responses: compare UI fields with raw JSON
- [ ] AC7 Stale access: removed member, downgraded role, revoked share link, disabled account's API key, old session 🔑
- [ ] AC8 Path and proxy bypass of 401/403: encoding, `..;/`, trailing chars, case, `X-Original-URL`, method override. Tool: `bin/403.sh` (GET only, about 900 requests, 3 minutes at 5 per second); confirm the real content is shown
- [ ] AC9 Unauthenticated access to endpoints found in JS, docs and archives
- [ ] AC10 ID tricks: arrays, wrapped objects, duplicate params, wildcards, UUIDs leaked elsewhere
- [ ] AC11 Same service, compare sister routes: if one list says 403 and another says 200, look closer (AC-EMPTY) 🔑
- [ ] BL1 Skip, repeat or reorder steps in multi-step flows
- [ ] BL2 Price, quantity, currency, rounding, negative and overflow values ⚠️ own accounts, test payments
- [ ] BL3 Coupons, credits, referrals, trials: reuse, stacking, upper and lower case, same code twice or as a list ⚠️ test payments
- [ ] BL4 Race conditions: single-packet attack on redeem, withdraw, invite, vote, limits ⚠️ 10 to 20 requests
- [ ] BL5 Plan and quota limits enforced on the server, not only in the UI
- [ ] BL7 For each feature found in M1, write three abuse cases before testing: wrong user, wrong order, wrong amount
- [ ] BL8 Invites: change role or email, reuse, accept from another account 🔑
- [ ] BL6 Error and edge states: partial failure, timeout, null, wrong type; does it fail open? (A10)

## Phase 4: Authentication and sessions
OWASP A07, A04; API2
- [ ] AU1 Password reset: Host / X-Forwarded-Host poisoning, token in Referer or analytics, reuse, expiry, no binding to user
- [ ] AU2 Pre-account takeover: unverified signup, then victim uses SSO with the same email
- [ ] AU3 Email change without re-auth; confirm link usable by another session; Unicode and case collisions
- [ ] AU4 OTP/MFA: rate limit, reuse, response tampering, direct access to post-MFA pages, backup codes ⚠️ own account
- [ ] AU5 OAuth/OIDC: redirect_uri bypass, missing or unbound state, no PKCE, code reuse, open redirect chain to token leak
- [ ] AU6 SAML: signature wrapping, unsigned assertion, comment injection, parser differentials, audience not checked
- [ ] AU7 SCIM and domain claims: provisioning over an existing user, unverified domain capture 🔑
- [ ] AU7a Change the email of an existing account to an unconfirmed address at a claimed domain (our own test domain): does it open that company? (AUTH-EMAILDOMAIN) 🔑
- [ ] AU8 JWT: alg none, RS/HS confusion, kid / jku injection, weak secret, no expiry, claims not checked
- [ ] AU9 Session: fixation, survives logout or password change, cookie flags and domain scope
- [ ] AU10 User enumeration (report only if the policy accepts it)
- [ ] AU11 Default credentials on in-scope panels ⚠️ only if the policy allows; no brute force or stuffing
- [ ] AU13 Session set, with Burp Repeater and two browsers: SESS-PWCHANGE, SESS-FIXATION, SESS-COOKIE-EDIT 🔑
- [ ] AU14 Signup set: AUTH-DUP, AUTH-IDN, AUTH-PRE, AUTH-VERIFY 🔑
- [ ] AU15 Reset set: AUTH-RESET-HOST, -BIND, -REUSE, -LEAK, AUTH-RACETOKEN, AUTH-PWUSER 🔑
- [ ] AU16 SSO set: OAUTH-REDIRECT, -STATE, -EMAIL, -UNLINK, -POSTID, AUTH-SAML, AUTH-SCIM 🔑
- [ ] AU12 Passkeys / WebAuthn: challenge reuse, origin check, adding a key without re-auth
- [ ] AU17 Session, cookie and token hand-over routes: is the callback host limited to one exact host? A whole-domain allowlist plus one dangling subdomain leaks sessions (AUTH-MINT, DNS-DANGLING)

## Phase 5: Injection and server-side
OWASP A05, A08, A10; API7
**How to run this phase:** `bin/inject.py scope.txt --tsv recon/params.tsv` first, then signed in with `-H`, then JSON bodies with `--json ... --write-ok` on your own account. `blocked`, `unstable`, `error` and `skipped` are **not** clean: finish those by hand. A blocked line names the classes that were refused; the others were still tested. A hit is a candidate until its "valid only if" line is proven.

- [ ] IN0 Parameters ranked, tool run, every non-clean result listed in TARGET.md
- [ ] IN1 SQLi: tool classes first, then by hand ORDER BY and column names, JSON keys, cookies, headers, PDO placeholder (`?%00`). Prove with version or current user only
- [ ] IN2 NoSQL operators and filter languages (`$where`, `$ne`, Elasticsearch script fields)
- [ ] IN3 ORM leaks: relation traversal in filter params (`user__password__startswith`, nested `where`)
- [ ] IN4 SSTI and code injection, including error-based and blind detection. `bin/inject.py` first; `bin/ssti.sh` names the engine but runs an `echo` on the server ⚠️ ask first
- [ ] IN5 OS command and argument injection 📡; proof is `id`, hostname or a DNS callback, nothing more
- [ ] IN6 SSRF in every URL fetcher 📡: webhooks, previews, PDF, imports, avatars. Try redirects, redirect loops, DNS rebinding, IPv6, parser differences
- [ ] IN7 SSRF impact: cloud metadata reachability ⚠️ stop at proof; do not use any credentials returned
- [ ] IN8 XXE and XInclude: SOAP, SAML, SVG, DOCX/XLSX 📡; WSDL import features
- [ ] IN9 Path traversal and LFI: downloads, templates, themes, archive extraction (zip slip); encoded and double-encoded
- [ ] IN10 File upload: type and extension checks, SVG/HTML served inline, overwrites, image-parser bugs, storage path leaks
- [ ] IN15 HTML to PDF or image export: INJ-PDF 📡
- [ ] IN16 Upload IDs on feedback and support forms: UP-ID 🔑
- [ ] IN11 Deserialization: Java, .NET ViewState, PHP, Python pickle, Ruby; use DNS-callback payloads 📡
- [ ] IN12 Response header injection over HTTP/1.1, also a lone line feed (INJ-CRLF); email header injection
- [ ] IN13 Unicode normalization: input that turns into `'`, `<`, `/` or `@` after the filter
- [ ] IN14 LDAP, XPath, CSV formula (last one often excluded)
- [ ] IN17 Second-order: one marker per stored field, then exports, PDFs, emails, admin and audit pages (INJ-SECOND)
- [ ] IN18 Argument injection in tools that run on your input (INJ-ARG) 📡
- [ ] IN19 Same parameter, other format: query, form, JSON, multipart, XML; other API version; mobile host. Filters often cover only one
- [ ] IN20 CRLF into the upstream request (INJ-CRLF-DESYNC) ⚠️ ask first, non-completing probe only
- [ ] IN21 Our value inside the server's own request or XML: INJ-SSPP, INJ-XINCLUDE

## Phase 6: Client-side
- [ ] CS1 Reflected XSS in each context, with a real CSP check
- [ ] CS2 Stored XSS, above all where staff or other tenants view it; blind XSS 📡
- [ ] CS3 `bin/dom.py` on the main pages, signed out and with --cookie; then by hand DOM XSS: sources to sinks, postMessage handlers, prototype pollution, client-side path traversal
- [ ] CS4 CSRF on state changes: SameSite gaps, JSON as text/plain, method switch, token not bound to session
- [ ] CS5 CORS: reflected origin with credentials, null origin, regex slips; needs sensitive data to matter
- [ ] CS6 Open redirect: chain it to OAuth or token theft before reporting
- [ ] CS7 Clickjacking only on pages with a sensitive one-click action
- [ ] CS8 WebSocket hijacking and missing per-message authorization
- [ ] CS9 XS-Leaks: ETag length, cross-origin redirect leaks, frame counting (only with real impact)
- [ ] CS10 Tokens or PII sent to analytics and other third parties

## Phase 7: HTTP layer, cache and infrastructure
OWASP A02, A04
- [ ] HT1 Request smuggling: CL.TE, TE.CL, CL.0, 0.CL, H2 downgrade, with the current HTTP Request Smuggler ⚠️ can hit real users; confirm using your own connections only
- [ ] HT2 2026 desync triggers: `multipart/byteranges`, duplicate equal Content-Length, `Early-Data`, TE with HTTP/1.0, `Expect` variants ⚠️
- [ ] HT3 Cache poisoning: unkeyed headers and params, fat GET, framework-internal caches ⚠️ always with a unique cache buster
- [ ] HT4 Cache deception: path delimiters, static extensions, normalization gaps 🔑
- [ ] HT5 Host header: routing to our server (HOST-ROUTE, internal addresses ⚠️), pages that trust an internal Host (HOST-TRUST), links and mails (INJ-HOST), virtual host discovery (HTTP-VHOST), HTTP/2 CONNECT
- [ ] HT6 Subdomain takeover: `bin/takeover.py` (CNAME, NS, MX), then nuclei. Claim only if allowed; serve a harmless file, then release
- [ ] HT7a `bin/deadlinks.py` (dead domains, GitHub names and buckets the pages link to) and, on IIS, `bin/iis.py` (short names). recon.sh runs both
- [ ] HT7 Exposed files, `bin/expo.py` (blocked sites are in expo.blocked.txt: not clean): .git, .env, backups, actuator, debug, phpinfo, source maps
- [ ] HT8 Exposed services: dashboards, CI, registries, databases, dev servers
- [ ] HT9 Buckets: list, read, write (write test: one uniquely named text file, then delete) ⚠️
- [ ] HT10 Supply chain: unclaimed internal package names in JS or manifests; never publish a package without written OK
- [ ] HT13 Outside scripts from dead hosts or unowned npm packages: `bin/sri.py`
- [ ] HT11 Broken link and abandoned social-handle hijack (often low or excluded)
- [ ] HT12 TLS, headers, SPF/DMARC: usually excluded; note, do not report alone

## Phase 8: APIs, AI features, mobile
**API (OWASP API Top 10 2023)**
- [ ] AP1 GraphQL: introspection, field suggestions, per-field authorization, alias batching on OTP or login, node IDs
- [ ] AP2 REST: undocumented versions, verbs and content types; v1 lacking v2's checks
- [ ] AP3 API key scope: read key writes, key works after removal 🔑
- [ ] AP4 Rate limits on sensitive actions only ⚠️ small counts, own account
- [ ] AP5 Webhooks: signature check, replay, SSRF; data trusted from third-party APIs

**AI features (OWASP LLM Top 10 2026, Agentic Top 10)**
- [ ] AI1 Indirect prompt injection via documents, web pages, email, tickets the assistant reads (LLM01, ASI01)
- [ ] AI2 Tool abuse: can the assistant act beyond the user's own rights? (LLM03, ASI02, ASI03) 🔑
- [ ] AI3 Cross-user or cross-tenant data through RAG, memory or shared chats (LLM02, LLM09, ASI06) 🔑
- [ ] AI4 Output handling: model output leading to XSS, markdown-image exfiltration, SQL or shell (LLM10)
- [ ] AI5 Code sandbox escape and network reach (ASI05) ⚠️
- [ ] AI6 MCP servers, `bin/mcp.py` first (lists names only): missing auth, any token accepted, SSRF, DNS rebinding (ASI04)
- [ ] AI7 Hidden context leak (LLM08): only matters if it exposes secrets or access rules
- [ ] AI7a Signed-out chatbot: widget found, backend in scope, policy allows it ⚠️. Order: AI-INJECT, AI-TOOLSPEC, AI-MARKDOWN, AI-GUESTLOOKUP. At most 3 tries each, stop at real personal data, never flood (LLM06)
- [ ] AI8 Always show security impact; a jailbreak alone is normally out of scope

**Mobile (if in scope)**
- [ ] MO0 The app must be named in scope. Get it from the store yourself or from the program; never from a mirror site. Policy: are bugs that need a malicious app on the same phone paid?
- [ ] MO1 `bin/apk.py APP OUT --scope targets/NAME/scope.txt`, read APK.md; feed hosts-in-scope.txt to recon. Many routes that the website never shows are in here
- [ ] MO2 Mobile API first: same action on app and web, own second account's ids, client-only rules, OTP bound to the phone number (MOB-API, MOB-CLIENTONLY, AUTH-OTPBIND) 🔑
- [ ] MO3 Links: every scheme and web link. Host check, token added to our address, action without asking, file path (MOB-HOSTCHECK, -AUTOTOKEN, -LINKACTION, -LINKPARAM)
- [ ] MO4 Exported parts: Intent we supply, providers, share screens, claimed caller, returned data (MOB-REDIRECT, -PROVIDER, -SHARESTEAL, -CLAIMED, -RESULT)
- [ ] MO5 Login return address and PKCE (MOB-OAUTHSCHEME) 🔑
- [ ] MO6 Proxy without installing the certificate, then with it (MOB-TLS). Own account traffic only
- [ ] MO7 Storage, logs, broadcasts, changeable PendingIntents; Firebase named in the app
- [ ] MO8 Proof = our own small test app or a web page, own phone, own second account, no root. A root or Frida-only effect is not a finding. Test on Android 15 or older and on 16: 16 blocks Intent redirection by default

---
## When we have the source code (own app, open source, contract)
- [ ] WB1 Run a local copy in production mode: same database type, hosted settings, mail and payment calls replaced by a fake that only writes a log. Never attack a live shop with real records
- [ ] WB2 Read every route once; write down what each one trusts: role, owner, number, address, time
- [ ] WB3 Table of every role against every route, read and write, with a second customer. Mark private fields with a word that is easy to search for
- [ ] WB4 Races with a barrier, 8-12 at once: last item, same request id, full balance, undo
- [ ] WB5 Every limit: what does it count by, who shares it, can a stranger use it up, which routes have none (receipt mail, current password)
- [ ] WB6 One marker in every stored field, then click through all screens in a real browser. The marker must be visible as text, otherwise the test saw nothing
- [ ] WB7 Each refused attack needs a control that succeeds: same request with the right role, a real id, a fresh request id. A refusal for another reason proves nothing
- [ ] WB8 Test with only the packages of the app. Scanners in the same environment can add protection that production lacks (defusedxml)
- [ ] WB9 Look at what is really shipped: app file, its signature, debug flag, hash on the website against the repository
- [ ] WB10 Git history for secrets, package flaws (is the faulty function used at all?), build rights and alerts

## Phase 9: Known CVEs, exploited in the wild
Method: fingerprint, compare versions, then a **non-destructive** check. Version match alone is a lead, not a finding. Many programs exclude CVEs for a period after release: check the policy.
From the CISA KEV catalog dated 2026-12-28 unless marked *. Run `bin/intel.py <tech>` for the full, current set.

| If you see | Check |
|---|---|
| Next.js / React | CVE-2025-29927 middleware bypass; CVE-2025-55182 RSC RCE; Dec 2026 release* (fixed 15.5.31 / 16.5.2): Server Action redirect credential leak, duplicate-param middleware bypass, prefetch XSS |
| Vite dev server | CVE-2026-140097 |
| WordPress core | CVE-2026-63030 + CVE-2026-60137 chain, CVE-2026-87902, CVE-2026-119977 (upgrade-window race: do not test); then plugins |
| Drupal | CVE-2026-154269 (JSON:API), CVE-2026-136716 and CVE-2026-132165 (installer: detect only) |
| TYPO3 / Joomla add-ons | CVE-2026-125160 / CVE-2026-56290, CVE-2026-48907 |
| Magento / Adobe Commerce | CVE-2026-48356, CVE-2026-71362, CVE-2026-75650 |
| Adobe Experience Manager | CVE-2025-54249 |
| ASP.NET Framework / IIS | CVE-2026-142748 |
| SharePoint | CVE-2026-50522, CVE-2026-58644, CVE-2026-56164, CVE-2026-55040 |
| PHP | CVE-2026-109619, CVE-2026-109618 (memory corruption: version check only) |
| Apache httpd / Tomcat / Struts | CVE-2024-38474 / CVE-2025-24813, CVE-2026-34486, CVE-2023-45648 / CVE-2016-3081 |
| Axis / Roller | CVE-2026-90436 / CVE-2026-129448 |
| GeoServer | CVE-2026-129243, CVE-2026-120705 |
| Liferay | CVE-2025-4388, CVE-2025-4576, CVE-2024-25608 |
| Grafana / Metabase | CVE-2025-4123 / CVE-2026-72898 |
| GitLab / TeamCity / Argo CD | CVE-2026-85706, CVE-2026-97229 / CVE-2026-136858, CVE-2026-63077 / CVE-2024-37152 |
| Jira, Confluence, Bitbucket DC | CVE-2026-21589 |
| ServiceNow | CVE-2026-138442 |
| Movable Type / Strapi | CVE-2026-139968, CVE-2026-125615, CVE-2026-144980 / CVE-2023-22894 |
| LiteLLM / Langflow | CVE-2026-59822, CVE-2026-40217, CVE-2026-42271 / CVE-2026-9198, CVE-2026-0770, CVE-2026-55255 |
| PaperCut | CVE-2026-160616, CVE-2026-94182; CVE-2026-160618, CVE-2026-160619 (version check only) |
| Exchange / SAP NetWeaver | CVE-2026-145693 / CVE-2025-42884 |
| Azure APIM / WSO2 / PingAM | CVE-2026-139934 / CVE-2026-5430 / CVE-2026-133146 |
| FortiWeb / NetScaler | CVE-2026-142383 / CVE-2026-19490, CVE-2026-88771 (memory-corruption entries: version check only) |

- [ ] CV1 Every fingerprinted product run through `bin/intel.py`
- [ ] CV1a `bin/cvematch.py targets/NAME`: IN-RANGE leads first; hidden versions are not reportable
- [ ] CV2 Vendor advisory read for each version match
- [ ] CV3 nuclei with templates picked for the detected tech, rate limited; no `dos`, `fuzz` or `intrusive` tags ⚠️
- [ ] CV4 Each hit confirmed by hand

No nuclei template as of v10.5.5 (2026-12-29), so check these by hand: CVE-2023-22894, CVE-2024-38474, CVE-2026-125160, CVE-2026-133146, CVE-2026-138442, CVE-2026-139934, CVE-2026-139968, CVE-2026-144980, CVE-2026-60137

---
## Phase 10: Validate and report
**Seven questions, all must be yes:** 1 can an attacker do it now, step by step? 2 is this impact on the program's paid list? 3 is the faulty system itself in scope? 4 can an ordinary attacker get the needed rights? 5 is it unknown and not by design? 6 is the impact shown, not assumed? 7 is it off the never-report list?
- [ ] V0 `bin/dupe.py PROGRAM words` run; similar public reports read
- [ ] V1 Reproduced from a clean session, twice
- [ ] V2 Impact stated as what an attacker gains, shown on own test data
- [ ] V3 Tried to disprove it: intended behaviour? public data? self-only?
- [ ] V3a `bin/verdict.py` says `proven`: twice, with a control, with the harm in one sentence. `FALSE-POSITIVES.md` read
- [ ] V4 Chained low findings where possible (redirect to OAuth token, XSS to account takeover)
- [ ] V9 Read the entry in `VULNDB.md` and the same type in `HISTORY.md`; the "valid only if" line must be true
- [ ] V5 Searched disclosed reports and policy exclusions for duplicates
- [ ] V6 **You reproduced it yourself** before submission (required on HackerOne)
- [ ] V7 Report: title, asset, steps, raw requests, impact, CVSS, fix; personal data redacted
- [ ] V8 Cleaned up: test files, accounts, claimed subdomains

## What makes a report valid (from our own results)
1. **Show one thing an attacker gains**, on our own two accounts. "Accepted", "reflected" or "empty 200" is a lead.
2. **Disprove it first:** same request logged out, with a wrong value, and as the other account.
3. **CORS** matters only when the browser sends the login by itself (cookies). Header-token APIs are low.
4. **Repeat it twice**, and once more on the day of sending.
5. **Spend time by yield:** access control and token routes, then business logic, then injection on signed-in inputs, then scans.
6. **Move on** when both accounts are refused almost everywhere: log it and change target.

## Hard limits (every target)
No DoS or load testing · no brute force or credential stuffing · no social engineering or phishing · no reading other users' data beyond the minimum proof · no database dumps · no persistence or pivoting · no use of found credentials beyond an allowed validity check · stop and ask if real user data appears

## OWASP Top 10:2025 coverage
A01 Broken Access Control: phase 3 · A02 Security Misconfiguration: 7 · A03 Software Supply Chain Failures: HT10, 9 · A04 Cryptographic Failures: AU8, HT12 · A05 Injection: 5, 6 · A06 Insecure Design: BL1-5 · A07 Authentication Failures: 4 · A08 Software or Data Integrity Failures: IN11, AP5 · A09 Security Logging and Alerting Failures: not testable black box · A10 Mishandling of Exceptional Conditions: BL6

OWASP Mobile Top 10 2024: MO1-MO8 (M7 binary protections is P5 on Bugcrowd: log only)

## Sources
- Web hacking techniques 2006-2026 https://github.com/irsdl/webhacklist (2026 list is AI-collected: check the original article)
- OWASP Web Security Testing Guide https://github.com/OWASP/wstg · PayloadsAllTheThings https://github.com/swisskyrepo/PayloadsAllTheThings · HackTricks https://github.com/HackTricks-wiki/hacktricks
- Public program scope https://github.com/arkadiyt/bounty-targets-data
- OWASP Top 10:2025 https://top10.owasp.org/2025
- OWASP LLM Top 10 2026 https://github.com/GenAI-Security-Project/GenAI-LLM-Top10
- OWASP Agentic Top 10 https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications/
- CISA KEV https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- Disclosed HackerOne reports index https://github.com/reddelexc/hackerone-reports
- Successful Errors (blind SSTI) https://github.com/vladko312/Research_Successful_Errors
- ORM leaks https://www.elttam.com/blog/leaking-more-than-you-joined-for/
- PDO placeholder SQL injection https://slcyber.io/research-center/a-novel-technique-for-sql-injection-in-pdos-prepared-statements/
- SSRF redirect loops https://slcyber.io/research-center/novel-ssrf-technique-involving-http-redirect-loops/
- Response header injection, Dec 2026 https://portswigger.net/research/response-header-injection
- CRLF desync, Aug 2026 https://portswigger.net/research/crlf-powered-desync-attacks
- PortSwigger top 10 techniques of 2025 https://portswigger.net/research/top-10-web-hacking-techniques-of-2025
- HTTP Terminator, 2026 https://portswigger.net/research/can-ai-do-novel-security-research
- Next.js Dec 2026 release https://nextjs.org/blog/december-2026-security-release
- Intigriti Bug Bytes 232-243 (all of 2026) https://www.intigriti.com/researchers/blog/bug-bytes
- Bugcrowd rating list 1.19.1 https://github.com/bugcrowd/vulnerability-rating-taxonomy
- HackerOne Security Research Report 2026 https://www.hackerone.com/report
- Intigriti, hacking AI customer service agents https://www.intigriti.com/researchers/blog/hacking-tools/hacking-ai-customer-service-agents
- PortSwigger, Pwned as intended, 2026 https://portswigger.net/research/pwned-as-intended
- HackerOne Code of Conduct https://www.hackerone.com/policies/code-of-conduct
