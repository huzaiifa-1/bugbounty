# Lessons from our reports
General rules only: no program names here. Results by program are in `HISTORY.md`, which stays on the user's computer.

## What was accepted
| Type | Why it worked |
|---|---|
| Subdomain takeover | The name could really be claimed, and it was still open at triage |
| SSRF through xmlrpc pingback | A callback proved it. "xmlrpc is open" alone was out of scope |
| Look-alike letters in an email address | Account takeover was shown, not just similar text |
| Session hand-over accepted any host | Found by reading how login passes sessions between hosts, not by a scanner |
| Public address handed out a token | Found in the JavaScript; three read-only calls showed its rights |
| Missing SRI, insecure cookie | Paid once each, long ago. Do not expect it again |

## What was refused
| Type | Reason |
|---|---|
| Dangling CNAME without proof | Nobody can claim it: AWS load balancer and CloudFront names are random, Azure needs a free name and no `asuid` record, Akamai and Cloudflare check the owner |
| Takeover gone at triage | Record the proof with time, and check again on the day of sending |
| Look-alike domain, staging host | Not owned by the company, or not in scope |
| wp-cron, xmlrpc, wp-json, missing SRI, cookie flags | No harm shown, or duplicate |
| Session valid after logout, no login limit | Excluded by most programs |
| CORS on a well-known host | Valid, but a duplicate: others were first |
| Theoretical reports | Closed, and they lower the hunter's score |

## How to work
1. No takeover report without proof that the name can be claimed.
2. Check who owns the exact host, and its scope, first.
3. One proven bug is worth more than ten possible ones.
4. Two own accounts give clear answers quickly. Always compare with a made-up id: an empty 200 proves nothing.
5. A write counts only when the OWNER sees the change; the other account may have changed its own copy.
6. A revoked token that works once a second later is a delay. Test twice, with a fake token as control.
7. Check early what a free account can reach. If it is refused almost everywhere, move on.
8. Do not wait for big scans: scan look-alike sites once and drop templates that guess file names.
9. `Allow` in the reply to an OPTIONS request shows WordPress API rights without creating anything: `bin/wprest.py`.
10. A listed client registration address is no finding. Ask `/authorize` with a made-up client and callback first: a strict callback list ends the lead without registering anything.
11. A version in a script is a lead only. Check how the site is served: a framework exported as static files has no server side to attack.
12. Check who runs a server (address, certificate) before the first scan, not after.
13. A tool that gets an error page or a refusal must say so. Count blocked sites apart from clean ones, and test the tool with a page known to be vulnerable.
14. Mark each check when it is done. A plan that is never marked hides what was missed.
15. First results of an attack script are often wrong in both directions: wrong role, ids out of range, a reused request id. Add a control before writing "safe".
16. Test a program with exactly its own packages. A scanner installed beside it once brought a protection with it and hid a weakness.
17. Measure the harm before naming it: a spreadsheet trick that looked like a memory attack stopped at 1 MB.
18. Read the body of refusals. One of the best paid reports of 2026 was private data inside a "no access" answer.
19. When one route refuses, ask its neighbours: comments, files, export, translate, old API. The check is often in one place only.
20. Removal is not one test but three: after the removal, after the owner used the object again, and with every kind of key.
21. Try the protecting field wrong AND left out. Code often checks only what it receives.
22. Tools that were never tested fail on the day they are needed: the browser part from the system packages did not even start. Each new tool gets a vulnerable and a safe page in the lab.
23. A public database can leave out answers: asked for one exact version, the flaw database gave 9 of 28 flaws. Test every source with a case whose answer is known.
24. A warning that also appears when all is well is soon ignored. Count only what was really blocked or left out.
25. A time limit that ends the script does not always end the scanner it started: `timeout` opens its own process group. Mark the processes and check afterwards that nothing is left.
26. A rule that forbids reading a folder can be passed by a recursive search from above it. Give an unattended helper its own folder with copies instead of a list of forbidden places.
