# What fools us
Read before calling anything proven. Each line names the control that settles it. From noauth-kit and our own results.

| Looks like | Often really | Control |
|---|---|---|
| Secret file answers 200 | Catch-all page | Made-up path on the same host; match the content, not the status |
| Old version, known flaw | Banner lies, or the distribution fixed it without a new number | Advisory plus a harmless behaviour check |
| Scanner says "critical CVE" | Its template only compares the version number | Read the template: does it look for behaviour? `bin/confirm.py` leaves such hits out |
| Everything is refused for account B | B's login has expired | A page that only signed-in users see, asked with the same login |
| Our text comes back | Reflection, not script | Script runs in a real browser; look at content type and CSP |
| Script runs, but only for us | Self-XSS | Second account or a link that a victim opens |
| CORS copies any origin | Nothing private, or login is in a header | Signed-in cross-site read of our own private data |
| `.env` or key found | Decoy file, example value, public-by-design key (Maps, Firebase config, analytics, Stripe publishable) | What the key is for; never use it beyond the policy |
| API description, introspection, source map, /metrics | Meant to be public | What private thing it leads to |
| Dangling name | Provider does not let strangers take it | Provider's own rule (`bin/takeover.py`) |
| Nothing found | Firewall, limit, timeout | A normal request still works, a known positive is seen. Otherwise "not tested" |
| Chatbot shows its "hidden text" | Model made it up | Same text in two fresh sessions and it matches something real |
| A write answers 200 | Own copy changed, or nothing | The owner sees the change |
| Empty list for a foreign id | Same as for a made-up id | Made-up id |
| Protection missing on a partner's host | Third party, out of scope | Who owns the host |
| A removed user still reads data | Short cache, or an old copy | Data made AFTER the removal; check again after the owner used the object |
| Many 200 answers in a race test | Each answered, but it counted once | The real balance, list or coupon afterwards |
| Route answers 200 for a foreign device or id | It answers 200 for everything | The same call with a broken id, then the effect at the owner |
| Development or test shop is open | Meant to be open | The program's list of known and accepted behaviour |
| WordPress create route answers 400 | Parameters are checked before rights | `Allow` header of an OPTIONS request, beside an open route; nothing is created |

**Usually refused alone:** missing headers, SPF/DMARC opinions, TLS settings, version numbers, clickjacking without an action, logout CSRF, limits without harm, chatbot jailbreaks, self-XSS, long JWT lifetime or a weak-sounding JWT algorithm without a forged token, robots.txt, old script libraries without a working attack, introspection (all P5 on Bugcrowd since June 2026). The program's own list wins.
