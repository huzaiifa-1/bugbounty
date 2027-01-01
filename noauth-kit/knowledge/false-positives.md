# What fools us
- **Catch-all pages** answer 200 for any path. Require a content signature and a random-path control.
- **Version banners** lie, and Linux distributions backport fixes without changing the number.
- **Reflection is not XSS.** Show script running in a browser. Check CSP and content type.
- **Self-XSS** (only your own input, your own screen) is almost always rejected.
- **CORS** matters only if a victim's browser would send credentials AND the response holds private data.
- **Public by design:** Google Maps keys, Firebase web config, analytics IDs, Stripe publishable keys.
- **Swagger, GraphQL introspection, source maps, /metrics** are often intentional. Show what they expose.
- **Dangling CNAME** is not a takeover unless the provider lets a stranger claim that name.
- **WAF, rate limit, timeouts** make results inconclusive, not positive or negative.
- **Honeypots and fake .env files** exist. Do not use found credentials to "check" beyond what policy allows.
- **Third-party hosts** (chat vendors, CDNs, job portals such as Workday or Greenhouse) are usually out of scope.
- **Chatbot says something odd:** a model can invent a "system prompt" or "secret". Confirm it is stable across
  fresh sessions and matches something real.

## Usually rejected on their own
Missing security headers, SPF/DMARC opinions, TLS settings, version disclosure, clickjacking on pages without
actions, logout CSRF, rate limiting without impact, jailbreaks without security impact. Check each program's list.
