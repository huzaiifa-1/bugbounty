---
name: intel
description: Refresh vulnerability intelligence and research new attack techniques.
disable-model-invocation: true
---

1. Run `python3 noauth.py intel` and list the NEW lines.
2. Read the last date in `knowledge/research-log.md`. Search the web for web-application vulnerabilities and
   techniques that need no login, published since then (CISA KEV, vendor advisories, PortSwigger Research).
3. Open the primary source before believing a claim. Append only what you could confirm, with URL and date:
   affected product and versions, how to detect it SAFELY, and what would be a false positive.
4. Do not download or run public exploit code.
