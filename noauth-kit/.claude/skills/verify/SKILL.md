---
name: verify
description: Verify a candidate finding with the skeptical verifier before it counts.
---

Finding: $ARGUMENTS

1. Send the finding ID to the `verifier` subagent.
2. CONFIRMED: record it with `python3 noauth.py db verify ID --reproduced N --control "..." --impact "..."`.
3. REJECTED: `db status ID false-positive --note "why"`, then use /learn.
4. NEEDS-HUMAN: tell me exactly what to check by hand. Leave it as candidate.
