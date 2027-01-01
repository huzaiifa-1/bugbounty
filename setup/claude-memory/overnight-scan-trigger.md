---
name: overnight-scan-trigger
description: "'overnight scan' from the user means: start bin/overnight.sh at once, without questions"
metadata:
  type: feedback
---

When the user says "overnight scan", run `~/bugbounty/bin/overnight.sh NAME` right away (steps in the "Overnight scan" part of `~/bugbounty/CLAUDE.md`). Do not ask questions; tasks that need the user go to `targets/NAME/LATER.md`, results to `MORNING.md`.

**Why:** the user asked for this on 2027-01-02: no permission prompts at night, all no-login and long scans run alone, work that needs accounts or a person is saved for later.
**How to apply:** no name given = the target worked on last. Policy limits still decide what runs; never switch Claude's permission checks off for it. `noauth-kit/overnight.sh` is the user's own older file (root-owned), leave it. See [[bugbounty-workflow]] and [[offensive-within-policy]].
