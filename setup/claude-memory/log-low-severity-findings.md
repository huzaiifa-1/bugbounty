---
name: log-low-severity-findings
description: User wants low-severity information disclosures logged too, and approves background scans with any tool on their VM
metadata:
  type: feedback
---

Keep a running list of low-severity information disclosures in the target's TARGET.md, not only the reportable findings. On 2026-12-29 the user also approved running any scanning tool in the background on this Kali VM and checking its output.

**Why:** they do not want small disclosures lost; they may be combined or reported later.

**How to apply:** add each one to the "Low-severity information disclosures" table with its state. The VM approval does not loosen program scope, rate limits or policy: see [[bugbounty-workflow]].
