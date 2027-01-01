---
name: report
description: Write a submission for one verified finding.
disable-model-invocation: true
---

Finding: $ARGUMENTS

Only for status `verified`. Write `runs/<program>/report-ID.md`: title (bug, place, impact), severity with one-line
reason, summary, numbered reproduction steps that work from a fresh browser, redacted request and response,
impact (only what was demonstrated), suggested fix. No speculation, no padding. State that testing was AI-assisted
if the program asks. I submit reports myself; you never do.
