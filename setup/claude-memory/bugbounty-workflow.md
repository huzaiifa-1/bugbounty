---
name: bugbounty-workflow
description: User does authorized black-box bug bounty; the workspace and checklist to use when they give a target live in ~/bugbounty
metadata:
  type: project
---

The user hunts on bug bounty platforms (HackerOne, Bugcrowd, YesWeHack and others), black box. On 2026-12-29 they asked for a complete checklist to be run against every in-scope asset whenever they provide a target, kept current with the latest vulnerabilities.

**Why:** they want one repeatable workflow, not ad hoc testing.

**How to apply:** when they name a target, read `~/bugbounty/CLAUDE.md` and follow it (scope and policy gate first, then `CHECKLIST.md`). They want setup requirements worked through one by one.

On 2026-12-31 the user asked for the workspace to be widened to every web technology, with the aim of at least low or medium findings per target and few duplicates. Since then: `bin/plan.py` picks the checks that fit a target, `bin/newscope.py` shows new program scope, `bin/refresh.sh` updates the knowledge. Two popular Claude hunting skill packs (Claude-BugHunter, claude-bug-bounty) were checked and not installed: one can start Claude with permissions off, the other pipes a web script into the shell. See [[log-low-severity-findings]].

On 2027-01-01 the user gave their own `~/bugbounty/noauth-kit` (with a `/hunt` skill) and asked that its knowledge be used automatically, without starting the plugin by hand. It is merged into the workspace (`bin/cvematch.py`, `bin/verdict.py`, `FALSE-POSITIVES.md`, new database entries). **How to apply:** do not ask them to run `/hunt`; a target name is enough.

On 2027-01-01 the user asked for the tools, database, checklists, lab and Claude setup to be kept in a public GitHub repository, so a new computer needs no retraining. They do not want target data there. **How to apply:** after changing shared files and a clean `lab/test.sh`, run `bin/publish.sh "what changed"` without asking; see "GitHub copy and a new computer" in `CLAUDE.md`.
