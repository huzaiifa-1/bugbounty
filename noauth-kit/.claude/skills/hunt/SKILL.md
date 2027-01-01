---
name: hunt
description: Run the full no-login assessment for the program in scope.json.
disable-model-invocation: true
---

Notes from me: $ARGUMENTS

Work through these phases in order. Keep a task list. Stop and ask if scope or policy is unclear.

0. Read `scope.json`, `knowledge/checklist.md`, `knowledge/false-positives.md`, and `python3 noauth.py db lessons`.
   Open the policy_url and list any rule that restricts automation, AI tools, forms, uploads or chatbots.
   Show me that list and wait for my OK.
1. `python3 noauth.py intel`
2. `python3 noauth.py recon`
3. `python3 noauth.py surface` then read `runs/<program>/inventory.json`
4. `python3 noauth.py exposure`
5. `python3 noauth.py takeover`
6. `python3 noauth.py cve`
7. `python3 noauth.py probe` (only if allow.active_probes)
8. `python3 noauth.py scan` (only if allow.automated_scanners)
9. Manual phase: for each technology found, follow `knowledge/tech-playbooks.md`. Use the browser to look at
   JavaScript-heavy pages, then feed new URLs back with `--url`. Think about what THIS application does and
   what the scripted checks cannot see.
10. Verify every candidate with /verify.
11. Write `runs/<program>/coverage.md`: each checklist ID as DONE, NOT-APPLICABLE, BLOCKED or NEEDS-HUMAN with one line why.
    Never mark something DONE that you did not run.
