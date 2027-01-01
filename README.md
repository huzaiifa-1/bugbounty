# Bug bounty workspace for Claude Code
Tools, checklists, flaw database, lessons and a practice lab for authorised bug bounty testing. No target data is kept here.

## New computer (Kali, a virtual machine or WSL)
```
sudo apt update && sudo apt install -y git
git clone https://github.com/huzaiifa-1/bugbounty ~/bugbounty
bash ~/bugbounty/setup/install.sh            # add --android for the app tools
~/bugbounty/lab/test.sh                       # must end with 0 wrong
cd ~/bugbounty && claude
```
Claude Code itself: https://code.claude.com/docs (sign in with your own account). It reads `CLAUDE.md` by itself, so nothing has to be explained again. Then just name a target.

## What is where
| File | What |
|---|---|
| `CLAUDE.md` | How Claude works here: steps, limits, care |
| `WORKFLOW.md`, `bin/hunt.py` | The whole way from a target name to a proven finding, step by step, and the program that runs it |
| `CHECKLIST.md`, `vulndb.jsonl` (readable: `VULNDB.md`) | Order of testing; every check with steps, proof and false alarms |
| `LESSONS.md`, `FALSE-POSITIVES.md` | What was paid or refused, and what fools us |
| `bin/` | Tools. Each explains itself in its first lines |
| `bin/status.py` | Where every target stands; `gate NAME` checks that all is ready before the first request |
| `bin/recon.sh` | The normal recon, in steps (`hunt.py` calls it). Very large or sensitive programs: `night.sh`, then `deep.sh` and `final.sh` (many servers), `total.sh` (one limit for all), `slow.sh` and `calm.sh` (fragile sites). `early.sh`, `rest.sh`, `final2.sh` only finish a scan that was cut off |
| `bin/overnight.sh` (`night.py`, `alone.py`) | The overnight scan: everything that needs no login and no person, without questions; report in MORNING.md, tasks for the user in LATER.md |
| `bin/oldver.py`, `bin/confirm.py`, `bin/feature.py`, `bin/ftest.py` | Outdated versions and their flaws; second look at every hit; card and test script per feature |
| `bin/dom.py`, `bin/spec.py`, `bin/after.py`, `bin/race.py`, `bin/addr.py` | Browser-side flaws; API description against reality; access after removal; races; address spellings |
| `bin/brute.py`, `bin/deadlinks.py`, `bin/iis.py` | Guess subdomains by DNS; links to places nobody owns; short file names on IIS |
| `local/` | Private, never on GitHub: host names from older work, word lists, own scripts. `bin/collect-local.sh FILES` adds to it. Missing on a new computer: everything still works |
| `lab/` | Practice site that proves the tools still work |
| `noauth-kit/` | The original no-login kit, already merged |
| `setup/` | Installer and Claude's memory notes |

`bin/publish.sh "what changed"` saves changes here (the owner signs in once with `gh auth login`). This repository is public: never add target data.

Use these tools only on systems whose owner allows testing.
