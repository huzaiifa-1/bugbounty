# From a target name to a proven finding
One command remembers where we are: `bin/hunt.py NAME`. The user gives a target; Claude does everything below and asks only where it says "user".

```
bin/hunt.py NAME new      folder, TARGET.md, checklist
bin/hunt.py NAME go       all automatic steps, one after the other
bin/hunt.py NAME          where are we, what is next
```
A step starts only when the one before ended well. It stops by itself when a tool breaks, when the sites start to answer worse than before, or when `recon/STOP` exists. Each step writes `recon/steps/STEP.log`; lines that mean "not tested" are counted and shown in red, so silence is never taken for clean.

## Part 1: prepare
| | Step | What happens | Done when |
|---|---|---|---|
| 1 | policy | Policy text saved; scope, exclusions, rate limit, header, unpaid classes, traffic and depth, permission table. Missing answers: asked once, together | `bin/status.py gate NAME` says ready |

Two things are then fixed for the whole hunt: no automation allowed = only the quiet steps run, the rest is done by hand; the rate limit counts for every tool (`BB_RPS`, 5 per second unless the policy says less).

## Part 2: look without touching (quiet: nothing reaches the target)
| | Step | Tools | Result |
|---|---|---|---|
| 2 | names | subfinder, Wayback, gau (Common Crawl, OTX, URLScan), our older names | `subs.txt`, `wayback.txt`, `gau.txt` |
| 3 | archive | in-scope.py, params.py | `params.tsv` ranked, old files, API pages. Archived addresses with tokens are listed without values and never opened |

## Part 3: who is there, and how old is it
| | Step | Tools | Result |
|---|---|---|---|
| 4 | owners | dnsx, takeover.py, group.py, foreign.py (`BRUTE=20000` also guesses names) | Dangling names; servers of other companies are set aside before any web request |
| 5 | live | httpx | Sites, technology, firewall; health of the sites is saved as the baseline |
| 6 | versions | cvematch.py (exploited flaws), oldver.py (all known flaws, end of support, chance of use) | `oldver.tsv`, `known.tsv`: per site only the harmless templates that fit its version |

## Part 4: map and test, signed out
| | Step | Tools | Finds |
|---|---|---|---|
| 7 | crawl | katana, params.py | Pages, forms, parameters |
| 8 | scripts | jsgrab.py, trufflehog, jssecrets.sh, maps.py, authroutes.py, apiopen.py, routes.py, oldver.py --scripts | Secrets, source maps, token routes, open API addresses, old libraries |
| 9 | exposed | expo.py, sweep.py, modern.py, mcp.py | Open files, debug pages, CORS, newer mistakes |
| 10 | special | wp.py, wprest.py, iis.py, sri.py, deadlinks.py, iptrust.py | Only where the fingerprint fits |
| 11 | known | nuclei with gentle.py | Takeovers, exposures, flaws of the version and technology seen. GET only |
| 12 | inputs | inject.py, echoes.py, hidden.py | SQL, template, file, NoSQL, header injection, reflection, hidden parameters |
| 13 | browser | dom.py, spec.py | Script injection in a real browser, API description against reality |

## Part 5: no false alarms
| | Step | What happens |
|---|---|---|
| 14 | confirm | `bin/confirm.py` asks again: same answer twice, a made-up neighbour address as control, or the original tool started fresh |
| 15 | plan | PLAN.md (what to test), TECH.md (checks per technology), RECORD.md (what to click), feature cards |
| 16 | judge | Every candidate: read FALSE-POSITIVES.md, try to disprove it, then `bin/verdict.py ... proven` (twice, with a control and real harm) or `false` |

Five filters stand between a hit and a report: a pair that must differ; a made-up address on the same site; a second run; a version number alone is never a finding; a strict judgement by hand. `blocked`, `unstable`, `error` and `cut off` are not clean.

## Overnight scan: parts 2 to 5 alone, longer and deeper
`bin/overnight.sh NAME` (say "overnight scan"). Nobody is asked anything. Until the morning it runs all automatic steps with higher limits (up to 100,000 guessed names, 300 pages, 3,000 injection pairs, technology templates on all sites), and two long ones that only exist here: `ports` (1,000 ports of our own sites) and `paths` (15,000 file and folder names per site). Then Claude judges the candidates and works the open checks that need no account, several rounds, with one restricted program (`bin/alone.py`).
- The policy decides. Automation not clearly allowed: nothing is sent, only public sources. Word lists, ports and name guessing need a "yes" in the permission table. The lowest speed named in TARGET.md counts.
- It stops when the sites answer worse, repeats a step when our own connection was down, cuts a step that takes too long and says so, and goes on where it was when started again within 20 hours.
- `MORNING.md`: candidates, steps, what was NOT tested, Claude's reports. `LATER.md`: what needs the user (accounts, CAPTCHAs, recordings, forms, permissions, proof by hand).
- `bin/overnight.sh status`, `stop`, `show NAME`. For a few fragile sites there is the slower `bin/slow.sh`.

## Part 6: feature by feature, signed in (this is where most of the money is)
| | Step | What happens |
|---|---|---|
| 17 | record | User signs in as account a (and b) and clicks through RECORD.md; the recording goes to `private/`. Then `bin/hunt.py NAME step plan` again |
| 18 | roles | Logins in `private/roles/a.txt` and `b.txt`; `bin/roles.py ... --marker` compares owner, other account and signed out |
| 19 | features | For each folder in `private/features/`, best first: see below |
| 20 | finish | No open check in PLAN.md, chains tried (attack loop in CHECKLIST.md), reports written. The user sends them |

For one feature:
1. Read CARD.md. Write down the worst thing that could go wrong here.
2. `test.py --run`: all reads as owner, b, signed out and with a made-up id; routes beside a refused one. It warns when a login has expired.
3. `test.py` lists the writes. First `--write N same` (must work), then `as-b`, `signed-out`, `without-FIELD`, `wrong-FIELD`, `extra-FIELD`, one at a time. Only a change on the owner's page counts, not a 200.
4. By technology: the matching part of TECH.md. Own steps go into test.py (an edited file is never overwritten).
5. Money, invitations, mails, deleting, uploads: by hand in the browser; permission table.
6. Special tools: `race.py` (coupons, votes, balances), `after.py` (access after removal), `dom.py --cookie`, `inject.py` with the login, `addr.py` (addresses for server requests).
7. `bin/plan.py targets/NAME mark ID x|!|-|B "what was sent, what came back"`. Never mark what was not run.

## What it does not do
- Flaws the public database has not analysed yet are missing in `oldver.tsv`; cvematch.py and nuclei know some of them. Hidden versions are listed, not guessed.
- Ports, password guessing, load tests, uploads and templates that send data are not part of `go`. Large scopes (over 40 sites) get the technology scan from `bin/deep.sh`.
- It does not create accounts, solve CAPTCHAs, open mails or send reports.
