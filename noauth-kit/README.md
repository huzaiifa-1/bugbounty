# noauth-kit

No-login testing for authorised programs, driven by Claude Code inside your Kali VM.

## Burp, browser or your own proxy browser?
Use **a real browser and Burp together**. Do not build your own proxy browser: Burp already handles TLS
interception, HTTP/2, WebSockets, history and replay. Put custom logic in this kit (or a Burp extension).
- Browser: Playwright MCP, so Claude Code can click, fill and read JavaScript-heavy pages.
- Burp: sees everything the browser does. Community edition: install the "MCP Server" extension from the BApp store,
  then `claude mcp add --transport http burp http://127.0.0.1:9876/mcp`. Professional has Burp MCP built in.

## Set up
1. Unzip in the VM, `cd noauth-kit`, `bash setup.sh` (installs packages with sudo).
2. Add the browser (command printed by setup.sh).
3. Edit `scope.json` from the program's policy. Set `authorized` to true only after reading it.
4. Optional Burp routing: set `"proxy": "http://127.0.0.1:8080"`, export Burp's CA certificate, convert it with
   `openssl x509 -inform der -in burp.der -out burp.pem`, and set `"proxy_ca"` to that path.
5. Start `claude` in this folder, trust the project, then type `/hunt`.

Do not use `--dangerously-skip-permissions`.

## Commands
`python3 noauth.py intel | recon | surface | exposure | takeover | cve | probe | scan | db ...`
In Claude Code: `/hunt`, `/verify 3`, `/chatbot https://...`, `/intel`, `/learn ...`, `/report 3`.

## What "continuous learning" means here
The model is not retrained. Claude Code reads `knowledge/`, the lessons table and the findings database each
session, so triage replies, false positives and new techniques change what it does next time.

## Limits, honestly
- False positives are reduced, not eliminated. Read every request and response before you submit.
- The scripted checks are a first pass. Most accepted bugs come from the manual items in `knowledge/checklist.md`.
- Crawler does not run JavaScript; use the browser for single-page apps.
- CVE matching covers actively exploited (CISA KEV) entries for the products listed in `kit/intel.py`.
  Many have no machine-readable version range. Nuclei adds broader coverage where allowed.
- The scope guard hook is a safety net, not a sandbox. Watch what runs.
- Not covered: anything behind a login, denial of service, brute force, social engineering.

## Before you submit
- Check the program allows automated or AI-assisted testing.
- Platforms act against unvalidated AI reports. Verify by hand.
- If Claude refuses vulnerability validation work, individual bug bounty hunters can apply to Anthropic's Cyber
  Verification Program for Defense Access (triage and validation). It does not cover the full penetration-testing
  tier, which is for organisations: https://portal.anthropic.com/programs
