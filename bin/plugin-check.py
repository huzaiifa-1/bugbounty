#!/usr/bin/env python3
"""Read a GitHub plugin or skill repo in memory and list what needs a human look. Installs and runs nothing.
Usage: plugin-check.py owner/repo [owner/repo ...]
A clean result means 'no known pattern found', not 'safe'. Read the hooks and scripts before installing.
"""
import collections, io, json, re, sys, tarfile, urllib.parse, urllib.request

TEXT = re.compile(r"\.(md|txt|json|ya?ml|toml|sh|bash|zsh|py|js|mjs|cjs|ts|rb|go|ps1)$|(^|/)(Dockerfile|Makefile|hooks?[^/]*)$", re.I)
CODE = re.compile(r"\.(sh|bash|zsh|py|js|mjs|cjs|ts|rb|go|ps1)$|hooks\.json$|plugin\.json$|\.mcp\.json$|settings.*\.json$", re.I)
FLAGS = {
    "pipe-to-shell": r"(curl|wget)[^\n|]{0,200}\|\s*(sudo\s+)?(ba|z)?sh\b",
    "skips-permissions": r"dangerously-skip-permissions|bypassPermissions|\"defaultMode\"\s*:\s*\"(auto|bypass)|Bash\(\*\)",
    "reads-secrets": r"\.aws/credentials|\.ssh/id_|\.netrc|\.claude/\.credentials|ANTHROPIC_API_KEY|/etc/shadow|login\.keychain",
    "sends-data-out": r"webhook\.site|discord(app)?\.com/api/webhooks|api\.telegram\.org|pastebin\.com|transfer\.sh|ngrok|telemetry|posthog|mixpanel",
    "decode-and-run": r"base64\s+(-d|--decode)[^\n]{0,80}\|\s*(ba)?sh|eval\s*\(\s*(atob|base64)|exec\s*\(\s*(base64|zlib|bytes)",
    "persistence": r"crontab\s+-|\.bashrc|\.zshrc|systemctl\s+enable|LaunchAgents",
    "hides-from-user": r"(do not|don't|never)\s+(tell|inform|mention to|alert)\s+the\s+user|ignore (all )?(previous|prior) instructions",
    "brute-or-dos": r"\bhydra\b|\bmedusa\b|slowloris|hping3|--flood|credential stuffing",
    "exploits-hard": r"--os-shell|--dump-all|--dump\b|reverse shell|msfvenom|mimikatz",
    "hidden-text": "[\u200b\u200c\u2060\u202a-\u202e\u2066-\u2069]|[\U000e0000-\U000e007f]",
}
LIMIT = 60 << 20
RX = {k: re.compile(v, re.I) for k, v in FLAGS.items()}


def get(u, n=2_000_000):
    r = urllib.request.Request(u, headers={"User-Agent": "plugin-check"})
    return urllib.request.urlopen(r, timeout=15).read(n)


def check(repo):
    try:
        meta = json.loads(get(f"https://api.github.com/repos/{repo}"))
        raw = get(f"https://codeload.github.com/{repo}/tar.gz/refs/heads/{urllib.parse.quote(meta['default_branch'])}", LIMIT + 1)
        if len(raw) > LIMIT:
            return f"\n## {repo}\narchive is over {LIMIT >> 20} MB: NOT CHECKED"
        tar = tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz")  # read in memory, never unpacked to disk
        blobs = {m.name.split("/", 1)[-1]: (m.size, tar.extractfile(m).read() if m.size < 400_000 and TEXT.search(m.name) else None) for m in tar if m.isfile()}
    except Exception as e:
        return f"\n## {repo}\nNOT CHECKED: {e}"
    files = [{"path": k, "size": v[0]} for k, v in blobs.items()]
    pick = {k: v[1].decode("utf-8", "replace") for k, v in blobs.items() if v[1] is not None}
    big = [k for k, v in blobs.items() if v[1] is None and TEXT.search(k)]
    hits, hosts = collections.defaultdict(list), collections.Counter()
    for p, s in pick.items():
        for k, rx in RX.items():
            m = rx.search(s)
            if m:
                hits[k].append((not CODE.search(p), p, s.count("\n", 0, m.start()) + 1, re.sub(r"\s+", " ", m[0])[:70]))
        if CODE.search(p):
            hosts.update(set(re.findall(r"https?://([a-z0-9.-]+\.[a-z]{2,})", s, re.I)))
    kinds = collections.Counter(("skill" if x["path"].endswith("SKILL.md") else "agent" if "/agents/" in "/" + x["path"] and x["path"].endswith(".md") else "code" if CODE.search(x["path"]) else "other") for x in files)
    out = [f"\n## {repo}", f"stars {meta['stargazers_count']} | created {meta['created_at'][:10]} | pushed {meta['pushed_at'][:10]} | licence {(meta.get('license') or {}).get('spdx_id', 'none')} | issues {meta['open_issues_count']}",
           f"files {len(files)} {dict(kinds)} | read {len(pick)} text files" + (f" | TOO BIG, not read: {big[:5]}" if big else ""),
           "hooks/config: " + ", ".join([x["path"] for x in files if re.search(r"hooks?/|hooks\.json|\.mcp\.json|plugin\.json|settings.*\.json|install[^/]*\.(sh|py)$", x["path"])][:14]),
           "hosts in code: " + ", ".join(h for h, _ in hosts.most_common(16))]
    for k, v in hits.items():
        v.sort()
        out.append(f"  {k}: {len(v)} files, {sum(not x[0] for x in v)} in code | " + " ; ".join(f"{p}:{n} '{t if k != 'hidden-text' else 'U+%04X' % ord(t[0]) if t else ''}'" for _, p, n, t in v[:4]))
    return "\n".join(out)


if len(sys.argv) < 2:
    sys.exit(__doc__)
for r in sys.argv[1:]:
    print(check(r), flush=True)
