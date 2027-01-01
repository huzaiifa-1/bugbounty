#!/usr/bin/env python3
"""Which nuclei templates are more than a look? Usage: gentle.py TEMPLATE_DIR IDS_OUT [list.txt LIST_OUT]
Writes the ids to skip (for nuclei -eid IDS_OUT); with a list, also writes the templates that stay. Skipped: every method except GET, HEAD and OPTIONS,
sign-ins and sign-ups, templates that use a found token elsewhere, cache poisoning, user listing, and single templates with over 300 requests (run those apart)."""
import pathlib, re, sys
RAW = re.compile(r"(?m)^\s*(?:- *\|?[+-]? *)?(POST|PUT|PATCH|DELETE|MOVE|COPY|MKCOL|PROPFIND|PURGE|TRACE|DEBUG) +\S+.*$"); METH = re.compile(r"(?mi)^\s*-?\s*method:\s*[\"']?(?!GET\b|HEAD\b|OPTIONS\b)\w+")
NAME = re.compile(r"poison|user-?enum|create-user|signup|sign-up|smuggl|CVE-2026-105519|default-login|weak-cred", re.I)
CRED = re.compile(r"(?mi)^\s*Authorization:\s*(?:Basic|Bearer)|[?&](?:password|passwd|pwd)=|\{\{(?:username|password)\}\}"); TOK = re.compile(r"(?m)^\s*Host:\s*(?!\{\{)\S+|https?://[\w.-]+\.\w+[^\s]*\{\{\w*(?:token|key|secret)")
def why(p):
    t = p.read_text(errors="replace"); i = re.search(r"(?m)^(http|requests|flow|headless|network|dns|code|javascript|self-contained):", t); b = re.sub(r"(?m)^#.*$", "", t[i.start():]) if i else ""
    n = re.search(r"max-request:\s*(\d+)", t); d = re.search(r"(?m)^id:\s*(\S+)", t); d = d[1] if d else p.stem
    return d, next((w for w, c in (("sends data", RAW.search(b) or METH.search(b)), ("name", NAME.search(p.name)), ("credentials", CRED.search(b)), ("uses token elsewhere", TOK.search(b)), ("too many requests", n and int(n[1]) > 300)) if c), None)
def version_only(p):
    """Does a hit say no more than "this number is old"? Then it is a clue, never a finding."""
    return "compare_versions" in p.read_text(errors="replace")
if __name__ == "__main__":
    D, out = pathlib.Path(sys.argv[1]), sys.argv[2]
    bad = {}
    for p in D.rglob("*.yaml"):
        d, w = why(p)
        if w: bad[d] = w
    open(out, "w").write("\n".join(sorted(bad)) + "\n"); print(len(bad), "template ids skipped")
    if len(sys.argv) > 4:
        L = open(sys.argv[3]).read().split(); k = [(l, why(D / l)[1]) for l in L]
        open(sys.argv[4], "w").write("".join(l + "\n" for l, w in k if not w))
        for l, w in k:
            if w: print(f"  {w:22}{l}")
        print(sum(not w for _, w in k), "of", len(L), "stay")
