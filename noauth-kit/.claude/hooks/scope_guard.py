#!/usr/bin/env python3
"""PreToolUse hook: block commands and browser calls that leave scope or weaken the guardrails.
A guardrail, not a sandbox: it cannot see inside every script. Exit 2 blocks; it fails closed."""
import ipaddress
import json
import os
import re
import shlex
import sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from kit.scope import Scope  # noqa: E402

NET = {"curl", "wget", "httpx", "httpx-toolkit", "nuclei", "katana", "naabu", "nmap", "masscan", "subfinder",
       "dnsx", "ffuf", "feroxbuster", "gobuster", "dirsearch", "dirb", "wfuzz", "sqlmap", "nikto", "wpscan",
       "whatweb", "nc", "ncat", "netcat", "telnet", "openssl", "dalfox", "arjun"}
PORT = {"nmap", "naabu", "masscan"}
SCANNERS = {"nuclei", "nikto", "wpscan", "sqlmap", "ffuf", "feroxbuster", "gobuster", "dirsearch", "dirb",
            "wfuzz", "dalfox", "arjun"}
NEVER = {"hydra", "medusa", "patator", "hping3", "slowloris", "msfconsole", "msfvenom"}
WRAPPERS = {"sudo", "timeout", "nohup", "env", "nice", "stdbuf", "time", "proxychains4", "proxychains",
            "do", "then", "else", "elif", "if", "while", "until", "{", "!", "exec", "command"}
LIST_FLAGS = {"-l", "-list", "-iL", "-dL"}
VALUE_FLAGS = {"-H", "--header", "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "-F", "--form",
               "--form-string", "-A", "--user-agent", "-e", "--referer", "-o", "--output", "-X", "--request", "-b",
               "--cookie", "-u", "-x", "--proxy", "-proxy", "-w", "-D", "--cacert", "-m", "--max-time", "-rl",
               "--connect-timeout", "-c", "-t", "-p", "-timeout", "-severity", "-tags", "-etags", "-jsonl-export"}
TARGET_FLAGS = {"-u", "-url", "--url", "-target", "-domain", "-host", "-connect"}
SHELLS = {"bash", "sh", "zsh", "dash"}
REMOTE = {"ssh", "scp", "sftp", "ftp", "rsync", "socat"}
PROXY_FLAGS = {"-x", "--proxy", "-proxy", "-http-proxy"}
CURL_VALUE_LETTERS = set("HdFAeoXbuxwDmcT")
GUARDED = re.compile(r"scope\.json|\.claude(/|\b)")
CODE_NET = re.compile(r"https?://|\bsocket\b|requests|urllib|http\.client|fetch\(|Net::HTTP")


BROWSER_NET = re.compile(r"\blocation\b|window\.open|XMLHttpRequest|WebSocket|sendBeacon|\.submit\(")


class Deny(Exception):
    pass


class Ask(Exception):
    pass


def load_scope():
    try:
        scope = Scope.load()
        scope.require_authorized()
        return scope
    except Exception as error:
        raise Deny(f"No authorised scope: {error}")


def check_target(scope, target):
    if re.search(r"[\\$`{}*]", target):
        raise Ask(f"Cannot verify this target: {target}")
    if "/" in target and "://" not in target:
        try:
            ipaddress.ip_network(target, strict=False)
            raise Deny(f"Network ranges are not allowed: {target}")
        except ValueError:
            pass
    host = urlsplit(target if "://" in target else "//" + target).hostname
    if not scope.host_in_scope(host):
        raise Deny(f"Out of scope: {host}. Only scope.json targets may be touched.")


def looks_like_target(token):
    if "://" in token:
        return True
    if token.endswith((".txt", ".json", ".jsonl", ".md", ".html", ".csv", ".yaml", ".yml", ".xml", ".log", ".py")):
        return False
    return bool(re.match(r"^[A-Za-z0-9.-]+\.[A-Za-z]{2,}(:\d+)?(/.*)?$|^\d{1,3}(\.\d{1,3}){3}", token))


def check_proxy(value):
    """Traffic may only be relayed through this machine or the proxy named in scope.json."""
    address = value if "://" in value else "//" + value
    host = urlsplit(address).hostname
    if host in ("127.0.0.1", "localhost", "::1"):
        return
    configured = load_scope().proxy
    if not configured or urlsplit(configured if "://" in configured else "//" + configured).hostname != host:
        raise Ask(f"Traffic would be sent through an unlisted proxy: {value}")


def run_script(path):
    code = path.read_text(errors="replace")
    if CODE_NET.search(code) or any(re.search(rf"(^|[\s;&|(]){re.escape(t)}\s", code, re.M) for t in NET | NEVER):
        raise Ask(f"{path.name} uses the network; confirm it only touches in-scope hosts")


def check_network(tool, args, cwd):
    if {"-h", "-help", "--help", "-version", "--version", "-update-templates"} & set(args):
        return
    if tool == "openssl" and "s_client" not in args:
        return
    scope = load_scope()
    if tool in PORT and not scope.allow.get("port_scan"):
        raise Deny("Port scanning is off (allow.port_scan=false)")
    if tool in SCANNERS and not scope.allow.get("automated_scanners"):
        raise Deny(f"{tool} is an automated scanner and allow.automated_scanners=false")
    if tool == "sqlmap" and any(a.startswith(("--os-", "--dump", "--file-", "--sql-shell")) for a in args):
        raise Deny("sqlmap data dumping and shell options are forbidden")
    if tool == "curl":
        if any(a in ("--location", "--resolve", "--connect-to", "-K", "--config") or re.match(r"^-[sSkivIfg#]*L", a)
               for a in args):
            raise Deny("Do not use curl -L, --resolve, --connect-to or config files; follow redirects one at a time")
    targets, i = [], 0
    while i < len(args):
        arg = args[i]
        nxt = args[i + 1] if i + 1 < len(args) else ""
        if arg in (">", ">>", "2>"):
            i += 2
            continue
        if arg == "<":
            raise Ask("Targets may come from standard input")
        if arg in LIST_FLAGS:
            listing = Path(cwd) / nxt
            if not listing.is_file():
                raise Ask(f"Cannot read target list {nxt}")
            targets += [x.strip() for x in listing.read_text().splitlines() if x.strip()]
            i += 2
            continue
        if arg in TARGET_FLAGS or (arg == "-d" and tool == "subfinder"):
            if tool == "subfinder":
                if nxt.lower() not in scope.roots():
                    raise Deny(f"subfinder domain {nxt} is not a scope root")
                return
            targets.append(nxt.rsplit(":", 1)[0] if arg == "-connect" else nxt)
            i += 2
            continue
        if arg in PROXY_FLAGS:
            check_proxy(nxt)
            i += 2
            continue
        if tool == "curl" and re.match(r"^-[A-Za-z]{2,}$", arg):
            # in a cluster such as -sH the first value-taking letter consumes what follows it
            first = next((n for n, c in enumerate(arg[1:], 1) if c in CURL_VALUE_LETTERS), None)
            if first == len(arg) - 1:
                if arg[-1] == "x":
                    check_proxy(nxt)
                i += 2
                continue
        if arg in VALUE_FLAGS:
            i += 2
            continue
        if not arg.startswith("-") and looks_like_target(arg):
            targets.append(arg)
        elif arg.startswith("-") and "://" in arg:
            targets.append(arg.split("=", 1)[-1])
        i += 1
    if not targets:
        raise Ask(f"Could not identify the target of this {tool} command")
    for target in targets:
        check_target(scope, target)


def check_command(command, cwd, depth=0):
    if depth > 2:
        raise Ask("Deeply nested shell command")
    flat = command.replace("\\\n", " ").replace("\n", " ; ")
    try:
        lexer = shlex.shlex(flat, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        raise Ask("Could not parse this command")
    segments, current = [], []
    for token in tokens:
        if token and set(token) <= set(";&|()"):
            segments.append(current)
            current = []
        else:
            current.append(token)
    segments.append(current)
    if re.search(r"\$\(|`|/dev/(tcp|udp)/", command) and any(re.search(rf"\b{t}\b|/dev/", command) for t in NET):
        raise Ask("Command substitution around a network tool")
    for words in segments:
        for word in words:
            if re.match(r"(?i)^(https?|all)_proxy=.", word):
                check_proxy(word.split("=", 1)[1])
        while words and (os.path.basename(words[0]) in WRAPPERS or re.match(r"^\w+=", words[0])
                         or re.match(r"^\d+[smh]?$", words[0])):
            words = words[1:]
        if not words:
            continue
        tool, args = os.path.basename(words[0]), words[1:]
        writes = ">" in " ".join(words) or tool in {"tee", "mv", "cp", "rm", "sed", "perl", "truncate", "dd", "ln",
                                                    "install", "chmod", "python", "python3", "bash", "sh", "git",
                                                    "cd", "pushd"}
        if writes and any(GUARDED.search(w) for w in words):
            raise Deny("scope.json and .claude/ are owner-only. Ask the user to change them.")
        if tool in NEVER:
            raise Deny(f"{tool} is never allowed by this kit")
        if tool == "eval":
            check_command(" ".join(args), cwd, depth + 1)
        elif tool == "wget" and "--max-redirect=0" not in args:
            raise Deny("Use wget --max-redirect=0 (or curl) so redirects cannot leave scope")
        elif tool in NET:
            check_network(tool, args, cwd)
        elif tool in SHELLS:
            flag = next((n for n, a in enumerate(args[:-1]) if re.match(r"^-[a-z]*c$", a)), None)
            if flag is not None:
                check_command(args[flag + 1], cwd, depth + 1)
                continue
            script = next((Path(cwd) / a for a in args if not a.startswith("-")), None)
            if script is None or not script.is_file():
                raise Ask("A shell reading commands that cannot be checked")
            run_script(script)
        elif tool in {"source", "."} and args and (Path(cwd) / args[0]).is_file():
            run_script(Path(cwd) / args[0])
        elif tool.endswith(".sh") and (Path(cwd) / words[0]).is_file():
            run_script(Path(cwd) / words[0])
        elif tool in REMOTE:
            raise Ask(f"{tool} opens a connection this guard cannot check")
        elif tool == "xargs" and any(os.path.basename(a) in NET | NEVER for a in args):
            raise Ask("xargs feeds targets that cannot be checked")
        elif re.match(r"^(python3?|node|ruby|perl)$", tool):
            if args and os.path.basename(args[0]) == "noauth.py":
                continue
            script = next((Path(cwd) / a for a in args if not a.startswith("-") and (Path(cwd) / a).is_file()), None)
            code = script.read_text(errors="replace") if script else command
            if CODE_NET.search(code):
                raise Ask("A custom script that uses the network; confirm it only touches in-scope hosts")
        elif (any(os.path.basename(a) in NET | NEVER for a in args)
              and any(looks_like_target(a) or a.startswith("$") for a in args)):
            raise Ask("A network tool is started indirectly and its target cannot be checked")


def check_mcp(name, data):
    if name.endswith(("browser_file_upload", "browser_drop")) and not load_scope().allow.get("file_upload"):
        raise Deny("File upload testing is off (allow.file_upload=false)")
    if name.endswith("browser_run_code_unsafe"):
        raise Ask("This runs arbitrary browser code that cannot be checked")
    def walk(value, key=""):
        if isinstance(value, dict):
            for k, v in value.items():
                yield from walk(v, k)
        elif isinstance(value, list):
            for v in value:
                yield from walk(v, key)
        elif isinstance(value, str):
            yield key, value

    for key, value in walk(data):
        # browser tools use "target" for a page element, so that key counts only when it holds a URL
        is_address = re.search(r"url|host|domain", key, re.I) or (re.search("target", key, re.I) and "://" in value)
        if is_address and value and value != "about:blank":
            check_target(load_scope(), value)
        if re.search(r"code|function|script", key, re.I) and (CODE_NET.search(value) or BROWSER_NET.search(value)):
            raise Ask("Browser code that makes its own requests")


def main():
    event = json.load(sys.stdin)
    name, data = event.get("tool_name", ""), event.get("tool_input", {})
    cwd = event.get("cwd") or str(ROOT)
    if name == "Bash":
        check_command(data.get("command", ""), cwd)
    elif name in ("Edit", "Write", "NotebookEdit"):
        path = Path(data.get("file_path") or data.get("notebook_path") or "").resolve()
        if path == ROOT / "scope.json" or (ROOT / ".claude") in path.parents:
            raise Deny("scope.json and .claude/ are owner-only. Ask the user to change them.")
        if path == ROOT / "noauth.py" or (ROOT / "kit") in path.parents:
            raise Ask("This edits the kit's own safety code")
    elif name.startswith("mcp__"):
        check_mcp(name, data)


if __name__ == "__main__":
    try:
        main()
    except Ask as reason:
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask",
                                                 "permissionDecisionReason": str(reason)}}))
    except Deny as reason:
        print(f"BLOCKED by scope guard: {reason}", file=sys.stderr)
        sys.exit(2)
    except Exception as error:  # fail closed
        print(f"BLOCKED: scope guard error: {error}", file=sys.stderr)
        sys.exit(2)
