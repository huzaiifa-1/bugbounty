#!/usr/bin/env bash
# Run inside the Kali VM, from this folder: bash setup.sh
set -u
sudo apt update
sudo apt install -y python3 bind9-dnsutils subfinder httpx-toolkit dnsx nuclei chromium nodejs npm
command -v katana >/dev/null || echo "katana not found (optional)"
[ -f scope.json ] || cp scope.example.json scope.json
python3 noauth.py intel
python3 tests/test_kit.py
echo
echo "Add the browser for Claude Code (run inside this folder):"
echo "  claude mcp add playwright -- npx @playwright/mcp@latest --executable-path /usr/bin/chromium"
echo "To send the browser through Burp, add: --proxy-server=http://127.0.0.1:8080 --ignore-https-errors"
