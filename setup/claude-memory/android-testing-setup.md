---
name: android-testing-setup
description: Android app testing tools are installed in ~/bugbounty; dynamic tests need the user's phone or an emulator on the Windows host
metadata:
  type: project
---

On 2026-12-31 the user asked to add Android application testing and to keep learning new valid web and app bug types, then they will give the next target.

**Why:** they want to hunt mobile scope as well as web.

**How to apply:** follow the "Android apps" section of `~/bugbounty/CLAUDE.md` (`bin/apk.py`, `bin/android-setup.sh`, checklist MO0-MO8). The VM has no KVM, so no emulator: ask for a phone over adb or an emulator on the Windows host. Nothing that needs a phone has been tried yet. Medium and infosecwriteups refuse automated reading; use PortSwigger, HackerOne report JSON and company research blogs instead. See [[bugbounty-workflow]].
