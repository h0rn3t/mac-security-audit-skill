---
name: mac-security-audit
description: Review local Mac security settings and produce a Ukrainian report. Use for a macOS security check, a targeted review of FileVault, SIP, Gatekeeper, firewall, updates, backups, privacy settings, suspicious running processes, unsigned apps or outdated Homebrew packages, or comparison with a previous Mac audit. Excludes code reviews and remote systems.
---

# Mac security audit

Run only on the intended Mac. If the host is remote or isolated from the target, explain the limitation and give the local command. Use Go 1.27 or later without sudo. Resolve the directory containing this SKILL.md and run the following command. Prefix it with `rtk proxy` where required.

```sh
env GOWORK=off GOTOOLCHAIN=local go -C "<skill-directory>" run ./scripts -profile developer
```

## Choose the scope

- `basic` covers system protection, updates, display sleep, guest access and backup preferences, with essential manual checks.
- `developer` is the default. It adds a manual review of app permissions, sharing, Terminal, accessories, notifications and recovery.
- `strict` adds manual verification of offline copies, access reviews and actual locking, and shortens the default display timeout threshold from five minutes to two.
- Use `-idle-minutes N` for a requested threshold from 1 to 1440. Zero restores the profile default. These are local recommendations, not a certification against CIS or NIST.

## Reports and history

Default to Markdown on stdout. Append `-format json` or `-format html` when requested. To save a report, use `-output "/absolute/path/to/new-file"` only at the user's request. Resolve paths before changing directories. Never redirect over an existing file or upload a report. The tool creates private files and retains no automatic history.

For a comparison add `-previous "/absolute/path/to/previous.json"`. Use a trusted local JSON report from this same Mac with matching profile, threshold and checks. Device identity is deliberately omitted. Only confirmed transitions between passing and failing count as fixes or new deviations. The comparison tracks states, not every numeric change.

## Interpret results

Write the summary, results, changes and recommendations in Ukrainian. Lead with confirmed deviations, then unknown states. Separate manual items and unsupported features. For a targeted request, show only relevant rows and omit overall counts. On failure, report the reason without inferring the protection state.

The process check flags running executables in temporary or shared folders, Downloads, hidden files and hidden folders inside Library. It shows only the executable name and location type. Present a match as something to verify, not as proof of malware, and never kill or delete a process.

The app check flags bundles in /Applications and ~/Applications without a developer signature. The Homebrew check reports outdated, deprecated and disabled packages from the local cache of the last `brew update`, so recommend running it before trusting a clean result. Never run brew update, upgrade or uninstall yourself, and never remove apps.

A local preference may differ from managed policy. Display sleep does not establish when a password is required. A disabled Time Machine schedule does not rule out other backups. Check update availability manually in System Settings. For managed Macs, recommend coordinating changes with the administrator.

Keep settings unchanged. Never request passwords or additional privileges, inspect histories, agent logs, keys or browser profiles, or include raw command output, device identifiers or personal data. Keep the manual checklist manual.
