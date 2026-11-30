---
description: Run the 19 security checks and report every line; offer the matching repair if one fails
allowed-tools: Bash(sudo lxc-uictl verify), Bash(sudo lxc-uictl repair:*)
---

Use the lxc-ui skill.

Run `sudo lxc-uictl verify` and show every line of its output. Never replace the lines with a summary.

If all 19 checks pass, say so in one sentence.

If any check fails, the machine is not in its verified state:

1. For each failing check, explain in plain words what it found and why it matters. Quote the `FAIL` line.
2. If the failure is one `lxc-uictl repair` covers, name the exact command and what it will change, then ask before running it:
   - a privilege failure about group membership: `sudo lxc-uictl repair privilege`
   - a tenancy failure about a project's policy: `sudo lxc-uictl repair tenancy`
   - a supply chain failure about the installed kit: `sudo lxc-uictl repair kit`
3. For any other failure, do not improvise a fix. Say what the operator can do (often: re-run the pinned installer, which repairs drift) and stop.
4. After a repair, run `sudo lxc-uictl verify` again and show every line.

If `repair` prints a line starting with `manual`, that is a decision for the operator. Explain it and wait.
