---
name: verify
description: Run LXC UI's 19 checks and the post-quantum policy check on an LXC UI OS machine, and help fix a check that fails.
argument-hint: "[machine-name]"
---

Use the lxc-ui-os skill.

For the machine `$ARGUMENTS` (if none was given, run `lxcos machines`; with one machine use it, otherwise ask which):

1. Run `lxcos run NAME lxc-uictl verify` and show every line. It checks the system itself (procfs, cgroupfs, netlink, /etc, the Incus API), not what anyone says about it. Its two canary projects are removed before it returns.
2. Run `lxcos run NAME lxcui-pqc` and show every line: the post-quantum policy for TLS, SSH, the tunnel and the mirrors.
3. If everything passes, say so in one sentence.
4. If a check fails, explain in plain words what that check guards and what the line says is wrong. If the failure is one `lxc-uictl repair` covers, name the exact command and what it will change, then ask before running it:
   - a privilege failure about group membership: `lxcos run NAME lxc-uictl repair privilege`
   - a tenancy failure about a project's policy: `lxcos run NAME lxc-uictl repair tenancy`
   - a supply chain failure about the installed kit: `lxcos run NAME lxc-uictl repair kit`
   After a repair, run verify again and show every line. If `repair` prints a line starting with `manual`, that is a decision for the user: explain it and wait.
5. For any other failure, do not improvise a fix: never change the machine by hand over SSH, and never loosen a check to make it pass. Say what the line means and stop. A failed `lxcui-pqc` line after an update is also what pauses the updater; see `/lxc-ui-os:updates`.
