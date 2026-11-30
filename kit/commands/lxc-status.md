---
description: Show what lxc-ui is running, who the tenants are and when it last passed verification
allowed-tools: Bash(sudo lxc-uictl status)
---

Use the lxc-ui skill.

Run `sudo lxc-uictl status` and show its output unchanged.

Then say in two or three plain sentences what it means: whether the engine, the web app and the tunnel are up, how many tenants and containers there are, and how long ago verification last passed.

If any line says DOWN, DISCONNECTED, MISSING or FAIL, or the last verification is more than a day old or did not pass, say so first and suggest `/lxc-verify`. This command only reads. Do not change anything.
