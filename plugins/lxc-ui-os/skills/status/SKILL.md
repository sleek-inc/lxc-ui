---
name: status
description: Show what an LXC UI OS machine is running, who its tenants are, when it last passed verification, and the state of its updates. Reads only.
argument-hint: "[machine-name]"
---

Use the lxc-ui-os skill.

For the machine `$ARGUMENTS` (if none was given, run `lxcos machines`; with one machine use it, otherwise ask which):

1. Run `lxcos run NAME lxc-uictl status` and show its output unchanged.
2. Run `lxcos run NAME lxcui-update status` and show its output unchanged.
3. Say in two or three plain sentences what it means: whether the engine, the web app and the tunnel are up, how many tenants and containers there are, how long ago verification last passed, which updates are on and whether updates are paused.

If any line says DOWN, DISCONNECTED, MISSING, FAIL or paused, or the last verification is more than a day old or did not pass, say so first and suggest `/lxc-ui-os:verify`. This only reads; change nothing.
