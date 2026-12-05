---
description: Upgrade lxc-ui to the latest release after checking its signatures and SHA-256, with automatic rollback
argument-hint: "[vX.Y.Z]"
allowed-tools: Bash(sudo lxc-uictl upgrade:*), Bash(sudo lxc-uictl verify)
---

Use the lxc-ui skill.

1. Run `sudo lxc-uictl upgrade --check` (add `--to $ARGUMENTS` if a version was given) and show its output: the installed version, the target version, that the release manifest's ML-DSA-87 and Ed25519 signatures verified, and that the download matches the manifest.
2. If the machine already runs that version, say so and stop.
3. Otherwise say what will happen: both binaries and the Claude Code kit are replaced, the web app restarts for about a second, containers keep running, and the previous binaries are kept. Ask whether to proceed.
4. On a yes, run `sudo lxc-uictl upgrade` (with the same `--to` if one was given) and show its output.
5. The upgrade runs the 19 checks itself. If any fails it puts the previous release back on its own. Report plainly which of the two happened. After a rollback, show the failing check and do not retry.
6. Run `sudo lxc-uictl verify` once more and show every line.

If the output says a release changes a systemd unit and must be installed with the installer, pass that on with the exact pinned command it names. Do not run the installer yourself unless the operator asks.
