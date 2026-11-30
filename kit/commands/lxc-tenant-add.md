---
description: Add a tenant - a restricted project, its certificate and its login mapping
argument-hint: EMAIL
allowed-tools: Bash(sudo lxc-uictl tenant add:*), Bash(sudo lxc-uictl verify)
---

Use the lxc-ui skill.

Add the tenant `$ARGUMENTS`.

1. If no email address was given, ask for it. Do not guess one.
2. Run `sudo lxc-uictl tenant add $ARGUMENTS --dry-run` and show its output.
3. Say in plain words what will be created (an empty project with the default limits, a certificate, a line in the tenant map) and that nothing existing changes. Ask whether to go ahead. If the operator wants other limits or a project name, the flags are `--containers N`, `--memory SIZE` and `--project NAME`; show a new dry run with them.
4. On a yes, run the same command without `--dry-run` and show its output.
5. Run `sudo lxc-uictl verify` and show every line. The tenant is not added until it passes.
6. Pass on the `todo` line: the operator must allow this email in the Access policy in Cloudflare Zero Trust, by hand, because no Cloudflare token is kept on this machine. Until then Cloudflare turns the person away at its login page.

If the command refuses (the email already has a project, or the project name belongs to someone else), show the message and stop. Do not work around it.
