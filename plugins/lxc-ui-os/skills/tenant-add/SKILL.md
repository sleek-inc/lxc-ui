---
name: tenant-add
description: Add a person to an LXC UI OS machine as a tenant - their own restricted Incus project, network, certificate and login mapping. Previews first.
argument-hint: "EMAIL [machine-name]"
---

Use the lxc-ui-os skill.

Add the tenant from `$ARGUMENTS`: an email address, and optionally the machine's name (if none was given, run `lxcos machines`; with one machine use it, otherwise ask which).

1. If no email was given, ask for it. Do not guess one.
2. Run `lxcos run NAME lxc-uictl tenant add EMAIL --dry-run` and show its output.
3. Say in plain words what will be created (an empty project with the default limits of 10 containers and 8 GiB of memory, its own bridge, a certificate, a line in the tenant map) and that nothing existing changes. Ask whether to go ahead. If the user wants other limits or a project name, the flags are `--containers N`, `--memory SIZE` and `--project NAME`; show a new dry run with them.
4. On a yes, run the same command without `--dry-run` and show its output.
5. Run `lxcos run NAME lxc-uictl verify` and show every line. The tenant is not added until it passes.
6. Pass on the `todo` line: the user must allow this email in the Access policy in Cloudflare Zero Trust, by hand, because no Cloudflare token is kept on the machine. Until then Cloudflare turns the person away at its login page.

If the command refuses (the email already has a project, or the project name belongs to someone else), show the message and stop. Do not work around it.
