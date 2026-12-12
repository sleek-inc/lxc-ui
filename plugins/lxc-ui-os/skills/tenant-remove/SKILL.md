---
name: tenant-remove
description: Remove a tenant from an LXC UI OS machine, destroying their project, every container and snapshot in it, their network and certificate. Previews, then needs the project name typed.
argument-hint: "EMAIL [machine-name]"
disable-model-invocation: true
---

Use the lxc-ui-os skill.

Remove the tenant from `$ARGUMENTS`: an email address, and optionally the machine's name (if none was given, run `lxcos machines`; with one machine use it, otherwise ask which). This destroys data, with no backup.

1. If no email was given, ask for it. Do not guess one.
2. Run `lxcos run NAME lxc-uictl tenant remove EMAIL --dry-run` and show its output.
3. Read it back in plain words, with the numbers: the project, how many containers and snapshots, and that all of it is deleted for good. Ask the user to type the project's name to confirm.
4. Pass exactly what they typed: `lxcos run NAME lxc-uictl tenant remove EMAIL --confirm TYPED`. If it does not match, the command refuses; stop there.
5. Run `lxcos run NAME lxc-uictl verify` and show every line.
6. Pass on the `todo` line: remove the email from the Access policy in Cloudflare Zero Trust. The console already answers 403 to that person, whether or not that is done yet.
