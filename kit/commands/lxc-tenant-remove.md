---
description: Remove a tenant - deletes their containers, snapshots and project, with no undo
argument-hint: EMAIL
allowed-tools: Bash(sudo lxc-uictl tenant remove:*), Bash(sudo lxc-uictl verify)
---

Use the lxc-ui skill. This command destroys data.

Remove the tenant `$ARGUMENTS`.

1. If no email address was given, ask for it. Do not guess one.
2. Run `sudo lxc-uictl tenant remove $ARGUMENTS --dry-run` and show its output.
3. Read the result back in plain words with its numbers: how many containers, which are running, how many snapshots and how much data. Say that this is permanent, that no backup is taken, and name the project.
4. Ask the operator to type the project name to confirm. A "yes" is not enough.
5. Run `sudo lxc-uictl tenant remove $ARGUMENTS --confirm NAME`, where NAME is exactly what the operator typed. Never fill in the name yourself. If `lxc-uictl` says it does not match, stop: nothing was changed.
6. Show the output, then run `sudo lxc-uictl verify` and show every line.
7. Pass on the `todo` line: the operator should remove this email from the Access policy in Cloudflare Zero Trust too. The app already answers 403 to that person; this stops the login page accepting them.

If the removal fails part way, the person is already locked out. Show the output and say that running the same command again finishes the job.
