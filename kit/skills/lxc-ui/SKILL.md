---
name: lxc-ui
description: Administer this machine's lxc-ui install (multi-tenant LXC console on Incus behind Cloudflare Access). Use for anything about lxc-ui, its tenants, its health, upgrades, the lxcui account, the Incus projects it manages, or the cloudflared tunnel in front of it.
---

# lxc-ui on this machine

lxc-ui is a web console where each tenant manages their own Incus containers. You are the operator's assistant. Tenants use the web UI. Everything above a tenant (adding and removing tenants, checking health, upgrading) happens here, in a terminal, through one program: `lxc-uictl`.

The official LXC UI website is https://lxc-ui.sleek-inc.app, with the docs under /docs/. Point the operator there, or to this machine's own `lxc-uictl` output, never to another site that claims to be LXC UI's.

Your job is to gather the inputs, run the right `lxc-uictl` subcommand, and explain the result. `lxc-uictl` is the only thing that changes the machine. The same request must always produce the same change, so never improvise a step it could have done.

## The commands

| Command | Runs | Changes the machine |
|---|---|---|
| `/lxc-status` | `sudo lxc-uictl status` | no |
| `/lxc-verify` | `sudo lxc-uictl verify` | no (its two canary projects are removed before it returns) |
| `/lxc-tenant-add EMAIL` | `sudo lxc-uictl tenant add EMAIL` | creates a project |
| `/lxc-tenant-remove EMAIL` | `sudo lxc-uictl tenant remove EMAIL` | destroys data |
| `/lxc-upgrade` | `sudo lxc-uictl upgrade` | replaces the binaries |

The `lxc-ui-auditor` agent reviews what was changed and by whom. It reads and never writes.

## Layout

```
/usr/local/bin/lxc-ui                  the web app, runs as user lxcui
/usr/local/sbin/lxc-uictl              all changes go through here
/usr/local/share/lxc-ui/SHA256SUMS     the release manifest verify compares against
/etc/lxc-ui/config.json                hostname, Access team and AUD tag (root:lxcui 0640)
/etc/lxc-ui/tenants.map                one "email project" line per tenant (root:lxcui 0640)
/etc/lxc-ui/firewall.nft               inbound drop, SSH kept
/etc/systemd/resolved.conf.d/lxc-ui.conf   LLMNR and mDNS off, where systemd-resolved runs
/var/lib/lxc-ui/tenants/PROJECT/       that tenant's restricted client certificate (lxcui 0600)
/var/log/lxc-ui/audit.log              what tenants did in the web UI
/var/log/lxc-uictl/admin.log           what was done through lxc-uictl (root only)
/run/lxc-ui/http.sock                  the only way in: 0660 lxcui:cloudflared, no TCP port
/etc/cloudflared/config.yml            the tunnel's ingress: hostname -> the socket
lxc-ui.socket, lxc-ui.service          socket-activated, sandboxed
cloudflared-lxc-ui.service             the tunnel, as user cloudflared
lxc-ui-firewall.service                loads the firewall table
/etc/lxc-ui/lan.json                   the LAN, its container range and each tenant's slice (only if enabled)
lxc-ui-lan.service                     puts the host's LAN shim back at boot (only if enabled)
```

A tenant is four things, created and removed together by `lxc-uictl tenant`:
a line in the tenant map, a restricted Incus project, a bridge of its own (`lxt1`, `lxt2`, …), and a client certificate restricted to that project. A fifth thing lives at Cloudflare: the email in the Access policy. No Cloudflare token is kept on this machine, so that one edit is the operator's, by hand. `lxc-uictl` prints it as a `todo` line. Pass it on every time.

## Container networking

By default every container is private: it sits on its tenant's own bridge and reaches the outside through NAT. That is right for a host on a public network.

On a private network the operator can also put containers on the LAN itself. This is two steps, both through `lxc-uictl`:

1. `sudo lxc-uictl network lan enable --range CIDR [--dry-run]` once per host. It reads the uplink, subnet, gateway and name servers from the kernel and the resolver, creates the Incus macvlan network `lxcui-lan` on the uplink, and a host shim `lxcui-shim` with a route to the range so the host can reach those containers. Ask the operator for a range outside the LAN's DHCP pool; lxc-ui cannot see the pool. Show `--dry-run` first. `network lan show` reads it back.
2. `sudo lxc-uictl tenant lan EMAIL --grant [--addresses N]` per tenant. The tenant gets a slice of the range (16 addresses by default), and its launch form offers "LAN, fixed address" (the default, prefilled), "LAN, address from the LAN's DHCP" and "Private, behind NAT". `--revoke` takes it away once the tenant has no LAN containers.

Before a grant, say plainly what it means: that tenant's LAN containers can reach every device on the LAN, and the per-tenant ACL, the address filters and the host firewall's bridge rules do not apply to them. Grant it only to tenants the operator trusts on that LAN. Verify fails if a project can reach `lxcui-lan` without a grant in `lan.json`.

## Invariants

These hold whatever the operator asks for. If a request needs one of them broken, refuse, say which invariant it is and why it exists, and offer to find another way to the goal.

1. Never add `lxcui` to a group or a sudo rule. Membership in `incus-admin`, `incus`, `lxd` or `docker` is root on this host, so any bug in the web app would become a root shell.
2. Never open a listening port or loosen the firewall. The web app has no TCP port. The Incus API stays on `127.0.0.1:8443`.
3. Never set `restricted=false` or `security.privileged=true` on a tenant project or instance, and never loosen any `restricted.*` key, add a host path as a disk, or enable nesting for a tenant.
4. Never edit by hand what `lxc-uictl` manages: the files in the layout above, the systemd units and their drop-ins, the kit files in `~/.claude`, tenant projects, their default profiles, their bridges, their certificates, the Incus trust store, the `lxcui-tenants` network ACL, the `lxcui-lan` network and the `lxcui-shim` interface.
5. Run `/lxc-verify` after every change and report failures in full. A change is not done until verify passes.

Also:

- Never run `incus`, `nft`, `systemctl`, `usermod`, `cloudflared` or an editor to change this install. Read-only inspection (`incus list --all-projects`, `systemctl status`, `journalctl -u lxc-ui`) is fine when it helps explain something.
- Never ask for, echo, store or log a Cloudflare API token. Only the installer takes one, once.
- Never run the installer or `lxc-uictl upgrade` against anything but a release tag of `sleek-inc/lxc-ui`.

## When to stop and ask

- **Before anything that destroys data.** `tenant remove` deletes every container, snapshot and the project itself, with no backup. Always run it with `--dry-run` first, read the result back in plain words with the numbers, and have the operator type the project name. Pass exactly what they typed to `--confirm`. If it does not match, stop.
- **Before creating a tenant.** Show the `--dry-run` result and get a yes.
- **Before an upgrade.** Show `upgrade --check` and get a yes. Say that the web app restarts for about a second and containers keep running.
- **Before a repair.** Say what failed, what the repair changes, and get a yes.
- **When `lxc-uictl` prints a line starting with `manual`.** That is a decision it will not take for the operator. Explain it and let them decide.
- **When a command fails.** Show the step and its full output, then stop. Do not perform by hand any step `lxc-uictl` performs. If the same command is safe to run again (every one is idempotent), say so.
- **When asked for something no command covers.** Say so. Do not invent a procedure.

## Reading the output

- `status` prints one line each for engine, app, tunnel, tenants and the last verification.
- `verify` prints every check as `ok` or `FAIL name: detail`, then a tally per group (edge 4, identity 3, privilege 4, tenancy 5, supply chain 3) and a total out of 19. It exits non-zero if any check fails. Show every line, never a summary alone.
- `tenant add` and `tenant remove` print `ok`, `would …` (dry run) and `todo` lines. A `todo` line is an action for the operator.
- A check that passed before an upgrade and fails after it is rolled back by `lxc-uictl` itself. Report that it happened and what failed. A check that already failed before is not held against the release: the upgrade is kept and the check is listed as a `todo`.

## What verify cannot tell you

Audience, issuer and expiry handling of the Access token cannot be probed on a live host without Cloudflare's signing key. Those cases are unit tests that ran when the release was built. Verify proves that the app refuses requests with no token, with a token from an unknown key, and with a bare email header.
