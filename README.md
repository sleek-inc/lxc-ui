# lxc-ui

Give people their own Linux containers on your machine, without handing out SSH or root.

LXC UI is a multi-tenant web console for LXC containers on your own Linux host. Invite friends, family, a team or clients by email. Each of them logs in through Cloudflare Access and gets a project of their own, where they launch, start, stop, snapshot and delete containers in the browser. They see that project and nothing else. You run the machine from Claude Code on the host, with one admin program, `lxc-uictl`.

The official LXC UI website is **[lxc-ui.sleek-inc.app](https://lxc-ui.sleek-inc.app)**, with the docs at [lxc-ui.sleek-inc.app/docs](https://lxc-ui.sleek-inc.app/docs/). LXC UI OS, an Arch Linux based image that installs LXC UI on bare metal or a VM, is at [lxc-ui.sleek-inc.app/os](https://lxc-ui.sleek-inc.app/os/).

## What you get

- **Containers for everyone, one host.** Each tenant is a restricted Incus project with its own network and its own certificate. `/lxc-tenant-add alice@example.com` previews what it will create for a new tenant, then creates it.
- **Private by default, on your LAN when you want it.** Containers sit behind NAT on the tenant's own bridge. On a private network you can let a tenant you trust launch containers straight onto the LAN, with a fixed address prefilled on the launch form.
- **A host you run by asking.** The installer puts a Claude Code kit on the host: commands for status, verify, adding and removing tenants and upgrading, plus a read-only auditor agent that reviews what changed.
- **Post-quantum by default.** Every TLS connection either binary makes, and the Cloudflare tunnel, uses hybrid ML-KEM key exchange and refuses anything else. Releases are signed with ML-DSA-87 and Ed25519. See [docs/security.md](docs/security.md#post-quantum-key-exchange-and-signed-releases).
- **Checks that ask the system, not the agent.** `lxc-uictl verify` runs 19 checks against procfs, cgroupfs, netlink, `/etc` and the Incus API. Upgrades run them too, and roll back on their own if one fails.

## Safe to put on your machine

```
browser ── Cloudflare Access ── cloudflared ── lxc-ui ──────── Incus daemon ── kernel
           login, signs a JWT   outbound only  uid lxcui       uid 0
                                               unix socket     127.0.0.1:8443
                                               no TCP port     enforces each project's policy
```

- **Cloudflare is the only door.** `cloudflared` dials out, so the host has no inbound port besides SSH. Every request's Access token is checked and mapped to exactly one project, and everything else gets 403.
- **The web app has no rights of its own.** It runs as user `lxcui` with no groups, no sudo and no shell, listens on a unix socket only, and is a single Go binary built from the standard library alone, with no `os/exec`.
- **Incus enforces the boundary.** If the web app is taken over, the attacker holds tenant certificates and nothing more. The daemon still refuses privileged containers, host paths, nesting and any other project.

The full picture, and every one of the 19 checks, is in [docs/security.md](docs/security.md).

## Try it

You need:

- A host running Debian 13 or Ubuntu 24.04 (x86_64 or aarch64, with systemd and cgroup v2), and `sudo` on it.
- A domain on Cloudflare with Zero Trust enabled, and a hostname under it for the console.
- A Cloudflare API token for the install. It is used once and stored nowhere. [These are its scopes.](docs/install.md#requirements)
- [Claude Code](https://claude.com/claude-code) on the host.

Then run:

```sh
curl -fsSL https://raw.githubusercontent.com/sleek-inc/lxc-ui/v0.6.0/install.sh | sudo bash
```

It asks for the hostname, your email and the token, installs exactly the pinned release after checking its SHA-256, and finishes by running the 19 checks. Run it again any time: it repairs drift and changes nothing else. [docs/install.md](docs/install.md) has the seven phases and what each one changes.

### Or let an agent do it

Paste this into Claude Code on the host:

```text
Install lxc-ui on this machine. I have sudo.

1. Fetch https://raw.githubusercontent.com/sleek-inc/lxc-ui/v0.6.0/install.sh and read it. Tell me in a few lines what it will change before you run anything.
2. Ask me for three things: the hostname to serve on, the first admin's email, and a Cloudflare API token scoped to Cloudflare Tunnel: Edit, Access: Apps and Policies: Edit and Access: Organizations, Identity Providers, and Groups: Read on the account, and Zone: Read and DNS: Edit for that zone. If I do not have a token, walk me through creating one. Do not echo the token or write it to a file.
3. Run the installer with those answers. Do not perform by hand any step the installer performs. If a step fails, show me the step and its output, then stop.
4. Run `sudo lxc-uictl verify` and show me every line. If any check fails, the install is not complete. Say so and help me fix that check only.
5. Remind me to revoke the API token. Then have me open the hostname, log in through Cloudflare Access, and add the first tenant with /lxc-tenant-add.

From then on, administer this machine only through the lxc-ui skill and its commands.
```

When it is done, open your hostname, log in, and add your first tenant.

### Or install LXC UI OS from your own computer

[LXC UI OS](https://lxc-ui.sleek-inc.app/os/) installs LXC UI on bare metal or a VM from one ISO. The `lxc-ui-os` plugin for Claude Code prepares the install stick from your laptop (Linux, macOS or Windows) and then runs the machine over post-quantum SSH through Tailscale:

```text
/plugin install lxc-ui-os --marketplace sleek-inc/lxc-ui
/lxc-ui-os:setup lab01
```

It checks your tools, makes your `ssh-mldsa44-ed25519` key, writes the install answers with you and checks them with the installer's own checks, downloads and verifies the ISO, flashes the stick after you name the disk, and pins the machine's host key after the install. The Cloudflare token, the Tailscale key and the disk passphrase never pass through the agent: you type them into one command in your own terminal, which writes them straight to the stick. With any other coding agent, paste:

```text
Set up LXC UI OS for me from this computer. Follow https://github.com/sleek-inc/lxc-ui/blob/main/plugins/lxc-ui-os/AGENTS.md exactly.
```

See [plugins/lxc-ui-os](plugins/lxc-ui-os/README.md) for what it runs and what your computer needs.

## Day to day

Tenants use the web UI. You use these, in Claude Code on the host:

| Command | What it does |
|---|---|
| `/lxc-status` | Engine, app, tunnel, tenants and the last verification. Read only. |
| `/lxc-verify` | Runs the 19 checks, and offers a repair when one fails. |
| `/lxc-tenant-add EMAIL` | Previews, then creates the tenant's project, bridge, certificate and login mapping. |
| `/lxc-tenant-remove EMAIL` | Previews what will be destroyed, then asks you to type the project's name. |
| `/lxc-upgrade` | Checks the new release's two signatures and SHA-256, verifies, replaces the binaries, verifies again, and rolls back on its own if a check that passed before fails after. |
| `lxc-ui-auditor` agent | Reviews what changed and whether anything was edited by hand. Never writes. |

One step always stays with you, because no Cloudflare token stays on the machine: adding a tenant's email to the Access policy in Cloudflare Zero Trust, or removing it. `lxc-uictl` prints it as a `todo` line. A removed tenant gets 403 at once, whether or not you have done that step yet.

Each command runs `sudo lxc-uictl` underneath; [docs/operating.md](docs/operating.md) lists the exact calls. To put containers on your LAN, see [docs/networking.md](docs/networking.md).

## Current limits

This is an early release. Before you install it, know that:

- It has been installed against a real Cloudflare account once, on an Ubuntu 26.04 host, where all 19 checks passed. On the supported hosts, Debian 13 and Ubuntu 24.04, the tunnel, the Access application and a login through Access are tested against stand-ins only; see [docs/development.md](docs/development.md).
- There is no in-browser console. Use `incus exec` on the host.
- Volumes is an empty state.
- The storage pool is the `dir` driver, which has no per-instance disk quota. Limits cover instances and memory.
- `lxc-uictl upgrade` replaces binaries and the kit. A release that changes a systemd unit, the firewall table or an install step is installed by re-running its pinned installer.
- From v0.2.x to v0.3.0, re-run the v0.3.0 installer instead of `lxc-uictl upgrade`: v0.3.0 changes the tunnel's unit, and lxc-uictl before v0.3.0 neither checks signatures nor downloads post-quantum.
- It runs on Debian and Ubuntu only, with Incus 7.0 or newer from the Zabbly repository: lxc-ui talks to Incus only over post-quantum TLS, which the distributions' own Incus 6.0 packages cannot negotiate. A machine that already runs Incus 6.0 must upgrade it first; the installer stops and says so.
- Ubuntu 26.04 is not a supported host yet. On the one 26.04 host it has run on, `debian/13` containers never got a network address, because AppArmor denied signals that the image's systemd 257 sends. `ubuntu/24.04` containers passed every isolation check there, so the console now offers `ubuntu/24.04` first on new installs.
- LAN networking is IPv4 only, and the host can reach only those LAN containers whose address is in the range.

## Learn more

- [Install](docs/install.md): requirements, the API token's scopes, and the seven install phases.
- [Day to day](docs/operating.md): every command, the `lxc-uictl` call behind it, and the Access step that stays with you.
- [Networking](docs/networking.md): private NAT bridges, and putting containers on the LAN.
- [Security](docs/security.md): how a request reaches a container, and what verify checks.
- [Development](docs/development.md): the test suites, the live install test, and the console's development server.
