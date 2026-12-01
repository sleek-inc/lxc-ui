# lxc-ui

A multi-tenant web console for LXC containers on any Linux host.

Each tenant logs in through Cloudflare Access and manages their own containers: launch, start, stop, snapshot, delete. A tenant sees one project and nothing else. The operator adds and removes tenants, checks health and upgrades from a terminal, through Claude Code and one admin program, `lxc-uictl`.

## How it works

```
browser ── Cloudflare Access ── cloudflared ── lxc-ui ──────── Incus daemon ── kernel
           login, signs a JWT   outbound only  uid lxcui       uid 0
                                               unix socket     127.0.0.1:8443
                                               no TCP port     enforces each project's policy
```

- **Incus is the engine**, and its daemon is the only thing that runs as root. Every tenant is one restricted Incus project with its own bridge and its own restricted client certificate.
- **The web app has no rights of its own.** It runs as user `lxcui` (no groups, no sudo, no shell) under a sandboxed systemd unit, and listens on the unix socket `/run/lxc-ui/http.sock` only. It is a single Go binary built from the standard library alone, with no `os/exec`.
- **Cloudflare is the only door.** `cloudflared` dials out, so the host has no inbound port besides SSH. The app verifies the signature, issuer, audience and expiry of the `Cf-Access-Jwt-Assertion` token on every request, maps the email to exactly one project, and answers 403 to everything else.
- **If the web app is taken over**, the attacker holds tenant certificates and nothing more. The daemon still refuses privileged containers, host paths, nesting and any other project.

## Requirements

- Debian 13 or Ubuntu 24.04, on x86_64 or aarch64, with systemd and cgroup v2. These two are what the installer is tested on, with the distribution's own Incus 6.0 packages. On Debian 12 and Ubuntu 22.04 the installer takes Incus from the Zabbly repository instead; that path checks the repository's signing key but has not been run end to end.
- Root access through `sudo`.
- A domain on Cloudflare with Zero Trust enabled (a team name chosen), and a hostname under it for the console.
- A Cloudflare API token for the install. It is used once and stored nowhere. Create it under My Profile > API Tokens > Create Custom Token with:

  | Scope | Permission |
  |---|---|
  | Account | Cloudflare Tunnel: Edit |
  | Account | Access: Apps and Policies: Edit |
  | Account | Access: Organizations, Identity Providers, and Groups: Read |
  | Zone (the console's zone only) | Zone: Read |
  | Zone (the console's zone only) | DNS: Edit |

- [Claude Code](https://claude.com/claude-code) on the host for day-to-day administration. The installer puts a skill, five commands and an auditor agent into `~/.claude`.

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/sleek-inc/lxc-ui/v0.1.1/install.sh | sudo bash
```

The URL is pinned to a release tag, and the script installs exactly that release after checking its SHA-256. It asks for three things: the hostname, the first admin's email, and the API token. It is idempotent: run it again and it repairs drift and changes nothing else.

| Phase | What it does |
|---|---|
| 1 Preflight | Checks systemd, cgroup v2, architecture, distribution and free subuid ranges. Stops before changing anything if one is missing. |
| 2 Packages | Incus, cloudflared and nftables from signed repositories whose keys are pinned by fingerprint. |
| 3 Engine | `incus admin init --preseed` from a fixed YAML on a fresh machine; the API on `127.0.0.1:8443` either way. |
| 4 App | Users `lxcui` and `cloudflared`, the two binaries after their SHA-256 matches, the systemd units, the unix socket. |
| 5 Edge | Firewall: inbound dropped, SSH kept on the port it had. LLMNR and mDNS switched off where systemd-resolved runs, so it stops listening on every address. Then, through the Cloudflare API: tunnel, Access policy and application, and the DNS record last. |
| 6 Claude Code kit | Skill, commands and auditor agent into `~/.claude` of the user who ran sudo. |
| 7 Verify | `lxc-uictl verify`. One failed check makes the install exit non-zero. |

### Let an agent do it

Paste this into Claude Code on the host:

```text
Install lxc-ui on this machine. I have sudo.

1. Fetch https://raw.githubusercontent.com/sleek-inc/lxc-ui/v0.1.1/install.sh and read it. Tell me in a few lines what it will change before you run anything.
2. Ask me for three things: the hostname to serve on, the first admin's email, and a Cloudflare API token scoped to Cloudflare Tunnel: Edit, Access: Apps and Policies: Edit and Access: Organizations, Identity Providers, and Groups: Read on the account, and Zone: Read and DNS: Edit for that zone. If I do not have a token, walk me through creating one. Do not echo the token or write it to a file.
3. Run the installer with those answers. Do not perform by hand any step the installer performs. If a step fails, show me the step and its output, then stop.
4. Run `sudo lxc-uictl verify` and show me every line. If any check fails, the install is not complete. Say so and help me fix that check only.
5. Remind me to revoke the API token. Then have me open the hostname, log in through Cloudflare Access, and add the first tenant with /lxc-tenant-add.

From then on, administer this machine only through the lxc-ui skill and its commands.
```

The installer takes its answers from the terminal, or from `LXCUI_HOSTNAME`, `LXCUI_ADMIN_EMAIL` and `CLOUDFLARE_API_TOKEN` in the environment.

## Day to day

Tenants use the web UI. Everything above a tenant runs through the kit:

| In Claude Code | Runs | Effect |
|---|---|---|
| `/lxc-status` | `sudo lxc-uictl status` | Read only: engine, app, tunnel, tenants, last verification. |
| `/lxc-verify` | `sudo lxc-uictl verify` | Runs the 19 checks. Offers `lxc-uictl repair` when one fails. |
| `/lxc-tenant-add EMAIL` | `sudo lxc-uictl tenant add EMAIL` | Previews with `--dry-run`, then creates the project, bridge, certificate and login mapping. |
| `/lxc-tenant-remove EMAIL` | `sudo lxc-uictl tenant remove EMAIL` | Previews what will be destroyed, then needs the project name typed (`--confirm NAME`). |
| — | `sudo lxc-uictl network lan enable --range CIDR` | Puts a macvlan network on the host's LAN and a host shim to it. See Networking. |
| — | `sudo lxc-uictl tenant lan EMAIL --grant` | Lets one tenant launch containers onto the LAN, from its own slice of the range. `--revoke` undoes it. |
| `/lxc-upgrade` | `sudo lxc-uictl upgrade` | Checks the new release's SHA-256, replaces the binaries, verifies, and rolls back on its own if a check fails. |
| `lxc-ui-auditor` agent | reads logs and state | Reviews what changed and whether anything was edited by hand. Never writes. |

No Cloudflare token stays on the machine, so one step is always yours: adding an email to, or removing it from, the Access policy in Cloudflare Zero Trust. `lxc-uictl` prints it as a `todo` line. The order keeps that safe. When adding, the project exists before the email is allowed in. When removing, the app answers 403 to that person at once, whether or not the Access entry is gone yet.

## Networking

A container gets its address in one of two ways.

**Private, behind NAT (the default).** Each tenant has its own Incus bridge `lxtN` on `10.87.N.0/24`. The engine's dnsmasq hands out addresses by DHCP and NATs traffic out through the host. An ACL keeps tenants off each other's bridges, MAC and IPv4 filtering stops a container from borrowing another's address, and the host firewall lets containers reach only DHCP and DNS on their own bridge. This is the right choice on a public network.

**On the LAN.** On a private network the operator can let a tenant put containers on the LAN itself:

```sh
sudo lxc-uictl network lan enable --range 192.168.1.224/27 --dry-run   # then without --dry-run
sudo lxc-uictl tenant lan alice@example.com --grant
```

`network lan enable` reads the uplink, subnet, gateway and name servers from the kernel's default route, the uplink's address and the resolver (`/run/systemd/resolve/resolv.conf` where systemd-resolved runs, so not `127.0.0.53`). `--interface`, `--gateway` and `--dns` override what it finds. It creates the Incus macvlan network `lxcui-lan` on the uplink and records everything in `/etc/lxc-ui/lan.json`. The range must lie outside the LAN's DHCP pool; lxc-ui cannot see the pool, so that part is on the operator.

A macvlan host cannot talk to its own macvlan containers over the uplink, so lxc-uictl also creates `lxcui-shim`, a macvlan interface of the host's on the same uplink. It takes the first address of the range and routes the rest of the range through itself, over rtnetlink, with no change to the host's own address or routes. `lxc-ui-lan.service` puts it back at boot. Containers that took a DHCP address outside the range are reachable from the LAN but not from the host.

A granted tenant gets a slice of the range (16 addresses unless `--addresses` says otherwise), and its launch form offers three networks:

| Choice | What the container gets |
|---|---|
| LAN, fixed address (default) | An address from the tenant's slice, prefilled with the first free one, plus the LAN's prefix, gateway and DNS, written through `cloud-init.network-config`. The image's `/cloud` variant is used for this. |
| LAN, address from the LAN's DHCP | The LAN's own DHCP server picks. |
| Private, behind NAT | The tenant's bridge, as above. |

LAN containers are on the LAN: they can reach every device there, and the tenant ACL, the address filters and the host firewall's bridge rules do not apply to them. Grant LAN access only to tenants you trust on that network. `lxc-uictl verify` fails if a project can reach `lxcui-lan` without a grant in `lan.json`, and `repair tenancy` takes such access away. The uplink must be wired: macvlan does not work over Wi-Fi.

## What verify checks

`lxc-uictl verify` asks the system, not the agent. It reads procfs, cgroupfs, netlink, `/etc` and the Incus API directly, and compares each answer with a fixed expectation.

| Group | Checks |
|---|---|
| Edge | No TCP listener outside loopback except sshd. `lxc-ui.service` owns no TCP socket. nftables input policy is drop. The hostname without a session redirects to Access. |
| Identity | A request with no JWT, with a JWT signed by an unknown key, and with only an email header each get 403. |
| Privilege | `lxcui` has no groups, no sudo rule, no login shell. `http.sock` is 0660 `lxcui:cloudflared`. The Incus API is bound to 127.0.0.1 only. The systemd sandbox matches the release. |
| Tenancy | Two throwaway projects are built the way tenants are; one's certificate cannot read the other's container, create a privileged container, or attach host path `/`. Every tenant project is restricted. No two containers share a uid range. |
| Supply chain | Both binaries match the release manifest and embed no third-party module. The installed kit matches the release manifest. |

Audience, issuer and expiry handling of the token cannot be probed on a live host without Cloudflare's signing key. Those cases are unit tests that run with a test key when the binary is built.

## Not in v0.1

- It has not yet been installed against a real Cloudflare account. The tunnel, the Access application and a login through Access are tested against stand-ins only; see Development.
- No in-browser console. Use `incus exec` on the host.
- Volumes is an empty state.
- The storage pool is the `dir` driver, which has no per-instance disk quota. Limits cover instances and memory.
- `lxc-uictl upgrade` replaces binaries and the kit. A release that changes a systemd unit, the firewall table or an install step is installed by re-running its pinned installer.
- Debian and Ubuntu only.
- LAN networking is IPv4 only, and the host can reach only those LAN containers whose address is in the range.

## Development

```sh
scripts/check.sh              # empty go.sum, no os/exec, standard library only, no TCP listener in lxc-ui
go test ./...                 # unit, handler and verify tests, against a fake Incus daemon
bash tests/install_test.sh    # the installer, against stand-in commands in a scratch root
tests/live/run.sh debian:13   # a real install in a disposable container: systemd, Incus, apt, the firewall
shellcheck install.sh scripts/*.sh tests/install_test.sh tests/live/*.sh
scripts/release.sh v0.1.1     # reproducible build into dist/ with SHA256SUMS
```

```
cmd/lxc-ui         the web app
cmd/lxc-uictl      the admin program
internal/identity  Access JWT verification and the tenant map
internal/web       handlers, templates and the design system's CSS
internal/incus     Incus REST client, and incusfake, the test daemon
internal/tenancy   what a tenant is on the Incus side
internal/ctl       status, the 19 checks, repair, tenants, upgrade, Cloudflare edge
deploy/            systemd units, firewall table, Incus preseed
kit/               the Claude Code skill, commands and agent
```

`tests/live/run.sh` needs Docker. It runs `install.sh` as written on Debian 13 or Ubuntu 24.04 with a real systemd and a real Incus daemon, then checks the machine: the units, the sandbox, tenant add and remove, drift and repair, and 25 cross-tenant and policy attacks made with a tenant's own certificate. It then drives the console through its socket: sign in, launch, snapshot, stop, start, delete by typed name. Instances are created but cannot start inside that nested container, so the launch form's refusal path is what gets exercised, and nothing that happens inside a running instance is covered. On a machine where instances do start, the same `tests/live/inside.sh` goes on to check a running instance: its uid range on the host, its address, and that it cannot reach another tenant's instance, bridge or name service, or the host on any address but its own bridge's. `lxc-uictl verify` passes 18 of 19 there. The one check it cannot pass is the Access redirect, because Cloudflare is the one thing stood in for: tokens are signed by `tests/live/fakeaccess`, which the test machine is told to trust.

To look at the console without a host, run the development server. It serves the real handlers against the fake daemon, signed in as a test tenant, and exists only in a test file:

```sh
LXCUI_DEV_ADDR=127.0.0.1:8099 go test -run TestDevServer -timeout 0 ./internal/web
```

The interface follows the LXC UI design system: `internal/web/static/bundle.css` is its stylesheet byte for byte, and `tokens.css` is generated from its `tokens.json`.
