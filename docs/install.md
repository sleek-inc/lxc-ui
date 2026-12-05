# Installing LXC UI

[Back to the README](../README.md)

## Requirements

- Debian 13 or Ubuntu 24.04, on x86_64 or aarch64, with systemd and cgroup v2. These two are what the installer is tested on. Debian 12 and Ubuntu 22.04 take the same path but have not been run end to end.
- Incus 7.0 or newer. lxc-ui talks to the Incus API only over TLS with hybrid ML-KEM key exchange, which Incus 7.0 negotiates and Incus 6.0 does not (Ubuntu 24.04's 6.0.0 is built with Go 1.22; Debian 13's 6.0.4 has Go's ML-KEM switched off by its go.mod). The installer uses the distribution's own package only when it is 7.0 or newer, and otherwise installs Incus from Zabbly's `lts-7.0` repository under its pinned signing key. On a machine that already runs Incus 6.0 it stops before changing anything.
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

  An account-owned token with the same permissions (Manage Account > Account API Tokens, which start `cfat_`) is accepted too: `lxc-uictl` verifies it through the account instead of your user. That path has been tested against a stand-in only.

- [Claude Code](https://claude.com/claude-code) on the host for day-to-day administration. The installer puts a skill, five commands and an auditor agent into `~/.claude`.

## Install

Run the install command from the [README](../README.md#try-it), or paste its [agent prompt](../README.md#or-let-an-agent-do-it) into Claude Code on the host. Both are pinned to a release tag, and the script installs exactly that release after checking its SHA-256. It asks for three things: the hostname, the first admin's email, and the API token. It takes them from the terminal, or from `LXCUI_HOSTNAME`, `LXCUI_ADMIN_EMAIL` and `CLOUDFLARE_API_TOKEN` in the environment. It is idempotent: run it again and it repairs drift and changes nothing else.

It runs in seven phases:

| Phase | What it does |
|---|---|
| 1 Preflight | Checks systemd, cgroup v2, architecture, distribution and free subuid ranges. Stops before changing anything if one is missing. |
| 2 Packages | Incus, cloudflared and nftables from signed repositories whose keys are pinned by fingerprint. |
| 3 Engine | `incus admin init --preseed` from a fixed YAML on a fresh machine; the API on `127.0.0.1:8443` either way. |
| 4 App | Users `lxcui` and `cloudflared`, the two binaries after the release manifest's signatures verify and their SHA-256 matches it, the systemd units. An existing account of either name is used only if it is a locked system account; a login user called `lxcui` stops the install. |
| 5 Edge | Firewall: inbound dropped, SSH kept on the port it had. LLMNR and mDNS switched off where systemd-resolved runs, so it stops listening on every address. Then, through the Cloudflare API: tunnel, Access policy and application, and the DNS record last, followed by a 60-second wait so nothing on the host looks the name up before it has spread. Last, the unix socket, once the app's config exists. |
| 6 Claude Code kit | Skill, commands and auditor agent into `~/.claude` of the user who ran sudo. |
| 7 Verify | `lxc-uictl verify`. One failed check makes the install exit non-zero. |

If verify reports that the hostname does not resolve right after a first install, a resolver on your network probably asked for it before the record existed and is remembering the miss. On the zone of the first real install, the miss was kept for 30 minutes. Wait, then run `sudo lxc-uictl verify` again.
