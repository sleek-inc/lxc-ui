# Day to day

[Back to the README](../README.md)

Tenants use the web UI. Everything above a tenant runs through the kit:

| In Claude Code | Runs | Effect |
|---|---|---|
| `/lxc-status` | `sudo lxc-uictl status` | Read only: engine, app, tunnel, tenants, last verification. |
| `/lxc-verify` | `sudo lxc-uictl verify` | Runs the 19 checks. Offers `lxc-uictl repair` when one fails. |
| `/lxc-tenant-add EMAIL` | `sudo lxc-uictl tenant add EMAIL` | Previews with `--dry-run`, then creates the project, bridge, certificate and login mapping. |
| `/lxc-tenant-remove EMAIL` | `sudo lxc-uictl tenant remove EMAIL` | Previews what will be destroyed, then needs the project name typed (`--confirm NAME`). |
| — | `sudo lxc-uictl network lan enable --range CIDR` | Puts a macvlan network on the host's LAN and a host shim to it. See [networking](networking.md). |
| — | `sudo lxc-uictl tenant lan EMAIL --grant` | Lets one tenant launch containers onto the LAN, from its own slice of the range. `--revoke` undoes it. |
| `/lxc-upgrade` | `sudo lxc-uictl upgrade` | Checks the new release's two signatures and SHA-256, verifies, replaces the binaries, verifies again, and rolls back on its own if a check that passed before fails after. |
| `lxc-ui-auditor` agent | reads logs and state | Reviews what changed and whether anything was edited by hand. Never writes. |

A tenant's project is named after the local part of its email: `alice@example.com` gets `alice`. When a second email shares that local part, such as `alice@example.org`, `tenant add` refuses it rather than put two people in one project. Pass `--project NAME` with another name to give it its own project, or with the existing name to share that project on purpose.

No Cloudflare token stays on the machine, so one step is always yours: adding an email to, or removing it from, the Access policy in Cloudflare Zero Trust. `lxc-uictl` prints it as a `todo` line, except for the first admin's email, which the installer already put in the policy it created. The order keeps that safe. When adding, the project exists before the email is allowed in. When removing, the app answers 403 to that person at once, whether or not the Access entry is gone yet.

## Images tenants can launch

The launch form offers the image aliases listed under `images` in `/etc/lxc-ui/config.json`, all from `images.linuxcontainers.org`; a tenant never chooses the server. A new install offers:

| Alias | Distribution |
|---|---|
| `ubuntu/24.04`, `ubuntu/26.04` | Ubuntu LTS |
| `debian/13` | Debian |
| `alpine/3.25` | Alpine Linux |
| `fedora/45` | Fedora |
| `archlinux` | Arch Linux |
| `rockylinux/10`, `almalinux/10` | Rocky Linux, AlmaLinux |
| `opensuse/16.1` | openSUSE Leap |

Each was launched as a tenant's container under the tenant policy (an isolated uid range, no nesting, no low-level options) on a Debian 13 host with Incus 7.0 and on an LXC UI OS host with Incus 7.7, both behind NAT and with a fixed address through cloud-init, and came up with its address, default route, DNS, outbound HTTPS and no failed units. The fixed addresses were tested on the tenant's bridge, not on a LAN. On first boot with a fixed address, cloud-init on Alpine and Arch reports that it could not create SSH host keys; nothing fails, and the warning is gone after a restart.

The list is the operator's to change. Edit `images`, then restart the app with `sudo systemctl restart lxc-ui.service`. An alias must exist on the image server, and for the LAN's fixed-address choice it must also have a `/cloud` variant, which `images.linuxcontainers.org` does not publish for every distribution (NixOS, for one, has none). Fedora, Alpine and Ubuntu's interim releases go out of support within about two years, so the list needs a new version now and then. Installs made before this list keep their own, unchanged.
