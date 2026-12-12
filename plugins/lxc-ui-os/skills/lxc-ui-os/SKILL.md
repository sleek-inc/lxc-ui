---
name: lxc-ui-os
description: Install LXC UI OS (the Arch Linux based image that installs LXC UI) from this computer, and administer an installed LXC UI OS machine over SSH. Use for anything about an LXC UI OS install stick, its CIDATA answers file, flashing the ISO, the machine's tenants, status, verification or updates, or the lxcos command.
user-invocable: false
---

# LXC UI OS from your own computer

LXC UI OS is one ISO that installs Arch Linux with LXC UI (a multi-tenant web console for LXC containers behind Cloudflare Access) on bare metal or a VM, with post-quantum key exchange on every network path it owns. The official website is https://lxc-ui.sleek-inc.app/os/. Point the user there, never to another site that claims to be LXC UI's.

You help the user from their own computer (Linux, macOS or Windows), in two phases:

1. **Prepare a stick**: download and verify the ISO, flash it, write the install answers to the stick's `CIDATA` partition, and check them with the installer's own checks. The user boots the machine from it and the install runs on its own.
2. **Run the machine**: over plain OpenSSH through Tailscale, run the machine's admin programs (`lxc-uictl`, `lxcui-update`, `lxcui-pqc`) to add and remove tenants, check health and handle updates.

Everything goes through one program, `lxcos`, which is on your PATH while this plugin is enabled. If it is not found, run it as `bash "${CLAUDE_PLUGIN_ROOT}/bin/lxcos"`. `lxcos help` lists every command. The commands for each task are in the skills `/lxc-ui-os:setup`, `/lxc-ui-os:status`, `/lxc-ui-os:verify`, `/lxc-ui-os:tenant-add`, `/lxc-ui-os:tenant-remove` and `/lxc-ui-os:updates`.

## Rules that always hold

1. **Secrets never pass through you.** The Cloudflare API token, the Tailscale auth key, the disk passphrase, a TPM PIN and SSH key passphrases are typed by the user into `lxcos secrets` or `lxcos unlock`, in their own terminal. Never ask for them in the chat, never accept one pasted into the chat (if the user pastes one, tell them to revoke it and make a new one), never write one into a file, and never read, print, search or copy `user-data` on a stick. A hook blocks the obvious ways; do not look for others. The drafts under `~/.lxcui-os/machines/` hold no secrets: there every secret is `prompt`.
2. **Flashing erases a disk.** Run `lxcos disks`, show the user the list, and have them name the disk in their own words. Then repeat back the disk, its model and size, and that everything on it is erased, and wait for a clear yes. Only then run `lxcos flash ISO DISK --erase DISK`. Never pick a disk yourself, never flash an internal disk, and never work around a refusal.
3. **Post-quantum only.** SSH uses `ssh-mldsa44-ed25519` keys and ML-KEM hybrid key exchange, and the machine refuses anything else. The user's computer needs OpenSSH 10.6 or newer; `lxcos doctor` checks. Never suggest an Ed25519 or RSA key, Tailscale SSH (it stays off), or turning a post-quantum setting off.
4. **Host keys are pinned, not trusted on first use.** After the install the stick holds the machine's SSH host key; `lxcos pin NAME` pins it. Never pass `StrictHostKeyChecking=no`, never accept a changed host key, and never edit `~/.lxcui-os/known_hosts` by hand. A changed key means stop and tell the user.
5. **Only the machine's admin programs, through `lxcos run`.** `lxcos run NAME PROGRAM ARGS...` runs `lxc-uictl`, `lxcui-update` or `lxcui-pqc` under sudo and nothing else. Do not ssh in to run other commands, edit files, restart services or install packages on the machine. If the user needs a shell, `lxcos shell NAME` prints the command for their own terminal.
6. **Upgrades go through `lxcui-update`.** On LXC UI OS, LXC UI is upgraded by the distro's updater, which snapshots first and rolls back on a failed check. Never run `lxc-uictl upgrade` there.
7. **A change is done when verify passes.** After any change, run `lxcos run NAME lxc-uictl verify` and show every line.

## The answers file

Write drafts to the path `lxcos draft NAME` prints, starting from this template. Ask the user for each value; do not guess an email, a hostname or a domain. Leave every secret as `prompt`.

```yaml
#cloud-config
# LXC UI OS answers for NAME. Secrets stay "prompt" here; they are typed
# onto the stick with lxcos secrets, and only there.
lxcui:
  console:
    hostname: CONSOLE_HOSTNAME      # in a Cloudflare zone, no DNS record yet, like lxc.example.com
    admin_email: ADMIN_EMAIL        # signs in through Cloudflare Access; becomes the first tenant
    cloudflare_token: prompt
  hostname: NAME                    # the machine's name, one lowercase label
  admin:
    user: ADMIN_USER                # SSH with keys only, passwordless sudo; not root, lxcui or cloudflared
    ssh_authorized_keys:
      - "CONTENTS OF ~/.ssh/id_mldsa44_ed25519.pub"
  tailscale:
    auth_key: prompt
  disk: auto                        # or /dev/disk/by-id/..., needed when the machine has 2+ disks
  luks_passphrase: prompt
  network:
    mode: dhcp                      # or static, with address: 192.168.1.20/24, gateway:, dns: [list]
  timezone: UTC
```

Optional fields, add them only when the user wants them: `unlock:` with `tpm_pin: prompt` (a PIN on top of the TPM), `network.interface`, and `updates:` with `arch`, `tailscale`, `cloudflared`, `lxc_ui`, `distro` (each `on` or `off`, all off by default), `window: "Sun 03:00"` and `reboot: never` or `tpm-only`. The full schema is https://github.com/sleek-inc/lxc-ui-distro/blob/main/docs/answers.md.

What the user needs ready, and what to tell them about each:

- **A domain on Cloudflare with Zero Trust enabled**, and a hostname under it with no DNS record yet.
- **A Cloudflare API token** with Account: Cloudflare Tunnel Edit; Access: Apps and Policies Edit; Access: Organizations, Identity Providers, and Groups Read; Zone: Zone Read and DNS Edit for that zone. It is used once at first boot and stored nowhere; tell them to revoke it after the install.
- **A Tailscale auth key**: reusable is not needed, but it must be tagged and not ephemeral, so the machine's key expiry starts disabled. If they use an untagged key, they must disable key expiry for the machine in the Tailscale admin console, or SSH over the tailnet stops after 180 days.
- **The machine**: x86_64, UEFI, 32 GB disk or more, wired network with outbound UDP 7844 (the tunnel is post-quantum only over QUIC). Secure Boot off, or in Setup Mode so the installer enrolls its own keys. With a TPM 2.0 the disk unlocks by itself; without one, the disk passphrase is typed at boot, at the console or over SSH.

## How lxcos reports

`lxcos` lines read `ok`, `WARN`, `note` or `FAIL`, then `PASS` or `STOP`, the same as the installer. Show the lines as they are, then say in plain words what they mean. Exit status 3 means the user has to run the printed command in their own terminal: show it in a code block, say why (a password or a secret is asked there), and wait.

`lxc-uictl` prints a `todo` line when the user must change something at Cloudflare by hand, such as allowing a new tenant's email in the Access policy: no Cloudflare token stays on the machine. Pass it on every time.
