# LXC UI OS plugin for Claude Code

Install [LXC UI OS](https://lxc-ui.sleek-inc.app/os/) on a machine from your own computer, then run that machine from Claude Code over post-quantum SSH. Linux, macOS and Windows.

```text
/plugin install lxc-ui-os --marketplace sleek-inc/lxc-ui
/lxc-ui-os:setup lab01
```

On Claude Code before 2.1.275, add the marketplace first: `/plugin marketplace add sleek-inc/lxc-ui`, then `/plugin install lxc-ui-os@lxc-ui`. Another coding agent can follow [AGENTS.md](AGENTS.md) instead.

## What it does

| Skill | What happens |
|---|---|
| `/lxc-ui-os:setup NAME` | Checks your tools, makes your `ssh-mldsa44-ed25519` key, writes the install answers with you and checks them with the installer's own checks, downloads the latest ISO and verifies it to the offline root key, flashes a USB stick and reads it back, copies the answers to the stick's `CIDATA` partition, and after the install pins the machine's SSH host key. |
| `/lxc-ui-os:status [NAME]` | `lxc-uictl status` and `lxcui-update status` on the machine. Reads only. |
| `/lxc-ui-os:verify [NAME]` | LXC UI's 19 checks and the post-quantum policy check, with the matching repair when one fails. |
| `/lxc-ui-os:tenant-add EMAIL [NAME]` | Previews, then gives a person their own restricted project, network and certificate. |
| `/lxc-ui-os:tenant-remove EMAIL [NAME]` | Previews what is destroyed, then needs the project name typed. Only you can start it. |
| `/lxc-ui-os:updates [NAME] ...` | The opt-in updates: status, check, switches, a run (snapshot, update, verify, roll back on failure), resume. |

All of it runs through one script, [`bin/lxcos`](bin/lxcos) (`lxcos help`), which you can also run yourself.

## What stays with you

- **Secrets.** The Cloudflare API token, the Tailscale auth key and the disk passphrase never pass through the agent. You type them into `lxcos secrets` in your own terminal, hidden; it writes them straight into `user-data` on the stick, and the installer removes them from the stick once the system has them. The drafts on your computer keep every secret as `prompt`. A hook stops the agent from reading the stick's `user-data`.
- **Which disk is erased.** The agent lists external disks only, you name the one to flash, and your system asks for your password (macOS), UAC (Windows) or `sudo`/polkit (Linux) before anything is written.
- **Your key's passphrase.** With a passphrase on your SSH key, `lxcos unlock` loads it into an agent once per login, in your terminal.

## The machine, over SSH

The machine has no inbound port but SSH, reached through Tailscale with plain OpenSSH (Tailscale SSH stays off). Connections use ML-KEM hybrid key exchange and `ssh-mldsa44-ed25519` keys only, from `~/.lxcui-os/ssh_config`. The host key is pinned from the stick after the install (`lxcos pin`), so the first connection is not trust on first use. `lxcos run` runs only the machine's admin programs, `lxc-uictl`, `lxcui-update` and `lxcui-pqc`, under sudo, with every argument quoted for the remote shell. `lxcos shell NAME` prints the command for an interactive shell in your own terminal.

## What your computer needs

| | OpenSSH 10.6+ (`ssh-mldsa44-ed25519`) | OpenSSL 3.5+ (to verify releases) | Writes the stick with |
|---|---|---|---|
| macOS | `brew install openssh` (macOS's own is 9.9) | `brew install openssl@3` | `dd` to the raw disk, after the macOS password dialog |
| Windows | Git for Windows 2.56.0(3) or newer (OpenSSH 10.6p1), which Claude Code uses as its shell; Windows' own OpenSSH is older | Git for Windows (OpenSSL 3.5) | PowerShell after UAC, writing the first MiB last so Windows does not mount the new partitions mid-write |
| Linux | Your distribution's if it is 10.6 or newer (`ssh -V`; Arch is), else Homebrew's: `brew install openssh` | Your distribution's if it is 3.5 or newer (`openssl version`), else `brew install openssl@3` | `dd` with `sudo`, or the desktop's polkit prompt |

`lxcos doctor` checks all of it and names the install command for your system. The answers checker, `lxcui-check`, is downloaded from the latest LXC UI OS release and verified like the ISO; it needs LXC UI OS v0.1.9 or newer, as does pinning the host key from the stick.

## Status

Tested on Linux with OpenSSH 10.6p1 and OpenSSL 3.5.9: flashing a stand-in disk with read-back, the answers checks, `lxcos secrets` with hidden typing (no secret in the transcript), pinning, post-quantum SSH to an OpenSSH 10.6 server, the key agent, and argument quoting on the remote side. The macOS and Windows paths of `disks`, `flash` and `cidata` are written to those systems' tools but have not been run on them yet.
