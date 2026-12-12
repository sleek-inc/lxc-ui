---
name: setup
description: Install LXC UI OS on a machine, step by step from this computer - check the tools, make the SSH key, write and check the answers, download and verify the ISO, flash a USB stick, put the answers and secrets on it, then pin the machine's host key after the install.
argument-hint: "[machine-name]"
---

Use the lxc-ui-os skill: its rules hold throughout.

Install LXC UI OS on the machine `$ARGUMENTS` (if no name was given, ask for one: one lowercase label, like `lab01`). Go one step at a time, say what each step does before it runs, and stop at the first failure: show the output and help fix that one thing.

Keep the user's turns few. Ask for all the plain answers of step 3 in one message, and keep the two things they must run themselves (steps 2 and 6) to one short line each.

1. **This computer.** Run `lxcos doctor`. For a `FAIL` on OpenSSH or OpenSSL, give the one install command it names for this system and wait. A `note` about the key passphrase is fine for now.

2. **The SSH key.** If doctor reports no key, ask whether the user wants a passphrase on it (recommended: then they unlock it once per login with `lxcos unlock`). With a passphrase, run `lxcos key` and show the command it prints, for their own terminal; wait until they say it is done. Without one, run `lxcos key --no-passphrase`. Either way, end with `lxcos key` to print the public key.

3. **The answers.** Ask in one message for: the console hostname (under a Cloudflare zone with Zero Trust, no DNS record yet), the first admin's email, the admin user name for SSH, DHCP or a static address (then address with prefix, gateway and DNS servers), the time zone, and whether the machine has more than one disk (then its `/dev/disk/by-id/...` name; otherwise `auto`). Mention the optional automatic updates (all off by default) once. Also say what they will need ready for step 6: the Cloudflare API token with its permissions, a tagged non-ephemeral Tailscale auth key, and a disk passphrase of 12 characters or more. Do not ask for those here.
   Write the draft from the template in the lxc-ui-os skill to the path `lxcos draft NAME` prints, with the public key from step 2, every secret left as `prompt`. Run `lxcos check DRAFT`. The three `WARN console` lines for the secrets are expected at this point; anything `FAIL` is not, so fix the draft and check again.

4. **The ISO.** Run `lxcos iso`. It downloads the latest release (about 1 GB) and verifies it from the offline root key down; the root fingerprint is `42792a8affe7fc31d48d841640c15ab9`. It prints the ISO's path. If it fails, do not use the ISO.

5. **The stick.** Ask the user to plug in the USB stick (2 GB or more; everything on it is erased). Run `lxcos disks` and show the list. Follow rule 2 of the lxc-ui-os skill to the letter, then run `lxcos flash ISO DISK --erase DISK`. The system asks for an admin password or a UAC confirmation; tell the user before you run it. If it exits with status 3, show the printed command for their terminal and wait. It ends by reading the stick back and comparing it with the ISO.
   Then run `lxcos cidata` (on Windows, give the new drive letter a few seconds and run it again if needed), and `lxcos stick NAME` to copy the draft onto the stick.

6. **The secrets.** Show the user the one line `lxcos stick` printed, for their own terminal, and explain: it asks for the Cloudflare token, the Tailscale key and the disk passphrase with hidden typing, writes them straight into `user-data` on the stick, then runs the installer's checks including a live check of the token against Cloudflare. You never see the secrets. Wait until they report `PASS`. If they report a `FAIL`, help with that line; to type the secrets again, run `lxcos stick NAME` once they have deleted the stick's `user-data` themselves.

7. **Boot.** Tell them: eject the stick, boot the machine from it in UEFI mode (Secure Boot off, or in Setup Mode), and walk away; the install and first boot run on their own and take a while (packages, LXC UI and the 19 checks). Without a TPM, the machine asks for the disk passphrase at every boot. Ask them to put the stick back into this computer once the machine has rebooted into the installed system and joined their tailnet, and to keep it safe: it holds no secrets any more, but it records the machine's setup.

8. **Pin and connect.** With the stick back in, run `lxcos pin NAME`. If the machine's Tailscale name is not NAME, run `lxcos add NAME TAILSCALE-NAME USER`. Then `lxcos run NAME lxc-uictl status` and `lxcos run NAME lxc-uictl verify`. If the connection fails, check in this order: is the machine on the tailnet (`tailscale status` on this computer), is the key loaded (`lxcos doctor`; with a passphrase, `lxcos unlock` in their terminal), and is the host key the pinned one (never override it).

9. **Wrap up.** Remind the user to revoke the Cloudflare API token now, to open `https://CONSOLE_HOSTNAME` and sign in through Cloudflare Access with the admin email, and that more people are added with `/lxc-ui-os:tenant-add`.
