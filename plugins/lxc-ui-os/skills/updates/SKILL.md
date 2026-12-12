---
name: updates
description: Show, check, switch on or off, run or resume the opt-in updates of an LXC UI OS machine (Arch, Tailscale, cloudflared, LXC UI, distro tools), each run snapshotted and rolled back on a failed check.
argument-hint: "[machine-name] [status|check|set KEY=VALUE...|run|resume]"
---

Use the lxc-ui-os skill.

For the machine in `$ARGUMENTS` (if none was given, run `lxcos machines`; with one machine use it, otherwise ask which), with `lxcos run NAME lxcui-update ...`:

- **status** (the default): show the switches, the window and any pause, then explain them in a sentence or two.
- **check**: list the waiting updates. Changes nothing.
- **set**: switches are `arch`, `tailscale`, `cloudflared`, `lxc_ui` and `distro`, each `on` or `off`, plus `window="Sun 03:00"` (a day or `daily`, and a 24-hour time) and `reboot=never` or `reboot=tpm-only`. Say what the change means before you make it: a switch that is on is updated every week in the window. `reboot=tpm-only` lets a kernel update reboot the machine only when a TPM unlocks the disk; without a TPM the machine would wait at boot for the passphrase.
- **run**: one run now. Say first that it takes a btrfs snapshot, updates what is switched on, runs the 19 checks and the post-quantum checks, and rolls the whole run back and pauses if any fails. Run it only after the user says yes, then show every line.
- **resume**: only after the cause of the pause is understood and fixed. Show `status` first, say what failed, and resume only when the user says so.

LXC UI itself is upgraded only through this updater on LXC UI OS, never with `lxc-uictl upgrade`.
