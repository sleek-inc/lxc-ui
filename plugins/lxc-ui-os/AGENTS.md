# LXC UI OS with any coding agent

These are the instructions for an agent that is not Claude Code, or a Claude Code without plugins. Claude Code users get the same thing as a plugin:

```text
/plugin install lxc-ui-os --marketplace sleek-inc/lxc-ui
```

then `/lxc-ui-os:setup`. (On Claude Code before 2.1.275: `/plugin marketplace add sleek-inc/lxc-ui`, then `/plugin install lxc-ui-os@lxc-ui`.)

## For the agent

You are helping the user install LXC UI OS, an Arch Linux based image that installs LXC UI, from their own computer (Linux, macOS, or Windows with Git for Windows), and then run the installed machine over SSH.

1. Get the plugin's files. In a terminal (on Windows, Git Bash), run:

   ```sh
   git clone --depth 1 https://github.com/sleek-inc/lxc-ui "$HOME/.lxcui-os/src"
   ```

   If it is already there, update it with `git -C "$HOME/.lxcui-os/src" pull --ff-only`.

2. Read these two files in full before you do anything else, and follow them exactly. They are the same instructions the Claude Code plugin uses:

   - `$HOME/.lxcui-os/src/plugins/lxc-ui-os/skills/lxc-ui-os/SKILL.md`: what LXC UI OS is, the rules that always hold, and the answers file template.
   - `$HOME/.lxcui-os/src/plugins/lxc-ui-os/skills/setup/SKILL.md`: the install, step by step.

   For managing a machine afterwards, the other folders under `skills/` (`status`, `verify`, `tenant-add`, `tenant-remove`, `updates`) hold the steps for each task.

3. Wherever they say `lxcos`, run `bash "$HOME/.lxcui-os/src/plugins/lxc-ui-os/bin/lxcos"`. `${CLAUDE_PLUGIN_ROOT}` means `$HOME/.lxcui-os/src/plugins/lxc-ui-os`.

4. The Claude Code plugin has a hook that blocks reading the stick's `user-data`. You do not have it, so hold to rule 1 yourself: the secrets (Cloudflare token, Tailscale key, disk passphrase, key passphrases) are typed by the user into `lxcos secrets` and `lxcos unlock` in their own terminal, and never pass through you. Never read, print, search or copy `user-data` on a stick.

5. Flashing erases a disk. Have the user name the disk, repeat it back with its model and size, and wait for a clear yes before `lxcos flash`.

The official LXC UI website, with the LXC UI OS docs, is https://lxc-ui.sleek-inc.app/os/.
