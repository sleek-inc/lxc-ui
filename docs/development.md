# Development

[Back to the README](../README.md)

```sh
scripts/check.sh              # empty go.sum, no os/exec, standard library only, no TCP listener in lxc-ui
go test ./...                 # unit, handler and verify tests, against a fake Incus daemon
bash tests/install_test.sh    # the installer, against stand-in commands in a scratch root
tests/live/run.sh debian:13   # a real install in a disposable container: systemd, Incus, apt, the firewall
shellcheck install.sh scripts/*.sh tests/install_test.sh tests/live/*.sh
scripts/release.sh v0.4.0     # reproducible build into dist/ with SHA256SUMS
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

The interface follows the LXC UI design system: `internal/web/static/bundle.css` is its stylesheet byte for byte, and `tokens.css` is generated from its `tokens.json`. It is dark-first and follows the operating system's light or dark setting. Its two typefaces, Inter and JetBrains Mono (Latin subsets, 79 KB together), are served from `/static/` so no request leaves the console's own origin; both are under the SIL Open Font License, whose text is in `internal/web/static/FONTS-LICENSE.txt`.
