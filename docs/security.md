# Security architecture

[Back to the README](../README.md)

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
