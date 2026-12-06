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
- **Every connection it makes is post-quantum.** See below.

## Post-quantum key exchange and signed releases

Traffic recorded today can be decrypted once a large quantum computer exists, so every network path lxc-ui owns uses a hybrid key exchange that combines a classical curve with ML-KEM (FIPS 203). A peer that cannot is refused; there is no classical fallback.

| Path | How |
|---|---|
| Every TLS client in `lxc-ui` and `lxc-uictl`: the Incus API on loopback (which is why Incus 7.0 or newer is required), Access's signing keys, the Cloudflare API, the public hostname (verify), release downloads | TLS 1.3 only, key exchange X25519MLKEM768, SecP256r1MLKEM768 or SecP384r1MLKEM1024 only (`internal/pqtls`). A second check after each handshake refuses anything else, whatever a later Go defaults to. |
| The tunnel to Cloudflare | `cloudflared` runs with `--protocol quic --post-quantum`, and its config says the same: QUIC over outbound UDP 7844 with hybrid ML-KEM, no fallback to HTTP/2 or to a classical exchange. The verify check on the Access redirect fails when the unit differs from the release, has a drop-in, or the config does not demand this. |
| Tailscale | 1.106 or newer, whose WireGuard handshake adds ML-KEM-768 (below). |
| Releases | Served from GitHub Pages, which negotiates X25519MLKEM768; `github.com` does not. `SHA256SUMS` is signed with ML-DSA-87 and with Ed25519, and both must verify. `lxc-uictl upgrade` checks both with Go's implementation; `install.sh` checks both with OpenSSL 3.5 or newer, and the Ed25519 one alone, saying so, on OpenSSL 3.0. Which release keys are trusted is set by a keyring that an offline root (SLH-DSA-SHA2-256s + Ed25519) signs; the newest keyring wins and an older one is never taken again. `lxc-uictl upgrade` uses the keyring built in, or a newer one a system tool has fetched and checked with OpenSSL 3.5 or newer and kept in `/var/lib/lxc-ui/keyring/` (the LXC UI distro does this daily); lxc-uictl itself checks only that kept file's Ed25519 root signature, since it neither embeds a third-party module nor runs commands. See [docs/release-interface.md](release-interface.md) and [docs/root-key.md](root-key.md). |

What this does not cover: Cloudflare Access signs its login tokens with RS256 and serves the browser a classical certificate; the browser's own TLS to Cloudflare is the browser's choice; Debian's and Ubuntu's package signatures (apt, Zabbly, Cloudflare's repository) are classical.

## What verify checks

`lxc-uictl verify` asks the system, not the agent. It reads procfs, cgroupfs, netlink, `/etc` and the Incus API directly, and compares each answer with a fixed expectation.

| Group | Checks |
|---|---|
| Edge | No TCP listener outside loopback except sshd and, when Tailscale runs, its peer API (see below). `lxc-ui.service` owns no TCP socket. nftables input policy is drop. The hostname without a session redirects to Access, reached over post-quantum TLS through a tunnel configured post-quantum only. |
| Identity | A request with no JWT, with a JWT signed by an unknown key, and with only an email header each get 403. |
| Privilege | `lxcui` has no groups, no sudo rule, no login shell. `http.sock` is 0660 `lxcui:cloudflared`. The Incus API is bound to 127.0.0.1 only. The systemd sandbox matches the release. |
| Tenancy | Two throwaway projects are built the way tenants are; one's certificate cannot read the other's container, create a privileged container, or attach host path `/`. Every tenant project is restricted. No two containers share a uid range. |
| Supply chain | Both binaries match the release manifest and embed no third-party module. The installed kit matches the release manifest. The manifest itself was checked against its two signatures when it was downloaded. |

### Tailscale

Tailscale is the one VPN an lxc-ui machine may run. tailscaled's WireGuard traffic is UDP and needs no exception, but in kernel mode it also opens its peer API, a TCP listener on each of the node's Tailscale addresses. The edge check lets that listener stay only in this shape, and fails otherwise:

- It is on one of this node's own Tailscale addresses (100.64.0.0/10 or fd7a:115c:a1e0::/48), at the port tailscaled itself reports for its peer API.
- It is held by `tailscaled.service` and nothing else, and is bound to `tailscale0` with `SO_BINDTODEVICE`, so the kernel does not answer it from the physical network. verify reads the binding over sock_diag, the interface `ss` uses.
- tailscaled is 1.106 or newer, the first release whose WireGuard handshake adds ML-KEM-768 to X25519. Both ends need 1.106 for the hybrid handshake; a tailnet policy posture of `node:tsVersion >= '1.106'` on grants to this host keeps older peers out.
- Tailscale SSH, the web client, Serve and Funnel are off. Each would let the tailnet, or with Funnel the internet, reach this host past sshd and Cloudflare Access, and most of them never show up as a kernel listener. Any field set in the serve config counts, including ones added in later releases.

verify reads these from tailscaled's local API on `/var/run/tailscale/tailscaled.sock`. When a tailscaled process runs and the local API does not answer, the check fails. Userspace networking mode, where the peer API listens on every address, is refused. When no tailscaled runs, none of this applies.

Audience, issuer and expiry handling of the token cannot be probed on a live host without Cloudflare's signing key. Those cases are unit tests that run with a test key when the binary is built.
