# Release interface

How a release of lxc-ui is published, and how to fetch and verify one
without lxc-uictl. `install.sh`, `lxc-uictl upgrade` and the lxc-ui Arch
distribution all follow this document. Everything here holds from v0.3.0.

## Where releases are

Releases are served by GitHub Pages at `https://sleek-inc.github.io/lxc-ui/`.
That host negotiates TLS 1.3 with hybrid X25519MLKEM768 key exchange;
`github.com` and `api.github.com` do not (measured 2026-12-05), so neither is
used for downloads or for finding the latest release.

| URL | What it is |
|---|---|
| `https://sleek-inc.github.io/lxc-ui/latest` | The newest release's tag on one line, such as `v0.3.0\n`. |
| `https://sleek-inc.github.io/lxc-ui/releases/<tag>/<asset>` | One asset of one release. |
| `https://sleek-inc.github.io/lxc-ui/install.sh` | The newest release's installer (the same file as under `releases/<tag>/`). |
| `https://sleek-inc.github.io/lxc-ui/keys/release-mldsa87.pub` | The ML-DSA-87 release public key, raw (2592 bytes). For reference only. |
| `https://sleek-inc.github.io/lxc-ui/keys/release-ed25519.pub` | The Ed25519 release public key, raw (32 bytes). For reference only. |

Trust comes from a copy of the keys you already hold (built into lxc-uictl,
written into `install.sh`, baked into the distribution's ISO), never from the
copies on the site.

Assets of a release:

| Asset | |
|---|---|
| `SHA256SUMS` | The manifest. |
| `SHA256SUMS.mldsa87.sig` | ML-DSA-87 signature over `SHA256SUMS`. |
| `SHA256SUMS.ed25519.sig` | Ed25519 signature over `SHA256SUMS`. |
| `lxc-ui_linux_amd64`, `lxc-ui_linux_arm64` | The web app. |
| `lxc-uictl_linux_amd64`, `lxc-uictl_linux_arm64` | The admin tool. |
| `lxc-ui-kit.tar.gz` | `kit/` (Claude Code kit) and `deploy/` (systemd units, firewall template, Incus preseed). |
| `install.sh` | The Debian/Ubuntu installer pinned to this tag. |

The site keeps the ten newest signed releases. Releases before v0.3.0 are
unsigned and are not on it. Every release, signed or not, also stays on
GitHub Releases, which is the archive; the site is rebuilt from it by
`.github/workflows/pages.yml`, which verifies each release before
publishing it.

## SHA256SUMS

One `<sha256 in lowercase hex>  <name>` line per entry, two spaces between,
sorted as `sha256sum` prints them, LF line endings. The format is the same as
up to v0.2.3, with one more line:

- each top-level asset except the signatures and `SHA256SUMS` itself;
- each file inside `lxc-ui-kit.tar.gz`, named `kit/…` or `deploy/…`;
- exactly one line named `release`, whose hash is the SHA-256 of the tag
  followed by a newline (`printf 'v0.3.0\n' | sha256sum`).

The `release` line ties the manifest to its tag. A verifier **must** check it
against the tag it meant to fetch: otherwise an older release, validly
signed, could be served under a newer tag or under `latest`.

## Signatures

Both signatures are over the exact bytes of `SHA256SUMS`, and **both must
verify**, under the same key pair. Neither is armoured; each file is the raw
signature.

| File | Algorithm | Size |
|---|---|---|
| `SHA256SUMS.mldsa87.sig` | ML-DSA-87 (FIPS 204), pure (not HashML-DSA), context string `sleek-inc/release/v1` | 4627 bytes |
| `SHA256SUMS.ed25519.sig` | Ed25519 (RFC 8032), pure, no context | 64 bytes |

ML-DSA-87 is the post-quantum half. Ed25519 keeps releases safe should a flaw
turn up in ML-DSA. They are produced by `internal/release/releasetool sign` in
the release workflow, with Go's `crypto/mldsa` and `crypto/ed25519`.

Public keys are raw: 2592 bytes of ML-DSA-87 public key (FIPS 204 encoding)
and 32 bytes of Ed25519 public key. They are `internal/release/keys/` in this
repository. Current key pair fingerprint (first 16 bytes of SHA-256 over the
ML-DSA key followed by the Ed25519 key):

```
e19ac144155558a3adb329faaf2143ae
```

```
sha256sum release-mldsa87.pub release-ed25519.pub
```

prints the hashes to compare with the copies in this repository at a tag.

### Verifying with OpenSSL

OpenSSL 3.5 or newer verifies both. OpenSSL reads keys as DER
SubjectPublicKeyInfo, which for these two is a fixed header followed by the
raw key:

| Key | SPKI header (hex) |
|---|---|
| ML-DSA-87 | `30820a32300b060960864801650304031303820a2100` |
| Ed25519 | `302a300506032b6570032100` |

```sh
tag=v0.3.0
base=https://sleek-inc.github.io/lxc-ui/releases/$tag
for f in SHA256SUMS SHA256SUMS.mldsa87.sig SHA256SUMS.ed25519.sig; do
  curl --fail --proto '=https' --tlsv1.3 --curves X25519MLKEM768 -sSLo "$f" "$base/$f"
done

{ printf '30820a32300b060960864801650304031303820a2100' | xxd -r -p; cat release-mldsa87.pub; } >mldsa87.der
{ printf '302a300506032b6570032100' | xxd -r -p; cat release-ed25519.pub; } >ed25519.der

openssl pkeyutl -verify -pubin -keyform DER -inkey mldsa87.der -rawin -in SHA256SUMS \
  -sigfile SHA256SUMS.mldsa87.sig -pkeyopt context-string:sleek-inc/release/v1
openssl pkeyutl -verify -pubin -keyform DER -inkey ed25519.der -rawin -in SHA256SUMS \
  -sigfile SHA256SUMS.ed25519.sig

# The manifest names this tag, exactly once.
test "$(grep -c '  release$' SHA256SUMS)" -eq 1
grep -qx "$(printf '%s\n' "$tag" | sha256sum | cut -c1-64)  release" SHA256SUMS

# Then each asset against the manifest.
curl --fail --proto '=https' --tlsv1.3 --curves X25519MLKEM768 -sSLO "$base/lxc-ui_linux_amd64"
grep '  lxc-ui_linux_amd64$' SHA256SUMS | sha256sum --check --strict
```

Each `openssl` command prints `Signature Verified Successfully` and exits 0,
or exits 1. Checked on 2026-12-05 with OpenSSL 3.5.5 against signatures made
by Go 1.27's `crypto/mldsa`.

### Verifying with Go

```go
import "github.com/sleek-inc/lxc-ui/internal/release" // or copy its Verify

err := release.Verify(release.Trusted(), tag, sums, mldsaSig, edSig)
```

### What install.sh does

`install.sh` checks the `release` line and both signatures with the
system's `openssl`. OpenSSL 3.0 (Ubuntu 24.04, Debian 12) cannot read an
ML-DSA key: there the installer checks the Ed25519 signature only and says
so in its output. Debian 13 ships OpenSSL 3.5 and checks both. `lxc-uictl
upgrade` always checks both, with Go's own implementation.

## Key rotation

`release.Trusted()` is a list. A new key pair is added to it, and to
`install.sh`, in one release, and used for signing from the next. The old
pair is removed once no supported release is signed with it.

The private key lives only in the `LXCUI_RELEASE_SIGNING_KEY` secret of the
repository's `release` environment, in the text form
`lxc-ui-release-key-v1 <base64 of the 32-byte ML-DSA-87 seed and the 32-byte Ed25519 seed>`.
