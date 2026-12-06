# The offline root key

LXC UI releases are signed by a release key pair (ML-DSA-87 + Ed25519)
whose secret lives in the `release` environment of this repository. The
root is a second key pair that never touches a networked machine. Its only
job is to sign the **keyring**: the list of release key pairs that may sign
releases. With it, a release key can be replaced, or revoked if it leaks,
by publishing one signed file instead of shipping new binaries.

| | Algorithm | Public key | Signature |
|---|---|---|---|
| Root, post-quantum half | SLH-DSA-SHA2-256s (FIPS 205, hash-based) | 64 bytes | 29,792 bytes |
| Root, classical half | Ed25519 | 32 bytes | 64 bytes |

SLH-DSA rests only on the security of SHA-256, not on the lattice problems
behind ML-DSA, so a break in one does not break both the root and the
release key. Ed25519 is kept beside it so the root also stands if a flaw
turns up in SLH-DSA. Both signatures must verify, under the same root.

## How clients use it

- The root's public keys and the keyring current at release time are built
  into lxc-uictl (`internal/release/keys/`). The built-in keyring needs no
  check at run time: it is part of the signed release.
- Newer keyrings are served at `https://sleek-inc.github.io/lxc-ui/keyring/`.
  A system tool fetches them, checks both root signatures with OpenSSL 3.5
  or newer, and keeps the newest in `/var/lib/lxc-ui/keyring/` (root-owned).
  On the LXC UI distro that tool is `lxcui-keyring`, run daily and by the
  installer and updater. The highest serial wins and a lower serial is never
  taken again, so a keyring that drops a key revokes it for good on every
  machine that has seen it.
- `lxc-uictl upgrade` reads that kept keyring and uses it when its serial is
  above the built-in one. Go has no SLH-DSA, and lxc-uictl neither embeds a
  third-party module nor runs commands (`scripts/check.sh`), so it checks
  the kept file's Ed25519 root signature and its form, not its SLH-DSA
  signature, which the tool that kept it has checked. It never fetches or
  writes the keyring.
- Where nothing keeps a keyring (Debian and Ubuntu hosts installed with
  `install.sh`), the built-in keyring counts, and a revocation reaches the
  machine with the next lxc-ui release. Every release manifest still needs
  both of its signatures.

The keyring format and signature files are in `internal/release/root.go`
and in [release-interface.md](release-interface.md#keyring).

## What you need

- A machine you can take off the network, booted from the Arch LXC UI ISO
  (it has OpenSSL 4) or any Linux live system with OpenSSL 3.5 or newer.
  Unplug the cable and turn Wi-Fi off; the script refuses to run while the
  machine has a default route.
- Two USB sticks, kept in different places, and paper.
- A copy of `scripts/root-ceremony.sh` from this repository, and the current
  release public keys (`internal/release/keys/release-mldsa87.pub` and
  `release-ed25519.pub`, or your offline backup of them).
- A passphrase of at least 20 characters. Six random words is good. It
  protects both private keys (PKCS#8, scrypt N=16384 r=8 p=64, AES-256);
  unlocking takes about 2 seconds, which is also what each guess costs an
  attacker.

## First ceremony: make the root and sign keyring 1

On the offline machine, with stick 1 mounted at `/mnt/root1` and the release
public keys in `/mnt/root1/release-keys/`:

```sh
scripts/root-ceremony.sh init /mnt/root1/root
scripts/root-ceremony.sh keyring /mnt/root1/root 1 /mnt/root1/release-keys
scripts/root-ceremony.sh sign /mnt/root1/root
cp -a /mnt/root1/root /mnt/root2/          # the second stick
```

Write down the root fingerprint that `init` prints, and keep it with the
paper copy. For the paper copy, print or write out the two encrypted files
`root-slhdsa-sha2-256s.key.pem` and `root-ed25519.key.pem`: each is a few
hundred characters, and useless without the passphrase.

Then bring only these five public files to the repository, into
`internal/release/keys/` of both sleek-inc/lxc-ui and sleek-inc/lxc-ui-distro:

```
root-slhdsa-sha2-256s.pub  root-ed25519.pub
KEYRING  KEYRING.slhdsa.sig  KEYRING.ed25519.sig
```

Never copy the `*.key.pem` files anywhere but the two sticks.
`scripts/root-ceremony.sh verify internal/release/keys` checks both
signatures on any machine with OpenSSL 3.5 or newer (it needs no network
for `verify`), and `go run ./internal/release/releasetool keyring-verify
internal/release/keys` checks the Ed25519 one and that the build's
embedded root matches. The next lxc-ui release builds the root in.

## Rotating or revoking a release key

1. Make the new release key pair (`releasetool keygen`, as in
   [release-interface.md](release-interface.md#key-rotation)).
2. Offline, write the next keyring: `root-ceremony.sh keyring DIR N+1
   KEYDIR...`, naming every key pair that should stay trusted. Leave a
   leaked key out.
3. `root-ceremony.sh sign DIR`, then bring the three keyring files to
   `internal/release/keys/` of both repositories and merge. The release
   site picks up the keyring on its next build, and machines take it on
   their next `lxc-uictl upgrade`.

Serials only go up, and the root never signs two different keyrings with
one serial; clients refuse that.

## If the root itself is lost or leaks

There is no key above the root. Losing both sticks means no new keyring can
be signed: releases keep working with the keys already trusted, and a new
root ships only in a new release, which machines take because it is signed
by a trusted release key. A leaked root is the same, but urgent: make a new
root, ship it in a release, and treat the old one as hostile.
