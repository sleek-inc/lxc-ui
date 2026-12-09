#!/usr/bin/env bash
#
# The first root ceremony in one command, on a Mac or a Linux machine with
# OpenSSL 3.5 or newer:
#
#   bash root-first.sh REV
#
# REV is the lxc-ui commit this script came from. While online, it fetches
# scripts/root-ceremony.sh at REV and the current release public keys, and
# checks both against the hashes below and the release key fingerprint. Then
# it waits until the machine is offline (Wi-Fi off, cables out, VPN apps
# quit), moves any earlier ~/lxc-ui-root and ~/lxc-ui-root-public aside, and
# runs root-ceremony.sh first: the root's two encrypted private keys go to
# ~/lxc-ui-root and the five public files to ~/lxc-ui-root-public. The
# passphrase is typed twice. docs/root-key.md has the background.
set -euo pipefail
umask 077

REPO="https://raw.githubusercontent.com/sleek-inc/lxc-ui"
# scripts/root-ceremony.sh as of this commit.
CEREMONY_SHA256="b42d39e3908312369c8d13c758bf338c8e841aaff5dc2f147d7640032cc8ffe3"
# The release key pair keyring 1 lists, from main at the v0.4.0 work.
KEYS_REV="b5fe0da0c187ec285d823edeba25b8b1002d73c0"
MLDSA_SHA256="b184264c4e118075f3c751abb22c35185a068b289840865ebfa4734ae4303f1f"
ED_SHA256="fb6a3464fc13459805f08d0065962e417136a0d0c22ab3af8312f55cbeca4624"
RELEASE_FP="e19ac144155558a3adb329faaf2143ae"

ROOT_DIR="${HOME}/lxc-ui-root"
PUB_DIR="${HOME}/lxc-ui-root-public"

die() { echo "root-first: $*" >&2; exit 1; }
say() { printf '\n== %s\n' "$*"; }
sha256() { if command -v sha256sum >/dev/null; then sha256sum; else shasum -a 256; fi; }
hash_of() { sha256 <"$1" | cut -c1-64; }

[[ $# -eq 1 && "$1" =~ ^[0-9a-f]{40}$ ]] || die "usage: bash root-first.sh REV (the 40-character lxc-ui commit)"
rev="$1"

say "Finding an OpenSSL that can make SLH-DSA keys"
found=""
candidates=("${OPENSSL:-}")
if command -v brew >/dev/null; then
	for f in openssl@4 openssl@3 openssl; do
		candidates+=("$(brew --prefix "${f}" 2>/dev/null)/bin/openssl")
	done
fi
candidates+=(/opt/homebrew/bin/openssl /usr/local/bin/openssl /usr/bin/openssl "$(command -v openssl || true)")
for c in "${candidates[@]}"; do
	if [[ -n "${c}" && -x "${c}" ]] && "${c}" list -signature-algorithms 2>/dev/null | grep -q SLH-DSA-SHA2-256s; then
		found="${c}"
		break
	fi
done
[[ -n "${found}" ]] || die "no OpenSSL 3.5 or newer found. On a Mac: brew install openssl, then run this again."
export OPENSSL="${found}"
echo "using ${OPENSSL} ($("${OPENSSL}" version))"

say "Fetching the ceremony script and the release public keys (Wi-Fi must be on)"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
mkdir "${work}/keys"
get() { curl -fsSL --retry 3 -o "$2" "$1" || die "could not download $1. Is Wi-Fi on?"; }
get "${REPO}/${rev}/scripts/root-ceremony.sh" "${work}/root-ceremony.sh"
get "${REPO}/${KEYS_REV}/internal/release/keys/release-mldsa87.pub" "${work}/keys/release-mldsa87.pub"
get "${REPO}/${KEYS_REV}/internal/release/keys/release-ed25519.pub" "${work}/keys/release-ed25519.pub"
[[ "$(hash_of "${work}/root-ceremony.sh")" == "${CEREMONY_SHA256}" ]] || die "root-ceremony.sh does not match its hash; stop"
[[ "$(hash_of "${work}/keys/release-mldsa87.pub")" == "${MLDSA_SHA256}" ]] || die "release-mldsa87.pub does not match its hash; stop"
[[ "$(hash_of "${work}/keys/release-ed25519.pub")" == "${ED_SHA256}" ]] || die "release-ed25519.pub does not match its hash; stop"
fp="$(cat "${work}/keys/release-mldsa87.pub" "${work}/keys/release-ed25519.pub" | sha256 | cut -c1-32)"
[[ "${fp}" == "${RELEASE_FP}" ]] || die "release key fingerprint is ${fp}, not ${RELEASE_FP}; stop"
echo "ok: ceremony script and release key ${RELEASE_FP} checked"

say "Now turn Wi-Fi off, unplug network cables, and quit any VPN app"
echo "Waiting until this machine is offline..."
until bash "${work}/root-ceremony.sh" offline >/dev/null 2>&1; do
	sleep 2
done
echo "offline"

stamp="$(date +%Y%m%d-%H%M%S)"
for d in "${ROOT_DIR}" "${PUB_DIR}"; do
	if [[ -e "${d}" ]]; then
		mv "${d}" "${d}.old-${stamp}"
		echo "moved the earlier ${d} to ${d}.old-${stamp}"
	fi
done

say "Making the root. Choose a passphrase of six random words; you type it twice."
bash "${work}/root-ceremony.sh" first "${ROOT_DIR}" "${PUB_DIR}" "${work}/keys"

root_fp="$(cat "${ROOT_DIR}/root-slhdsa-sha2-256s.pub" "${ROOT_DIR}/root-ed25519.pub" | sha256 | cut -c1-32)"
cat <<EOF

== Done

Root fingerprint: ${root_fp}   (write it down)

Next:
  1. Copy ${ROOT_DIR} to two USB sticks, and keep them in different places.
  2. Delete ${ROOT_DIR} from this machine.
  3. Send the five files in ${PUB_DIR}. They are public.
  4. Keep the passphrase on paper, away from the sticks.

You can turn Wi-Fi back on.
EOF
