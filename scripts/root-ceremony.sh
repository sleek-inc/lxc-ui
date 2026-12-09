#!/usr/bin/env bash
#
# The offline root key ceremony. Run it on a machine with no network: boot
# the Arch LXC UI ISO (or any Linux with OpenSSL 3.5 or newer) with the
# cable out and Wi-Fi off, and keep DIR on a USB stick. docs/root-key.md is
# the whole procedure. It also runs on macOS with OpenSSL 3.5 or newer
# (Homebrew; set OPENSSL to its path) and Wi-Fi off.
#
#   scripts/root-ceremony.sh init DIR
#       makes the root: an SLH-DSA-SHA2-256s key and an Ed25519 key, each
#       encrypted with one passphrase (PKCS#8, scrypt, AES-256), and their
#       raw public keys. Prints the root fingerprint.
#   scripts/root-ceremony.sh keyring DIR SERIAL KEYDIR...
#       writes DIR/KEYRING listing the release key pair in each KEYDIR
#       (release-mldsa87.pub, release-ed25519.pub). Same format as
#       releasetool keyring-new.
#   scripts/root-ceremony.sh sign DIR
#       signs DIR/KEYRING with both root keys and checks both signatures.
#   scripts/root-ceremony.sh verify DIR
#       checks both signatures on DIR/KEYRING and prints what it lists.
#   scripts/root-ceremony.sh first DIR PUBDIR KEYDIR...
#       the first ceremony in one go, with the passphrase typed twice: init
#       DIR, keyring 1 of the pairs in KEYDIR, sign, and copy the five
#       public files to PUBDIR. scripts/root-first.sh wraps it.
#   scripts/root-ceremony.sh offline
#       exits 0 when this machine counts as offline, else says why.
#
# Only these leave the stick: root-slhdsa-sha2-256s.pub, root-ed25519.pub,
# KEYRING, KEYRING.slhdsa.sig, KEYRING.ed25519.sig. The two *.key.pem files
# never do.
set -euo pipefail
umask 077

OPENSSL="${OPENSSL:-openssl}"
PASS=""
PUBLIC_FILES="root-slhdsa-sha2-256s.pub root-ed25519.pub KEYRING KEYRING.slhdsa.sig KEYRING.ed25519.sig"
CONTEXT="sleek-inc/keyring/v1"
HEADER="sleek-inc release keyring v1"
SLH_KEY="root-slhdsa-sha2-256s.key.pem"
ED_KEY="root-ed25519.key.pem"
SLH_PUB="root-slhdsa-sha2-256s.pub"
ED_PUB="root-ed25519.pub"
# DER SubjectPublicKeyInfo prefixes: RFC 9909 for SLH-DSA-SHA2-256s (OID
# 2.16.840.1.101.3.4.3.24), RFC 8410 for Ed25519.
SLH_SPKI="3050300b0609608648016503040318034100"
ED_SPKI="302a300506032b6570032100"

die() { echo "root-ceremony: $*" >&2; exit 1; }

# need_offline refuses while the machine can reach a network. On Linux:
# while it has a default route. On macOS, where the system keeps
# interface-scoped default routes on its own utun interfaces even with every
# network off, it refuses while any interface holds an address other than
# loopback or link-local, and names it.
need_offline() {
	if [[ "$(uname -s)" == Darwin ]]; then
		local held
		held="$(ifconfig | awk '
			/^[^ \t]/ { iface = $1; sub(":$", "", iface) }
			$1 == "inet" && $2 !~ /^127\./ && $2 !~ /^169\.254\./ { print "  " iface " " $2 }
			$1 == "inet6" && $2 !~ /^::1$/ && $2 !~ /^fe80:/ { print "  " iface " " $2 }')"
		[[ -z "${held}" ]] || die "this Mac is still on a network:"$'\n'"${held}"$'\n'"Turn off Wi-Fi, unplug cables, and quit any VPN app (Tailscale, WARP), then run this again."
		return 0
	fi
	command -v ip >/dev/null || die "no ip command, so this script cannot tell whether the machine is offline"
	if [[ -n "$(ip -4 route show default 2>/dev/null)$(ip -6 route show default 2>/dev/null)" ]]; then
		die "this machine has a default route. Unplug the network and turn off Wi-Fi first."
	fi
}

need_openssl() {
	"${OPENSSL}" list -signature-algorithms 2>/dev/null | grep -q 'SLH-DSA-SHA2-256s' ||
		die "$("${OPENSSL}" version 2>/dev/null || echo openssl) cannot make SLH-DSA keys; OpenSSL 3.5 or newer can."
}

# Portable helpers: the script runs on Linux and on macOS (bash 3.2, BSD
# tools). The passphrase reaches openssl on fd 3 through a pipe (process
# substitution); a here-string would put it in a temporary file on bash
# before 5.1.
hex() { od -An -v -tx1 | tr -d ' \n'; }
fsize() { wc -c <"$1" | tr -d ' '; }
b64() { base64 <"$1" | tr -d '\n'; }
sha256() { if command -v sha256sum >/dev/null; then sha256sum; else shasum -a 256; fi; }
unhex() {
	local i
	for ((i = 0; i < ${#1}; i += 2)); do printf '%b' "\\x${1:i:2}"; done
}

# pubkey DIR KEYFILE PREFIX SIZE OUT: the raw public key of an encrypted
# private key, after checking its DER prefix.
pubkey() {
	local dir="$1" key="$2" prefix="$3" size="$4" out="$5" der
	der="$(mktemp)"
	"${OPENSSL}" pkey -in "${dir}/${key}" -passin fd:3 -pubout -outform DER -out "${der}" 3< <(printf '%s\n' "${PASS}")
	[[ "$(head -c $((${#prefix} / 2)) "${der}" | hex)" == "${prefix}" ]] || die "${key}: unexpected public key encoding"
	[[ "$(fsize "${der}")" -eq $((${#prefix} / 2 + size)) ]] || die "${key}: unexpected public key size"
	tail -c "${size}" "${der}" >"${dir}/${out}"
	chmod 644 "${dir}/${out}"
	rm -f "${der}"
}

fingerprint() { cat "$1/${SLH_PUB}" "$1/${ED_PUB}" | sha256 | cut -c1-32; }

# read_pass asks for the passphrase. Within one run (first), a passphrase
# already typed is used again rather than asked twice.
read_pass() {
	local again
	[[ "${1:-}" == new || -z "${PASS}" ]] || return 0
	read -rsp "Root passphrase: " PASS && echo
	if [[ "${1:-}" == new ]]; then
		((${#PASS} >= 20)) || die "use at least 20 characters (six random words is good)"
		read -rsp "Again: " again && echo
		[[ "${PASS}" == "${again}" ]] || die "the two passphrases differ"
	fi
}

cmd_init() {
	local dir="$1"
	need_offline
	need_openssl
	mkdir -p "${dir}"
	for f in "${SLH_KEY}" "${ED_KEY}" "${SLH_PUB}" "${ED_PUB}"; do
		[[ ! -e "${dir}/${f}" ]] || die "${dir}/${f} exists; refusing to replace a root"
	done
	read_pass new
	# The private keys go straight from genpkey into encrypted PKCS#8: no
	# unencrypted copy is ever written. The openssl command line caps scrypt
	# memory at 32 MB, so N stays at 16384 (16 MiB); p=64 makes each guess
	# about 25 times the default work (2 s on a Ryzen 3950X), same memory.
	"${OPENSSL}" genpkey -algorithm SLH-DSA-SHA2-256s |
		"${OPENSSL}" pkcs8 -topk8 -v2 aes-256-cbc -scrypt -scrypt_N 16384 -scrypt_r 8 -scrypt_p 64 -passout fd:3 -out "${dir}/${SLH_KEY}" 3< <(printf '%s\n' "${PASS}")
	"${OPENSSL}" genpkey -algorithm ED25519 |
		"${OPENSSL}" pkcs8 -topk8 -v2 aes-256-cbc -scrypt -scrypt_N 16384 -scrypt_r 8 -scrypt_p 64 -passout fd:3 -out "${dir}/${ED_KEY}" 3< <(printf '%s\n' "${PASS}")
	pubkey "${dir}" "${SLH_KEY}" "${SLH_SPKI}" 64 "${SLH_PUB}"
	pubkey "${dir}" "${ED_KEY}" "${ED_SPKI}" 32 "${ED_PUB}"
	sync
	echo "root made in ${dir}"
	echo "root fingerprint $(fingerprint "${dir}")"
	echo "Copy ${dir} to a second stick now, and write the fingerprint down."
}

cmd_keyring() {
	local dir="$1" serial="$2" kd m e fp
	shift 2
	[[ "${serial}" =~ ^[1-9][0-9]*$ ]] || die "serial ${serial} is not a number from 1 up"
	if [[ -f "${dir}/KEYRING" ]]; then
		local prev
		prev="$(sed -n '2s/^serial //p' "${dir}/KEYRING")"
		((serial > prev)) || die "serial ${serial} is not above the current keyring's serial ${prev}"
	fi
	(($# > 0)) || die "name at least one folder holding release-mldsa87.pub and release-ed25519.pub"
	mkdir -p "${dir}"
	local out
	out="$(mktemp)"
	printf '%s\nserial %s\n' "${HEADER}" "${serial}" >"${out}"
	for kd in "$@"; do
		m="${kd}/release-mldsa87.pub" e="${kd}/release-ed25519.pub"
		[[ -f "${m}" && -f "${e}" && "$(fsize "${m}")" -eq 2592 && "$(fsize "${e}")" -eq 32 ]] || die "${kd}: not a release key pair"
		fp="$(cat "${m}" "${e}" | sha256 | cut -c1-32)"
		grep -q " ${fp} " "${out}" && die "${kd}: release key ${fp} listed twice"
		printf 'key %s %s %s\n' "${fp}" "$(b64 "${m}")" "$(b64 "${e}")" >>"${out}"
	done
	rm -f "${dir}/KEYRING.slhdsa.sig" "${dir}/KEYRING.ed25519.sig"
	install -m 644 "${out}" "${dir}/KEYRING"
	rm -f "${out}"
	echo "wrote ${dir}/KEYRING, serial ${serial}, unsigned, listing:"
	awk '/^key /{print "  " $2}' "${dir}/KEYRING"
}

# verify_one DIR PUBFILE PREFIX SIGFILE [CONTEXT]
verify_one() {
	local dir="$1" pub="$2" prefix="$3" sig="$4" ctx="${5:-}" der
	der="$(mktemp)"
	{ unhex "${prefix}"; cat "${dir}/${pub}"; } >"${der}"
	local opts=()
	[[ -z "${ctx}" ]] || opts=(-pkeyopt "context-string:${ctx}")
	"${OPENSSL}" pkeyutl -verify -pubin -keyform DER -inkey "${der}" -rawin -in "${dir}/KEYRING" -sigfile "${dir}/${sig}" ${opts[@]+"${opts[@]}"} >/dev/null
	local rc=$?
	rm -f "${der}"
	return "${rc}"
}

cmd_verify() {
	local dir="$1"
	need_openssl
	verify_one "${dir}" "${SLH_PUB}" "${SLH_SPKI}" KEYRING.slhdsa.sig "${CONTEXT}" || die "the SLH-DSA signature does not verify"
	verify_one "${dir}" "${ED_PUB}" "${ED_SPKI}" KEYRING.ed25519.sig || die "the Ed25519 signature does not verify"
	echo "KEYRING $(sed -n 2p "${dir}/KEYRING"), both signatures verified under root $(fingerprint "${dir}"), lists:"
	awk '/^key /{print "  " $2}' "${dir}/KEYRING"
}

cmd_sign() {
	local dir="$1"
	need_offline
	need_openssl
	[[ -f "${dir}/KEYRING" ]] || die "no ${dir}/KEYRING; make one with: $0 keyring ${dir} SERIAL KEYDIR..."
	head -n1 "${dir}/KEYRING" | grep -qx "${HEADER}" || die "${dir}/KEYRING is not a keyring"
	read_pass
	"${OPENSSL}" pkeyutl -sign -inkey "${dir}/${SLH_KEY}" -passin fd:3 -rawin -in "${dir}/KEYRING" \
		-out "${dir}/KEYRING.slhdsa.sig" -pkeyopt "context-string:${CONTEXT}" 3< <(printf '%s\n' "${PASS}")
	"${OPENSSL}" pkeyutl -sign -inkey "${dir}/${ED_KEY}" -passin fd:3 -rawin -in "${dir}/KEYRING" \
		-out "${dir}/KEYRING.ed25519.sig" 3< <(printf '%s\n' "${PASS}")
	chmod 644 "${dir}/KEYRING.slhdsa.sig" "${dir}/KEYRING.ed25519.sig"
	cmd_verify "${dir}"
	sync
}

cmd_first() {
	local dir="$1" pub="$2" f
	shift 2
	[[ ! -e "${dir}" ]] || die "${dir} exists; move it aside first"
	[[ ! -e "${pub}" ]] || die "${pub} exists; move it aside first"
	cmd_init "${dir}"
	cmd_keyring "${dir}" 1 "$@"
	cmd_sign "${dir}"
	mkdir -p "${pub}"
	for f in ${PUBLIC_FILES}; do
		install -m 644 "${dir}/${f}" "${pub}/${f}"
	done
	sync
}

case "${1:-}" in
offline) (($# == 1)) || die "usage: $0 offline"; need_offline ;;
first) (($# >= 4)) || die "usage: $0 first DIR PUBDIR KEYDIR..."; cmd_first "${@:2}" ;;
init) (($# == 2)) || die "usage: $0 init DIR"; cmd_init "$2" ;;
keyring) (($# >= 4)) || die "usage: $0 keyring DIR SERIAL KEYDIR..."; cmd_keyring "${@:2}" ;;
sign) (($# == 2)) || die "usage: $0 sign DIR"; cmd_sign "$2" ;;
verify) (($# == 2)) || die "usage: $0 verify DIR"; cmd_verify "$2" ;;
*) die "usage: $0 init DIR | keyring DIR SERIAL KEYDIR... | sign DIR | verify DIR | first DIR PUBDIR KEYDIR... | offline" ;;
esac
