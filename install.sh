#!/usr/bin/env bash
#
# lxc-ui installer.
#
#   curl -fsSL https://raw.githubusercontent.com/sleek-inc/lxc-ui/v0.6.0/install.sh | sudo bash
#
# This script is pinned to one release tag and installs exactly that release.
# It is idempotent: every step looks at the machine first and changes only
# what differs, so running it again repairs drift and does nothing else.
#
# Seven phases, in this order:
#   1 Preflight        checks only; stops before changing anything
#   2 Packages         Incus, cloudflared, nftables, from signed repositories
#   3 Engine           Incus initialised from a fixed preseed, API on loopback
#   4 App              users, verified binaries, systemd units
#   5 Edge             firewall; then tunnel, Access application, DNS record; then the unix socket
#   6 Claude Code kit  skill, commands and auditor agent into ~/.claude
#   7 Verify           lxc-uictl verify; any failed check fails the install
#
# It asks for three things, on the terminal or from the environment:
#   LXCUI_HOSTNAME        the hostname to serve on, such as lxc.example.com
#   LXCUI_ADMIN_EMAIL     the first admin's email, allowed through Access
#   CLOUDFLARE_API_TOKEN  a scoped token, used once and stored nowhere
#
# Everything below is function definitions. Nothing runs until the last line,
# so a download that is cut short runs nothing.

set -euo pipefail
umask 022

LXCUI_TAG="v0.6.0"
LXCUI_REPO="sleek-inc/lxc-ui"
# Releases come from GitHub Pages, which does hybrid ML-KEM key exchange
# (github.com does not). docs/release-interface.md describes the site.
RELEASE_URL="https://sleek-inc.github.io/lxc-ui/releases/${LXCUI_TAG}"

# The release signing keys, raw and base64-encoded: ML-DSA-87 (FIPS 204) and
# Ed25519. SHA256SUMS carries a signature by each, and both must verify.
# These are the bytes of internal/release/keys/, which lxc-uictl embeds.
RELEASE_SIG_CONTEXT="sleek-inc/release/v1"
RELEASE_ED25519_PUB="LpIrqn6YbL8Jjexi779vB484RsWutgtrQ94mwoyDNmo="
RELEASE_MLDSA87_PUB="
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
ffoUfiDw33tVF9UgnLsXqrBee+++43Xrsqfu"
# DER SubjectPublicKeyInfo headers that turn the raw keys into keys OpenSSL
# reads (RFC 8410 for Ed25519, RFC 9881 for ML-DSA-87).
SPKI_ED25519='\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00'
SPKI_MLDSA87='\x30\x82\x0a\x32\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x13\x03\x82\x0a\x21\x00'

# Package signing keys, pinned by fingerprint. A key file that does not hold
# exactly this key is refused.
#   Zabbly: printed in https://github.com/zabbly/incus
#   Cloudflare: computed from https://pkg.cloudflare.com/cloudflare-main.gpg on
#   2026-11-30 (Cloudflare publishes the key, not its fingerprint; this is the
#   "CloudFlare Software Packaging 2025" key that replaced the one retired in
#   April 2026).
ZABBLY_KEY_URL="https://pkgs.zabbly.com/key.asc"
ZABBLY_FPR="4EFC590696CB15B87C73A3AD82CC8797C838DCFD"
ZABBLY_CHANNEL="lts-7.0"
CLOUDFLARE_KEY_URL="https://pkg.cloudflare.com/cloudflare-main.gpg"
CLOUDFLARE_FPR="CC94B39C77AE7342A68B89628A682D308D4E5E73"

INCUS_API="127.0.0.1:8443"
SUBID_BASE=1000000
SUBID_COUNT=1000000000
SUBID_MIN=10000000
# Set by the package phase when the engine has to be restarted, with the reason.
INCUS_RESTART_WHY=""

# ROOT is empty on a real run. The test suite sources this file and sets it
# to a scratch directory; nothing in the environment can set it.
ROOT=""
WORK=""
ARCH=""
APP_CHANGED=0
SSH_PORTS=""

# ---- output ---------------------------------------------------------------

phase() { printf '\n[%s/7] %s\n' "$1" "$2"; }
ok() { printf '  ok       %s\n' "$*"; }
did() { printf '  changed  %s\n' "$*"; }
note() { printf '  note     %s\n' "$*"; }
die() {
	printf '\nlxc-ui install failed: %s\n' "$*" >&2
	exit 1
}

have() { command -v "$1" >/dev/null 2>&1; }

# Thin wrappers, so the test suite can stand in for the parts of a machine
# that need root.
own() { chown "$@"; }
is_root() { [[ "$(id -u)" -eq 0 ]]; }
cgroup_fs() { stat -fc %T "${ROOT}/sys/fs/cgroup" 2>/dev/null || true; }
uictl() { "${ROOT}/usr/local/sbin/lxc-uictl" "$@"; }

cleanup() {
	if [[ -n "${WORK}" && -d "${WORK}" ]]; then
		rm -rf -- "${WORK}"
	fi
}

# ---- pure helpers ---------------------------------------------------------

# arch_of MACHINE: the release's name for a `uname -m` value.
arch_of() {
	case "$1" in
	x86_64 | amd64) printf 'amd64\n' ;;
	aarch64 | arm64) printf 'arm64\n' ;;
	*) return 1 ;;
	esac
}

# os_field KEY: one value from /etc/os-release, read as text and never
# executed.
os_field() {
	[[ -r "${ROOT}/etc/os-release" ]] || return 0
	awk -F= -v key="$1" '$1 == key { v = $2; gsub(/"/, "", v); if (v ~ /^[A-Za-z0-9._-]*$/) print v; exit }' "${ROOT}/etc/os-release"
}

valid_hostname() {
	[[ "$1" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ ]] && [[ ${#1} -le 253 ]]
}

valid_email() {
	[[ "$1" =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$ ]] && [[ ${#1} -le 254 ]]
}

# subid_state FILE: what root's subordinate id range looks like.
#   present   root has a contiguous range of at least SUBID_MIN ids
#   absent    root has none, and the default range is free to take
#   small     root's range is too short for isolated id maps
#   taken     root has none, and another account already holds ids in the
#             range the installer would give root
subid_state() {
	local file="$1"
	if [[ ! -e "${file}" ]]; then
		printf 'absent\n'
		return 0
	fi
	awk -F: -v base="${SUBID_BASE}" -v count="${SUBID_COUNT}" -v min="${SUBID_MIN}" '
		/^[[:space:]]*(#|$)/ { next }
		$1 == "root" { seen = 1; if ($3 + 0 >= min) good = 1; next }
		{ lo = $2 + 0; hi = lo + $3; if (lo < base + count && hi > base) clash = 1 }
		END {
			if (good) print "present"
			else if (seen) print "small"
			else if (clash) print "taken"
			else print "absent"
		}' "${file}"
}

# key_fingerprints FILE: the fingerprint of every primary key in a key file.
key_fingerprints() {
	gpg --batch --no-default-keyring --show-keys --with-colons "$1" 2>/dev/null |
		awk -F: '$1 == "pub" { want = 1 } $1 == "fpr" && want { print $10; want = 0 }'
}

# ssh_ports_from: the ports an SSH server answers on, from `ss -H -tlnp`
# output on stdin, `sshd -T` output in $1 and the SSH_CONNECTION value in $2.
# Prints them as "22, 2222", or nothing.
ssh_ports_from() {
	local sshd_t="$1" conn="$2"
	{
		awk '/"sshd"/ { n = split($4, a, ":"); print a[n] }'
		awk '$1 == "port" { print $2 }' <<<"${sshd_t}"
		awk 'NF >= 4 { print $4 }' <<<"${conn}"
	} | { grep -E '^[0-9]{1,5}$' || true; } | sort -un | paste -sd, - | sed 's/,/, /g'
}

# render_firewall TEMPLATE PORTS: the nftables file for this machine.
render_firewall() {
	if [[ -n "$2" ]]; then
		sed "s/@SSH_PORTS@/$2/" "$1"
	else
		# No SSH server: an empty set is a syntax error, so the rule goes.
		grep -v '@SSH_PORTS@ }' "$1"
	fi
}

# The fixed preseed. deploy/incus-preseed.yaml is the same text with comments,
# and the test suite fails if the two drift apart.
preseed_yaml() {
	cat <<'YAML'
config:
  core.https_address: 127.0.0.1:8443
storage_pools:
- name: default
  driver: dir
networks:
- name: incusbr0
  type: bridge
  config:
    ipv4.address: 10.86.0.1/24
    ipv4.nat: "true"
    ipv6.address: none
profiles:
- name: default
  devices:
    root:
      type: disk
      path: /
      pool: default
    eth0:
      type: nic
      name: eth0
      network: incusbr0
YAML
}

# fetch URL DEST: download over HTTPS only, following no redirect to http.
# A transfer that stalls below 1 KiB/s for 30 s is given up, and retried,
# instead of hanging until --max-time.
fetch() {
	curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --tlsv1.2 \
		--retry 3 --connect-timeout 20 --speed-limit 1024 --speed-time 30 --max-time 300 --output "$2" "$1"
}

# install_if_changed SRC DEST MODE: copy a file unless it is already there.
# Returns 0 if it wrote, 1 if nothing changed. A copy that fails stops the
# install: callers test the result, so `set -e` would not.
install_if_changed() {
	if [[ -f "$2" ]] && cmp -s "$1" "$2"; then
		return 1
	fi
	install -D -m "$3" "$1" "$2" || die "could not install ${2#"${ROOT}"}."
	return 0
}

# openssl_has_mldsa DER: whether this machine's OpenSSL reads an ML-DSA key.
# OpenSSL 3.5 and newer do (Debian 13 ships 3.5); 3.0 does not (Ubuntu 24.04).
openssl_has_mldsa() { openssl pkey -pubin -inform DER -in "$1" -noout >/dev/null 2>&1; }

# verify_signatures DIR TAG: check that SHA256SUMS in DIR is the manifest of
# TAG and is signed by the release keys above. Sets SIG_CHECKED to what was
# checked. Like verify_release, every step checks its own status.
SIG_CHECKED=""
verify_signatures() {
	local dir="$1" tag="$2" tagsum
	if [[ ! -s "${dir}/SHA256SUMS.mldsa87.sig" || ! -s "${dir}/SHA256SUMS.ed25519.sig" ]]; then
		echo "the release manifest is not signed" >&2
		return 1
	fi
	have openssl || {
		echo "openssl not found, so the release signature cannot be checked. Install it with: apt-get install openssl" >&2
		return 1
	}
	# The manifest names its own tag, so an older signed release cannot be
	# passed off as this one.
	tagsum="$(printf '%s\n' "${tag}" | sha256sum | cut -c1-64)" || return 1
	if [[ "$(grep -c '  release$' "${dir}/SHA256SUMS")" -ne 1 ]] || ! grep -qx "${tagsum}  release" "${dir}/SHA256SUMS"; then
		echo "the release manifest is not the manifest of ${tag}" >&2
		return 1
	fi
	{ printf '%b' "${SPKI_ED25519}" && base64 -d <<<"${RELEASE_ED25519_PUB}"; } >"${dir}/release-ed25519.der" || return 1
	{ printf '%b' "${SPKI_MLDSA87}" && base64 -d <<<"${RELEASE_MLDSA87_PUB}"; } >"${dir}/release-mldsa87.der" || return 1
	if openssl_has_mldsa "${dir}/release-mldsa87.der"; then
		if ! openssl pkeyutl -verify -pubin -keyform DER -inkey "${dir}/release-mldsa87.der" -rawin -in "${dir}/SHA256SUMS" \
			-sigfile "${dir}/SHA256SUMS.mldsa87.sig" -pkeyopt "context-string:${RELEASE_SIG_CONTEXT}" >/dev/null 2>&1; then
			echo "the ML-DSA-87 signature on the release manifest does not verify" >&2
			return 1
		fi
		SIG_CHECKED="ML-DSA-87 and Ed25519 signatures"
	else
		SIG_CHECKED="Ed25519 signature (this machine's $(openssl version | cut -d' ' -f1-2) cannot check ML-DSA-87; OpenSSL 3.5 or newer can)"
	fi
	if ! openssl pkeyutl -verify -pubin -keyform DER -inkey "${dir}/release-ed25519.der" -rawin -in "${dir}/SHA256SUMS" \
		-sigfile "${dir}/SHA256SUMS.ed25519.sig" >/dev/null 2>&1; then
		echo "the Ed25519 signature on the release manifest does not verify" >&2
		return 1
	fi
	return 0
}

# verify_release DIR ARCH: check the signatures on the release manifest,
# then the three downloaded assets against it, then every file inside the
# kit archive. Nothing from DIR is installed unless this returns 0.
#
# Every step checks its own status. This function is called as
# `verify_release … || die`, and in that position bash ignores `set -e` for
# the whole body, subshells included.
verify_release() {
	local dir="$1" arch="$2" want have
	if [[ ! -s "${dir}/SHA256SUMS" ]]; then
		echo "the release manifest is missing or empty" >&2
		return 1
	fi
	verify_signatures "${dir}" "${LXCUI_TAG}" || return 1
	grep -E "^[0-9a-f]{64}  (lxc-ui_linux_${arch}|lxc-uictl_linux_${arch}|lxc-ui-kit\.tar\.gz)\$" "${dir}/SHA256SUMS" >"${dir}/assets.sum" || true
	if [[ "$(wc -l <"${dir}/assets.sum")" -ne 3 ]]; then
		echo "the release manifest does not list the three assets for ${arch}" >&2
		return 1
	fi
	(cd "${dir}" && sha256sum --check --strict --quiet assets.sum) || return 1

	rm -rf "${dir}/unpack" || return 1
	mkdir "${dir}/unpack" || return 1
	tar -xzf "${dir}/lxc-ui-kit.tar.gz" -C "${dir}/unpack" --no-same-owner --no-same-permissions || return 1
	# Only plain files, and only the ones the manifest names.
	if [[ -n "$(find "${dir}/unpack" -mindepth 1 ! -type f ! -type d -print -quit)" ]]; then
		echo "the kit archive holds something that is not a plain file" >&2
		return 1
	fi
	grep -E '^[0-9a-f]{64}  (kit|deploy)/[A-Za-z0-9._/-]+$' "${dir}/SHA256SUMS" >"${dir}/files.sum" || true
	if [[ ! -s "${dir}/files.sum" ]]; then
		echo "the release manifest lists no kit files" >&2
		return 1
	fi
	(cd "${dir}/unpack" && sha256sum --check --strict --quiet ../files.sum) || return 1
	want="$(cut -c67- "${dir}/files.sum" | LC_ALL=C sort)" || return 1
	have="$(cd "${dir}/unpack" && find . -type f | sed 's|^\./||' | LC_ALL=C sort)" || return 1
	if [[ "${have}" != "${want}" ]]; then
		echo "the kit archive holds files the release manifest does not list" >&2
		return 1
	fi
	return 0
}

# ask VAR PROMPT [secret]: take a value from the environment, or ask for it
# on the terminal. Standard input is the script itself under `curl | bash`,
# so the terminal is read directly.
ask() {
	local var="$1" prompt="$2" secret="${3:-}" value=""
	if [[ -n "${!var:-}" ]]; then
		return 0
	fi
	if ! { : </dev/tty; } 2>/dev/null; then
		die "${var} is not set and there is no terminal to ask on. Pass it in the environment, for example: sudo ${var}=... bash install.sh"
	fi
	if [[ -n "${secret}" ]]; then
		read -r -s -p "${prompt}" value </dev/tty
		printf '\n' >/dev/tty
	else
		read -r -p "${prompt}" value </dev/tty
	fi
	printf -v "${var}" '%s' "${value}"
}

# ---- 1 Preflight ----------------------------------------------------------

phase_preflight() {
	phase 1 "Preflight"
	is_root || die "this installer must run as root. Use: curl -fsSL https://raw.githubusercontent.com/${LXCUI_REPO}/${LXCUI_TAG}/install.sh | sudo bash"
	[[ -d "${ROOT}/run/systemd/system" ]] || die "systemd is not running on this machine. lxc-ui needs systemd."
	ok "systemd"
	[[ "$(cgroup_fs)" == "cgroup2fs" ]] || die "this machine does not use cgroup v2 (unified hierarchy), which Incus and lxc-ui require."
	ok "cgroup v2"
	ARCH="$(arch_of "$(uname -m)")" || die "unsupported architecture $(uname -m). Releases exist for x86_64 and aarch64."
	ok "architecture ${ARCH}"

	local id file state
	id="$(os_field ID)"
	case "${id}" in
	debian | ubuntu) ok "distribution ${id}" ;;
	*) die "unsupported distribution '${id:-unknown}'. This installer supports Debian and Ubuntu." ;;
	esac
	have apt-get || die "apt-get not found."
	have curl || die "curl not found. Install it with: apt-get install curl"
	have sha256sum || die "sha256sum not found. Install it with: apt-get install coreutils"
	have openssl || die "openssl not found; it checks the release signature. Install it with: apt-get install openssl"

	for file in /etc/subuid /etc/subgid; do
		state="$(subid_state "${ROOT}${file}")"
		case "${state}" in
		present) ok "${file}: root has a range for isolated id maps" ;;
		absent) ok "${file}: ${SUBID_BASE}-$((SUBID_BASE + SUBID_COUNT - 1)) is free for root" ;;
		small) die "${file}: root's range is shorter than ${SUBID_MIN} ids, too few for one uid range per container. Widen it (for example root:${SUBID_BASE}:${SUBID_COUNT}) and run the installer again." ;;
		taken) die "${file}: another account already holds ids inside ${SUBID_BASE}-$((SUBID_BASE + SUBID_COUNT - 1)), the range containers need. Give root a free range of at least ${SUBID_MIN} ids and run the installer again." ;;
		*) die "${file}: could not be read" ;;
		esac
	done
	ok "nothing was changed"
}

# ---- 2 Packages -----------------------------------------------------------

apt_install() {
	DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$@"
}

# install_key URL FINGERPRINT DEST: fetch a signing key and keep it only if
# it is exactly the pinned key.
install_key() {
	local url="$1" want="$2" dest="$3" tmp got
	tmp="$(mktemp)"
	fetch "${url}" "${tmp}" || {
		rm -f "${tmp}"
		die "could not download ${url}"
	}
	got="$(key_fingerprints "${tmp}")"
	if [[ "${got}" != "${want}" ]]; then
		rm -f "${tmp}"
		die "the signing key at ${url} has fingerprint '${got:-none}', not the pinned ${want}. Nothing was installed from that repository."
	fi
	install -D -m 0644 "${tmp}" "${dest}"
	rm -f "${tmp}"
}

# incus_package: the distribution's own package that carries the daemon, if
# it has one. incus-base is Incus without the virtual machine stack, which
# lxc-ui does not use.
# INCUS_MIN_MAJOR: lxc-ui talks to the Incus API only over TLS with hybrid
# ML-KEM key exchange. Incus 7.0 and newer negotiate it. Incus 6.0 does not:
# Ubuntu 24.04's 6.0.0 is built with Go 1.22, which has no ML-KEM, and
# Debian 13's 6.0.4 declares Go 1.23 in its go.mod, which turns Go's ML-KEM
# off by default (checked 2026-12-05). So a distribution's own package is
# used only when it is 7.0 or newer; otherwise Incus comes from Zabbly.
INCUS_MIN_MAJOR=7

# incus_major VERSION: the major version of a Debian version string such as
# 1:7.0.2-debian13-1 or 6.0.4-2+deb13u12.
incus_major() {
	local v="${1#*:}"
	v="${v%%.*}"
	[[ "${v}" =~ ^[0-9]+$ ]] && printf '%s\n' "${v}"
}

incus_package() {
	local pkg policy major
	for pkg in incus-base incus; do
		# Captured first: piping into `grep -q` under pipefail fails when
		# grep stops reading at the first match.
		policy="$(apt-cache policy "${pkg}" 2>/dev/null || true)"
		if [[ "${policy}" =~ Candidate:\ ([0-9][^[:space:]]*) ]]; then
			major="$(incus_major "${BASH_REMATCH[1]}")" || continue
			if ((major >= INCUS_MIN_MAJOR)); then
				printf '%s\n' "${pkg}"
				return 0
			fi
		fi
	done
	return 1
}

phase_packages() {
	phase 2 "Packages"
	local missing=() codename dpkg_arch pkg version major had_incus=0 had_apparmor=0
	if have incus; then had_incus=1; fi
	if have apparmor_parser; then had_apparmor=1; fi
	have gpg || missing+=(gnupg)
	have nft || missing+=(nftables)
	# Incus only recommends these two, and --no-install-recommends skips
	# them. Without dnsmasq it cannot create a bridge; AppArmor confines
	# every container.
	have dnsmasq || missing+=(dnsmasq-base)
	have apparmor_parser || missing+=(apparmor)
	[[ -e "${ROOT}/etc/ssl/certs/ca-certificates.crt" ]] || missing+=(ca-certificates)
	if ((${#missing[@]} > 0)) || ! have incus || ! have cloudflared; then
		apt-get update -q
	fi
	if ((${#missing[@]} > 0)); then
		apt_install "${missing[@]}"
		did "installed ${missing[*]}"
	fi
	ok "gnupg, nftables, dnsmasq, apparmor, ca-certificates"
	# Incus looks for AppArmor's tools once, when it starts. A daemon that
	# was already running would go on without them, then fail to start a
	# bridge's dnsmasq under a profile it never loaded.
	if ((had_incus && !had_apparmor)); then INCUS_RESTART_WHY="AppArmor's tools were installed after it started"; fi

	if have incus; then
		version="$(incus version 2>/dev/null | awk '/Client/ { print $NF }' || true)"
		major="$(incus_major "${version}")" || major=0
		if ((major < INCUS_MIN_MAJOR)); then
			die "Incus ${version:-of unknown version} is installed. lxc-ui talks to Incus only over post-quantum TLS (hybrid ML-KEM), which Incus ${INCUS_MIN_MAJOR}.0 and newer negotiate and Incus 6.0 does not. Upgrade Incus to ${INCUS_MIN_MAJOR}.0 or newer, for example from https://pkgs.zabbly.com/incus/${ZABBLY_CHANNEL} (key ${ZABBLY_FPR}), then run the installer again."
		fi
		ok "incus ${version}"
	else
		if pkg="$(incus_package)"; then
			apt_install "${pkg}"
			did "installed ${pkg} from the distribution's own repository (Incus ${INCUS_MIN_MAJOR}.0 or newer)"
		else
			codename="$(os_field VERSION_CODENAME)"
			dpkg_arch="$(dpkg --print-architecture)"
			[[ "${codename}" =~ ^[a-z]+$ ]] || die "cannot tell this distribution's codename, which the Zabbly repository needs."
			install_key "${ZABBLY_KEY_URL}" "${ZABBLY_FPR}" "${ROOT}/etc/apt/keyrings/zabbly.asc"
			cat >"${ROOT}/etc/apt/sources.list.d/zabbly-incus-${ZABBLY_CHANNEL}.sources" <<EOF
Enabled: yes
Types: deb
URIs: https://pkgs.zabbly.com/incus/${ZABBLY_CHANNEL}
Suites: ${codename}
Components: main
Architectures: ${dpkg_arch}
Signed-By: /etc/apt/keyrings/zabbly.asc
EOF
			apt-get update -q
			apt_install incus
			did "installed incus from the Zabbly ${ZABBLY_CHANNEL} repository (key ${ZABBLY_FPR})"
		fi
	fi

	if have cloudflared; then
		ok "cloudflared"
	else
		install_key "${CLOUDFLARE_KEY_URL}" "${CLOUDFLARE_FPR}" "${ROOT}/usr/share/keyrings/cloudflare-main.gpg"
		printf 'deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared any main\n' \
			>"${ROOT}/etc/apt/sources.list.d/cloudflared.list"
		apt-get update -q
		apt_install cloudflared
		did "installed cloudflared from pkg.cloudflare.com (key ${CLOUDFLARE_FPR})"
	fi
	# The package's own service would run the tunnel as root. lxc-ui runs it
	# as its own user through cloudflared-lxc-ui.service instead.
	if systemctl is-enabled --quiet cloudflared.service 2>/dev/null; then
		note "cloudflared.service is enabled on this machine and was left as it is; lxc-ui uses cloudflared-lxc-ui.service"
	fi
}

# ---- 3 Engine -------------------------------------------------------------

ensure_subid() {
	local file="$1"
	if [[ "$(subid_state "${ROOT}${file}")" == "absent" ]]; then
		printf 'root:%s:%s\n' "${SUBID_BASE}" "${SUBID_COUNT}" >>"${ROOT}${file}" || die "could not write ${file}."
		did "${file}: root:${SUBID_BASE}:${SUBID_COUNT}"
		return 0
	fi
	return 1
}

phase_engine() {
	phase 3 "Engine"
	local restart=0 addr
	if ensure_subid /etc/subuid; then restart=1; fi
	if ensure_subid /etc/subgid; then restart=1; fi
	systemctl enable --now incus.socket >/dev/null 2>&1 || systemctl enable --now incus.service >/dev/null
	if ((restart)) || [[ -n "${INCUS_RESTART_WHY}" ]]; then
		systemctl restart incus.service
		if [[ -n "${INCUS_RESTART_WHY}" ]]; then did "restarted Incus: ${INCUS_RESTART_WHY}"; fi
	fi
	incus admin waitready --timeout 120 || die "the Incus daemon did not become ready."

	if [[ -z "$(incus storage list --format csv)" ]]; then
		preseed_yaml | incus admin init --preseed
		did "Incus initialised from the fixed preseed: pool default, bridge incusbr0, API on ${INCUS_API}"
	else
		ok "Incus is already initialised; its pools and networks were left as they are"
		incus storage show default >/dev/null 2>&1 ||
			die "Incus has no storage pool named 'default', which tenant projects use. Create one (incus storage create default dir) and run the installer again."
	fi
	addr="$(incus config get core.https_address)"
	if [[ "${addr}" != "${INCUS_API}" ]]; then
		incus config set core.https_address "${INCUS_API}"
		did "Incus API moved from '${addr:-unset}' to ${INCUS_API}"
	else
		ok "Incus API on ${INCUS_API} only"
	fi
}

# ---- 4 App ----------------------------------------------------------------

# ensure_user NAME: the locked system account a service runs as. An
# account of that name that already exists is used only if it is one: a
# system uid, no login shell, no group but its own. A login user who happens
# to be called lxcui would otherwise end up running the web app with sudo.
ensure_user() {
	local user="$1" entry uid shell groups uid_min
	if entry="$(getent passwd "${user}")"; then
		IFS=: read -r _ _ uid _ _ _ shell <<<"${entry}"
		groups="$(id -nG "${user}" 2>/dev/null || true)"
		uid_min=""
		if [[ -r "${ROOT}/etc/login.defs" ]]; then
			uid_min="$(sed -n 's/^[[:space:]]*UID_MIN[[:space:]]\{1,\}\([0-9]\{1,\}\).*/\1/p' "${ROOT}/etc/login.defs" | tail -n 1)"
		fi
		uid_min="${uid_min:-1000}"
		if [[ ! "${uid}" =~ ^[0-9]+$ ]] || ((uid == 0 || uid >= uid_min)) ||
			[[ "${shell}" != */nologin && "${shell}" != */false ]] || [[ "${groups}" != "${user}" ]]; then
			die "a user named ${user} already exists and is not a locked system account (uid ${uid}, shell ${shell}, groups: ${groups:-none}). lxc-ui runs a service as ${user} and will not reuse a login account. Remove or rename that user, then run the installer again."
		fi
		ok "user ${user}"
	else
		# A system account with its own group and nothing else: no home,
		# no shell, no supplementary group.
		useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "${user}"
		did "created user ${user} (no home, no shell, no groups)"
	fi
}

ensure_dir() {
	local path="${ROOT}$1" mode="$2" owner="$3"
	install -d -m "${mode}" "${path}"
	own "${owner}" "${path}"
}

download_release() {
	local name
	WORK="$(mktemp -d)"
	for name in SHA256SUMS SHA256SUMS.mldsa87.sig SHA256SUMS.ed25519.sig "lxc-ui_linux_${ARCH}" "lxc-uictl_linux_${ARCH}" lxc-ui-kit.tar.gz; do
		fetch "${RELEASE_URL}/${name}" "${WORK}/${name}" || die "could not download ${name} of release ${LXCUI_TAG}."
	done
	verify_release "${WORK}" "${ARCH}" ||
		die "release ${LXCUI_TAG} failed its signature or SHA-256 check. Nothing from it was installed."
	ok "release ${LXCUI_TAG}: manifest signed (${SIG_CHECKED} verified)"
	ok "release ${LXCUI_TAG}: SHA-256 of both binaries and every kit file matches the release manifest"
}

phase_app() {
	phase 4 "App"
	local share="${ROOT}/usr/local/share/lxc-ui" units="${ROOT}/etc/systemd/system" unit reload=0 file rel
	ensure_user lxcui
	ensure_user cloudflared
	download_release

	if install_if_changed "${WORK}/lxc-ui_linux_${ARCH}" "${ROOT}/usr/local/bin/lxc-ui" 0755; then
		APP_CHANGED=1
		did "installed /usr/local/bin/lxc-ui"
	else
		ok "/usr/local/bin/lxc-ui"
	fi
	if install_if_changed "${WORK}/lxc-uictl_linux_${ARCH}" "${ROOT}/usr/local/sbin/lxc-uictl" 0755; then
		did "installed /usr/local/sbin/lxc-uictl"
	else
		ok "/usr/local/sbin/lxc-uictl"
	fi
	install_if_changed "${WORK}/SHA256SUMS" "${share}/SHA256SUMS" 0644 || true
	printf '%s\n' "${LXCUI_TAG}" >"${WORK}/release"
	install_if_changed "${WORK}/release" "${share}/release" 0644 || true
	while IFS= read -r file; do
		rel="${file#"${WORK}/unpack/"}"
		install_if_changed "${file}" "${share}/${rel}" 0644 || true
	done < <(find "${WORK}/unpack/kit" "${WORK}/unpack/deploy" -type f | LC_ALL=C sort)
	ok "release manifest and pristine kit in /usr/local/share/lxc-ui"

	for unit in lxc-ui.socket lxc-ui.service cloudflared-lxc-ui.service lxc-ui-firewall.service; do
		if install_if_changed "${WORK}/unpack/deploy/${unit}" "${units}/${unit}" 0644; then
			reload=1
			did "installed ${unit}"
		fi
	done
	if ((reload)); then
		systemctl daemon-reload
		APP_CHANGED=1
	else
		ok "systemd units"
	fi

	ensure_dir /etc/lxc-ui 0750 root:lxcui
	ensure_dir /var/lib/lxc-ui 0750 root:lxcui
	ensure_dir /var/lib/lxc-ui/tenants 0750 root:lxcui
	ensure_dir /var/log/lxc-uictl 0700 root:root
	ensure_dir /etc/cloudflared 0750 root:cloudflared
	ok "directories: config and certificates readable by lxcui, writable by root only"

	uictl setup pin
	uictl setup map
}

# ---- 5 Edge ---------------------------------------------------------------

detect_ssh_ports() {
	local sshd_t=""
	if have sshd; then
		sshd_t="$(sshd -T 2>/dev/null || true)"
	fi
	{ ss -H -tlnp 2>/dev/null || true; } | ssh_ports_from "${sshd_t}" "${SSH_CONNECTION:-}"
}

edge_configured() {
	[[ -s "${ROOT}/etc/lxc-ui/config.json" && -s "${ROOT}/etc/cloudflared/config.yml" ]] || return 1
	if [[ -n "${LXCUI_HOSTNAME:-}" ]]; then
		grep -qF "\"hostname\": \"${LXCUI_HOSTNAME}\"" "${ROOT}/etc/lxc-ui/config.json" || return 1
	fi
	return 0
}

# quiet_resolved: systemd-resolved, where a machine runs it, answers LLMNR on
# TCP and UDP 5355 and mDNS on UDP 5353, on every address the machine has,
# public ones included. A server needs neither. The firewall drops both from
# outside, but a listener is a listener: verify refuses it, and so does this.
quiet_resolved() {
	local conf="${ROOT}/etc/systemd/resolved.conf.d/lxc-ui.conf" tmp
	systemctl cat systemd-resolved.service >/dev/null 2>&1 || return 0
	tmp="$(mktemp)"
	cat >"${tmp}" <<'EOF'
# Written by the lxc-ui installer; running it again puts this file back.
# Without it systemd-resolved listens for LLMNR (port 5355) and mDNS (port
# 5353) on every address of this machine, and `lxc-uictl verify` fails.
[Resolve]
LLMNR=no
MulticastDNS=no
EOF
	if install_if_changed "${tmp}" "${conf}" 0644; then
		if systemctl is-active --quiet systemd-resolved.service; then
			systemctl restart systemd-resolved.service || die "systemd-resolved did not restart with LLMNR and mDNS switched off."
		fi
		did "systemd-resolved: LLMNR and mDNS are off, so it no longer listens on every address"
	else
		ok "systemd-resolved: LLMNR and mDNS are off"
	fi
	rm -f "${tmp}"
}

phase_edge() {
	phase 5 "Edge"
	local fw="${ROOT}/etc/lxc-ui/firewall.nft" tmp
	SSH_PORTS="$(detect_ssh_ports)"
	if [[ -n "${SSH_PORTS}" ]]; then
		ok "SSH stays reachable on port ${SSH_PORTS}, as it was"
	else
		note "no SSH server was found on this machine, so no inbound port is left open"
	fi
	tmp="$(mktemp)"
	render_firewall "${ROOT}/usr/local/share/lxc-ui/deploy/firewall.nft.in" "${SSH_PORTS}" >"${tmp}"
	nft -c -f "${tmp}" || {
		rm -f "${tmp}"
		die "the firewall rules did not pass nft's syntax check; the firewall was not changed."
	}
	if install_if_changed "${tmp}" "${fw}" 0644; then
		systemctl enable lxc-ui-firewall.service >/dev/null
		systemctl restart lxc-ui-firewall.service
		did "firewall: inbound traffic is dropped except SSH and the engine's own bridges"
	else
		systemctl enable --now lxc-ui-firewall.service >/dev/null
		ok "firewall: inbound traffic is dropped except SSH and the engine's own bridges"
	fi
	rm -f "${tmp}"
	quiet_resolved

	if edge_configured; then
		ok "Cloudflare tunnel, Access application and DNS record are already set up; no API token is needed"
	else
		printf '\n  The Cloudflare side needs three answers. The API token is used once, by this run, and is stored nowhere.\n'
		printf '  Token permissions: Account - Cloudflare Tunnel Edit; Access: Apps and Policies Edit;\n'
		printf '  Access: Organizations, Identity Providers, and Groups Read. Zone - Zone Read; DNS Edit.\n\n'
		ask LXCUI_HOSTNAME "  Hostname to serve on (for example lxc.example.com): "
		ask LXCUI_ADMIN_EMAIL "  First admin's email: "
		ask CLOUDFLARE_API_TOKEN "  Cloudflare API token (input hidden): " secret
		valid_hostname "${LXCUI_HOSTNAME}" || die "'${LXCUI_HOSTNAME}' is not a hostname like lxc.example.com."
		valid_email "${LXCUI_ADMIN_EMAIL}" || die "'${LXCUI_ADMIN_EMAIL}' is not an email address."
		[[ -n "${CLOUDFLARE_API_TOKEN}" ]] || die "no Cloudflare API token was given."
		# The token travels in the environment of this one command, never
		# on a command line, and is dropped as soon as the command returns.
		CLOUDFLARE_API_TOKEN="${CLOUDFLARE_API_TOKEN}" uictl edge apply --hostname "${LXCUI_HOSTNAME}" --email "${LXCUI_ADMIN_EMAIL}" ||
			die "the Cloudflare step failed. Fix what it reports and run the installer again; finished steps are kept."
		unset CLOUDFLARE_API_TOKEN
		APP_CHANGED=1
	fi
	own root:lxcui "${ROOT}/etc/lxc-ui/config.json"
	chmod 0640 "${ROOT}/etc/lxc-ui/config.json"

	# The socket only now: a connection to it starts the web app, which
	# cannot run without config.json, and systemd stops restarting a service
	# that fails too often in a row.
	systemctl enable --now lxc-ui.socket >/dev/null
	ok "lxc-ui.socket listening on /run/lxc-ui/http.sock (0660 lxcui:cloudflared); no TCP port"

	systemctl enable cloudflared-lxc-ui.service >/dev/null
	if ((APP_CHANGED)); then
		systemctl restart cloudflared-lxc-ui.service
		systemctl try-restart lxc-ui.service
		did "tunnel and web app restarted on the new configuration"
	else
		systemctl start cloudflared-lxc-ui.service
		ok "tunnel running as user cloudflared"
	fi
}

# ---- 6 Claude Code kit ----------------------------------------------------

phase_kit() {
	phase 6 "Claude Code kit"
	local admin="${SUDO_USER:-root}" home group
	home="$(getent passwd "${admin}" | cut -d: -f6)"
	[[ -n "${home}" && "${home}" == /* ]] || die "cannot find the home directory of ${admin}."
	group="$(id -gn "${admin}")"
	install -d -m 0755 "${ROOT}${home}/.claude"
	own "${admin}:${group}" "${ROOT}${home}/.claude"
	uictl setup host --ssh-ports "${SSH_PORTS// /}" --admin "${admin}" --kit-dir "${home}/.claude"
	uictl setup kit
}

# ---- 7 Verify -------------------------------------------------------------

phase_verify() {
	phase 7 "Verify"
	if ! uictl verify; then
		printf '\nThe install is NOT complete: at least one security check failed.\n' >&2
		printf 'Fix the failing check, then run: sudo lxc-uictl verify\n' >&2
		exit 1
	fi
	cat <<EOF

lxc-ui ${LXCUI_TAG} is installed and every check passed.

  1. Revoke the Cloudflare API token now. It is stored nowhere on this machine.
  2. Open the hostname and log in through Cloudflare Access. A valid login
     with no project yet is answered with 403; that is expected.
  3. Add the first tenant from Claude Code with /lxc-tenant-add EMAIL,
     or directly: sudo lxc-uictl tenant add EMAIL

Docs for running it day to day are on the official LXC UI website:
https://lxc-ui.sleek-inc.app/docs/
EOF
}

main() {
	trap cleanup EXIT
	printf 'lxc-ui %s installer (github.com/%s)\n' "${LXCUI_TAG}" "${LXCUI_REPO}"
	printf 'The official LXC UI website, with the docs: https://lxc-ui.sleek-inc.app\n'
	phase_preflight
	phase_packages
	phase_engine
	phase_app
	phase_edge
	phase_kit
	phase_verify
}

# Run only when executed (bash install.sh, or piped into bash), not when the
# test suite sources this file. Keep this the last line.
if [[ -z "${BASH_SOURCE[0]:-}" || "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi
