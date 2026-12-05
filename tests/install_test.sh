#!/usr/bin/env bash
#
# Tests for install.sh. They need no root and change nothing outside a
# scratch directory.
#
#   bash tests/install_test.sh
#
# install.sh is sourced, not run: its last line only calls main when the file
# is executed. Each test then points ROOT at a scratch tree, replaces the few
# wrappers that need root (is_root, cgroup_fs, own, have), and puts stand-in
# commands (apt-get, incus, systemctl, curl, …) first on PATH. The stand-ins
# record every call, so a test can say what the installer did and in what
# order. What this proves is the installer's own logic. It does not prove
# that apt, Incus, systemd, nftables or Cloudflare behave as the stand-ins do.
#
# shellcheck disable=SC2016  # single-quoted $(…) and ${…} here are test data, meant literally
# shellcheck disable=SC2329  # the functions in load() replace install.sh's wrappers
set -uo pipefail
cd "$(dirname "$0")/.."
REPO="${PWD}"
TOKEN="cf-test-token-do-not-leak-0123456789"
SB=""
# Results are appended to a file so that checks made inside subshells count.
RESULTS="$(mktemp)"
# A throwaway release signing key, made by the same tool the release
# workflow signs with. The tests trust it in place of the real one.
KEYS="$(mktemp -d)"
trap 'rm -rf "${RESULTS}" "${KEYS}"' EXIT
TAG="$(sed -n 's/^LXCUI_TAG="\(.*\)"$/\1/p' install.sh)"
go build -o "${KEYS}/releasetool" ./internal/release/releasetool || exit 1
"${KEYS}/releasetool" keygen "${KEYS}/test" >/dev/null || exit 1
"${KEYS}/releasetool" keygen "${KEYS}/stranger" >/dev/null || exit 1
sign_release() { # sign_release DIR [KEYDIR]: sign DIR/SHA256SUMS as the release of ${TAG}
	LXCUI_RELEASE_SIGNING_KEY="$(cat "${2:-${KEYS}/test}/signing-key")" "${KEYS}/releasetool" sign --test-key "${TAG}" "$1" >/dev/null
}

# ---- a scratch machine ----------------------------------------------------

shim() { # shim NAME <<'EOF' … EOF
	cat >"${SB}/bin/$1"
	chmod +x "${SB}/bin/$1"
}

make_release() { # the fake release, built from the real kit/ and deploy/
	local rel="${SB}/release"
	rm -rf "${rel}"
	mkdir -p "${rel}"
	printf '#!/bin/sh\necho lxc-ui stand-in\n' >"${rel}/lxc-ui_linux_amd64"
	cat >"${rel}/lxc-uictl_linux_amd64" <<'UICTL'
#!/usr/bin/env bash
# Stand-in for lxc-uictl: records the call and leaves the files the real one would.
set -euo pipefail
echo "lxc-uictl $*" >>"${LXCUI_SB}/calls.log"
root="${LXCUI_SB}/root"
case "$1 ${2:-}" in
"setup pin") echo PINNED >"${root}/etc/lxc-ui/incus-server.crt" ;;
"setup map") [[ -e "${root}/etc/lxc-ui/tenants.map" ]] || : >"${root}/etc/lxc-ui/tenants.map" ;;
"setup host") printf '%s\n' "$*" >"${root}/etc/lxc-ui/host.json" ;;
"setup kit") mkdir -p "${root}/home/admin/.claude/commands" && cp "${root}/usr/local/share/lxc-ui/kit/commands/"*.md "${root}/home/admin/.claude/commands/" ;;
"edge apply")
	[[ -n "${CLOUDFLARE_API_TOKEN:-}" ]] || { echo "no token in the environment" >&2; exit 2; }
	echo "edge-apply-had-token" >>"${LXCUI_SB}/calls.log"
	printf '{\n  "hostname": "%s"\n}\n' "$4" >"${root}/etc/lxc-ui/config.json"
	echo "tunnel: stand-in" >"${root}/etc/cloudflared/config.yml"
	;;
"verify ") exit "$(cat "${LXCUI_SB}/state/verify-exit")" ;;
esac
UICTL
	(cd "${REPO}" && tar --sort=name --owner=0 --group=0 --numeric-owner --mtime='2020-01-01 00:00:00Z' -cf - kit deploy | gzip -n >"${rel}/lxc-ui-kit.tar.gz")
	{
		(cd "${rel}" && sha256sum lxc-ui_linux_amd64 lxc-uictl_linux_amd64 lxc-ui-kit.tar.gz)
		(cd "${REPO}" && find kit deploy -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum)
		printf '%s\n' "${TAG}" | sha256sum | sed 's/-$/release/'
	} >"${rel}/SHA256SUMS"
	sign_release "${rel}"
	printf '4EFC590696CB15B87C73A3AD82CC8797C838DCFD\n' >"${rel}/key.asc"
	printf 'CC94B39C77AE7342A68B89628A682D308D4E5E73\n' >"${rel}/cloudflare-main.gpg"
}

sandbox() {
	SB="$(mktemp -d)"
	export LXCUI_SB="${SB}"
	mkdir -p "${SB}/bin" "${SB}/state" "${SB}/root/run/systemd/system" "${SB}/root/etc/apt/sources.list.d" "${SB}/root/etc/apt/keyrings" \
		"${SB}/root/usr/share/keyrings" "${SB}/root/etc/ssl/certs" "${SB}/root/sys/fs/cgroup" "${SB}/root/home/admin"
	: >"${SB}/calls.log"
	: >"${SB}/root/etc/subuid"
	: >"${SB}/root/etc/subgid"
	: >"${SB}/root/etc/ssl/certs/ca-certificates.crt"
	printf 'ID=debian\nVERSION_CODENAME=trixie\nPRETTY_NAME="Debian GNU/Linux 13 (trixie)"\n' >"${SB}/root/etc/os-release"
	printf 'admin\n' >"${SB}/state/users"
	printf '' >"${SB}/state/pools"
	printf '' >"${SB}/state/https"
	printf '0\n' >"${SB}/state/verify-exit"
	printf 'none\n' >"${SB}/state/incus-candidate"
	make_release

	shim curl <<'S'
#!/usr/bin/env bash
# Serves the fake release and the two signing keys; refuses anything else.
out="" url=""
while (($#)); do
	case "$1" in
	--output) out="$2"; shift ;;
	--proto | --proto-redir | --retry | --max-time) shift ;;
	http*) url="$1" ;;
	esac
	shift
done
echo "curl ${url}" >>"${LXCUI_SB}/calls.log"
case "${url}" in https://*) ;; *) echo "not https: ${url}" >&2; exit 1 ;; esac
src="${LXCUI_SB}/release/$(basename "${url}")"
[[ -f "${src}" ]] || { echo "404 ${url}" >&2; exit 22; }
cp "${src}" "${out}"
S
	shim apt-get <<'S'
#!/usr/bin/env bash
echo "apt-get $*" >>"${LXCUI_SB}/calls.log"
if [[ "$1" == install ]]; then
	for p in "$@"; do
		case "${p}" in
		incus | incus-base) touch "${LXCUI_SB}/state/have-incus" ;;
		cloudflared | gnupg | nftables | dnsmasq-base | apparmor) touch "${LXCUI_SB}/state/have-${p}" ;;
		esac
	done
fi
S
	shim apt-cache <<'S'
#!/usr/bin/env bash
# state/incus-candidate lists the packages the pretend distribution carries.
# Like the real command, it keeps writing after the Candidate line, so a
# reader that stops at the first match breaks the pipe.
echo "$2:"
echo "  Installed: (none)"
candidate="$(cat "${LXCUI_SB}/state/incus-candidate-version" 2>/dev/null || echo 1:7.0.2-1)"
if grep -qx "$2" "${LXCUI_SB}/state/incus-candidate"; then echo "  Candidate: ${candidate}"; else echo "  Candidate: (none)"; fi
echo "  Version table:"
for i in $(seq 1 20000); do echo "     6.0.4-2 500 http://deb.debian.org/debian trixie/main amd64 Packages ${i}"; done
S
	shim systemctl <<'S'
#!/usr/bin/env bash
echo "systemctl $*" >>"${LXCUI_SB}/calls.log"
[[ "$1" == is-enabled ]] && exit 1
# systemd-resolved is there, and running, only on machines the test says so.
if [[ "$*" == *systemd-resolved.service* && ("$1" == cat || "$1" == is-active) ]]; then
	[[ -e "${LXCUI_SB}/state/have-resolved" ]]
	exit
fi
exit 0
S
	shim incus <<'S'
#!/usr/bin/env bash
echo "incus $*" >>"${LXCUI_SB}/calls.log"
st="${LXCUI_SB}/state"
case "$*" in
"version") echo "Client version: $(cat "${st}/incus-version" 2>/dev/null || echo 7.0.2)" ;;
"admin waitready"*) ;;
"storage list --format csv") cat "${st}/pools" ;;
"admin init --preseed") cat >"${st}/preseed.yaml"; echo "default,dir" >"${st}/pools"; echo "127.0.0.1:8443" >"${st}/https" ;;
"storage show default") grep -q '^default,' "${st}/pools" ;;
"config get core.https_address") cat "${st}/https" ;;
"config set core.https_address "*) echo "$4" >"${st}/https" ;;
*) echo "unexpected incus call: $*" >&2; exit 1 ;;
esac
S
	shim nft <<'S'
#!/usr/bin/env bash
echo "nft $1 $2" >>"${LXCUI_SB}/calls.log"
cp "$3" "${LXCUI_SB}/state/last-firewall"
S
	shim useradd <<'S'
#!/usr/bin/env bash
echo "useradd $*" >>"${LXCUI_SB}/calls.log"
echo "${@: -1}" >>"${LXCUI_SB}/state/users"
S
	shim getent <<'S'
#!/usr/bin/env bash
grep -qx "$2" "${LXCUI_SB}/state/users" || exit 2
if [[ -e "${LXCUI_SB}/state/login-$2" ]]; then
	echo "$2:x:1001:1001::/home/$2:/bin/bash"
	exit 0
fi
case "$2" in
lxcui | cloudflared) echo "$2:x:998:998::/nonexistent:/usr/sbin/nologin" ;;
*) echo "$2:x:1000:1000::/home/$2:/bin/bash" ;;
esac
S
	shim id <<'S'
#!/usr/bin/env bash
case "$1" in
-u) echo 0 ;;
-gn) echo "$2" ;;
-nG) if [[ -e "${LXCUI_SB}/state/login-$2" ]]; then echo "$2 sudo"; else echo "$2"; fi ;;
esac
S
	shim ss <<'S'
#!/usr/bin/env bash
if [[ -e "${LXCUI_SB}/state/ss" ]]; then cat "${LXCUI_SB}/state/ss"; exit 0; fi
printf 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=700,fd=3))\nLISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=700,fd=4))\nLISTEN 0 4096 127.0.0.53%%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=500,fd=15))\n'
S
	shim sshd <<'S'
#!/usr/bin/env bash
printf 'port 22\naddressfamily any\n'
S
	shim gpg <<'S'
#!/usr/bin/env bash
# The stand-in key files hold their own fingerprint as text.
file="${@: -1}"
printf 'pub:-:4096:1:AAAA:1700000000:::-:::scESC::::::23::0:\nfpr:::::::::%s:\nuid:-::::1700000000::X::Packaging::::::::::0:\nsub:-:4096:1:BBBB:1700000000::::::e::::::23:\nfpr:::::::::0000000000000000000000000000000000000000:\n' "$(cat "${file}")"
S
	shim dpkg <<'S'
#!/usr/bin/env bash
echo amd64
S
	shim uname <<'S'
#!/usr/bin/env bash
cat "${LXCUI_SB}/state/machine" 2>/dev/null || echo x86_64
S
}

# load: source the installer inside the current (sub)shell and aim it at the
# scratch machine.
load() {
	# shellcheck disable=SC1091  # checked on its own; see the CI workflow
	source "${REPO}/install.sh"
	set +e # the tests decide what a failure is
	ROOT="${SB}/root"
	PATH="${SB}/bin:${PATH}"
	RELEASE_MLDSA87_PUB="$(base64 -w0 "${KEYS}/test/release-mldsa87.pub")"
	RELEASE_ED25519_PUB="$(base64 -w0 "${KEYS}/test/release-ed25519.pub")"
	is_root() { return 0; }
	cgroup_fs() { cat "${SB}/state/cgroup" 2>/dev/null || echo cgroup2fs; }
	own() { echo "chown $*" >>"${SB}/calls.log"; }
	have() {
		case "$1" in
		incus | cloudflared) [[ -e "${SB}/state/have-$1" ]] ;;
		gpg) [[ -e "${SB}/state/have-gnupg" ]] ;;
		nft) [[ -e "${SB}/state/have-nftables" ]] ;;
		dnsmasq) [[ -e "${SB}/state/have-dnsmasq-base" ]] ;;
		apparmor_parser) [[ -e "${SB}/state/have-apparmor" ]] ;;
		*) command -v "$1" >/dev/null 2>&1 ;;
		esac
	}
}

# install_run: one whole installer run in a subshell, detached from any
# terminal so that a missing answer fails instead of waiting for a person.
install_run() {
	(
		load
		unset SSH_CONNECTION # the person running the tests may be on SSH
		set -e
		main
	) >"${SB}/out.log" 2>&1 </dev/null
}

calls() { grep -c -- "$1" "${SB}/calls.log" || true; }

# ---- assertions -----------------------------------------------------------

check() { # check DESCRIPTION COMMAND…
	local what="$1"
	shift
	if "$@" >/dev/null 2>&1; then
		echo P >>"${RESULTS}"
	else
		echo F >>"${RESULTS}"
		printf '    FAIL  %s\n' "${what}"
	fi
}
is() { [[ "$1" == "$2" ]]; }
# fails COMMAND…: true when the command fails. It runs in this shell, so it
# can call the installer's functions; `bash -c` could not see them.
fails() { ! "$@"; }
has() { grep -qF -- "$2" "$1"; }
lacks() { ! grep -qF -- "$2" "$1"; }
section() { printf '  %s\n' "$1"; }

# ---- tests ----------------------------------------------------------------

test_structure() {
	section "the script is pinned and cannot run half-downloaded"
	local tag last
	tag="$(sed -n 's/^LXCUI_TAG="\(.*\)"$/\1/p' install.sh)"
	check "LXCUI_TAG is a release tag" grep -qE '^v[0-9]+\.[0-9]+\.[0-9]+$' <<<"${tag}"
	check "the usage line names the same tag" has install.sh "raw.githubusercontent.com/sleek-inc/lxc-ui/${tag}/install.sh | sudo bash"
	check "the README names the same tag" has README.md "raw.githubusercontent.com/sleek-inc/lxc-ui/${tag}/install.sh | sudo bash"
	check "downloads come from that tag's release on the Pages site" has install.sh 'RELEASE_URL="https://sleek-inc.github.io/lxc-ui/releases/${LXCUI_TAG}"'
	check "set -euo pipefail" has install.sh 'set -euo pipefail'
	last="$(grep -v '^[[:space:]]*$' install.sh | tail -n 1)"
	check "the last line is the only call to main" grep -q 'then main "\$@"; fi$' <<<"${last}"
	check "main is called exactly once" is "$(grep -c 'main "\$@"' install.sh)" 1
	check "nothing but definitions before the last line" is "$(grep -cE '^(phase_[a-z]+|main|download_release|cleanup)( |$)' install.sh)" 0
	check "no eval" lacks install.sh 'eval '
	check "no shell tracing, which would print the token" lacks install.sh 'set -x'
	# The only pipe into a shell outside the header comment is the usage
	# hint printed when the script is not run as root.
	check "the script pipes nothing into a shell" is "$(grep -v '^#' install.sh | grep -v 'is_root || die' | grep -cE '\|[[:space:]]*(sudo[[:space:]]+)?(ba)?sh([[:space:]]|"|$)' || true)" 0
	check "the token is never printed" is "$(grep -cE '(echo|printf|note|ok|did|die)[^|]*\$\{?CLOUDFLARE_API_TOKEN' install.sh || true)" 0
	check "the token is never a command-line argument" is "$(grep -cE -- '--[a-z-]+[= ]"?\$\{?CLOUDFLARE_API_TOKEN' install.sh || true)" 0
	check "downloads are https only" has install.sh "--proto '=https' --proto-redir '=https'"
	local order
	order="$(sed -n '/^main() {/,/^}/p' install.sh | grep -o 'phase_[a-z]*' | paste -sd' ' -)"
	check "seven phases in the blueprint's order" is "${order}" "phase_preflight phase_packages phase_engine phase_app phase_edge phase_kit phase_verify"
	check "both package keys are pinned by fingerprint" is "$(grep -cE '^(ZABBLY|CLOUDFLARE)_FPR="[0-9A-F]{40}"$' install.sh)" 2
}

test_helpers() {
	section "helpers"
	sandbox
	(
		load
		check "x86_64 is amd64" is "$(arch_of x86_64)" amd64
		check "aarch64 is arm64" is "$(arch_of aarch64)" arm64
		check "an unknown architecture is refused" bash -c '! { '"$(declare -f arch_of)"'; arch_of riscv64; }'
		for h in lxc.example.com a.b.co x-1.example.org; do check "hostname ${h}" valid_hostname "${h}"; done
		for h in "" localhost LXC.example.com https://lxc.example.com "lxc.example.com;id" "lxc .example.com" -a.example.com lxc.example.com/ 'lxc.example.com$(id)'; do
			check "hostname '${h}' is refused" bash -c "$(declare -f valid_hostname)"'; ! valid_hostname "$1"' _ "${h}"
		done
		check "an email" valid_email "first.last+tag@example.com"
		for e in "" alice "alice@" "@example.com" "alice@example" "a b@example.com" 'alice@example.com;id' '$(id)@example.com'; do
			check "email '${e}' is refused" bash -c "$(declare -f valid_email)"'; ! valid_email "$1"' _ "${e}"
		done

		f="${SB}/subuid"
		check "no subuid file: free" is "$(subid_state "${SB}/missing")" absent
		printf 'admin:100000:65536\n' >"${f}"
		check "only ordinary users: free" is "$(subid_state "${f}")" absent
		printf 'admin:100000:65536\nroot:1000000:1000000000\n' >"${f}"
		check "root has the full range" is "$(subid_state "${f}")" present
		printf 'root:100000:65536\n' >"${f}"
		check "root has only 65536 ids" is "$(subid_state "${f}")" small
		printf 'admin:100000:65536\nbuilder:1000000:65536\n' >"${f}"
		check "another account sits in the range" is "$(subid_state "${f}")" taken
		printf '# comment\n\nadmin:100000:65536\nfar:2000000000:65536\n' >"${f}"
		check "comments, blanks and far-away ranges are fine" is "$(subid_state "${f}")" absent

		ss_out='LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("sshd",pid=1,fd=3))
LISTEN 0 128 [::]:2222 [::]:* users:(("sshd",pid=1,fd=4))
LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=2,fd=6))'
		check "ports from ss, sshd -T and SSH_CONNECTION, deduplicated" is "$(ssh_ports_from 'port 22' '203.0.113.5 50000 192.0.2.1 2222' <<<"${ss_out}")" "22, 2222"
		check "no SSH server: nothing" is "$(ssh_ports_from '' '' <<<'LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=2,fd=6))')" ""
		check "a hostile sshd -T value is dropped" is "$(ssh_ports_from 'port 22; reboot' '' <<<'')" ""

		render_firewall "${REPO}/deploy/firewall.nft.in" "22, 2222" >"${SB}/fw"
		check "firewall keeps the SSH ports" has "${SB}/fw" 'tcp dport { 22, 2222 } accept'
		check "firewall drops by default" has "${SB}/fw" 'policy drop;'
		check "a container reaches this host only on its own bridge's address" has "${SB}/fw" 'iifname { "incusbr0", "lxt*" } fib daddr . iif type != { local, broadcast, multicast } drop'
		check "no placeholder left" lacks "${SB}/fw" '@SSH_PORTS@ }'
		render_firewall "${REPO}/deploy/firewall.nft.in" "" >"${SB}/fw"
		check "without SSH there is no SSH rule and no empty set" lacks "${SB}/fw" 'tcp dport {  }'
		check "without SSH the table still drops" has "${SB}/fw" 'policy drop;'

		check "os-release ID" is "$(os_field ID)" debian
		check "os-release codename" is "$(os_field VERSION_CODENAME)" trixie
		printf 'ID="ubuntu"\nVERSION_CODENAME=noble\nEVIL=$(touch %s/pwned)\n' "${SB}" >"${ROOT}/etc/os-release"
		check "quoted os-release value" is "$(os_field ID)" ubuntu
		check "os-release is read, never executed" test ! -e "${SB}/pwned"

		check "the embedded preseed is deploy/incus-preseed.yaml" is "$(preseed_yaml)" "$(grep -v '^#' "${REPO}/deploy/incus-preseed.yaml")"
	)
	rm -rf "${SB}"
}

test_key_pinning() {
	section "package signing keys are pinned"
	sandbox
	(
		load
		touch "${SB}/state/have-gnupg"
		(install_key https://pkgs.zabbly.com/key.asc "${ZABBLY_FPR}" "${ROOT}/etc/apt/keyrings/zabbly.asc") >/dev/null 2>&1
		check "the pinned key is installed" test -s "${ROOT}/etc/apt/keyrings/zabbly.asc"
		rm -f "${ROOT}/etc/apt/keyrings/zabbly.asc"
		printf 'DEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEF\n' >"${SB}/release/key.asc"
		(install_key https://pkgs.zabbly.com/key.asc "${ZABBLY_FPR}" "${ROOT}/etc/apt/keyrings/zabbly.asc") >"${SB}/out.log" 2>&1
		check "another key stops the install" is "$?" 1
		check "and says which fingerprint it saw" has "${SB}/out.log" "DEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEF', not the pinned ${ZABBLY_FPR}"
		check "and the key is not kept" test ! -e "${ROOT}/etc/apt/keyrings/zabbly.asc"
		rm -f "${SB}/release/key.asc"
		(install_key https://pkgs.zabbly.com/key.asc "${ZABBLY_FPR}" "${ROOT}/etc/apt/keyrings/zabbly.asc") >/dev/null 2>&1
		check "a failed download stops the install" is "$?" 1
	)
	rm -rf "${SB}"
}

# retar: rebuild the kit archive from a directory, keeping the manifest.
retar() { (cd "$1" && tar -cf - . | gzip -n >"${SB}/release/lxc-ui-kit.tar.gz"); }

test_verify_release() {
	section "the SHA-256 check"
	sandbox
	(
		load
		stage() { rm -rf "${SB}/dl" && cp -r "${SB}/release" "${SB}/dl"; }
		resum() { (cd "${SB}/dl" && sed -i "s/^[0-9a-f]\{64\}  lxc-ui-kit.tar.gz\$/$(sha256sum lxc-ui-kit.tar.gz | cut -c1-64)  lxc-ui-kit.tar.gz/" SHA256SUMS); }
		unpack() { rm -rf "${SB}/x" && mkdir "${SB}/x" && tar -xzf "${SB}/dl/lxc-ui-kit.tar.gz" -C "${SB}/x"; }
		repack() { (cd "${SB}/x" && tar -cf - . | gzip -n >"${SB}/dl/lxc-ui-kit.tar.gz") && resum; }

		stage
		check "an untouched release passes" verify_release "${SB}/dl" amd64
		check "the kit is unpacked for installing" test -f "${SB}/dl/unpack/kit/skills/lxc-ui/SKILL.md"

		stage && echo "backdoor" >>"${SB}/dl/lxc-ui_linux_amd64"
		check "an altered web app binary fails" fails verify_release "${SB}/dl" amd64
		stage && echo "backdoor" >>"${SB}/dl/lxc-uictl_linux_amd64"
		check "an altered lxc-uictl fails" fails verify_release "${SB}/dl" amd64
		stage && echo "junk" >>"${SB}/dl/lxc-ui-kit.tar.gz"
		check "an altered archive fails" fails verify_release "${SB}/dl" amd64
		stage && sed -i '/lxc-uictl_linux_amd64/d' "${SB}/dl/SHA256SUMS"
		check "a manifest that omits an asset fails" fails verify_release "${SB}/dl" amd64
		stage && : >"${SB}/dl/SHA256SUMS"
		check "an empty manifest fails" fails verify_release "${SB}/dl" amd64
		stage
		check "the other architecture's assets are not there" fails verify_release "${SB}/dl" arm64

		# The archive itself re-signed in the manifest, but its contents wrong.
		stage && unpack && echo "add lxcui to incus-admin" >>"${SB}/x/kit/skills/lxc-ui/SKILL.md" && repack
		check "an edited kit file fails even when the archive hash matches" fails verify_release "${SB}/dl" amd64
		stage && unpack && echo "* * * * * root sh" >"${SB}/x/kit/commands/extra.md" && repack
		check "an extra file in the archive fails" fails verify_release "${SB}/dl" amd64
		stage && unpack && ln -s /etc/shadow "${SB}/x/kit/commands/link.md" && repack
		check "a symlink in the archive fails" fails verify_release "${SB}/dl" amd64
		stage && unpack && rm "${SB}/x/deploy/lxc-ui.service" && repack
		check "a missing unit file fails" fails verify_release "${SB}/dl" amd64
	)
	rm -rf "${SB}"
}

test_release_signatures() {
	section "the release signatures"
	sandbox
	(
		load
		stage() { rm -rf "${SB}/dl" && cp -r "${SB}/release" "${SB}/dl"; }
		mldsa=0
		{ printf '%b' "${SPKI_MLDSA87}" && base64 -d <<<"${RELEASE_MLDSA87_PUB}"; } >"${SB}/probe.der"
		openssl_has_mldsa "${SB}/probe.der" && mldsa=1

		stage
		check "a release signed by the trusted key passes" verify_signatures "${SB}/dl" "${TAG}"
		if ((mldsa)); then
			check "and both signatures were checked" is "${SIG_CHECKED}" "ML-DSA-87 and Ed25519 signatures"
		else
			check "this OpenSSL checks Ed25519 only, and says so" has <(echo "${SIG_CHECKED}") "cannot check ML-DSA-87"
		fi
		stage && rm "${SB}/dl/SHA256SUMS.mldsa87.sig"
		check "a missing ML-DSA signature fails" fails verify_signatures "${SB}/dl" "${TAG}"
		stage && rm "${SB}/dl/SHA256SUMS.ed25519.sig"
		check "a missing Ed25519 signature fails" fails verify_signatures "${SB}/dl" "${TAG}"
		stage && sign_release "${SB}/dl" "${KEYS}/stranger"
		check "a release signed by another key fails" fails verify_signatures "${SB}/dl" "${TAG}"
		stage && echo "0000000000000000000000000000000000000000000000000000000000000000  extra" >>"${SB}/dl/SHA256SUMS"
		check "a manifest edited after signing fails" fails verify_signatures "${SB}/dl" "${TAG}"
		stage && sed -i '/  release$/d' "${SB}/dl/SHA256SUMS" && { sign_release "${SB}/dl" 2>/dev/null || true; }
		check "a signed manifest that names no tag fails" fails verify_signatures "${SB}/dl" "${TAG}"
		stage
		check "a signed manifest of another tag fails" fails verify_signatures "${SB}/dl" v9.9.9
		if ((mldsa)); then
			stage && cp "${SB}/release/SHA256SUMS.ed25519.sig" "${SB}/keep" && sign_release "${SB}/dl" "${KEYS}/stranger" && cp "${SB}/keep" "${SB}/dl/SHA256SUMS.ed25519.sig"
			check "a good Ed25519 signature does not rescue a bad ML-DSA one" fails verify_signatures "${SB}/dl" "${TAG}"
		fi
		stage && cp "${SB}/release/SHA256SUMS.mldsa87.sig" "${SB}/keep" && sign_release "${SB}/dl" "${KEYS}/stranger" && cp "${SB}/keep" "${SB}/dl/SHA256SUMS.mldsa87.sig"
		check "a good ML-DSA signature does not rescue a bad Ed25519 one" fails verify_signatures "${SB}/dl" "${TAG}"
		stage && rm "${SB}/dl/SHA256SUMS.ed25519.sig"
		check "verify_release checks the signatures first" fails verify_release "${SB}/dl" amd64
	)
	rm -rf "${SB}"
	(
		# shellcheck disable=SC1091
		source "${REPO}/install.sh"
		check "install.sh trusts lxc-uictl's ML-DSA-87 release key" is "$(base64 -d <<<"${RELEASE_MLDSA87_PUB}" | sha256sum)" "$(sha256sum <"${REPO}/internal/release/keys/release-mldsa87.pub")"
		check "install.sh trusts lxc-uictl's Ed25519 release key" is "$(base64 -d <<<"${RELEASE_ED25519_PUB}" | sha256sum)" "$(sha256sum <"${REPO}/internal/release/keys/release-ed25519.pub")"
		check "install.sh uses lxc-uictl's ML-DSA context string" is "${RELEASE_SIG_CONTEXT}" "$(sed -n 's/^\tContextString = "\(.*\)"$/\1/p' "${REPO}/internal/release/release.go")"
		check "releases come from the Pages site" is "${RELEASE_URL}" "https://sleek-inc.github.io/lxc-ui/releases/${LXCUI_TAG}"
	)
}

test_full_run() {
	section "a first install, then a second run"
	sandbox
	export LXCUI_HOSTNAME="lxc.example.com" LXCUI_ADMIN_EMAIL="admin@example.com" CLOUDFLARE_API_TOKEN="${TOKEN}" SUDO_USER="admin"
	install_run
	check "the first run succeeds" is "$?" 0
	local out="${SB}/out.log" log="${SB}/calls.log" root="${SB}/root" n=1 name
	for name in Preflight Packages Engine App Edge "Claude Code kit" Verify; do
		check "phase ${n} is ${name}" has "${out}" "[${n}/7] ${name}"
		n=$((n + 1))
	done
	check "phases run in order" is "$(sed -n 's|^\[\([1-7]\)/7\].*|\1|p' "${out}" | tr -d '\n')" "1234567"

	# Packages
	check "incus came from the pinned Zabbly repository" has "${root}/etc/apt/sources.list.d/zabbly-incus-lts-7.0.sources" "Signed-By: /etc/apt/keyrings/zabbly.asc"
	check "the Zabbly suite is this distribution's codename" has "${root}/etc/apt/sources.list.d/zabbly-incus-lts-7.0.sources" "Suites: trixie"
	check "cloudflared came from the pinned Cloudflare repository" has "${root}/etc/apt/sources.list.d/cloudflared.list" "signed-by=/usr/share/keyrings/cloudflare-main.gpg"
	check "incus was installed" has "${log}" "apt-get install -y --no-install-recommends incus"
	check "what incus only recommends is installed too" has "${log}" "apt-get install -y --no-install-recommends gnupg nftables dnsmasq-base apparmor"
	check "cloudflared was installed" has "${log}" "apt-get install -y --no-install-recommends cloudflared"
	# Engine
	check "root got a subuid range" has "${root}/etc/subuid" "root:1000000:1000000000"
	check "root got a subgid range" has "${root}/etc/subgid" "root:1000000:1000000000"
	check "Incus was initialised from the preseed" is "$(cat "${SB}/state/preseed.yaml")" "$(grep -v '^#' deploy/incus-preseed.yaml)"
	check "the API is on loopback" is "$(cat "${SB}/state/https")" "127.0.0.1:8443"
	# App
	check "user lxcui was created with no shell and no home" has "${log}" "useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin lxcui"
	check "user cloudflared was created" has "${log}" "--shell /usr/sbin/nologin cloudflared"
	check "no user was put in a group" lacks "${log}" "usermod"
	check "useradd adds no supplementary group" is "$(grep -cE 'useradd.*(-G|--groups)' "${log}" || true)" 0
	check "the web app binary is installed" test -x "${root}/usr/local/bin/lxc-ui"
	check "lxc-uictl is installed" test -x "${root}/usr/local/sbin/lxc-uictl"
	check "the installed binary is the verified one" cmp -s "${SB}/release/lxc-ui_linux_amd64" "${root}/usr/local/bin/lxc-ui"
	check "the release manifest is kept" cmp -s "${SB}/release/SHA256SUMS" "${root}/usr/local/share/lxc-ui/SHA256SUMS"
	check "the release tag is recorded" is "$(cat "${root}/usr/local/share/lxc-ui/release")" "$(sed -n 's/^LXCUI_TAG="\(.*\)"$/\1/p' install.sh)"
	for name in lxc-ui.socket lxc-ui.service cloudflared-lxc-ui.service lxc-ui-firewall.service; do
		check "${name} is installed unchanged" cmp -s "deploy/${name}" "${root}/etc/systemd/system/${name}"
	done
	check "the pristine kit is kept" cmp -s kit/skills/lxc-ui/SKILL.md "${root}/usr/local/share/lxc-ui/kit/skills/lxc-ui/SKILL.md"
	check "config directory belongs to root, readable by lxcui" has "${log}" "chown root:lxcui ${root}/etc/lxc-ui"
	check "the socket is enabled" has "${log}" "systemctl enable --now lxc-ui.socket"
	check "only after the edge step wrote config.json" is "$(awk '/edge apply/ {e=NR} /enable --now lxc-ui.socket/ {s=NR} END {print (e && s > e) ? "after" : "before"}' "${log}")" after
	check "the engine certificate is pinned" has "${log}" "lxc-uictl setup pin"
	# Edge
	check "the firewall was syntax-checked before use" has "${log}" "nft -c -f"
	check "the firewall keeps SSH on 22" has "${root}/etc/lxc-ui/firewall.nft" "tcp dport { 22 } accept"
	check "the firewall drops inbound by default" has "${root}/etc/lxc-ui/firewall.nft" "policy drop;"
	check "the firewall is loaded" has "${log}" "systemctl restart lxc-ui-firewall.service"
	check "the Cloudflare step ran with hostname and email" has "${log}" "lxc-uictl edge apply --hostname lxc.example.com --email admin@example.com"
	check "the token reached it through the environment" has "${log}" "edge-apply-had-token"
	check "the token is not in any recorded command line" lacks "${log}" "${TOKEN}"
	check "the token is not in the output" lacks "${out}" "${TOKEN}"
	check "the token is in no file" is "$(grep -rlF -- "${TOKEN}" "${root}" "${SB}/state" | wc -l)" 0
	check "the tunnel runs through lxc-ui's own unit" has "${log}" "systemctl restart cloudflared-lxc-ui.service"
	check "the package's root-run service is not enabled" lacks "${log}" "systemctl enable cloudflared.service"
	check "the firewall comes before the Cloudflare step" test "$(grep -n 'nft -c -f' "${log}" | head -1 | cut -d: -f1)" -lt "$(grep -n 'edge apply' "${log}" | cut -d: -f1)"
	# Kit and verify
	check "the kit goes to the home of whoever ran sudo" has "${log}" "lxc-uictl setup host --ssh-ports 22 --admin admin --kit-dir /home/admin/.claude"
	check "the kit is installed" test -f "${root}/home/admin/.claude/commands/lxc-verify.md"
	check "verify is the last thing run" is "$(tail -n 1 "${log}")" "lxc-uictl verify"
	check "the operator is told to revoke the token" has "${out}" "Revoke the Cloudflare API token now"

	# Second run: no answers given, nothing to do.
	unset LXCUI_HOSTNAME LXCUI_ADMIN_EMAIL CLOUDFLARE_API_TOKEN
	cp "${log}" "${SB}/first.log"
	: >"${log}"
	install_run
	check "the second run succeeds without any answer" is "$?" 0
	check "it reports no change" lacks "${out}" "  changed  "
	check "it asks for no token" has "${out}" "no API token is needed"
	for name in "useradd" "apt-get install" "apt-get update" "incus admin init" "incus config set" "edge apply" "daemon-reload" "restart lxc-ui-firewall" "restart cloudflared-lxc-ui" "try-restart lxc-ui" "systemctl restart incus"; do
		check "second run: no '${name}'" is "$(calls "${name}")" 0
	done
	check "second run still verifies" is "$(tail -n 1 "${log}")" "lxc-uictl verify"
	check "subuid has one root line" is "$(grep -c '^root:' "${root}/etc/subuid")" 1
	check "no systemd-resolved on this machine: its configuration is not touched" test ! -e "${root}/etc/systemd/resolved.conf.d"

	# Drift is repaired: an edited unit is put back.
	echo "User=root" >>"${root}/etc/systemd/system/lxc-ui.service"
	: >"${log}"
	install_run
	check "an edited unit is restored" cmp -s deploy/lxc-ui.service "${root}/etc/systemd/system/lxc-ui.service"
	check "and systemd is reloaded" is "$(calls "daemon-reload")" 1
	check "and nothing unrelated is redone" is "$(calls "useradd")$(calls "incus admin init")$(calls "edge apply")" 000
	rm -rf "${SB}"
}

# systemd-resolved answers LLMNR on TCP and UDP 5355, and mDNS on UDP 5353, on
# every address of the machine. On a box with a public address that is a
# listener the first verify check refuses, rightly.
test_resolved_is_quietened() {
	section "a machine that runs systemd-resolved"
	sandbox
	export LXCUI_HOSTNAME="lxc.example.com" LXCUI_ADMIN_EMAIL="admin@example.com" CLOUDFLARE_API_TOKEN="${TOKEN}" SUDO_USER="admin"
	touch "${SB}/state/have-resolved"
	local conf="${SB}/root/etc/systemd/resolved.conf.d/lxc-ui.conf"
	install_run
	check "the install succeeds" is "$?" 0
	check "LLMNR is switched off" has "${conf}" "LLMNR=no"
	check "and so is mDNS" has "${conf}" "MulticastDNS=no"
	check "in the [Resolve] section of a drop-in, which root owns and anyone can read" bash -c 'grep -qx "\[Resolve\]" "$1" && [[ "$(stat -c %a "$1")" == 644 ]]' _ "${conf}"
	check "systemd-resolved is restarted, once, so that it stops listening" is "$(calls "systemctl restart systemd-resolved.service")" 1
	check "which is reported as a change" has "${SB}/out.log" "changed  systemd-resolved: LLMNR and mDNS are off"
	check "before verify runs" bash -c '[[ "$(grep -n "restart systemd-resolved" "$1" | cut -d: -f1)" -lt "$(grep -n "lxc-uictl verify" "$1" | cut -d: -f1)" ]]' _ "${SB}/calls.log"

	: >"${SB}/calls.log"
	install_run
	check "a second run succeeds" is "$?" 0
	check "and leaves a quiet systemd-resolved alone" is "$(calls "restart systemd-resolved")" 0
	check "saying so" has "${SB}/out.log" "ok       systemd-resolved: LLMNR and mDNS are off"

	# Someone edits the drop-in back; the next run puts it right.
	printf '[Resolve]\nLLMNR=yes\n' >"${conf}"
	: >"${SB}/calls.log"
	install_run
	check "a drop-in edited by hand is put back" lacks "${conf}" "LLMNR=yes"
	check "and systemd-resolved restarted again" is "$(calls "systemctl restart systemd-resolved.service")" 1
	rm -rf "${SB}"
}

test_native_incus_and_existing_engine() {
	section "a machine that already has Incus"
	sandbox
	export LXCUI_HOSTNAME="lxc.example.com" LXCUI_ADMIN_EMAIL="admin@example.com" CLOUDFLARE_API_TOKEN="${TOKEN}" SUDO_USER="admin"
	touch "${SB}/state/have-incus"
	echo "default,zfs" >"${SB}/state/pools"
	echo ":8443" >"${SB}/state/https"
	install_run
	check "the install succeeds" is "$?" 0
	check "an initialised engine is not re-initialised" is "$(calls "incus admin init")" 0
	check "no third-party repository is added for incus" test ! -e "${SB}/root/etc/apt/sources.list.d/zabbly-incus-lts-7.0.sources"
	check "an API open to the network is moved to loopback" is "$(cat "${SB}/state/https")" "127.0.0.1:8443"
	check "and that is reported as a change" has "${SB}/out.log" "Incus API moved from ':8443' to 127.0.0.1:8443"
	rm -rf "${SB}"

	# The daemon looks for AppArmor's tools once, when it starts. Installed
	# under a running daemon, they leave it starting dnsmasq under a profile
	# it never loaded, and no tenant bridge can be created.
	sandbox
	touch "${SB}/state/have-incus"
	echo "default,dir" >"${SB}/state/pools"
	printf 'root:1000000:1000000000\n' | tee "${SB}/root/etc/subuid" >"${SB}/root/etc/subgid"
	install_run
	check "AppArmor's tools arrive under a running Incus: the install succeeds" is "$?" 0
	check "and the daemon is restarted once, so that it uses them" is "$(calls "systemctl restart incus")" 1
	check "which is reported as a change" has "${SB}/out.log" "restarted Incus: AppArmor's tools were installed after it started"
	rm -rf "${SB}"

	sandbox
	touch "${SB}/state/have-incus" "${SB}/state/have-apparmor"
	echo "default,dir" >"${SB}/state/pools"
	printf 'root:1000000:1000000000\n' | tee "${SB}/root/etc/subuid" >"${SB}/root/etc/subgid"
	install_run
	check "AppArmor's tools were there already: the install succeeds" is "$?" 0
	check "and a running Incus is left alone" is "$(calls "systemctl restart incus")" 0
	rm -rf "${SB}"

	sandbox
	touch "${SB}/state/have-incus"
	echo "tank,zfs" >"${SB}/state/pools"
	install_run
	check "an engine with no pool named default stops the install" is "$?" 1
	check "with a way forward" has "${SB}/out.log" "no storage pool named 'default'"
	check "before any user or file of lxc-ui exists" is "$(calls useradd)$(test -e "${SB}/root/usr/local/bin/lxc-ui" && echo y)" 0
	rm -rf "${SB}"

	sandbox
	echo "incus" >"${SB}/state/incus-candidate"
	install_run
	check "the distribution's own incus package is preferred" has "${SB}/calls.log" "apt-get install -y --no-install-recommends incus"
	check "and the Zabbly key is never fetched" is "$(calls "curl https://pkgs.zabbly.com")" 0
	rm -rf "${SB}"

	# A machine with no SSH server at all: the install goes through, and
	# the firewall opens nothing.
	sandbox
	: >"${SB}/state/ss"
	shim sshd <<'S'
#!/usr/bin/env bash
exit 1
S
	install_run
	check "no SSH server: the install still completes" has "${SB}/out.log" "every check passed"
	check "no SSH server: it says no inbound port is left open" has "${SB}/out.log" "no SSH server was found"
	check "no SSH server: the firewall has no SSH rule" lacks "${SB}/root/etc/lxc-ui/firewall.nft" "tcp dport {"
	check "no SSH server: the firewall still drops" has "${SB}/root/etc/lxc-ui/firewall.nft" "policy drop;"
	check "no SSH server: recorded as such" has "${SB}/calls.log" "lxc-uictl setup host --ssh-ports  --admin admin"
	rm -rf "${SB}"

	# Incus 6.0 cannot negotiate ML-KEM, and lxc-ui will not talk to it.
	sandbox
	echo "incus" >"${SB}/state/incus-candidate"
	echo "6.0.4-2+deb13u12" >"${SB}/state/incus-candidate-version"
	install_run
	check "the distribution's Incus 6.0 is passed over" is "$(grep -cx 'apt-get install -y --no-install-recommends incus' "${SB}/calls.log" | head -1)" 1
	check "for Zabbly's lts-7.0, under its pinned key" test -e "${SB}/root/etc/apt/sources.list.d/zabbly-incus-lts-7.0.sources"
	check "and the install completes" has "${SB}/out.log" "every check passed"
	rm -rf "${SB}"

	sandbox
	touch "${SB}/state/have-incus"
	echo "6.0.4" >"${SB}/state/incus-version"
	echo "default,dir" >"${SB}/state/pools"
	install_run
	check "an installed Incus 6.0 stops the install" is "$?" 1
	check "and says why and what to do" has "${SB}/out.log" "Incus 6.0.4 is installed. lxc-ui talks to Incus only over post-quantum TLS"
	check "before any user or file of lxc-ui exists" is "$(calls useradd)$(test -e "${SB}/root/usr/local/bin/lxc-ui" && echo y)" 0
	rm -rf "${SB}"

	sandbox
	printf 'incus\nincus-base\n' >"${SB}/state/incus-candidate"
	install_run
	check "the containers-only package is chosen where it exists" has "${SB}/calls.log" "apt-get install -y --no-install-recommends incus-base"
	check "and the virtual machine stack is not pulled in" is "$(grep -cx 'apt-get install -y --no-install-recommends incus' "${SB}/calls.log" || true)" 0
	check "and the install completes" has "${SB}/out.log" "every check passed"
	rm -rf "${SB}"
	unset LXCUI_HOSTNAME LXCUI_ADMIN_EMAIL CLOUDFLARE_API_TOKEN
}

test_failures() {
	section "failures stop the install"
	export SUDO_USER="admin"
	local out

	sandbox
	export LXCUI_HOSTNAME="lxc.example.com" LXCUI_ADMIN_EMAIL="admin@example.com" CLOUDFLARE_API_TOKEN="${TOKEN}"
	echo 1 >"${SB}/state/verify-exit"
	install_run
	check "a failed verification exits non-zero" is "$?" 1
	check "and says the install is not complete" has "${SB}/out.log" "The install is NOT complete"
	check "and does not claim success" lacks "${SB}/out.log" "every check passed"
	rm -rf "${SB}"

	sandbox
	echo "backdoor" >>"${SB}/release/lxc-ui_linux_amd64"
	install_run
	check "a release that fails its checksum exits non-zero" is "$?" 1
	check "and says nothing was installed from it" has "${SB}/out.log" "failed its signature or SHA-256 check. Nothing from it was installed."
	check "no binary was installed" test ! -e "${SB}/root/usr/local/bin/lxc-ui"
	check "no lxc-uictl was installed" test ! -e "${SB}/root/usr/local/sbin/lxc-uictl"
	check "no unit was installed" test ! -e "${SB}/root/etc/systemd/system/lxc-ui.service"
	check "no socket was enabled" is "$(calls "enable --now lxc-ui.socket")" 0
	check "the Cloudflare step never ran" is "$(calls "edge apply")" 0
	rm -rf "${SB}"

	# A file that cannot be installed stops the run; it is not reported as
	# already in place.
	sandbox
	export LXCUI_HOSTNAME="lxc.example.com" LXCUI_ADMIN_EMAIL="admin@example.com" CLOUDFLARE_API_TOKEN="${TOKEN}"
	mkdir -p "${SB}/root/usr/local" && chmod 555 "${SB}/root/usr/local" # nothing can be created below it
	install_run
	check "a binary that cannot be installed exits non-zero" is "$?" 1
	check "and says which file" has "${SB}/out.log" "could not install /usr/local/bin/lxc-ui"
	check "and does not carry on to enable the socket" is "$(calls "enable --now lxc-ui.socket")" 0
	chmod 755 "${SB}/root/usr/local"
	rm -rf "${SB}"

	# A login user already called lxcui is not taken over as the service
	# account. Found on the first real install, whose login user was lxcui.
	sandbox
	export LXCUI_HOSTNAME="lxc.example.com" LXCUI_ADMIN_EMAIL="admin@example.com" CLOUDFLARE_API_TOKEN="${TOKEN}"
	echo lxcui >>"${SB}/state/users" && touch "${SB}/state/login-lxcui"
	install_run
	check "an existing login user lxcui exits non-zero" is "$?" 1
	check "and says what is wrong with it" has "${SB}/out.log" "a user named lxcui already exists and is not a locked system account (uid 1001, shell /bin/bash, groups: lxcui sudo)"
	check "and installs no binary" test ! -e "${SB}/root/usr/local/bin/lxc-ui"
	check "and creates no user" is "$(calls useradd)" 0
	rm -rf "${SB}"

	# A system account the installer made itself is reused on a re-run.
	sandbox
	export LXCUI_HOSTNAME="lxc.example.com" LXCUI_ADMIN_EMAIL="admin@example.com" CLOUDFLARE_API_TOKEN="${TOKEN}"
	printf 'lxcui\ncloudflared\n' >>"${SB}/state/users"
	install_run
	check "existing locked system accounts are reused" is "$?" 0
	check "and not recreated" is "$(calls useradd)" 0
	rm -rf "${SB}"

	sandbox
	(
		load
		check "a stalled download is given up, not waited out" is "$(declare -f fetch | grep -c -- '--speed-limit 1024 --speed-time 30')" 1
	)
	rm -rf "${SB}"

	sandbox
	printf 'DEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEF\n' >"${SB}/release/cloudflare-main.gpg"
	install_run
	check "a wrong package signing key exits non-zero" is "$?" 1
	check "the repository is not added" test ! -e "${SB}/root/etc/apt/sources.list.d/cloudflared.list"
	check "cloudflared is not installed" is "$(calls "install -y --no-install-recommends cloudflared")" 0
	rm -rf "${SB}"

	# Preflight stops before changing anything.
	preflight_fails() { # NAME EXPECTED-TEXT
		install_run
		check "$1: exits non-zero" is "$?" 1
		check "$1: explains" has "${SB}/out.log" "$2"
		check "$1: nothing was changed" is "$(grep -cvE '^$' "${SB}/calls.log" || true)" 0
		check "$1: no later phase started" lacks "${SB}/out.log" "[2/7]"
		rm -rf "${SB}"
	}
	sandbox && echo tmpfs >"${SB}/state/cgroup"
	preflight_fails "cgroup v1" "does not use cgroup v2"
	sandbox && rmdir "${SB}/root/run/systemd/system"
	preflight_fails "no systemd" "systemd is not running"
	sandbox && echo riscv64 >"${SB}/state/machine"
	preflight_fails "unknown architecture" "unsupported architecture riscv64"
	sandbox && printf 'ID=fedora\n' >"${SB}/root/etc/os-release"
	preflight_fails "unsupported distribution" "unsupported distribution 'fedora'"
	sandbox && printf 'root:100000:65536\n' >"${SB}/root/etc/subuid"
	preflight_fails "root's subuid range too small" "root's range is shorter than"
	sandbox && printf 'builder:1000000:65536\n' >"${SB}/root/etc/subgid"
	preflight_fails "subgid range taken" "another account already holds ids"

	sandbox
	(
		load
		is_root() { return 1; }
		set -e
		main
	) >"${SB}/out.log" 2>&1 </dev/null
	check "not root: exits non-zero" is "$?" 1
	check "not root: says how to run it" has "${SB}/out.log" "| sudo bash"
	check "not root: nothing was changed" is "$(grep -cvE '^$' "${SB}/calls.log" || true)" 0
	rm -rf "${SB}"

	# Missing answers with no terminal: fail, do not hang and do not guess.
	sandbox
	unset LXCUI_HOSTNAME LXCUI_ADMIN_EMAIL CLOUDFLARE_API_TOKEN
	if have_setsid; then
		out="$(setsid -w bash -c "$(declare -f load install_run); REPO='${REPO}' SB='${SB}' LXCUI_SB='${SB}' KEYS='${KEYS}' SUDO_USER=admin; install_run; echo \$?")"
		check "no terminal and no answers: exits non-zero" is "${out}" 1
		check "it names the missing answer" has "${SB}/out.log" "LXCUI_HOSTNAME is not set and there is no terminal to ask on"
		check "the Cloudflare step never ran" is "$(calls "edge apply")" 0
	fi
	rm -rf "${SB}"

	sandbox
	export LXCUI_HOSTNAME='lxc.example.com; reboot' LXCUI_ADMIN_EMAIL="admin@example.com" CLOUDFLARE_API_TOKEN="${TOKEN}"
	install_run
	check "a hostile hostname exits non-zero" is "$?" 1
	check "and never reaches lxc-uictl" is "$(calls "edge apply")" 0
	rm -rf "${SB}"
	unset LXCUI_HOSTNAME LXCUI_ADMIN_EMAIL CLOUDFLARE_API_TOKEN
}

have_setsid() { command -v setsid >/dev/null 2>&1; }

echo "install.sh"
test_structure
test_helpers
test_key_pinning
test_verify_release
test_release_signatures
test_full_run
test_resolved_is_quietened
test_native_incus_and_existing_engine
test_failures
PASS="$(grep -c P "${RESULTS}" || true)"
FAIL="$(grep -c F "${RESULTS}" || true)"
printf '\n%d passed, %d failed\n' "${PASS}" "${FAIL}"
[[ "${FAIL}" -eq 0 && "${PASS}" -gt 150 ]]
