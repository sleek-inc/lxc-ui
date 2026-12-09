#!/usr/bin/env bash
#
# A real install in a disposable container: real systemd as PID 1, real apt
# and package signing keys, a real Incus daemon, the release binaries built
# from this tree, the real firewall table. See inside.sh for what is checked.
#
#   tests/live/run.sh [debian:13|ubuntu:24.04]
#
# If Ubuntu's main archive is unreachable from where you are, point the test
# container at another official mirror. apt still checks Ubuntu's signatures:
#
#   LXCUI_LIVE_UBUNTU_MIRROR=http://sg.archive.ubuntu.com/ubuntu tests/live/run.sh ubuntu:24.04
#
# Once the pinned release is published, the download can be real too: the
# installer then fetches the release from the release site exactly as a
# user's would.
#
#   LXCUI_LIVE_PUBLISHED=1 tests/live/run.sh debian:13
#
# Needs Docker and Go. The container is not --privileged. It gets
# CAP_SYS_ADMIN, CAP_NET_ADMIN and CAP_SYS_PTRACE inside its own namespaces
# (systemd and Incus need to mount and to create bridges; root needs ptrace to
# see which process owns a socket), a private cgroup namespace, and is removed
# when the run ends. Nothing is left on the machine that runs it.
#
# Two things cannot be real here and are stood in for: the release download
# (the files come from ./dist, signed with a throwaway key; the signature
# and SHA-256 checks on them are the real ones) and
# Cloudflare (config files are written by hand, the tunnel unit is not
# started, and the tokens the console is driven with are signed by
# tests/live/fakeaccess, which the test machine is told to trust).
set -euo pipefail
cd "$(dirname "$0")/../.."
image="${1:-debian:13}"
name="lxcui-live-$$"
tag="$(sed -n 's/^LXCUI_TAG="\(.*\)"$/\1/p' install.sh)"

scripts/release.sh "${tag}" >/dev/null
work="$(mktemp -d)"
# Unless the release is the published one, it is signed with a throwaway
# key, which inside.sh tells the installer to trust.
if [[ "${LXCUI_LIVE_PUBLISHED:-}" != 1 ]]; then
	go run ./internal/release/releasetool keygen "${work}/keys" >/dev/null
	LXCUI_RELEASE_SIGNING_KEY="$(cat "${work}/keys/signing-key")" go run ./internal/release/releasetool sign --test-key "${tag}" dist >/dev/null
	rm "${work}/keys/signing-key"
else
	mkdir "${work}/keys"
fi
CGO_ENABLED=0 go test -c -o "${work}/ctl.test" ./internal/ctl
CGO_ENABLED=0 go build -trimpath -o "${work}/fakeaccess" ./tests/live/fakeaccess
cleanup() {
	docker rm -f "${name}" >/dev/null 2>&1 || true
	rm -rf "${work}"
}
trap cleanup EXIT

# Privileged, so /proc and /sys are unmasked and writable: with Docker's
# masks and its read-only /sys, LXC cannot mount proc or sysfs inside a
# container, and Incus 7 then reports the failed container as running.
docker run -d --name "${name}" \
	--privileged \
	--cgroupns=private --tmpfs /run --tmpfs /run/lock --tmpfs /tmp:exec --stop-signal SIGRTMIN+3 \
	-e "MIRROR=${LXCUI_LIVE_UBUNTU_MIRROR:-}" -e "LXCUI_LIVE_PUBLISHED=${LXCUI_LIVE_PUBLISHED:-}" \
	-v "${PWD}:/repo:ro" -v "${work}/ctl.test:/ctl.test:ro" -v "${work}/fakeaccess:/fakeaccess:ro" -v "${work}/keys:/keys:ro" "${image}" \
	bash -c 'export DEBIAN_FRONTEND=noninteractive
		if [ -n "${MIRROR}" ] && [ -f /etc/apt/sources.list.d/ubuntu.sources ]; then
			sed -i "s|http://archive.ubuntu.com/ubuntu/\{0,1\}|${MIRROR}/|g; s|http://security.ubuntu.com/ubuntu/\{0,1\}|${MIRROR}/|g" /etc/apt/sources.list.d/ubuntu.sources
		fi
		apt-get update -q >/dev/null &&
		apt-get install -y -q --no-install-recommends systemd systemd-sysv dbus procps curl ca-certificates util-linux >/dev/null 2>&1
		# A privileged container sees the runner'"'"'s ttys and cannot load
		# kernel modules; nothing the test checks needs either.
		ln -sf /dev/null /etc/systemd/system/getty@tty1.service
		ln -sf /dev/null /etc/systemd/system/systemd-modules-load.service
		mount -o remount,rw /sys/fs/cgroup
		mount -o remount,rw /proc/sys 2>/dev/null
		exec /sbin/init' >/dev/null

state=""
for _ in $(seq 1 120); do
	state="$(docker exec "${name}" systemctl is-system-running 2>/dev/null || true)"
	if [[ "${state}" == running || "${state}" == degraded ]]; then break; fi
	sleep 2
done
if [[ "${state}" != running && "${state}" != degraded ]]; then
	echo "systemd did not come up in ${image} within four minutes." >&2
	echo "The container installs systemd with apt first; if the distribution's archive is slow or unreachable, that is where it stops." >&2
	echo "For Ubuntu, try another official mirror: LXCUI_LIVE_UBUNTU_MIRROR=http://azure.archive.ubuntu.com/ubuntu" >&2
	docker top "${name}" -o pid,etime,args 2>/dev/null | tail -n 4 >&2 || true
	exit 1
fi
echo "${image}: systemd is ${state}"
docker exec -e "LXCUI_LIVE_PUBLISHED=${LXCUI_LIVE_PUBLISHED:-}" "${name}" /repo/tests/live/inside.sh
