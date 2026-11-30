#!/usr/bin/env bash
#
# Runs inside the container tests/live/run.sh starts. It runs install.sh as
# written, with the real systemctl, and then checks the machine.
#
# Expected verify result: 18 of 19. The one check that cannot pass without a
# Cloudflare account is "Hostname without a session redirects to Access", so
# the installer is expected to exit non-zero and say the install is not
# complete. Everything else must hold.
#
# shellcheck disable=SC2016  # the single-quoted snippets are run by bash -c inside the container
set -uo pipefail
export DEBIAN_FRONTEND=noninteractive
ACCESS="Hostname without a session redirects to Access"
FAILED=0
section() { printf '\n== %s\n' "$*"; }
check() { # check DESCRIPTION COMMAND…
	local what="$1"
	shift
	if "$@" >/dev/null 2>&1; then
		printf '  ok    %s\n' "${what}"
	else
		printf '  FAIL  %s\n' "${what}"
		FAILED=1
	fi
}
is() { [[ "$1" == "$2" ]]; }
# fails COMMAND…: true when the command fails. It runs in this shell, so it
# can call the functions defined here.
fails() { ! "$@"; }
has() { grep -qF -- "$2" "$1"; }

cat >/tmp/overrides.sh <<'OV'
# Nothing is published yet, so the release files come from the local build.
# verify_release, the SHA-256 check, is the real one.
download_release() {
	WORK="$(mktemp -d)"
	cp /repo/dist/* "${WORK}/"
	verify_release "${WORK}" "${ARCH}" || die "release ${LXCUI_TAG} failed its SHA-256 check. Nothing from it was installed."
	ok "release ${LXCUI_TAG}: SHA-256 of both binaries and every kit file matches the release manifest"
}
# The tunnel cannot connect without a Cloudflare account. Every other
# systemctl call is the real one.
systemctl() {
	case "$*" in
	*cloudflared-lxc-ui.service*) echo "    (stood in for: systemctl $*)" ;;
	*) command systemctl "$@" ;;
	esac
}
OV
# What `lxc-uictl edge apply` writes after talking to Cloudflare.
install -d -m 0750 /etc/lxc-ui /etc/cloudflared
cat >/etc/lxc-ui/config.json <<'CFG'
{
  "hostname": "lxc.example.com",
  "team_domain": "example-team.cloudflareaccess.com",
  "audience": "4f1c9a7e2b3d4c5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6",
  "incus_url": "https://127.0.0.1:8443",
  "incus_server_cert": "/etc/lxc-ui/incus-server.crt",
  "tenants_map": "/etc/lxc-ui/tenants.map",
  "tenants_dir": "/var/lib/lxc-ui/tenants",
  "audit_log": "/var/log/lxc-ui/audit.log",
  "images": ["debian/13", "ubuntu/24.04", "alpine/3.22"],
  "memory_options": ["512MiB", "1GiB", "2GiB", "4GiB"]
}
CFG
echo "tunnel: stand-in" >/etc/cloudflared/config.yml

installer() { bash -c 'source /repo/install.sh; source /tmp/overrides.sh; trap cleanup EXIT; main' >"$1" 2>&1; }
verify() { lxc-uictl verify >"$1" 2>&1; }
# only_access_fails FILE: 18 passed, and the single failure is the Access redirect.
only_access_fails() {
	has "$1" "18 passed, 1 failed" && [[ "$(grep -c '^  FAIL  ' "$1")" -eq 1 ]] && grep -q "^  FAIL  ${ACCESS}" "$1"
}
app_pid() { systemctl show -p MainPID --value lxc-ui.service; }
as_app() { nsenter -t "$(app_pid)" -m -- setpriv --reuid lxcui --regid lxcui --clear-groups sh -c "$1"; }

section "install.sh, first run ($(sed -n 's/^PRETTY_NAME="\(.*\)"$/\1/p' /etc/os-release))"
installer /tmp/first.log
st=$?
grep -E '^\[[1-7]/7\]|^  (changed|note) |stood in for|install failed|NOT complete' /tmp/first.log | cut -c1-170
check "all seven phases ran, in order" is "$(sed -n 's|^\[\([1-7]\)/7\].*|\1|p' /tmp/first.log | tr -d '\n')" 1234567
check "the release passed its SHA-256 check" has /tmp/first.log "matches the release manifest"
check "cloudflared came from the repository with the pinned key" has /tmp/first.log "installed cloudflared from pkg.cloudflare.com"
check "verify: 18 passed; only the Access redirect, which needs Cloudflare, fails" only_access_fails /tmp/first.log
check "so the installer says the install is not complete and exits non-zero" test "${st}" -eq 1 -a "$(grep -c 'The install is NOT complete' /tmp/first.log)" -eq 1

section "what systemd is running"
echo "  incus $(incus version | awk '/Server/ {print $NF}'), $(systemctl --version | head -1 | cut -d' ' -f1-2)"
check "lxc-ui.socket and lxc-ui-firewall.service are enabled" is "$(systemctl is-enabled lxc-ui.socket lxc-ui-firewall.service | tr '\n' ' ')" "enabled enabled "
check "the socket is 0660 lxcui:cloudflared" is "$(stat -c '%a %U:%G' /run/lxc-ui/http.sock)" "660 lxcui:cloudflared"
check "a request with no token gets 403" is "$(curl -s -o /dev/null -w '%{http_code}' --unix-socket /run/lxc-ui/http.sock http://x/p/alice/instances)" 403
check "a request with only an email header gets 403" is "$(curl -s -o /dev/null -w '%{http_code}' --unix-socket /run/lxc-ui/http.sock -H 'Cf-Access-Authenticated-User-Email: alice@example.com' http://x/)" 403
check "the socket started lxc-ui.service" is "$(systemctl is-active lxc-ui.service)" active
status="/proc/$(app_pid)/status"
check "the app runs as lxcui" is "$(ps -o user= -p "$(app_pid)")" lxcui
check "with no group but its own" is "$(awk '/^Groups:/ {print NF - 1}' "${status}")$(awk '/^Groups:/ {print $2}' "${status}")" "1$(id -g lxcui)"
check "with no capability, effective, permitted or bounding" is "$(awk '/^Cap(Eff|Prm|Bnd):/ {printf "%s ", $2}' "${status}")" "0000000000000000 0000000000000000 0000000000000000 "
check "with NoNewPrivileges and a seccomp filter" is "$(awk '/^(NoNewPrivs|Seccomp):/ {printf "%s ", $2}' "${status}")" "1 2 "
check "and owns no TCP listener" is "$(ss -H -ltnp | grep -c "pid=$(app_pid),")" 0
check "the app cannot write the tenant map" fails as_app 'echo x >>/etc/lxc-ui/tenants.map'
check "the app cannot write its own config" fails as_app 'echo x >>/etc/lxc-ui/config.json'
check "the app cannot write /usr/local/bin" fails as_app 'echo x >/usr/local/bin/probe'
check "the app cannot see /root" fails as_app 'ls /root'
check "the app cannot open the engine's admin socket" fails as_app 'curl -s --max-time 3 --unix-socket /var/lib/incus/unix.socket http://x/1.0'
check "the app can write its log directory" as_app 'echo x >/var/log/lxc-ui/probe && rm /var/log/lxc-ui/probe'
check "another local user cannot open http.sock" bash -c '! setpriv --reuid nobody --regid nogroup --clear-groups curl -s --max-time 3 --unix-socket /run/lxc-ui/http.sock http://x/'
check "the firewall table is loaded with a drop policy" bash -c 'nft list table inet lxc-ui | grep -q "policy drop"'
check "no unit failed" is "$(systemctl --failed --no-legend | wc -l)" 0

section "tenants"
lxc-uictl tenant add alice@example.com --dry-run >/tmp/dry.log 2>&1
check "tenant add --dry-run changes nothing" bash -c 'grep -q "would create  project alice" /tmp/dry.log && ! incus project show alice'
lxc-uictl tenant add alice@example.com >/tmp/add.log 2>&1
check "tenant add creates the project, bridge, certificate and map line" bash -c 'incus project show alice | grep -q "restricted: \"true\"" && grep -qx "alice@example.com alice" /etc/lxc-ui/tenants.map'
check "and prints the manual Access step" has /tmp/add.log "todo          allow alice@example.com in the Access policy"
check "the certificate belongs to lxcui alone" is "$(stat -c '%a %U:%G' /var/lib/lxc-ui/tenants/alice/client.key)" "600 lxcui:lxcui"
check "the tenant map is root's, readable by lxcui's group only" is "$(stat -c '%a %U:%G' /etc/lxc-ui/tenants.map)" "640 root:lxcui"
# Bridge, project, profile, certificate and map line: each already in place.
lxc-uictl tenant add alice@example.com >/tmp/again.log 2>&1
check "a second tenant add changes nothing" is "$(grep -c '^ok .*(already in place)$' /tmp/again.log)/$(grep -c '^ok ' /tmp/again.log)" "5/5"
lxc-uictl tenant add bob@example.com >/dev/null 2>&1
verify /tmp/v1.log
check "verify with two tenants: only the Access redirect fails" only_access_fails /tmp/v1.log
check "tenant remove without --confirm changes nothing" bash -c '! lxc-uictl tenant remove bob@example.com && incus project show bob'
check "tenant remove with the wrong name changes nothing" bash -c '! lxc-uictl tenant remove bob@example.com --confirm alice && incus project show bob'
check "tenant remove --confirm bob removes the project, bridge and certificate" bash -c 'lxc-uictl tenant remove bob@example.com --confirm bob && ! incus project show bob && ! incus network list -f csv | grep -q "^lxt2," && ! test -e /var/lib/lxc-ui/tenants/bob'

section "drift, verify, repair"
usermod -aG incus-admin lxcui
verify /tmp/v2.log
check "verify catches lxcui in incus-admin" has /tmp/v2.log 'lxcui has no groups, no sudo rule, no login shell: found "incus-admin"'
before="$(app_pid)"
lxc-uictl repair privilege >/tmp/repair.log 2>&1
check "repair privilege removes the membership" bash -c 'grep -q "removed lxcui from group incus-admin" /tmp/repair.log && [[ "$(id -Gn lxcui)" == lxcui ]]'
check "and restarts the app without systemctl (SIGTERM, then socket activation)" bash -c '[[ "$1" != "$(systemctl show -p MainPID --value lxc-ui.service)" && "$(systemctl is-active lxc-ui.service)" == active ]]' _ "${before}"
verify /tmp/v3.log
check "verify afterwards: only the Access redirect fails" only_access_fails /tmp/v3.log

sed -i 's/^NoNewPrivileges=yes/NoNewPrivileges=no/' /etc/systemd/system/lxc-ui.service
verify /tmp/v4.log
check "verify catches a unit file edited by hand" has /tmp/v4.log "systemd sandbox matches the pinned baseline: lxc-ui.service differs from the release"
installer /tmp/second.log
check "running the installer again restores the unit" cmp -s /repo/deploy/lxc-ui.service /etc/systemd/system/lxc-ui.service
check "and changes only that" is "$(grep -c '^  changed  installed' /tmp/second.log)" 1
installer /tmp/third.log
check "a further run changes nothing" is "$(grep -c '^  changed ' /tmp/third.log)" 0
check "and still verifies: only the Access redirect fails" only_access_fails /tmp/third.log

section "tenancy against this Incus daemon"
LXCUI_LIVE_INCUS=1 /ctl.test -test.run '^TestLiveIncus$' -test.v >/tmp/live.log 2>&1
check "TestLiveIncus passes" has /tmp/live.log "--- PASS: TestLiveIncus"
check "every attack was refused ($(grep -c ': refused ' /tmp/live.log) of 25)" is "$(grep -c ': refused ' /tmp/live.log)$(grep -c 'ATTACK SUCCEEDED' /tmp/live.log)" 250
grep -E 'IMAGE' /tmp/live.log | sed 's/^ *live_test.go:[0-9]*: /  note  /' | cut -c1-170

if ((FAILED)); then
	printf '\nlive run FAILED\n'
	exit 1
fi
printf '\nlive run passed: everything but the Cloudflare side is real on this machine\n'
